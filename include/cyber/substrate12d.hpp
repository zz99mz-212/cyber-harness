#pragma once

/* ============================================================================
 * 12-D mathematical substrate kernels (Plan 13 §10-§11).
 *
 * The 12 axes are independent state variables, not spacetime coordinates
 * (plans/recon/DIMENSIONALITY.md §1, §6). Everything here is a *mathematical*
 * index / invariant / compression / routing structure. Integer fixed-point
 * (Q16, kOneQ16 = 65536) is used wherever a result must be bit-reproducible
 * across the scalar and AVX2 rungs. No kernel makes a physical claim.
 *
 * Counts are combinatorial facts:
 *   12 coordinates, C(12,2)=66 planes, 12*13/2=78 symmetric rank-2 slots,
 *   12*12=144 general rank-2 slots, C(12,3)=220, C(12,4)=495, C(12,6)=924.
 * ========================================================================== */

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace cyber::substrate {

inline constexpr uint32_t kAxes        = 12;
inline constexpr uint32_t kBitsPerAxis = 5;                 // 5 bits/axis -> 60-bit mixed-radix key
inline constexpr uint32_t kCubeSize    = 1u << kAxes;       // 2^12 = 4096
inline constexpr uint32_t kPlaneCount  = 66;                // C(12,2)
/* The 66 live planes are padded to a multiple of the 8 AVX2 int32 lanes:
 * 72 = 9 * 8. The 6 pad planes (indices 66..71) are explicit, always zero and
 * never interpreted; they let every plane block be loaded/stored as a whole
 * 256-bit register without a scalar tail. 72 int32 = 288 B = 9 cache-line
 * fractions, and the struct is 32-byte aligned so the first plane is aligned. */
inline constexpr uint32_t kPlaneStride = 72;
inline constexpr uint32_t kPlanePad    = kPlaneStride - kPlaneCount; // 6
static_assert(kPlaneStride % 8 == 0, "plane stride must be a whole number of AVX2 lanes");
inline constexpr uint32_t kSym2Slots   = 78;                // 12*13/2
inline constexpr uint32_t kGen2Slots   = 144;               // 12*12
inline constexpr int32_t  kOneQ16      = 65536;             // Q16 unity

/* Exact binomial coefficient, constexpr (multiplicative recurrence; each
 * intermediate division is exact for the binomial sequence). */
constexpr uint64_t binom(uint32_t n, uint32_t k) noexcept {
    if (k > n) return 0;
    uint64_t r = 1;
    for (uint32_t t = 0; t < k; ++t) r = r * static_cast<uint64_t>(n - t) / static_cast<uint64_t>(t + 1);
    return r;
}

static_assert(binom(12, 2) == kPlaneCount, "C(12,2) must equal 66");
static_assert(binom(12, 3) == 220, "C(12,3) must equal 220");
static_assert(binom(12, 4) == 495, "C(12,4) must equal 495");
static_assert(binom(12, 6) == 924, "C(12,6) must equal 924");
static_assert(kSym2Slots == 12u * 13u / 2u, "symmetric rank-2 slots");
static_assert(kGen2Slots == 12u * 12u, "general rank-2 slots");

/* Canonical plane index for 0 <= i < j < 12 (row-major upper triangle). */
constexpr uint32_t plane_index(uint32_t i, uint32_t j) noexcept {
    return i * (2u * kAxes - 1u - i) / 2u + (j - i - 1u);
}
static_assert(plane_index(0, 1) == 0, "first plane");
static_assert(plane_index(10, 11) == 65, "last plane");

/* ============================================================================
 * 12-D index encoders.
 *
 * Coordinates are 5-bit digits (0..31); higher bits of a uint8_t are ignored.
 *   pack_12d       -- mixed-radix base-32 (contiguous 5-bit fields)
 *   morton_encode  -- Z-order bit interleave (matched control)
 *   hilbert_encode -- 12-D Hilbert curve (Skilling transpose; matched control)
 * All three are bijections on {0..31}^12 -> [0, 2^60).
 * ========================================================================== */
uint64_t pack_12d(const uint8_t coords[kAxes]) noexcept;
void     unpack_12d(uint64_t key, uint8_t coords[kAxes]) noexcept;

uint64_t morton_encode(const uint8_t coords[kAxes]) noexcept;
void     morton_decode(uint64_t key, uint8_t coords[kAxes]) noexcept;

uint64_t hilbert_encode(const uint8_t coords[kAxes]) noexcept;
void     hilbert_decode(uint64_t index, uint8_t coords[kAxes]) noexcept;

/* ============================================================================
 * 66-plane bivector (antisymmetric rank-2 form) in Q16.
 *
 * `w[p]` stores the component for plane p = plane_index(i,j), i<j. Access the
 * mathematically meaningful matrix element through at()/set(), which enforce
 * antisymmetry: at(i,j) = -at(j,i), at(i,i) = 0.
 * ========================================================================== */
struct alignas(32) Bivector12 {
    int32_t w[kPlaneStride]{}; // [0..65] live planes, [66..71] explicit zero pad

    static constexpr uint32_t plane_count() noexcept { return kPlaneCount; }
    static constexpr uint32_t plane_stride() noexcept { return kPlaneStride; }

    constexpr int32_t&       operator[](uint32_t p) noexcept { return w[p]; }
    constexpr const int32_t& operator[](uint32_t p) const noexcept { return w[p]; }

    constexpr int32_t at(uint32_t i, uint32_t j) const noexcept {
        if (i == j) return 0;
        return (i < j) ? w[plane_index(i, j)] : -w[plane_index(j, i)];
    }
    constexpr void set(uint32_t i, uint32_t j, int32_t value) noexcept {
        if (i == j) return; // antisymmetric diagonal is identically zero
        if (i < j) w[plane_index(i, j)] = value;
        else       w[plane_index(j, i)] = -value;
    }
    constexpr void clear() noexcept {
        for (uint32_t p = 0; p < kPlaneStride; ++p) w[p] = 0;
    }
};
static_assert(Bivector12::plane_count() == 66, "bivector plane count");
static_assert(sizeof(Bivector12) == kPlaneStride * sizeof(int32_t), "72-plane padded layout (288 B)");
static_assert(alignof(Bivector12) == 32, "bivector must be 32-byte aligned for AVX2");

/* out[i] = sum_j mul_q16(B(i,j), v[j]) with mul_q16(a,b) = (int32_t)((int64_t)a*b >> 16)
 * and 32-bit wrapping accumulation. The scalar and AVX2 twins are bit-identical
 * because 32-bit modular addition is associative regardless of lane order.
 *
 * apply_bivector() is the production path: on first use it runs a small cached
 * CPU-time microbenchmark of the two twins and dispatches to whichever is
 * faster on this host (a tie or a <5% win stays on scalar). The choice is
 * process-wide, cached, and observable through apply_bivector_backend(). */
enum class ApplyBackend : uint8_t { Scalar = 0, Avx2 = 1 };

void apply_bivector_scalar(const Bivector12& B, const int32_t v[kAxes], int32_t out[kAxes]) noexcept;
void apply_bivector_avx2(const Bivector12& B, const int32_t v[kAxes], int32_t out[kAxes]) noexcept;
void apply_bivector(const Bivector12& B, const int32_t v[kAxes], int32_t out[kAxes]) noexcept;

ApplyBackend apply_bivector_backend() noexcept;
const char*  apply_backend_name(ApplyBackend backend) noexcept;

/* ============================================================================
 * Tensor slots.
 *   Sym2 -- packed upper triangle incl. diagonal, slot(i,j) requires i<=j.
 *   Gen2 -- row-major 12x12.
 * ========================================================================== */
struct Sym2 {
    int32_t c[kSym2Slots]{};
    static constexpr uint32_t slot(uint32_t i, uint32_t j) noexcept {
        return i * kAxes - i * (i - 1) / 2 + (j - i);
    }
};

struct Gen2 {
    int32_t c[kGen2Slots]{};
    static constexpr uint32_t slot(uint32_t i, uint32_t j) noexcept {
        return i * kAxes + j;
    }
};

static_assert(Sym2::slot(0, 0) == 0, "sym first");
static_assert(Sym2::slot(11, 11) == 77, "sym last");
static_assert(Gen2::slot(11, 11) == 143, "gen last");

Sym2 pack_sym2(const int32_t full[kGen2Slots]) noexcept;   // reads upper triangle
void unpack_sym2(const Sym2& s, int32_t full[kGen2Slots]) noexcept; // mirrors
bool is_symmetric(const int32_t full[kGen2Slots]) noexcept;
Gen2 pack_gen2(const int32_t full[kGen2Slots]) noexcept;
void unpack_gen2(const Gen2& g, int32_t full[kGen2Slots]) noexcept;
bool sym2_matches_gen2(const Sym2& s, const Gen2& g) noexcept;

/* ============================================================================
 * Subspace selectors: k-subsets of the 12 axes, ranked by the combinadic
 * (colex) order. subspace_count(k) = C(12,k); subspace_index(mask) ranks a
 * 12-bit mask; subspace_mask(index,k) unranks it.
 * ========================================================================== */
constexpr uint32_t subspace_count(uint32_t k) noexcept {
    return static_cast<uint32_t>(binom(kAxes, k));
}
static_assert(subspace_count(3) == 220, "3-subspaces");
static_assert(subspace_count(4) == 495, "4-subspaces");
static_assert(subspace_count(6) == 924, "6-subspaces");

uint32_t subspace_index(uint16_t mask) noexcept;
uint16_t subspace_mask(uint32_t index, uint32_t k) noexcept;

/* ============================================================================
 * Exact integer transforms over the 12-cube (2^12 = 4096 values, int32).
 *   FWHT  -- unnormalised Walsh-Hadamard; involution H(H(x)) = 4096*x.
 *   zeta  -- subset-sum  g(S) = sum_{T subset S} f(T).
 *   mobius-- inverse of zeta: g(S) = sum_{T subset S} (-1)^(|S|-|T|) f(T).
 * AVX2 paths are bit-identical to the scalar oracles (exact int32 arithmetic).
 * ========================================================================== */
void fwht4096_scalar(int32_t* data) noexcept;
void fwht4096_avx2(int32_t* data) noexcept;
void zeta4096_scalar(int32_t* data) noexcept;
void mobius4096_scalar(int32_t* data) noexcept;
void mobius4096_avx2(int32_t* data) noexcept;

/* ============================================================================
 * Roofline accounting for the tuned kernels.
 *
 * `bytes_moved` is the compulsory traffic of one kernel invocation: every
 * in-place transform stage reads and writes each of the 4096 int32 elements
 * once (12 stages), and the bivector apply reads the padded 288 B matrix plus
 * the 12-vector and writes the 12-vector result. `ops` counts the arithmetic
 * operations (mul+add per bivector term, add+sub per FWHT butterfly, sub per
 * Moebius butterfly). These are exact static counts, not measured counters, so
 * achieved throughput = ops / measured CPU seconds and GB/s = bytes / seconds.
 * ========================================================================== */
enum class SubstrateKernel : uint8_t { BivectorApply = 0, Fwht4096 = 1, Mobius4096 = 2 };

struct RooflineCounts {
    uint64_t bytes_moved;
    uint64_t ops;
};

constexpr RooflineCounts roofline_counts(SubstrateKernel k) noexcept {
    switch (k) {
        case SubstrateKernel::BivectorApply:
            return {sizeof(Bivector12) + 2ull * kAxes * sizeof(int32_t),
                    2ull * kAxes * kAxes};
        case SubstrateKernel::Fwht4096:
            return {static_cast<uint64_t>(kAxes) * kCubeSize * 2ull * sizeof(int32_t),
                    static_cast<uint64_t>(kAxes) * (kCubeSize / 2u) * 2ull};
        case SubstrateKernel::Mobius4096:
            return {static_cast<uint64_t>(kAxes) * kCubeSize * 2ull * sizeof(int32_t),
                    static_cast<uint64_t>(kAxes) * (kCubeSize / 2u)};
    }
    return {0, 0};
}

const char* substrate_kernel_name(SubstrateKernel k) noexcept;

/* ============================================================================
 * Curvature diagnostic (a graph-connection invariant, NOT gravity).
 *
 * A Bivector12 is an so(12)-valued connection element on an edge. The holonomy
 * of a plane to second order is the BCH term A*A:
 *     plane_holonomy(A,i,j) = sum_k A(i,k) * A(k,j)   (exact int64, Q32 units)
 * (the first-order term is A itself). This is an algebraic diagnostic of a
 * chosen connection on a state graph; it carries no gravitational meaning.
 *
 * curvature_report() takes a set of connection samples, computes each one's
 * deviation from the elementwise mean, and aggregates the absolute second-order
 * holonomy per plane (off-diagonal plus the diagonal row-norm contributions
 * attributed to each incident plane). A flat control (all samples equal) yields
 * zero; a planted defect raises the plane it lives in above the background.
 * ========================================================================== */
int64_t plane_holonomy(const Bivector12& A, int i, int j) noexcept;

struct CurvatureReport {
    std::array<int64_t, kPlaneCount> plane_curvature{};
    int64_t  total_curvature    = 0;
    bool     defect_detected    = false;
    int32_t  defect_plane       = -1;
    uint32_t offending_elements = 0;
};

CurvatureReport curvature_report(const std::vector<Bivector12>& connections);

} // namespace cyber::substrate
