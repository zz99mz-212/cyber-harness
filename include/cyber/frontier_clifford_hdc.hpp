#pragma once

/* Plan 31 L12.3 (E09, CW_31_29): non-commutative Clifford hyperdimensional
 * binding in Cl(3,0)^64 and the 12-D port-Hamiltonian Yoshida-4 symplectic
 * step.
 *
 * This is classical finite-dimensional algebra on the CPU. The signature
 * (3,0) is purely algebraic - it is NOT a claim about physical spacetime
 * (plans/recon/DIMENSIONALITY.md) - and no quantum speedup is claimed.
 *
 * The hypervector is a block-structured multivector in (Cl_{3,0})^64 stored
 * grade-major SoA: eight contiguous float arrays of 64 blocks each (512 floats
 * = 2 KB, L1D resident). Every block is an independent 8-blade multivector, so
 * the geometric product is block-diagonal and each block's product is a sum
 * over the 8x8 Cayley table.
 *
 * Basis blades per block:
 *   { 1, e1, e2, e3, e12, e23, e31, e123 },   e_i^2 = +1,  e_i e_j = -e_j e_i.
 * Note e31 = e3 e1 = -e13, i.e. the basis carries its own orientation.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace cyber::frontier {

inline constexpr uint32_t kCliffordBlocks = 64;   // (Cl_{3,0})^64
inline constexpr uint32_t kCliffordBlades = 8;    // 2^3 basis blades
inline constexpr uint32_t kCliffordDimension = kCliffordBlocks * kCliffordBlades; // 512 floats

/* Blade slots in the grade-major SoA order. */
enum class Blade : uint32_t {
    Scalar = 0,
    E1     = 1,
    E2     = 2,
    E3     = 3,
    E12    = 4,
    E23    = 5,
    E31    = 6,
    E123   = 7,
};

/* 64-block multivector, 2 KB, 64-byte aligned with every blade array 32-byte
 * aligned so the AVX2 twin uses only aligned contiguous loads/stores. */
struct alignas(64) CliffordHV512 {
    static constexpr uint32_t kBlocks = kCliffordBlocks;
    static constexpr uint32_t kBlades = kCliffordBlades;

    alignas(32) float s[kBlocks]{};    // grade 0
    alignas(32) float e1[kBlocks]{};   // grade 1
    alignas(32) float e2[kBlocks]{};
    alignas(32) float e3[kBlocks]{};
    alignas(32) float e12[kBlocks]{};  // grade 2
    alignas(32) float e23[kBlocks]{};
    alignas(32) float e31[kBlocks]{};
    alignas(32) float e123[kBlocks]{}; // grade 3

    /* Contiguous 64-float view of one blade slot (index < kBlades). */
    float* blade(uint32_t index) noexcept {
        switch (index) {
            case 0: return s;
            case 1: return e1;
            case 2: return e2;
            case 3: return e3;
            case 4: return e12;
            case 5: return e23;
            case 6: return e31;
            case 7: return e123;
            default: return s;
        }
    }
    const float* blade(uint32_t index) const noexcept {
        switch (index) {
            case 0: return s;
            case 1: return e1;
            case 2: return e2;
            case 3: return e3;
            case 4: return e12;
            case 5: return e23;
            case 6: return e31;
            case 7: return e123;
            default: return s;
        }
    }

    /* Grade of a blade slot: 0 -> 0, {e1,e2,e3} -> 1, {e12,e23,e31} -> 2, e123 -> 3. */
    static constexpr uint32_t grade_of(uint32_t index) noexcept {
        switch (index) {
            case 0: return 0;
            case 1: case 2: case 3: return 1;
            case 4: case 5: case 6: return 2;
            case 7: return 3;
            default: return 0xFFFFFFFFu;
        }
    }
};

static_assert(sizeof(CliffordHV512) == kCliffordDimension * sizeof(float),
              "CliffordHV512 must be exactly 512 floats (2 KB) with no padding");
static_assert(alignof(CliffordHV512) == 64, "CliffordHV512 must be cache-line aligned");
static_assert(CliffordHV512::grade_of(static_cast<uint32_t>(Blade::E31)) == 2,
              "e31 is a bivector");

/* Clifford reverse: grade k picks up (-1)^{k(k-1)/2}, so grade 2 and grade 3
 * blades are negated and grades 0 and 1 are kept. */
CliffordHV512 clifford_reverse(const CliffordHV512& A) noexcept;

/* Geometric product C = A B, blockwise, with the full Cl(3,0) Cayley table.
 *
 *   clifford_mul_scalar    - scalar twin in float, same accumulation order as
 *                            the AVX2 kernel, therefore bit-identical to it.
 *   clifford_mul_avx2      - 64 vector FMAs per bind (8x8 pairs across 64
 *                            blocks), contiguous aligned loads, zero shuffles.
 *   clifford_mul_reference - explicit 2^3 x 2^3 Cayley reference accumulating
 *                            in double, rounded once to float.
 *   clifford_mul           - production dispatch (AVX2 when the host has it,
 *                            scalar otherwise).
 */
void clifford_mul_scalar(const CliffordHV512& A, const CliffordHV512& B,
                         CliffordHV512& C) noexcept;
void clifford_mul_avx2(const CliffordHV512& A, const CliffordHV512& B,
                       CliffordHV512& C) noexcept;
void clifford_mul_reference(const CliffordHV512& A, const CliffordHV512& B,
                            CliffordHV512& C) noexcept;
void clifford_mul(const CliffordHV512& A, const CliffordHV512& B,
                  CliffordHV512& C) noexcept;

CliffordHV512 clifford_bind(const CliffordHV512& A, const CliffordHV512& B) noexcept;

/* Exact algebraic unbinding for a unit versor R (R reverse(R) = 1):
 *   clifford_unbind(R, M) = reverse(R) M,  so unbind(R, bind(R, X)) == X.
 * Zero FFT, zero division. */
CliffordHV512 clifford_unbind(const CliffordHV512& versor, const CliffordHV512& bound) noexcept;

/* Versor sandwich X' = R X reverse(R). For a unit versor this preserves every
 * grade separately and the total Frobenius norm. */
CliffordHV512 clifford_sandwich(const CliffordHV512& versor, const CliffordHV512& X) noexcept;

/* Even rotor R = exp(-theta/2 * B) = cos(theta/2) - sin(theta/2) * B for a unit
 * bivector B (Blade::E12 / E23 / E31). R reverse(R) = 1 by construction. */
CliffordHV512 clifford_rotor(double theta, Blade plane) noexcept;

/* Copy of A keeping only the blades of the requested grade (0..3). */
CliffordHV512 clifford_grade_project(const CliffordHV512& A, uint32_t grade) noexcept;

/* Frobenius norm sqrt(sum over all blades and blocks of x^2). */
double clifford_norm(const CliffordHV512& A) noexcept;

/* Non-commutative rotor-bound path signature in (Cl_{3,0})^64.
 *
 * Encodes each node vector in `node_vecs` into a normalized CliffordHV512
 * multivector (exact grade-major SoA copy when length == kCliffordDimension,
 * otherwise deterministic grade-1 projection with shared-block mixing so
 * distinct vectors retain a non-zero wedge commutator). Traverses the chain
 * left-to-right, binding each hop through an even bivector rotor
 * R_h = clifford_rotor(phi_h, plane[(h-1) % 3]) across non-commuting planes
 * {E12, E23, E31}, and forms a phase-coherent normalized superposition over
 * all prefix products.
 *
 * Returns a unit-L2-normalized flat vector of length kCliffordDimension (512),
 * or all zeros if `node_vecs` is empty or zero. Missing `edge_phases` entries
 * default to pi/4. Classical finite-dimensional CPU algebra only. */
std::vector<float> bind_relation_rotor_path(
    const std::vector<std::vector<float>>& node_vecs,
    const std::vector<double>& edge_phases);

/* ------------------------------------------------------------------------ */
/* 12-D port-Hamiltonian manifold and Yoshida 4th-order symplectic step      */
/* ------------------------------------------------------------------------ */

inline constexpr uint32_t kManifoldAxes = 12;

/* Generalized coordinates q and conjugate momenta p on 12 independent axes.
 * The axes are mathematical state variables, not spacetime coordinates. */
struct alignas(64) StateManifold12D {
    std::array<double, kManifoldAxes> q{};
    std::array<double, kManifoldAxes> p{};
};

/* Yoshida (1990) 4th-order composition coefficients: w0 + 2 w1 = 1 and
 * w0^3 + 2 w1^3 = 0. The step is the symmetric drift-kick-drift-kick-drift
 * composition with c = {w1/2, (w0+w1)/2, (w0+w1)/2, w1/2},
 * d = {w1, w0, w1}. */
inline constexpr double kYoshidaW1 = 1.35120719195965763405;
inline constexpr double kYoshidaW0 = -1.70241438391931526810;
inline constexpr double kYoshidaC[4] = {
    0.5 * kYoshidaW1,
    0.5 * (kYoshidaW0 + kYoshidaW1),
    0.5 * (kYoshidaW0 + kYoshidaW1),
    0.5 * kYoshidaW1,
};
inline constexpr double kYoshidaD[3] = {kYoshidaW1, kYoshidaW0, kYoshidaW1};

/* Separable Hamiltonian H(q,p) = 0.5 ||p||^2 + 0.5 sum_i omega_sq[i] q_i^2. */
void step_yoshida4_12d(StateManifold12D& s, const std::array<double, kManifoldAxes>& omega_sq,
                      double dt) noexcept;

/* Störmer-Verlet leapfrog - the exact step whose Jacobian the SymPy verifier
 * checks for det(J) = 1. */
void step_leapfrog_12d(StateManifold12D& s, const std::array<double, kManifoldAxes>& omega_sq,
                       double dt) noexcept;

/* Explicit (non-symplectic) Euler control - the matched baseline the Yoshida
 * drift must beat by a wide margin. */
void step_euler_12d(StateManifold12D& s, const std::array<double, kManifoldAxes>& omega_sq,
                    double dt) noexcept;

double hamiltonian_energy_12d(const StateManifold12D& s,
                              const std::array<double, kManifoldAxes>& omega_sq) noexcept;

/* Bounded energy-drift tracker: observe() the energy after each step. */
struct EnergyDrift {
    double initial{0.0};
    double max_abs{0.0};
    double max_rel{0.0};
    uint64_t samples{0};

    void observe(double energy) noexcept;
};

} // namespace cyber::frontier
