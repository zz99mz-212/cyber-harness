#pragma once

/* ============================================================================
 * Plan 34 extra physics-grounded CPU kernels.
 *
 * CLASSICAL CPU ARITHMETIC ONLY.  No quantum state, quantum hardware, physical
 * time crystal, or quantum speedup is claimed.  These are the Plan 34 kernels
 * that had no owning module:
 *
 *   PGA  Projective Geometric Algebra G(3,0,1) geometry kernel (§3.7):
 *        16-coefficient multivector (64 B = one cache line), geometric
 *        product, reverse, motor construction, sandwich action on Euclidean
 *        points, and a runtime-dispatched AVX2 batch-of-4 twin with
 *        bit-identical scalar parity (REQ-34-07 / CW_34_09).  The 4x4
 *        homogeneous matrix is the reference control.
 *   FW   Floquet coupled-Ising parity watchdog (§3.5): classical driven map
 *        x_{t+1} = -sign(J x_t + h + noise), bit-packed spins (64 per
 *        uint64_t, XOR+POPCNT local fields), subharmonic Omega/2 rigidity
 *        plateau and lock-loss detector.  Matched control: independent toggle
 *        bits + majority vote.  Zero discrete-time-crystal claim.
 *   HI   Hilbert interference branch score (§3.4): split SoA re[]/im[]
 *        complex branches, score_k = Re(z_k conj(Z)), matched classical
 *        mixture control sum_k w_k |z_k|^2, and the exact interference excess
 *        |Z|^2 - sum_k w_k |z_k|^2.  AVX2 twin over independent branches is
 *        bit-identical to the scalar oracle.
 *
 * Every invalid input fails closed with a typed NODATA:<reason>; there is no
 * bare pass.
 * ========================================================================== */

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier {

/* ---------------------------------------------------------------------------
 * PGA: projective geometric algebra G(3,0,1)
 * ------------------------------------------------------------------------- */
inline constexpr std::uint32_t kPgaDim = 16u;
/* Blade index is a 4-bit mask: bit i set means basis vector e_{i+1} is in the
 * blade.  Signature e1^2 = e2^2 = e3^2 = +1, e4^2 = 0 (Euclidean PGA). */
struct alignas(64) PgaMultivector {
  std::array<double, kPgaDim> c{};
};

struct PgaResult {
  bool ok{false};
  std::string reason; /* "OK" or NODATA:<reason> */
  PgaMultivector value;
};

struct PgaPlaneResult {
  bool ok{false};
  std::string reason;
  double nx{0.0};
  double ny{0.0};
  double nz{0.0};
  double offset{0.0}; /* plane: n . x = offset */
};

PgaMultivector pga_zero() noexcept;
PgaMultivector pga_basis(std::uint32_t blade) noexcept; /* blade 0..15; else zero */
PgaMultivector pga_reverse(const PgaMultivector& a) noexcept;
double pga_norm_squared(const PgaMultivector& a) noexcept;

/* Geometric product.  NODATA:nonfinite-input when any coefficient is not
 * finite; the product table is exact over the integer blade basis. */
PgaResult pga_geometric_product(const PgaMultivector& a,
                               const PgaMultivector& b);

/* Euclidean rotor R = exp(-theta/2 * n) with n the unit rotation bivector.
 * NODATA:nonfinite-input, NODATA:zero-axis (axis norm <= 1e-15). */
PgaResult pga_rotor(const double axis[3], double angle);

/* Translator T = 1 + 0.5 * (tx e14 + ty e24 + tz e34) (exp of a nilpotent
 * bivector; T reverse(T) == 1).  NODATA:nonfinite-input. */
PgaResult pga_translator(const double translation[3]);

/* Motor M = R * T (rotate after the plane-offset shift).  NODATA from either
 * factor. */
PgaResult pga_make_motor(const double axis[3], double angle,
                        const double translation[3]);

/* Versor sandwich M X M~.  NODATA:nonfinite-input. */
PgaResult pga_sandwich(const PgaMultivector& motor, const PgaMultivector& x);

/* Plane P = nx e1 + ny e2 + nz e3 + d e4 -> (nx, ny, nz, d).  NODATA when the
 * plane has no finite representation (any non-finite coefficient). */
PgaPlaneResult pga_plane_coords(const PgaMultivector& plane);

bool pga_avx2_available() noexcept;
std::uint64_t pga_avx2_calls() noexcept;
std::uint64_t pga_scalar_calls() noexcept;
void pga_reset_dispatch_counters() noexcept;

/* Batch of 4 independent geometric products in component-major layout:
 * index = blade * 4 + lane.  Scalar oracle and AVX2 twin accumulate the same
 * (i, j) blade pairs in the same increasing order per lane with separate
 * multiply and add/subtract (no FMA contraction), so the outputs are
 * bit-identical. */
void pga_geometric_product_batch4_scalar(const double* a, const double* b,
                                        double* out);
void pga_geometric_product_batch4(const double* a, const double* b, double* out,
                                 bool use_avx2 = true);

/* ---------------------------------------------------------------------------
 * FW: Floquet coupled-Ising parity watchdog (classical, zero DTC claim)
 * ------------------------------------------------------------------------- */
struct FloquetIsingConfig {
  std::uint32_t num_spins{0};
  std::uint32_t words_per_row{0};
  /* num_spins * words_per_row adjacency bitmask rows (symmetric). */
  std::vector<std::uint64_t> adjacency;
  double coupling{1.0};
  std::vector<double> field; /* empty => zero field; else num_spins entries */
  double flip_error{0.0};    /* per-bit flip probability in [0, 0.5] */
  std::uint32_t periods{16};
  double order_threshold{0.5};
  std::uint32_t lock_periods{3};
  std::uint64_t seed{0x9E3779B97F4A7C15ULL};
  /* Optional explicit initial spin bits (bit 1 => spin +1), words_per_row
   * words; empty means seeded random. */
  std::vector<std::uint64_t> initial_state;
};

struct FloquetIsingResult {
  bool ok{false};
  std::string reason; /* "OK" or NODATA:<reason> */
  std::vector<double> order_history;         /* m_t = N^-1 sum s_i(t) */
  std::vector<double> parity_overlap_history; /* frac bits equal to t-2 */
  double parity_fidelity{0.0}; /* mean period-2 overlap over the second half */
  double alternation_fraction{0.0}; /* mean bit-flip fraction between steps */
  bool lock_lost{false};
  std::uint32_t lock_loss_step{0};
  bool period2_detected{false};
  std::uint64_t state_checksum{0};
};

/* Ring adjacency, zero field, coupling J, per-bit flip error. */
FloquetIsingConfig floquet_ising_ring_config(std::uint32_t num_spins,
                                            double coupling, double flip_error,
                                            std::uint64_t seed);

/* Runs the bit-packed driven map and the Omega/2 rigidity + lock-loss
 * watchdog.  Typed failures: invalid-config, adjacency-size-mismatch,
 * field-size-mismatch, nonfinite-parameter, invalid-flip-error,
 * zero-spins, zero-periods. */
FloquetIsingResult floquet_ising_watchdog(const FloquetIsingConfig& cfg);

/* Analytic matched control: E[max(K, N-K)] / N for K ~ Binomial(N, 1-eps),
 * i.e. the expected fraction of bits correct after a majority vote of N
 * independent toggle bits each correct with probability 1-eps. */
double toggle_majority_fidelity(std::uint32_t num_bits,
                               double flip_error) noexcept;

struct FloquetNoisePoint {
  double flip_error{0.0};
  double watchdog_fidelity{0.0};
  double control_fidelity{0.0};
  double delta{0.0}; /* watchdog - control */
};

struct FloquetNoiseSweep {
  bool ok{false};
  std::string reason;
  std::vector<FloquetNoisePoint> points;
  double mean_delta{0.0};
  /* Measured, not asserted: true iff mean_delta > 0.  The plan kill line
   * retires the watchdog when this is false. */
  bool watchdog_beats_control{false};
};

FloquetNoiseSweep floquet_noise_sweep(const std::vector<double>& flip_errors,
                                     std::uint32_t num_spins,
                                     std::uint64_t seed,
                                     std::uint32_t periods = 24);

/* ---------------------------------------------------------------------------
 * HI: Hilbert interference branch score (§3.4)
 * ------------------------------------------------------------------------- */
struct HilbertInterferenceResult {
  bool ok{false};
  std::string reason; /* "OK" or NODATA:<reason> */
  std::vector<double> coherent_score; /* Re(z_k conj(Z)) */
  std::vector<double> mixture_score;  /* w_k |z_k|^2 */
  double coherent_total{0.0};     /* |Z|^2 with Z = sum_k sqrt(w_k) z_k */
  double mixture_total{0.0};      /* sum_k w_k |z_k|^2 */
  double interference_excess{0.0}; /* coherent_total - mixture_total */
  bool used_avx2{false};
};

/* Typed failures: size-mismatch, empty-branches, negative-weight,
 * nonfinite-input. */
HilbertInterferenceResult hilbert_interference_scores(
    const std::vector<double>& re, const std::vector<double>& im,
    const std::vector<double>& weights, bool use_avx2 = true);

bool hilbert_avx2_available() noexcept;
std::uint64_t hilbert_avx2_calls() noexcept;
std::uint64_t hilbert_scalar_calls() noexcept;
void hilbert_reset_dispatch_counters() noexcept;

} // namespace cyber::frontier
