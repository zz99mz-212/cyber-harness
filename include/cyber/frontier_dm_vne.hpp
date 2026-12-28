#pragma once

/* ============================================================================
 * Wave 4 Lane 4A: Quantum-Inspired & Kinetic Classical CPU Kernels
 *
 *   1. DM-VNE (Q1, arXiv:2602.02117): low-rank (m <= 32, d <= 256) Hermitian
 *      Gram-dual density-matrix belief state, von Neumann entropy via cyclic
 *      complex Jacobi eigensolver in double, Bures fidelity/distance in the
 *      joint <= 2m subspace, regularized Umegaki KL with support-disjoint
 *      contradiction detection, and coherent interference witness.
 *   2. Declarations for Wave 4A upgrades implemented in:
 *        - src/cognitive/frontier_ctqw.cpp   (ctqw_cesaro_average)
 *        - src/cognitive/frontier_plasma.cpp (landau_phase_mix_step)
 *      (Declared here to avoid editing unowned headers; integrators may hoist
 *      them into frontier_ctqw.hpp / frontier_plasma.hpp as desired.)
 *
 * CLASSICAL CPU DISCLAIMER: all algorithms in this header are deterministic
 * classical linear algebra / numerical PDE methods on CPU. No physical quantum
 * state, no quantum speedup, and no physical plasma simulation is claimed.
 * ========================================================================== */

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "cyber/frontier_ctqw.hpp"

namespace cyber::frontier {

/* ========================================================================== */
/* 1. DM-VNE: Low-rank Gram-dual density-matrix belief state (Q1)             */
/* ========================================================================== */

inline constexpr std::uint32_t kDmVneMaxRank = 32u;
inline constexpr std::uint32_t kDmVneMaxDim = 256u;
inline constexpr double kDmVneTraceTol = 1e-12;
inline constexpr double kDmVneDefaultEps = 1e-4;

/* Low-rank ensemble representing rho = sum_{i=0}^{m-1} w_i |psi_i><psi_i|
 * in split SoA real/imaginary layout (m <= 32, d <= 256). */
struct DensityBeliefState {
  std::uint32_t rank{0};
  std::uint32_t dim{0};
  std::vector<double> psi_re;  /* size rank * dim, row-major */
  std::vector<double> psi_im;  /* size rank * dim, row-major */
  std::vector<double> weights; /* size rank, non-negative */
  std::vector<double> phases;  /* optional, size rank (radians); empty => 0 */
};

struct DmVneOptions {
  bool use_avx2{true};
  bool normalize_vectors{true};
  bool normalize_weights{true};
};

/* Hermitian m x m Gram dual: G_ij = sqrt(w_i w_j) <psi_i | psi_j>. */
struct GramDualMatrix {
  std::uint32_t m{0};
  std::vector<double> re; /* size m * m, row-major */
  std::vector<double> im; /* size m * m, row-major */
  double trace{0.0};
  bool valid{false};
  bool used_avx2{false};
  std::string reason; /* "OK" | "NODATA:<reason>" */
};

struct DmVneEntropyResult {
  double entropy{0.0};         /* S(rho) = -Tr(G ln G) in nats */
  double shannon_entropy{0.0}; /* H(w)   = -sum w_i ln w_i in nats */
  double trace{0.0};
  double trace_error{0.0};     /* |Tr(G) - 1| */
  double min_eigenvalue{0.0};
  std::uint32_t rank_effective{0};
  bool ok{false};
  bool used_avx2{false};
  std::string reason; /* "OK" | "NODATA:<reason>" */
};

struct BuresResult {
  double fidelity{0.0}; /* F(a,b) = (Tr sqrt(sqrt(rho) sigma sqrt(rho)))^2 */
  double distance{0.0}; /* D_B(a,b) = sqrt(max(0, 2 * (1 - sqrt(F)))) */
  std::uint32_t subspace_dim{0};
  bool ok{false};
  bool used_avx2{false};
  std::string reason; /* "OK" | "NODATA:<reason>" */
};

struct UmegakiKlResult {
  double kl{0.0};               /* D(rho || sigma_eps) in nats */
  double eps{kDmVneDefaultEps};
  bool support_disjoint{false}; /* exact contradiction detector */
  double disjoint_mass{0.0};    /* Tr(rho * P_{ker(sigma)}) */
  std::uint32_t subspace_dim{0};
  bool ok{false};
  bool used_avx2{false};
  std::string reason; /* "OK" | "NODATA:<reason>" */
};

struct InterferenceWitnessResult {
  double coherent_norm_sq{0.0};   /* ||sum sqrt(w_i) e^{i phi_i} psi_i||^2 */
  double incoherent_norm_sq{0.0}; /* sum w_i ||psi_i||^2 */
  double delta_int{0.0};          /* coherent_norm_sq - incoherent_norm_sq */
  bool ok{false};
  bool used_avx2{false};
  std::string reason; /* "OK" | "NODATA:<reason>" */
};

/* Runtime AVX2+FMA attestation and dispatch counters. */
bool dm_vne_avx2_available() noexcept;
std::uint64_t dm_vne_avx2_calls() noexcept;
std::uint64_t dm_vne_scalar_calls() noexcept;
void dm_vne_reset_counters() noexcept;

/* Build Hermitian Gram dual matrix G_ij = sqrt(w_i w_j) <psi_i | psi_j>. */
GramDualMatrix build_gram_dual(const DensityBeliefState& state,
                               const DmVneOptions& options = {});

/* Von Neumann entropy S(rho) = -Tr(G ln G) via cyclic complex Jacobi in double. */
DmVneEntropyResult von_neumann_entropy(const DensityBeliefState& state,
                                       const DmVneOptions& options = {});

/* Uhlmann-Bures fidelity & distance in the joint <= 2m subspace. */
BuresResult bures_fidelity(const DensityBeliefState& a,
                           const DensityBeliefState& b,
                           const DmVneOptions& options = {});
double bures_distance(const DensityBeliefState& a,
                      const DensityBeliefState& b,
                      const DmVneOptions& options = {});

/* Regularized Umegaki relative entropy D(rho || (1-eps)*sigma + eps*I/d).
 * Sets support_disjoint = true when rho has non-negligible mass in ker(sigma). */
UmegakiKlResult regularized_umegaki_kl(const DensityBeliefState& rho,
                                       const DensityBeliefState& sigma,
                                       double eps = kDmVneDefaultEps,
                                       const DmVneOptions& options = {});

/* Coherent interference witness:
 * Delta_int = ||sum sqrt(w_i) e^{i phi_i} psi_i||^2 - sum w_i ||psi_i||^2. */
InterferenceWitnessResult coherent_interference_witness(
    const DensityBeliefState& state,
    const DmVneOptions& options = {});

/* ========================================================================== */
/* 2. Multi-Time Cesaro Magnetic CTQW (Q2, implemented in frontier_ctqw.cpp)  */
/* ========================================================================== */

inline constexpr std::uint32_t kCtqwCesaroSamples = 4u;
inline constexpr double kCtqwGoldenRatioConj =
    0.618033988749894848204586834365638118;

struct CtqwCesaroResult {
  std::vector<double> prob;        /* p_bar(v) = (1/M) sum_m |psi_v(t_m)|^2 */
  std::vector<double> times;       /* M Golden-ratio-spaced sample times */
  std::vector<double> norm_errors; /* | ||psi(t_m)||_2 - 1 | per sample */
  double max_norm_error{0.0};
  std::uint32_t samples{0};        /* M = 4 when ok */
  std::uint32_t k_used{0};         /* shared Chebyshev expansion order */
  std::uint64_t spmv_steps{0};     /* equals k_used (single shared T_k basis) */
  bool avx2_path{false};
  bool ok{false};                  /* true iff all M norm errors < 1e-9 */
  std::string reason;              /* "OK" | "NODATA:<reason>" */
};

/* Computes p_bar(v) = (1/M) sum_{m=0}^{M-1} |psi_v(t_m)|^2 over M=4
 * Golden-ratio-spaced times in (0, times_span] from the SAME Chebyshev basis
 * vectors T_k(H_tilde)|psi_0>, avoiding 4x redundant SpMVs. */
CtqwCesaroResult ctqw_cesaro_average(const MagneticCsr& graph,
                                     std::uint32_t seed,
                                     double times_span,
                                     const CtqwOptions& options = {});
CtqwCesaroResult ctqw_cesaro_average(const MagneticCsr& graph,
                                     std::uint32_t seed,
                                     double times_span,
                                     bool use_avx2);

/* ========================================================================== */
/* 3. Collisional Lenard-Bernstein Landau (z,v) (K2, in frontier_plasma.cpp)  */
/* ========================================================================== */

inline constexpr std::uint32_t kLandauVelocityBins = 32u;
inline constexpr double kLandauDefaultRecurrenceThreshold = 0.15;

struct LandauPhaseMixConfig {
  double k{1.0};                     /* spatial wavenumber */
  double dt{0.25};                   /* time step */
  double nu{0.0};                    /* collision frequency (>= 0) */
  double v_th{1.0};                  /* thermal velocity scale (> 0) */
  double v_max{4.0};                 /* velocity cutoff (> 0) */
  std::uint32_t steps{64u};          /* primary evolution steps */
  double recurrence_threshold{kLandauDefaultRecurrenceThreshold};
  std::uint32_t horizon_factor{2u};  /* mandatory >= 2x recurrence check */
  bool use_avx2{true};
};

struct LandauPhaseMixResult {
  std::array<double, kLandauVelocityBins> g_re{}; /* distribution at t = steps*dt */
  std::array<double, kLandauVelocityBins> g_im{};
  std::array<double, kLandauVelocityBins> v_grid{};
  double dv{0.0};
  double rho0_abs{0.0};
  double rho_final_abs{0.0};
  double max_dist_from_rho0{0.0};   /* max_t ||rho(t) - rho(0)|| / |rho(0)| */
  double min_rho_ratio{1.0};        /* min_t |rho(t)| / |rho(0)| */
  double recurrence_rebound{0.0};   /* measured rebound across 2x horizon */
  double recurrence_time_est{0.0};  /* 2*pi / (k * dv) */
  std::uint32_t steps_checked{0};
  bool recurrence_detected{false};
  bool used_avx2{false};
  bool ok{false};
  std::string reason; /* "OK" | "NODATA:recurrence-time" | "NODATA:<reason>" */
};

/* Advances a single spatial Fourier mode k of the velocity distribution over
 * B=32 velocity bins using Fourier phase shear exp(-i k v dt) followed by
 * implicit collisional diffusion smoothing (Thomas tridiagonal solve), then
 * runs a mandatory 2x-horizon recurrence check. Returns
 * ok=false, reason="NODATA:recurrence-time" if ||rho(t) - rho(0)|| rebounds
 * by more than cfg.recurrence_threshold (default 0.15). */
LandauPhaseMixResult landau_phase_mix_step(
    const std::array<double, kLandauVelocityBins>& g0_re,
    const std::array<double, kLandauVelocityBins>& g0_im,
    const LandauPhaseMixConfig& cfg);

/* Convenience overload initializing g0 as a Maxwellian perturbation of amplitude rho0. */
LandauPhaseMixResult landau_phase_mix_step(double rho0,
                                           const LandauPhaseMixConfig& cfg);

} /* namespace cyber::frontier */
