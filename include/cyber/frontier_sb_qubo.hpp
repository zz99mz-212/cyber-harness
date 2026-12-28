#pragma once

/* ============================================================================
 * Wave 4 Lane 4A (Q3, Plan 37 A8): Discrete, Heated, and Higher-Order
 * Simulated Bifurcation (dSB / HbSB / HoSB) classical CPU solver for
 * Ising / QUBO / 3-body hypergraph problems (N <= 512).
 *
 * Energy convention:
 *   E(s) = -0.5 * sum_{i,j} J_ij s_i s_j - sum_i h_i s_i
 *          - sum_{e=(i,j,k)} w_e s_i s_j s_k,    s_i in {-1, +1}
 *
 * 8 trajectories run simultaneously in packed __m256 AVX2 lanes (SoA layout)
 * with runtime CPUID dispatch and an identical scalar fallback.
 *
 *   - dSB:  discrete sign field f_i = sum_j J_ij sgn(x_j) + h_i,
 *           inelastic wall at |x_i| = 1.
 *   - HbSB: dSB + per-trajectory Nose-Hoover thermostat
 *             gamma_dot = ((1/N) sum_i y_i^2 - T_eff(t)) / tau_nh
 *             y_i <- y_i * exp(-gamma * dt)
 *   - HoSB: native 3-body hyperedge bundle gradient
 *             + sum_{e ni i} w_e * prod_{j in e \ {i}} sgn(x_j)
 *           with zero auxiliary QUBO variables.
 *
 * CLASSICAL CPU DISCLAIMER: deterministic classical dynamical-system
 * heuristic on CPU. No quantum state or quantum speedup is claimed.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier {

class FrontierArena;
struct ArenaEngineHooks;

inline constexpr std::uint32_t kSbMaxVars = 512u;
inline constexpr std::uint32_t kSbNumTrajectories = 8u;

enum class SbVariant : std::uint8_t {
  Discrete = 0,    /* dSB */
  Heated = 1,      /* HbSB (Nose-Hoover thermostat) */
  HigherOrder = 2, /* HoSB (native 3-body hyperedges, zero aux vars) */
};

/* Native 3-body hyperedge contribution: -weight * s_i * s_j * s_k. */
struct SbHyperEdge3 {
  std::uint32_t i{0};
  std::uint32_t j{0};
  std::uint32_t k{0};
  float weight{0.0f};
};

/* Ising / 3-body problem. Dense symmetric row-major J (n x n) with zero
 * diagonal, optional linear field h (size n), optional 3-body hyperedges. */
struct SbProblem {
  std::uint32_t n{0};
  std::vector<float> J;              /* size n * n, symmetric, J_ii = 0 */
  std::vector<float> h;              /* size n (optional; empty => zeros) */
  std::vector<SbHyperEdge3> hyper3;  /* optional 3-body terms */
};

struct SbConfig {
  SbVariant variant{SbVariant::Discrete};
  std::uint32_t steps{600u};
  float dt{0.5f};
  float a0{1.0f};
  float c0{0.0f};          /* <= 0 => auto: 0.5 / (sigma * sqrt(N)) */
  float temp_init{0.5f};   /* HbSB initial effective temperature */
  float temp_final{0.02f}; /* HbSB final effective temperature */
  float nh_tau{2.0f};      /* Nose-Hoover relaxation time */
  std::uint64_t seed{0x5B17C0FFEEULL};
  bool use_avx2{true};
};

struct SbResult {
  std::vector<std::int8_t> best_spins; /* size n, entries in {-1, +1} */
  double best_energy{0.0};
  std::uint32_t best_trajectory{0};
  double traj_energies[kSbNumTrajectories]{};
  float final_x_checksum{0.0f};        /* parity check across AVX2/scalar */
  float final_gamma[kSbNumTrajectories]{};
  std::uint32_t steps_run{0};
  bool used_avx2{false};
  bool ok{false};
  std::string reason; /* "OK" | "NODATA:<reason>" */
};

/* Runtime AVX2+FMA attestation and dispatch counters. */
bool sb_avx2_available() noexcept;
std::uint64_t sb_avx2_calls() noexcept;
std::uint64_t sb_scalar_calls() noexcept;
void sb_reset_counters() noexcept;

/* Exact energy in double precision:
 *   E(s) = -0.5 * sum J_ij s_i s_j - sum h_i s_i - sum w_e s_i s_j s_k. */
double sb_ising_energy(const SbProblem& problem,
                       const std::int8_t* spins) noexcept;
double sb_ising_energy(const SbProblem& problem,
                       const std::vector<std::int8_t>& spins) noexcept;

/* Solve with 8-trajectory packed dSB / HbSB / HoSB. */
SbResult sb_solve(const SbProblem& problem, const SbConfig& cfg = {});

/* Matched classical control: random-start greedy single-spin-flip descent. */
SbResult sb_greedy_descent(const SbProblem& problem,
                           std::uint64_t seed,
                           std::uint32_t restarts = 8u);

/* FrontierArena registration (implemented in src/cognitive/frontier_arena.cpp). */
ArenaEngineHooks make_sb_qubo_arena_hooks();
bool register_sb_qubo_arena_engine(FrontierArena& arena);

} /* namespace cyber::frontier */
