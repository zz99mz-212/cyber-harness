#pragma once

/* ============================================================================
 * Plan 31 Wave 11 L11.3 (E02, CW_31_22): bit-transposed 32-slice Path-Integral
 * Monte Carlo (PIMC) / transverse-field quantum-tunnelling optimizer.
 *
 * Classical Suzuki-Trotter PIMC / simulated quantum annealing on CPU. This is
 * a classical Monte Carlo algorithm: no quantum hardware, no quantum state and
 * no quantum speedup is claimed (AGENTS.md section 7, Plan 31 E02 disclaimer).
 *
 * Layout invariant: bit tau of spins[i] is the Trotter slice value of variable
 * i (0 -> sigma = +1, 1 -> sigma = -1). All 32 slices of one spin live in one
 * uint32_t, so one __m256i holds 8 spins x 32 slices = 256 spin-slices. The
 * Trotter ring is periodic (tau + 32 == tau).
 *
 * Effective model (Plan 31 section E02):
 *   H_eff = (1/P) sum_tau E(sigma_{.,tau})
 *           - J_perp sum_i sum_tau sigma_{i,tau} sigma_{i,tau+1}
 *   J_perp = -(1/(2 beta)) ln tanh(beta * Gamma / P)
 *   p_bond = 1 - exp(-2 beta J_perp) = 1 - tanh(beta * Gamma / P)
 *
 * The sparse coupling is an incident list: for an undirected Ising graph every
 * edge must appear in both endpoints' rows. H_i(tau) = h_i + sum_j J_ij
 * sigma_j(tau), the classical energy of one slice is
 *   E(tau) = -sum_i h_i sigma_i - (1/2) sum_i sum_{j in nbr(i)} J_ij sigma_i sigma_j
 * so a single cluster flip has Delta E = 2 sigma_i H_i.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cyber::frontier {

/* 32 Trotter slices -> one uint32_t per spin; 8 spins per AVX2 register. */
inline constexpr uint32_t kPimcSlices  = 32;
inline constexpr uint32_t kPimcHalfRing = kPimcSlices / 2;
inline constexpr uint32_t kPimcLanes    = 8;

struct PimcModel {
    uint32_t              num_vars{0};
    std::vector<float>    h_field;  // linear bias h_i (size num_vars)
    std::vector<uint32_t> row_ptr;  // CSR row offsets (size num_vars + 1)
    std::vector<uint32_t> col_idx;  // neighbour index per coupling entry
    std::vector<float>    J_val;    // coupling value per entry (J_ij == J_ji)
};

struct PimcState {
    std::vector<uint32_t> spins;    // bit tau -> sigma_{i,tau} in {0,1} => {-1,+1}
    uint64_t              rng_state{0x9E3779B97F4A7C15ULL};
};

struct PimcParams {
    double   beta{1.0};
    double   gamma{0.0};            // transverse field Gamma(s)
    uint32_t num_slices{kPimcSlices}; // the bit-transposed path requires 32
};

/* ---------------------------------------------------------------------------
 * Deterministic splitmix64 (the only entropy source; same seed -> same run).
 * ------------------------------------------------------------------------- */
uint64_t splitmix64_next(uint64_t& state) noexcept;
double   splitmix64_unit(uint64_t& state) noexcept; // exact (0,1): (z>>11)/2^53

/* ---------------------------------------------------------------------------
 * Model / state construction.
 * ------------------------------------------------------------------------- */
bool pimc_model_valid(const PimcModel& model) noexcept;

/* Seeding is deterministic: randomize=false gives every slice +1; otherwise
 * one splitmix64 draw fills the 32 slices of each variable in index order. */
void pimc_seed_state(const PimcModel& model, PimcState& state, uint64_t seed,
                     bool randomize = true);

/* Explicit tau-major reference buffer: out[tau * num_vars + i] in {-1,+1}. */
void pimc_expand_tau_major(const PimcModel& model, const PimcState& state,
                          std::vector<int8_t>& tau_major);
void pimc_pack_tau_major(const PimcModel& model, const std::vector<int8_t>& tau_major,
                        PimcState& state);

/* ---------------------------------------------------------------------------
 * Local field / slice energy: AVX2 bit-transposed path and the independent
 * scalar explicit [tau][i] oracle.
 * ------------------------------------------------------------------------- */
/* Scalar oracle reads tau_major[tau*num_vars + i]. */
void   pimc_local_field_scalar(const PimcModel& model, const int8_t* tau_major,
                              uint32_t tau, float* out);
double pimc_slice_energy_scalar(const PimcModel& model, const int8_t* tau_major,
                               uint32_t tau) noexcept;

/* AVX2 path: 8 spins per __m256i, gather + FMA over the incident lists. */
void   pimc_local_field_avx2(const PimcModel& model, const PimcState& state,
                            uint32_t tau, float* out);
double pimc_slice_energy_avx2(const PimcModel& model, const PimcState& state,
                             uint32_t tau);

/* Mean classical energy (1/P) sum_tau E(tau). */
double pimc_mean_classical_energy_scalar(const PimcModel& model,
                                        const PimcState& state);
double pimc_mean_classical_energy_avx2(const PimcModel& model,
                                      const PimcState& state);

/* Full effective energy including the Trotter coupling term. */
double pimc_effective_energy(const PimcModel& model, const PimcState& state,
                             const PimcParams& params);

/* ---------------------------------------------------------------------------
 * Edwards-Anderson overlap q_EA = 1/(N P) sum_{i,tau} sigma_{i,tau} sigma_{i,tau+P/2}.
 * AVX2: _mm256_xor_si256 of the ring-rotated words + nibble-LUT popcount
 * (_mm256_shuffle_epi8); the scalar oracle uses __builtin_popcount.
 * ------------------------------------------------------------------------- */
double pimc_q_ea_scalar(const PimcModel& model, const PimcState& state) noexcept;
double pimc_q_ea_avx2(const PimcModel& model, const PimcState& state) noexcept;

/* ---------------------------------------------------------------------------
 * Transverse field / Fortuin-Kasteleyn bond probability.
 * ------------------------------------------------------------------------- */
double pimc_j_perp(double beta, double gamma, uint32_t num_slices = kPimcSlices) noexcept;
double pimc_bond_probability(double beta, double gamma,
                             uint32_t num_slices = kPimcSlices) noexcept;
double pimc_gamma_at(double gamma_start, double gamma_end, double s) noexcept;

/* Exact Metropolis acceptance for one worldline cluster flip with
 * scaled_delta_e = (beta/P) * Delta E:
 *   A = 1                    scaled_delta_e <= 0 (downhill: always accept)
 *     = exp(-scaled_delta_e) scaled_delta_e >  0 (uphill: Boltzmann)
 *     = 0                    non-finite (typed refusal, never a silent accept)
 * Always in [0, 1]; for dE > 0 the ratio A(dE)/A(-dE) = exp(-dE) is exactly
 * the detailed-balance ratio. */
double pimc_metropolis_acceptance(double scaled_delta_e) noexcept;

/* ---------------------------------------------------------------------------
 * Worldline Swendsen-Wang sweep: FK bonds on the Trotter ring, connected
 * Trotter segments flipped jointly with exact Metropolis acceptance
 *   P_acc(C) = min(1, exp(-(beta/P) sum_{tau in C} Delta E_i(tau))).
 * Returns the number of accepted cluster flips.
 * ------------------------------------------------------------------------- */
uint64_t pimc_worldline_sweep_sw(const PimcModel& model, PimcState& state,
                                const PimcParams& params);
uint64_t pimc_worldline_sweep_sw_scalar(const PimcModel& model, PimcState& state,
                                       const PimcParams& params);

/* ---------------------------------------------------------------------------
 * Time-to-target driver (used by the tall-narrow barrier benchmark).
 * `state` is taken by value so the caller's RNG stream is not consumed.
 * ------------------------------------------------------------------------- */
struct PimcTimeToTarget {
    bool     reached{false};
    uint32_t sweeps{0};
    double   best_energy{0.0};
};

PimcTimeToTarget pimc_time_to_target(const PimcModel& model, PimcState state,
                                     const PimcParams& params, double target_energy,
                                     uint32_t max_sweeps, bool avx2 = true);

/* Honest capability probe: true only when this TU was compiled with AVX2. */
bool pimc_avx2_available() noexcept;

} // namespace cyber::frontier
