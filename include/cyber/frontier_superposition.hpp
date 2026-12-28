#pragma once

/* ============================================================================
 * Classical amplitude-interference hypothesis selection.
 *
 * Companion kernel to frontier_ctqw (graph walks), frontier_dm_vne (density
 * matrix) and frontier_pimc (path integral).  A hypothesis set is represented
 * by real non-negative amplitudes and phases; a coupling-phase matrix rotates
 * each alternative into the reference frame of a candidate outcome, and the
 * outcomes are ranked by the squared magnitude of the summed phasor.
 *
 * For target outcome m:
 *
 *   r_j     = amplitude_j * exp(-energy_tilt * energy_j)
 *   phi_j   = phase_gain * phase_j + (1 - clamp(groundedness_j,0,1)) * pi/4
 *   w_m     = | sum_j r_j * exp(i * (phi_j + theta_jm)) |^2
 *
 * theta_jm is the coupling phase of hypothesis j seen by outcome m.  With
 * coupling_mode == 0 the caller supplies the k x k row-major matrix
 * (theta_jk, row j, column m); a null pointer means zero coupling.  With
 * coupling_mode == 1 the matrix is derived deterministically from the
 * hypothesis ids:
 *
 *   theta_jj = 0
 *   theta_jm = 2*pi * (mix64(id_j XOR rotl64(id_m, 32)) >> 11) * 2^-53   (j != m)
 *
 * where mix64 is the SplitMix64 finalizer
 *   x += 0x9e3779b97f4a7c15; x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9;
 *   x = (x ^ (x >> 27)) * 0x94d049bb133111eb; x ^= x >> 31;
 *
 * Decoherence and the incoherent control:
 *   d = clamp(decoherence, 0, 1)
 *   if (!use_interference || d >= 1)  w_m = r_m^2
 *   else                             w_m = (1-d) * w_m^coherent + d * r_m^2
 *
 * Derived diagnostics (all in double):
 *   collapse_mass[m]  = w_m / sum_j w_j                (all zero if sum <= eps)
 *   selected_index    = argmax collapse_mass, lowest index on ties
 *   phase_coherence   = |sum_j r_j e^{i phi_j}|^2 / (sum_j r_j^2 + eps)
 *   entropy           = -sum_m p_m ln p_m             (natural log, p = mass)
 *   effective_k       = number of outcomes with non-zero collapse mass
 *
 * CLASSICAL-ANALOG DISCLAIMER: this is a deterministic classical CPU kernel
 * over real amplitudes and phases.  It is not a physical quantum state and no
 * quantum speedup is claimed; "superposition" names the classical phasor sum.
 *
 * ADR-0004 runtime dispatch: the O(k^2) weight loop has a per-function
 * __attribute__((target("avx2,fma"))) AVX2 path gated on a CPUID check and an
 * independent scalar oracle.  Both paths must agree within 1e-12.
 * ========================================================================== */

#include <cstdint>
#include <string>

namespace cyber::frontier {

inline constexpr uint32_t kMaxSuperpositionK = 16;
inline constexpr double   kSuperpositionEps = 1.0e-12;
inline constexpr double   kSuperpositionPi  = 3.14159265358979323846;

static_assert(kMaxSuperpositionK % 4 == 0, "AVX2 core blocks targets by 4 doubles");

/* One alternative.  amplitude >= 0; phase in radians; energy and groundedness
 * are deterministic features (groundedness is clamped to [0,1]). */
struct Hypothesis {
    uint64_t id;
    double   amplitude;
    double   phase;
    double   energy;
    double   groundedness;
};

struct SuperpositionConfig {
    uint32_t k               = 8;    /* advisory default; the `k` argument wins */
    bool     use_interference = true;
    double   phase_gain      = 1.0;
    double   energy_tilt     = 0.0;
    double   decoherence     = 0.0;  /* clamped to [0,1]; >= 1 is incoherent */
    uint32_t coupling_mode   = 0;    /* 0 = supplied matrix, 1 = id-derived */
};

struct SuperpositionResult {
    bool     finite{false};
    uint32_t selected_index{0};
    double   collapse_mass[kMaxSuperpositionK]{};
    double   raw_weights[kMaxSuperpositionK]{};
    double   phase_coherence{0.0};
    double   entropy{0.0};
    uint32_t effective_k{0};
};

/* Test/ops cut-wire descriptor.  The kernel does not consume it directly;
 * callers flip the corresponding configuration (or zero the inputs) instead. */
struct SuperpositionCutWire {
    bool disable_phases{false};
    bool zero_amplitudes{false};
};

/* execution_class tag for receipts: deterministic classical CPU algorithm. */
const char* superposition_execution_class() noexcept;

/* Runtime AVX2+FMA attestation for the O(k^2) weight loop. */
bool superposition_avx2_available() noexcept;

/* Select one hypothesis by classical amplitude interference.
 * Returns 0 on success, or a negative code (out is zeroed and finite=false):
 *   -1 null hyps/out
 *   -2 k outside [1, kMaxSuperpositionK]
 *   -3 unsupported coupling_mode
 *   -4 non-finite or invalid numeric input / intermediate */
int32_t collapse_superposition(const Hypothesis* hyps, uint32_t k,
                               const double* coupling_phase /* nullable */,
                               const SuperpositionConfig& cfg,
                               SuperpositionResult* out) noexcept;

/* Independent scalar oracle: identical contract, never executes AVX2 code. */
int32_t collapse_superposition_scalar(const Hypothesis* hyps, uint32_t k,
                                      const double* coupling_phase /* nullable */,
                                      const SuperpositionConfig& cfg,
                                      SuperpositionResult* out) noexcept;

/* O(k^2) interference weight core: out_weights[m] = |sum_j ...|^2.
 * Matrices are row-major with `stride` columns (stride >= k, zero padded).
 * cos_theta/sin_theta are precomputed by the caller; the AVX2 path evaluates
 * the angle-addition expansion, the scalar oracle evaluates the angle directly. */
void collapse_superposition_core_avx2(const double* r, const double* cos_phase,
                                      const double* sin_phase, const double* cos_theta,
                                      const double* sin_theta, uint32_t k, uint32_t stride,
                                      double* out_weights) noexcept;

/* Deterministic probe/canary for the classical superposition kernel.
 * Fixed two-hypothesis phase-cancellation fixture vs a zero-phase matched
 * control, plus a non-finite input guard and a repeated-run determinism check.
 * Returns a typed status ("PASS" | "FAIL:<reason>" | "NODATA:<reason>") and
 * the SHA-256 of the canonical observed artifact. */
struct SuperpositionCanaryResult {
    bool ok{false};
    std::string status;
    std::string artifact_json;
    std::string artifact_sha256;
    uint32_t k{0};
    uint32_t treatment_selected{0};
    uint32_t zero_phase_control_selected{0};
    double treatment_weight[2]{0.0, 0.0};
    double control_weight[2]{0.0, 0.0};
    double treatment_phase_coherence{0.0};
    bool matched_control_ok{false};
    bool nonfinite_input_rejected{false};
    bool deterministic{false};
    uint32_t nan_inf_count{0};
};

SuperpositionCanaryResult superposition_canary();

} // namespace cyber::frontier
