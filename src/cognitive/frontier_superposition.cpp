/* Classical amplitude-interference hypothesis selection.
 * See cyber/frontier_superposition.hpp for the model and the disclaimers.
 * Deterministic classical CPU algorithm; no physical quantum claim.
 *
 * ADR-0004: the O(k^2) weight loop has an AVX2+FMA path (per-function target
 * attribute, CPUID-gated) and an independent scalar oracle.  The scalar oracle
 * evaluates cos(phi_j + theta_jm) directly in double; the AVX2 path evaluates
 * the angle-addition expansion with precomputed cos/sin of phi and theta. */

#include "cyber/frontier_superposition.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <limits>
#include <string>
#include <string_view>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#define CYBER_SUP_X86 1
#if defined(__GNUC__) || defined(__clang__)
#define CYBER_SUP_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_SUP_AVX2
#endif
#else
#define CYBER_SUP_X86 0
#define CYBER_SUP_AVX2
#endif

namespace cyber::frontier {
namespace {

constexpr uint32_t kStride = kMaxSuperpositionK; // rows padded to a multiple of 4
constexpr double   kTwoPi  = 2.0 * kSuperpositionPi;

inline bool finite(double x) noexcept {
    return std::isfinite(x);
}

inline double clamp01(double x) noexcept {
    return x < 0.0 ? 0.0 : (x > 1.0 ? 1.0 : x);
}

inline uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9e3779b97f4a7c15ull;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}

inline uint64_t rotl64(uint64_t x, unsigned r) noexcept {
    return (x << r) | (x >> (64u - r));
}

/* Deterministic id-derived coupling phase (coupling_mode == 1). */
inline double id_coupling_phase(uint64_t id_j, uint64_t id_m) noexcept {
    if (id_j == id_m) return 0.0;
    const uint64_t h = splitmix64(id_j ^ rotl64(id_m, 32));
    return kTwoPi * static_cast<double>(h >> 11) * 0x1p-53;
}

struct Prepared {
    double   r[kMaxSuperpositionK]{};
    double   phase[kMaxSuperpositionK]{};
    double   cos_phase[kMaxSuperpositionK]{};
    double   sin_phase[kMaxSuperpositionK]{};
    double   theta[kMaxSuperpositionK * kMaxSuperpositionK]{};     // stride kStride
    double   cos_theta[kMaxSuperpositionK * kMaxSuperpositionK]{}; // stride kStride
    double   sin_theta[kMaxSuperpositionK * kMaxSuperpositionK]{}; // stride kStride
    uint32_t k{0};
};

int32_t prepare(const Hypothesis* hyps, uint32_t k, const double* coupling_phase,
                const SuperpositionConfig& cfg, Prepared& p) noexcept {
    if (hyps == nullptr) return -1;
    if (k < 1 || k > kMaxSuperpositionK) return -2;
    if (cfg.coupling_mode > 1) return -3;
    if (!finite(cfg.phase_gain) || !finite(cfg.energy_tilt) || !finite(cfg.decoherence)) {
        return -4;
    }
    p.k = k;

    for (uint32_t j = 0; j < k; ++j) {
        const Hypothesis& h = hyps[j];
        if (!finite(h.amplitude) || h.amplitude < 0.0 || !finite(h.phase) ||
            !finite(h.energy) || !finite(h.groundedness)) {
            return -4;
        }
        const double tilt = std::exp(-cfg.energy_tilt * h.energy);
        const double r    = h.amplitude * tilt;
        const double phi  = cfg.phase_gain * h.phase +
                           (1.0 - clamp01(h.groundedness)) * (kSuperpositionPi / 4.0);
        if (!finite(r) || !finite(phi)) return -4;
        p.r[j]         = r;
        p.phase[j]     = phi;
        p.cos_phase[j] = std::cos(phi);
        p.sin_phase[j] = std::sin(phi);
    }

    for (uint32_t j = 0; j < k; ++j) {
        for (uint32_t m = 0; m < k; ++m) {
            const double th = cfg.coupling_mode == 1
                                  ? id_coupling_phase(hyps[j].id, hyps[m].id)
                                  : (coupling_phase != nullptr
                                         ? coupling_phase[static_cast<size_t>(j) * k + m]
                                         : 0.0);
            if (!finite(th)) return -4;
            const size_t idx = static_cast<size_t>(j) * kStride + m;
            p.theta[idx]     = th;
            p.cos_theta[idx] = std::cos(th);
            p.sin_theta[idx] = std::sin(th);
        }
    }
    return 0;
}

/* Independent scalar oracle: evaluate the angle directly, no expansion. */
void core_scalar(const Prepared& p, double* out_weights) noexcept {
    const uint32_t k = p.k;
    for (uint32_t m = 0; m < k; ++m) {
        double re = 0.0;
        double im = 0.0;
        for (uint32_t j = 0; j < k; ++j) {
            const double ang = p.phase[j] + p.theta[static_cast<size_t>(j) * kStride + m];
            re += p.r[j] * std::cos(ang);
            im += p.r[j] * std::sin(ang);
        }
        out_weights[m] = re * re + im * im;
    }
}

int32_t run(const Hypothesis* hyps, uint32_t k, const double* coupling_phase,
            const SuperpositionConfig& cfg, SuperpositionResult* out,
            bool allow_avx2) noexcept {
    if (out == nullptr) return -1;
    *out = SuperpositionResult{};

    Prepared p{};
    const int32_t rc = prepare(hyps, k, coupling_phase, cfg, p);
    if (rc != 0) return rc;

    const uint32_t kk = p.k;
    const double   d  = clamp01(cfg.decoherence);
    const bool coherent = cfg.use_interference && d < 1.0;

    double coherent_w[kMaxSuperpositionK]{};
    if (coherent) {
        if (allow_avx2 && superposition_avx2_available()) {
            collapse_superposition_core_avx2(p.r, p.cos_phase, p.sin_phase, p.cos_theta,
                                             p.sin_theta, kk, kStride, coherent_w);
        } else {
            core_scalar(p, coherent_w);
        }
    }

    double weights[kMaxSuperpositionK]{};
    for (uint32_t m = 0; m < kk; ++m) {
        const double incoherent = p.r[m] * p.r[m];
        const double w = coherent ? (1.0 - d) * coherent_w[m] + d * incoherent : incoherent;
        if (!finite(w) || w < 0.0) return -4;
        weights[m] = w;
    }

    double total = 0.0;
    for (uint32_t m = 0; m < kk; ++m) total += weights[m];

    /* Below the epsilon floor the total is numerical residue (e.g. exact phase
     * cancellation): keep every mass at zero instead of amplifying noise. */
    double mass[kMaxSuperpositionK]{};
    if (total > kSuperpositionEps && finite(total)) {
        for (uint32_t m = 0; m < kk; ++m) mass[m] = weights[m] / total;
    }

    double entropy = 0.0;
    uint32_t effective_k = 0;
    for (uint32_t m = 0; m < kk; ++m) {
        if (mass[m] > 0.0) {
            entropy -= mass[m] * std::log(mass[m]);
            ++effective_k;
        }
    }

    double sum_re = 0.0;
    double sum_im = 0.0;
    double norm_sq = kSuperpositionEps;
    for (uint32_t j = 0; j < kk; ++j) {
        sum_re += p.r[j] * p.cos_phase[j];
        sum_im += p.r[j] * p.sin_phase[j];
        norm_sq += p.r[j] * p.r[j];
    }
    const double coherence = (sum_re * sum_re + sum_im * sum_im) / norm_sq;
    if (!finite(coherence) || !finite(entropy)) return -4;

    uint32_t selected = 0;
    for (uint32_t m = 1; m < kk; ++m) {
        if (mass[m] > mass[selected]) selected = m; // strict: lowest index on ties
    }

    out->finite          = true;
    out->selected_index  = selected;
    out->phase_coherence = coherence;
    out->entropy         = entropy;
    out->effective_k     = effective_k;
    for (uint32_t m = 0; m < kk; ++m) {
        out->collapse_mass[m] = mass[m];
        out->raw_weights[m]   = weights[m];
    }
    return 0;
}

} // namespace

const char* superposition_execution_class() noexcept {
    return "CLASSICAL-ANALOG:amplitude-interference";
}

bool superposition_avx2_available() noexcept {
#if CYBER_SUP_X86 && (defined(__GNUC__) || defined(__clang__))
    return __builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma");
#else
    return false;
#endif
}

#if CYBER_SUP_X86
CYBER_SUP_AVX2 void collapse_superposition_core_avx2(
    const double* r, const double* cos_phase, const double* sin_phase,
    const double* cos_theta, const double* sin_theta, uint32_t k, uint32_t stride,
    double* out_weights) noexcept {
    for (uint32_t m0 = 0; m0 < k; m0 += 4) {
        __m256d acc_re = _mm256_setzero_pd();
        __m256d acc_im = _mm256_setzero_pd();
        for (uint32_t j = 0; j < k; ++j) {
            const size_t row = static_cast<size_t>(j) * stride + m0;
            const __m256d cj = _mm256_set1_pd(cos_phase[j]);
            const __m256d sj = _mm256_set1_pd(sin_phase[j]);
            const __m256d rj = _mm256_set1_pd(r[j]);
            const __m256d ct = _mm256_loadu_pd(cos_theta + row);
            const __m256d st = _mm256_loadu_pd(sin_theta + row);
            const __m256d rc = _mm256_mul_pd(rj, cj);
            const __m256d rs = _mm256_mul_pd(rj, sj);
            /* real += r*(cos(phi)*cos(theta) - sin(phi)*sin(theta))
             * imag += r*(sin(phi)*cos(theta) + cos(phi)*sin(theta))      */
            acc_re = _mm256_fmadd_pd(rc, ct, acc_re);
            acc_re = _mm256_fnmadd_pd(rs, st, acc_re);
            acc_im = _mm256_fmadd_pd(rs, ct, acc_im);
            acc_im = _mm256_fmadd_pd(rc, st, acc_im);
        }
        const __m256d w = _mm256_fmadd_pd(acc_re, acc_re, _mm256_mul_pd(acc_im, acc_im));
        alignas(32) double buf[4];
        _mm256_store_pd(buf, w);
        const uint32_t remain = (k - m0) < 4 ? (k - m0) : 4;
        for (uint32_t t = 0; t < remain; ++t) out_weights[m0 + t] = buf[t];
    }
}
#else
void collapse_superposition_core_avx2(const double* r, const double* cos_phase,
                                      const double* sin_phase, const double* cos_theta,
                                      const double* sin_theta, uint32_t k, uint32_t stride,
                                      double* out_weights) noexcept {
    /* No vector ISA: same angle-addition expression, scalar evaluation. */
    for (uint32_t m = 0; m < k; ++m) {
        double re = 0.0;
        double im = 0.0;
        for (uint32_t j = 0; j < k; ++j) {
            const size_t row = static_cast<size_t>(j) * stride + m;
            const double ct = cos_theta[row];
            const double st = sin_theta[row];
            re += r[j] * (cos_phase[j] * ct - sin_phase[j] * st);
            im += r[j] * (sin_phase[j] * ct + cos_phase[j] * st);
        }
        out_weights[m] = re * re + im * im;
    }
}
#endif

int32_t collapse_superposition(const Hypothesis* hyps, uint32_t k,
                               const double* coupling_phase,
                               const SuperpositionConfig& cfg,
                               SuperpositionResult* out) noexcept {
    return run(hyps, k, coupling_phase, cfg, out, /*allow_avx2=*/true);
}

int32_t collapse_superposition_scalar(const Hypothesis* hyps, uint32_t k,
                                      const double* coupling_phase,
                                      const SuperpositionConfig& cfg,
                                      SuperpositionResult* out) noexcept {
    return run(hyps, k, coupling_phase, cfg, out, /*allow_avx2=*/false);
}

/* ============================================================================
 * Deterministic probe / canary
 * ========================================================================== */

namespace {

std::string fmt_double(double v) {
    if (!std::isfinite(v)) return "0";
    char buf[48];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

} // namespace

SuperpositionCanaryResult superposition_canary() {
    SuperpositionCanaryResult out;

    /* Matched pair:
     *   H0: amplitude 1.0, phase 0
     *   H1: amplitude 0.9, phase pi; theta_11 = pi flips H1 into alignment
     * under the coherent treatment, while naive amplitudes favour H0. */
    Hypothesis treatment_h[2] = {
        Hypothesis{1, 1.0, 0.0, 0.0, 1.0},
        Hypothesis{2, 0.9, kSuperpositionPi, 0.0, 1.0},
    };
    const double coupling[4] = {0.0, 0.0, 0.0, kSuperpositionPi};

    SuperpositionConfig cfg;
    cfg.k = 2;
    cfg.use_interference = true;

    SuperpositionResult treatment{};
    const int32_t rc = collapse_superposition(treatment_h, 2, coupling, cfg, &treatment);
    if (rc != 0) {
        out.status = rc == -4 ? "NODATA:non-finite-input" : "FAIL:treatment-kernel-error";
        return out;
    }

    /* Zero-phase matched control: phases and coupling zeroed; with identical
     * amplitudes-rank tie-breaking the coherent selection collapses to H0. */
    Hypothesis control_h[2] = {
        Hypothesis{1, 1.0, 0.0, 0.0, 1.0},
        Hypothesis{2, 0.9, 0.0, 0.0, 1.0},
    };
    const double zero_coupling[4] = {0.0, 0.0, 0.0, 0.0};
    SuperpositionResult control{};
    const int32_t rc_ctrl =
        collapse_superposition(control_h, 2, zero_coupling, cfg, &control);
    if (rc_ctrl != 0) {
        out.status = rc_ctrl == -4 ? "NODATA:non-finite-control"
                                   : "FAIL:control-kernel-error";
        return out;
    }

    /* Determinism: repeated call on identical inputs. */
    SuperpositionResult again{};
    const int32_t rc_again = collapse_superposition(treatment_h, 2, coupling, cfg, &again);
    out.deterministic =
        rc_again == 0 && again.selected_index == treatment.selected_index &&
        again.effective_k == treatment.effective_k &&
        again.phase_coherence == treatment.phase_coherence &&
        again.entropy == treatment.entropy &&
        again.raw_weights[0] == treatment.raw_weights[0] &&
        again.raw_weights[1] == treatment.raw_weights[1];

    /* Non-finite fail-closed guard. */
    Hypothesis bad = treatment_h[0];
    bad.amplitude = std::numeric_limits<double>::quiet_NaN();
    SuperpositionResult rejected{};
    const int32_t rc_bad = collapse_superposition(&bad, 1, nullptr, cfg, &rejected);
    out.nonfinite_input_rejected = rc_bad < 0 && !rejected.finite;

    out.k = 2;
    out.treatment_selected = treatment.selected_index;
    out.zero_phase_control_selected = control.selected_index;
    out.treatment_weight[0] = treatment.raw_weights[0];
    out.treatment_weight[1] = treatment.raw_weights[1];
    out.control_weight[0] = control.raw_weights[0];
    out.control_weight[1] = control.raw_weights[1];
    out.treatment_phase_coherence = treatment.phase_coherence;
    out.matched_control_ok =
        treatment.selected_index != control.selected_index &&
        treatment.raw_weights[1] > treatment.raw_weights[0] &&
        control.raw_weights[0] >= control.raw_weights[1];

    /* Count any non-finite observed value in the recorded artifact. */
    for (uint32_t i = 0; i < 2; ++i) {
        if (!std::isfinite(out.treatment_weight[i])) ++out.nan_inf_count;
        if (!std::isfinite(out.control_weight[i])) ++out.nan_inf_count;
    }
    if (!std::isfinite(out.treatment_phase_coherence) ||
        !std::isfinite(treatment.entropy)) {
        ++out.nan_inf_count;
    }

    out.artifact_json =
        std::string("{\"module\":\"frontier_superposition\"") +
        ",\"execution_class\":\"" + superposition_execution_class() + "\"" +
        ",\"k\":" + std::to_string(out.k) +
        ",\"treatment_selected\":" + std::to_string(out.treatment_selected) +
        ",\"zero_phase_control_selected\":" +
        std::to_string(out.zero_phase_control_selected) +
        ",\"treatment_weight_0\":" + fmt_double(out.treatment_weight[0]) +
        ",\"treatment_weight_1\":" + fmt_double(out.treatment_weight[1]) +
        ",\"control_weight_0\":" + fmt_double(out.control_weight[0]) +
        ",\"control_weight_1\":" + fmt_double(out.control_weight[1]) +
        ",\"treatment_phase_coherence\":" +
        fmt_double(out.treatment_phase_coherence) +
        ",\"matched_control_ok\":" + (out.matched_control_ok ? "true" : "false") +
        ",\"nonfinite_input_rejected\":" +
        (out.nonfinite_input_rejected ? "true" : "false") +
        ",\"deterministic\":" + (out.deterministic ? "true" : "false") +
        ",\"nan_inf_count\":" + std::to_string(out.nan_inf_count) + "}";
    out.artifact_sha256 = cyber::core::sha256_hex(std::string_view(out.artifact_json));

    if (out.nan_inf_count != 0) {
        out.status = "FAIL:non-finite-output";
        return out;
    }
    if (!out.nonfinite_input_rejected) {
        out.status = "FAIL:nonfinite-input-not-rejected";
        return out;
    }
    if (!out.deterministic) {
        out.status = "FAIL:nondeterministic";
        return out;
    }
    if (!out.matched_control_ok) {
        out.status = "FAIL:matched-control-no-difference";
        return out;
    }
    out.ok = true;
    out.status = "PASS";
    return out;
}

} // namespace cyber::frontier
