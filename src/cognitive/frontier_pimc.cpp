/* Plan 31 Wave 11 L11.3 (E02, CW_31_22): bit-transposed 32-slice PIMC.
 *
 * Classical CPU Suzuki-Trotter PIMC / SQA. No quantum hardware, no quantum
 * speedup claimed. The AVX2 path is always compiled on x86_64 via per-function
 * __attribute__((target("avx2,fma"))) (ADR-0004, no global -mavx2 required);
 * pimc_avx2_available() queries runtime CPUID and every "avx2" entry point
 * dispatches at runtime, falling back to the scalar oracle otherwise.
 */

#include "cyber/frontier_pimc.hpp"

#include <algorithm>
#include <cmath>
#include <limits>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_PIMC_X86_64 1
#endif

namespace cyber::frontier {
namespace {

constexpr uint32_t kSlices = kPimcSlices;

/* bit tau of a word is sigma in {0,1} -> return {-1,+1}. */
inline int sign_of_bit(uint32_t word, uint32_t tau) noexcept {
    return ((word >> tau) & 1u) ? -1 : 1;
}

/* bit tau of the result is bit (tau+1) mod 32 of w. */
inline uint32_t rotate_ring1(uint32_t w) noexcept {
    return (w >> 1u) | (w << 31u);
}

inline uint32_t rotate_ring16(uint32_t w) noexcept {
    return (w >> 16u) | (w << 16u);
}

inline uint32_t popcount32(uint32_t x) noexcept {
    return static_cast<uint32_t>(__builtin_popcount(x));
}

/* Ring coupling sum_i sum_tau sigma_{i,tau} sigma_{i,tau+1}. */
inline int64_t ring_coupling_sum(const PimcState& state) noexcept {
    int64_t sum = 0;
    for (uint32_t w : state.spins) {
        const uint32_t differ = w ^ rotate_ring1(w);
        sum += static_cast<int64_t>(kSlices) - 2 * static_cast<int64_t>(popcount32(differ));
    }
    return sum;
}

bool pimc_has_avx2_fma() noexcept {
#if defined(CYBER_PIMC_X86_64) && (defined(__GNUC__) || defined(__clang__))
    static const bool ok =
        (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
    return ok;
#else
    return false;
#endif
}

#if defined(CYBER_PIMC_X86_64)

__attribute__((always_inline, target("avx2,fma")))
inline __m256i load_si8(const int* p) noexcept {
    return _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p));
}

/* 8 spins x 32 slices: one __m256i is 256 spin-slices. Extract slice tau of
 * each of the 8 words and turn {0,1} into {+1,-1} with an AVX2 sign flip. */
__attribute__((always_inline, target("avx2,fma")))
inline __m256 pimc_spin_block(const uint32_t* words, uint32_t tau) noexcept {
    const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(words));
    const __m256i shift = _mm256_set1_epi32(static_cast<int>(tau));
    const __m256i bits = _mm256_and_si256(_mm256_srlv_epi32(v, shift), _mm256_set1_epi32(1));
    const __m256i sign = _mm256_slli_epi32(bits, 31);
    return _mm256_xor_ps(_mm256_set1_ps(1.0f), _mm256_castsi256_ps(sign));
}

/* H_i(tau) for 8 consecutive spins: h vector plus a gather+FMA over the
 * incident lists. sign_slice[j] is sigma_j(tau) as a float for every j. */
__attribute__((always_inline, target("avx2,fma")))
inline __m256 pimc_field_block(const PimcModel& model, const float* sign_slice,
                               uint32_t i0) noexcept {
    const uint32_t n = model.num_vars;
    alignas(32) float h8[8] = {};
    uint32_t max_deg = 0;
    for (uint32_t l = 0; l < 8; ++l) {
        const uint32_t i = i0 + l;
        if (i < n) {
            h8[l] = model.h_field[i];
            max_deg = std::max(max_deg, model.row_ptr[i + 1] - model.row_ptr[i]);
        }
    }
    __m256 acc = _mm256_load_ps(h8);
    for (uint32_t k = 0; k < max_deg; ++k) {
        alignas(32) int idx[8] = {};
        alignas(32) float jv[8] = {};
        for (uint32_t l = 0; l < 8; ++l) {
            const uint32_t i = i0 + l;
            if (i < n && k < model.row_ptr[i + 1] - model.row_ptr[i]) {
                const uint32_t e = model.row_ptr[i] + k;
                idx[l] = static_cast<int>(model.col_idx[e]);
                jv[l] = model.J_val[e];
            }
        }
        const __m256 sj = _mm256_i32gather_ps(sign_slice, load_si8(idx), 4);
        acc = _mm256_fmadd_ps(_mm256_load_ps(jv), sj, acc);
    }
    return acc;
}

__attribute__((always_inline, target("avx2,fma")))
inline float hsum256(__m256 v) noexcept {
    __m128 s = _mm_add_ps(_mm256_castps256_ps128(v), _mm256_extractf128_ps(v, 1));
    s = _mm_hadd_ps(s, s);
    s = _mm_hadd_ps(s, s);
    return _mm_cvtss_f32(s);
}

__attribute__((always_inline, target("avx2,fma")))
inline __m256i nibble_popcount_lut() noexcept {
    return _mm256_setr_epi8(0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
                           0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4);
}

__attribute__((noinline, target("avx2,fma")))
void pimc_local_field_avx2_impl(const PimcModel& model, const PimcState& state,
                                uint32_t tau, float* out) {
    const uint32_t n = model.num_vars;
    if (n == 0 || state.spins.size() != n) return;
    std::vector<float> sign_slice(n);
    for (uint32_t j = 0; j < n; ++j) {
        sign_slice[j] = static_cast<float>(sign_of_bit(state.spins[j], tau));
    }
    for (uint32_t i0 = 0; i0 < n; i0 += 8) {
        const __m256 f = pimc_field_block(model, sign_slice.data(), i0);
        alignas(32) float fv[8];
        _mm256_store_ps(fv, f);
        for (uint32_t l = 0; l < 8 && i0 + l < n; ++l) out[i0 + l] = fv[l];
    }
}

__attribute__((noinline, target("avx2,fma")))
double pimc_slice_energy_avx2_impl(const PimcModel& model, const PimcState& state,
                                   uint32_t tau) {
    const uint32_t n = model.num_vars;
    if (n == 0 || state.spins.size() != n) return 0.0;
    std::vector<float> sign_slice(n);
    for (uint32_t j = 0; j < n; ++j) {
        sign_slice[j] = static_cast<float>(sign_of_bit(state.spins[j], tau));
    }
    __m256 acc = _mm256_setzero_ps();
    for (uint32_t i0 = 0; i0 < n; i0 += 8) {
        alignas(32) uint32_t words[8] = {};
        alignas(32) float h8[8] = {};
        for (uint32_t l = 0; l < 8 && i0 + l < n; ++l) {
            words[l] = state.spins[i0 + l];
            h8[l] = model.h_field[i0 + l];
        }
        const __m256 s = pimc_spin_block(words, tau);
        const __m256 h = _mm256_load_ps(h8);
        const __m256 field = pimc_field_block(model, sign_slice.data(), i0);
        const __m256 prod = _mm256_add_ps(_mm256_mul_ps(s, field), _mm256_mul_ps(s, h));
        acc = _mm256_add_ps(acc, prod);
    }
    return -0.5 * static_cast<double>(hsum256(acc));
}

__attribute__((noinline, target("avx2,fma")))
double pimc_q_ea_avx2_impl(const PimcModel& model, const PimcState& state) noexcept {
    const uint32_t n = model.num_vars;
    if (n == 0 || state.spins.size() != n) return 0.0;
    int64_t agree_minus_disagree = 0;
    uint32_t i = 0;
    const __m256i lut = nibble_popcount_lut();
    const __m256i nib = _mm256_set1_epi8(0x0f);
    const __m256i zero = _mm256_setzero_si256();
    for (; i + 8 <= n; i += 8) {
        const __m256i v = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(state.spins.data() + i));
        const __m256i shifted = _mm256_or_si256(_mm256_srli_epi32(v, 16),
                                               _mm256_slli_epi32(v, 16));
        const __m256i x = _mm256_xor_si256(v, shifted);
        const __m256i lo = _mm256_and_si256(x, nib);
        const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(x, 4), nib);
        const __m256i pc = _mm256_add_epi8(_mm256_shuffle_epi8(lut, lo),
                                          _mm256_shuffle_epi8(lut, hi));
        const __m256i sums = _mm256_sad_epu8(pc, zero);
        alignas(32) uint64_t q[4];
        _mm256_store_si256(reinterpret_cast<__m256i*>(q), sums);
        const uint64_t pop = q[0] + q[1] + q[2] + q[3];
        agree_minus_disagree += static_cast<int64_t>(kSlices * 8) -
                                2 * static_cast<int64_t>(pop);
    }
    for (; i < n; ++i) {
        const uint32_t x = state.spins[i] ^ rotate_ring16(state.spins[i]);
        agree_minus_disagree += static_cast<int64_t>(kSlices) -
                                2 * static_cast<int64_t>(popcount32(x));
    }
    return static_cast<double>(agree_minus_disagree) /
           (static_cast<double>(kSlices) * static_cast<double>(n));
}

__attribute__((noinline, target("avx2,fma")))
uint64_t pimc_worldline_sweep_sw_avx2_impl(const PimcModel& model, PimcState& state,
                                           const PimcParams& params) {
    const uint32_t n = model.num_vars;
    if (n == 0 || !pimc_model_valid(model) || state.spins.size() != n) return 0;
    if (params.num_slices != kSlices || !(params.beta > 0.0)) return 0;

    const double beta = params.beta;
    const double p_bond = pimc_bond_probability(beta, params.gamma, kSlices);
    uint64_t flips = 0;

    std::vector<float> sign_slice(n);
    double h_tau[kSlices];

    for (uint32_t i = 0; i < n; ++i) {
        /* H_i(tau) does not depend on sigma_i, so it is fixed while this
         * variable's clusters are flipped one by one. */
        const uint32_t i0 = (i / 8u) * 8u;
        for (uint32_t tau = 0; tau < kSlices; ++tau) {
            for (uint32_t j = 0; j < n; ++j) {
                sign_slice[j] = static_cast<float>(sign_of_bit(state.spins[j], tau));
            }
            const __m256 f = pimc_field_block(model, sign_slice.data(), i0);
            alignas(32) float fv[8];
            _mm256_store_ps(fv, f);
            h_tau[tau] = static_cast<double>(fv[i & 7u]);
        }

        uint32_t si = state.spins[i];
        uint32_t bonded = 0;
        for (uint32_t tau = 0; tau < kSlices; ++tau) {
            const uint32_t tn = (tau + 1u) & (kSlices - 1u);
            if (((si >> tau) & 1u) == ((si >> tn) & 1u) &&
                splitmix64_unit(state.rng_state) < p_bond) {
                bonded |= (1u << tau);
            }
        }

        uint32_t visited = 0;
        for (uint32_t start = 0; start < kSlices; ++start) {
            if ((visited >> start) & 1u) continue;
            uint32_t cluster = 0;
            uint32_t queue[kSlices];
            uint32_t qh = 0;
            uint32_t qt = 0;
            queue[qt++] = start;
            visited |= (1u << start);
            cluster |= (1u << start);
            while (qh < qt) {
                const uint32_t cur = queue[qh++];
                const uint32_t next = (cur + 1u) & (kSlices - 1u);
                if (((bonded >> cur) & 1u) && !((visited >> next) & 1u)) {
                    visited |= (1u << next);
                    cluster |= (1u << next);
                    queue[qt++] = next;
                }
                const uint32_t prev = (cur + kSlices - 1u) & (kSlices - 1u);
                if (((bonded >> prev) & 1u) && !((visited >> prev) & 1u)) {
                    visited |= (1u << prev);
                    cluster |= (1u << prev);
                    queue[qt++] = prev;
                }
            }
            double dE = 0.0;
            for (uint32_t bits = cluster; bits; bits &= bits - 1u) {
                const uint32_t tau = static_cast<uint32_t>(__builtin_ctz(bits));
                dE += 2.0 * static_cast<double>(sign_of_bit(si, tau)) * h_tau[tau];
            }
            const double scaled = (beta / static_cast<double>(kSlices)) * dE;
            if (scaled <= 0.0 ||
                splitmix64_unit(state.rng_state) < pimc_metropolis_acceptance(scaled)) {
                si ^= cluster;
                ++flips;
            }
        }
        state.spins[i] = si;
    }
    return flips;
}

#endif // CYBER_PIMC_X86_64

} // namespace

/* ========================================================================== */
/* Deterministic splitmix64.                                                  */
/* ========================================================================== */
uint64_t splitmix64_next(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double splitmix64_unit(uint64_t& state) noexcept {
    return static_cast<double>(splitmix64_next(state) >> 11) *
           (1.0 / 9007199254740992.0);
}

/* ========================================================================== */
/* Model / state construction.                                                */
/* ========================================================================== */
bool pimc_model_valid(const PimcModel& model) noexcept {
    const uint32_t n = model.num_vars;
    if (n == 0) return false;
    if (model.h_field.size() != n) return false;
    if (model.row_ptr.size() != static_cast<std::size_t>(n) + 1) return false;
    if (model.row_ptr[0] != 0) return false;
    for (uint32_t i = 0; i < n; ++i) {
        if (model.row_ptr[i + 1] < model.row_ptr[i]) return false;
    }
    const uint32_t edges = model.row_ptr[n];
    if (model.col_idx.size() != edges || model.J_val.size() != edges) return false;
    for (uint32_t e = 0; e < edges; ++e) {
        if (model.col_idx[e] >= n) return false;
    }
    return true;
}

void pimc_seed_state(const PimcModel& model, PimcState& state, uint64_t seed,
                     bool randomize) {
    state.spins.assign(model.num_vars, 0u);
    state.rng_state = seed;
    if (!randomize) return;
    for (uint32_t i = 0; i < model.num_vars; ++i) {
        state.spins[i] = static_cast<uint32_t>(splitmix64_next(state.rng_state));
    }
}

void pimc_expand_tau_major(const PimcModel& model, const PimcState& state,
                          std::vector<int8_t>& tau_major) {
    const uint32_t n = model.num_vars;
    tau_major.assign(static_cast<std::size_t>(kSlices) * n, static_cast<int8_t>(1));
    if (state.spins.size() != n) return;
    for (uint32_t tau = 0; tau < kSlices; ++tau) {
        int8_t* row = tau_major.data() + static_cast<std::size_t>(tau) * n;
        for (uint32_t i = 0; i < n; ++i) {
            row[i] = static_cast<int8_t>(sign_of_bit(state.spins[i], tau));
        }
    }
}

void pimc_pack_tau_major(const PimcModel& model, const std::vector<int8_t>& tau_major,
                        PimcState& state) {
    const uint32_t n = model.num_vars;
    if (tau_major.size() != static_cast<std::size_t>(kSlices) * n) return;
    state.spins.assign(n, 0u);
    for (uint32_t tau = 0; tau < kSlices; ++tau) {
        const int8_t* row = tau_major.data() + static_cast<std::size_t>(tau) * n;
        for (uint32_t i = 0; i < n; ++i) {
            if (row[i] < 0) state.spins[i] |= (1u << tau);
        }
    }
}

/* ========================================================================== */
/* Scalar explicit [tau][i] oracle.                                           */
/* ========================================================================== */
void pimc_local_field_scalar(const PimcModel& model, const int8_t* tau_major,
                             uint32_t tau, float* out) {
    const uint32_t n = model.num_vars;
    const int8_t* row = tau_major + static_cast<std::size_t>(tau) * n;
    for (uint32_t i = 0; i < n; ++i) {
        double acc = model.h_field[i];
        for (uint32_t e = model.row_ptr[i]; e < model.row_ptr[i + 1]; ++e) {
            acc += static_cast<double>(model.J_val[e]) *
                   static_cast<double>(row[model.col_idx[e]]);
        }
        out[i] = static_cast<float>(acc);
    }
}

double pimc_slice_energy_scalar(const PimcModel& model, const int8_t* tau_major,
                                uint32_t tau) noexcept {
    const uint32_t n = model.num_vars;
    const int8_t* row = tau_major + static_cast<std::size_t>(tau) * n;
    double field = 0.0;
    for (uint32_t i = 0; i < n; ++i) {
        field += static_cast<double>(model.h_field[i]) * static_cast<double>(row[i]);
    }
    double edge = 0.0;
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t e = model.row_ptr[i]; e < model.row_ptr[i + 1]; ++e) {
            edge += static_cast<double>(model.J_val[e]) *
                    static_cast<double>(row[i]) *
                    static_cast<double>(row[model.col_idx[e]]);
        }
    }
    return -field - 0.5 * edge;
}

/* ========================================================================== */
/* Runtime-dispatched AVX2 bit-transposed entry points.                       */
/* ========================================================================== */
void pimc_local_field_avx2(const PimcModel& model, const PimcState& state,
                           uint32_t tau, float* out) {
#if defined(CYBER_PIMC_X86_64)
    if (pimc_has_avx2_fma()) {
        pimc_local_field_avx2_impl(model, state, tau, out);
        return;
    }
#endif
    std::vector<int8_t> tau_major;
    pimc_expand_tau_major(model, state, tau_major);
    pimc_local_field_scalar(model, tau_major.data(), tau, out);
}

double pimc_slice_energy_avx2(const PimcModel& model, const PimcState& state,
                              uint32_t tau) {
#if defined(CYBER_PIMC_X86_64)
    if (pimc_has_avx2_fma()) {
        return pimc_slice_energy_avx2_impl(model, state, tau);
    }
#endif
    std::vector<int8_t> tau_major;
    pimc_expand_tau_major(model, state, tau_major);
    return pimc_slice_energy_scalar(model, tau_major.data(), tau);
}

double pimc_q_ea_avx2(const PimcModel& model, const PimcState& state) noexcept {
#if defined(CYBER_PIMC_X86_64)
    if (pimc_has_avx2_fma()) {
        return pimc_q_ea_avx2_impl(model, state);
    }
#endif
    return pimc_q_ea_scalar(model, state);
}

uint64_t pimc_worldline_sweep_sw(const PimcModel& model, PimcState& state,
                                const PimcParams& params) {
#if defined(CYBER_PIMC_X86_64)
    if (pimc_has_avx2_fma()) {
        return pimc_worldline_sweep_sw_avx2_impl(model, state, params);
    }
#endif
    return pimc_worldline_sweep_sw_scalar(model, state, params);
}

/* ========================================================================== */
/* Scalar overlap and scalar worldline sweep.                                 */
/* ========================================================================== */
double pimc_q_ea_scalar(const PimcModel& model, const PimcState& state) noexcept {
    const uint32_t n = model.num_vars;
    if (n == 0 || state.spins.size() != n) return 0.0;
    int64_t agree_minus_disagree = 0;
    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t x = state.spins[i] ^ rotate_ring16(state.spins[i]);
        agree_minus_disagree += static_cast<int64_t>(kSlices) -
                                2 * static_cast<int64_t>(popcount32(x));
    }
    return static_cast<double>(agree_minus_disagree) /
           (static_cast<double>(kSlices) * static_cast<double>(n));
}

uint64_t pimc_worldline_sweep_sw_scalar(const PimcModel& model, PimcState& state,
                                       const PimcParams& params) {
    const uint32_t n = model.num_vars;
    if (n == 0 || !pimc_model_valid(model) || state.spins.size() != n) return 0;
    if (params.num_slices != kSlices || !(params.beta > 0.0)) return 0;

    const double beta = params.beta;
    const double p_bond = pimc_bond_probability(beta, params.gamma, kSlices);
    uint64_t flips = 0;

    std::vector<int8_t> tau_major;
    pimc_expand_tau_major(model, state, tau_major);
    int8_t* tm = tau_major.data();
    double h_tau[kSlices];

    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t tau = 0; tau < kSlices; ++tau) {
            double acc = model.h_field[i];
            const int8_t* row = tm + static_cast<std::size_t>(tau) * n;
            for (uint32_t e = model.row_ptr[i]; e < model.row_ptr[i + 1]; ++e) {
                acc += static_cast<double>(model.J_val[e]) *
                       static_cast<double>(row[model.col_idx[e]]);
            }
            h_tau[tau] = acc;
        }

        uint32_t si = state.spins[i];
        uint32_t bonded = 0;
        for (uint32_t tau = 0; tau < kSlices; ++tau) {
            const uint32_t tn = (tau + 1u) & (kSlices - 1u);
            if (((si >> tau) & 1u) == ((si >> tn) & 1u) &&
                splitmix64_unit(state.rng_state) < p_bond) {
                bonded |= (1u << tau);
            }
        }

        uint32_t visited = 0;
        for (uint32_t start = 0; start < kSlices; ++start) {
            if ((visited >> start) & 1u) continue;
            uint32_t cluster = 0;
            uint32_t queue[kSlices];
            uint32_t qh = 0;
            uint32_t qt = 0;
            queue[qt++] = start;
            visited |= (1u << start);
            cluster |= (1u << start);
            while (qh < qt) {
                const uint32_t cur = queue[qh++];
                const uint32_t next = (cur + 1u) & (kSlices - 1u);
                if (((bonded >> cur) & 1u) && !((visited >> next) & 1u)) {
                    visited |= (1u << next);
                    cluster |= (1u << next);
                    queue[qt++] = next;
                }
                const uint32_t prev = (cur + kSlices - 1u) & (kSlices - 1u);
                if (((bonded >> prev) & 1u) && !((visited >> prev) & 1u)) {
                    visited |= (1u << prev);
                    cluster |= (1u << prev);
                    queue[qt++] = prev;
                }
            }
            double dE = 0.0;
            for (uint32_t bits = cluster; bits; bits &= bits - 1u) {
                const uint32_t tau = static_cast<uint32_t>(__builtin_ctz(bits));
                dE += 2.0 * static_cast<double>(sign_of_bit(si, tau)) * h_tau[tau];
            }
            const double scaled = (beta / static_cast<double>(kSlices)) * dE;
            if (scaled <= 0.0 ||
                splitmix64_unit(state.rng_state) < pimc_metropolis_acceptance(scaled)) {
                si ^= cluster;
                for (uint32_t bits = cluster; bits; bits &= bits - 1u) {
                    const uint32_t tau = static_cast<uint32_t>(__builtin_ctz(bits));
                    tm[static_cast<std::size_t>(tau) * n + i] =
                        static_cast<int8_t>(-tm[static_cast<std::size_t>(tau) * n + i]);
                }
                ++flips;
            }
        }
        state.spins[i] = si;
    }
    return flips;
}

/* ========================================================================== */
/* Aggregate energies.                                                       */
/* ========================================================================== */
double pimc_mean_classical_energy_scalar(const PimcModel& model,
                                        const PimcState& state) {
    std::vector<int8_t> tau_major;
    pimc_expand_tau_major(model, state, tau_major);
    if (model.num_vars == 0) return 0.0;
    double sum = 0.0;
    for (uint32_t tau = 0; tau < kSlices; ++tau) {
        sum += pimc_slice_energy_scalar(model, tau_major.data(), tau);
    }
    return sum / static_cast<double>(kSlices);
}

double pimc_mean_classical_energy_avx2(const PimcModel& model,
                                      const PimcState& state) {
    if (model.num_vars == 0) return 0.0;
    double sum = 0.0;
    for (uint32_t tau = 0; tau < kSlices; ++tau) {
        sum += pimc_slice_energy_avx2(model, state, tau);
    }
    return sum / static_cast<double>(kSlices);
}

/* ========================================================================== */
/* Transverse field / FK bond probability.                                    */
/* ========================================================================== */
double pimc_j_perp(double beta, double gamma, uint32_t num_slices) noexcept {
    if (!(beta > 0.0) || num_slices == 0) return 0.0;
    const double x = std::max(beta * gamma / static_cast<double>(num_slices), 0.0);
    const double th = std::max(std::tanh(x), 1e-12);
    return -0.5 / beta * std::log(th);
}

double pimc_bond_probability(double beta, double gamma, uint32_t num_slices) noexcept {
    if (!(beta > 0.0) || num_slices == 0) return 0.0;
    const double x = std::max(beta * gamma / static_cast<double>(num_slices), 0.0);
    return 1.0 - std::tanh(x);
}

double pimc_gamma_at(double gamma_start, double gamma_end, double s) noexcept {
    return gamma_start + (gamma_end - gamma_start) * s;
}

double pimc_metropolis_acceptance(double scaled_delta_e) noexcept {
    if (!std::isfinite(scaled_delta_e)) return 0.0; /* typed refusal */
    if (scaled_delta_e <= 0.0) return 1.0;          /* downhill: always accept */
    const double a = std::exp(-scaled_delta_e);
    return a < 0.0 ? 0.0 : (a > 1.0 ? 1.0 : a);     /* clamped to [0, 1] */
}

double pimc_effective_energy(const PimcModel& model, const PimcState& state,
                             const PimcParams& params) {
    const double classical = pimc_mean_classical_energy_avx2(model, state);
    const double j_perp = pimc_j_perp(params.beta, params.gamma, params.num_slices);
    const double coupling = static_cast<double>(ring_coupling_sum(state));
    return classical - j_perp * coupling;
}

/* ========================================================================== */
/* Time-to-target driver.                                                    */
/* ========================================================================== */
PimcTimeToTarget pimc_time_to_target(const PimcModel& model, PimcState state,
                                     const PimcParams& params, double target_energy,
                                     uint32_t max_sweeps, bool avx2) {
    PimcTimeToTarget result;
    result.best_energy = std::numeric_limits<double>::infinity();
    for (uint32_t sweep = 1; sweep <= max_sweeps; ++sweep) {
        if (avx2) {
            pimc_worldline_sweep_sw(model, state, params);
        } else {
            pimc_worldline_sweep_sw_scalar(model, state, params);
        }
        const double energy = avx2 ? pimc_mean_classical_energy_avx2(model, state)
                                   : pimc_mean_classical_energy_scalar(model, state);
        result.best_energy = std::min(result.best_energy, energy);
        if (result.best_energy <= target_energy) {
            result.reached = true;
            result.sweeps = sweep;
            return result;
        }
    }
    result.sweeps = max_sweeps;
    return result;
}

bool pimc_avx2_available() noexcept {
    return pimc_has_avx2_fma();
}

} // namespace cyber::frontier
