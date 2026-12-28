/* E01 - Floquet DTC phase-locked scheduler. See cyber/frontier_floquet.hpp.
 * Plan 31 §6 (E01), Appendix C.1, CW_31_21. Lane P31-L11.2.
 * Deterministic classical CPU algorithm; no physical quantum claim. */

#include "cyber/frontier_floquet.hpp"

#include "cyber/cognitive.hpp"

#include <cmath>
#include <cstring>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#define CYBER_FLOQ_X86 1
#if defined(__GNUC__) || defined(__clang__)
#define CYBER_FLOQ_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_FLOQ_AVX2
#endif
#else
#define CYBER_FLOQ_X86 0
#define CYBER_FLOQ_AVX2
#endif

namespace cyber::frontier {
namespace {

inline float wrap_two_pi(float x) noexcept {
    x = std::fmod(x, kFloquetTwoPi);
    if (x < 0.0f) x += kFloquetTwoPi;
    return x;
}

inline uint32_t effective_lanes(const FloquetSwarmState& st) noexcept {
    return st.active_lanes > 0 ? (st.active_lanes < kMaxSwarmLanes ? st.active_lanes
                                                                   : kMaxSwarmLanes)
                              : 1u;
}

} // namespace

const char* floquet_execution_class() noexcept {
    return "classical_cpu_deterministic";
}

void floquet_zero_coupling(FloquetSwarmState& st) noexcept {
    std::memset(st.J_cos_phi, 0, sizeof st.J_cos_phi);
    std::memset(st.J_sin_phi, 0, sizeof st.J_sin_phi);
}

void floquet_set_pair(FloquetSwarmState& st, uint32_t i, uint32_t j, float j_coupling,
                      float phi) noexcept {
    if (i >= kMaxSwarmLanes || j >= kMaxSwarmLanes) return;
    const size_t ij = static_cast<size_t>(i) * kMaxSwarmLanes + j;
    st.J_cos_phi[ij] = j_coupling * std::cos(phi);
    st.J_sin_phi[ij] = j_coupling * std::sin(phi);
}

void floquet_configure_ast_pair(FloquetSwarmState& st, uint32_t i, uint32_t j,
                                bool ast_locks_compatible, bool prefix_peer,
                                float j_coupling) noexcept {
    /* PrefixCache peers must reinforce each other in phase; otherwise a
     * conflicting AST write lock is frustrated by pi. */
    const float phi = (!ast_locks_compatible && !prefix_peer) ? kFloquetPi : 0.0f;
    floquet_set_pair(st, i, j, j_coupling, phi);
    floquet_set_pair(st, j, i, j_coupling, phi);
}

void floquet_refresh_trig(FloquetSwarmState& st) noexcept {
    const uint32_t lanes = effective_lanes(st);
    for (uint32_t i = 0; i < lanes; ++i) {
        st.sin_th[i] = std::sin(st.theta[i]);
        st.cos_th[i] = std::cos(st.theta[i]);
    }
    for (uint32_t i = lanes; i < kMaxSwarmLanes; ++i) {
        st.sin_th[i] = 0.0f;
        st.cos_th[i] = 0.0f;
    }
}

#if CYBER_FLOQ_X86
/* Fixed reduction order (deterministic across runs): the exact float
 * expression the scalar oracle is compared against. Target-attributed so it
 * can hold a __m256 by value under a scalar TU baseline. */
CYBER_FLOQ_AVX2 inline float hsum256(__m256 v) noexcept {
    alignas(32) float buf[8];
    _mm256_store_ps(buf, v);
    return ((buf[0] + buf[1]) + (buf[2] + buf[3])) +
           ((buf[4] + buf[5]) + (buf[6] + buf[7]));
}

CYBER_FLOQ_AVX2 void floquet_coupling_avx2(const FloquetSwarmState& st, float* out_force) noexcept {
    if (!cyber::cognitive::avx2_attested()) {
        floquet_coupling_scalar(st, out_force);
        return;
    }
    const uint32_t lanes = effective_lanes(st);
    const float inv_l = st.coupling_k / static_cast<float>(lanes);
    for (uint32_t i = 0; i < lanes; ++i) {
        const float* jc = st.J_cos_phi + static_cast<size_t>(i) * kMaxSwarmLanes;
        const float* js = st.J_sin_phi + static_cast<size_t>(i) * kMaxSwarmLanes;
        __m256 a_cc = _mm256_setzero_ps();
        __m256 a_ss = _mm256_setzero_ps();
        __m256 a_cs = _mm256_setzero_ps();
        __m256 a_sc = _mm256_setzero_ps();
        for (uint32_t j = 0; j < kMaxSwarmLanes; j += 8) {
            const __m256 v_jc = _mm256_load_ps(jc + j);
            const __m256 v_js = _mm256_load_ps(js + j);
            const __m256 v_c  = _mm256_load_ps(st.cos_th + j);
            const __m256 v_s  = _mm256_load_ps(st.sin_th + j);
            /* Two real matvecs: (Jc + i Js) against (cos + i sin). */
            a_cc = _mm256_fmadd_ps(v_jc, v_c, a_cc);
            a_ss = _mm256_fmadd_ps(v_js, v_s, a_ss);
            a_cs = _mm256_fmadd_ps(v_jc, v_s, a_cs);
            a_sc = _mm256_fmadd_ps(v_js, v_c, a_sc);
        }
        const float s1 = hsum256(a_cc) + hsum256(a_ss);
        const float s2 = hsum256(a_cs) - hsum256(a_sc);
        out_force[i] = inv_l * (st.sin_th[i] * s1 - st.cos_th[i] * s2);
    }
    for (uint32_t i = lanes; i < kMaxSwarmLanes; ++i) out_force[i] = 0.0f;
}
#else
void floquet_coupling_avx2(const FloquetSwarmState& st, float* out_force) noexcept {
    floquet_coupling_scalar(st, out_force);
}
#endif

void floquet_coupling_scalar(const FloquetSwarmState& st, float* out_force) noexcept {
    const uint32_t lanes = effective_lanes(st);
    const double inv_l = static_cast<double>(st.coupling_k) / static_cast<double>(lanes);
    for (uint32_t i = 0; i < lanes; ++i) {
        double acc = 0.0;
        const size_t row = static_cast<size_t>(i) * kMaxSwarmLanes;
        for (uint32_t j = 0; j < lanes; ++j) {
            /* Independent oracle: reconstruct amplitude/phase, then evaluate
             * the original sine directly in double (no expansion). */
            const double jc = static_cast<double>(st.J_cos_phi[row + j]);
            const double js = static_cast<double>(st.J_sin_phi[row + j]);
            const double amp = std::hypot(jc, js);
            const double phi = std::atan2(js, jc);
            const double d = static_cast<double>(st.theta[i]) -
                             static_cast<double>(st.theta[j]) + phi;
            acc += amp * std::sin(d);
        }
        out_force[i] = static_cast<float>(inv_l * acc);
    }
    for (uint32_t i = lanes; i < kMaxSwarmLanes; ++i) out_force[i] = 0.0f;
}

void floquet_update_order(FloquetSwarmState& st) noexcept {
    const uint32_t lanes = effective_lanes(st);
    double mean_c = 0.0;
    double mean_s = 0.0;
    for (uint32_t i = 0; i < lanes; ++i) {
        mean_c += static_cast<double>(st.cos_th[i]);
        mean_s += static_cast<double>(st.sin_th[i]);
    }
    mean_c /= static_cast<double>(lanes);
    mean_s /= static_cast<double>(lanes);

    st.hist_cos[st.hist_pos] = static_cast<float>(mean_c);
    st.hist_sin[st.hist_pos] = static_cast<float>(mean_s);
    st.hist_pos = (st.hist_pos + 1u) % kMaxOrderWindow;
    if (st.hist_fill < kMaxOrderWindow) ++st.hist_fill;

    uint32_t w = st.window;
    if (w == 0) w = 1;
    if (w > kMaxOrderWindow) w = kMaxOrderWindow;
    if (w > st.hist_fill) w = st.hist_fill;
    if (w == 0) {
        st.chi_1 = 0.0f;
        st.chi_k = 0.0f;
        return;
    }

    double z1r = 0.0, z1i = 0.0, zkr = 0.0, zki = 0.0;
    for (uint32_t r = 0; r < w; ++r) {
        const uint32_t idx =
            (st.hist_pos + kMaxOrderWindow - 1u - r) % kMaxOrderWindow;
        const double c = static_cast<double>(st.hist_cos[idx]);
        const double s = static_cast<double>(st.hist_sin[idx]);
        const double a1 = 2.0 * static_cast<double>(kFloquetPi) * static_cast<double>(r);
        const double ak = a1 / static_cast<double>(st.subharmonic_k >= 1 ? st.subharmonic_k : 1);
        /* m * e^{-i angle} = (c + i s)(cos - i sin). */
        z1r += c * std::cos(a1) + s * std::sin(a1);
        z1i += s * std::cos(a1) - c * std::sin(a1);
        zkr += c * std::cos(ak) + s * std::sin(ak);
        zki += s * std::cos(ak) - c * std::sin(ak);
    }
    const double inv_w = 1.0 / static_cast<double>(w);
    z1r *= inv_w;
    z1i *= inv_w;
    zkr *= inv_w;
    zki *= inv_w;
    st.chi_1 = static_cast<float>(z1r * z1r + z1i * z1i);
    st.chi_k = static_cast<float>((zkr * zkr + zki * zki) /
                                 (static_cast<double>(st.chi_1) +
                                  static_cast<double>(kFloquetEps)));
}

void step_floquet_swarm(FloquetSwarmState& st, bool use_avx2) noexcept {
    const uint32_t lanes = effective_lanes(st);
    floquet_refresh_trig(st);

    alignas(32) float force[kMaxSwarmLanes]{};
#if CYBER_FLOQ_X86
    if (use_avx2) floquet_coupling_avx2(st, force);
    else          floquet_coupling_scalar(st, force);
#else
    (void)use_avx2;
    floquet_coupling_scalar(st, force);
#endif

    /* Record m(n) from the start-of-tick state (one O(L) trig pass per tick). */
    floquet_update_order(st);

    const float base =
        kFloquetTwoPi / static_cast<float>(st.subharmonic_k >= 2 ? st.subharmonic_k : 2u);
    for (uint32_t i = 0; i < lanes; ++i) {
        st.theta[i] = wrap_two_pi(st.theta[i] + base + st.detune[i] - force[i]);
    }
}

bool floquet_melt_update(FloquetSwarmState& st) noexcept {
    const uint32_t lanes = effective_lanes(st);
    uint32_t w = st.window;
    if (w == 0) w = 1;
    if (w > kMaxOrderWindow) w = kMaxOrderWindow;
    if (st.hist_fill < w) {
        for (uint32_t i = 0; i < kMaxSwarmLanes; ++i) st.locked[i] = 0;
        return false;
    }

    if (st.chi_k < st.chi_melt) {
        if (st.melt_ticks < UINT32_MAX) ++st.melt_ticks;
    } else {
        st.melt_ticks = 0;
    }
    const bool melted = st.melt_ticks >= st.melt_limit;
    for (uint32_t i = 0; i < lanes; ++i) st.locked[i] = melted ? 0 : 1;
    for (uint32_t i = lanes; i < kMaxSwarmLanes; ++i) st.locked[i] = 0;
    return melted;
}

float floquet_drive_frequency(const FloquetSwarmState& st) noexcept {
    if (st.subharmonic_k == 0) return 0.0f;
    return kFloquetTwoPi / static_cast<float>(st.subharmonic_k);
}

float floquet_coupling_norm(const FloquetSwarmState& st) noexcept {
    const uint32_t lanes = effective_lanes(st);
    float norm = 0.0f;
    for (uint32_t i = 0; i < lanes; ++i) {
        const size_t row = static_cast<size_t>(i) * kMaxSwarmLanes;
        float row_sum = 0.0f;
        for (uint32_t j = 0; j < lanes; ++j) {
            row_sum += std::fabs(st.J_cos_phi[row + j]) + std::fabs(st.J_sin_phi[row + j]);
        }
        if (row_sum > norm) norm = row_sum;
    }
    return norm;
}

bool floquet_prethermal_plateau(const FloquetSwarmState& st) noexcept {
    return floquet_drive_frequency(st) > 2.0f * floquet_coupling_norm(st);
}

} // namespace cyber::frontier
