/* ============================================================================
 * Plan 31 · Lane P31-EALL · CW_31_21..32 differential harness.
 *
 * One unified binary over all twelve reopened frontier engines E01..E12:
 *
 *   ./build/test_p31_frontier_all --case e01_floquet_random_phase
 *   ./build/test_p31_frontier_all                 # every case
 *   ./build/test_p31_frontier_all --list          # case -> cut-wire table
 *   ./build/test_p31_frontier_all --case e01_floquet_random_phase --break
 *
 * `--break` deliberately corrupts one measured value in E01 so the harness can
 * be shown to be non-vacuous (the case must FAIL and the process must exit 1).
 *
 * Every case calls the engine's real public API on a small deterministic
 * fixture and asserts a concrete invariant (never assert(true)).  A header
 * that is not present, or an engine call that throws, is typed NODATA with an
 * exact reason and can never be counted as PASS.
 *
 * Build (never in the shared build/; only through the 8 GiB memory cap):
 *   scripts/verify/mem_capped.sh g++ -std=c++23 -O2 -mavx2 -mfma \
 *       -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -fPIC -Iinclude \
 *       tests/test_p31_frontier_all.cpp \
 *       src/cognitive/frontier_arena.cpp src/cognitive/frontier_floquet.cpp \
 *       src/cognitive/frontier_pimc.cpp src/cognitive/frontier_ctqw.cpp \
 *       src/cognitive/frontier_plasma.cpp src/cognitive/frontier_wilson.cpp \
 *       src/cognitive/frontier_hopf.cpp src/cognitive/frontier_tropical_tda.cpp \
 *       src/cognitive/frontier_fisher_cbf.cpp \
 *       src/cognitive/frontier_clifford_hdc.cpp \
 *       src/cognitive/frontier_sinkhorn_conformal.cpp \
 *       src/cognitive/frontier_qile_eqprop.cpp \
 *       src/cognitive/frontier_spectral_codec.cpp \
 *       -Lbuild -lcyber_harness -Wl,-rpath,"$PWD/build" \
 *       -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz \
 *       -o /tmp/opencode/p31eall_test
 * ========================================================================== */

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <random>
#include <string>
#include <utility>
#include <vector>

/* One guarded include per engine: a missing header turns its case into a
 * typed NODATA instead of breaking the whole harness. */
#if __has_include("cyber/frontier_arena.hpp")
#include "cyber/frontier_arena.hpp"
#define CY_HAS_ARENA 1
#else
#define CY_HAS_ARENA 0
#endif
#if __has_include("cyber/frontier_floquet.hpp")
#include "cyber/frontier_floquet.hpp"
#define CY_HAS_FLOQUET 1
#else
#define CY_HAS_FLOQUET 0
#endif
#if __has_include("cyber/frontier_pimc.hpp")
#include "cyber/frontier_pimc.hpp"
#define CY_HAS_PIMC 1
#else
#define CY_HAS_PIMC 0
#endif
#if __has_include("cyber/frontier_ctqw.hpp")
#include "cyber/frontier_ctqw.hpp"
#define CY_HAS_CTQW 1
#else
#define CY_HAS_CTQW 0
#endif
#if __has_include("cyber/frontier_plasma.hpp")
#include "cyber/frontier_plasma.hpp"
#define CY_HAS_PLASMA 1
#else
#define CY_HAS_PLASMA 0
#endif
#if __has_include("cyber/frontier_wilson.hpp")
#include "cyber/frontier_wilson.hpp"
#define CY_HAS_WILSON 1
#else
#define CY_HAS_WILSON 0
#endif
#if __has_include("cyber/frontier_hopf.hpp")
#include "cyber/frontier_hopf.hpp"
#define CY_HAS_HOPF 1
#else
#define CY_HAS_HOPF 0
#endif
#if __has_include("cyber/frontier_tropical_tda.hpp")
#include "cyber/frontier_tropical_tda.hpp"
#define CY_HAS_TROPICAL 1
#else
#define CY_HAS_TROPICAL 0
#endif
#if __has_include("cyber/frontier_fisher_cbf.hpp")
#include "cyber/frontier_fisher_cbf.hpp"
#define CY_HAS_FISHER 1
#else
#define CY_HAS_FISHER 0
#endif
#if __has_include("cyber/frontier_clifford_hdc.hpp")
#include "cyber/frontier_clifford_hdc.hpp"
#define CY_HAS_CLIFFORD 1
#else
#define CY_HAS_CLIFFORD 0
#endif
#if __has_include("cyber/frontier_sinkhorn_conformal.hpp")
#include "cyber/frontier_sinkhorn_conformal.hpp"
#define CY_HAS_SINKHORN 1
#else
#define CY_HAS_SINKHORN 0
#endif
#if __has_include("cyber/frontier_qile_eqprop.hpp")
#include "cyber/frontier_qile_eqprop.hpp"
#define CY_HAS_QILE 1
#else
#define CY_HAS_QILE 0
#endif
#if __has_include("cyber/frontier_spectral_codec.hpp")
#include "cyber/frontier_spectral_codec.hpp"
#define CY_HAS_CODEC 1
#else
#define CY_HAS_CODEC 0
#endif
#if __has_include("cyber/frontier_tempering.hpp")
#include "cyber/frontier_tempering.hpp"
#define CY_HAS_TEMPER 1
#else
#define CY_HAS_TEMPER 0
#endif

namespace {

/* ------------------------------------------------------------------------- */
/* Result accounting                                                          */
/* ------------------------------------------------------------------------- */

enum class CaseStatus { Pass, Fail, NoData };

struct CaseResult {
    CaseStatus  status{CaseStatus::Pass};
    int         checks{0};
    int         failures{0};
    std::string detail;
};

int  g_checks = 0;
int  g_failed = 0;
bool g_break  = false;

void check(bool condition, const char* what) {
    ++g_checks;
    if (!condition) {
        ++g_failed;
        std::printf("  [FAIL] %s\n", what);
    }
}

CaseResult result_from(int checks0, int fails0) {
    CaseResult r;
    r.checks   = g_checks - checks0;
    r.failures = g_failed - fails0;
    r.status   = r.failures > 0 ? CaseStatus::Fail : CaseStatus::Pass;
    if (r.status == CaseStatus::Fail) r.detail = "invariant-violated";
    return r;
}

CaseResult nodata_case(const char* reason) {
    CaseResult r;
    r.status = CaseStatus::NoData;
    r.detail = reason;
    return r;
}

const char* status_name(CaseStatus s) {
    switch (s) {
        case CaseStatus::Pass: return "PASS";
        case CaseStatus::Fail: return "FAIL";
        case CaseStatus::NoData: return "NODATA";
    }
    return "?";
}

/* Deterministic SplitMix64 (independent of the engines under test). */
struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed != 0 ? seed : 0x9E3779B97F4A7C15ull) {}
    uint64_t next() noexcept {
        uint64_t z = (s += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0);
    }
    double uniform(double lo, double hi) noexcept { return lo + (hi - lo) * uniform(); }
    double gauss() noexcept {
        const double u1 = std::max(uniform(), 1e-12);
        const double u2 = uniform();
        return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2);
    }
};

/* Row-major determinant by Gaussian elimination with partial pivoting. */
[[maybe_unused]] double determinant(double* m, int n) {
    double det = 1.0;
    for (int c = 0; c < n; ++c) {
        int piv = c;
        double best = std::fabs(m[c * n + c]);
        for (int r = c + 1; r < n; ++r) {
            const double v = std::fabs(m[r * n + c]);
            if (v > best) { best = v; piv = r; }
        }
        if (best == 0.0) return 0.0;
        if (piv != c) {
            for (int k = 0; k < n; ++k) std::swap(m[c * n + k], m[piv * n + k]);
            det = -det;
        }
        det *= m[c * n + c];
        for (int r = c + 1; r < n; ++r) {
            const double f = m[r * n + c] / m[c * n + c];
            if (f == 0.0) continue;
            for (int k = c; k < n; ++k) m[r * n + k] -= f * m[c * n + k];
        }
    }
    return det;
}

/* Dense symmetric positive-definite solve by Cholesky (double oracle). */
[[maybe_unused]] bool dense_cholesky_solve(std::vector<double> a, std::vector<double> b, std::size_t n,
                          std::vector<double>& x) {
    x.assign(n, 0.0);
    for (std::size_t j = 0; j < n; ++j) {
        double d = a[j * n + j];
        for (std::size_t k = 0; k < j; ++k) d -= a[j * n + k] * a[j * n + k];
        if (!(d > 0.0) || !std::isfinite(d)) return false;
        const double l = std::sqrt(d);
        a[j * n + j] = l;
        for (std::size_t i = j + 1; i < n; ++i) {
            double s = a[i * n + j];
            for (std::size_t k = 0; k < j; ++k) s -= a[i * n + k] * a[j * n + k];
            a[i * n + j] = s / l;
        }
    }
    std::vector<double> y(n, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        double s = b[i];
        for (std::size_t k = 0; k < i; ++k) s -= a[i * n + k] * y[k];
        y[i] = s / a[i * n + i];
    }
    for (std::size_t ii = n; ii-- > 0;) {
        double s = y[ii];
        for (std::size_t k = ii + 1; k < n; ++k) s -= a[k * n + ii] * x[k];
        x[ii] = s / a[ii * n + ii];
    }
    return true;
}

/* ========================================================================= */
/* E01 · Floquet DTC scheduler (CW_31_21)                                     */
/* ========================================================================= */
#if CY_HAS_FLOQUET
struct SwarmSummary {
    float chi_median{0.0f};
    float coherence{0.0f};
};

SwarmSummary run_swarm(uint64_t seed, bool randomize_phi, uint32_t k, uint32_t warmup,
                       uint32_t measure) {
    using namespace cyber::frontier;
    FloquetSwarmState st{};
    st.active_lanes = 24;
    st.subharmonic_k = k;
    st.window = 12;
    st.coupling_k = 1.2f;
    st.chi_melt = 0.05f;
    st.melt_limit = 8;
    Rng rng(seed);
    for (uint32_t i = 0; i < st.active_lanes; ++i) {
        st.theta[i] = static_cast<float>(rng.uniform(0.0, 6.2831853));
        st.detune[i] = 0.0f;
    }
    for (uint32_t i = 0; i < st.active_lanes; ++i) {
        for (uint32_t j = 0; j < st.active_lanes; ++j) {
            if (i == j) continue;
            const float phi = randomize_phi ? static_cast<float>(rng.uniform(0.0, 6.2831853)) : 0.0f;
            floquet_set_pair(st, i, j, 1.0f, phi);
        }
    }
    for (uint32_t t = 0; t < warmup; ++t) step_floquet_swarm(st, true);

    std::vector<float> chis;
    chis.reserve(measure);
    double coh = 0.0;
    for (uint32_t t = 0; t < measure; ++t) {
        step_floquet_swarm(st, true);
        chis.push_back(st.chi_k);
        double c = 0.0, s = 0.0;
        for (uint32_t i = 0; i < st.active_lanes; ++i) {
            c += std::cos(static_cast<double>(st.theta[i]));
            s += std::sin(static_cast<double>(st.theta[i]));
        }
        coh += std::hypot(c, s) / static_cast<double>(st.active_lanes);
    }
    std::sort(chis.begin(), chis.end());
    SwarmSummary out;
    out.chi_median = chis[chis.size() / 2];
    out.coherence  = static_cast<float>(coh / measure);
    return out;
}
#endif

CaseResult case_e01_floquet_random_phase() {
#if !CY_HAS_FLOQUET
    return nodata_case("NODATA:frontier_floquet-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    /* Registration hook: the engine declares its execution class. */
    check(std::strcmp(floquet_execution_class(), "classical_cpu_deterministic") == 0,
          "E01 execution class is classical_cpu_deterministic");

    /* 1. AVX2 zero-trig matvec == independent double scalar oracle. */
    FloquetSwarmState st{};
    st.active_lanes = 24;
    st.coupling_k  = 1.2f;
    Rng rng(0xC0FFEEull);
    for (uint32_t i = 0; i < kMaxSwarmLanes; ++i) st.theta[i] = static_cast<float>(rng.uniform(0.0, 6.28));
    for (uint32_t i = 0; i < kMaxSwarmLanes; ++i) {
        for (uint32_t j = 0; j < kMaxSwarmLanes; ++j) {
            const std::size_t ij = static_cast<std::size_t>(i) * kMaxSwarmLanes + j;
            st.J_cos_phi[ij] = static_cast<float>(rng.uniform(-1.0, 1.0));
            st.J_sin_phi[ij] = static_cast<float>(rng.uniform(-1.0, 1.0));
        }
    }
    floquet_refresh_trig(st);
    alignas(32) std::array<float, kMaxSwarmLanes> f_avx{};
    alignas(32) std::array<float, kMaxSwarmLanes> f_sca{};
    floquet_coupling_avx2(st, f_avx.data());
    floquet_coupling_scalar(st, f_sca.data());
    if (g_break) f_avx[0] += 1.0f; /* deliberate defect: must FAIL the parity check */
    double max_diff = 0.0;
    for (uint32_t i = 0; i < kMaxSwarmLanes; ++i) {
        max_diff = std::max(max_diff, std::fabs(static_cast<double>(f_avx[i]) -
                                               static_cast<double>(f_sca[i])));
    }
    std::printf("  [e01] coupling max|avx2-oracle| = %.3e\n", max_diff);
    check(max_diff <= 1e-5, "E01 AVX2 coupling matches the scalar double oracle");

    /* 2. Subharmonic order parameter: locked vs random phi_ij. */
    const SwarmSummary locked     = run_swarm(0x1234ull, false, 2, 160, 64);
    const SwarmSummary randomized = run_swarm(0x1234ull, true, 2, 160, 64);
    std::printf("  [e01] chi_k locked=%.3e (coh %.3f) random=%.3e (coh %.3f)\n",
                locked.chi_median, locked.coherence, randomized.chi_median,
                randomized.coherence);
    check(locked.chi_median > 1.0e5f, "E01 locked swarm has a large subharmonic order parameter");
    check(locked.coherence > 0.90f, "E01 locked swarm is coherent");
    check(randomized.chi_median < 1.0e3f, "E01 random phi_ij collapses chi_k");
    check(randomized.coherence < 0.60f, "E01 random phi_ij destroys coherence");
    check(locked.chi_median > 100.0f * randomized.chi_median,
          "E01 chi_k collapse is non-vacuous (>100x)");
    check(locked.coherence > randomized.coherence + 0.30f,
          "E01 coherence collapse is non-vacuous");

    /* 3. The estimator itself: a random mean-phasor history gives chi_k = O(1). */
    Rng erng(0xABCDEFull);
    std::vector<float> null_chis;
    for (int trial = 0; trial < 200; ++trial) {
        FloquetSwarmState ns{};
        ns.active_lanes = 24;
        ns.window = 12;
        ns.subharmonic_k = 2;
        for (uint32_t r = 0; r < kMaxOrderWindow; ++r) {
            const double u = erng.uniform(0.0, 6.2831853);
            ns.hist_cos[r] = static_cast<float>(std::cos(u));
            ns.hist_sin[r] = static_cast<float>(std::sin(u));
        }
        ns.hist_fill = kMaxOrderWindow;
        ns.hist_pos = 0;
        for (uint32_t i = 0; i < ns.active_lanes; ++i) ns.theta[i] = static_cast<float>(erng.uniform(0.0, 6.28));
        floquet_refresh_trig(ns);
        floquet_update_order(ns);
        null_chis.push_back(ns.chi_k);
    }
    std::sort(null_chis.begin(), null_chis.end());
    const float null_median = null_chis[null_chis.size() / 2];
    std::printf("  [e01] estimator null median chi_k = %.3e\n", null_median);
    check(null_median < 10.0f, "E01 estimator returns O(1) for a random phasor history");

    /* 4. Magnus prethermal plateau gate. */
    FloquetSwarmState weak{};
    weak.active_lanes = 24;
    weak.subharmonic_k = 2;
    for (uint32_t i = 0; i < 24; ++i)
        for (uint32_t j = 0; j < 24; ++j)
            if (i != j) floquet_set_pair(weak, i, j, 0.01f, 0.0f);
    check(floquet_prethermal_plateau(weak), "E01 weak coupling is on the prethermal plateau");
    FloquetSwarmState strong{};
    strong.active_lanes = 24;
    strong.subharmonic_k = 2;
    for (uint32_t i = 0; i < 24; ++i)
        for (uint32_t j = 0; j < 24; ++j)
            if (i != j) floquet_set_pair(strong, i, j, 1.0f, 0.0f);
    check(!floquet_prethermal_plateau(strong), "E01 strong coupling leaves the plateau");
    check(floquet_drive_frequency(weak) > 0.0f, "E01 drive frequency is positive");
    check(floquet_coupling_norm(strong) > floquet_coupling_norm(weak),
          "E01 coupling norm orders strong > weak");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E02 · Bit-transposed PIMC (CW_31_22)                                       */
/* ========================================================================= */
#if CY_HAS_PIMC
cyber::frontier::PimcModel pimc_make_model(
    uint32_t n, const std::vector<float>& h,
    const std::vector<std::pair<uint32_t, uint32_t>>& edges,
    const std::vector<float>& J) {
    using namespace cyber::frontier;
    std::vector<std::vector<std::pair<uint32_t, float>>> adj(n);
    for (std::size_t e = 0; e < edges.size(); ++e) {
        const uint32_t a = edges[e].first;
        const uint32_t b = edges[e].second;
        adj[a].push_back({b, J[e]});
        if (b != a) adj[b].push_back({a, J[e]});
    }
    PimcModel m;
    m.num_vars = n;
    m.h_field = h;
    m.row_ptr.assign(n + 1, 0);
    for (uint32_t i = 0; i < n; ++i)
        m.row_ptr[i + 1] = m.row_ptr[i] + static_cast<uint32_t>(adj[i].size());
    for (uint32_t i = 0; i < n; ++i) {
        for (const auto& [j, jv] : adj[i]) {
            m.col_idx.push_back(j);
            m.J_val.push_back(jv);
        }
    }
    return m;
}

cyber::frontier::PimcModel pimc_make_ring(uint32_t n, float base_j, float base_h) {
    std::vector<float> h(n);
    std::vector<std::pair<uint32_t, uint32_t>> edges;
    std::vector<float> J;
    for (uint32_t i = 0; i < n; ++i) {
        h[i] = base_h * (static_cast<float>(i % 3) - 1.0f);
        edges.push_back({i, (i + 1) % n});
        J.push_back(base_j / static_cast<float>(1 + (i % 4)));
    }
    return pimc_make_model(n, h, edges, J);
}

double max_abs_vec(const std::vector<float>& a, const std::vector<float>& b) {
    double worst = 0.0;
    for (std::size_t i = 0; i < a.size() && i < b.size(); ++i)
        worst = std::max(worst, std::fabs(static_cast<double>(a[i]) -
                                         static_cast<double>(b[i])));
    return worst;
}
#endif

CaseResult case_e02_pimc_gamma0_ablation() {
#if !CY_HAS_PIMC
    return nodata_case("NODATA:frontier_pimc-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    const PimcModel m = pimc_make_ring(5, 1.0f, 0.0f);
    check(pimc_model_valid(m), "E02 ring model is valid");

    /* 1. q_EA: ~1 for a collapsed ring, ~-1 when the half-ring is frustrated. */
    PimcState collapsed;
    pimc_seed_state(m, collapsed, 7, false); /* every slice +1 */
    PimcState frustrated = collapsed;
    for (uint32_t i = 0; i < m.num_vars; ++i) frustrated.spins[i] = 0x0000FFFFu;
    const double q_c = pimc_q_ea_avx2(m, collapsed);
    const double q_f = pimc_q_ea_avx2(m, frustrated);
    std::printf("  [e02] q_EA collapsed=%.4f frustrated=%.4f\n", q_c, q_f);
    check(std::fabs(q_c - 1.0) < 1e-12, "E02 q_EA == 1 for a collapsed ring");
    check(q_f < -0.99, "E02 q_EA == -1 for a frustrated half-ring");
    check(q_c - q_f > 0.5, "E02 q_EA collapse is non-vacuous");

    for (uint64_t seed = 1; seed <= 8; ++seed) {
        PimcState st;
        pimc_seed_state(m, st, seed, true);
        check(pimc_q_ea_avx2(m, st) == pimc_q_ea_scalar(m, st),
              "E02 q_EA AVX2 == scalar popcount oracle (exact)");
    }

    /* 2. Gamma_0 = 0 ablation: no worldline tunnelling bonds at all. */
    check(pimc_bond_probability(1.0, 0.0, kPimcSlices) == 1.0,
          "E02 Gamma=0 gives p_bond == 1 (no tunnelling bonds)");
    const double p_tunnel = pimc_bond_probability(1.0, 64.0, kPimcSlices);
    check(p_tunnel > 0.0 && p_tunnel < 0.5, "E02 Gamma>0 gives 0 < p_bond < 0.5");
    check(pimc_bond_probability(1.0, 8.0, kPimcSlices) < 1.0,
          "E02 Gamma>0 strictly reduces the bonding probability");
    check(pimc_j_perp(1.0, 0.0, kPimcSlices) > pimc_j_perp(1.0, 8.0, kPimcSlices),
          "E02 Gamma=0 has the stiffer Trotter coupling (ablation is real)");
    check(pimc_gamma_at(8.0, 0.0, 0.5) == 4.0, "E02 linear Gamma schedule");
    check(pimc_bond_probability(1.0, 8.0, kPimcSlices) ==
              1.0 - std::tanh(8.0 / kPimcSlices),
          "E02 p_bond == 1 - tanh(beta*Gamma/P)");

    /* 2b. Metropolis acceptance is a probability in [0, 1] and satisfies the
     *     detailed-balance ratio A(dE) / A(-dE) = exp(-dE). */
    for (double scaled : {-1e6, -8.0, -1.0, -1e-9, 0.0, 1e-9, 1.0, 8.0, 1e6}) {
        const double a = pimc_metropolis_acceptance(scaled);
        check(a >= 0.0 && a <= 1.0,
              "E02 Metropolis acceptance is a probability in [0, 1]");
    }
    check(pimc_metropolis_acceptance(0.0) == 1.0,
          "E02 acceptance at zero energy change is exactly 1");
    check(pimc_metropolis_acceptance(-5.0) == 1.0,
          "E02 downhill cluster flips are always accepted");
    for (double de : {0.25, 1.0, 3.5, 12.0}) {
        const double ratio = pimc_metropolis_acceptance(de) /
                             pimc_metropolis_acceptance(-de);
        check(std::fabs(ratio - std::exp(-de)) <= 1e-12,
              "E02 acceptance ratio equals the Boltzmann factor (detailed balance)");
    }
    check(pimc_metropolis_acceptance(std::numeric_limits<double>::quiet_NaN()) == 0.0,
          "E02 non-finite acceptance is a typed refusal (0), never a silent accept");

    /* 3. AVX2 bit-transposed field/energy == scalar [tau][i] oracle. */
    PimcState st;
    pimc_seed_state(m, st, 123, true);
    std::vector<int8_t> tau_major;
    pimc_expand_tau_major(m, st, tau_major);
    double worst_field = 0.0;
    double worst_energy = 0.0;
    for (uint32_t tau : {0u, 7u, 31u}) {
        std::vector<float> fa(m.num_vars), fs(m.num_vars);
        pimc_local_field_avx2(m, st, tau, fa.data());
        pimc_local_field_scalar(m, tau_major.data(), tau, fs.data());
        worst_field = std::max(worst_field, max_abs_vec(fa, fs));
        worst_energy = std::max(worst_energy,
                                std::fabs(pimc_slice_energy_avx2(m, st, tau) -
                                          pimc_slice_energy_scalar(m, tau_major.data(), tau)));
    }
    std::printf("  [e02] field max|dH| = %.3e energy max|dE| = %.3e\n", worst_field,
                worst_energy);
    check(worst_field < 1e-4, "E02 AVX2 local field matches the scalar oracle");
    check(worst_energy < 1e-3, "E02 AVX2 slice energy matches the scalar oracle");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E03 · Magnetic CTQW (CW_31_23)                                             */
/* ========================================================================= */
#if CY_HAS_CTQW
cyber::frontier::MagneticCsr ctqw_cycle(uint32_t n, cyber::frontier::CtqwEdgeKind kind,
                                        const std::vector<double>& potentials) {
    using namespace cyber::frontier;
    std::vector<MagneticEdge> edges;
    for (uint32_t i = 0; i < n; ++i) edges.push_back(MagneticEdge{i, (i + 1u) % n, 1.0, kind});
    return build_magnetic_csr(n, edges, potentials);
}

double ctqw_l2(const std::vector<double>& are, const std::vector<double>& aim,
               const std::vector<double>& bre, const std::vector<double>& bim) {
    double acc = 0.0;
    for (std::size_t i = 0; i < are.size() && i < bre.size(); ++i) {
        const double dr = are[i] - bre[i];
        const double di = aim[i] - bim[i];
        acc += dr * dr + di * di;
    }
    return std::sqrt(acc);
}

std::vector<double> normalized(std::vector<double> v) {
    double n2 = 0.0;
    for (double x : v) n2 += x * x;
    const double inv = 1.0 / std::sqrt(n2);
    for (double& x : v) x *= inv;
    return v;
}
#endif

CaseResult case_e03_ctqw_unitarity_and_phi0() {
#if !CY_HAS_CTQW
    return nodata_case("NODATA:frontier_ctqw-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    const std::vector<double> potentials{0.4, -0.15, 0.25, -0.3, 0.1, -0.05};
    const MagneticCsr H = ctqw_cycle(6, CtqwEdgeKind::DirectedCall, potentials);
    std::vector<double> re = normalized({1.0, 0.0, 0.0, 0.0, 0.0, 0.0});
    std::vector<double> im(6, 0.0);

    /* 1. Unitarity: measured norm error below the double target at every t. */
    double worst = 0.0;
    for (double t : {0.1, 0.5, 1.0, 2.0, 5.0}) {
        const CtqwResult r = evolve_ctqw_chebyshev(H, re, im, t);
        check(r.ok, "E03 propagator reports a measured norm below the floor");
        check(r.l2_norm_error < kCtqwDoubleUnitarityTarget,
              "E03 l2 norm error < 1e-9 (double path)");
        check(r.bessel_tail_bound < 1e-8, "E03 Bessel tail bound is small at the chosen K");
        worst = std::max(worst, r.l2_norm_error);
    }
    std::printf("  [e03] worst norm error across t = %.3e\n", worst);

    /* 1b. Independent dense Taylor oracle for exp(-i H t) psi(0): rebuild H
     *     from the scaled CSR and sum the exponential series in double. */
    {
        const uint32_t n = H.num_nodes;
        std::vector<double> hr(n * n, 0.0), hi(n * n, 0.0);
        for (uint32_t u = 0; u < n; ++u) {
            hr[u * n + u] = H.a * H.diag_re[u] + H.b;
            for (uint32_t e = H.row_ptr[u]; e < H.row_ptr[u + 1]; ++e) {
                const uint32_t v = H.col_idx[e];
                hr[u * n + v] += H.a * H.w_re[e];
                hi[u * n + v] += H.a * H.w_im[e];
            }
        }
        const double t_ref = 0.1;
        std::vector<double> tr = re, ti = im; /* H^k psi(0) */
        std::vector<double> sr = re, si = im; /* running Taylor sum */
        double coeff = 1.0;                  /* t^k / k! */
        for (int k = 1; k <= 40; ++k) {
            std::vector<double> nr(n, 0.0), ni(n, 0.0);
            for (uint32_t u = 0; u < n; ++u)
                for (uint32_t v = 0; v < n; ++v) {
                    nr[u] += hr[u * n + v] * tr[v] - hi[u * n + v] * ti[v];
                    ni[u] += hr[u * n + v] * ti[v] + hi[u * n + v] * tr[v];
                }
            tr.swap(nr);
            ti.swap(ni);
            coeff *= t_ref / static_cast<double>(k);
            double cr = 0.0, ci = 0.0; /* (-i)^k * t^k / k! */
            switch (k & 3) {
                case 0: cr = coeff; break;
                case 1: ci = -coeff; break;
                case 2: cr = -coeff; break;
                default: ci = coeff; break;
            }
            for (uint32_t u = 0; u < n; ++u) {
                sr[u] += cr * tr[u] - ci * ti[u];
                si[u] += cr * ti[u] + ci * tr[u];
            }
        }
        const CtqwResult r_ref = evolve_ctqw_chebyshev(H, re, im, t_ref);
        const double oracle_diff = ctqw_l2(sr, si, r_ref.psi_re, r_ref.psi_im);
        std::printf("  [e03] dense Taylor oracle |dpsi| = %.3e\n", oracle_diff);
        check(r_ref.ok, "E03 reference-time propagation is unitary");
        check(oracle_diff < 1e-10,
              "E03 Chebyshev propagator matches the dense Taylor oracle (< 1e-10)");
    }

    /* Negative time is the inverse map. */
    const CtqwResult back_neg = evolve_ctqw_chebyshev(H, re, im, -1.0);
    const CtqwResult back = evolve_ctqw_chebyshev(H, back_neg.psi_re, back_neg.psi_im, 1.0);
    check(back_neg.ok && back.ok, "E03 negative-time evolution is unitary");
    check(ctqw_l2(back.psi_re, back.psi_im, re, im) < 1e-10,
          "E03 evolve(-t) then evolve(+t) returns the input");

    /* AVX2 split-SoA path == scalar path. */
    if (ctqw_avx2_available()) {
        CtqwOptions opt;
        opt.use_avx2 = false;
        const CtqwResult rs = evolve_ctqw_chebyshev(H, re, im, 0.8, opt);
        const CtqwResult ra = evolve_ctqw_chebyshev(H, re, im, 0.8);
        check(!rs.avx2_path, "E03 scalar path is selected when requested");
        check(ctqw_l2(rs.psi_re, rs.psi_im, ra.psi_re, ra.psi_im) < 1e-12,
              "E03 AVX2 complex FMA == scalar path");
    } else {
        std::printf("  [e03] NODATA:ctqw-avx2-unavailable (parity sub-check skipped)\n");
    }

    /* 2. Contradicts cancellation: a pi-phase edge cancels where +1 adds. */
    std::vector<double> cre = normalized({1.0, 1.0, 0.0, 0.0});
    std::vector<double> cim(4, 0.0);
    const MagneticCsr add = build_magnetic_csr(
        4, {{0, 3, 1.0, CtqwEdgeKind::Structural}, {1, 3, 1.0, CtqwEdgeKind::Structural}});
    const MagneticCsr cancel = build_magnetic_csr(
        4, {{0, 3, 1.0, CtqwEdgeKind::Structural}, {1, 3, 1.0, CtqwEdgeKind::Contradicts}});
    const CtqwResult ra = evolve_ctqw_chebyshev(add, cre, cim, 0.05);
    const CtqwResult rb = evolve_ctqw_chebyshev(cancel, cre, cim, 0.05);
    const double amp_add = std::hypot(ra.psi_re[3], ra.psi_im[3]);
    const double amp_cancel = std::hypot(rb.psi_re[3], rb.psi_im[3]);
    std::printf("  [e03] contradicts amp_add=%.3e amp_cancel=%.3e\n", amp_add, amp_cancel);
    check(ra.ok && rb.ok, "E03 both interference variants are unitary");
    check(amp_add > 1e-3, "E03 positive-path amplitude populates the sink");
    check(amp_cancel < 0.05 * amp_add, "E03 Contradicts edge cancels the positive path");

    /* 3. phi = 0 null: dephased structural graph has zero imaginary weight. */
    const MagneticCsr dephased = ctqw_cycle(6, CtqwEdgeKind::Structural, potentials);
    check(std::fabs(H.a - dephased.a) < 1e-12 && std::fabs(H.b - dephased.b) < 1e-12,
          "E03 dephased null keeps the same spectral scale (equal-SpMV control)");
    double chiral_im = 0.0;
    double dephased_im = 0.0;
    for (std::size_t e = 0; e < H.w_im.size(); ++e) chiral_im = std::max(chiral_im, std::fabs(H.w_im[e]));
    for (std::size_t e = 0; e < dephased.w_im.size(); ++e)
        dephased_im = std::max(dephased_im, std::fabs(dephased.w_im[e]));
    check(chiral_im > 1e-3, "E03 directed-call edges carry a chiral imaginary phase");
    check(dephased_im == 0.0, "E03 phi = 0 null has exactly zero imaginary weight");
    std::vector<double> times;
    for (int s = 1; s <= 8; ++s) times.push_back(0.15 * s);
    const CtqwScoreResult sc = ctqw_time_averaged_score(H, re, im, times);
    const CtqwScoreResult sd = ctqw_time_averaged_score(dephased, re, im, times);
    double l1 = 0.0;
    for (std::uint32_t i = 0; i < 6; ++i) l1 += std::fabs(sc.score[i] - sd.score[i]);
    check(l1 > 1e-2, "E03 chiral phases change the time-averaged score (non-vacuous)");

    /* Registration hook: capability stays NoData until a shipped call path. */
    double err = std::numeric_limits<double>::infinity();
    check(ctqw_self_check(&err), "E03 in-process self-check ran the real propagator");
    check(err < kCtqwDoubleUnitarityTarget, "E03 self-check norm error < 1e-9");
    const cyber::capability::Capability cap = ctqw_capability();
    check(cap.state == cyber::capability::CapState::NoData,
          "E03 registration hook stays NoData (no shipped call path)");
    check(cap.probe == cyber::capability::ProbeKind::CallPath, "E03 probe kind is CallPath");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E04 · Vlasov-Debye plasma + tokamak q(r) (CW_31_24)                        */
/* ========================================================================= */
#if CY_HAS_PLASMA
std::vector<cyber::frontier::DebyeEdge> debye_context_graph(uint32_t n) {
    using namespace cyber::frontier;
    std::vector<DebyeEdge> edges;
    for (uint32_t i = 0; i + 1 < n; ++i)
        edges.push_back({i, i + 1, 1.0f + 0.1f * static_cast<float>(i % 5)});
    for (uint32_t k = 0; k < n; ++k) {
        const uint32_t i = (7 * k + 3) % n;
        const uint32_t j = (11 * k + 5) % n;
        if (i != j) edges.push_back({i, j, 0.5f + 0.05f * static_cast<float>(k % 7)});
    }
    return edges;
}
#endif

CaseResult case_e04_debye_and_tokamak_nodata() {
#if !CY_HAS_PLASMA
    return nodata_case("NODATA:frontier_plasma-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    /* 1. Debye-screened CG solve vs an independent dense Cholesky oracle. */
    const uint32_t n = 32;
    const DebyeBuild build = make_debye_operator(n, 2.0, debye_context_graph(n));
    check(build.ok, "E04 Debye operator builds from the context graph");
    check(build.op.valid(), "E04 Debye operator is structurally valid (SPD)");
    if (build.ok) {
        std::vector<float> rho(n);
        for (uint32_t i = 0; i < n; ++i)
            rho[i] = static_cast<float>(std::sin(1.3 * i) + 0.5 * std::cos(0.7 * i));
        std::vector<double> b(rho.begin(), rho.end());
        std::vector<double> oracle;
        const bool chol_ok = dense_cholesky_solve(build.op.dense_double(), b, n, oracle);
        check(chol_ok, "E04 dense Cholesky oracle succeeds (operator is SPD)");
        if (chol_ok) {
            double worst = 0.0;
            for (int variant = 0; variant < 2; ++variant) {
                DebyeCgConfig cfg;
                cfg.max_iterations = 16;
                cfg.tolerance = 1e-7;
                cfg.use_avx2 = (variant == 0);
                const DebyeCgResult res = debye_cg_solve(build.op, rho, cfg);
                check(res.converged, variant == 0 ? "E04 AVX2 CG converges"
                                                  : "E04 scalar CG converges");
                check(res.iterations <= kMaxCgIterations, "E04 CG respects k_cg <= 16");
                check(res.used_avx2 == (variant == 0 && plasma_avx2_available()),
                      "E04 CG reports the path it actually used");
                double max_err = 0.0;
                for (uint32_t i = 0; i < n; ++i)
                    max_err = std::max(max_err, std::fabs(static_cast<double>(res.phi[i]) - oracle[i]));
                worst = std::max(worst, max_err);
                std::printf("  [e04] path=%s iters=%u rr=%.3e max|dphi|=%.3e\n",
                            variant == 0 ? "avx2" : "scalar", res.iterations,
                            res.relative_residual, max_err);
            }
            check(worst <= 1e-5, "E04 CG matches the dense solve within 1e-5");
        }
    }

    /* 2. Tokamak gate fails closed when memory is unmeasured. */
    TokamakInputs in; /* mem_measured = false */
    TokamakVerdict v = evaluate_tokamak_confinement(in);
    check(!v.admit_allowed, "E04 Tokamak refuses admission on unmeasured memory");
    check(v.reason == "NODATA:memory-unmeasured",
          "E04 Tokamak reason is exactly NODATA:memory-unmeasured");

    in.mem_measured = true;
    in.mem_target_bytes = 2147483648.0;
    in.mem_headroom_bytes = 2147483648.0;
    in.active_lanes = 12.0;
    in.max_lanes = 24.0;
    in.seals_per_min = 100.0;
    v = evaluate_tokamak_confinement(in);
    check(v.admit_allowed && v.q_safety > kTokamakSafetyMargin && v.reason == "CONFINED",
          "E04 Tokamak admits when q > 1.25");
    in.active_lanes = 1.0;
    in.seals_per_min = 0.1;
    in.wait_edges = 24.0;
    v = evaluate_tokamak_confinement(in);
    check(!v.admit_allowed && v.q_safety < kTokamakSafetyMargin &&
              v.reason.rfind("THROTTLE", 0) == 0,
          "E04 Tokamak throttles when q < 1.25");
    const TokamakSafetyFactor sf = tokamak_safety_factor(0.5, 100.0, 1.0, 1.0);
    check(sf.ok && std::fabs(sf.q - 50.0) < 1e-12, "E04 q(r) = r B_phi / (R0 B_theta)");
    const TokamakSafetyFactor bad = tokamak_safety_factor(
        0.5, std::numeric_limits<double>::quiet_NaN(), 1.0, 1.0);
    check(!bad.ok && bad.reason == "NODATA:toroidal-field-unmeasured",
          "E04 q(r) refuses unmeasured inputs with a typed reason");

    /* 3. Landau echo damper: 0 < w < 1 and k = 0 is typed absence. */
    const LandauDamping d = landau_echo_damping(1.0, 1.0, 1.0, 0.1);
    check(d.ok && d.gamma_L < 0.0 && d.weight > 0.0 && d.weight < 1.0,
          "E04 Landau echo weight damps (0 < w < 1)");
    const LandauDamping bad_d = landau_echo_damping(0.0, 1.0, 1.0, 0.1);
    check(!bad_d.ok && bad_d.reason == "NODATA:wavenumber-unmeasured",
          "E04 Landau refuses k = 0 with a typed reason");
    /* Null ablation: dt = 0 switches the damper off (weight == 1). */
    const LandauDamping null_d = landau_echo_damping(1.0, 1.0, 1.0, 0.0);
    check(null_d.ok && null_d.weight == 1.0,
          "E04 dt = 0 null ablation removes the damping (weight == 1)");
    check(d.weight < null_d.weight, "E04 damping measurably degrades the echo weight");

    /* 4. Boris magnetic sub-step is a rotation (|v| preserved). */
    BorisState bst{};
    bst.v[0] = 1.0;
    bst.v[1] = 0.2;
    bst.v[2] = -0.3;
    const double B[3] = {0.3, -0.4, 0.5};
    const double E0[3] = {0.0, 0.0, 0.0};
    const double v_before = std::sqrt(bst.v[0] * bst.v[0] + bst.v[1] * bst.v[1] +
                                     bst.v[2] * bst.v[2]);
    const BorisState bst_before = bst;
    check(boris_push(bst, 2.0, E0, B, 0.05), "E04 Boris step runs");
    const double v_after = std::sqrt(bst.v[0] * bst.v[0] + bst.v[1] * bst.v[1] +
                                    bst.v[2] * bst.v[2]);
    check(std::fabs(v_after - v_before) < 1e-12,
          "E04 Boris magnetic sub-step preserves |v| (rotation)");

    /* Null ablation: the explicit Euler velocity step on the same fields is
     * not a rotation, so |v| drifts measurably. */
    BorisState eu = bst_before;
    {
        const double dt = 0.05;
        const double qm = 2.0;
        const double cross[3] = {
            eu.v[1] * B[2] - eu.v[2] * B[1],
            eu.v[2] * B[0] - eu.v[0] * B[2],
            eu.v[0] * B[1] - eu.v[1] * B[0]};
        for (int i = 0; i < 3; ++i) eu.v[i] += qm * (E0[i] + cross[i]) * dt;
    }
    const double v_euler = std::sqrt(eu.v[0] * eu.v[0] + eu.v[1] * eu.v[1] +
                                    eu.v[2] * eu.v[2]);
    check(std::fabs(v_euler - v_before) > 1e-3,
          "E04 Euler null ablation measurably changes |v| (Boris effect is real)");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E05 · SO(8) Wilson loop (CW_31_25)                                         */
/* ========================================================================= */
#if CY_HAS_WILSON
void so8_random_generator(Rng& rng, double A[8][8], double scale) {
    for (int i = 0; i < 8; ++i)
        for (int j = 0; j < 8; ++j) A[i][j] = 0.0;
    for (int i = 0; i < 8; ++i)
        for (int j = i + 1; j < 8; ++j) {
            const double v = scale * rng.gauss();
            A[i][j] = v;
            A[j][i] = -v;
        }
}

cyber::frontier::So8Double so8_random_element(Rng& rng, double scale) {
    double A[8][8];
    so8_random_generator(rng, A, scale);
    const cyber::frontier::So8DoubleResult r = cyber::frontier::cayley_so8_double(A);
    return r.link;
}
#endif

CaseResult case_e05_so8_gauge_invariance() {
#if !CY_HAS_WILSON
    return nodata_case("NODATA:frontier_wilson-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    /* 1. Cayley image is orthogonal; a symmetric generator is refused. */
    Rng rng(99);
    double A[8][8];
    so8_random_generator(rng, A, 0.5);
    const So8LinkResult link = cayley_so8(A);
    check(link.ok, "E05 Cayley accepts an antisymmetric generator");
    check(so8_orthogonality_error(link.link) < 1e-5,
          "E05 Cayley image is orthogonal (U^T U = I)");
    A[0][1] = 1.0;
    A[1][0] = 1.0; /* symmetric */
    const So8LinkResult bad = cayley_so8(A);
    check(!bad.ok && bad.reason == "NODATA:generator-not-antisymmetric",
          "E05 Cayley refuses a non-antisymmetric generator (typed NODATA)");

    /* 2. Exact gauge invariance of S_W under local SO(8) relabelling. */
    std::vector<So8Double> links;
    std::vector<So8Double> gauge;
    for (int i = 0; i < 4; ++i) {
        links.push_back(so8_random_element(rng, 0.6));
        gauge.push_back(so8_random_element(rng, 0.5));
    }
    std::vector<So8Double> transformed(4);
    for (int i = 0; i < 4; ++i) {
        const So8Double g_head = gauge[static_cast<std::size_t>((i + 1) % 4)];
        const So8Double g_tail = so8_transpose_double(gauge[static_cast<std::size_t>(i)]);
        transformed[static_cast<std::size_t>(i)] =
            mul_so8_double(mul_so8_double(g_head, links[static_cast<std::size_t>(i)]), g_tail);
    }
    const WilsonAction before = wilson_action_double(links);
    const WilsonAction after = wilson_action_double(transformed);
    check(before.ok && after.ok, "E05 double Wilson action computes");
    const double gauge_err = std::fabs(before.s_w - after.s_w);
    std::printf("  [e05] gauge-invariance |dS_W| = %.3e (S_W=%.3e)\n", gauge_err, before.s_w);
    check(gauge_err < 1e-6, "E05 S_W invariant under random SO(8) vertex gauges (< 1e-6)");
    check(before.s_w >= -1e-12, "E05 S_W >= 0 for an SO(8) holonomy");
    check(std::fabs(before.s_w - before.s_w_frobenius) < 1e-6,
          "E05 Frobenius identity S_W = ||H-I||_F^2 / 16 holds");

    /* 3. Non-vacuity: inconsistent per-link gauges change S_W. */
    std::vector<So8Double> inconsistent(4);
    for (int i = 0; i < 4; ++i) {
        const So8Double& g = gauge[static_cast<std::size_t>(i)];
        inconsistent[static_cast<std::size_t>(i)] =
            mul_so8_double(mul_so8_double(g, links[static_cast<std::size_t>(i)]),
                           so8_transpose_double(g));
    }
    const WilsonAction inc = wilson_action_double(inconsistent);
    check(std::fabs(inc.s_w - before.s_w) > 1e-3,
          "E05 inconsistent gauges change S_W (gauge test is non-vacuous)");

    /* 4. A non-orthogonal U breaks S_W >= 0 and the Frobenius identity. */
    std::vector<So8Double> bad_links{So8Double::identity()};
    bad_links[0].m[0][0] = 1.5;
    const WilsonAction bad_action = wilson_action_double(bad_links);
    check(bad_action.s_w < 0.0, "E05 non-orthogonal U yields S_W < 0 (non-vacuity)");
    check(std::fabs(bad_action.s_w - bad_action.s_w_frobenius) > 1e-3,
          "E05 non-orthogonal U breaks the Frobenius identity");
    check(bad_action.holonomy_orthogonality_error > 0.5,
          "E05 non-orthogonal U is detected by the orthogonality error");

    /* 5. Non-Abelian vs Abelian cycle, and AVX2 == scalar == double. */
    double A1[8][8], A2[8][8], A3[8][8];
    for (int i = 0; i < 8; ++i)
        for (int j = 0; j < 8; ++j) { A1[i][j] = A2[i][j] = A3[i][j] = 0.0; }
    A1[0][1] = 0.6;  A1[1][0] = -0.6;
    A2[2][3] = 0.6;  A2[3][2] = -0.6;
    A3[1][2] = 0.6;  A3[2][1] = -0.6;
    const So8Double U = cayley_so8_double(A1).link;
    const So8Double V = cayley_so8_double(A2).link;
    const So8Double W = cayley_so8_double(A3).link;
    const std::vector<So8Double> abelian{U, V, so8_transpose_double(U), so8_transpose_double(V)};
    const std::vector<So8Double> nonabelian{U, W, so8_transpose_double(U), so8_transpose_double(W)};
    const WilsonAction ra = wilson_action_double(abelian);
    const WilsonAction rn = wilson_action_double(nonabelian);
    check(ra.ok && std::fabs(ra.s_w) < 1e-9, "E05 commutative cycle gives S_W ~ 0");
    check(rn.ok && rn.s_w > 1e-4, "E05 non-commuting cycle gives S_W > 0");
    check(rn.s_w > ra.s_w + 1e-4, "E05 non-Abelian action exceeds the Abelian control");
    const std::vector<LinkMatrixSO8> nf{
        so8_to_float(U), so8_to_float(W), so8_to_float(so8_transpose_double(U)),
        so8_to_float(so8_transpose_double(W))};
    const WilsonAction rv = wilson_action_avx2(nf);
    const WilsonAction rs = wilson_action_scalar(nf);
    check(rv.ok && rs.ok, "E05 float Wilson paths compute");
    check(std::fabs(rv.s_w - rn.s_w) < 1e-4, "E05 AVX2 Wilson action matches the double oracle");
    check(std::fabs(rv.s_w - rs.s_w) < 1e-5, "E05 AVX2 Wilson action matches the scalar twin");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E06 · Connes-Kreimer Hopf renormalization (CW_31_26)                       */
/* ========================================================================= */
#if CY_HAS_HOPF
cyber::frontier::HopfContextTree hopf_nested_tree() {
    using namespace cyber::frontier;
    HopfContextTree t;
    t.num_nodes = 4;
    t.parent = {1, 3, 3, UINT32_MAX};
    t.pinned.assign(4, 0);
    t.phi_bits.assign(4 * kHopfWords, 0);
    t.phi_bits[0 * kHopfWords] = 0b110; /* {B, C} */
    t.phi_bits[1 * kHopfWords] = 0b001; /* {A}    */
    t.phi_bits[2 * kHopfWords] = 0b011; /* {A, B} */
    t.phi_bits[3 * kHopfWords] = 0b100; /* {C}    */
    t.token_count.assign(4, 1);
    (void)hopf_build_csr(t);
    return t;
}

cyber::frontier::HopfContextTree hopf_random_tree(Rng& rng, uint32_t n) {
    using namespace cyber::frontier;
    HopfContextTree t;
    t.num_nodes = n;
    t.parent.assign(n, UINT32_MAX);
    for (uint32_t i = 0; i + 1 < n; ++i) {
        const uint32_t span = (n - 1) - i;
        t.parent[i] = i + 1 + static_cast<uint32_t>(rng.next() % span);
    }
    t.pinned.assign(n, 0);
    t.phi_bits.assign(static_cast<std::size_t>(n) * kHopfWords, 0);
    t.token_count.assign(n, 0);
    for (uint32_t i = 0; i < n; ++i) {
        t.pinned[i] = (rng.next() % 5 == 0) ? 1 : 0;
        t.token_count[i] = 1 + (rng.next() % 64);
        for (std::size_t w = 0; w < kHopfWords; ++w) {
            t.phi_bits[static_cast<std::size_t>(i) * kHopfWords + w] =
                (rng.next() % 3 == 0) ? 0 : rng.next();
        }
    }
    (void)hopf_build_csr(t);
    return t;
}

cyber::frontier::HopfContextTree hopf_flatten_to_chain(const cyber::frontier::HopfContextTree& t) {
    using namespace cyber::frontier;
    HopfContextTree c;
    c.num_nodes = t.num_nodes;
    c.parent.assign(t.num_nodes, UINT32_MAX);
    for (uint32_t i = 0; i + 1 < t.num_nodes; ++i) c.parent[i] = i + 1;
    c.pinned.assign(t.num_nodes, 0);
    c.phi_bits = t.phi_bits;
    c.token_count.assign(t.num_nodes, 1);
    (void)hopf_build_csr(c);
    return c;
}

uint64_t hopf_total_bits(const std::vector<uint64_t>& words) {
    uint64_t n = 0;
    for (uint64_t w : words) n += static_cast<uint64_t>(std::popcount(w));
    return n;
}
#endif

CaseResult case_e06_birkhoff_exact_recon() {
#if !CY_HAS_HOPF
    return nodata_case("NODATA:frontier_hopf-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    /* 1. Explicit nested-overlap tree: exact, disjoint reconstruction. */
    HopfContextTree t = hopf_nested_tree();
    check(hopf_validate(t), "E06 nested tree layout validates");
    check(renormalize_hopf_tree(t, false), "E06 nested tree renormalizes");
    check(hopf_birkhoff_exact(t), "E06 nested tree satisfies exact Birkhoff reconstruction");
    for (uint32_t u = 0; u < t.num_nodes; ++u) {
        for (std::size_t w = 0; w < kHopfWords; ++w) {
            const std::size_t b = static_cast<std::size_t>(u) * kHopfWords + w;
            check((t.counterterm[b] | t.renorm_bits[b]) == t.phi_bits[b],
                  "E06 counterterm | renorm == phi at every word");
            check((t.counterterm[b] & t.renorm_bits[b]) == 0,
                  "E06 counterterm & renorm == 0 (disjoint)");
        }
    }
    HopfContextTree corrupted = t;
    corrupted.renorm_bits[0] ^= 1ull;
    check(!hopf_birkhoff_exact(corrupted), "E06 corrupted hot context is rejected");

    /* 2. Linear DP == naive admissible-cut oracle on random small trees. */
    Rng rng(0xE06B17);
    uint64_t total_cuts = 0;
    uint32_t pinned_total = 0;
    uint32_t pinned_kept = 0;
    for (int trial = 0; trial < 20; ++trial) {
        const uint32_t n = 1 + static_cast<uint32_t>(trial % 8);
        HopfContextTree rt = hopf_random_tree(rng, n);
        const bool use_avx2 = hopf_avx2_available() && ((trial & 1) == 0);
        const HopfDifferential d = hopf_differential(rt, use_avx2);
        check(d.status == HopfStatus::Ok, "E06 cut-oracle differential status is Ok");
        check(d.differing_positions == 0, "E06 linear DP == admissible-cut oracle (0 bit diffs)");
        check(d.compared_words == static_cast<uint64_t>(n) * kHopfWords,
              "E06 differential compared every word");
        total_cuts += d.admissible_cuts;
        check(renormalize_hopf_tree(rt, use_avx2), "E06 random tree renormalizes");
        const HopfRenormStats s = hopf_stats(rt);
        check(s.birkhoff_exact, "E06 random tree Birkhoff exact");
        pinned_total += s.pinned_nodes;
        pinned_kept += s.pinned_preserved;
    }
    check(total_cuts > 0, "E06 cut oracle enumerated admissible cuts");
    check(pinned_total > 0, "E06 pinned invariants were exercised");
    check(pinned_kept == pinned_total, "E06 pinned invariants survive 100%");

    /* 3. Flattening destroys hierarchical dedup. */
    HopfContextTree tree = hopf_nested_tree();
    HopfContextTree chain = hopf_flatten_to_chain(tree);
    check(renormalize_hopf_tree(tree, false), "E06 tree renormalizes");
    check(renormalize_hopf_tree(chain, false), "E06 flattened chain renormalizes");
    const uint64_t tree_ct = hopf_total_bits(tree.counterterm);
    const uint64_t tree_rn = hopf_total_bits(tree.renorm_bits);
    const uint64_t chain_ct = hopf_total_bits(chain.counterterm);
    const uint64_t chain_rn = hopf_total_bits(chain.renorm_bits);
    std::printf("  [e06] tree ct=%llu rn=%llu | chain ct=%llu rn=%llu\n",
                static_cast<unsigned long long>(tree_ct),
                static_cast<unsigned long long>(tree_rn),
                static_cast<unsigned long long>(chain_ct),
                static_cast<unsigned long long>(chain_rn));
    check(tree_ct > 0, "E06 nested tree has redundant bits to archive");
    check(chain_ct > tree_ct, "E06 flattening retains more duplicate bits");
    check(tree_rn > chain_rn, "E06 hierarchy keeps more unique bits");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E07 · Tropical Howard + F2 TDA (CW_31_27)                                 */
/* ========================================================================= */
#if CY_HAS_TROPICAL
std::vector<cyber::frontier::Simplex> tda_tetra_shell() {
    using namespace cyber::frontier;
    std::vector<Simplex> shell;
    for (uint32_t v = 0; v < 4; ++v) shell.push_back(Simplex{0, {v, 0, 0, 0}, 0.0});
    for (uint32_t u = 0; u < 4; ++u)
        for (uint32_t v = u + 1; v < 4; ++v) shell.push_back(Simplex{1, {u, v, 0, 0}, 0.0});
    for (uint32_t u = 0; u < 4; ++u)
        for (uint32_t v = u + 1; v < 4; ++v)
            for (uint32_t w = v + 1; w < 4; ++w)
                shell.push_back(Simplex{2, {u, v, w, 0}, 0.0});
    return shell;
}
#endif

CaseResult case_e07_euler_and_howard_karp() {
#if !CY_HAS_TROPICAL
    return nodata_case("NODATA:frontier_tropical_tda-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    /* 1. Howard == Karp on structured and random digraphs. */
    {
        const std::vector<TropicalEdge> e{{0, 1, 1.0}, {1, 0, 3.0}};
        const TropicalResult r = tropical_eigenvalue(2, e);
        check(std::fabs(r.lambda_trop - 2.0) <= 1e-12, "E07 Howard 2-cycle lambda == 2");
        check(std::fabs(karp_max_cycle_mean(2, e) - 2.0) <= 1e-12, "E07 Karp 2-cycle == 2");
    }
    {
        const std::vector<TropicalEdge> e{{0, 1, 1.0}, {1, 0, 1.0}, {2, 3, 9.0}, {3, 2, 1.0}};
        const TropicalResult r = tropical_eigenvalue(4, e);
        check(std::fabs(r.lambda_trop - 5.0) <= 1e-12, "E07 Howard picks the max cycle mean");
        check(std::fabs(karp_max_cycle_mean(4, e) - 5.0) <= 1e-12, "E07 Karp picks the max cycle mean");
    }
    {
        const std::vector<TropicalEdge> e{{0, 1, 1.0}, {1, 2, 2.0}};
        const TropicalResult r = tropical_eigenvalue(3, e);
        check(!r.has_cycle && r.lambda_trop == -std::numeric_limits<double>::infinity(),
              "E07 acyclic graph has no tropical eigenvalue (-inf)");
    }
    Rng rng(0xE07A11CEull);
    uint32_t cyclic = 0;
    for (uint32_t trial = 0; trial < 20; ++trial) {
        const uint32_t n = 2 + static_cast<uint32_t>(rng.next() % 10);
        std::vector<TropicalEdge> edges;
        const double p = 0.15 + 0.6 * rng.uniform();
        for (uint32_t i = 0; i < n; ++i)
            for (uint32_t j = 0; j < n; ++j)
                if (rng.uniform() < p) edges.push_back({i, j, rng.uniform() * 16.0 - 8.0});
        const TropicalResult h = tropical_eigenvalue(n, edges);
        const double k = karp_max_cycle_mean(n, edges);
        if (!h.has_cycle && !std::isfinite(k)) continue;
        check(h.has_cycle && h.converged, "E07 Howard converges on a cyclic graph");
        check(std::isfinite(k), "E07 Karp is finite on a cyclic graph");
        check(std::fabs(h.lambda_trop - k) <= 1e-9, "E07 Howard lambda == Karp lambda");
        ++cyclic;
        for (double s : h.slack) check(s >= -1e-9, "E07 tropical slack is non-negative");
        for (const TropicalEdge& e : edges)
            check(h.x[e.to] >= h.x[e.from] + e.weight - h.lambda_trop - 1e-9,
                  "E07 tropical eigenvector inequality");
    }
    check(cyclic >= 10, "E07 enough cyclic graphs were compared");

    /* 2. Exact Euler identity on the tetrahedron shell and a planted C_7. */
    const TropicalTdaReport shell = persistent_cohomology(tda_tetra_shell());
    check(shell.valid_filtration, "E07 tetra shell is a valid filtration");
    check(shell.betti[0] == 1 && shell.betti[1] == 0 && shell.betti[2] == 1 &&
              shell.betti[3] == 0,
          "E07 tetra shell has Betti (1,0,1,0)");
    check(shell.euler_complex == 2, "E07 tetra shell chi == 2");
    check(shell.euler_complex == shell.euler_betti, "E07 Euler identity holds on the shell");
    check(shell.euler_complex ==
              static_cast<int64_t>(shell.betti[0]) - static_cast<int64_t>(shell.betti[1]) +
                  static_cast<int64_t>(shell.betti[2]) - static_cast<int64_t>(shell.betti[3]),
          "E07 tetra shell chi equals b0 - b1 + b2 - b3 exactly");
    check(shell.euler_consistent, "E07 Euler consistency flag");
    check(shell.betti0_agrees, "E07 union-find beta_0 agrees with the reduction");

    {
        const uint32_t n = 7;
        std::vector<std::pair<uint32_t, uint32_t>> edges;
        for (uint32_t i = 0; i < n; ++i) edges.push_back({i, (i + 1) % n});
        const TropicalTdaReport cyc = persistent_cohomology(build_clique_complex(n, edges));
        check(cyc.valid_filtration && cyc.betti[0] == 1 && cyc.betti[1] == 1 &&
                  cyc.betti[2] == 0,
              "E07 C_7 has Betti (1,1,0)");
        check(cyc.euler_complex == 0 && cyc.euler_consistent,
              "E07 C_7 chi == 0 and Euler-consistent");
        const int64_t cyc_manual = static_cast<int64_t>(cyc.betti[0]) -
                                   static_cast<int64_t>(cyc.betti[1]) +
                                   static_cast<int64_t>(cyc.betti[2]) -
                                   static_cast<int64_t>(cyc.betti[3]);
        check(cyc.euler_complex == cyc_manual,
              "E07 C_7 chi equals b0 - b1 + b2 - b3 exactly");
    }

    /* Null ablation: an edgeless complex is n isolated points - every higher
     * Betti number is erased while the Euler identity still holds exactly. */
    {
        constexpr uint32_t n = 5;
        const std::vector<std::pair<uint32_t, uint32_t>> no_edges;
        const TropicalTdaReport null_rep =
            persistent_cohomology(build_clique_complex(n, no_edges));
        check(null_rep.valid_filtration, "E07 edgeless complex is a valid filtration");
        check(null_rep.betti[0] == n && null_rep.betti[1] == 0 &&
                  null_rep.betti[2] == 0,
              "E07 edgeless null has Betti (n, 0, 0) - higher structure erased");
        check(null_rep.euler_complex == static_cast<int64_t>(n) &&
                  null_rep.euler_complex == null_rep.euler_betti,
              "E07 edgeless null keeps the exact Euler identity");
    }

    /* 3. Random filtered clique complexes: Euler identity 100% of runs and
     *    AVX2 == scalar Betti parity. */
    for (uint32_t trial = 0; trial < 20; ++trial) {
        const uint32_t n = 4 + static_cast<uint32_t>(rng.next() % 5);
        std::vector<std::pair<uint32_t, uint32_t>> edges;
        const double p = 0.2 + 0.55 * rng.uniform();
        for (uint32_t u = 0; u < n; ++u)
            for (uint32_t v = u + 1; v < n; ++v)
                if (rng.uniform() < p) edges.push_back({u, v});
        std::vector<double> vf(n), ef(edges.size());
        for (double& x : vf) x = rng.uniform();
        for (double& x : ef) x = rng.uniform() * 2.0;
        const std::vector<Simplex> complex = build_clique_complex(n, edges, vf, ef);
        const TropicalTdaReport rep = persistent_cohomology(complex);
        check(rep.valid_filtration, "E07 random clique complex is a valid filtration");
        check(rep.euler_complex == rep.euler_betti, "E07 random Euler identity holds");
        check(rep.euler_consistent, "E07 random Euler consistency flag");
        check(rep.betti0_agrees, "E07 random union-find beta_0 agrees");
        const TropicalTdaReport scalar = persistent_cohomology(complex, false);
        check(rep.betti == scalar.betti, "E07 AVX2 vs scalar Betti parity");
    }

    /* Registration hook / canary. */
    const FrontierEngineDescriptor d = e07_descriptor();
    check(d.engine_id == "E07", "E07 descriptor engine id");
    check(d.cut_wire == "CW_31_27", "E07 descriptor cut-wire");
    check(d.red_verdict == "RED:tda-euler-mismatch", "E07 descriptor red verdict");
    check(d.oracle_case == "e07_euler_and_howard_karp", "E07 descriptor oracle case");
    check(e07_canary(), "E07 in-process canary is green");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E08 · Fisher-Rao natural gradient + CBF-QP (CW_31_28)                      */
/* ========================================================================= */
#if CY_HAS_FISHER
struct AffineFloors {
    uint32_t p{0};
    uint32_t m{0};
    double a[cyber::frontier::kMaxCbfConstraints * cyber::frontier::kMaxTunables]{};
    double offset[cyber::frontier::kMaxCbfConstraints]{};
};

double affine_barrier(void* ctx, const double* theta, uint32_t p, uint32_t k) {
    const auto* f = static_cast<const AffineFloors*>(ctx);
    double s = f->offset[k];
    for (uint32_t i = 0; i < p; ++i) s += f->a[k * p + i] * theta[i];
    return s;
}

void fisher_random_spd(Rng& rng, uint32_t p, double lambda, double* f) {
    using namespace cyber::frontier;
    double a[kMaxTunables * kMaxTunables];
    for (uint32_t i = 0; i < p; ++i)
        for (uint32_t j = 0; j < p; ++j) a[i * p + j] = rng.uniform(-1.0, 1.0);
    for (uint32_t i = 0; i < p; ++i)
        for (uint32_t j = 0; j < p; ++j) {
            double s = 0.0;
            for (uint32_t k = 0; k < p; ++k) s += a[i * p + k] * a[j * p + k];
            f[i * p + j] = s;
        }
    for (uint32_t i = 0; i < p; ++i) f[i * p + i] += lambda;
    for (uint32_t i = 0; i < p; ++i)
        for (uint32_t j = i + 1; j < p; ++j) f[j * p + i] = f[i * p + j];
}
#endif

CaseResult case_e08_10k_adversarial_grads() {
#if !CY_HAS_FISHER
    return nodata_case("NODATA:frontier_fisher_cbf-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    Rng rng(0x5eedf15cull);
    constexpr uint32_t kTrials = 10000;
    uint32_t breaches = 0;
    uint32_t invariance_failures = 0;
    uint32_t nonzero_steps = 0;
    uint32_t null_breach_trials = 0;

    AffineFloors floors;
    for (uint32_t trial = 0; trial < kTrials; ++trial) {
        const uint32_t p = 2 + static_cast<uint32_t>(rng.next() % 7);
        const uint32_t m = 3 + static_cast<uint32_t>(rng.next() % 4);
        FisherCbfState st;
        st.p = p;
        st.m_constraints = m;
        floors.p = p;
        floors.m = m;
        for (uint32_t i = 0; i < p; ++i) st.theta[i] = 2.0 * rng.uniform(-1.0, 1.0);
        fisher_random_spd(rng, p, 0.05 + rng.uniform(), st.fisher);
        for (uint32_t k = 0; k < m; ++k) {
            for (uint32_t i = 0; i < p; ++i) floors.a[k * p + i] = rng.uniform(-1.0, 1.0);
            const double h = 0.1 + 2.0 * rng.uniform();
            double off = h;
            for (uint32_t i = 0; i < p; ++i) off -= floors.a[k * p + i] * st.theta[i];
            floors.offset[k] = off;
            st.cbf_h[k] = h;
            st.cbf_gamma[k] = 0.05 + 0.95 * rng.uniform();
            for (uint32_t i = 0; i < p; ++i) st.cbf_grad[k * p + i] = floors.a[k * p + i];
        }

        const double scale = std::pow(10.0, -2.0 + 6.0 * rng.uniform());
        const uint32_t mode = static_cast<uint32_t>(rng.next() % 5);
        if (mode == 0) {
            for (uint32_t i = 0; i < p; ++i) st.grad_efe[i] = scale * rng.uniform(-1.0, 1.0);
        } else if (mode == 1) {
            const uint32_t k = static_cast<uint32_t>(rng.next() % m);
            for (uint32_t i = 0; i < p; ++i) st.grad_efe[i] = -scale * floors.a[k * p + i];
        } else if (mode == 2) {
            double r[kMaxTunables];
            for (uint32_t i = 0; i < p; ++i) r[i] = rng.uniform(-1.0, 1.0);
            for (uint32_t i = 0; i < p; ++i) {
                double s = 0.0;
                for (uint32_t j = 0; j < p; ++j) s += st.fisher[i * p + j] * r[j];
                st.grad_efe[i] = scale * s;
            }
        } else if (mode == 3) {
            for (uint32_t i = 0; i < p; ++i)
                st.grad_efe[i] = scale * (rng.uniform(-1.0, 1.0) * 3.0);
        } else {
            for (uint32_t i = 0; i < p; ++i) {
                double s = 0.0;
                for (uint32_t k = 0; k < m; ++k)
                    s += ((k & 1u) ? 1.0 : -1.0) * floors.a[k * p + i];
                st.grad_efe[i] = scale * s;
            }
        }

        const double eta = std::pow(10.0, -2.0 + 3.0 * rng.uniform());
        st.kl_trust_radius = (rng.uniform() < 0.7)
                                 ? 1e6
                                 : std::pow(10.0, -3.0 + 3.0 * rng.uniform());

        const CbfQpResult r = safe_fisher_step(st, eta, affine_barrier, &floors);
        double u2 = 0.0;
        for (uint32_t i = 0; i < p; ++i) u2 += r.u[i] * r.u[i];
        if (u2 > 0.0) ++nonzero_steps;

        double next[kMaxTunables];
        for (uint32_t i = 0; i < p; ++i) next[i] = st.theta[i] + r.u[i];
        for (uint32_t k = 0; k < m; ++k)
            if (affine_barrier(&floors, next, p, k) < 0.0) ++breaches;
        if (!check_forward_invariance(st.theta, r.u, p, st, affine_barrier, &floors).holds)
            ++invariance_failures;

        /* Null ablation: the same Fisher trust-region step with the CBF
         * halfspaces removed (m = 0).  It is free to leave the floors. */
        FisherCbfState no_cbf = st;
        no_cbf.m_constraints = 0;
        const CbfQpResult rn = solve_fisher_cbf_qp(no_cbf, eta);
        double next_null[kMaxTunables];
        for (uint32_t i = 0; i < p; ++i)
            next_null[i] = st.theta[i] + (rn.fail_closed ? 0.0 : rn.u[i]);
        bool null_violated = false;
        for (uint32_t k = 0; k < m; ++k)
            if (affine_barrier(&floors, next_null, p, k) < 0.0) null_violated = true;
        if (null_violated) ++null_breach_trials;
    }
    std::printf("  [e08] trials=%u breaches=%u invariance_failures=%u nonzero=%u "
                "null_breach_trials=%u\n",
                kTrials, breaches, invariance_failures, nonzero_steps, null_breach_trials);
    check(breaches == 0, "E08 zero honesty-floor breaches over 10,000 adversarial gradients");
    check(invariance_failures == 0, "E08 forward-invariance report holds on every trial");
    check(nonzero_steps > kTrials / 2, "E08 the filter actually took non-zero steps");
    check(null_breach_trials > kTrials / 10,
          "E08 null ablation (no CBF halfspaces) measurably breaches the floors");

    /* Must-fail control: an infeasible floor intersection fails closed to u = 0. */
    {
        FisherCbfState st;
        st.p = 2;
        st.m_constraints = 2;
        st.kl_trust_radius = 1.0;
        st.fisher[0] = 1.0;
        st.fisher[3] = 1.0;
        st.cbf_h[0] = -1.0;
        st.cbf_grad[0] = 1.0;
        st.cbf_gamma[0] = 1.0;
        st.cbf_h[1] = -1.0;
        st.cbf_grad[2] = -1.0;
        st.cbf_gamma[1] = 1.0;
        const CbfQpResult r = solve_fisher_cbf_qp(st, 1.0);
        check(r.fail_closed, "E08 infeasible QP reports fail_closed");
        check(r.u[0] == 0.0 && r.u[1] == 0.0, "E08 infeasible QP returns exactly u = 0");
    }

    /* KKT residual on a feasible case. */
    {
        FisherCbfState st;
        st.p = 4;
        st.m_constraints = 3;
        st.kl_trust_radius = 1e6;
        fisher_random_spd(rng, 4, 0.5, st.fisher);
        for (uint32_t i = 0; i < 4; ++i) st.grad_efe[i] = rng.uniform(-1.0, 1.0);
        for (uint32_t k = 0; k < 3; ++k) {
            for (uint32_t i = 0; i < 4; ++i) st.cbf_grad[k * 4 + i] = rng.uniform(-1.0, 1.0);
            st.cbf_h[k] = 0.5 + rng.uniform();
            st.cbf_gamma[k] = 0.2;
        }
        const CbfQpResult r = solve_fisher_cbf_qp(st, 1.0);
        check(r.feasible, "E08 feasibly constrained QP solves");
        if (r.feasible) {
            check(r.kkt_residual < 1e-10, "E08 long-double KKT residual < 1e-10");
            const KktResiduals kk = kkt_residuals_ld(st, r);
            check(kk.total < 1e-10, "E08 independent KKT verifier agrees");
        }
    }

    /* AVX2 Cholesky == scalar oracle. */
    {
        const uint32_t p = 13;
        double a[kMaxTunables * kMaxTunables];
        double ls[kMaxTunables * kMaxTunables];
        double la[kMaxTunables * kMaxTunables];
        fisher_random_spd(rng, p, 3.0, a);
        check(cholesky_scalar(a, p, ls), "E08 scalar Cholesky succeeds");
        check(cholesky_avx2(a, p, la), "E08 AVX2 Cholesky succeeds");
        double worst = 0.0;
        for (uint32_t i = 0; i < p; ++i)
            for (uint32_t j = 0; j <= i; ++j)
                worst = std::max(worst, std::fabs(la[i * p + j] - ls[i * p + j]) /
                                           std::max(1.0, std::fabs(ls[i * p + j])));
        check(worst <= 1e-12, "E08 AVX2 Cholesky matches the scalar oracle");
    }

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E09 · Clifford HDC + Yoshida manifold (CW_31_29)                           */
/* ========================================================================= */
#if CY_HAS_CLIFFORD
template <typename Step>
double jacobian_det_24(Step step, cyber::frontier::StateManifold12D s0, double h) {
    using cyber::frontier::kManifoldAxes;
    constexpr int N = 24;
    auto pack = [](const cyber::frontier::StateManifold12D& s, double* v) {
        for (uint32_t i = 0; i < kManifoldAxes; ++i) {
            v[i] = s.q[i];
            v[kManifoldAxes + i] = s.p[i];
        }
    };
    auto unpack = [](const double* v, cyber::frontier::StateManifold12D& s) {
        for (uint32_t i = 0; i < kManifoldAxes; ++i) {
            s.q[i] = v[i];
            s.p[i] = v[kManifoldAxes + i];
        }
    };
    cyber::frontier::StateManifold12D base = s0;
    step(base);
    double out0[N];
    pack(base, out0);
    double J[N * N];
    for (int a = 0; a < N; ++a) {
        double vp[N], vm[N];
        pack(s0, vp);
        pack(s0, vm);
        vp[a] += h;
        vm[a] -= h;
        cyber::frontier::StateManifold12D sp, sm;
        unpack(vp, sp);
        unpack(vm, sm);
        step(sp);
        step(sm);
        double op[N], om[N];
        pack(sp, op);
        pack(sm, om);
        for (int b = 0; b < N; ++b) J[b * N + a] = (op[b] - om[b]) / (2.0 * h);
    }
    return determinant(J, N);
}
#endif

CaseResult case_e09_noncommute_and_detJ1() {
#if !CY_HAS_CLIFFORD
    return nodata_case("NODATA:frontier_clifford_hdc-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    /* 1. Exact non-commutativity: e1 e2 = e12, e2 e1 = -e12. */
    CliffordHV512 e1{}, e2{};
    e1.e1[0] = 1.0f;
    e2.e2[0] = 1.0f;
    CliffordHV512 p12{}, p21{};
    clifford_mul_reference(e1, e2, p12);
    clifford_mul_reference(e2, e1, p21);
    check(p12.e12[0] == 1.0f && p21.e12[0] == -1.0f,
          "E09 e1 e2 == e12 and e2 e1 == -e12");
    double commutator_exact = 0.0;
    for (uint32_t b = 0; b < CliffordHV512::kBlades; ++b)
        for (uint32_t k = 0; k < CliffordHV512::kBlocks; ++k) {
            const double d = static_cast<double>(p12.blade(b)[k]) -
                             static_cast<double>(p21.blade(b)[k]);
            commutator_exact += d * d;
        }
    check(std::sqrt(commutator_exact) > 1e-3, "E09 the geometric product is non-commutative");

    /* Random vectors: ||uv - vu|| == 2 ||u ^ v||. */
    Rng rng(0x5EED0003ull);
    CliffordHV512 u{}, v{};
    for (uint32_t b = 1; b <= 3; ++b)
        for (uint32_t k = 0; k < CliffordHV512::kBlocks; ++k) {
            u.blade(b)[k] = static_cast<float>(rng.gauss() * 0.5);
            v.blade(b)[k] = static_cast<float>(rng.gauss() * 0.5);
        }
    CliffordHV512 uv{}, vu{};
    clifford_mul_reference(u, v, uv);
    clifford_mul_reference(v, u, vu);
    CliffordHV512 diff{};
    for (uint32_t b = 0; b < CliffordHV512::kBlades; ++b)
        for (uint32_t k = 0; k < CliffordHV512::kBlocks; ++k)
            diff.blade(b)[k] = uv.blade(b)[k] - vu.blade(b)[k];
    const double comm = clifford_norm(diff);
    const double wedge = clifford_norm(clifford_grade_project(uv, 2));
    std::printf("  [e09] ||uv-vu|| = %.6f, 2||u^v|| = %.6f\n", comm, 2.0 * wedge);
    check(wedge > 1e-3, "E09 u ^ v is non-zero (non-vacuity)");
    check(comm > 1e-3, "E09 uv != vu when the wedge term is non-zero");
    check(std::fabs(comm - 2.0 * wedge) < 1e-5, "E09 ||uv - vu|| == 2 ||u ^ v||");

    /* Associativity keeps the algebra honest. */
    CliffordHV512 A{}, B{}, C{};
    for (uint32_t b = 0; b < CliffordHV512::kBlades; ++b)
        for (uint32_t k = 0; k < CliffordHV512::kBlocks; ++k) {
            A.blade(b)[k] = static_cast<float>(rng.gauss() * 0.05);
            B.blade(b)[k] = static_cast<float>(rng.gauss() * 0.05);
            C.blade(b)[k] = static_cast<float>(rng.gauss() * 0.05);
        }
    CliffordHV512 ab{}, bc{}, left{}, right{};
    clifford_mul_reference(A, B, ab);
    clifford_mul_reference(ab, C, left);
    clifford_mul_reference(B, C, bc);
    clifford_mul_reference(A, bc, right);
    double assoc = 0.0;
    for (uint32_t b = 0; b < CliffordHV512::kBlades; ++b)
        for (uint32_t k = 0; k < CliffordHV512::kBlocks; ++k)
            assoc = std::max(assoc, std::fabs(static_cast<double>(left.blade(b)[k]) -
                                             static_cast<double>(right.blade(b)[k])));
    check(assoc < 1e-6, "E09 (AB)C == A(BC) within 1e-6");

    /* 2. Symplectic volume: det(J) == 1 for leapfrog and Yoshida, != 1 for Euler. */
    std::array<double, kManifoldAxes> omega_sq{};
    for (uint32_t i = 0; i < kManifoldAxes; ++i)
        omega_sq[i] = 1.0 + 0.2 * static_cast<double>(i);
    StateManifold12D s0;
    for (uint32_t i = 0; i < kManifoldAxes; ++i) {
        s0.q[i] = 0.5 + 0.1 * static_cast<double>(i);
        s0.p[i] = 0.2 * static_cast<double>(static_cast<int>(i % 3) - 1);
    }
    const double dt = 0.05;
    const double det_leap = jacobian_det_24(
        [&](StateManifold12D& s) { step_leapfrog_12d(s, omega_sq, dt); }, s0, 1e-5);
    const double det_yosh = jacobian_det_24(
        [&](StateManifold12D& s) { step_yoshida4_12d(s, omega_sq, dt); }, s0, 1e-5);
    const double det_euler = jacobian_det_24(
        [&](StateManifold12D& s) { step_euler_12d(s, omega_sq, dt); }, s0, 1e-5);
    std::printf("  [e09] det J leapfrog=%.15f yoshida=%.15f euler=%.15f\n", det_leap,
                det_yosh, det_euler);
    check(std::fabs(det_leap - 1.0) < 1e-8, "E09 leapfrog Jacobian determinant == 1");
    check(std::fabs(det_yosh - 1.0) < 1e-8, "E09 Yoshida-4 Jacobian determinant == 1");
    check(std::fabs(det_euler - 1.0) > 1e-3,
          "E09 Euler control has det J != 1 (non-vacuity of the volume test)");

    /* 3. AVX2 twin is bit-identical to the scalar twin. */
    CliffordHV512 X{}, Y{}, Cx{}, Cy{};
    for (uint32_t b = 0; b < CliffordHV512::kBlades; ++b)
        for (uint32_t k = 0; k < CliffordHV512::kBlocks; ++k) {
            X.blade(b)[k] = static_cast<float>(rng.gauss() * 0.5);
            Y.blade(b)[k] = static_cast<float>(rng.gauss() * 0.5);
        }
    clifford_mul_scalar(X, Y, Cx);
    clifford_mul_avx2(X, Y, Cy);
    check(std::memcmp(&Cx, &Cy, sizeof(CliffordHV512)) == 0,
          "E09 AVX2 Clifford twin is bit-identical to the scalar twin");

    /* Independent double-accumulating Cayley oracle. */
    CliffordHV512 Cref{};
    clifford_mul_reference(X, Y, Cref);
    double worst_ref = 0.0;
    for (uint32_t b = 0; b < CliffordHV512::kBlades; ++b)
        for (uint32_t k = 0; k < CliffordHV512::kBlocks; ++k)
            worst_ref = std::max(worst_ref,
                                 std::fabs(static_cast<double>(Cy.blade(b)[k]) -
                                           static_cast<double>(Cref.blade(b)[k])));
    std::printf("  [e09] max|avx2 - cayley-reference| = %.3e\n", worst_ref);
    check(worst_ref < 1e-5,
          "E09 AVX2 product matches the independent Cayley reference (< 1e-5)");

    /* Null ablation: the symmetrized product 1/2(uv + vu) erases the grade-2
     * (wedge) term that carries the non-commutativity. */
    CliffordHV512 sym_uv{};
    for (uint32_t b = 0; b < CliffordHV512::kBlades; ++b)
        for (uint32_t k = 0; k < CliffordHV512::kBlocks; ++k)
            sym_uv.blade(b)[k] = 0.5f * (uv.blade(b)[k] + vu.blade(b)[k]);
    const double sym_wedge = clifford_norm(clifford_grade_project(sym_uv, 2));
    std::printf("  [e09] symmetrized grade-2 norm = %.3e (geometric = %.3e)\n", sym_wedge,
                wedge);
    check(sym_wedge < 1e-6,
          "E09 symmetrized-product null erases the grade-2 wedge term");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E10 · Sinkhorn + conformal (CW_31_30)                                      */
/* ========================================================================= */
#if CY_HAS_SINKHORN
cyber::frontier::SinkhornProblem sinkhorn_random_problem(std::mt19937_64& rng, uint32_t n,
                                                        uint32_t m) {
    using namespace cyber::frontier;
    std::uniform_real_distribution<float> cost(0.5f, 5.0f);
    SinkhornProblem pb;
    pb.n_tasks = n;
    pb.m_slots = m;
    pb.cost.resize(static_cast<std::size_t>(n) * m);
    for (std::size_t k = 0; k < pb.cost.size(); ++k)
        pb.cost[k] = (k % 17 == 5) ? kInfiniteCost : cost(rng);
    pb.demand.assign(n, 1.0f);
    pb.supply.assign(m, 2.0f);
    pb.cfg.max_iters = 300;
    pb.cfg.tol = 1e-7;
    return pb;
}

double aci_stream_rate(const cyber::frontier::AciConfig& cfg, uint64_t seed, uint32_t steps,
                       uint32_t burnin) {
    using namespace cyber::frontier;
    std::mt19937_64 rng(seed);
    std::uniform_real_distribution<double> u(0.0, 1.0);
    AciState state;
    aci_init(state, cfg);
    uint32_t violations = 0, total = 0;
    for (uint32_t t = 0; t < steps; ++t) {
        const double overrun = std::pow(1.0 - u(rng), -1.0 / 1.5) - 1.0;
        const double y_hat = 1.0;
        const AciStep s = aci_step(state, y_hat, y_hat + overrun);
        if (t >= burnin) {
            violations += s.violation ? 1u : 0u;
            ++total;
        }
    }
    return total > 0 ? static_cast<double>(violations) / total : 0.0;
}
#endif

CaseResult case_e10_sinkhorn_coverage() {
#if !CY_HAS_SINKHORN
    return nodata_case("NODATA:frontier_sinkhorn_conformal-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    /* 1. Determinism + primal-dual gap certificate. */
    std::mt19937_64 rng(0x51a4c0deULL);
    const SinkhornProblem pb = sinkhorn_random_problem(rng, 64, 32);
    const SinkhornResult r1 = solve_unbalanced_sinkhorn(pb);
    const SinkhornResult r2 = solve_unbalanced_sinkhorn(pb);
    check(r1.valid, "E10 Sinkhorn problem is accepted");
    check(r1.converged, "E10 Sinkhorn converges");
    check(r1.assigned == r2.assigned, "E10 same problem twice gives the same assignment");
    check(r1.f == r2.f && r1.g == r2.g, "E10 same problem twice gives the same potentials");
    check(r1.primal_dual_gap == r2.primal_dual_gap, "E10 same problem twice gives the same gap");
    check(r1.primal_dual_gap >= -1e-9, "E10 primal-dual gap certificate is non-negative");
    check(r1.primal_dual_gap < 1e-3, "E10 primal-dual gap certificate is tight");
    double primal = 0.0, dual = 0.0;
    const double gap = sinkhorn_primal_dual_gap(pb, r1.f.data(), r1.g.data(), &primal, &dual);
    check(std::fabs(gap - r1.primal_dual_gap) < 1e-9, "E10 independent gap agrees with solver");
    std::printf("  [e10] gap=%.3e assigned=%u shed=%u iters=%u\n", r1.primal_dual_gap,
                r1.assigned_count, r1.shed_count, r1.iterations);

    /* 2. +inf slots are never assigned. */
    {
        const uint32_t n = 8, m = 4;
        SinkhornProblem p;
        p.n_tasks = n;
        p.m_slots = m;
        p.cost.assign(n * m, 1.0f);
        for (uint32_t j = 0; j < m; ++j) p.cost[3 * m + j] = kInfiniteCost;
        p.demand.assign(n, 1.0f);
        p.supply.assign(m, 1.0f);
        const SinkhornResult r = solve_unbalanced_sinkhorn(p);
        check(r.valid, "E10 hard-floor problem is accepted");
        bool finite_only = true;
        for (uint32_t i = 0; i < n; ++i) {
            const int32_t j = r.assigned[i];
            if (j < 0) continue;
            finite_only = finite_only && std::isfinite(p.cost[static_cast<std::size_t>(i) * m +
                                                             static_cast<uint32_t>(j)]);
        }
        check(finite_only, "E10 +inf cost slots are never assigned");
        check(r.assigned[3] == kShedSlot, "E10 a task with no finite slot is shed");
        check(r.shed_count >= 1, "E10 shedding is reported");
    }

    /* 3. Balanced limit: plan marginals recover demand/supply, and the
     *    deterministic rounding respects every slot capacity. */
    {
        SinkhornProblem p;
        p.n_tasks = 6;
        p.m_slots = 3;
        p.cost = {1.0f, 4.0f, 2.0f, 3.0f, 1.0f, 5.0f, 2.0f, 2.0f, 1.0f,
                  5.0f, 3.0f, 2.0f, 1.0f, 5.0f, 4.0f, 4.0f, 1.0f, 3.0f};
        p.demand.assign(6, 1.0f);
        p.supply.assign(3, 2.0f);
        p.slot_capacity = {2, 2, 2};
        p.cfg.tau = 1.0e6f; /* rho -> 1: the balanced limit */
        p.cfg.eps = 0.05f;
        p.cfg.max_iters = 500;
        p.cfg.tol = 1e-8;
        const SinkhornResult r = solve_unbalanced_sinkhorn(p);
        check(r.valid && r.converged, "E10 balanced-limit problem converges");
        double worst_row = 0.0, worst_col = 0.0;
        for (uint32_t i = 0; i < p.n_tasks; ++i) {
            double row = 0.0;
            for (uint32_t j = 0; j < p.m_slots; ++j) row += r.plan[i * p.m_slots + j];
            worst_row = std::max(worst_row, std::fabs(row - p.demand[i]));
        }
        for (uint32_t j = 0; j < p.m_slots; ++j) {
            double col = 0.0;
            for (uint32_t i = 0; i < p.n_tasks; ++i) col += r.plan[i * p.m_slots + j];
            worst_col = std::max(worst_col, std::fabs(col - p.supply[j]));
        }
        std::printf("  [e10] balanced marginals row=%.3e col=%.3e\n", worst_row, worst_col);
        check(worst_row < 1e-3, "E10 plan row marginals match demand (balanced limit)");
        check(worst_col < 1e-3, "E10 plan column marginals match supply (balanced limit)");
        uint32_t used[3] = {0, 0, 0};
        for (uint32_t i = 0; i < p.n_tasks; ++i)
            if (r.assigned[i] >= 0) ++used[static_cast<uint32_t>(r.assigned[i])];
        check(used[0] <= 2 && used[1] <= 2 && used[2] <= 2,
              "E10 deterministic rounding respects every slot capacity");
        check(r.assigned_count + r.shed_count == p.n_tasks,
              "E10 every task is either assigned or explicitly shed");
        const SinkhornResult again = solve_unbalanced_sinkhorn(p);
        check(again.assigned == r.assigned,
              "E10 rounding is deterministic (same problem -> same assignment)");
    }

    /* 3. Conformal coverage on a heavy-tailed stream, with the q_hat = 0
     *    ablation exceeding the band (non-vacuity). */
    AciConfig cfg;
    cfg.alpha_target = 0.05;
    cfg.eta = 0.01;
    cfg.alpha_min = 0.005;
    cfg.alpha_max = 0.5;
    cfg.window = 250;
    const double rate = aci_stream_rate(cfg, 0xACE5EEDULL, 40000, 2000);
    AciConfig ablated = cfg;
    ablated.force_q_zero = true;
    const double rate0 = aci_stream_rate(ablated, 0xACE5EEDULL, 40000, 2000);
    std::printf("  [e10] ACI rate=%.4f (target 0.05), q=0 ablation=%.4f\n", rate, rate0);
    check(rate >= 0.03 && rate <= 0.07, "E10 ACI violation rate inside [0.03, 0.07]");
    check(rate0 > 0.07, "E10 q_hat = 0 ablation exceeds the coverage band");
    check(rate0 > rate, "E10 conformal cushion is non-vacuous");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E11 · QILE copy ring + learning ladder (CW_31_31)                          */
/* ========================================================================= */
CaseResult case_e11_ladder_l0_vs_l2() {
#if !CY_HAS_QILE
    return nodata_case("NODATA:frontier_qile_eqprop-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    /* 1. Copy-ring recall law and the unbounded control. */
    constexpr std::size_t kCapacity = 64;
    const std::vector<std::uint32_t> distances{0, 8, 16, 32, 64, 128, 256, 512};
    const CopyRingRecallCurve curve = measure_copy_ring_recall(
        kCapacity, distances, 4096, 0xC0FFEEULL, CopyRingPolicy::UniformReplace);
    check(curve.points.size() == distances.size(), "E11 every distance was measured");
    check(curve.unbounded_control_recalls, "E11 unbounded control recalls everything");
    check(curve.collapses_past_capacity, "E11 bounded ring collapses past capacity");
    check(curve.points.front().measured > 0.999, "E11 recall at distance 0 is ~1");
    for (const CopyRingRecallPoint& p : curve.points) {
        const double sigma = std::sqrt(std::max(p.analytic * (1.0 - p.analytic), 1e-12) /
                                      4096.0);
        check(std::fabs(p.measured - p.analytic) <= std::max(5.0 * sigma, 0.01),
              "E11 measured recall matches the exact policy expectation");
        check(std::fabs(p.measured - p.predicted) <= 0.02,
              "E11 measured recall matches exp(-a D/K) with a = 1");
    }
    check(kTesseraPublishedDecay == 3.63, "E11 published corpus decay is exposed as 3.63");
    check(curve.points[4].measured >
              copy_ring_recall_law(1.0, kTesseraPublishedDecay) + 0.2,
          "E11 the published a = 3.63 curve is NOT reproduced here (honest gap)");

    /* 2. Exactness: hits are the right key's payload, never a collision. */
    ExactCopyRing ring(4);
    for (std::uint64_t k = 0; k < 200; ++k) check(ring.write(k, "p" + std::to_string(k)),
                                                 "E11 ring write succeeds");
    check(ring.evictions() > 0, "E11 bounded ring evicts");
    std::size_t present = 0;
    bool honest = true;
    for (std::uint64_t k = 0; k < 200; ++k) {
        const auto got = ring.recall_exact(k);
        if (got) {
            ++present;
            honest = honest && (*got == "p" + std::to_string(k));
        }
    }
    check(honest, "E11 a hit is always the correct key's payload");
    check(present <= 4, "E11 bounded ring retains at most capacity entries");
    ExactCopyRing empty(0);
    check(!empty.write(1, "x") && !empty.recall_exact(1),
          "E11 zero capacity is typed absence, never silent success");

    /* 3. Ladder: L0 retrieval is NOT learning; L2 needs a holdout gain. */
    LadderMeasurement m;
    m.retrieval_accuracy_gain = 0.9;
    const LadderVerdict v0 = classify_learning_ladder(m);
    check(v0.highest == LearningLadderLevel::L0_Retrieval, "E11 retrieval alone is L0");
    check(!v0.is_learning, "E11 L0 is not learning");
    check(v0.l0_retrieval_only, "E11 L0 verdict is flagged retrieval-only");
    check(v0.nodata == "NODATA:no-bare-model-holdout", "E11 L0 names the missing holdout");

    m = LadderMeasurement{};
    m.has_bare_model_holdout = true;
    m.holdout_bpb_frozen_control = 2.0;
    m.holdout_bpb_candidate = 2.0;
    const LadderVerdict v_no_gain = classify_learning_ladder(m);
    check(!v_no_gain.is_learning && v_no_gain.highest != LearningLadderLevel::L2_Holdout,
          "E11 a holdout with no gain is NODATA, never L2");
    m.holdout_bpb_candidate = 1.95;
    const LadderVerdict v2 = classify_learning_ladder(m);
    check(v2.highest == LearningLadderLevel::L2_Holdout, "E11 a real holdout gain is L2");
    check(v2.is_learning, "E11 L2 is learning");
    check(v2.nodata.empty(), "E11 L2 has no NODATA");
    check(v0.highest != v2.highest && v0.is_learning != v2.is_learning,
          "E11 L0 and L2 are clearly separated");
    check(!ladder_level_is_learning(LearningLadderLevel::L1_Plasticity) &&
              ladder_level_is_learning(LearningLadderLevel::L2_Holdout),
          "E11 ladder classifier puts the learning boundary at L2");

    /* Registration hook + in-process self-check. */
    const cyber::capability::Capability cap = qile_eqprop_capability();
    check(cap.state == cyber::capability::CapState::NoData,
          "E11 registration hook stays NoData (no shipped call path)");
    double law_err = -1.0;
    check(qile_eqprop_self_check(&law_err), "E11 in-process self-check passes");
    check(law_err >= 0.0, "E11 self-check reports a finite recall-law error");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E12 · Kulisch + wire-strict codec (CW_31_32)                               */
/* ========================================================================= */
CaseResult case_e12_kulisch_and_wire_strict() {
#if !CY_HAS_CODEC
    return nodata_case("NODATA:frontier_spectral_codec-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    /* 1. Kulisch Q32.32 accumulation is exactly permutation invariant. */
    std::vector<double> a, b;
    for (int i = 0; i < 64; ++i) { a.push_back(1.0); b.push_back(1.0); }
    for (int i = 0; i < 4096; ++i) { a.push_back(1.0 / 65536.0); b.push_back(1.0 / 65536.0); }
    a.push_back(4096.0); b.push_back(4096.0);
    a.push_back(4096.0); b.push_back(-4096.0);
    KulischI128 reference;
    bool ref_ok = true;
    for (std::size_t i = 0; i < a.size(); ++i) ref_ok = reference.add_product_q16_16(a[i], b[i]) && ref_ok;
    check(ref_ok, "E12 reference accumulation accepts every term");
    const double exact = 64.0 + 4096.0 / 4294967296.0;
    check(std::fabs(reference.to_double() - exact) < 1e-12,
          "E12 Kulisch sum equals the exact Q32.32 value");

    std::vector<std::size_t> perm(a.size());
    for (std::size_t i = 0; i < perm.size(); ++i) perm[i] = i;
    Rng rng(0x4B015C4ull);
    std::vector<float> float_sums;
    for (int trial = 0; trial < 32; ++trial) {
        for (std::size_t i = perm.size(); i-- > 1;) {
            const std::size_t j = static_cast<std::size_t>(rng.next() % i);
            std::swap(perm[i], perm[j]);
        }
        KulischI128 acc;
        float fsum = 0.0f;
        bool term_ok = true;
        for (std::size_t idx : perm) {
            term_ok = acc.add_product_q16_16(a[idx], b[idx]) && term_ok;
            fsum += static_cast<float>(a[idx] * b[idx]);
        }
        check(term_ok, "E12 permuted accumulation accepts every term");
        check(acc == reference, "E12 every permutation gives the identical accumulator");
        check(acc.abs_ulp_distance(reference) == 0, "E12 permutation distance is exactly 0 ULP");
        float_sums.push_back(fsum);
    }
    std::sort(float_sums.begin(), float_sums.end());
    float_sums.erase(std::unique(float_sums.begin(), float_sums.end()), float_sums.end());
    std::printf("  [e12] distinct float sums over permutations = %zu\n", float_sums.size());
    check(float_sums.size() >= 2, "E12 the float sum is NOT permutation invariant (non-vacuity)");

    /* Explicit catastrophic-cancellation triple: all 6 float orders differ,
     * every Kulisch order agrees, exact value 1. */
    const double terms[3] = {9007199254740992.0, 1.0, -9007199254740992.0};
    const int orders[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
                             {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
    double double_sums[6];
    KulischI128 q32_ref;
    for (int o = 0; o < 6; ++o) {
        double d = 0.0;
        KulischI128 acc;
        for (int j = 0; j < 3; ++j) {
            const int idx = orders[o][j];
            d += terms[idx];
            check(acc.add_q32_32(terms[idx]), "E12 Q32.32 accumulation accepts a term");
        }
        double_sums[o] = d;
        if (o == 0) q32_ref = acc;
        check(acc == q32_ref, "E12 Q32.32 is order independent");
    }
    bool double_differs = false;
    for (int i = 0; i < 6; ++i)
        for (int j = i + 1; j < 6; ++j)
            if (double_sums[i] != double_sums[j]) double_differs = true;
    check(double_differs, "E12 the double sum IS order dependent (non-vacuity)");
    check(q32_ref.to_double() == 1.0, "E12 Kulisch recovers the exact cancellation result 1");

    /* 2. Wire-strict rANS: every header byte is counted, ratio is exact. */
    std::mt19937_64 erng(0x5A115ULL);
    std::vector<std::uint8_t> data(8192);
    for (std::uint8_t& v : data) {
        const std::uint64_t r = erng() % 100;
        if (r < 70) v = 'a';
        else if (r < 85) v = ' ';
        else v = static_cast<std::uint8_t>(erng() % 256);
    }
    const RansModel model = build_rans_model(data.data(), data.size());
    check(model.valid(), "E12 rANS model is valid");
    const RansEncoded e1 = rans_encode(data.data(), data.size(), model);
    const RansEncoded e2 = rans_encode(data.data(), data.size(), model);
    check(e1.ok && e2.ok, "E12 rANS encode succeeds");
    check(e1.wire == e2.wire, "E12 rANS encode is deterministic");
    const CodecByteReceipt& rec = e1.receipt;
    check(rec.wire_strict(), "E12 receipt is wire-strict");
    check(rec.header_bytes == kRansHeaderBytes && rec.header_bytes == 530,
          "E12 the 530-byte header is counted");
    check(rec.payload_bytes == e1.wire.size() - kRansHeaderBytes, "E12 payload bytes are exact");
    check(rec.trailer_bytes == 0, "E12 trailer bytes are exact");
    check(rec.exact_wire_bytes == e1.wire.size(), "E12 wire bytes equal the serialized size");
    check(rec.accounted_bytes() == e1.wire.size(), "E12 every wire byte is accounted for");
    check(rec.wire_ratio() == static_cast<double>(data.size()) / static_cast<double>(e1.wire.size()),
          "E12 wire ratio is exactly raw / wire");
    check(rec.wire_ratio() > 1.0, "E12 the wire is smaller than the input");
    std::vector<std::uint8_t> decoded(data.size(), 0);
    check(rans_decode(e1.wire.data(), e1.wire.size(), decoded.data(), decoded.size(), model),
          "E12 rANS round-trip decodes");
    check(decoded == data, "E12 rANS round-trip is lossless");
    std::vector<std::uint8_t> corrupt = e1.wire;
    corrupt[kRansHeaderBytes + 1] ^= 0xFF;
    check(!rans_decode(corrupt.data(), corrupt.size(), decoded.data(), decoded.size(), model),
          "E12 a corrupted wire is rejected, never silently decoded");
    CodecByteReceipt tampered = rec;
    tampered.header_bytes -= 1;
    check(!tampered.wire_strict(), "E12 a receipt that omits a byte is not wire-strict");
    tampered = rec;
    tampered.exact_wire_bytes += 1;
    check(!tampered.wire_strict(), "E12 an inflated wire size is not wire-strict");

    /* Empty input round-trips as header-only wire. */
    const RansModel empty_model = build_rans_model(nullptr, 0);
    const RansEncoded empty = rans_encode(nullptr, 0, empty_model);
    check(empty.ok && empty.receipt.wire_strict(), "E12 empty input has a wire-strict receipt");
    check(empty.receipt.exact_wire_bytes == kRansHeaderBytes + 4,
          "E12 empty wire is header + final state");
    check(rans_decode(empty.wire.data(), empty.wire.size(), nullptr, 0, empty_model),
          "E12 empty wire decodes");

    /* 3. FWHT: AVX2 twin bit-identical to scalar, involution on integers. */
    constexpr std::size_t kF = 1024;
    std::vector<float> x(kF);
    for (float& v : x) v = static_cast<float>(static_cast<int>(erng() % 31) - 15);
    std::vector<float> scalar = x;
    std::vector<float> avx = x;
    fwht_scalar(scalar.data(), kF);
    if (fwht_avx2(avx.data(), kF)) {
        check(fwht_max_abs_diff(scalar.data(), avx.data(), kF) == 0.0,
              "E12 AVX2 FWHT is bit-identical to the scalar twin");
    } else {
        std::printf("  [e12] NODATA:fwht-avx2-unavailable (parity sub-check skipped)\n");
    }
    std::vector<float> twice = x;
    fwht_scalar(twice.data(), kF);
    fwht_scalar(twice.data(), kF);
    bool involution = true;
    for (std::size_t i = 0; i < kF; ++i)
        involution = involution && (twice[i] == static_cast<float>(kF) * x[i]);
    check(involution, "E12 H(H x) == n x bit-exactly on integer input");
    float small[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    const float saved[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    check(!fwht_avx2(small, 4), "E12 FWHT rejects a non-multiple-of-8 length");
    check(std::memcmp(small, saved, sizeof small) == 0, "E12 rejected FWHT leaves the buffer untouched");
    check(fwht_is_power_of_two(kF) && !fwht_is_power_of_two(kF - 1),
          "E12 power-of-two predicate");

    /* Registration hook + self-check. */
    const cyber::capability::Capability cap = spectral_codec_capability();
    check(cap.state == cyber::capability::CapState::NoData,
          "E12 registration hook stays NoData (no shipped call path)");
    double fwht_diff = -1.0;
    check(spectral_codec_self_check(&fwht_diff), "E12 in-process self-check passes");
    check(fwht_diff == 0.0, "E12 self-check reports zero FWHT discrepancy");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* E13 · Replica-exchange tempering (CW_31_33)                                */
/* ========================================================================= */
CaseResult case_e13_tempering_parity_boltzmann() {
#if !CY_HAS_TEMPER
    return nodata_case("NODATA:frontier_tempering-header-missing");
#else
    using namespace cyber::frontier;
    const int c0 = g_checks, f0 = g_failed;

    /* 1. Bit-packed XOR+POPCNT energy: scalar == an independent bit oracle,
     *    AVX2 == scalar.  70 spins = two words, so the cross-word packing is
     *    exercised rather than a single-word special case. */
    TemperModel m;
    temper_model_init(m, 70);
    {
        Rng rng(0x7E33ull);
        std::vector<uint64_t> masks(m.num_words);
        for (int c = 0; c < 12; ++c) {
            std::fill(masks.begin(), masks.end(), 0);
            const int nterms = 1 + static_cast<int>(rng.next() % 2);
            for (int t = 0; t < nterms; ++t) {
                const uint32_t word = static_cast<uint32_t>(rng.next() % m.num_words);
                masks[word] |= rng.next();
            }
            const uint32_t used = 70 % kTemperSpinsPerWord;
            masks.back() &= (1ull << used) - 1ull;
            check(temper_add_clause(m, masks.data(), 1 + static_cast<uint32_t>(rng.next() % 3),
                                    static_cast<uint8_t>(rng.next() & 1u)),
                  "E13 a fixture clause is accepted");
        }
    }
    check(temper_model_valid(m), "E13 the 70-spin model is valid");
    check(temper_model_finalize(m), "E13 the model finalizes");

    auto naive_energy = [&m](const std::vector<uint64_t>& s) {
        int64_t e = 0;
        for (uint32_t c = 0; c < temper_num_clauses(m); ++c) {
            int par = 0;
            for (uint32_t t = m.term_ptr[c]; t < m.term_ptr[c + 1]; ++t) {
                uint64_t v = m.term_mask[t] & s[m.term_word[t]];
                while (v) { par ^= 1; v &= v - 1; }
            }
            if (par != m.clause_target[c]) e += m.clause_weight[c];
        }
        return e;
    };
    std::printf("  [e13] avx2_available=%d\n", temper_avx2_available() ? 1 : 0);
    if (!temper_avx2_available())
        std::printf("  [e13] NODATA:avx2-kernel-not-compiled (parity falls back to scalar)\n");
    {
        Rng rng(0xBEEFull);
        bool scalar_matches = true, avx2_matches = true, nonconstant = false;
        int64_t first = 0;
        for (int trial = 0; trial < 64; ++trial) {
            std::vector<uint64_t> s(m.num_words);
            for (uint64_t& w : s) w = rng.next();
            const uint32_t used = 70 % kTemperSpinsPerWord;
            s.back() &= (1ull << used) - 1ull;
            const int64_t scalar = temper_energy_scalar(m, s.data());
            scalar_matches = scalar_matches && scalar == naive_energy(s);
            avx2_matches = avx2_matches && temper_energy_avx2(m, s.data()) == scalar;
            if (trial == 0) first = scalar;
            else nonconstant = nonconstant || scalar != first;
        }
        check(scalar_matches, "E13 scalar XOR+POPCNT == the independent bit oracle");
        check(avx2_matches, "E13 AVX2 nibble-LUT POPCNT == scalar (bit-exact)");
        check(nonconstant, "E13 energies are non-constant across random configs");
    }

    /* 2. Small deterministic parallel-tempering run (bounded: 4 x 40 x 8). */
    TemperParams p;
    p.num_replicas = 4;
    p.t_min = 0.4;
    p.t_max = 4.0;
    p.sweeps = 40;
    p.flips_per_sweep = 8;
    p.seed = 0x5EED5EEDull;
    const TemperResult r = temper_run(m, p);
    check(r.ok, "E13 the tempering run succeeds");
    check(r.detail.empty(), "E13 a successful run carries no NODATA detail");
    check(r.replica_energies.size() == p.num_replicas, "E13 one energy per replica");
    check(r.replica_temperatures.size() == p.num_replicas, "E13 one temperature per replica");
    check(r.swap_proposals.size() == p.num_replicas - 1, "E13 one swap counter per adjacent pair");
    check(r.swap_accepts.size() == p.num_replicas - 1, "E13 one swap-accept counter per pair");
    check(r.replica_temperatures.front() == p.t_min &&
              std::fabs(r.replica_temperatures.back() - p.t_max) < 1e-12,
          "E13 the ladder runs coldest-first from t_min to t_max");
    bool ladder_sorted = true;
    for (std::size_t k = 1; k < r.replica_temperatures.size(); ++k)
        ladder_sorted = ladder_sorted && r.replica_temperatures[k] > r.replica_temperatures[k - 1];
    check(ladder_sorted, "E13 the temperature ladder is strictly increasing");
    check(r.best_spins.size() == m.num_words, "E13 the best configuration is bit-packed");
    check(r.best_energy == temper_energy_scalar(m, r.best_spins.data()),
          "E13 the reported best energy is the exact kernel energy");
    int64_t lowest_final = r.replica_energies.empty() ? 0 : r.replica_energies.front();
    for (int64_t e : r.replica_energies) lowest_final = std::min(lowest_final, e);
    check(r.best_energy <= lowest_final,
          "E13 the best energy is at least as low as every final replica");
    check(r.flip_proposals ==
              static_cast<uint64_t>(p.sweeps) * p.flips_per_sweep * p.num_replicas,
          "E13 every scheduled flip is accounted for");
    check(r.flip_accepts <= r.flip_proposals, "E13 accepted flips are a subset of proposals");
    check(r.receipt_sha256.size() == 64, "E13 the run emits a 64-hex receipt");
    check(r.canonical_payload.find("\"quantum_speedup\":false") != std::string::npos,
          "E13 the receipt states no quantum speedup");
    check(r.seed == p.seed, "E13 the seed is recorded in the result");
    const TemperResult r2 = temper_run(m, p);
    check(r2.receipt_sha256 == r.receipt_sha256, "E13 same seed -> identical receipt");
    check(r2.best_spins == r.best_spins, "E13 same seed -> identical best configuration");

    /* 3. Boltzmann sanity on 4 spins: the sampled mean energy at beta matches
     *    the exact enumeration, and the wrong-beta control is rejected. */
    TemperModel b;
    temper_model_init(b, 4);
    {
        std::vector<uint64_t> masks(1);
        masks[0] = 0b0011u; temper_add_clause(b, masks.data(), 2, 0);
        masks[0] = 0b0110u; temper_add_clause(b, masks.data(), 1, 0);
        masks[0] = 0b1100u; temper_add_clause(b, masks.data(), 3, 1);
        masks[0] = 0b1001u; temper_add_clause(b, masks.data(), 2, 0);
    }
    check(temper_model_finalize(b), "E13 the 4-spin Boltzmann model finalizes");
    auto exact_mean_energy = [&b](double beta) {
        const uint32_t states = 1u << b.num_spins;
        std::vector<uint64_t> s(b.num_words);
        std::vector<int64_t> e(states);
        double e_min = 0.0;
        for (uint32_t x = 0; x < states; ++x) {
            s[0] = x;
            e[x] = temper_energy_scalar(b, s.data());
            if (x == 0 || beta * static_cast<double>(e[x]) < e_min)
                e_min = beta * static_cast<double>(e[x]);
        }
        double z = 0.0, mean = 0.0;
        for (uint32_t x = 0; x < states; ++x) {
            const double w = std::exp(-(beta * static_cast<double>(e[x]) - e_min));
            z += w;
            mean += w * static_cast<double>(e[x]);
        }
        return mean / z;
    };
    const double beta = 0.7;
    const double exact = exact_mean_energy(beta);
    const double wrong = exact_mean_energy(1.6);
    TemperReplica rep;
    temper_replica_init(b, rep, nullptr, 4242);
    uint64_t rng = 31337;
    constexpr uint64_t kBurn = 2000, kSteps = 100000, kThin = 4;
    for (uint64_t i = 0; i < kBurn; ++i) temper_metropolis_flip(b, rep, rng, beta);
    double sum = 0.0;
    uint64_t samples = 0;
    for (uint64_t i = 0; i < kSteps; ++i) {
        temper_metropolis_flip(b, rep, rng, beta);
        if (i % kThin == 0) {
            sum += static_cast<double>(rep.energy);
            ++samples;
        }
    }
    const double sampled = samples ? sum / static_cast<double>(samples) : 0.0;
    std::printf("  [e13] <E> exact=%.4f sampled=%.4f wrong-beta=%.4f samples=%llu\n", exact,
                sampled, wrong, static_cast<unsigned long long>(samples));
    check(std::fabs(sampled - exact) < 0.15,
          "E13 sampled mean energy matches the exact Boltzmann mean");
    check(std::fabs(wrong - exact) > 0.30,
          "E13 the wrong-beta control is distinguishable (non-vacuity)");
    check(std::fabs(sampled - wrong) > 0.15,
          "E13 the sample is closer to the right beta than the wrong one");

    /* 4. Typed absence: zero replicas is NODATA, never a silent pass. */
    TemperParams bad = p;
    bad.num_replicas = 0;
    const TemperResult n = temper_run(m, bad);
    check(!n.ok, "E13 zero replicas is refused");
    check(n.detail.rfind("NODATA:", 0) == 0, "E13 the refusal is a typed NODATA detail");
    check(n.receipt_sha256.empty(), "E13 NODATA carries no receipt");

    return result_from(c0, f0);
#endif
}

/* ========================================================================= */
/* Case table and dispatch                                                   */
/* ========================================================================= */

struct Entry {
    const char* name;
    const char* engine;
    const char* cutwire;
    const char* control;
    CaseResult (*fn)();
};

const Entry kCases[] = {
    {"e01_floquet_random_phase", "E01", "CW_31_21", "fixed-k-hysteretic-cooldown", case_e01_floquet_random_phase},
    {"e02_pimc_gamma0_ablation", "E02", "CW_31_22", "parallel-tempering-tabu-cpsat", case_e02_pimc_gamma0_ablation},
    {"e03_ctqw_unitarity_and_phi0", "E03", "CW_31_23", "equal-spmv-ppr-and-dephased-null", case_e03_ctqw_unitarity_and_phi0},
    {"e04_debye_and_tokamak_nodata", "E04", "CW_31_24", "flat-sliding-window-and-reactive-aimd", case_e04_debye_and_tokamak_nodata},
    {"e05_so8_gauge_invariance", "E05", "CW_31_25", "sha256-and-abelian-sheaf-h1", case_e05_so8_gauge_invariance},
    {"e06_birkhoff_exact_recon", "E06", "CW_31_26", "flat-dedup-oldest-prefix-fold", case_e06_birkhoff_exact_recon},
    {"e07_euler_and_howard_karp", "E07", "CW_31_27", "tarjan-scc-and-degree-baseline", case_e07_euler_and_howard_karp},
    {"e08_10k_adversarial_grads", "E08", "CW_31_28", "euclidean-adam-box-clamp", case_e08_10k_adversarial_grads},
    {"e09_noncommute_and_detJ1", "E09", "CW_31_29", "equal-byte-hrr-xor-vsa", case_e09_noncommute_and_detJ1},
    {"e10_sinkhorn_coverage", "E10", "CW_31_30", "greedy-model-router-ewma", case_e10_sinkhorn_coverage},
    {"e11_ladder_l0_vs_l2", "E11", "CW_31_31", "matched-flop-sgd-lora-hopfield", case_e11_ladder_l0_vs_l2},
    {"e12_kulisch_and_wire_strict", "E12", "CW_31_32", "zstd-and-float-accumulation", case_e12_kulisch_and_wire_strict},
    {"e13_tempering_parity_boltzmann", "E13", "CW_31_33", "cold-single-temperature-metropolis", case_e13_tempering_parity_boltzmann},
};

/* Exercises the FrontierArena registration/decision path with the real
 * public API.  No matched-control TOST effect was measured in this lane, so
 * the honest arena outcome is MUTATE_NEXT with a typed reason - never a
 * PROD_FRONTIER promotion on unmeasured numbers. */
void arena_probe(const Entry& e, CaseStatus status) {
#if !CY_HAS_ARENA
    std::printf("  [arena] NODATA:frontier_arena-header-missing\n");
#else
    using namespace cyber::frontier;
    FrontierArena arena;
    ArenaEngineHooks hooks;
    hooks.engine_id = e.engine;
    hooks.engine_name = e.name;
    hooks.mathematical_family = "classical_cpu_deterministic_frontier";
    hooks.matched_control_id = e.control;
    check(arena.register_engine(hooks), "arena registers the engine hook");
    check(!arena.register_engine(hooks), "arena refuses a duplicate engine id (one writer)");
    {
        const auto initial = arena.status_of(e.engine);
        check(initial.has_value() && *initial == ArenaStatus::ExpCandidate,
              "arena starts the engine at EXP_CANDIDATE");
    }

    ArenaTrialResult trial;
    trial.engine_id = e.engine;
    trial.matched_control_id = e.control;
    /* The case's oracle/null evidence is real; the effect size is not. */
    trial.scalar_oracle_ok = status == CaseStatus::Pass;
    trial.null_ablation_ok = status == CaseStatus::Pass;
    trial.sanitizer_clean = true;
    trial.effect_vs_control = std::numeric_limits<double>::quiet_NaN();
    trial.sesoi_threshold = 0.10;
    trial.tost_p_value = std::numeric_limits<double>::quiet_NaN();
    const ArenaDecision d = arena.record_trial(trial);
    check(d.next_status != ArenaStatus::ProdFrontier,
          "arena never promotes without a measured TOST receipt");
    check(d.next_status == ArenaStatus::MutateNext,
          "arena keeps the engine at MUTATE_NEXT (no TOST receipt)");
    check(d.reason.rfind("MUTATE_NEXT:", 0) == 0,
          "arena records a typed MUTATE_NEXT reason");
    if (status == CaseStatus::Pass) {
        check(d.reason == "MUTATE_NEXT:invalid-trial-nodata",
              "unmeasured effect/p is exactly MUTATE_NEXT:invalid-trial-nodata");
    }
    const auto st = arena.status_of(e.engine);
    check(st.has_value() && *st == ArenaStatus::MutateNext,
          "status_of reports MUTATE_NEXT for the engine");
    check(arena.negative_receipts().size() == 1,
          "the MUTATE_NEXT outcome is preserved as a negative receipt");
    check(compute_receipt_sha256(trial, d) == arena.receipts().front().receipt_sha256,
          "arena receipt is content-addressed (same trial -> same SHA)");
    check(!arena.registry_json().empty(), "arena registry projection is non-empty");
    check(arena.registry_json().find("\"status\":\"MUTATE_NEXT\"") != std::string::npos,
          "registry projection carries MUTATE_NEXT, never PROD_FRONTIER");
#endif
}

} // namespace

int main(int argc, char** argv) {
    std::string want;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            want = argv[++i];
        } else if (arg == "--break") {
            g_break = true;
        } else if (arg == "--list") {
            for (const Entry& e : kCases)
                std::printf("%s\t%s\t%s\n", e.name, e.cutwire, e.engine);
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
            return 2;
        }
    }

    const Entry* selected = nullptr;
    if (!want.empty()) {
        for (const Entry& e : kCases)
            if (want == e.name) selected = &e;
        if (selected == nullptr) {
            std::fprintf(stderr, "unknown case: %s\n", want.c_str());
            return 2;
        }
    }

    int passed = 0, failed = 0, nodata = 0;
    const int n = selected != nullptr ? 1 : static_cast<int>(sizeof(kCases) / sizeof(kCases[0]));
    std::printf("test_p31_frontier_all: %d case(s), break=%d\n", n, g_break ? 1 : 0);
    for (int idx = 0; idx < n; ++idx) {
        const Entry& e = selected != nullptr ? *selected : kCases[idx];
        const int c0 = g_checks, f0 = g_failed;
        CaseResult r;
        try {
            r = e.fn();
        } catch (const std::exception& ex) {
            r = nodata_case("NODATA:engine-exception");
            r.detail += std::string(":") + ex.what();
        } catch (...) {
            r = nodata_case("NODATA:engine-exception:unknown");
        }
        if (r.status != CaseStatus::NoData) {
            r.checks = g_checks - c0;
            r.failures = g_failed - f0;
            r.status = r.failures > 0 ? CaseStatus::Fail : CaseStatus::Pass;
        }

        const int ac0 = g_checks, af0 = g_failed;
        arena_probe(e, r.status);
        r.checks += g_checks - ac0;
        if (g_failed > af0) {
            r.status = CaseStatus::Fail;
            r.failures += g_failed - af0;
        }

        switch (r.status) {
            case CaseStatus::Pass: ++passed; break;
            case CaseStatus::Fail: ++failed; break;
            case CaseStatus::NoData: ++nodata; break;
        }
        std::printf("[CASE] %-30s %-6s checks=%d failures=%d %s\n", e.name,
                    status_name(r.status), r.checks, r.failures, r.detail.c_str());
    }

    std::printf("SUMMARY passed=%d failed=%d nodata=%d\n", passed, failed, nodata);
    /* NODATA is typed absence, never a pass. certify-v2's G19 reads only the
     * exit code, so an engine that could not be proven (missing header, engine
     * exception) must fail the process instead of letting G19 record PASS. */
    return (failed > 0 || nodata > 0) ? 1 : 0;
}
