/* Standalone tests for the Plan 31 Wave 11 L11.3 (E02) bit-transposed PIMC.
 *
 * Build:
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_frontier_pimc.cpp \
 *       src/cognitive/frontier_pimc.cpp -o /tmp/test_frontier_pimc
 *
 * What is checked:
 *   1. AVX2 local field / slice energy == independent scalar explicit [tau][i]
 *      oracle on identical configurations (several graph shapes and seeds).
 *   2. q_EA via _mm256_xor_si256 + nibble-LUT popcount == scalar __builtin_popcount
 *      exactly, q_EA ~ 1 for a collapsed ring and clearly lower when frustrated
 *      (non-vacuity: the two states must not read the same).
 *   3. Worldline Swendsen-Wang detailed balance against the exact 1-D Ising
 *      ring transfer matrix for N=1 (both the AVX2 and scalar sweep paths).
 *   4. Determinism: identical seed -> identical spins / RNG / time-to-target.
 *   5. Tall-narrow barrier benchmark: sweeps-to-target at Gamma > 0 versus
 *      Gamma = 0 over several seeds. Reported honestly; NODATA if no gain.
 */

#include "cyber/frontier_pimc.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <utility>
#include <vector>

using namespace cyber::frontier;

static int g_failures = 0;

static void check(bool cond, const char* what) {
    if (!cond) {
        std::printf("FAIL %s\n", what);
        ++g_failures;
    }
}

/* ------------------------------------------------------------------------- */
/* Model construction helpers.                                               */
/* ------------------------------------------------------------------------- */
static PimcModel make_model(uint32_t n, const std::vector<float>& h,
                            const std::vector<std::pair<uint32_t, uint32_t>>& edges,
                            const std::vector<float>& J) {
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
    for (uint32_t i = 0; i < n; ++i) {
        m.row_ptr[i + 1] = m.row_ptr[i] + static_cast<uint32_t>(adj[i].size());
    }
    m.col_idx.reserve(m.row_ptr[n]);
    m.J_val.reserve(m.row_ptr[n]);
    for (uint32_t i = 0; i < n; ++i) {
        for (const auto& [j, jv] : adj[i]) {
            m.col_idx.push_back(j);
            m.J_val.push_back(jv);
        }
    }
    return m;
}

static PimcModel make_ring(uint32_t n, float base_j, float base_h) {
    std::vector<float> h(n);
    std::vector<std::pair<uint32_t, uint32_t>> edges;
    std::vector<float> J;
    for (uint32_t i = 0; i < n; ++i) {
        h[i] = base_h * (static_cast<float>(i % 3) - 1.0f);
        edges.push_back({i, (i + 1) % n});
        J.push_back(base_j / static_cast<float>(1 + (i % 4)));
    }
    return make_model(n, h, edges, J);
}

static PimcModel make_star(uint32_t n, float base_j, float base_h) {
    std::vector<float> h(n, base_h);
    std::vector<std::pair<uint32_t, uint32_t>> edges;
    std::vector<float> J;
    for (uint32_t i = 1; i < n; ++i) {
        edges.push_back({0, i});
        J.push_back(base_j * ((i & 1u) ? 1.0f : -0.75f));
    }
    return make_model(n, h, edges, J);
}

static PimcModel make_random_dense(uint32_t n, uint64_t seed, float scale) {
    uint64_t rng = seed;
    std::vector<float> h(n);
    for (uint32_t i = 0; i < n; ++i) {
        h[i] = static_cast<float>(static_cast<int>(splitmix64_next(rng) % 7) - 3) * 0.25f;
    }
    std::vector<std::pair<uint32_t, uint32_t>> edges;
    std::vector<float> J;
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = i + 1; j < n; ++j) {
            edges.push_back({i, j});
            const double u = splitmix64_unit(rng);
            J.push_back(static_cast<float>((u * 2.0 - 1.0) * scale));
        }
    }
    return make_model(n, h, edges, J);
}

static double max_abs_diff(const std::vector<float>& a, const std::vector<float>& b) {
    double worst = 0.0;
    for (std::size_t i = 0; i < a.size() && i < b.size(); ++i) {
        worst = std::max(worst, std::fabs(static_cast<double>(a[i]) - static_cast<double>(b[i])));
    }
    return worst;
}

/* ------------------------------------------------------------------------- */
/* 1. AVX2 bit-transposed field/energy versus the scalar [tau][i] oracle.     */
/* ------------------------------------------------------------------------- */
static void test_avx2_scalar_parity() {
    std::vector<PimcModel> models;
    models.push_back(make_ring(13, 1.0f, 0.4f));      // odd size -> AVX2 tail
    models.push_back(make_star(11, 0.9f, -0.3f));     // hub, mixed signs
    models.push_back(make_random_dense(17, 0xA5A5A5A5ULL, 1.2f));
    models.push_back(make_model(1, {0.7f}, {}, {}));  // single variable

    double worst_field = 0.0;
    double worst_energy = 0.0;
    uint32_t cases = 0;
    for (const PimcModel& m : models) {
        check(pimc_model_valid(m), "model validity");
        for (uint64_t seed = 1; seed <= 3; ++seed) {
            PimcState st;
            pimc_seed_state(m, st, seed * 0x9E3779B97F4A7C15ULL, true);
            std::vector<int8_t> tau_major;
            pimc_expand_tau_major(m, st, tau_major);
            check(tau_major.size() == 32u * m.num_vars, "tau-major size");
            for (uint32_t tau = 0; tau < kPimcSlices; ++tau) {
                std::vector<float> f_avx2(m.num_vars), f_scalar(m.num_vars);
                pimc_local_field_avx2(m, st, tau, f_avx2.data());
                pimc_local_field_scalar(m, tau_major.data(), tau, f_scalar.data());
                worst_field = std::max(worst_field, max_abs_diff(f_avx2, f_scalar));
                const double e_avx2 = pimc_slice_energy_avx2(m, st, tau);
                const double e_scalar = pimc_slice_energy_scalar(m, tau_major.data(), tau);
                worst_energy = std::max(worst_energy, std::fabs(e_avx2 - e_scalar));
                ++cases;
            }
            /* pack(expand(state)) is the identity on the Trotter ring. */
            PimcState round;
            round.rng_state = st.rng_state;
            pimc_pack_tau_major(m, tau_major, round);
            check(round.spins == st.spins, "pack/expand roundtrip");
        }
    }
    std::printf("[parity] %u slice cases, max |dH| = %.3e, max |dE| = %.3e (avx2=%d)\n",
                cases, worst_field, worst_energy, pimc_avx2_available() ? 1 : 0);
    check(worst_field < 1e-4, "AVX2 local field matches scalar oracle");
    check(worst_energy < 1e-3, "AVX2 slice energy matches scalar oracle");
}

/* ------------------------------------------------------------------------- */
/* 2. Edwards-Anderson overlap: exact AVX2/scalar parity + non-vacuity.       */
/* ------------------------------------------------------------------------- */
static void test_q_ea() {
    const PimcModel m = make_ring(5, 1.0f, 0.0f);
    PimcState collapsed;
    pimc_seed_state(m, collapsed, 7, false); // every slice +1
    PimcState frustrated;
    pimc_seed_state(m, frustrated, 7, false);
    for (uint32_t i = 0; i < m.num_vars; ++i) frustrated.spins[i] = 0x0000FFFFu;

    const double q_collapsed = pimc_q_ea_avx2(m, collapsed);
    const double q_frustrated = pimc_q_ea_avx2(m, frustrated);
    check(std::fabs(q_collapsed - 1.0) < 1e-12, "q_EA ~ 1 for a collapsed ring");
    check(q_frustrated < -0.99, "q_EA ~ -1 for half-ring-anticorrelated slices");
    check(q_collapsed - q_frustrated > 0.5, "q_EA non-vacuity: collapsed != frustrated");

    for (uint64_t seed = 1; seed <= 8; ++seed) {
        PimcState st;
        pimc_seed_state(m, st, seed, true);
        const double qa = pimc_q_ea_avx2(m, st);
        const double qs = pimc_q_ea_scalar(m, st);
        check(qa == qs, "q_EA AVX2 == scalar (exact integer count)");
        check(qa >= -1.0 && qa <= 1.0, "q_EA range");
    }
    std::printf("[q_ea] collapsed=%.4f frustrated=%.4f\n", q_collapsed, q_frustrated);
}

/* ------------------------------------------------------------------------- */
/* 3. Detailed balance of the worldline SW sweep against the exact 1-D Ising  */
/*    ring transfer matrix (N = 1, P = 32).                                   */
/* ------------------------------------------------------------------------- */
static double exact_ring_magnetization(double a, double b, uint32_t slices) {
    /* weight ∝ exp(a sum_tau sigma_tau + b sum_tau sigma_tau sigma_{tau+1}) */
    double M[2][2];
    for (int s = 0; s < 2; ++s) {
        const double ss = (s == 0) ? 1.0 : -1.0;
        for (int t = 0; t < 2; ++t) {
            const double st = (t == 0) ? 1.0 : -1.0;
            M[s][t] = std::exp(a * ss + b * ss * st);
        }
    }
    double R[2][2] = {{1.0, 0.0}, {0.0, 1.0}};
    for (uint32_t step = 0; step < slices; ++step) {
        double T[2][2];
        for (int i = 0; i < 2; ++i) {
            for (int j = 0; j < 2; ++j) {
                T[i][j] = R[i][0] * M[0][j] + R[i][1] * M[1][j];
            }
        }
        for (int i = 0; i < 2; ++i) {
            for (int j = 0; j < 2; ++j) R[i][j] = T[i][j];
        }
    }
    const double Z = R[0][0] + R[1][1];
    const double num = R[0][0] - R[1][1]; // Tr(diag(1,-1) M^P)
    return num / Z;
}

static double measure_magnetization(bool avx2, uint64_t seed, double beta, double gamma,
                                    double h, uint32_t burn, uint32_t samples,
                                    uint32_t stride) {
    const PimcModel m = make_model(1, {static_cast<float>(h)}, {}, {});
    PimcState st;
    pimc_seed_state(m, st, seed, true);
    PimcParams params;
    params.beta = beta;
    params.gamma = gamma;
    for (uint32_t s = 0; s < burn; ++s) {
        if (avx2) pimc_worldline_sweep_sw(m, st, params);
        else pimc_worldline_sweep_sw_scalar(m, st, params);
    }
    double acc = 0.0;
    for (uint32_t s = 0; s < samples; ++s) {
        for (uint32_t k = 0; k < stride; ++k) {
            if (avx2) pimc_worldline_sweep_sw(m, st, params);
            else pimc_worldline_sweep_sw_scalar(m, st, params);
        }
        double slice_sum = 0.0;
        for (uint32_t tau = 0; tau < kPimcSlices; ++tau) {
            slice_sum += ((st.spins[0] >> tau) & 1u) ? -1.0 : 1.0;
        }
        acc += slice_sum / static_cast<double>(kPimcSlices);
    }
    return acc / static_cast<double>(samples);
}

static void test_detailed_balance() {
    const double beta = 1.0;
    const double gamma = 17.0;
    const double h = 2.0;
    const double p_bond = pimc_bond_probability(beta, gamma, kPimcSlices);
    const double b = -0.5 * std::log(std::max(std::tanh(beta * gamma / kPimcSlices), 1e-12));
    const double a = beta * h / static_cast<double>(kPimcSlices);
    const double exact = exact_ring_magnetization(a, b, kPimcSlices);

    const double m_avx2 = measure_magnetization(true, 11, beta, gamma, h, 2000, 4000, 2);
    const double m_scalar = measure_magnetization(false, 23, beta, gamma, h, 2000, 4000, 2);
    const double tol = 0.02;
    std::printf("[balance] p_bond=%.4f exact=<m>=%.4f avx2=%.4f scalar=%.4f tol=%.3f\n",
                p_bond, exact, m_avx2, m_scalar, tol);
    check(std::fabs(m_avx2 - exact) < tol, "AVX2 SW sweep matches exact 1-D Ising magnetization");
    check(std::fabs(m_scalar - exact) < tol, "scalar SW sweep matches exact 1-D Ising magnetization");
}

/* ------------------------------------------------------------------------- */
/* 4. Determinism.                                                           */
/* ------------------------------------------------------------------------- */
static void test_determinism() {
    const PimcModel m = make_ring(21, 0.8f, 0.2f);
    PimcParams params;
    params.beta = 0.9;
    params.gamma = 6.0;

    PimcState a;
    PimcState b;
    pimc_seed_state(m, a, 0xDEADBEEFCAFEF00DULL, true);
    b = a;
    for (int s = 0; s < 16; ++s) {
        pimc_worldline_sweep_sw(m, a, params);
        pimc_worldline_sweep_sw(m, b, params);
    }
    check(a.spins == b.spins, "same seed -> same spins");
    check(a.rng_state == b.rng_state, "same seed -> same RNG stream");

    PimcState init;
    pimc_seed_state(m, init, 1234, true);
    const double target = pimc_mean_classical_energy_avx2(m, init) - 5.0;
    const PimcTimeToTarget r1 = pimc_time_to_target(m, init, params, target, 64, true);
    const PimcTimeToTarget r2 = pimc_time_to_target(m, init, params, target, 64, true);
    check(r1.reached == r2.reached && r1.sweeps == r2.sweeps &&
               r1.best_energy == r2.best_energy,
           "same seed -> same time-to-target");
}

/* ------------------------------------------------------------------------- */
/* 5. Tall-narrow barrier benchmark.                                          */
/* ------------------------------------------------------------------------- */
/* Two strongly coupled blocks with a ferromagnetic inter-block coupling.
 * Starting from A=+1, B=-1 the single-spin costs are
 *   Delta E_A = 2*J_A*(n_a-1) + 2*K*n_b,  Delta E_B = 2*J_B*(n_b-1) + 2*K*n_a,
 * both positive for J_A=3, J_B=2, K=1, n_a=n_b=12 (42 and 20), while flipping
 * all of B lowers the energy by 2*K*n_a*n_b = 288. That is a tall, narrow
 * barrier: width n_b, height set by the intra-block couplings. */
static PimcModel make_pinned_blocks(uint32_t n_a, uint32_t n_b, float j_a, float j_b,
                                    float k_cross) {
    const uint32_t n = n_a + n_b;
    std::vector<float> h(n, 0.0f);
    std::vector<std::pair<uint32_t, uint32_t>> edges;
    std::vector<float> J;
    for (uint32_t i = 0; i < n_a; ++i) {
        for (uint32_t k = i + 1; k < n_a; ++k) {
            edges.push_back({i, k});
            J.push_back(j_a);
        }
    }
    for (uint32_t i = n_a; i < n; ++i) {
        for (uint32_t k = i + 1; k < n; ++k) {
            edges.push_back({i, k});
            J.push_back(j_b);
        }
    }
    for (uint32_t i = 0; i < n_a; ++i) {
        for (uint32_t k = n_a; k < n; ++k) {
            edges.push_back({i, k});
            J.push_back(k_cross);
        }
    }
    return make_model(n, h, edges, J);
}

static void test_barrier_benchmark() {
    const uint32_t n_a = 12;
    const uint32_t n_b = 12;
    PimcModel m = make_pinned_blocks(n_a, n_b, 3.0f, 2.0f, 1.0f);

    /* Ground state: both blocks +1 (all slices equal). Target is 1.0 above it. */
    PimcState ground;
    pimc_seed_state(m, ground, 0, false);
    const double e_ground = pimc_mean_classical_energy_avx2(m, ground);
    const double target = e_ground + 1.0;

    /* Metastable start: A all +1, B all -1 (every Trotter slice). */
    PimcState init;
    pimc_seed_state(m, init, 0, false);
    for (uint32_t i = n_a; i < n_a + n_b; ++i) init.spins[i] = 0xFFFFFFFFu;

    PimcParams control;
    control.beta = 1.0;
    control.gamma = 0.0;
    PimcParams tunnel;
    tunnel.beta = 1.0;
    tunnel.gamma = 4.0;

    const uint32_t max_sweeps = 200;
    uint32_t wins = 0;
    uint32_t reached_tunnel = 0;
    uint32_t reached_control = 0;
    std::printf("[bench] n=%u target=%.3f (ground=%.3f) max_sweeps=%u gamma_tunnel=%.1f\n",
                m.num_vars, target, e_ground, max_sweeps, tunnel.gamma);
    for (uint64_t seed = 1; seed <= 5; ++seed) {
        PimcState s0 = init;
        PimcState s1 = init;
        s0.rng_state = seed;
        s1.rng_state = seed;
        const PimcTimeToTarget r0 =
            pimc_time_to_target(m, s0, control, target, max_sweeps, true);
        const PimcTimeToTarget r1 =
            pimc_time_to_target(m, s1, tunnel, target, max_sweeps, true);
        if (r0.reached) ++reached_control;
        if (r1.reached) ++reached_tunnel;
        const bool win = r1.reached && (!r0.reached || r1.sweeps < r0.sweeps);
        if (win) ++wins;
        std::printf("[bench] seed=%llu gamma0: reached=%d sweeps=%u best=%.3f | "
                    "gamma>0: reached=%d sweeps=%u best=%.3f | win=%d\n",
                    static_cast<unsigned long long>(seed), r0.reached ? 1 : 0, r0.sweeps,
                    r0.best_energy, r1.reached ? 1 : 0, r1.sweeps, r1.best_energy,
                    win ? 1 : 0);
    }
    if (reached_tunnel == 0) {
        std::printf("NODATA:no-tunnel-run-reached-target\n");
    } else if (wins >= 3) {
        std::printf("[bench] PASS tunnel wins %u/5 (control reached %u/5)\n", wins,
                    reached_control);
    } else {
        std::printf("NODATA:tunnel-gain-not-established wins=%u/5 tunnel_reached=%u/5\n", wins,
                    reached_tunnel);
    }
}

/* ------------------------------------------------------------------------- */
/* Bond-probability identity.                                                */
/* ------------------------------------------------------------------------- */
static void test_bond_identity() {
    for (double beta : {0.25, 1.0, 2.5}) {
        for (double gamma : {0.0, 1.0, 8.0, 32.0}) {
            const double p = pimc_bond_probability(beta, gamma, kPimcSlices);
            const double expect = 1.0 - std::tanh(beta * gamma / kPimcSlices);
            check(std::fabs(p - expect) < 1e-15, "p_bond == 1 - tanh(beta*Gamma/P)");
            if (gamma > 0.0) {
                const double j = pimc_j_perp(beta, gamma, kPimcSlices);
                const double recovered = 1.0 - std::exp(-2.0 * beta * j);
                check(std::fabs(recovered - p) < 1e-9,
                      "p_bond == 1 - exp(-2 beta J_perp)");
            }
        }
    }
    check(pimc_bond_probability(1.0, 0.0, kPimcSlices) == 1.0, "Gamma=0 -> full bonding");
    check(pimc_gamma_at(8.0, 0.0, 0.5) == 4.0, "linear Gamma(s) schedule");
}

int main() {
    std::printf("[test_frontier_pimc] avx2=%d\n", pimc_avx2_available() ? 1 : 0);
    test_bond_identity();
    test_avx2_scalar_parity();
    test_q_ea();
    test_detailed_balance();
    test_determinism();
    test_barrier_benchmark();
    if (g_failures == 0) {
        std::printf("[test_frontier_pimc] PASS\n");
        return 0;
    }
    std::printf("[test_frontier_pimc] FAIL failures=%d\n", g_failures);
    return 1;
}
