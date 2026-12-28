/* Wave 4 Lane 4A differential ON/OFF physics & kinetic tests:
 *   1. DM-VNE: coherent phase ON (0) vs destructive (pi)
 *   2. CTQW: chiral phase ON vs phi=0 OFF + Cesaro M=4 shared Chebyshev basis
 *   3. BSVGD: eta > 0 (with branching) vs eta == 0 on asymmetric 2-well escape
 *   4. Landau: nu > 0 kills recurrence vs nu == 0 trips NODATA:recurrence-time
 *   5. AVX2 vs scalar parity across all upgraded kernels
 * Zero hardcoded scratch paths. */

#include "cyber/frontier_ctqw.hpp"
#include "cyber/frontier_dm_vne.hpp"
#include "cyber/frontier_plasma.hpp"
#include "cyber/multihop_synthesis.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

using namespace cyber::frontier;
using namespace cyber::cognitive;

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name) {
  if (cond) {
    ++g_pass;
    std::printf("[PASS] %s\n", name);
  } else {
    ++g_fail;
    std::printf("[FAIL] %s\n", name);
  }
}

constexpr double kPi = 3.14159265358979323846;

void test_dmvne_phase_diff() {
  DensityBeliefState st;
  st.rank = 2u;
  st.dim = 8u;
  st.psi_re.assign(16u, 0.0);
  st.psi_im.assign(16u, 0.0);
  st.psi_re[0] = 1.0;
  st.psi_re[8] = 1.0;
  st.weights = {0.5, 0.5};
  st.phases = {0.0, 0.0};
  const auto on = coherent_interference_witness(st);
  st.phases = {0.0, kPi};
  const auto off = coherent_interference_witness(st);
  check(on.ok && off.ok && on.delta_int > 0.99 && off.delta_int < -0.99,
        "DIFF DM-VNE: phase=0 constructive vs phase=pi destructive");
}

void test_ctqw_chiral_and_cesaro() {
  /* Directed triangle: chiral magnetic flux breaks forward/backward symmetry. */
  const std::vector<MagneticEdge> chiral_edges{
      {0, 1, 1.0, CtqwEdgeKind::DirectedCall},
      {1, 2, 1.0, CtqwEdgeKind::DirectedCall},
      {2, 0, 1.0, CtqwEdgeKind::DirectedCall},
  };
  const std::vector<MagneticEdge> zero_edges{
      {0, 1, 1.0, CtqwEdgeKind::Structural},
      {1, 2, 1.0, CtqwEdgeKind::Structural},
      {2, 0, 1.0, CtqwEdgeKind::Structural},
  };
  const MagneticCsr H_on = build_magnetic_csr(3u, chiral_edges);
  const MagneticCsr H_off = build_magnetic_csr(3u, zero_edges);

  const CtqwCesaroResult c_on = ctqw_cesaro_average(H_on, 0u, 3.0);
  const CtqwCesaroResult c_off = ctqw_cesaro_average(H_off, 0u, 3.0);

  check(c_on.ok && c_off.ok, "DIFF CTQW Cesaro: both ok");
  check(c_on.samples == 4u && c_on.times.size() == 4u,
        "CTQW Cesaro: M=4 Golden-ratio samples");
  check(c_on.spmv_steps == c_on.k_used && c_on.k_used > 0u,
        "CTQW Cesaro: single shared Chebyshev basis (spmv_steps == k_used)");
  check(c_on.max_norm_error < 1e-9 && c_off.max_norm_error < 1e-9,
        "CTQW Cesaro: unitarity | ||psi(t_m)||_2 - 1 | < 1e-9 across all M=4 times");

  /* Compare against independent 4-evolution reference call. */
  std::vector<double> init_re{1.0, 0.0, 0.0};
  std::vector<double> init_im{0.0, 0.0, 0.0};
  const CtqwScoreResult ref = ctqw_time_averaged_score(H_on, init_re, init_im, c_on.times);
  double max_ref_diff = 0.0;
  for (std::size_t i = 0; i < 3u; ++i) {
    max_ref_diff = std::max(max_ref_diff, std::abs(c_on.prob[i] - ref.score[i]));
  }
  check(max_ref_diff < 1e-12,
        "CTQW Cesaro: matches independent 4-call time_averaged_score (< 1e-12)");

  /* Chiral phase ON breaks 1 <-> 2 symmetry; Structural phi=0 preserves it. */
  const double asym_on = std::abs(c_on.prob[1] - c_on.prob[2]);
  const double asym_off = std::abs(c_off.prob[1] - c_off.prob[2]);
  std::printf("INFO CTQW chiral asymmetry |p1-p2|: ON=%.6f OFF=%.6e\n", asym_on, asym_off);
  check(asym_on > 0.01 && asym_off < 1e-12,
        "DIFF CTQW: chiral phase ON breaks symmetry while phi=0 OFF is symmetric");

  /* AVX2 vs scalar parity on Cesaro propagator. */
  const CtqwCesaroResult c_sc = ctqw_cesaro_average(H_on, 0u, 3.0, false);
  const CtqwCesaroResult c_av = ctqw_cesaro_average(H_on, 0u, 3.0, true);
  double max_par = 0.0;
  for (std::size_t i = 0; i < 3u; ++i) {
    max_par = std::max(max_par, std::abs(c_sc.prob[i] - c_av.prob[i]));
  }
  check(c_sc.ok && c_av.ok && max_par < 1e-12,
        "CTQW Cesaro: AVX2 vs scalar parity (< 1e-12)");
}

void test_bsvgd_two_well_diff() {
  /* Asymmetric double well in 1D (embedded in d=2):
   *   Shallow trap at x = -1.2 (U ~ 0.0), deeper global well at x = +1.2 (U ~ -0.6).
   *   All particles start tightly trapped inside the shallow well at x = -1.2. */
  auto two_well = [](const float* x, float* g, uint32_t dim) -> double {
    const double x0 = static_cast<double>(x[0]);
    const double x0_sq = x0 * x0;
    const double u_x = 0.25 * (x0_sq - 1.44) * (x0_sq - 1.44) - 0.25 * x0;
    g[0] = static_cast<float>(x0 * (x0_sq - 1.44) - 0.25);
    double u = u_x;
    for (uint32_t k = 1u; k < dim; ++k) {
      const double xk = static_cast<double>(x[k]);
      u += 0.5 * xk * xk;
      g[k] = static_cast<float>(xk);
    }
    return u;
  };

  constexpr uint32_t B = 16u;
  constexpr uint32_t d = 2u;
  std::vector<float> init(B * d, 0.0f);
  for (uint32_t i = 0; i < B; ++i) {
    init[i * d + 0u] = -1.2f + 0.01f * static_cast<float>(i);
    init[i * d + 1u] = 0.0f;
  }

  BsvgdConfig off_cfg;
  off_cfg.num_particles = B;
  off_cfg.dim = d;
  off_cfg.steps = 120u;
  off_cfg.dt = 0.05f;
  off_cfg.gamma = 1.5f;
  off_cfg.temperature = 0.01f; /* cold enough that local BAOAB stays trapped */
  off_cfg.eta = 0.0f;          /* SVGD coupling OFF */
  off_cfg.enable_branching = false;
  off_cfg.seed = 0x55AA1122ULL;

  BsvgdConfig on_cfg = off_cfg;
  on_cfg.eta = 0.6f;           /* IMQ-SVGD coupling ON */
  on_cfg.bandwidth = 0.45f;
  on_cfg.branch_interval = 10u;
  on_cfg.enable_branching = true;

  const BsvgdResult r_off = bsvgd_explore(off_cfg, two_well, init);
  const BsvgdResult r_on = bsvgd_explore(on_cfg, two_well, init);
  std::printf("INFO BSVGD 2-well: OFF best_e=%.4f spread=%.4f | ON best_e=%.4f spread=%.4f branches=%u\n",
              r_off.best_energy, r_off.spread_l2,
              r_on.best_energy, r_on.spread_l2, r_on.branch_events);

  check(r_off.ok && r_on.ok, "DIFF BSVGD: both runs ok");
  check(r_on.best_energy < r_off.best_energy - 0.15,
        "DIFF BSVGD: eta > 0 escapes shallow well and beats eta == 0");
  check(r_on.spread_l2 > r_off.spread_l2 * 2.0,
        "DIFF BSVGD: IMQ repulsion increases ensemble diversity");
  check(r_on.branch_events > 0u && r_off.branch_events == 0u,
        "DIFF BSVGD: non-local birth-death branching fires when enabled");
}

void test_landau_recurrence_diff() {
  /* Cell-centered B=32, v_max=4 => dv = 0.25, k=1.0 => T_rec = 2*pi/0.25 ~ 25.13.
   * With dt=0.25, steps=64 => horizon=16, 2x horizon=32 > T_rec. */
  LandauPhaseMixConfig cfg_free;
  cfg_free.k = 1.0;
  cfg_free.dt = 0.25;
  cfg_free.nu = 0.0; /* collisionless: must trip NODATA:recurrence-time */
  cfg_free.v_th = 1.0;
  cfg_free.v_max = 4.0;
  cfg_free.steps = 64u;
  cfg_free.recurrence_threshold = 0.15;

  LandauPhaseMixConfig cfg_coll = cfg_free;
  cfg_coll.nu = 0.05; /* collisional: kills filamentation recurrence */

  const LandauPhaseMixResult r_free = landau_phase_mix_step(1.0, cfg_free);
  const LandauPhaseMixResult r_coll = landau_phase_mix_step(1.0, cfg_coll);
  std::printf("INFO Landau 2x-horizon (T_rec=%.2f): nu=0 rebound=%.4f (%s) | nu=0.05 rebound=%.4f (%s)\n",
              r_free.recurrence_time_est, r_free.recurrence_rebound, r_free.reason.c_str(),
              r_coll.recurrence_rebound, r_coll.reason.c_str());

  check(!r_free.ok && r_free.recurrence_detected &&
            r_free.reason == "NODATA:recurrence-time" &&
            r_free.recurrence_rebound > 0.15,
        "DIFF Landau: nu == 0 trips NODATA:recurrence-time on 2x horizon");
  check(r_coll.ok && !r_coll.recurrence_detected &&
            r_coll.recurrence_rebound <= 0.15,
        "DIFF Landau: nu > 0 suppresses recurrence below 0.15");

  /* AVX2 vs scalar parity on collisional phase-mixing kernel. */
  cfg_coll.use_avx2 = false;
  const LandauPhaseMixResult r_sc = landau_phase_mix_step(1.0, cfg_coll);
  cfg_coll.use_avx2 = true;
  const LandauPhaseMixResult r_av = landau_phase_mix_step(1.0, cfg_coll);
  double max_diff = 0.0;
  for (std::uint32_t j = 0; j < kLandauVelocityBins; ++j) {
    max_diff = std::max(max_diff, std::abs(r_sc.g_re[j] - r_av.g_re[j]));
    max_diff = std::max(max_diff, std::abs(r_sc.g_im[j] - r_av.g_im[j]));
  }
  check(r_sc.ok && r_av.ok && max_diff < 1e-13,
        "Landau: AVX2 vs scalar parity (< 1e-13)");
}

} /* namespace */

int main() {
  test_dmvne_phase_diff();
  test_ctqw_chiral_and_cesaro();
  test_bsvgd_two_well_diff();
  test_landau_recurrence_diff();
  std::printf("\nSUMMARY: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
