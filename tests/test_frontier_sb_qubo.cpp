/* Wave 4 Lane 4A tests: 8-trajectory dSB / HbSB / HoSB Simulated Bifurcation
 * (Q3, Plan 37 A8) + FrontierArena registration. Zero hardcoded scratch paths. */

#include "cyber/frontier_arena.hpp"
#include "cyber/frontier_sb_qubo.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <vector>

using namespace cyber::frontier;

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

SbProblem make_frustrated_ising(std::uint32_t n, std::uint64_t seed) {
  SbProblem p;
  p.n = n;
  p.J.assign(static_cast<std::size_t>(n) * n, 0.0f);
  p.h.assign(n, 0.0f);
  std::uint64_t rng = seed;
  auto next_sgn = [&rng]() {
    rng += 0x9e3779b97f4a7c15ULL;
    std::uint64_t z = rng;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    z ^= (z >> 31);
    return (z & 1ULL) ? 1.0f : -1.0f;
  };
  for (std::uint32_t i = 0; i < n; ++i) {
    const std::uint32_t j = (i + 1u) % n;
    p.J[static_cast<std::size_t>(i) * n + j] -= 1.5f;
    p.J[static_cast<std::size_t>(j) * n + i] -= 1.5f;
    const std::uint32_t c = (i + 5u) % n;
    const float wc = (i & 1u) ? 0.9f : -0.9f;
    p.J[static_cast<std::size_t>(i) * n + c] += wc;
    p.J[static_cast<std::size_t>(c) * n + i] += wc;
    p.h[i] = 0.05f * next_sgn();
  }
  return p;
}

void test_dsb_hbsb_beat_greedy() {
  const SbProblem prob = make_frustrated_ising(24u, 0xCAFEBABE1234ULL);

  int dsb_wins = 0;
  int hbsb_wins = 0;
  double dsb_sum = 0.0;
  double hbsb_sum = 0.0;
  double gr_sum = 0.0;
  bool gamma_moved = false;

  for (std::uint64_t s = 1; s <= 12; ++s) {
    SbConfig d_cfg;
    d_cfg.variant = SbVariant::Discrete;
    d_cfg.steps = 500u;
    d_cfg.seed = 1000u + s;
    const SbResult dr = sb_solve(prob, d_cfg);

    SbConfig h_cfg;
    h_cfg.variant = SbVariant::Heated;
    h_cfg.steps = 500u;
    h_cfg.seed = 1000u + s;
    h_cfg.temp_init = 0.6f;
    h_cfg.temp_final = 0.02f;
    const SbResult hr = sb_solve(prob, h_cfg);

    const SbResult gr = sb_greedy_descent(prob, 1000u + s, 1u);

    check(dr.ok && hr.ok && gr.ok, "SB: solve succeeds");
    if (dr.best_energy < gr.best_energy - 1e-6) ++dsb_wins;
    if (hr.best_energy < gr.best_energy - 1e-6) ++hbsb_wins;
    dsb_sum += dr.best_energy;
    hbsb_sum += hr.best_energy;
    gr_sum += gr.best_energy;
    for (std::uint32_t r = 0; r < kSbNumTrajectories; ++r) {
      if (std::abs(hr.final_gamma[r]) > 1e-6f) gamma_moved = true;
    }
  }
  std::printf("INFO mean energies (lower better): dSB=%.3f HbSB=%.3f greedy=%.3f (wins %d/12, %d/12)\n",
              dsb_sum / 12.0, hbsb_sum / 12.0, gr_sum / 12.0, dsb_wins, hbsb_wins);
  check(dsb_sum < gr_sum && dsb_wins >= 6,
        "dSB beats matched greedy single-spin-flip on frustrated Ising");
  check(hbsb_sum < gr_sum && hbsb_wins >= 6,
        "HbSB beats matched greedy single-spin-flip on frustrated Ising");
  check(gamma_moved, "HbSB Nose-Hoover thermostat gamma evolves away from zero");
}

void test_hosb_matches_brute_force() {
  SbProblem p;
  p.n = 10u;
  p.J.assign(100u, 0.0f);
  p.h.assign(10u, 0.0f);
  /* Native 3-body hypergraph with competing frustrated parity constraints. */
  p.hyper3 = {
      {0, 1, 2, 1.5f},
      {1, 2, 3, -1.2f},
      {2, 3, 4, 1.8f},
      {3, 4, 5, -1.1f},
      {4, 5, 6, 1.6f},
      {5, 6, 7, -1.4f},
      {6, 7, 8, 1.3f},
      {7, 8, 9, -1.5f},
      {0, 4, 8, 1.0f},
      {1, 5, 9, -1.0f},
  };
  p.h[0] = 0.25f;
  p.h[9] = -0.2f;

  /* Exact brute force over all 2^10 = 1024 spin states. */
  double exact_min = std::numeric_limits<double>::infinity();
  std::vector<std::int8_t> spins(p.n, 1);
  for (std::uint32_t mask = 0u; mask < (1u << p.n); ++mask) {
    for (std::uint32_t i = 0; i < p.n; ++i) {
      spins[i] = ((mask >> i) & 1u) ? std::int8_t{1} : std::int8_t{-1};
    }
    exact_min = std::min(exact_min, sb_ising_energy(p, spins));
  }

  SbConfig cfg;
  cfg.variant = SbVariant::HigherOrder;
  cfg.steps = 600u;
  cfg.dt = 0.4f;
  cfg.seed = 0x3B0D1E5ULL;
  const SbResult hr = sb_solve(p, cfg);
  std::printf("INFO HoSB 3-body energy=%.6f brute_force_min=%.6f\n",
              hr.best_energy, exact_min);
  check(hr.ok && std::abs(hr.best_energy - exact_min) < 1e-6,
        "HoSB 3-body native hypergraph matches exact brute-force minimum");
}

void test_avx2_scalar_parity_and_nodata() {
  SbProblem p = make_frustrated_ising(19u, 0x99887766ULL);
  p.hyper3 = {{0, 3, 7, 0.8f}, {2, 9, 14, -0.7f}};

  for (SbVariant var : {SbVariant::Discrete, SbVariant::Heated, SbVariant::HigherOrder}) {
    sb_reset_counters();
    SbConfig sc;
    sc.variant = var;
    sc.steps = 80u;
    sc.seed = 424242ULL;
    sc.use_avx2 = false;
    const SbResult sr = sb_solve(p, sc);
    const std::uint64_t sc_cnt = sb_scalar_calls();

    sb_reset_counters();
    SbConfig av;
    av.variant = var;
    av.steps = 80u;
    av.seed = 424242ULL;
    av.use_avx2 = true;
    const SbResult ar = sb_solve(p, av);
    const std::uint64_t av_cnt = sb_avx2_calls();

    check(sr.ok && ar.ok, "SB parity: both paths ok");
    check(sc_cnt == 1u, "SB parity: scalar counter increments");
    if (sb_avx2_available()) {
      check(av_cnt == 1u, "SB parity: AVX2 counter increments when attested");
    }
    check(std::abs(sr.best_energy - ar.best_energy) <= 1e-3,
          "SB parity: AVX2 vs scalar best energy matches");
    check(std::abs(sr.final_x_checksum - ar.final_x_checksum) <= 1e-2f,
          "SB parity: AVX2 vs scalar final_x_checksum matches");
  }

  /* Fail-closed NODATA checks. */
  SbProblem too_big;
  too_big.n = kSbMaxVars + 1u;
  const SbResult br = sb_solve(too_big);
  check(!br.ok && br.reason.rfind("NODATA:", 0) == 0,
        "SB: N > 512 fails closed with NODATA");

  SbProblem dup_he;
  dup_he.n = 4u;
  dup_he.J.assign(16u, 0.0f);
  dup_he.hyper3 = {{0, 0, 2, 1.0f}};
  const SbResult dr = sb_solve(dup_he);
  check(!dr.ok && dr.reason.rfind("NODATA:", 0) == 0,
        "SB: duplicate hyperedge index fails closed with NODATA");
}

void test_arena_registration() {
  FrontierArena arena;
  check(register_sb_qubo_arena_engine(arena), "SB: registered in FrontierArena");
  check(!register_sb_qubo_arena_engine(arena), "SB: duplicate registration refused");
  check(arena.find("Q3-SB") != nullptr, "SB: arena finds Q3-SB");

  ArenaTrialConfig cfg;
  cfg.seed = 77;
  cfg.sesoi = 0.05;
  const auto out = arena.run_registered("Q3-SB", cfg);
  check(out.ran && out.nodata.empty(), "SB: arena trial ran cleanly");
  check(out.decision.next_status == ArenaStatus::ProdFrontier,
        "SB: arena promotes Q3-SB against greedy_single_flip");
}

} /* namespace */

int main() {
  test_dsb_hbsb_beat_greedy();
  test_hosb_matches_brute_force();
  test_avx2_scalar_parity_and_nodata();
  test_arena_registration();
  std::printf("\nSUMMARY: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
