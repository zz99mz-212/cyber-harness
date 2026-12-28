/* Wave 4 Lane 4A tests: DM-VNE (Q1, arXiv:2602.02117) Hermitian Gram-dual
 * density-matrix belief state kernel. Zero hardcoded scratch paths. */

#include "cyber/frontier_dm_vne.hpp"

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

constexpr double kPi = 3.14159265358979323846;

DensityBeliefState make_pure_basis(std::uint32_t d, std::uint32_t idx) {
  DensityBeliefState s;
  s.rank = 1u;
  s.dim = d;
  s.psi_re.assign(d, 0.0);
  s.psi_im.assign(d, 0.0);
  s.psi_re[idx] = 1.0;
  s.weights = {1.0};
  return s;
}

void test_duplication_invariance_vs_shannon() {
  constexpr std::uint32_t d = 16u;
  DensityBeliefState single;
  single.rank = 2u;
  single.dim = d;
  single.psi_re.assign(single.rank * d, 0.0);
  single.psi_im.assign(single.rank * d, 0.0);
  /* Two orthogonal states with unequal weights (0.7, 0.3). */
  single.psi_re[0] = 1.0;
  single.psi_re[d + 1] = 1.0;
  single.weights = {0.7, 0.3};

  /* Duplicate hypothesis 0 exactly 8x with split weight 0.7/8 each. */
  DensityBeliefState dup;
  dup.rank = 9u;
  dup.dim = d;
  dup.psi_re.assign(dup.rank * d, 0.0);
  dup.psi_im.assign(dup.rank * d, 0.0);
  dup.weights.assign(dup.rank, 0.0);
  for (std::uint32_t k = 0; k < 8u; ++k) {
    dup.psi_re[static_cast<std::size_t>(k) * d + 0u] = 1.0;
    dup.weights[k] = 0.7 / 8.0;
  }
  dup.psi_re[8u * d + 1u] = 1.0;
  dup.weights[8u] = 0.3;

  const DmVneEntropyResult s1 = von_neumann_entropy(single);
  const DmVneEntropyResult s8 = von_neumann_entropy(dup);
  check(s1.ok && s8.ok, "DM-VNE: entropy succeeds for base and 8x duplicated states");
  check(s1.trace_error < 1e-12 && s8.trace_error < 1e-12,
        "DM-VNE: |Tr(G) - 1| < 1e-12");
  check(std::abs(s8.entropy - s1.entropy) < 1e-5,
        "DM-VNE cut-wire: 8x hypothesis duplication keeps S(rho) invariant (< 1e-5)");

  /* Pure 1-hypothesis duplicated 8x: S(rho) = 0 while Shannon H(w) = ln 8. */
  DensityBeliefState pure1 = make_pure_basis(d, 3u);
  DensityBeliefState pure8;
  pure8.rank = 8u;
  pure8.dim = d;
  pure8.psi_re.assign(8u * d, 0.0);
  pure8.psi_im.assign(8u * d, 0.0);
  pure8.weights.assign(8u, 1.0 / 8.0);
  for (std::uint32_t k = 0; k < 8u; ++k) pure8.psi_re[static_cast<std::size_t>(k) * d + 3u] = 1.0;

  const DmVneEntropyResult p1 = von_neumann_entropy(pure1);
  const DmVneEntropyResult p8 = von_neumann_entropy(pure8);
  check(p1.ok && p8.ok, "DM-VNE: pure1 and pure8 succeed");
  check(std::abs(p8.entropy) < 1e-10, "DM-VNE: pure8 S(rho) remains 0");
  check(std::abs((p8.shannon_entropy - p1.shannon_entropy) - std::log(8.0)) < 1e-12,
        "DM-VNE: Shannon H(w) rises by exact ln(8)");
}

void test_bures_and_umegaki() {
  constexpr std::uint32_t d = 12u;
  const DensityBeliefState a = make_pure_basis(d, 0u);
  const DensityBeliefState b = make_pure_basis(d, 1u);

  const BuresResult self = bures_fidelity(a, a);
  check(self.ok && std::abs(self.fidelity - 1.0) < 1e-12 && self.distance < 1e-6,
        "DM-VNE: Bures fidelity(a,a)=1, distance=0");

  const BuresResult orth = bures_fidelity(a, b);
  check(orth.ok && std::abs(orth.fidelity) < 1e-12 &&
            std::abs(orth.distance - std::sqrt(2.0)) < 1e-12,
        "DM-VNE: Bures fidelity(a,b)=0, distance=sqrt(2) for orthogonal states");

  /* Pure superposition at angle theta = pi/3: F = cos^2(pi/3) = 0.25. */
  DensityBeliefState c;
  c.rank = 1u;
  c.dim = d;
  c.psi_re.assign(d, 0.0);
  c.psi_im.assign(d, 0.0);
  c.psi_re[0] = std::cos(kPi / 3.0);
  c.psi_re[1] = std::sin(kPi / 3.0) / std::sqrt(2.0);
  c.psi_im[1] = std::sin(kPi / 3.0) / std::sqrt(2.0);
  c.weights = {1.0};
  const BuresResult ac = bures_fidelity(a, c);
  check(ac.ok && std::abs(ac.fidelity - 0.25) < 1e-12,
        "DM-VNE: Bures fidelity matches cos^2(pi/3)=0.25 for complex state");

  const UmegakiKlResult kl_same = regularized_umegaki_kl(a, a, 1e-4);
  check(kl_same.ok && !kl_same.support_disjoint && kl_same.kl < 1e-3 && kl_same.kl >= -1e-12,
        "DM-VNE: Umegaki KL(a||a) near 0 and not support-disjoint");

  const UmegakiKlResult kl_orth = regularized_umegaki_kl(a, b, 1e-4);
  check(kl_orth.ok && kl_orth.support_disjoint && kl_orth.disjoint_mass > 0.9999 &&
            kl_orth.kl > 5.0,
        "DM-VNE: Umegaki KL flags support_disjoint on orthogonal contradiction");

  /* Partial overlap: sigma mixes both basis states => a is inside supp(sigma). */
  DensityBeliefState mix;
  mix.rank = 2u;
  mix.dim = d;
  mix.psi_re.assign(2u * d, 0.0);
  mix.psi_im.assign(2u * d, 0.0);
  mix.psi_re[0] = 1.0;
  mix.psi_re[d + 1] = 1.0;
  mix.weights = {0.5, 0.5};
  const UmegakiKlResult kl_mix = regularized_umegaki_kl(a, mix, 1e-4);
  check(kl_mix.ok && !kl_mix.support_disjoint &&
            std::abs(kl_mix.kl - std::log(2.0)) < 1e-3,
        "DM-VNE: Umegaki KL(e0 || 0.5 e0 + 0.5 e1) ~ ln(2), support overlapping");
}

void test_interference_witness_and_parity() {
  constexpr std::uint32_t d = 32u;
  DensityBeliefState st;
  st.rank = 2u;
  st.dim = d;
  st.psi_re.assign(2u * d, 0.0);
  st.psi_im.assign(2u * d, 0.0);
  st.psi_re[0] = 0.6;
  st.psi_im[1] = 0.8;
  st.psi_re[d + 0] = 0.6;
  st.psi_im[d + 1] = 0.8;
  st.weights = {0.5, 0.5};
  st.phases = {0.0, 0.0};

  const InterferenceWitnessResult constr = coherent_interference_witness(st);
  check(constr.ok && std::abs(constr.delta_int - 1.0) < 1e-12,
        "DM-VNE: constructive phase witness Delta_int = +1.0");

  st.phases = {0.0, kPi};
  const InterferenceWitnessResult destr = coherent_interference_witness(st);
  check(destr.ok && std::abs(destr.delta_int + 1.0) < 1e-12,
        "DM-VNE: destructive phase witness Delta_int = -1.0");

  /* Orthogonal states produce Delta_int = 0 regardless of relative phase. */
  DensityBeliefState orth;
  orth.rank = 2u;
  orth.dim = d;
  orth.psi_re.assign(2u * d, 0.0);
  orth.psi_im.assign(2u * d, 0.0);
  orth.psi_re[2] = 1.0;
  orth.psi_re[d + 7] = 1.0;
  orth.weights = {0.4, 0.6};
  orth.phases = {0.0, 0.7};
  const InterferenceWitnessResult orth_w = coherent_interference_witness(orth);
  check(orth_w.ok && std::abs(orth_w.delta_int) < 1e-12,
        "DM-VNE: orthogonal states yield Delta_int = 0");

  /* AVX2 vs scalar parity + dispatch counters. */
  DensityBeliefState rand_st;
  rand_st.rank = 6u;
  rand_st.dim = 63u; /* odd tail tests scalar cleanup lane */
  rand_st.psi_re.resize(6u * 63u);
  rand_st.psi_im.resize(6u * 63u);
  rand_st.weights = {0.1, 0.2, 0.15, 0.25, 0.18, 0.12};
  std::uint64_t rng = 0x123456789ABCDEF0ULL;
  auto next_d = [&rng]() {
    rng += 0x9e3779b97f4a7c15ULL;
    std::uint64_t z = rng;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    z ^= (z >> 31);
    return static_cast<double>(z >> 11) * (2.0 / 9007199254740992.0) - 1.0;
  };
  for (std::size_t i = 0; i < rand_st.psi_re.size(); ++i) {
    rand_st.psi_re[i] = next_d();
    rand_st.psi_im[i] = next_d();
  }

  dm_vne_reset_counters();
  DmVneOptions sc_opts;
  sc_opts.use_avx2 = false;
  const DmVneEntropyResult es = von_neumann_entropy(rand_st, sc_opts);
  const std::uint64_t sc_calls = dm_vne_scalar_calls();

  dm_vne_reset_counters();
  DmVneOptions av_opts;
  av_opts.use_avx2 = true;
  const DmVneEntropyResult ea = von_neumann_entropy(rand_st, av_opts);
  const std::uint64_t av_calls = dm_vne_avx2_calls();

  check(es.ok && ea.ok && std::abs(es.entropy - ea.entropy) < 1e-12,
        "DM-VNE: AVX2 vs scalar entropy parity (< 1e-12)");
  check(sc_calls > 0u, "DM-VNE: scalar dispatch counter increments");
  if (dm_vne_avx2_available()) {
    check(av_calls > 0u, "DM-VNE: AVX2 dispatch counter increments when attested");
  }

  /* Fail-closed NODATA checks. */
  DensityBeliefState bad_rank;
  bad_rank.rank = kDmVneMaxRank + 1u;
  bad_rank.dim = 4u;
  const DmVneEntropyResult br = von_neumann_entropy(bad_rank);
  check(!br.ok && br.reason.rfind("NODATA:", 0) == 0,
        "DM-VNE: rank > 32 fails closed with NODATA");

  DensityBeliefState bad_nan = make_pure_basis(4u, 0u);
  bad_nan.psi_re[0] = std::numeric_limits<double>::quiet_NaN();
  const DmVneEntropyResult bn = von_neumann_entropy(bad_nan);
  check(!bn.ok && bn.reason.rfind("NODATA:", 0) == 0,
        "DM-VNE: NaN amplitude fails closed with NODATA");
}

} /* namespace */

int main() {
  test_duplication_invariance_vs_shannon();
  test_bures_and_umegaki();
  test_interference_witness_and_parity();
  std::printf("\nSUMMARY: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
