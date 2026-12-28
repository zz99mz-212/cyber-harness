/* Plan 34 extra kernel tests: PGA G(3,0,1) geometry (with AVX2 parity),
 * Floquet coupled-Ising parity watchdog (+ analytic toggle/majority control),
 * Hilbert interference branch score (+ classical mixture control, AVX2 parity).
 *
 * Private build only (never shared build/):
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -Iinclude tests/test_plan34_extra_kernels.cpp \
 *       src/cognitive/frontier_plan34_extra_kernels.cpp \
 *       -o /tmp/cyber_harness_test_plan34_extra_kernels
 */

#include "cyber/frontier_plan34_extra_kernels.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <complex>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

using namespace cyber::frontier;

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool cond, const char* what) {
  ++g_checks;
  if (!cond) {
    std::printf("FAIL: %s\n", what);
    ++g_failures;
  }
}

bool near(double a, double b, double tol = 1e-9) {
  return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

std::array<double, 9> rodrigues(const double axis[3], double angle) {
  const double norm = std::sqrt(axis[0] * axis[0] + axis[1] * axis[1] +
                                axis[2] * axis[2]);
  const double x = axis[0] / norm;
  const double y = axis[1] / norm;
  const double z = axis[2] / norm;
  const double c = std::cos(angle);
  const double s = std::sin(angle);
  const double C = 1.0 - c;
  return {c + x * x * C,     x * y * C - z * s, x * z * C + y * s,
          y * x * C + z * s, c + y * y * C,     y * z * C - x * s,
          z * x * C - y * s, z * y * C + x * s, c + z * z * C};
}

void apply3(const std::array<double, 9>& m, const double v[3], double out[3]) {
  for (int i = 0; i < 3; ++i) {
    out[i] = m[static_cast<std::size_t>(3 * i)] * v[0] +
             m[static_cast<std::size_t>(3 * i + 1)] * v[1] +
             m[static_cast<std::size_t>(3 * i + 2)] * v[2];
  }
}

double vec_component(const PgaMultivector& a, int axis) {
  static const std::uint32_t blade[3] = {1u, 2u, 4u};
  return a.c[blade[axis]];
}

void test_pga_basis() {
  const PgaMultivector e1 = pga_basis(1);
  const PgaMultivector e2 = pga_basis(2);
  const PgaMultivector e3 = pga_basis(4);
  const PgaMultivector e4 = pga_basis(8);
  check(near(pga_geometric_product(e1, e1).value.c[0], 1.0), "PGA e1^2 = +1");
  check(near(pga_geometric_product(e2, e2).value.c[0], 1.0), "PGA e2^2 = +1");
  check(near(pga_geometric_product(e3, e3).value.c[0], 1.0), "PGA e3^2 = +1");
  check(near(pga_geometric_product(e4, e4).value.c[0], 0.0), "PGA e4^2 = 0");
  const PgaResult e14 = pga_geometric_product(e1, e4);
  const PgaResult e41 = pga_geometric_product(e4, e1);
  check(near(e14.value.c[9], 1.0) && near(e41.value.c[9], -1.0),
        "PGA e1 e4 = -e4 e1 = e14");
  check(near(pga_geometric_product(e1, e2).value.c[3], 1.0),
        "PGA e1 e2 = e12");
  check(near(pga_geometric_product(e2, e1).value.c[3], -1.0),
        "PGA e2 e1 = -e12");
}

PgaMultivector deterministic_mv(double phase) {
  PgaMultivector a;
  for (std::uint32_t k = 0; k < kPgaDim; ++k) {
    a.c[k] = std::sin(0.37 * static_cast<double>(k) + phase);
  }
  return a;
}

void test_pga_algebra() {
  const PgaMultivector a = deterministic_mv(0.1);
  const PgaMultivector b = deterministic_mv(0.7);
  const PgaMultivector c = deterministic_mv(1.3);

  const PgaMultivector ab = pga_geometric_product(a, b).value;
  const PgaMultivector bc = pga_geometric_product(b, c).value;
  const PgaMultivector left = pga_geometric_product(ab, c).value;
  const PgaMultivector right = pga_geometric_product(a, bc).value;
  double max_diff = 0.0;
  for (std::uint32_t k = 0; k < kPgaDim; ++k) {
    max_diff = std::max(max_diff, std::abs(left.c[k] - right.c[k]));
  }
  check(max_diff < 1e-12, "PGA associativity (AB)C == A(BC)");

  const PgaMultivector r = pga_reverse(a);
  const PgaMultivector rr = pga_reverse(r);
  check(std::memcmp(a.c.data(), rr.c.data(), sizeof(a.c)) == 0,
        "PGA reverse involution");

  const PgaMultivector rev_ab = pga_reverse(ab);
  const PgaMultivector rev_prod =
      pga_geometric_product(pga_reverse(b), r).value;
  double inv_diff = 0.0;
  for (std::uint32_t k = 0; k < kPgaDim; ++k) {
    inv_diff = std::max(inv_diff, std::abs(rev_ab.c[k] - rev_prod.c[k]));
  }
  check(inv_diff < 1e-12, "PGA reverse(AB) == reverse(B) reverse(A)");

  const double nan = std::numeric_limits<double>::quiet_NaN();
  PgaMultivector bad = a;
  bad.c[5] = nan;
  const PgaResult bad_prod = pga_geometric_product(a, bad);
  check(!bad_prod.ok && bad_prod.reason == "NODATA:nonfinite-input",
        "PGA NaN product -> NODATA:nonfinite-input");
}

void test_pga_rotor() {
  const double axes[3][3] = {{0.0, 0.0, 1.0}, {1.0, 0.0, 0.0}, {1.0, -2.0, 0.5}};
  const double angles[3] = {0.7, -1.1, 2.3};
  for (int t = 0; t < 3; ++t) {
    const double* axis = axes[t];
    const double angle = angles[t];
    const PgaResult rotor = pga_rotor(axis, angle);
    check(rotor.ok, "PGA rotor ok");
    check(near(pga_norm_squared(rotor.value), 1.0, 1e-12),
          "PGA rotor reverse norm == 1");
    const PgaMultivector versor =
        pga_geometric_product(rotor.value, pga_reverse(rotor.value)).value;
    check(near(versor.c[0], 1.0, 1e-12), "PGA rotor R R~ scalar == 1");
    bool clean = true;
    for (std::uint32_t k = 1; k < kPgaDim; ++k) {
      clean = clean && near(versor.c[k], 0.0, 1e-12);
    }
    check(clean, "PGA rotor R R~ has no non-scalar part");

    const std::array<double, 9> ref = rodrigues(axis, angle);
    for (int i = 0; i < 3; ++i) {
      double v[3] = {0.0, 0.0, 0.0};
      v[i] = 1.0;
      const PgaResult rotated =
          pga_sandwich(rotor.value, pga_basis(1u << i));
      double expected[3];
      apply3(ref, v, expected);
      check(rotated.ok &&
                near(vec_component(rotated.value, 0), expected[0], 1e-12) &&
                near(vec_component(rotated.value, 1), expected[1], 1e-12) &&
                near(vec_component(rotated.value, 2), expected[2], 1e-12),
            "PGA rotor matches Rodrigues reference matrix");
    }
  }

  const double zero_axis[3] = {0.0, 0.0, 0.0};
  check(pga_rotor(zero_axis, 1.0).reason == "NODATA:zero-axis",
        "PGA zero axis -> NODATA:zero-axis");
  const double nan_axis[3] = {0.0, std::numeric_limits<double>::quiet_NaN(), 1.0};
  check(pga_rotor(nan_axis, 1.0).reason == "NODATA:nonfinite-input",
        "PGA NaN axis -> NODATA:nonfinite-input");
}

void test_pga_translator_and_motor() {
  const double t[3] = {0.5, -0.25, 1.5};
  const PgaResult tr = pga_translator(t);
  check(tr.ok, "PGA translator ok");
  const PgaMultivector prod = pga_geometric_product(tr.value, tr.value).value;
  check(near(prod.c[0], 1.0) && near(prod.c[9], t[0]) &&
            near(prod.c[10], t[1]) && near(prod.c[12], t[2]),
        "PGA translator is exp of nilpotent bivector (T^2 == 1 + t)");
  const PgaMultivector tv =
      pga_geometric_product(tr.value, pga_reverse(tr.value)).value;
  check(near(tv.c[0], 1.0) && near(tv.c[9], 0.0) && near(tv.c[10], 0.0) &&
            near(tv.c[12], 0.0),
        "PGA translator T T~ == 1");

  /* Plane n.x = d; translator maps offset d -> d - n.t. */
  PgaMultivector plane;
  plane.c[1] = 1.0;  /* e1 */
  plane.c[4] = 0.5;  /* e3 */
  plane.c[8] = 2.0;  /* e4 */
  const PgaResult shifted = pga_sandwich(tr.value, plane);
  const PgaPlaneResult pc = pga_plane_coords(shifted.value);
  check(pc.ok && near(pc.nx, 1.0) && near(pc.ny, 0.0) && near(pc.nz, 0.5),
        "PGA translator leaves plane normal unchanged");
  check(near(pc.offset, 2.0 - (1.0 * t[0] + 0.5 * t[2]), 1e-12),
        "PGA translator shifts plane offset by -n.t");

  const double axis[3] = {0.0, 0.0, 1.0};
  const double angle = 0.9;
  const PgaResult motor = pga_make_motor(axis, angle, t);
  check(motor.ok, "PGA motor ok");
  const PgaResult acted = pga_sandwich(motor.value, plane);
  const PgaPlaneResult ac = pga_plane_coords(acted.value);
  const std::array<double, 9> ref = rodrigues(axis, angle);
  const double n[3] = {1.0, 0.0, 0.5};
  double rotated_n[3];
  apply3(ref, n, rotated_n);
  check(ac.ok && near(ac.nx, rotated_n[0], 1e-12) &&
            near(ac.ny, rotated_n[1], 1e-12) &&
            near(ac.nz, rotated_n[2], 1e-12),
        "PGA motor rotates plane normal (Rodrigues reference)");
  check(near(ac.offset, 2.0 - (n[0] * t[0] + n[2] * t[2]), 1e-12),
        "PGA motor applies translator before rotation to the offset");
}

void test_pga_avx2_parity() {
  std::array<double, kPgaDim * 4> a{};
  std::array<double, kPgaDim * 4> b{};
  for (std::size_t k = 0; k < kPgaDim; ++k) {
    for (std::size_t lane = 0; lane < 4; ++lane) {
      a[k * 4 + lane] =
          std::sin(0.13 * static_cast<double>(k) + 0.5 * lane) + 0.05;
      b[k * 4 + lane] =
          std::cos(0.07 * static_cast<double>(k) - 0.3 * lane) - 0.2;
    }
  }
  std::array<double, kPgaDim * 4> scalar_out{};
  std::array<double, kPgaDim * 4> avx_out{};

  pga_reset_dispatch_counters();
  pga_geometric_product_batch4(a.data(), b.data(), scalar_out.data(), false);
  check(pga_scalar_calls() == 1 && pga_avx2_calls() == 0,
        "PGA batch scalar oracle dispatch counter");

  pga_geometric_product_batch4(a.data(), b.data(), avx_out.data(), true);
  if (pga_avx2_available()) {
    check(pga_avx2_calls() == 1 && pga_scalar_calls() == 1,
          "PGA batch runtime AVX2 dispatch counter");
  } else {
    check(pga_avx2_calls() == 0 && pga_scalar_calls() == 2,
          "PGA batch scalar fallback without AVX2");
  }
  check(std::memcmp(scalar_out.data(), avx_out.data(),
                    sizeof(double) * scalar_out.size()) == 0,
        "REQ-34-07: PGA AVX2 batch bit-identical to scalar oracle");
  for (std::size_t lane = 0; lane < 4; ++lane) {
    PgaMultivector av;
    PgaMultivector bv;
    for (std::size_t k = 0; k < kPgaDim; ++k) {
      av.c[k] = a[k * 4 + lane];
      bv.c[k] = b[k * 4 + lane];
    }
    const PgaMultivector ref = pga_geometric_product(av, bv).value;
    bool same = true;
    for (std::size_t k = 0; k < kPgaDim; ++k) {
      same = same && scalar_out[k * 4 + lane] == ref.c[k];
    }
    check(same, "PGA batch lane equals single-product oracle bit-for-bit");
  }
}

/* ------------------------------------------------------------------------- */
/* Floquet Ising watchdog                                                    */
/* ------------------------------------------------------------------------- */
void test_floquet_watchdog() {
  const FloquetIsingConfig cfg =
      floquet_ising_ring_config(32, 1.0, 0.0, 0xABCDEF12ULL);
  const FloquetIsingResult clean = floquet_ising_watchdog(cfg);
  check(clean.ok && clean.reason == "OK", "Floquet watchdog ok");
  check(clean.order_history.size() == cfg.periods &&
            clean.parity_overlap_history.size() == cfg.periods,
        "Floquet histories sized by periods");
  bool in_range = true;
  for (double m : clean.order_history) in_range = in_range && std::abs(m) <= 1.0;
  check(in_range, "Floquet order parameter in [-1, 1]");
  check(std::abs(clean.order_history.back()) > 0.5,
        "Floquet noiseless ferromagnet stays majority-ordered |m| > 0.5");
  check(clean.parity_fidelity > 0.9,
        "Floquet noiseless period-2 consistency > 0.9");
  check(clean.alternation_fraction >= 0.0 && clean.alternation_fraction <= 1.0,
        "Floquet alternation fraction in [0, 1]");
  check(clean.period2_detected ==
            (!clean.lock_lost && clean.parity_fidelity > 0.9 &&
             clean.alternation_fraction > 0.9),
        "Floquet period-2 verdict is the measured rigidity plateau");
  std::printf(
      "  [measured] Floquet noiseless random seed: parity=%.6f alt=%.6f "
      "period2=%d lock=%d\n",
      clean.parity_fidelity, clean.alternation_fraction,
      clean.period2_detected ? 1 : 0, clean.lock_lost ? 1 : 0);

  /* Analytic 2-cycle: a fully polarized state has zero local field in every
   * direction, so the map flips every bit exactly and m alternates +-1. */
  FloquetIsingConfig polarized =
      floquet_ising_ring_config(32, 1.0, 0.0, 0xABCDEF12ULL);
  polarized.initial_state.assign(polarized.words_per_row, ~0ULL);
  const FloquetIsingResult pol = floquet_ising_watchdog(polarized);
  check(pol.ok && near(pol.parity_fidelity, 1.0) &&
            near(pol.alternation_fraction, 1.0) && pol.period2_detected &&
            !pol.lock_lost,
        "Floquet polarized state is an exact Omega/2 2-cycle");
  bool alternating = true;
  for (std::size_t t = 1; t < pol.order_history.size(); ++t) {
    alternating = alternating &&
                  near(pol.order_history[t], -pol.order_history[t - 1], 1e-12);
  }
  check(alternating, "Floquet polarized order parameter alternates exactly");

  const FloquetIsingResult clean2 = floquet_ising_watchdog(cfg);
  check(clean.state_checksum == clean2.state_checksum &&
            clean.parity_fidelity == clean2.parity_fidelity,
        "Floquet watchdog deterministic for a fixed seed");

  const FloquetIsingConfig noisy =
      floquet_ising_ring_config(32, 1.0, 0.5, 0xABCDEF12ULL);
  const FloquetIsingResult noisy_r = floquet_ising_watchdog(noisy);
  check(noisy_r.ok, "Floquet noisy run ok");
  check(noisy_r.parity_fidelity < clean.parity_fidelity,
        "Floquet 50% flip noise lowers parity fidelity below noiseless");
  check(noisy_r.lock_lost, "Floquet 50% flip noise triggers lock-loss");

  const FloquetIsingConfig weak =
      floquet_ising_ring_config(32, 1.0, 0.03, 0xABCDEF12ULL);
  const FloquetIsingResult weak_r = floquet_ising_watchdog(weak);
  check(weak_r.ok && weak_r.parity_fidelity > noisy_r.parity_fidelity,
        "Floquet 3% noise fidelity above 50% noise fidelity");

  /* Single-spin edge: the only neighbour is itself, so all-up is a 2-cycle. */
  FloquetIsingConfig single = floquet_ising_ring_config(1, 1.0, 0.0, 7ULL);
  single.initial_state.assign(1, 1ULL);
  const FloquetIsingResult single_r = floquet_ising_watchdog(single);
  check(single_r.ok && near(single_r.alternation_fraction, 1.0) &&
            single_r.period2_detected,
        "Floquet N=1 self-neighbour is a 2-cycle");

  /* Edge / negative controls. */
  FloquetIsingConfig bad = cfg;
  bad.num_spins = 0;
  check(floquet_ising_watchdog(bad).reason == "NODATA:zero-spins",
        "Floquet zero spins -> NODATA:zero-spins");
  bad = cfg;
  bad.periods = 0;
  check(floquet_ising_watchdog(bad).reason == "NODATA:zero-periods",
        "Floquet zero periods -> NODATA:zero-periods");
  bad = cfg;
  bad.adjacency.pop_back();
  check(floquet_ising_watchdog(bad).reason ==
            "NODATA:adjacency-size-mismatch",
        "Floquet adjacency mismatch -> typed NODATA");
  bad = cfg;
  bad.field = {1.0};
  check(floquet_ising_watchdog(bad).reason == "NODATA:field-size-mismatch",
        "Floquet field mismatch -> typed NODATA");
  bad = cfg;
  bad.flip_error = 0.7;
  check(floquet_ising_watchdog(bad).reason == "NODATA:invalid-flip-error",
        "Floquet invalid flip error -> typed NODATA");
  bad = cfg;
  bad.coupling = std::numeric_limits<double>::infinity();
  check(floquet_ising_watchdog(bad).reason == "NODATA:nonfinite-parameter",
        "Floquet nonfinite coupling -> typed NODATA");
  bad = cfg;
  bad.initial_state = {1ULL, 2ULL};
  check(floquet_ising_watchdog(bad).reason ==
            "NODATA:initial-state-size-mismatch",
        "Floquet initial state mismatch -> typed NODATA");
}

void test_toggle_majority_control() {
  check(near(toggle_majority_fidelity(16, 0.0), 1.0), "toggle control eps=0 -> 1");
  /* N=2 exact: E[max(K,2-K)]/2 = 1 - p q. */
  for (double eps : {0.1, 0.25, 0.5}) {
    const double p = 1.0 - eps;
    check(near(toggle_majority_fidelity(2, eps), 1.0 - p * eps, 1e-12),
          "toggle control N=2 matches analytic 1-pq");
  }
  /* N=3 exact: p^3 + q^3 + 2 p q. */
  for (double eps : {0.1, 0.25, 0.5}) {
    const double p = 1.0 - eps;
    const double q = eps;
    check(near(toggle_majority_fidelity(3, eps),
               p * p * p + q * q * q + 2.0 * p * q, 1e-12),
          "toggle control N=3 matches analytic p^3+q^3+2pq");
  }
  check(toggle_majority_fidelity(64, 0.5) > 0.5,
        "toggle control at eps=0.5 is majority-of-noise, not a bare 0.5");
}

void test_floquet_noise_sweep() {
  const std::vector<double> errors{0.0, 0.05, 0.1, 0.2, 0.3};
  const FloquetNoiseSweep sweep = floquet_noise_sweep(errors, 32, 0x1234ULL, 20);
  check(sweep.ok && sweep.points.size() == errors.size(),
        "Floquet noise sweep ok");
  double mean = 0.0;
  bool consistent = true;
  for (const FloquetNoisePoint& p : sweep.points) {
    consistent = consistent && near(p.delta, p.watchdog_fidelity -
                                                p.control_fidelity, 0.0) &&
                 near(p.control_fidelity,
                      toggle_majority_fidelity(32, p.flip_error));
    mean += p.delta;
  }
  mean /= static_cast<double>(sweep.points.size());
  check(consistent, "Floquet sweep deltas equal watchdog - control");
  check(near(sweep.mean_delta, mean, 1e-15),
        "Floquet sweep mean delta matches points");
  check(sweep.watchdog_beats_control == (sweep.mean_delta > 0.0),
        "Floquet sweep verdict is measured, not asserted");
  std::printf(
      "  [measured] Floquet sweep mean delta=%.6f watchdog_beats_control=%d\n",
      sweep.mean_delta, sweep.watchdog_beats_control ? 1 : 0);
  for (const FloquetNoisePoint& p : sweep.points) {
    std::printf("  [measured] eps=%.2f watchdog=%.6f control=%.6f delta=%+.6f\n",
                p.flip_error, p.watchdog_fidelity, p.control_fidelity,
                p.delta);
  }

  const FloquetNoiseSweep bad =
      floquet_noise_sweep({0.1, 0.9}, 32, 0x1234ULL, 20);
  check(!bad.ok && bad.reason == "NODATA:invalid-flip-error",
        "Floquet sweep invalid error -> typed NODATA");
  const FloquetNoiseSweep empty = floquet_noise_sweep({}, 32, 0x1234ULL, 20);
  check(!empty.ok && empty.reason == "NODATA:invalid-sweep-config",
        "Floquet sweep empty -> typed NODATA");
}

/* ------------------------------------------------------------------------- */
/* Hilbert interference                                                      */
/* ------------------------------------------------------------------------- */
void test_hilbert_interference() {
  const double pi = 3.141592653589793238462643383279502884;
  for (double theta : {0.0, 0.5, pi / 2.0, pi}) {
    const std::vector<double> re{1.0, std::cos(theta)};
    const std::vector<double> im{0.0, std::sin(theta)};
    const std::vector<double> w{0.5, 0.5};
    hilbert_reset_dispatch_counters();
    const HilbertInterferenceResult r =
        hilbert_interference_scores(re, im, w, false);
    check(r.ok, "Hilbert interference ok");
    check(near(r.coherent_total, 1.0 + std::cos(theta), 1e-12),
          "Hilbert |Z|^2 == 1 + cos(theta) for two equal branches");
    check(near(r.mixture_total, 1.0, 1e-12),
          "Hilbert classical mixture total == 1");
    check(near(r.interference_excess, std::cos(theta), 1e-12),
          "Hilbert interference excess == cos(theta)");
    std::complex<double> z(0.0, 0.0);
    for (std::size_t k = 0; k < re.size(); ++k) {
      z += std::sqrt(w[k]) * std::complex<double>(re[k], im[k]);
    }
    bool oracle_ok = true;
    for (std::size_t k = 0; k < re.size(); ++k) {
      const std::complex<double> zk(re[k], im[k]);
      const double expected = (zk * std::conj(z)).real();
      oracle_ok = oracle_ok && near(r.coherent_score[k], expected, 1e-12);
    }
    check(oracle_ok, "Hilbert branch score matches std::complex oracle");
  }

  /* Constructive / destructive controls. */
  const HilbertInterferenceResult constructive =
      hilbert_interference_scores({1.0, 1.0}, {0.0, 0.0}, {0.5, 0.5}, false);
  check(near(constructive.coherent_total, 2.0) &&
            near(constructive.mixture_total, 1.0) &&
            near(constructive.interference_excess, 1.0),
        "Hilbert in-phase branches constructively interfere");
  const HilbertInterferenceResult destructive =
      hilbert_interference_scores({1.0, -1.0}, {0.0, 0.0}, {0.5, 0.5}, false);
  check(near(destructive.coherent_total, 0.0) &&
            near(destructive.interference_excess, -1.0),
        "Hilbert anti-phase branches destructively interfere");
  const HilbertInterferenceResult orthogonal =
      hilbert_interference_scores({1.0, 0.0}, {0.0, 1.0}, {0.5, 0.5}, false);
  check(near(orthogonal.interference_excess, 0.0, 1e-12),
        "Hilbert orthogonal branches have zero interference excess");

  /* AVX2 / scalar bit parity on a non-multiple-of-4 branch count (tail). */
  std::vector<double> re;
  std::vector<double> im;
  std::vector<double> w;
  for (int k = 0; k < 9; ++k) {
    re.push_back(std::sin(0.31 * k) + 0.2);
    im.push_back(std::cos(0.17 * k) - 0.1);
    w.push_back(0.05 + 0.1 * k);
  }
  hilbert_reset_dispatch_counters();
  const HilbertInterferenceResult hs =
      hilbert_interference_scores(re, im, w, false);
  check(hilbert_scalar_calls() == 1 && hilbert_avx2_calls() == 0 &&
            !hs.used_avx2,
        "Hilbert scalar oracle dispatch counter");
  const HilbertInterferenceResult ha =
      hilbert_interference_scores(re, im, w, true);
  if (hilbert_avx2_available()) {
    check(hilbert_avx2_calls() == 1 && hilbert_scalar_calls() == 1 &&
              ha.used_avx2,
          "Hilbert runtime AVX2 dispatch counter");
  } else {
    check(hilbert_avx2_calls() == 0 && hilbert_scalar_calls() == 2,
          "Hilbert scalar fallback without AVX2");
  }
  check(hs.coherent_score.size() == ha.coherent_score.size() &&
            std::memcmp(hs.coherent_score.data(), ha.coherent_score.data(),
                        sizeof(double) * hs.coherent_score.size()) == 0,
        "REQ-34-07: Hilbert AVX2 scores bit-identical to scalar oracle");

  /* Negative controls. */
  check(hilbert_interference_scores({}, {}, {}).reason ==
            "NODATA:empty-branches",
        "Hilbert empty -> NODATA:empty-branches");
  check(hilbert_interference_scores({1.0}, {0.0, 1.0}, {1.0}).reason ==
            "NODATA:size-mismatch",
        "Hilbert size mismatch -> typed NODATA");
  check(hilbert_interference_scores({1.0}, {0.0}, {-1.0}).reason ==
            "NODATA:negative-weight",
        "Hilbert negative weight -> typed NODATA");
  check(hilbert_interference_scores(
            {std::numeric_limits<double>::quiet_NaN()}, {0.0}, {1.0})
                .reason == "NODATA:nonfinite-input",
        "Hilbert NaN -> NODATA:nonfinite-input");
}

} // namespace

int main() {
  test_pga_basis();
  test_pga_algebra();
  test_pga_rotor();
  test_pga_translator_and_motor();
  test_pga_avx2_parity();
  test_floquet_watchdog();
  test_toggle_majority_control();
  test_floquet_noise_sweep();
  test_hilbert_interference();
  std::printf("test_plan34_extra_kernels: %d checks, %d failures\n", g_checks,
              g_failures);
  return g_failures == 0 ? 0 : 1;
}
