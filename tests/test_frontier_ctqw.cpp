/* Standalone tests for the Plan 31 E03 Magnetic-Hamiltonian CTQW engine.
 *
 * Build (never in the shared build/):
 *   mkdir -p /tmp/opencode/p31l114_build
 *   g++ -std=c++23 -O2 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -Iinclude tests/test_frontier_ctqw.cpp \
 *       src/cognitive/frontier_ctqw.cpp -o /tmp/opencode/p31l114_build/test_frontier_ctqw
 *   /tmp/opencode/p31l114_build/test_frontier_ctqw
 *
 * The dense oracle is an independent real-symmetric Jacobi eigendecomposition
 * of the 2n x 2n embedding S = [[Re H, -Im H], [Im H, Re H]]; it shares no code
 * with the Chebyshev propagator under test.
 */

#include "cyber/frontier_ctqw.hpp"

#include <algorithm>
#include <cmath>
#include <complex>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <vector>

using namespace cyber::frontier;
using Complex = std::complex<double>;

namespace {

int g_failures = 0;

#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));               \
      ++g_failures;                                                            \
    }                                                                          \
  } while (0)

std::vector<Complex> to_complex(const std::vector<double>& re,
                               const std::vector<double>& im) {
  std::vector<Complex> out(re.size());
  for (std::size_t i = 0; i < re.size(); ++i) out[i] = Complex(re[i], im[i]);
  return out;
}

void normalize_complex(std::vector<double>& re, std::vector<double>& im) {
  double n2 = 0.0;
  for (std::size_t i = 0; i < re.size(); ++i) n2 += re[i] * re[i] + im[i] * im[i];
  const double inv = 1.0 / std::sqrt(n2);
  for (std::size_t i = 0; i < re.size(); ++i) {
    re[i] *= inv;
    im[i] *= inv;
  }
}

double l2_distance(const std::vector<Complex>& x, const std::vector<Complex>& y) {
  double acc = 0.0;
  const std::size_t n = std::min(x.size(), y.size());
  for (std::size_t i = 0; i < n; ++i) acc += std::norm(x[i] - y[i]);
  return std::sqrt(acc);
}

/* H = a * Htilde + b I, reconstructed from the rescaled CSR. */
std::vector<Complex> dense_hamiltonian(const MagneticCsr& H) {
  const std::uint32_t n = H.num_nodes;
  std::vector<Complex> m(static_cast<std::size_t>(n) * n, Complex(0.0, 0.0));
  for (std::uint32_t u = 0; u < n; ++u) {
    m[static_cast<std::size_t>(u) * n + u] = Complex(H.a * H.diag_re[u] + H.b, 0.0);
    for (std::uint32_t e = H.row_ptr[u]; e < H.row_ptr[u + 1u]; ++e) {
      const std::uint32_t v = H.col_idx[e];
      m[static_cast<std::size_t>(u) * n + v] +=
          Complex(H.a * H.w_re[e], H.a * H.w_im[e]);
    }
  }
  return m;
}

double max_hermiticity_defect(const std::vector<Complex>& m, std::uint32_t n) {
  double worst = 0.0;
  for (std::uint32_t i = 0; i < n; ++i) {
    for (std::uint32_t j = 0; j < n; ++j) {
      const Complex d = m[static_cast<std::size_t>(i) * n + j] -
                        std::conj(m[static_cast<std::size_t>(j) * n + i]);
      worst = std::max(worst, std::abs(d));
    }
  }
  return worst;
}

/* Cyclic Jacobi for a real symmetric m x m matrix (row-major). On return
 * eig[i] is the i-th eigenvalue and V column i is its eigenvector. */
void jacobi_symmetric(std::vector<double> A, int m, std::vector<double>& eig,
                      std::vector<double>& V) {
  V.assign(static_cast<std::size_t>(m) * m, 0.0);
  for (int i = 0; i < m; ++i) V[static_cast<std::size_t>(i) * m + i] = 1.0;
  for (int sweep = 0; sweep < 200; ++sweep) {
    double off = 0.0;
    for (int p = 0; p < m; ++p) {
      for (int q = p + 1; q < m; ++q) {
        const double a = A[static_cast<std::size_t>(p) * m + q];
        off += a * a;
      }
    }
    if (off < 1e-30) break;
    for (int p = 0; p < m; ++p) {
      for (int q = p + 1; q < m; ++q) {
        const double apq = A[static_cast<std::size_t>(p) * m + q];
        if (std::abs(apq) < 1e-18) continue;
        const double app = A[static_cast<std::size_t>(p) * m + p];
        const double aqq = A[static_cast<std::size_t>(q) * m + q];
        const double tau = (aqq - app) / (2.0 * apq);
        const double t = tau >= 0.0
                             ? 1.0 / (tau + std::sqrt(1.0 + tau * tau))
                             : -1.0 / (-tau + std::sqrt(1.0 + tau * tau));
        const double c = 1.0 / std::sqrt(1.0 + t * t);
        const double s = t * c;
        /* A <- A G (columns p,q). */
        for (int k = 0; k < m; ++k) {
          const double akp = A[static_cast<std::size_t>(k) * m + p];
          const double akq = A[static_cast<std::size_t>(k) * m + q];
          A[static_cast<std::size_t>(k) * m + p] = c * akp - s * akq;
          A[static_cast<std::size_t>(k) * m + q] = s * akp + c * akq;
        }
        /* A <- G^T A (rows p,q) on the already column-rotated matrix. */
        for (int k = 0; k < m; ++k) {
          const double apk = A[static_cast<std::size_t>(p) * m + k];
          const double aqk = A[static_cast<std::size_t>(q) * m + k];
          A[static_cast<std::size_t>(p) * m + k] = c * apk - s * aqk;
          A[static_cast<std::size_t>(q) * m + k] = s * apk + c * aqk;
        }
        /* V <- V G: A_k = (G_1...G_k)^T A_0 (G_1...G_k), so the accumulated
         * eigenvector matrix is the product of the rotations. */
        for (int k = 0; k < m; ++k) {
          const double vkp = V[static_cast<std::size_t>(k) * m + p];
          const double vkq = V[static_cast<std::size_t>(k) * m + q];
          V[static_cast<std::size_t>(k) * m + p] = c * vkp - s * vkq;
          V[static_cast<std::size_t>(k) * m + q] = s * vkp + c * vkq;
        }
        A[static_cast<std::size_t>(p) * m + q] = 0.0;
        A[static_cast<std::size_t>(q) * m + p] = 0.0;
      }
    }
  }
  eig.assign(m, 0.0);
  for (int i = 0; i < m; ++i) eig[i] = A[static_cast<std::size_t>(i) * m + i];
}

/* Independent dense oracle: exp(-i H t) psi0 through the real symmetric
 * embedding of H = A + iB, S = [[A, -B], [B, A]]. Each complex eigenvector
 * p + iq of H corresponds to a real eigenvector [p; q] of S (eigenvalues are
 * duplicated), so one vector per distinct eigenvalue is used. */
std::vector<Complex> dense_evolve(const std::vector<Complex>& Hmat, std::uint32_t n,
                                  const std::vector<Complex>& psi0, double t) {
  const int m = static_cast<int>(2u * n);
  std::vector<double> S(static_cast<std::size_t>(m) * m, 0.0);
  for (std::uint32_t i = 0; i < n; ++i) {
    for (std::uint32_t j = 0; j < n; ++j) {
      const Complex h = Hmat[static_cast<std::size_t>(i) * n + j];
      const std::size_t rr = static_cast<std::size_t>(i) * m + j;
      const std::size_t ri = static_cast<std::size_t>(i) * m + (j + n);
      const std::size_t ir = static_cast<std::size_t>(i + n) * m + j;
      const std::size_t ii = static_cast<std::size_t>(i + n) * m + (j + n);
      S[rr] = h.real();
      S[ri] = -h.imag();
      S[ir] = h.imag();
      S[ii] = h.real();
    }
  }
  std::vector<double> eig;
  std::vector<double> V;
  jacobi_symmetric(S, m, eig, V);

  std::vector<Complex> out(n, Complex(0.0, 0.0));
  std::vector<bool> used(static_cast<std::size_t>(m), false);
  std::uint32_t unique = 0;
  for (int idx = 0; idx < m; ++idx) {
    if (used[static_cast<std::size_t>(idx)]) continue;
    const double lambda = eig[static_cast<std::size_t>(idx)];
    for (int j = idx; j < m; ++j) {
      if (std::abs(eig[static_cast<std::size_t>(j)] - lambda) < 1e-7) {
        used[static_cast<std::size_t>(j)] = true;
      }
    }
    std::vector<Complex> v(n, Complex(0.0, 0.0));
    double norm2 = 0.0;
    for (std::uint32_t i = 0; i < n; ++i) {
      const double re = V[static_cast<std::size_t>(i) * m + idx];
      const double im = V[static_cast<std::size_t>(i + n) * m + idx];
      v[i] = Complex(re, im);
      norm2 += re * re + im * im;
    }
    if (norm2 <= 0.0) continue;
    const double inv = 1.0 / std::sqrt(norm2);
    for (std::uint32_t i = 0; i < n; ++i) v[i] *= inv;
    Complex coeff(0.0, 0.0);
    for (std::uint32_t i = 0; i < n; ++i) coeff += std::conj(v[i]) * psi0[i];
    const Complex phase = std::exp(Complex(0.0, -lambda * t));
    for (std::uint32_t i = 0; i < n; ++i) out[i] += phase * coeff * v[i];
    ++unique;
  }
  CHECK(unique == n, "oracle embedding must yield exactly n distinct eigenvalues");
  return out;
}

std::vector<double> normalized_re(std::vector<double> v) {
  double n2 = 0.0;
  for (double x : v) n2 += x * x;
  const double inv = 1.0 / std::sqrt(n2);
  for (double& x : v) x *= inv;
  return v;
}

MagneticCsr build_cycle(std::uint32_t n, CtqwEdgeKind kind,
                        const std::vector<double>& potentials) {
  std::vector<MagneticEdge> edges;
  edges.reserve(n);
  for (std::uint32_t i = 0; i < n; ++i) {
    edges.push_back(MagneticEdge{i, (i + 1u) % n, 1.0, kind});
  }
  return build_magnetic_csr(n, edges, potentials);
}

void test_chebyshev_matches_dense_oracle() {
  std::vector<MagneticEdge> edges{
      {0, 1, 1.0, CtqwEdgeKind::Structural},
      {1, 2, 0.7, CtqwEdgeKind::DirectedCall},
      {2, 3, 0.5, CtqwEdgeKind::Contradicts},
      {3, 4, 1.3, CtqwEdgeKind::Structural},
      {4, 5, 0.9, CtqwEdgeKind::DirectedCall},
      {5, 0, 0.6, CtqwEdgeKind::Structural},
      {2, 5, 0.4, CtqwEdgeKind::DirectedCall},
      {1, 4, 0.35, CtqwEdgeKind::Contradicts},
  };
  const std::vector<double> potentials{0.2, -0.1, 0.05, 0.3, -0.25, 0.15};
  const MagneticCsr H = build_magnetic_csr(6, edges, potentials);
  CHECK(H.num_nodes == 6, "node count");
  CHECK(H.nonzeros == 16, "each logical edge stores two Hermitian directions");
  CHECK(H.dropped_edges == 0, "no dropped edges");

  const std::vector<Complex> Hdense = dense_hamiltonian(H);
  const double defect = max_hermiticity_defect(Hdense, 6);
  CHECK(defect < 1e-12, "H must be Hermitian");

  std::vector<double> re = {0.5, 0.2, -0.1, 0.4, 0.1, -0.3};
  std::vector<double> im = {0.0, 0.3, 0.2, -0.2, 0.25, 0.1};
  normalize_complex(re, im);
  const std::vector<Complex> psi0 = to_complex(re, im);
  const double t = 0.8;
  const CtqwResult r = evolve_ctqw_chebyshev(H, re, im, t);
  CHECK(r.ok, "unitarity floor");
  CHECK(r.l2_norm_error < kCtqwDoubleUnitarityTarget, "double norm error target");
  CHECK(r.bessel_tail_bound < 1e-8, "Bessel tail bound should be tiny at K");

  const std::vector<Complex> got = to_complex(r.psi_re, r.psi_im);
  const std::vector<Complex> want = dense_evolve(Hdense, 6, psi0, t);
  const double diff = l2_distance(got, want);
  CHECK(diff < 1e-7, "Chebyshev result must match the dense eigendecomposition oracle");

  if (ctqw_avx2_available()) {
    CtqwOptions scalar;
    scalar.use_avx2 = false;
    const CtqwResult rs = evolve_ctqw_chebyshev(H, re, im, t, scalar);
    CHECK(!rs.avx2_path, "scalar path selected when requested");
    CHECK(l2_distance(to_complex(rs.psi_re, rs.psi_im), got) < 1e-12,
          "AVX2 split-SoA complex FMA path must match the scalar path");
  }

  std::printf("  cheb-vs-dense: diff=%.3e norm_err=%.3e K=%u tail=%.3e avx2=%d\n",
              diff, r.l2_norm_error, r.k_used, r.bessel_tail_bound,
              static_cast<int>(r.avx2_path));
}

void test_norm_preserved() {
  const MagneticCsr H = build_cycle(6, CtqwEdgeKind::DirectedCall,
                                    {0.4, -0.15, 0.25, -0.3, 0.1, -0.05});
  std::vector<double> re = normalized_re({1.0, 0.0, 0.0, 0.0, 0.0, 0.0});
  std::vector<double> im(6, 0.0);
  double worst = 0.0;
  for (const double t : {0.1, 0.5, 1.0, 2.0, 5.0}) {
    const CtqwResult r = evolve_ctqw_chebyshev(H, re, im, t);
    CHECK(r.ok, "unitarity floor across times");
    CHECK(r.l2_norm_error < kCtqwDoubleUnitarityTarget, "norm preserved across times");
    worst = std::max(worst, r.l2_norm_error);
  }
  /* Negative time is the inverse evolution: apply +|t| afterwards and land
   * back on the input. */
  const CtqwResult back_neg = evolve_ctqw_chebyshev(H, re, im, -1.0);
  const CtqwResult back = evolve_ctqw_chebyshev(
      H, back_neg.psi_re, back_neg.psi_im, 1.0);
  CHECK(back_neg.ok && back.ok, "negative-time unitarity");
  CHECK(l2_distance(to_complex(back.psi_re, back.psi_im),
                    to_complex(re, im)) < 1e-10,
        "evolve(-t) then evolve(+t) must return the input");
  std::printf("  norm sweep: worst_err=%.3e\n", worst);
}

void test_dephased_null_changes_ranking() {
  const std::vector<double> potentials{0.4, -0.15, 0.25, -0.3, 0.1, -0.05};
  const MagneticCsr chiral = build_cycle(6, CtqwEdgeKind::DirectedCall, potentials);
  const MagneticCsr dephased = build_cycle(6, CtqwEdgeKind::Structural, potentials);
  CHECK(std::abs(chiral.a - dephased.a) < 1e-12 &&
            std::abs(chiral.b - dephased.b) < 1e-12,
        "dephased null keeps the same spectral scale (equal-SpMV control)");

  std::vector<double> re = normalized_re({1.0, 0.0, 0.0, 0.0, 0.0, 0.0});
  std::vector<double> im(6, 0.0);
  std::vector<double> times;
  for (int s = 1; s <= 8; ++s) times.push_back(0.15 * s);
  const CtqwScoreResult sc = ctqw_time_averaged_score(chiral, re, im, times);
  const CtqwScoreResult sd = ctqw_time_averaged_score(dephased, re, im, times);
  CHECK(sc.samples == 8 && sd.samples == 8, "score samples");
  CHECK(sc.max_norm_error < kCtqwDoubleUnitarityTarget, "chiral score norm");
  CHECK(sd.max_norm_error < kCtqwDoubleUnitarityTarget, "dephased score norm");

  double sum_c = 0.0;
  double sum_d = 0.0;
  double l1 = 0.0;
  for (std::uint32_t i = 0; i < 6; ++i) {
    sum_c += sc.score[i];
    sum_d += sd.score[i];
    l1 += std::abs(sc.score[i] - sd.score[i]);
  }
  CHECK(std::abs(sum_c - 1.0) < 1e-9, "time-averaged score sums to 1 (chiral)");
  CHECK(std::abs(sum_d - 1.0) < 1e-9, "time-averaged score sums to 1 (dephased)");

  const std::vector<std::uint32_t> rc = rank_descending(sc.score);
  const std::vector<std::uint32_t> rd = rank_descending(sd.score);
  CHECK(l1 > 1e-2, "chiral phases must change the time-averaged score non-vacuously");

  /* The time-averaged profile can keep the same order; a single-time snapshot
   * shows the interference reordering explicitly. */
  const double t_snap = 0.95;
  const CtqwResult c_snap = evolve_ctqw_chebyshev(chiral, re, im, t_snap);
  const CtqwResult d_snap = evolve_ctqw_chebyshev(dephased, re, im, t_snap);
  CHECK(c_snap.ok && d_snap.ok, "snapshot unitarity");
  std::vector<double> pc(6);
  std::vector<double> pd(6);
  double snap_l1 = 0.0;
  for (std::uint32_t i = 0; i < 6; ++i) {
    pc[i] = c_snap.psi_re[i] * c_snap.psi_re[i] + c_snap.psi_im[i] * c_snap.psi_im[i];
    pd[i] = d_snap.psi_re[i] * d_snap.psi_re[i] + d_snap.psi_im[i] * d_snap.psi_im[i];
    snap_l1 += std::abs(pc[i] - pd[i]);
  }
  const std::vector<std::uint32_t> rsc = rank_descending(pc);
  const std::vector<std::uint32_t> rsd = rank_descending(pd);
  CHECK(snap_l1 > 1e-2, "snapshot distributions differ");
  CHECK(rsc != rsd, "dephased null must give a different ranking");

  const std::vector<double> ppr = ppr_baseline(chiral, 0, 0.85, 8);
  CHECK(ppr.size() == 6, "PPR hook size");
  double psum = 0.0;
  for (double p : ppr) psum += p;
  CHECK(std::abs(psum - 1.0) < 1e-9, "PPR hook is a probability vector");
  const std::vector<double> delta = interference_excess(sc.score, ppr);
  CHECK(delta.size() == 6, "interference excess size");
  CHECK(std::abs(delta[3] - (sc.score[3] - ppr[3])) < 1e-15,
        "interference excess is s_v - ppr_v");

  std::printf("  dephase: avg_L1=%.3e avg_rank_chiral=", l1);
  for (std::uint32_t i : rc) std::printf("%u", i);
  std::printf(" avg_rank_dephased=");
  for (std::uint32_t i : rd) std::printf("%u", i);
  std::printf("\n  snapshot t=%.2f: L1=%.3e rank_chiral=", t_snap, snap_l1);
  for (std::uint32_t i : rsc) std::printf("%u", i);
  std::printf(" rank_dephased=");
  for (std::uint32_t i : rsd) std::printf("%u", i);
  std::printf("\n");
}

void test_contradicts_edge_cancels() {
  std::vector<double> re = normalized_re({1.0, 1.0, 0.0, 0.0});
  std::vector<double> im(4, 0.0);
  const double t = 0.05;

  const MagneticCsr add = build_magnetic_csr(
      4, {{0, 3, 1.0, CtqwEdgeKind::Structural},
          {1, 3, 1.0, CtqwEdgeKind::Structural}});
  const MagneticCsr cancel = build_magnetic_csr(
      4, {{0, 3, 1.0, CtqwEdgeKind::Structural},
          {1, 3, 1.0, CtqwEdgeKind::Contradicts}});

  const CtqwResult ra = evolve_ctqw_chebyshev(add, re, im, t);
  const CtqwResult rb = evolve_ctqw_chebyshev(cancel, re, im, t);
  CHECK(ra.ok && rb.ok, "both variants unitary");
  CHECK(ra.l2_norm_error < kCtqwDoubleUnitarityTarget, "add variant norm");
  CHECK(rb.l2_norm_error < kCtqwDoubleUnitarityTarget, "cancel variant norm");
  const double amp_add = std::hypot(ra.psi_re[3], ra.psi_im[3]);
  const double amp_cancel = std::hypot(rb.psi_re[3], rb.psi_im[3]);
  CHECK(amp_add > 1e-3, "positive path must populate the sink");
  CHECK(amp_cancel < 0.05 * amp_add,
        "a Contradicts edge must cancel where the positive edge adds");
  std::printf("  contradicts: amp_add=%.3e amp_cancel=%.3e ratio=%.3e\n",
              amp_add, amp_cancel, amp_cancel / amp_add);
}

void test_self_check_hook() {
  double err = std::numeric_limits<double>::infinity();
  const bool ok = ctqw_self_check(&err);
  CHECK(ok, "self-check hook must prove the real propagator ran");
  CHECK(err < kCtqwDoubleUnitarityTarget, "self-check norm error");
  const cyber::capability::Capability cap = ctqw_capability();
  CHECK(cap.state == cyber::capability::CapState::NoData,
        "registration hook stays NoData until a shipped call path exists");
  CHECK(cap.probe == cyber::capability::ProbeKind::CallPath, "probe kind");
  std::printf("  self-check: ok=%d norm_err=%.3e cap=%s state=%d\n",
              static_cast<int>(ok), err, cap.id.c_str(),
              static_cast<int>(cap.state));
}

void test_nonbacktracking_ctqw_ranking() {
  /* Hub + dead-end leaves + multi-hop downstream chain:
   *   0 (seed) -> 1 (hub) -> 2 -> 3 -> 4
   *   1 (hub)  -> 5..14 (10 dead-end header-like leaves) */
  std::vector<std::pair<std::size_t, std::size_t>> edges{
      {0, 1}, {1, 2}, {2, 3}, {3, 4},
  };
  for (std::size_t leaf = 5; leaf < 15; ++leaf) edges.emplace_back(1, leaf);

  const std::vector<double> nb =
      run_nonbacktracking_ctqw_ranking(edges, 15, {0}, kCtqwChiralPhase, 6.0, true);
  const std::vector<double> bt =
      run_nonbacktracking_ctqw_ranking(edges, 15, {0}, kCtqwChiralPhase, 6.0, false);
  const std::vector<double> nb_sym =
      run_nonbacktracking_ctqw_ranking(edges, 15, {0}, 0.0, 6.0, true);

  CHECK(nb.size() == 15 && bt.size() == 15 && nb_sym.size() == 15,
        "nonbacktracking score vector sizes");

  double sum_nb = 0.0, sum_bt = 0.0, l1_nb_bt = 0.0;
  for (std::size_t i = 0; i < 15; ++i) {
    sum_nb += nb[i];
    sum_bt += bt[i];
    l1_nb_bt += std::abs(nb[i] - bt[i]);
    CHECK(std::isfinite(nb[i]) && nb[i] >= 0.0, "nonbacktracking score finite & non-negative");
  }
  CHECK(std::abs(sum_nb - 1.0) < 1e-8, "nonbacktracking scores sum to 1");
  CHECK(std::abs(sum_bt - 1.0) < 1e-8, "backtracking control scores sum to 1");
  CHECK(l1_nb_bt > 0.05, "enabling nonbacktracking must move scores measurably");

  const double downstream_nb = nb[2] + nb[3] + nb[4];
  const double downstream_bt = bt[2] + bt[3] + bt[4];
  CHECK(downstream_nb > downstream_bt,
        "nonbacktracking walk must surface multi-hop downstream nodes more strongly than hub-trapped backtracking walk");

  /* Chiral phase knob check on a directed 4-cycle + chord (asymmetric phase). */
  const std::vector<std::pair<std::size_t, std::size_t>> cyc_edges{
      {0, 1}, {1, 2}, {2, 3}, {3, 0}, {0, 2}, {1, 3},
  };
  const std::vector<double> cyc_chiral =
      run_nonbacktracking_ctqw_ranking(cyc_edges, 4, {0}, kCtqwChiralPhase, 5.0, true);
  const std::vector<double> cyc_zero =
      run_nonbacktracking_ctqw_ranking(cyc_edges, 4, {0}, 0.0, 5.0, true);
  double l1_phi = 0.0;
  for (std::size_t i = 0; i < 4; ++i) l1_phi += std::abs(cyc_chiral[i] - cyc_zero[i]);
  CHECK(l1_phi > 1e-3, "chiral_phi != 0 must move nonbacktracking rankings vs chiral_phi == 0");

  /* Boundary cases. */
  CHECK(run_nonbacktracking_ctqw_ranking({}, 0, {0}, 0.0, 1.0, true).empty(), "empty graph");
  const std::vector<double> t0 =
      run_nonbacktracking_ctqw_ranking(edges, 15, {0, 0, 2}, 0.5, 0.0, true);
  CHECK(std::abs(t0[0] - 0.5) < 1e-12 && std::abs(t0[2] - 0.5) < 1e-12,
        "gamma_time == 0 returns deduplicated uniform seed distribution");

  std::printf("  nb-ctqw: L1(nb,bt)=%.3e downstream_nb=%.4f downstream_bt=%.4f L1(phi)=%.3e\n",
              l1_nb_bt, downstream_nb, downstream_bt, l1_phi);
}

} // namespace

int main() {
  std::printf("test_frontier_ctqw: avx2_available=%d\n",
              static_cast<int>(ctqw_avx2_available()));
  test_chebyshev_matches_dense_oracle();
  test_norm_preserved();
  test_dephased_null_changes_ranking();
  test_contradicts_edge_cancels();
  test_self_check_hook();
  test_nonbacktracking_ctqw_ranking();
  if (g_failures == 0) {
    std::printf("test_frontier_ctqw: PASS\n");
    return 0;
  }
  std::printf("test_frontier_ctqw: FAIL (%d checks)\n", g_failures);
  return 1;
}
