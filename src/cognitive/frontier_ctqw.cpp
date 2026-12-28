/* Plan 31 Wave 11 · E03 · Magnetic-Hamiltonian CTQW Chebyshev propagator.
 * Lane P31-L11.4 (CW_31_23). Classical complex sparse linear algebra only:
 * no quantum state, no physical Born rule, no quantum speedup claimed. */

#include "cyber/frontier_ctqw.hpp"
#include "cyber/frontier_dm_vne.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <limits>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_CTQW_X86_64 1
#endif

namespace cyber::frontier {
namespace {

constexpr std::uint32_t kHardChebyshevCap = 100000u;

struct Triplet {
  std::uint32_t u{0};
  std::uint32_t v{0};
  double re{0.0};
  double im{0.0};
};

/* out = 2*Htilde*cur - prev, or Htilde*cur when scale_two == false.
 * Split SoA real/imaginary vectors: the complex multiply needs no lane
 * shuffles, only real FMAs (AVX2 gather path) or scalar FMAs. */
void ctqw_spmv_step_scalar(const MagneticCsr& H,
                           const double* cur_re, const double* cur_im,
                           const double* prev_re, const double* prev_im,
                           double* out_re, double* out_im,
                           bool scale_two) noexcept {
  const double mult = scale_two ? 2.0 : 1.0;
  for (std::uint32_t u = 0; u < H.num_nodes; ++u) {
    const std::uint32_t beg = H.row_ptr[u];
    const std::uint32_t end = H.row_ptr[u + 1];
    double acc_re = 0.0;
    double acc_im = 0.0;
    for (std::uint32_t e = beg; e < end; ++e) {
      const std::uint32_t v = H.col_idx[e];
      const double wr = H.w_re[e];
      const double wi = H.w_im[e];
      const double xr = cur_re[v];
      const double xi = cur_im[v];
      acc_re += wr * xr - wi * xi;
      acc_im += wr * xi + wi * xr;
    }
    acc_re += H.diag_re[u] * cur_re[u];
    acc_im += H.diag_re[u] * cur_im[u];
    out_re[u] = mult * acc_re - (scale_two ? prev_re[u] : 0.0);
    out_im[u] = mult * acc_im - (scale_two ? prev_im[u] : 0.0);
  }
}

#if defined(CYBER_CTQW_X86_64)
__attribute__((noinline, target("avx2,fma")))
void ctqw_spmv_step_avx2(const MagneticCsr& H,
                         const double* cur_re, const double* cur_im,
                         const double* prev_re, const double* prev_im,
                         double* out_re, double* out_im,
                         bool scale_two) noexcept {
  const double mult = scale_two ? 2.0 : 1.0;
  for (std::uint32_t u = 0; u < H.num_nodes; ++u) {
    const std::uint32_t beg = H.row_ptr[u];
    const std::uint32_t end = H.row_ptr[u + 1];
    std::uint32_t e = beg;
    __m256d vr = _mm256_setzero_pd();
    __m256d vi = _mm256_setzero_pd();
    for (; e + 4u <= end; e += 4u) {
      const __m256d wr = _mm256_loadu_pd(H.w_re.data() + e);
      const __m256d wi = _mm256_loadu_pd(H.w_im.data() + e);
      const __m128i idx =
          _mm_loadu_si128(reinterpret_cast<const __m128i*>(H.col_idx.data() + e));
      const __m256d xr = _mm256_i32gather_pd(cur_re, idx, 8);
      const __m256d xi = _mm256_i32gather_pd(cur_im, idx, 8);
      vr = _mm256_fmadd_pd(wr, xr, vr);
      vr = _mm256_fnmadd_pd(wi, xi, vr);
      vi = _mm256_fmadd_pd(wr, xi, vi);
      vi = _mm256_fmadd_pd(wi, xr, vi);
    }
    alignas(32) double lanes_r[4];
    alignas(32) double lanes_i[4];
    _mm256_store_pd(lanes_r, vr);
    _mm256_store_pd(lanes_i, vi);
    double acc_re = lanes_r[0] + lanes_r[1] + lanes_r[2] + lanes_r[3];
    double acc_im = lanes_i[0] + lanes_i[1] + lanes_i[2] + lanes_i[3];
    for (; e < end; ++e) {
      const std::uint32_t v = H.col_idx[e];
      const double wr = H.w_re[e];
      const double wi = H.w_im[e];
      const double xr = cur_re[v];
      const double xi = cur_im[v];
      acc_re += wr * xr - wi * xi;
      acc_im += wr * xi + wi * xr;
    }
    acc_re += H.diag_re[u] * cur_re[u];
    acc_im += H.diag_re[u] * cur_im[u];
    out_re[u] = mult * acc_re - (scale_two ? prev_re[u] : 0.0);
    out_im[u] = mult * acc_im - (scale_two ? prev_im[u] : 0.0);
  }
}
#endif

void ctqw_spmv_step(const MagneticCsr& H,
                    const double* cur_re, const double* cur_im,
                    const double* prev_re, const double* prev_im,
                    double* out_re, double* out_im,
                    bool scale_two, bool use_avx2) noexcept {
#if defined(CYBER_CTQW_X86_64)
  if (use_avx2) {
    ctqw_spmv_step_avx2(H, cur_re, cur_im, prev_re, prev_im, out_re, out_im, scale_two);
    return;
  }
#else
  (void)use_avx2;
#endif
  ctqw_spmv_step_scalar(H, cur_re, cur_im, prev_re, prev_im, out_re, out_im, scale_two);
}

/* J_k(|z|); the caller folds the (-1)^k of J_k(-|z|) back in. */
inline double bessel_j(std::uint32_t k, double z_abs) noexcept {
  return std::cyl_bessel_j(static_cast<double>(k), z_abs);
}

/* 2 * sum_{k>K} (|z|/2)^k / k!, evaluated in log space so large |z| cannot
 * overflow the forward term recurrence. This upper-bounds the truncated
 * Bessel series because |J_k(z)| <= (|z|/2)^k/k! and ||T_k(Htilde)|| <= 1. */
double bessel_tail_bound(double z_abs, std::uint32_t K) noexcept {
  if (z_abs <= 0.0) return 0.0;
  const double log_half_z = std::log(0.5 * z_abs);
  double sum = 0.0;
  for (std::uint32_t i = 1; i <= 8192u; ++i) {
    const std::uint32_t k = K + i;
    const double log_term =
        static_cast<double>(k) * log_half_z - std::lgamma(static_cast<double>(k) + 1.0);
    const double term = std::exp(log_term);
    sum += term;
    if (term == 0.0 || term < 1e-300) break;
  }
  return 2.0 * sum;
}

MagneticCsr finalize_magnetic_csr(std::uint32_t num_nodes,
                                  std::vector<Triplet>& trips,
                                  const std::vector<double>& potentials = {}) {
  MagneticCsr H;
  H.num_nodes = num_nodes;
  H.row_ptr.assign(static_cast<std::size_t>(num_nodes) + 1u, 0u);
  H.diag_re.assign(num_nodes, 0.0);
  if (num_nodes == 0) return H;

  for (std::uint32_t u = 0; u < num_nodes; ++u) {
    if (static_cast<std::size_t>(u) < potentials.size()) H.diag_re[u] = potentials[u];
  }

  std::sort(trips.begin(), trips.end(), [](const Triplet& x, const Triplet& y) {
    if (x.u != y.u) return x.u < y.u;
    return x.v < y.v;
  });

  H.col_idx.reserve(trips.size());
  H.w_re.reserve(trips.size());
  H.w_im.reserve(trips.size());

  std::size_t out = 0;
  for (std::size_t i = 0; i < trips.size();) {
    const std::uint32_t u = trips[i].u;
    const std::uint32_t v = trips[i].v;
    double re = 0.0;
    double im = 0.0;
    while (i < trips.size() && trips[i].u == u && trips[i].v == v) {
      re += trips[i].re;
      im += trips[i].im;
      ++i;
    }
    if (u == v) {
      H.diag_re[u] += re;
      continue;
    }
    H.col_idx.push_back(v);
    H.w_re.push_back(re);
    H.w_im.push_back(im);
    ++H.row_ptr[u + 1u];
    ++out;
  }
  for (std::uint32_t u = 0; u < num_nodes; ++u) {
    H.row_ptr[u + 1u] += H.row_ptr[u];
  }
  H.nonzeros = out;

  double lo = std::numeric_limits<double>::infinity();
  double hi = -std::numeric_limits<double>::infinity();
  for (std::uint32_t u = 0; u < num_nodes; ++u) {
    double radius = 0.0;
    for (std::uint32_t e = H.row_ptr[u]; e < H.row_ptr[u + 1u]; ++e) {
      radius += std::hypot(H.w_re[e], H.w_im[e]);
    }
    lo = std::min(lo, H.diag_re[u] - radius);
    hi = std::max(hi, H.diag_re[u] + radius);
  }
  if (!(hi >= lo) || !std::isfinite(lo) || !std::isfinite(hi)) {
    lo = -1.0;
    hi = 1.0;
  }
  double half = 0.5 * (hi - lo);
  if (!(half > 1e-12)) half = 1.0;
  H.a = half;
  H.b = 0.5 * (hi + lo);

  const double inv_a = 1.0 / H.a;
  for (double& w : H.w_re) w *= inv_a;
  for (double& w : H.w_im) w *= inv_a;
  for (double& d : H.diag_re) d = (d - H.b) * inv_a;
  return H;
}

std::vector<double> cesaro_avg_state(const MagneticCsr& graph,
                                     const std::vector<double>& init_re,
                                     const std::vector<double>& init_im,
                                     double times_span,
                                     bool use_avx2_opt) {
  const std::uint32_t n = graph.num_nodes;
  if (n == 0u || init_re.size() != n || init_im.size() != n) return {};
  if (!(times_span > 0.0) || !std::isfinite(times_span)) {
    std::vector<double> prob(n, 0.0);
    for (std::uint32_t i = 0; i < n; ++i) {
      prob[i] = init_re[i] * init_re[i] + init_im[i] * init_im[i];
    }
    return prob;
  }

  constexpr std::uint32_t M = kCtqwCesaroSamples;
  std::vector<double> times(M, 0.0);
  for (std::uint32_t m = 0; m < M; ++m) {
    const double u = std::fmod(static_cast<double>(m + 1u) * kCtqwGoldenRatioConj, 1.0);
    times[m] = times_span * u;
  }
  std::sort(times.begin(), times.end());

  const double max_t = times.back();
  const double a = graph.a;
  const double b = graph.b;
  std::uint32_t K = std::min(chebyshev_order(a, max_t), kHardChebyshevCap);
  const bool use_avx2 = use_avx2_opt && ctqw_avx2_available();

  std::vector<std::vector<double>> psi_re(M, std::vector<double>(n, 0.0));
  std::vector<std::vector<double>> psi_im(M, std::vector<double>(n, 0.0));
  std::vector<double> z_abs(M, 0.0);
  std::vector<bool> z_neg(M, false);
  for (std::uint32_t m = 0; m < M; ++m) {
    const double z = a * times[m];
    z_abs[m] = std::abs(z);
    z_neg[m] = z < 0.0;
  }

  std::vector<double> t0r = init_re;
  std::vector<double> t0i = init_im;
  std::vector<double> t1r(n, 0.0), t1i(n, 0.0);
  std::vector<double> t2r(n, 0.0), t2i(n, 0.0);

  for (std::uint32_t m = 0; m < M; ++m) {
    const double j0 = bessel_j(0u, z_abs[m]);
    for (std::uint32_t i = 0; i < n; ++i) {
      psi_re[m][i] = j0 * t0r[i];
      psi_im[m][i] = j0 * t0i[i];
    }
  }

  if (K >= 1u) {
    ctqw_spmv_step(graph, t0r.data(), t0i.data(), nullptr, nullptr,
                   t1r.data(), t1i.data(), false, use_avx2);
    for (std::uint32_t m = 0; m < M; ++m) {
      double c1 = 2.0 * bessel_j(1u, z_abs[m]);
      if (z_neg[m]) c1 = -c1;
      for (std::uint32_t i = 0; i < n; ++i) {
        psi_re[m][i] += c1 * t1i[i];
        psi_im[m][i] -= c1 * t1r[i];
      }
    }
  }

  for (std::uint32_t k = 2u; k <= K; ++k) {
    ctqw_spmv_step(graph, t1r.data(), t1i.data(), t0r.data(), t0i.data(),
                   t2r.data(), t2i.data(), true, use_avx2);
    const std::uint32_t phase = k & 3u;
    for (std::uint32_t m = 0; m < M; ++m) {
      double ck = 2.0 * bessel_j(k, z_abs[m]);
      if (z_neg[m] && (k & 1u)) ck = -ck;
      double* pr = psi_re[m].data();
      double* pi = psi_im[m].data();
      for (std::uint32_t i = 0; i < n; ++i) {
        const double xr = t2r[i];
        const double xi = t2i[i];
        if (phase == 0u) {
          pr[i] += ck * xr;
          pi[i] += ck * xi;
        } else if (phase == 1u) {
          pr[i] += ck * xi;
          pi[i] -= ck * xr;
        } else if (phase == 2u) {
          pr[i] -= ck * xr;
          pi[i] -= ck * xi;
        } else {
          pr[i] -= ck * xi;
          pi[i] += ck * xr;
        }
      }
    }
    t0r.swap(t1r);
    t0i.swap(t1i);
    t1r.swap(t2r);
    t1i.swap(t2i);
  }

  std::vector<double> prob(n, 0.0);
  for (std::uint32_t m = 0; m < M; ++m) {
    const double theta = b * times[m];
    const double cb = std::cos(theta);
    const double sb = std::sin(theta);
    for (std::uint32_t i = 0; i < n; ++i) {
      const double r = psi_re[m][i] * cb + psi_im[m][i] * sb;
      const double im = psi_im[m][i] * cb - psi_re[m][i] * sb;
      prob[i] += r * r + im * im;
    }
  }
  const double inv_m = 1.0 / static_cast<double>(M);
  for (double& p : prob) p *= inv_m;
  return prob;
}

} // namespace

double ctqw_edge_phase(CtqwEdgeKind kind, bool forward) noexcept {
  switch (kind) {
    case CtqwEdgeKind::Structural: return 0.0;
    case CtqwEdgeKind::DirectedCall:
      return forward ? kCtqwChiralPhase : -kCtqwChiralPhase;
    case CtqwEdgeKind::Contradicts: return kCtqwContradictsPhase;
  }
  return 0.0;
}

bool ctqw_avx2_available() noexcept {
#if defined(CYBER_CTQW_X86_64) && (defined(__GNUC__) || defined(__clang__))
  static const bool ok =
      (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
  return ok;
#else
  return false;
#endif
}

MagneticCsr build_magnetic_csr(std::uint32_t num_nodes,
                               const std::vector<MagneticEdge>& edges,
                               const std::vector<double>& potentials) {
  MagneticCsr H;
  H.num_nodes = num_nodes;
  H.row_ptr.assign(static_cast<std::size_t>(num_nodes) + 1u, 0u);
  H.diag_re.assign(num_nodes, 0.0);
  if (num_nodes == 0) return H;

  for (std::uint32_t u = 0; u < num_nodes; ++u) {
    if (static_cast<std::size_t>(u) < potentials.size()) H.diag_re[u] = potentials[u];
  }

  std::vector<Triplet> trips;
  trips.reserve(edges.size() * 2u);
  for (const MagneticEdge& edge : edges) {
    if (edge.u >= num_nodes || edge.v >= num_nodes) {
      ++H.dropped_edges;
      continue;
    }
    double weight = edge.weight;
    double phase = ctqw_edge_phase(edge.kind, true);
    if (weight < 0.0) {
      weight = -weight;
      phase += kCtqwPi; /* a signed magnitude is an extra half turn */
    }
    if (edge.u == edge.v) {
      /* H_uu must be real; a self-loop contributes Re(-w exp(i phi)). */
      H.diag_re[edge.u] += -weight * std::cos(phase);
      continue;
    }
    const double re = -weight * std::cos(phase);
    const double im = -weight * std::sin(phase);
    trips.push_back(Triplet{edge.u, edge.v, re, im});
    /* Hermitian conjugate for the reverse direction. */
    trips.push_back(Triplet{edge.v, edge.u, re, -im});
  }

  std::sort(trips.begin(), trips.end(), [](const Triplet& x, const Triplet& y) {
    if (x.u != y.u) return x.u < y.u;
    return x.v < y.v;
  });

  H.row_ptr.assign(static_cast<std::size_t>(num_nodes) + 1u, 0u);
  H.col_idx.clear();
  H.w_re.clear();
  H.w_im.clear();
  H.col_idx.reserve(trips.size());
  H.w_re.reserve(trips.size());
  H.w_im.reserve(trips.size());

  std::size_t out = 0;
  for (std::size_t i = 0; i < trips.size();) {
    const std::uint32_t u = trips[i].u;
    const std::uint32_t v = trips[i].v;
    double re = 0.0;
    double im = 0.0;
    while (i < trips.size() && trips[i].u == u && trips[i].v == v) {
      re += trips[i].re;
      im += trips[i].im;
      ++i;
    }
    H.col_idx.push_back(v);
    H.w_re.push_back(re);
    H.w_im.push_back(im);
    ++H.row_ptr[u + 1u];
    ++out;
  }
  for (std::uint32_t u = 0; u < num_nodes; ++u) {
    H.row_ptr[u + 1u] += H.row_ptr[u];
  }
  H.nonzeros = out;

  /* Gershgorin: spec(H) is inside [min(diag - r), max(diag + r)], r the sum of
   * off-diagonal moduli of the row. */
  double lo = std::numeric_limits<double>::infinity();
  double hi = -std::numeric_limits<double>::infinity();
  for (std::uint32_t u = 0; u < num_nodes; ++u) {
    double radius = 0.0;
    for (std::uint32_t e = H.row_ptr[u]; e < H.row_ptr[u + 1u]; ++e) {
      radius += std::hypot(H.w_re[e], H.w_im[e]);
    }
    lo = std::min(lo, H.diag_re[u] - radius);
    hi = std::max(hi, H.diag_re[u] + radius);
  }
  if (!(hi >= lo) || !std::isfinite(lo) || !std::isfinite(hi)) {
    lo = -1.0;
    hi = 1.0;
  }
  double half = 0.5 * (hi - lo);
  if (!(half > 1e-12)) half = 1.0;
  H.a = half;
  H.b = 0.5 * (hi + lo);

  const double inv_a = 1.0 / H.a;
  for (double& w : H.w_re) w *= inv_a;
  for (double& w : H.w_im) w *= inv_a;
  for (double& d : H.diag_re) d = (d - H.b) * inv_a;
  return H;
}

std::uint32_t chebyshev_order(double a, double t) noexcept {
  const double z = std::abs(a * t);
  if (!(z >= 0.0) || !std::isfinite(z)) return 28u;
  const double k = std::ceil(1.36 * z + 28.0);
  if (!(k >= 0.0)) return 28u;
  if (k >= static_cast<double>(kHardChebyshevCap)) return kHardChebyshevCap;
  return static_cast<std::uint32_t>(k);
}

CtqwResult evolve_ctqw_chebyshev(const MagneticCsr& H,
                                const std::vector<double>& init_re,
                                const std::vector<double>& init_im,
                                double t,
                                const CtqwOptions& options) {
  CtqwResult res;
  const std::uint32_t n = H.num_nodes;
  res.psi_re.assign(n, 0.0);
  res.psi_im.assign(n, 0.0);
  if (init_re.size() != n || init_im.size() != n) return res;
  if (n == 0) {
    res.ok = true;
    return res;
  }

  long double init_norm2 = 0.0L;
  for (std::uint32_t i = 0; i < n; ++i) {
    init_norm2 += static_cast<long double>(init_re[i]) * init_re[i] +
                  static_cast<long double>(init_im[i]) * init_im[i];
  }
  res.input_norm = static_cast<double>(std::sqrt(init_norm2));

  if (t == 0.0) {
    res.psi_re = init_re;
    res.psi_im = init_im;
    res.k_used = 0;
    res.ok = true;
    return res;
  }

  const bool use_avx2 = options.use_avx2 && ctqw_avx2_available();
  res.avx2_path = use_avx2;
  const double z = H.a * t;
  const double z_abs = std::abs(z);
  const bool z_negative = z < 0.0;
  std::uint32_t K = options.max_k != 0u ? options.max_k : chebyshev_order(H.a, t);
  K = std::min(K, kHardChebyshevCap);
  res.k_used = K;
  res.bessel_tail_bound = bessel_tail_bound(z_abs, K);

  std::vector<double> t0r = init_re;
  std::vector<double> t0i = init_im;
  std::vector<double> t1r(n, 0.0);
  std::vector<double> t1i(n, 0.0);
  std::vector<double> t2r(n, 0.0);
  std::vector<double> t2i(n, 0.0);

  const double j0 = bessel_j(0u, z_abs);
  for (std::uint32_t i = 0; i < n; ++i) {
    res.psi_re[i] = j0 * t0r[i];
    res.psi_im[i] = j0 * t0i[i];
  }

  if (K >= 1u) {
    ctqw_spmv_step(H, t0r.data(), t0i.data(), nullptr, nullptr,
                   t1r.data(), t1i.data(), false, use_avx2);
    double c1 = 2.0 * bessel_j(1u, z_abs);
    if (z_negative) c1 = -c1; /* J_1(-|z|) = -J_1(|z|) */
    for (std::uint32_t i = 0; i < n; ++i) {
      res.psi_re[i] += c1 * t1i[i];
      res.psi_im[i] -= c1 * t1r[i];
    }
  }

  for (std::uint32_t k = 2u; k <= K; ++k) {
    ctqw_spmv_step(H, t1r.data(), t1i.data(), t0r.data(), t0i.data(),
                   t2r.data(), t2i.data(), true, use_avx2);
    double ck = 2.0 * bessel_j(k, z_abs);
    if (z_negative && (k & 1u)) ck = -ck;
    const std::uint32_t phase = k & 3u;
    for (std::uint32_t i = 0; i < n; ++i) {
      const double xr = t2r[i];
      const double xi = t2i[i];
      if (phase == 0u) {
        res.psi_re[i] += ck * xr;
        res.psi_im[i] += ck * xi;
      } else if (phase == 1u) {
        res.psi_re[i] += ck * xi;
        res.psi_im[i] -= ck * xr;
      } else if (phase == 2u) {
        res.psi_re[i] -= ck * xr;
        res.psi_im[i] -= ck * xi;
      } else {
        res.psi_re[i] -= ck * xi;
        res.psi_im[i] += ck * xr;
      }
    }
    t0r.swap(t1r);
    t0i.swap(t1i);
    t1r.swap(t2r);
    t1i.swap(t2i);
  }

  /* Global phase exp(-i b t). */
  const double theta = H.b * t;
  const double cb = std::cos(theta);
  const double sb = std::sin(theta);
  long double norm2 = 0.0L;
  for (std::uint32_t i = 0; i < n; ++i) {
    const double r = res.psi_re[i] * cb + res.psi_im[i] * sb;
    const double m = res.psi_im[i] * cb - res.psi_re[i] * sb;
    res.psi_re[i] = r;
    res.psi_im[i] = m;
    norm2 += static_cast<long double>(r) * r + static_cast<long double>(m) * m;
  }
  const double norm = static_cast<double>(std::sqrt(norm2));
  res.l2_norm_error = std::abs(norm - res.input_norm);
  res.ok = std::isfinite(res.l2_norm_error) && res.l2_norm_error < kCtqwUnitarityFloor;
  return res;
}

CtqwScoreResult ctqw_time_averaged_score(const MagneticCsr& H,
                                        const std::vector<double>& init_re,
                                        const std::vector<double>& init_im,
                                        const std::vector<double>& times,
                                        const CtqwOptions& options) {
  CtqwScoreResult out;
  const std::uint32_t n = H.num_nodes;
  if (times.empty() || n == 0) return out;
  out.score.assign(n, 0.0);
  for (const double t : times) {
    const CtqwResult r = evolve_ctqw_chebyshev(H, init_re, init_im, t, options);
    if (r.psi_re.size() != n || r.psi_im.size() != n) {
      out.score.clear();
      out.samples = 0;
      return out;
    }
    out.max_norm_error = std::max(out.max_norm_error, r.l2_norm_error);
    for (std::uint32_t i = 0; i < n; ++i) {
      out.score[i] += r.psi_re[i] * r.psi_re[i] + r.psi_im[i] * r.psi_im[i];
    }
    ++out.samples;
  }
  const double inv = 1.0 / static_cast<double>(out.samples);
  for (double& s : out.score) s *= inv;
  return out;
}

std::vector<double> ppr_baseline(const MagneticCsr& H, std::uint32_t seed,
                                double alpha, std::uint32_t iterations) {
  const std::uint32_t n = H.num_nodes;
  std::vector<double> ppr;
  if (n == 0 || seed >= n) return ppr;
  alpha = std::min(std::max(alpha, 0.0), 1.0);

  std::vector<double> out_degree(n, 0.0);
  for (std::uint32_t u = 0; u < n; ++u) {
    for (std::uint32_t e = H.row_ptr[u]; e < H.row_ptr[u + 1u]; ++e) {
      out_degree[u] += std::hypot(H.w_re[e], H.w_im[e]);
    }
  }

  ppr.assign(n, 0.0);
  ppr[seed] = 1.0;
  std::vector<double> next(n, 0.0);
  for (std::uint32_t it = 0; it < iterations; ++it) {
    std::fill(next.begin(), next.end(), 0.0);
    double dangling = 0.0;
    for (std::uint32_t u = 0; u < n; ++u) {
      if (out_degree[u] <= 0.0) {
        dangling += ppr[u];
        continue;
      }
      const double share = ppr[u] / out_degree[u];
      for (std::uint32_t e = H.row_ptr[u]; e < H.row_ptr[u + 1u]; ++e) {
        const double mag = std::hypot(H.w_re[e], H.w_im[e]);
        next[H.col_idx[e]] += share * mag;
      }
    }
    for (std::uint32_t i = 0; i < n; ++i) next[i] *= alpha;
    next[seed] += alpha * dangling + (1.0 - alpha);
    ppr.swap(next);
  }
  return ppr;
}

std::vector<double> interference_excess(const std::vector<double>& score,
                                        const std::vector<double>& ppr) {
  const std::size_t n = std::min(score.size(), ppr.size());
  std::vector<double> delta(n, 0.0);
  for (std::size_t i = 0; i < n; ++i) delta[i] = score[i] - ppr[i];
  return delta;
}

std::vector<std::uint32_t> rank_descending(const std::vector<double>& values) {
  std::vector<std::uint32_t> order(values.size());
  for (std::size_t i = 0; i < order.size(); ++i) order[i] = static_cast<std::uint32_t>(i);
  std::stable_sort(order.begin(), order.end(),
                   [&values](std::uint32_t x, std::uint32_t y) {
                     return values[x] > values[y];
                   });
  return order;
}

std::vector<double> run_nonbacktracking_ctqw_ranking(
    const std::vector<std::pair<std::size_t, std::size_t>>& edges,
    std::size_t num_nodes,
    const std::vector<std::size_t>& seed_nodes,
    double chiral_phi,
    double gamma_time,
    bool enable_nonbacktracking) {
  if (num_nodes == 0u) return {};
  if (num_nodes > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
    return std::vector<double>(num_nodes, 0.0);
  }
  const std::uint32_t n = static_cast<std::uint32_t>(num_nodes);
  std::vector<double> scores(num_nodes, 0.0);
  if (!std::isfinite(chiral_phi) || !std::isfinite(gamma_time) || gamma_time < 0.0) {
    return scores;
  }

  /* Deduplicate valid seed nodes for deterministic uniform seeding. */
  std::vector<std::uint32_t> seeds;
  seeds.reserve(seed_nodes.size());
  for (std::size_t s : seed_nodes) {
    if (s < num_nodes) seeds.push_back(static_cast<std::uint32_t>(s));
  }
  std::sort(seeds.begin(), seeds.end());
  seeds.erase(std::unique(seeds.begin(), seeds.end()), seeds.end());
  if (seeds.empty()) return scores;

  if (gamma_time == 0.0) {
    const double share = 1.0 / static_cast<double>(seeds.size());
    for (std::uint32_t s : seeds) scores[s] = share;
    return scores;
  }

  /* Deduplicate valid directed edges (u, v), dropping self-loops. */
  std::vector<std::pair<std::uint32_t, std::uint32_t>> dir_edges;
  dir_edges.reserve(edges.size());
  for (const auto& e : edges) {
    if (e.first < num_nodes && e.second < num_nodes && e.first != e.second) {
      dir_edges.emplace_back(static_cast<std::uint32_t>(e.first),
                             static_cast<std::uint32_t>(e.second));
    }
  }
  std::sort(dir_edges.begin(), dir_edges.end());
  dir_edges.erase(std::unique(dir_edges.begin(), dir_edges.end()), dir_edges.end());

  if (dir_edges.empty()) {
    const double share = 1.0 / static_cast<double>(seeds.size());
    for (std::uint32_t s : seeds) scores[s] = share;
    return scores;
  }

  if (!enable_nonbacktracking) {
    /* Matched classical control: standard backtracking node-space magnetic CTQW. */
    std::vector<Triplet> trips;
    trips.reserve(dir_edges.size() * 2u);
    const double c = std::cos(chiral_phi);
    const double s = std::sin(chiral_phi);
    for (const auto& e : dir_edges) {
      trips.push_back(Triplet{e.first, e.second, -c, -s});
      trips.push_back(Triplet{e.second, e.first, -c, +s});
    }
    const MagneticCsr H = finalize_magnetic_csr(n, trips);
    std::vector<double> init_re(n, 0.0);
    std::vector<double> init_im(n, 0.0);
    const double amp = 1.0 / std::sqrt(static_cast<double>(seeds.size()));
    for (std::uint32_t seed : seeds) init_re[seed] = amp;
    return cesaro_avg_state(H, init_re, init_im, gamma_time, true);
  }

  /* Non-backtracking Hermitian directed-arc CTQW (Hashimoto line-graph lift). */
  struct Arc {
    std::uint32_t u{0};
    std::uint32_t v{0};
    bool is_forward{false};
  };

  auto has_dir_edge = [&dir_edges](std::uint32_t u, std::uint32_t v) {
    return std::binary_search(dir_edges.begin(), dir_edges.end(), std::make_pair(u, v));
  };

  std::vector<std::pair<std::uint32_t, std::uint32_t>> undir;
  undir.reserve(dir_edges.size());
  for (const auto& e : dir_edges) {
    if (e.first < e.second) {
      undir.emplace_back(e.first, e.second);
    } else {
      undir.emplace_back(e.second, e.first);
    }
  }
  std::sort(undir.begin(), undir.end());
  undir.erase(std::unique(undir.begin(), undir.end()), undir.end());

  std::vector<Arc> arcs;
  arcs.reserve(undir.size() * 2u);
  std::vector<std::vector<std::uint32_t>> in_arcs(n);
  std::vector<std::vector<std::uint32_t>> out_arcs(n);
  for (const auto& e : undir) {
    const std::uint32_t fwd_idx = static_cast<std::uint32_t>(arcs.size());
    arcs.push_back(Arc{e.first, e.second, has_dir_edge(e.first, e.second)});
    out_arcs[e.first].push_back(fwd_idx);
    in_arcs[e.second].push_back(fwd_idx);

    const std::uint32_t rev_idx = static_cast<std::uint32_t>(arcs.size());
    arcs.push_back(Arc{e.second, e.first, has_dir_edge(e.second, e.first)});
    out_arcs[e.second].push_back(rev_idx);
    in_arcs[e.first].push_back(rev_idx);
  }

  if (arcs.size() > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
    const double share = 1.0 / static_cast<double>(seeds.size());
    for (std::uint32_t s : seeds) scores[s] = share;
    return scores;
  }

  const std::uint32_t m_arcs = static_cast<std::uint32_t>(arcs.size());
  std::vector<Triplet> trips;
  const double c_pos = std::cos(chiral_phi);
  const double s_pos = std::sin(chiral_phi);

  for (std::uint32_t v = 0; v < n; ++v) {
    const auto& incoming = in_arcs[v];
    const auto& outgoing = out_arcs[v];
    if (incoming.empty() || outgoing.size() <= 1u) continue;
    const double w = 1.0 / std::sqrt(static_cast<double>(outgoing.size() - 1u));
    for (std::uint32_t a_idx : incoming) {
      const Arc& a = arcs[a_idx];
      for (std::uint32_t b_idx : outgoing) {
        const Arc& b = arcs[b_idx];
        /* Strict non-backtracking: forbid u -> v -> u ping-pong transitions. */
        if (b.v == a.u) continue;
        double re = -w;
        double im = 0.0;
        if (a.is_forward && b.is_forward) {
          re = -w * c_pos;
          im = -w * s_pos;
        } else if (!a.is_forward && !b.is_forward) {
          re = -w * c_pos;
          im = +w * s_pos;
        }
        /* Directed step a -> b enters row b, col a; Hermitian conjugate keeps H = H^dagger. */
        trips.push_back(Triplet{b_idx, a_idx, re, im});
        trips.push_back(Triplet{a_idx, b_idx, re, -im});
      }
    }
  }

  const MagneticCsr H_nb = finalize_magnetic_csr(m_arcs, trips);
  std::vector<double> init_re(m_arcs, 0.0);
  std::vector<double> init_im(m_arcs, 0.0);
  const double seed_share = 1.0 / static_cast<double>(seeds.size());
  for (std::uint32_t seed : seeds) {
    const auto& outs = out_arcs[seed];
    if (outs.empty()) {
      scores[seed] += seed_share;
      continue;
    }
    const double amp = std::sqrt(seed_share / static_cast<double>(outs.size()));
    for (std::uint32_t a_idx : outs) {
      init_re[a_idx] = amp;
    }
  }

  double active_mass = 0.0;
  for (double r : init_re) active_mass += r * r;
  if (active_mass > 0.0) {
    const std::vector<double> arc_prob =
        cesaro_avg_state(H_nb, init_re, init_im, gamma_time, true);
    for (std::uint32_t a_idx = 0; a_idx < m_arcs && a_idx < arc_prob.size(); ++a_idx) {
      scores[arcs[a_idx].v] += arc_prob[a_idx];
    }
  }
  return scores;
}

CtqwCesaroResult ctqw_cesaro_average(const MagneticCsr& graph,
                                     std::uint32_t seed,
                                     double times_span,
                                     const CtqwOptions& options) {
  CtqwCesaroResult out;
  const std::uint32_t n = graph.num_nodes;
  if (n == 0u) {
    out.reason = "NODATA:empty-graph";
    return out;
  }
  if (seed >= n) {
    out.reason = "NODATA:seed-out-of-range";
    return out;
  }
  if (!(times_span > 0.0) || !std::isfinite(times_span)) {
    out.reason = "NODATA:invalid-times-span";
    return out;
  }

  constexpr std::uint32_t M = kCtqwCesaroSamples;
  out.times.resize(M, 0.0);
  for (std::uint32_t m = 0; m < M; ++m) {
    const double u = std::fmod(static_cast<double>(m + 1u) * kCtqwGoldenRatioConj, 1.0);
    out.times[m] = times_span * u;
  }
  std::sort(out.times.begin(), out.times.end());

  const double max_t = out.times.back();
  const double a = graph.a;
  const double b = graph.b;
  std::uint32_t K = options.max_k != 0u ? options.max_k : chebyshev_order(a, max_t);
  K = std::min(K, kHardChebyshevCap);
  const bool use_avx2 = options.use_avx2 && ctqw_avx2_available();
  out.avx2_path = use_avx2;
  out.k_used = K;
  out.spmv_steps = K;
  out.samples = M;

  /* M state vectors sharing ONE Chebyshev-Bessel basis T_k(Htilde)|psi_0>. */
  std::vector<std::vector<double>> psi_re(M, std::vector<double>(n, 0.0));
  std::vector<std::vector<double>> psi_im(M, std::vector<double>(n, 0.0));
  std::vector<double> z_abs(M, 0.0);
  std::vector<bool> z_neg(M, false);
  for (std::uint32_t m = 0; m < M; ++m) {
    const double z = a * out.times[m];
    z_abs[m] = std::abs(z);
    z_neg[m] = z < 0.0;
  }

  std::vector<double> t0r(n, 0.0), t0i(n, 0.0);
  t0r[seed] = 1.0;
  std::vector<double> t1r(n, 0.0), t1i(n, 0.0);
  std::vector<double> t2r(n, 0.0), t2i(n, 0.0);

  /* k = 0 term: J_0(a * t_m) * T_0. */
  for (std::uint32_t m = 0; m < M; ++m) {
    psi_re[m][seed] = bessel_j(0u, z_abs[m]);
  }

  /* k = 1 term: 2 * (-i) * J_1(a * t_m) * T_1, computed from 1 shared SpMV. */
  if (K >= 1u) {
    ctqw_spmv_step(graph, t0r.data(), t0i.data(), nullptr, nullptr,
                   t1r.data(), t1i.data(), false, use_avx2);
    for (std::uint32_t m = 0; m < M; ++m) {
      double c1 = 2.0 * bessel_j(1u, z_abs[m]);
      if (z_neg[m]) c1 = -c1;
      for (std::uint32_t i = 0; i < n; ++i) {
        psi_re[m][i] += c1 * t1i[i];
        psi_im[m][i] -= c1 * t1r[i];
      }
    }
  }

  /* k >= 2 terms: reuse the single T_k(Htilde)|psi_0> across all M times. */
  for (std::uint32_t k = 2u; k <= K; ++k) {
    ctqw_spmv_step(graph, t1r.data(), t1i.data(), t0r.data(), t0i.data(),
                   t2r.data(), t2i.data(), true, use_avx2);
    const std::uint32_t phase = k & 3u;
    for (std::uint32_t m = 0; m < M; ++m) {
      double ck = 2.0 * bessel_j(k, z_abs[m]);
      if (z_neg[m] && (k & 1u)) ck = -ck;
      double* pr = psi_re[m].data();
      double* pi = psi_im[m].data();
      for (std::uint32_t i = 0; i < n; ++i) {
        const double xr = t2r[i];
        const double xi = t2i[i];
        if (phase == 0u) {
          pr[i] += ck * xr;
          pi[i] += ck * xi;
        } else if (phase == 1u) {
          pr[i] += ck * xi;
          pi[i] -= ck * xr;
        } else if (phase == 2u) {
          pr[i] -= ck * xr;
          pi[i] -= ck * xi;
        } else {
          pr[i] -= ck * xi;
          pi[i] += ck * xr;
        }
      }
    }
    t0r.swap(t1r);
    t0i.swap(t1i);
    t1r.swap(t2r);
    t1i.swap(t2i);
  }

  out.prob.assign(n, 0.0);
  out.norm_errors.assign(M, 0.0);
  out.max_norm_error = 0.0;
  for (std::uint32_t m = 0; m < M; ++m) {
    const double theta = b * out.times[m];
    const double cb = std::cos(theta);
    const double sb = std::sin(theta);
    long double norm2 = 0.0L;
    for (std::uint32_t i = 0; i < n; ++i) {
      const double r = psi_re[m][i] * cb + psi_im[m][i] * sb;
      const double im = psi_im[m][i] * cb - psi_re[m][i] * sb;
      psi_re[m][i] = r;
      psi_im[m][i] = im;
      const double p = r * r + im * im;
      out.prob[i] += p;
      norm2 += static_cast<long double>(p);
    }
    const double err = std::abs(static_cast<double>(std::sqrt(norm2)) - 1.0);
    out.norm_errors[m] = err;
    out.max_norm_error = std::max(out.max_norm_error, err);
  }

  const double inv_m = 1.0 / static_cast<double>(M);
  for (double& p : out.prob) p *= inv_m;

  out.ok = std::isfinite(out.max_norm_error) &&
           out.max_norm_error < kCtqwDoubleUnitarityTarget;
  out.reason = out.ok ? "OK" : "NODATA:unitarity-exceeded";
  return out;
}

CtqwCesaroResult ctqw_cesaro_average(const MagneticCsr& graph,
                                     std::uint32_t seed,
                                     double times_span,
                                     bool use_avx2) {
  CtqwOptions opts;
  opts.use_avx2 = use_avx2;
  return ctqw_cesaro_average(graph, seed, times_span, opts);
}

bool ctqw_self_check(double* norm_error) noexcept {
  try {
    std::vector<MagneticEdge> edges{
        MagneticEdge{0, 1, 1.0, CtqwEdgeKind::DirectedCall},
        MagneticEdge{1, 2, 0.7, CtqwEdgeKind::Contradicts},
        MagneticEdge{2, 0, 0.5, CtqwEdgeKind::Structural},
    };
    const std::vector<double> potentials{0.1, -0.2, 0.05};
    const MagneticCsr H = build_magnetic_csr(3, edges, potentials);
    std::vector<double> re{1.0, 0.0, 0.0};
    std::vector<double> im{0.0, 0.0, 0.0};
    const CtqwResult r = evolve_ctqw_chebyshev(H, re, im, 0.37);
    if (norm_error != nullptr) *norm_error = r.l2_norm_error;
    return r.ok && std::isfinite(r.l2_norm_error) &&
           r.l2_norm_error < kCtqwDoubleUnitarityTarget;
  } catch (...) {
    if (norm_error != nullptr) {
      *norm_error = std::numeric_limits<double>::quiet_NaN();
    }
    return false;
  }
}

/* ============================================================================
 * Plan 34 §3.3 NB-OF: Tempered Non-Backtracking Obstruction Flow
 * Classical CPU deterministic Chebyshev heat kernel on directed arcs.
 * Ranking is advisory ONLY and subordinate to exact dim coker(delta).
 * ========================================================================== */
namespace {

double nbof_bessel_i(uint32_t k, double z) noexcept {
    if (z == 0.0) return k == 0u ? 1.0 : 0.0;
    if (!std::isfinite(z) || z < 0.0) return std::numeric_limits<double>::quiet_NaN();
    const long double half = static_cast<long double>(z) * 0.5L;
    long double term = 1.0L;
    for (uint32_t i = 1; i <= k; ++i) {
        term *= half / static_cast<long double>(i);
    }
    long double sum = term;
    for (uint32_t m = 1; m < 400; ++m) {
        term *= (half * half) /
                (static_cast<long double>(m) * static_cast<long double>(m + k));
        sum += term;
        if (std::abs(term) <= 1e-30L * std::abs(sum)) break;
    }
    return static_cast<double>(sum);
}

std::string nbof_reason(const char* r) { return std::string("NODATA:") + r; }

} // namespace

NbofResult run_nb_of_ranking(
    const std::vector<std::pair<std::size_t, std::size_t>>& edges,
    std::size_t num_nodes,
    const std::vector<std::size_t>& seed_nodes,
    const NbofOptions& options) {
    NbofResult out;
    if (num_nodes == 0u ||
        num_nodes > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
        out.reason = nbof_reason("empty-graph");
        return out;
    }
    if (!std::isfinite(options.alpha) || options.alpha < 0.0 || options.alpha > 1.0) {
        out.reason = nbof_reason("invalid-alpha");
        return out;
    }
    if (!std::isfinite(options.t) || options.t < 0.0) {
        out.reason = nbof_reason("invalid-time");
        return out;
    }
    uint32_t q = options.degree == 0u ? 16u : options.degree;
    if (q > kNbofMaxDegree) {
        out.reason = nbof_reason("degree-exceeds-64");
        return out;
    }

    std::vector<std::pair<std::uint32_t, std::uint32_t>> dir_edges;
    for (const auto& e : edges) {
        if (e.first < num_nodes && e.second < num_nodes && e.first != e.second) {
            dir_edges.emplace_back(static_cast<std::uint32_t>(e.first),
                                   static_cast<std::uint32_t>(e.second));
        }
    }
    std::sort(dir_edges.begin(), dir_edges.end());
    dir_edges.erase(std::unique(dir_edges.begin(), dir_edges.end()), dir_edges.end());
    if (dir_edges.empty()) {
        out.reason = nbof_reason("empty-edge-set");
        return out;
    }

    std::vector<std::uint32_t> seeds;
    for (std::size_t s : seed_nodes) {
        if (s < num_nodes) seeds.push_back(static_cast<std::uint32_t>(s));
    }
    std::sort(seeds.begin(), seeds.end());
    seeds.erase(std::unique(seeds.begin(), seeds.end()), seeds.end());
    if (seeds.empty()) {
        out.reason = nbof_reason("no-valid-seed");
        return out;
    }

    const std::size_t m = dir_edges.size();
    if (m > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
        out.reason = nbof_reason("arc-overflow");
        return out;
    }
    const std::uint32_t n = static_cast<std::uint32_t>(num_nodes);
    std::vector<std::uint32_t> arc_u(m), arc_v(m);
    std::vector<std::vector<std::uint32_t>> out_arcs(n);
    for (std::size_t a = 0; a < m; ++a) {
        arc_u[a] = dir_edges[a].first;
        arc_v[a] = dir_edges[a].second;
        out_arcs[arc_u[a]].push_back(static_cast<std::uint32_t>(a));
    }
    /* Hub mitigation: rho(v) >= 1 so every row of P is sub-stochastic. */
    std::vector<double> rho(n, 1.0);
    for (std::uint32_t v = 0; v < n; ++v) {
        if (!out_arcs[v].empty()) {
            rho[v] = static_cast<double>(out_arcs[v].size());
        }
    }

    std::vector<double> init(m, 0.0);
    const double seed_share = 1.0 / static_cast<double>(seeds.size());
    bool any_seed_arc = false;
    for (std::uint32_t s : seeds) {
        const auto& outs = out_arcs[s];
        if (outs.empty()) continue;
        const double each = seed_share / static_cast<double>(outs.size());
        for (std::uint32_t a : outs) init[a] += each;
        any_seed_arc = true;
    }
    if (!any_seed_arc) {
        out.reason = nbof_reason("seed-no-outgoing-arc");
        return out;
    }

    auto apply_p = [&](const std::vector<double>& x, std::vector<double>& y) {
        for (std::size_t a = 0; a < m; ++a) {
            const std::uint32_t u = arc_u[a];
            const std::uint32_t v = arc_v[a];
            double sum = 0.0;
            for (std::uint32_t b : out_arcs[v]) {
                if (arc_v[b] == u) continue; /* strictly non-backtracking */
                sum += x[b];
            }
            y[a] = sum / rho[v];
        }
    };

    std::vector<double> kernel = init;
    uint32_t matvecs = 0;
    if (options.t > 0.0 && options.alpha > 0.0) {
        const double z = options.t * options.alpha;
        const double decay = std::exp(-options.t);
        std::vector<double> coeff(q + 1u, 0.0);
        for (uint32_t k = 0; k <= q; ++k) {
            const double ik = nbof_bessel_i(k, z);
            if (std::isnan(ik)) {
                out.reason = nbof_reason("nonfinite-bessel-coefficient");
                return out;
            }
            /* exp(-t(I - alpha P)) = e^-t exp(t alpha P)
             * = e^-t [ I_0(z) I + 2 sum_{k>=1} I_k(z) T_k(P) ]. */
            const double c = decay * ((k == 0u) ? ik : 2.0 * ik);
            if (!std::isfinite(c)) {
                out.reason = nbof_reason("nonfinite-bessel-coefficient");
                return out;
            }
            coeff[k] = c;
        }
        for (std::size_t a = 0; a < m; ++a) kernel[a] = coeff[0] * init[a];
        std::vector<double> prev = init;
        std::vector<double> cur(m, 0.0);
        apply_p(prev, cur);
        ++matvecs;
        for (std::size_t a = 0; a < m; ++a) kernel[a] += coeff[1] * cur[a];
        std::vector<double> tmp(m, 0.0);
        for (uint32_t k = 2u; k <= q; ++k) {
            apply_p(cur, tmp);
            ++matvecs;
            for (std::size_t a = 0; a < m; ++a) {
                tmp[a] = 2.0 * tmp[a] - prev[a];
                kernel[a] += coeff[k] * tmp[a];
            }
            prev.swap(cur);
            cur.swap(tmp);
        }
    }

    out.arc_score = std::move(kernel);
    out.node_score.assign(num_nodes, 0.0);
    for (std::size_t a = 0; a < m; ++a) {
        const double v = out.arc_score[a];
        if (!std::isfinite(v)) {
            out.reason = nbof_reason("nonfinite-kernel");
            return out;
        }
        if (v < -1e-9) {
            out.reason = nbof_reason("heat-kernel-negative");
            return out;
        }
        out.node_score[arc_v[a]] += (v > 0.0 ? v : 0.0);
    }
    double mass = 0.0;
    for (double s : out.node_score) {
        if (!std::isfinite(s)) {
            out.reason = nbof_reason("nonfinite-node-score");
            return out;
        }
        mass += s;
    }
    out.mass = mass;
    out.order = rank_descending(out.node_score);
    out.degree_used = (options.t > 0.0 && options.alpha > 0.0) ? q : 0u;
    out.matvecs = matvecs;
    out.ok = true;
    out.reason = "OK";
    return out;
}

std::vector<double> nb_of_control_churn(
    const std::vector<std::pair<std::size_t, std::size_t>>& edges,
    std::size_t num_nodes,
    const std::vector<std::size_t>& seed_nodes) {
    std::vector<double> score(num_nodes, 0.0);
    if (num_nodes == 0u) return score;
    std::vector<double> out_deg(num_nodes, 0.0);
    for (const auto& e : edges) {
        if (e.first < num_nodes && e.second < num_nodes && e.first != e.second) {
            out_deg[e.first] += 1.0;
        }
    }
    std::vector<std::size_t> seeds;
    for (std::size_t s : seed_nodes) {
        if (s < num_nodes) seeds.push_back(s);
    }
    std::sort(seeds.begin(), seeds.end());
    seeds.erase(std::unique(seeds.begin(), seeds.end()), seeds.end());
    if (seeds.empty()) return score;
    const double share = 1.0 / static_cast<double>(seeds.size());
    for (std::size_t s : seeds) score[s] += share;
    for (const auto& e : edges) {
        if (e.first < num_nodes && e.second < num_nodes && e.first != e.second) {
            score[e.second] += share * 0.25 / (1.0 + out_deg[e.first]);
        }
    }
    return score;
}

NbofSubordination nb_of_subordinate_to_exact(const NbofResult& ranking,
                                             const ExactCokerDelta& exact) {
    NbofSubordination out;
    if (!exact.present) {
        out.ok = false;
        out.reason = "NODATA:exact-coker-missing";
        return out;
    }
    if (exact.dim_h1 < 0) {
        out.ok = false;
        out.reason = "NODATA:invalid-exact-coker";
        return out;
    }
    out.exact_dim_h1 = exact.dim_h1;
    if (exact.dim_h1 > 0) {
        out.ok = true;
        out.refused = true;
        out.reason = "REFUSE:sheaf-h1";
        /* Heuristic advisory order is never attached to a refusal decision. */
        (void)ranking;
        return out;
    }
    out.ok = true;
    out.refused = false;
    out.reason = "OK:exact-h1-zero";
    if (ranking.ok) out.advisory_order = ranking.order;
    return out;
}

} // namespace cyber::frontier
