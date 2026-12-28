/* Wave 4 Lane 4A: DM-VNE (Q1, arXiv:2602.02117) Hermitian Gram-dual
 * density-matrix belief state kernel. Classical complex linear algebra only:
 * no quantum state and no quantum speedup claimed.
 * Runtime CPUID dispatch (ADR-0004): zero compile-time #if defined(__AVX2__). */

#include "cyber/frontier_dm_vne.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <limits>
#include <utility>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_DMVNE_X86_64 1
#endif

namespace cyber::frontier {
namespace {

std::atomic<std::uint64_t> g_avx2_calls{0};
std::atomic<std::uint64_t> g_scalar_calls{0};

constexpr double kEigZeroTol = 1e-15;
constexpr double kKernelTol = 1e-10;
constexpr double kDisjointMassTol = 1e-8;
constexpr int kJacobiMaxSweeps = 120;

void complex_dot_scalar(const double* ar, const double* ai,
                        const double* br, const double* bi,
                        std::uint32_t d,
                        double& out_re, double& out_im) noexcept {
  double rr = 0.0;
  double ii = 0.0;
  for (std::uint32_t k = 0; k < d; ++k) {
    /* <a | b> = sum_k conj(a_k) * b_k */
    rr += ar[k] * br[k] + ai[k] * bi[k];
    ii += ar[k] * bi[k] - ai[k] * br[k];
  }
  out_re = rr;
  out_im = ii;
}

double vec_norm_sq_scalar(const double* vr, const double* vi,
                          std::uint32_t d) noexcept {
  double acc = 0.0;
  for (std::uint32_t k = 0; k < d; ++k) {
    acc += vr[k] * vr[k] + vi[k] * vi[k];
  }
  return acc;
}

#if defined(CYBER_DMVNE_X86_64)
__attribute__((noinline, target("avx2,fma")))
void complex_dot_avx2(const double* ar, const double* ai,
                      const double* br, const double* bi,
                      std::uint32_t d,
                      double& out_re, double& out_im) noexcept {
  __m256d vre = _mm256_setzero_pd();
  __m256d vim = _mm256_setzero_pd();
  std::uint32_t k = 0;
  for (; k + 4u <= d; k += 4u) {
    const __m256d rar = _mm256_loadu_pd(ar + k);
    const __m256d rai = _mm256_loadu_pd(ai + k);
    const __m256d rbr = _mm256_loadu_pd(br + k);
    const __m256d rbi = _mm256_loadu_pd(bi + k);
    vre = _mm256_fmadd_pd(rar, rbr, vre);
    vre = _mm256_fmadd_pd(rai, rbi, vre);
    vim = _mm256_fmadd_pd(rar, rbi, vim);
    vim = _mm256_fnmadd_pd(rai, rbr, vim);
  }
  alignas(32) double lr[4];
  alignas(32) double li[4];
  _mm256_store_pd(lr, vre);
  _mm256_store_pd(li, vim);
  double rr = (lr[0] + lr[1]) + (lr[2] + lr[3]);
  double ii = (li[0] + li[1]) + (li[2] + li[3]);
  for (; k < d; ++k) {
    rr += ar[k] * br[k] + ai[k] * bi[k];
    ii += ar[k] * bi[k] - ai[k] * br[k];
  }
  out_re = rr;
  out_im = ii;
}

__attribute__((noinline, target("avx2,fma")))
double vec_norm_sq_avx2(const double* vr, const double* vi,
                        std::uint32_t d) noexcept {
  __m256d vacc = _mm256_setzero_pd();
  std::uint32_t k = 0;
  for (; k + 4u <= d; k += 4u) {
    const __m256d rr = _mm256_loadu_pd(vr + k);
    const __m256d ri = _mm256_loadu_pd(vi + k);
    vacc = _mm256_fmadd_pd(rr, rr, vacc);
    vacc = _mm256_fmadd_pd(ri, ri, vacc);
  }
  alignas(32) double lanes[4];
  _mm256_store_pd(lanes, vacc);
  double acc = (lanes[0] + lanes[1]) + (lanes[2] + lanes[3]);
  for (; k < d; ++k) {
    acc += vr[k] * vr[k] + vi[k] * vi[k];
  }
  return acc;
}
#endif

inline void complex_dot_dispatch(const double* ar, const double* ai,
                                 const double* br, const double* bi,
                                 std::uint32_t d, bool use_avx2,
                                 double& out_re, double& out_im) noexcept {
#if defined(CYBER_DMVNE_X86_64)
  if (use_avx2) {
    g_avx2_calls.fetch_add(1u, std::memory_order_relaxed);
    complex_dot_avx2(ar, ai, br, bi, d, out_re, out_im);
    return;
  }
#else
  (void)use_avx2;
#endif
  g_scalar_calls.fetch_add(1u, std::memory_order_relaxed);
  complex_dot_scalar(ar, ai, br, bi, d, out_re, out_im);
}

inline double vec_norm_sq_dispatch(const double* vr, const double* vi,
                                   std::uint32_t d, bool use_avx2) noexcept {
#if defined(CYBER_DMVNE_X86_64)
  if (use_avx2) {
    g_avx2_calls.fetch_add(1u, std::memory_order_relaxed);
    return vec_norm_sq_avx2(vr, vi, d);
  }
#else
  (void)use_avx2;
#endif
  g_scalar_calls.fetch_add(1u, std::memory_order_relaxed);
  return vec_norm_sq_scalar(vr, vi, d);
}

struct NormalizedState {
  std::uint32_t m{0};
  std::uint32_t d{0};
  std::vector<double> psi_re;
  std::vector<double> psi_im;
  std::vector<double> weights; /* normalized to sum 1 */
  std::vector<double> phases;
  bool ok{false};
  std::string reason;
};

NormalizedState prepare_state(const DensityBeliefState& state,
                              const DmVneOptions& options,
                              bool use_avx2) {
  NormalizedState out;
  if (state.rank == 0u || state.dim == 0u) {
    out.reason = "NODATA:empty-state";
    return out;
  }
  if (state.rank > kDmVneMaxRank) {
    out.reason = "NODATA:rank-exceeds-32";
    return out;
  }
  if (state.dim > kDmVneMaxDim) {
    out.reason = "NODATA:dim-exceeds-256";
    return out;
  }
  const std::size_t elems =
      static_cast<std::size_t>(state.rank) * static_cast<std::size_t>(state.dim);
  if (state.psi_re.size() != elems || state.psi_im.size() != elems ||
      state.weights.size() != state.rank) {
    out.reason = "NODATA:shape-mismatch";
    return out;
  }
  if (!state.phases.empty() && state.phases.size() != state.rank) {
    out.reason = "NODATA:phase-shape-mismatch";
    return out;
  }

  out.m = state.rank;
  out.d = state.dim;
  out.psi_re = state.psi_re;
  out.psi_im = state.psi_im;
  out.weights = state.weights;
  out.phases = state.phases.empty() ? std::vector<double>(out.m, 0.0) : state.phases;

  double w_sum = 0.0;
  for (std::uint32_t i = 0; i < out.m; ++i) {
    if (!std::isfinite(out.weights[i]) || out.weights[i] < 0.0) {
      out.reason = "NODATA:invalid-weight";
      return out;
    }
    if (!std::isfinite(out.phases[i])) {
      out.reason = "NODATA:non-finite-phase";
      return out;
    }
    w_sum += out.weights[i];
  }
  if (!(w_sum > 0.0) || !std::isfinite(w_sum)) {
    out.reason = "NODATA:zero-weight-sum";
    return out;
  }
  if (options.normalize_weights) {
    const double inv_w = 1.0 / w_sum;
    for (double& w : out.weights) w *= inv_w;
  }

  for (std::uint32_t i = 0; i < out.m; ++i) {
    double* vr = out.psi_re.data() + static_cast<std::size_t>(i) * out.d;
    double* vi = out.psi_im.data() + static_cast<std::size_t>(i) * out.d;
    for (std::uint32_t k = 0; k < out.d; ++k) {
      if (!std::isfinite(vr[k]) || !std::isfinite(vi[k])) {
        out.reason = "NODATA:non-finite-amplitude";
        return out;
      }
    }
    if (options.normalize_vectors) {
      const double n2 = vec_norm_sq_dispatch(vr, vi, out.d, use_avx2);
      if (!(n2 > 0.0) || !std::isfinite(n2)) {
        out.reason = "NODATA:zero-vector";
        return out;
      }
      const double inv_n = 1.0 / std::sqrt(n2);
      for (std::uint32_t k = 0; k < out.d; ++k) {
        vr[k] *= inv_n;
        vi[k] *= inv_n;
      }
    }
  }
  out.ok = true;
  out.reason = "OK";
  return out;
}

/* Cyclic complex Jacobi eigensolver for Hermitian n x n matrix H = (ar, ai).
 * On return, eig[k] are real eigenvalues sorted descending, and column k of
 * (vr, vi) is the corresponding normalized complex eigenvector:
 *   H = V diag(eig) V^dagger. */
bool jacobi_hermitian(std::uint32_t n,
                      std::vector<double> ar,
                      std::vector<double> ai,
                      std::vector<double>& eig,
                      std::vector<double>& vr,
                      std::vector<double>& vi) {
  const std::size_t nn = static_cast<std::size_t>(n) * n;
  vr.assign(nn, 0.0);
  vi.assign(nn, 0.0);
  for (std::uint32_t i = 0; i < n; ++i) {
    vr[static_cast<std::size_t>(i) * n + i] = 1.0;
  }
  /* Symmetrize strictly to guard against tiny builder asymmetries. */
  for (std::uint32_t i = 0; i < n; ++i) {
    ai[static_cast<std::size_t>(i) * n + i] = 0.0;
    for (std::uint32_t j = i + 1u; j < n; ++j) {
      const std::size_t ij = static_cast<std::size_t>(i) * n + j;
      const std::size_t ji = static_cast<std::size_t>(j) * n + i;
      const double r = 0.5 * (ar[ij] + ar[ji]);
      const double m = 0.5 * (ai[ij] - ai[ji]);
      ar[ij] = r;
      ar[ji] = r;
      ai[ij] = m;
      ai[ji] = -m;
    }
  }

  for (int sweep = 0; sweep < kJacobiMaxSweeps; ++sweep) {
    double off_sq = 0.0;
    for (std::uint32_t p = 0; p < n; ++p) {
      for (std::uint32_t q = p + 1u; q < n; ++q) {
        const std::size_t pq = static_cast<std::size_t>(p) * n + q;
        off_sq += ar[pq] * ar[pq] + ai[pq] * ai[pq];
      }
    }
    if (off_sq <= 1e-30) break;

    for (std::uint32_t p = 0; p < n; ++p) {
      for (std::uint32_t q = p + 1u; q < n; ++q) {
        const std::size_t pq = static_cast<std::size_t>(p) * n + q;
        const std::size_t qp = static_cast<std::size_t>(q) * n + p;
        const double hr = ar[pq];
        const double hi = ai[pq];
        const double mag = std::hypot(hr, hi);
        if (mag <= 1e-18) continue;

        /* Phase factor e^{i phi} = h_pq / |h_pq| so conj(e^{i phi}) * h_pq = mag. */
        const double pr = hr / mag;
        const double pi = hi / mag;

        const double app = ar[static_cast<std::size_t>(p) * n + p];
        const double aqq = ar[static_cast<std::size_t>(q) * n + q];
        const double tau = (aqq - app) / (2.0 * mag);
        const double t = (tau >= 0.0)
                             ? 1.0 / (tau + std::hypot(1.0, tau))
                             : -1.0 / (-tau + std::hypot(1.0, tau));
        const double c = 1.0 / std::hypot(1.0, t);
        const double s = t * c;

        /* Unitary 2x2 rotation G acting on (p, q):
         *   G_pp = c,          G_pq = s * e^{i phi}
         *   G_qp = -s * e^{-i phi}, G_qq = c
         * Check: H' = G^dagger H G zeroes (p, q). */
        const double sr = s * pr;
        const double si = s * pi;

        /* Left multiply rows p, q by G^dagger. */
        for (std::uint32_t k = 0; k < n; ++k) {
          if (k == p || k == q) continue;
          const std::size_t kp = static_cast<std::size_t>(k) * n + p;
          const std::size_t kq = static_cast<std::size_t>(k) * n + q;
          const double akpr = ar[kp];
          const double akpi = ai[kp];
          const double akqr = ar[kq];
          const double akqi = ai[kq];
          /* col_p' = c * col_p - s * e^{-i phi} * col_q */
          const double new_pr = c * akpr - (sr * akqr + si * akqi);
          const double new_pi = c * akpi - (sr * akqi - si * akqr);
          /* col_q' = s * e^{i phi} * col_p + c * col_q */
          const double new_qr = (sr * akpr - si * akpi) + c * akqr;
          const double new_qi = (sr * akpi + si * akpr) + c * akqi;
          ar[kp] = new_pr;
          ai[kp] = new_pi;
          ar[kq] = new_qr;
          ai[kq] = new_qi;
          /* Maintain Hermitian mirror rows p, q. */
          const std::size_t pk = static_cast<std::size_t>(p) * n + k;
          const std::size_t qk = static_cast<std::size_t>(q) * n + k;
          ar[pk] = new_pr;
          ai[pk] = -new_pi;
          ar[qk] = new_qr;
          ai[qk] = -new_qi;
        }

        /* Diagonal update: G^dagger [[app, mag*e^{i phi}], [mag*e^{-i phi}, aqq]] G. */
        ar[static_cast<std::size_t>(p) * n + p] = app - t * mag;
        ai[static_cast<std::size_t>(p) * n + p] = 0.0;
        ar[static_cast<std::size_t>(q) * n + q] = aqq + t * mag;
        ai[static_cast<std::size_t>(q) * n + q] = 0.0;
        ar[pq] = 0.0;
        ai[pq] = 0.0;
        ar[qp] = 0.0;
        ai[qp] = 0.0;

        /* Accumulate eigenvectors V <- V G. */
        for (std::uint32_t k = 0; k < n; ++k) {
          const std::size_t kp = static_cast<std::size_t>(k) * n + p;
          const std::size_t kq = static_cast<std::size_t>(k) * n + q;
          const double vkpr = vr[kp];
          const double vkpi = vi[kp];
          const double vkqr = vr[kq];
          const double vkqi = vi[kq];
          vr[kp] = c * vkpr - (sr * vkqr + si * vkqi);
          vi[kp] = c * vkpi - (sr * vkqi - si * vkqr);
          vr[kq] = (sr * vkpr - si * vkpi) + c * vkqr;
          vi[kq] = (sr * vkpi + si * vkpr) + c * vkqi;
        }
      }
    }
  }

  eig.assign(n, 0.0);
  std::vector<std::uint32_t> order(n);
  for (std::uint32_t i = 0; i < n; ++i) {
    eig[i] = ar[static_cast<std::size_t>(i) * n + i];
    if (!std::isfinite(eig[i])) return false;
    order[i] = i;
  }
  std::sort(order.begin(), order.end(), [&eig](std::uint32_t x, std::uint32_t y) {
    return eig[x] > eig[y];
  });
  std::vector<double> eig_sorted(n, 0.0);
  std::vector<double> vr_sorted(nn, 0.0);
  std::vector<double> vi_sorted(nn, 0.0);
  for (std::uint32_t col = 0; col < n; ++col) {
    const std::uint32_t src = order[col];
    eig_sorted[col] = eig[src];
    for (std::uint32_t row = 0; row < n; ++row) {
      vr_sorted[static_cast<std::size_t>(row) * n + col] =
          vr[static_cast<std::size_t>(row) * n + src];
      vi_sorted[static_cast<std::size_t>(row) * n + col] =
          vi[static_cast<std::size_t>(row) * n + src];
    }
  }
  eig.swap(eig_sorted);
  vr.swap(vr_sorted);
  vi.swap(vi_sorted);
  return true;
}

/* Joint orthonormal basis U (r x d, row-major) spanning states a and b via
 * modified Gram-Schmidt with one reorthogonalization pass. */
struct JointSubspace {
  std::uint32_t r{0};
  std::uint32_t d{0};
  std::vector<double> u_re; /* r * d */
  std::vector<double> u_im; /* r * d */
  std::vector<double> rho_re, rho_im; /* r * r */
  std::vector<double> sig_re, sig_im; /* r * r */
  bool ok{false};
  std::string reason;
};

void add_basis_vector(JointSubspace& sub,
                      const double* vr, const double* vi,
                      bool use_avx2) {
  std::vector<double> wr(vr, vr + sub.d);
  std::vector<double> wi(vi, vi + sub.d);
  for (int pass = 0; pass < 2; ++pass) {
    for (std::uint32_t j = 0; j < sub.r; ++j) {
      const double* ur = sub.u_re.data() + static_cast<std::size_t>(j) * sub.d;
      const double* ui = sub.u_im.data() + static_cast<std::size_t>(j) * sub.d;
      double cr = 0.0, ci = 0.0;
      complex_dot_dispatch(ur, ui, wr.data(), wi.data(), sub.d, use_avx2, cr, ci);
      for (std::uint32_t k = 0; k < sub.d; ++k) {
        wr[k] -= cr * ur[k] - ci * ui[k];
        wi[k] -= cr * ui[k] + ci * ur[k];
      }
    }
  }
  const double n2 = vec_norm_sq_dispatch(wr.data(), wi.data(), sub.d, use_avx2);
  if (n2 <= 1e-18) return;
  const double inv_n = 1.0 / std::sqrt(n2);
  for (std::uint32_t k = 0; k < sub.d; ++k) {
    wr[k] *= inv_n;
    wi[k] *= inv_n;
  }
  sub.u_re.insert(sub.u_re.end(), wr.begin(), wr.end());
  sub.u_im.insert(sub.u_im.end(), wi.begin(), wi.end());
  ++sub.r;
}

void project_density(const NormalizedState& st,
                     const JointSubspace& sub,
                     bool use_avx2,
                     std::vector<double>& out_re,
                     std::vector<double>& out_im) {
  const std::uint32_t r = sub.r;
  const std::size_t rr = static_cast<std::size_t>(r) * r;
  out_re.assign(rr, 0.0);
  out_im.assign(rr, 0.0);
  std::vector<double> cr(r, 0.0);
  std::vector<double> ci(r, 0.0);
  for (std::uint32_t s = 0; s < st.m; ++s) {
    const double w = st.weights[s];
    const double* vr = st.psi_re.data() + static_cast<std::size_t>(s) * st.d;
    const double* vi = st.psi_im.data() + static_cast<std::size_t>(s) * st.d;
    for (std::uint32_t i = 0; i < r; ++i) {
      const double* ur = sub.u_re.data() + static_cast<std::size_t>(i) * sub.d;
      const double* ui = sub.u_im.data() + static_cast<std::size_t>(i) * sub.d;
      complex_dot_dispatch(ur, ui, vr, vi, sub.d, use_avx2, cr[i], ci[i]);
    }
    for (std::uint32_t i = 0; i < r; ++i) {
      for (std::uint32_t j = 0; j < r; ++j) {
        /* w * c_i * conj(c_j) */
        const std::size_t idx = static_cast<std::size_t>(i) * r + j;
        out_re[idx] += w * (cr[i] * cr[j] + ci[i] * ci[j]);
        out_im[idx] += w * (ci[i] * cr[j] - cr[i] * ci[j]);
      }
    }
  }
}

JointSubspace build_joint_subspace(const NormalizedState& a,
                                   const NormalizedState& b,
                                   bool use_avx2) {
  JointSubspace sub;
  if (a.d != b.d) {
    sub.reason = "NODATA:dimension-mismatch";
    return sub;
  }
  sub.d = a.d;
  const std::size_t cap = static_cast<std::size_t>(a.m + b.m) * sub.d;
  sub.u_re.reserve(cap);
  sub.u_im.reserve(cap);
  for (std::uint32_t i = 0; i < a.m; ++i) {
    add_basis_vector(sub,
                     a.psi_re.data() + static_cast<std::size_t>(i) * a.d,
                     a.psi_im.data() + static_cast<std::size_t>(i) * a.d,
                     use_avx2);
  }
  for (std::uint32_t i = 0; i < b.m; ++i) {
    add_basis_vector(sub,
                     b.psi_re.data() + static_cast<std::size_t>(i) * b.d,
                     b.psi_im.data() + static_cast<std::size_t>(i) * b.d,
                     use_avx2);
  }
  if (sub.r == 0u) {
    sub.reason = "NODATA:empty-subspace";
    return sub;
  }
  project_density(a, sub, use_avx2, sub.rho_re, sub.rho_im);
  project_density(b, sub, use_avx2, sub.sig_re, sub.sig_im);
  sub.ok = true;
  sub.reason = "OK";
  return sub;
}

void cmat_mul(std::uint32_t n,
              const std::vector<double>& ar, const std::vector<double>& ai,
              const std::vector<double>& br, const std::vector<double>& bi,
              std::vector<double>& cr, std::vector<double>& ci) {
  const std::size_t nn = static_cast<std::size_t>(n) * n;
  cr.assign(nn, 0.0);
  ci.assign(nn, 0.0);
  for (std::uint32_t i = 0; i < n; ++i) {
    for (std::uint32_t k = 0; k < n; ++k) {
      const double a_r = ar[static_cast<std::size_t>(i) * n + k];
      const double a_i = ai[static_cast<std::size_t>(i) * n + k];
      for (std::uint32_t j = 0; j < n; ++j) {
        const std::size_t kj = static_cast<std::size_t>(k) * n + j;
        const std::size_t ij = static_cast<std::size_t>(i) * n + j;
        cr[ij] += a_r * br[kj] - a_i * bi[kj];
        ci[ij] += a_r * bi[kj] + a_i * br[kj];
      }
    }
  }
}

/* <v | M | v> for Hermitian M and column vector v = col of (vr, vi). */
double quad_form_col(std::uint32_t n,
                     const std::vector<double>& mr,
                     const std::vector<double>& mi,
                     const std::vector<double>& vr,
                     const std::vector<double>& vi,
                     std::uint32_t col) noexcept {
  double sum = 0.0;
  for (std::uint32_t i = 0; i < n; ++i) {
    const double vir = vr[static_cast<std::size_t>(i) * n + col];
    const double vii = vi[static_cast<std::size_t>(i) * n + col];
    double mvr = 0.0;
    double mvi = 0.0;
    for (std::uint32_t j = 0; j < n; ++j) {
      const std::size_t ij = static_cast<std::size_t>(i) * n + j;
      const double vjr = vr[static_cast<std::size_t>(j) * n + col];
      const double vji = vi[static_cast<std::size_t>(j) * n + col];
      mvr += mr[ij] * vjr - mi[ij] * vji;
      mvi += mr[ij] * vji + mi[ij] * vjr;
    }
    /* Re(conj(v_i) * (Mv)_i) */
    sum += vir * mvr + vii * mvi;
  }
  return sum;
}

} /* namespace */

bool dm_vne_avx2_available() noexcept {
#if defined(CYBER_DMVNE_X86_64) && (defined(__GNUC__) || defined(__clang__))
  static const bool ok =
      (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
  return ok;
#else
  return false;
#endif
}

std::uint64_t dm_vne_avx2_calls() noexcept {
  return g_avx2_calls.load(std::memory_order_relaxed);
}

std::uint64_t dm_vne_scalar_calls() noexcept {
  return g_scalar_calls.load(std::memory_order_relaxed);
}

void dm_vne_reset_counters() noexcept {
  g_avx2_calls.store(0u, std::memory_order_relaxed);
  g_scalar_calls.store(0u, std::memory_order_relaxed);
}

GramDualMatrix build_gram_dual(const DensityBeliefState& state,
                               const DmVneOptions& options) {
  GramDualMatrix g;
  const bool use_avx2 = options.use_avx2 && dm_vne_avx2_available();
  g.used_avx2 = use_avx2;

  const NormalizedState st = prepare_state(state, options, use_avx2);
  if (!st.ok) {
    g.reason = st.reason;
    return g;
  }

  g.m = st.m;
  const std::size_t mm = static_cast<std::size_t>(st.m) * st.m;
  g.re.assign(mm, 0.0);
  g.im.assign(mm, 0.0);
  std::vector<double> sw(st.m, 0.0);
  for (std::uint32_t i = 0; i < st.m; ++i) sw[i] = std::sqrt(st.weights[i]);

  for (std::uint32_t i = 0; i < st.m; ++i) {
    const double* ir = st.psi_re.data() + static_cast<std::size_t>(i) * st.d;
    const double* ii = st.psi_im.data() + static_cast<std::size_t>(i) * st.d;
    const double n2 = vec_norm_sq_dispatch(ir, ii, st.d, use_avx2);
    const std::size_t diag_idx = static_cast<std::size_t>(i) * st.m + i;
    g.re[diag_idx] = st.weights[i] * n2;
    g.im[diag_idx] = 0.0;
    g.trace += g.re[diag_idx];

    for (std::uint32_t j = i + 1u; j < st.m; ++j) {
      const double* jr = st.psi_re.data() + static_cast<std::size_t>(j) * st.d;
      const double* ji = st.psi_im.data() + static_cast<std::size_t>(j) * st.d;
      double dr = 0.0;
      double di = 0.0;
      complex_dot_dispatch(ir, ii, jr, ji, st.d, use_avx2, dr, di);
      const double scale = sw[i] * sw[j];
      const std::size_t ij = static_cast<std::size_t>(i) * st.m + j;
      const std::size_t ji_idx = static_cast<std::size_t>(j) * st.m + i;
      g.re[ij] = scale * dr;
      g.im[ij] = scale * di;
      g.re[ji_idx] = scale * dr;
      g.im[ji_idx] = -scale * di;
    }
  }
  g.valid = std::isfinite(g.trace);
  g.reason = g.valid ? "OK" : "NODATA:non-finite-trace";
  return g;
}

DmVneEntropyResult von_neumann_entropy(const DensityBeliefState& state,
                                       const DmVneOptions& options) {
  DmVneEntropyResult res;
  const bool use_avx2 = options.use_avx2 && dm_vne_avx2_available();
  res.used_avx2 = use_avx2;

  const NormalizedState st = prepare_state(state, options, use_avx2);
  if (!st.ok) {
    res.reason = st.reason;
    return res;
  }
  double h_shannon = 0.0;
  for (double w : st.weights) {
    if (w > kEigZeroTol) h_shannon -= w * std::log(w);
  }
  res.shannon_entropy = h_shannon;

  const GramDualMatrix g = build_gram_dual(state, options);
  if (!g.valid) {
    res.reason = g.reason;
    return res;
  }
  res.trace = g.trace;
  res.trace_error = std::abs(g.trace - 1.0);

  std::vector<double> eig, vr, vi;
  if (!jacobi_hermitian(g.m, g.re, g.im, eig, vr, vi)) {
    res.reason = "NODATA:jacobi-failed";
    return res;
  }
  double s_vn = 0.0;
  double min_ev = std::numeric_limits<double>::infinity();
  std::uint32_t eff_rank = 0u;
  for (double ev : eig) {
    min_ev = std::min(min_ev, ev);
    if (ev > kEigZeroTol) {
      s_vn -= ev * std::log(ev);
    }
    if (ev > 1e-12) ++eff_rank;
  }
  res.entropy = s_vn;
  res.min_eigenvalue = min_ev;
  res.rank_effective = eff_rank;
  res.ok = std::isfinite(s_vn) && std::isfinite(res.trace_error);
  res.reason = res.ok ? "OK" : "NODATA:non-finite-entropy";
  return res;
}

BuresResult bures_fidelity(const DensityBeliefState& a,
                           const DensityBeliefState& b,
                           const DmVneOptions& options) {
  BuresResult res;
  const bool use_avx2 = options.use_avx2 && dm_vne_avx2_available();
  res.used_avx2 = use_avx2;

  const NormalizedState sa = prepare_state(a, options, use_avx2);
  if (!sa.ok) {
    res.reason = sa.reason;
    return res;
  }
  const NormalizedState sb = prepare_state(b, options, use_avx2);
  if (!sb.ok) {
    res.reason = sb.reason;
    return res;
  }

  const JointSubspace sub = build_joint_subspace(sa, sb, use_avx2);
  if (!sub.ok) {
    res.reason = sub.reason;
    return res;
  }
  res.subspace_dim = sub.r;

  std::vector<double> eig_r, vr, vi;
  if (!jacobi_hermitian(sub.r, sub.rho_re, sub.rho_im, eig_r, vr, vi)) {
    res.reason = "NODATA:jacobi-rho-failed";
    return res;
  }

  /* Form sqrt(rho) = V diag(sqrt(max(0, eig))) V^dagger. */
  const std::uint32_t r = sub.r;
  const std::size_t rr = static_cast<std::size_t>(r) * r;
  std::vector<double> sr_re(rr, 0.0), sr_im(rr, 0.0);
  for (std::uint32_t k = 0; k < r; ++k) {
    const double sq = eig_r[k] > 0.0 ? std::sqrt(eig_r[k]) : 0.0;
    if (sq == 0.0) continue;
    for (std::uint32_t i = 0; i < r; ++i) {
      const double vir = vr[static_cast<std::size_t>(i) * r + k];
      const double vii = vi[static_cast<std::size_t>(i) * r + k];
      for (std::uint32_t j = 0; j < r; ++j) {
        const double vjr = vr[static_cast<std::size_t>(j) * r + k];
        const double vji = vi[static_cast<std::size_t>(j) * r + k];
        const std::size_t ij = static_cast<std::size_t>(i) * r + j;
        sr_re[ij] += sq * (vir * vjr + vii * vji);
        sr_im[ij] += sq * (vii * vjr - vir * vji);
      }
    }
  }

  std::vector<double> tmp_re, tmp_im, m_re, m_im;
  cmat_mul(r, sr_re, sr_im, sub.sig_re, sub.sig_im, tmp_re, tmp_im);
  cmat_mul(r, tmp_re, tmp_im, sr_re, sr_im, m_re, m_im);

  std::vector<double> eig_m, vm_r, vm_i;
  if (!jacobi_hermitian(r, m_re, m_im, eig_m, vm_r, vm_i)) {
    res.reason = "NODATA:jacobi-bures-failed";
    return res;
  }

  double root_f = 0.0;
  for (double ev : eig_m) {
    if (ev > 0.0) root_f += std::sqrt(ev);
  }
  res.fidelity = root_f * root_f;
  res.distance = std::sqrt(std::max(0.0, 2.0 * (1.0 - root_f)));
  res.ok = std::isfinite(res.fidelity) && std::isfinite(res.distance);
  res.reason = res.ok ? "OK" : "NODATA:non-finite-bures";
  return res;
}

double bures_distance(const DensityBeliefState& a,
                      const DensityBeliefState& b,
                      const DmVneOptions& options) {
  const BuresResult r = bures_fidelity(a, b, options);
  return r.ok ? r.distance : std::numeric_limits<double>::quiet_NaN();
}

UmegakiKlResult regularized_umegaki_kl(const DensityBeliefState& rho,
                                       const DensityBeliefState& sigma,
                                       double eps,
                                       const DmVneOptions& options) {
  UmegakiKlResult res;
  res.eps = eps;
  const bool use_avx2 = options.use_avx2 && dm_vne_avx2_available();
  res.used_avx2 = use_avx2;

  if (!std::isfinite(eps) || eps <= 0.0 || eps >= 1.0) {
    res.reason = "NODATA:invalid-eps";
    return res;
  }
  const NormalizedState sa = prepare_state(rho, options, use_avx2);
  if (!sa.ok) {
    res.reason = sa.reason;
    return res;
  }
  const NormalizedState sb = prepare_state(sigma, options, use_avx2);
  if (!sb.ok) {
    res.reason = sb.reason;
    return res;
  }

  const JointSubspace sub = build_joint_subspace(sa, sb, use_avx2);
  if (!sub.ok) {
    res.reason = sub.reason;
    return res;
  }
  res.subspace_dim = sub.r;

  std::vector<double> eig_r, vr, vi;
  std::vector<double> eig_s, vsr, vsi;
  if (!jacobi_hermitian(sub.r, sub.rho_re, sub.rho_im, eig_r, vr, vi) ||
      !jacobi_hermitian(sub.r, sub.sig_re, sub.sig_im, eig_s, vsr, vsi)) {
    res.reason = "NODATA:jacobi-kl-failed";
    return res;
  }

  /* Tr(rho ln rho) */
  double tr_rho_log_rho = 0.0;
  for (double ev : eig_r) {
    if (ev > kEigZeroTol) tr_rho_log_rho += ev * std::log(ev);
  }

  /* Tr(rho ln sigma_eps) and exact kernel-overlap disjointness check. */
  const double floor_term = eps / static_cast<double>(sub.d);
  double tr_rho_log_sig = 0.0;
  double disjoint_mass = 0.0;
  for (std::uint32_t j = 0; j < sub.r; ++j) {
    const double raw_mu = eig_s[j];
    const double p_j = quad_form_col(sub.r, sub.rho_re, sub.rho_im, vsr, vsi, j);
    if (raw_mu <= kKernelTol) {
      disjoint_mass += std::max(0.0, p_j);
    }
    const double mu_reg = (1.0 - eps) * std::max(0.0, raw_mu) + floor_term;
    tr_rho_log_sig += p_j * std::log(mu_reg);
  }

  res.disjoint_mass = disjoint_mass;
  res.support_disjoint = disjoint_mass > kDisjointMassTol;
  res.kl = tr_rho_log_rho - tr_rho_log_sig;
  res.ok = std::isfinite(res.kl);
  res.reason = res.ok ? "OK" : "NODATA:non-finite-kl";
  return res;
}

InterferenceWitnessResult coherent_interference_witness(
    const DensityBeliefState& state,
    const DmVneOptions& options) {
  InterferenceWitnessResult res;
  const bool use_avx2 = options.use_avx2 && dm_vne_avx2_available();
  res.used_avx2 = use_avx2;

  const NormalizedState st = prepare_state(state, options, use_avx2);
  if (!st.ok) {
    res.reason = st.reason;
    return res;
  }

  std::vector<double> sum_re(st.d, 0.0);
  std::vector<double> sum_im(st.d, 0.0);
  double inc_sq = 0.0;
  for (std::uint32_t i = 0; i < st.m; ++i) {
    const double w = st.weights[i];
    const double sw = std::sqrt(w);
    const double cp = std::cos(st.phases[i]);
    const double sp = std::sin(st.phases[i]);
    const double* vr = st.psi_re.data() + static_cast<std::size_t>(i) * st.d;
    const double* vi = st.psi_im.data() + static_cast<std::size_t>(i) * st.d;
    inc_sq += w * vec_norm_sq_dispatch(vr, vi, st.d, use_avx2);
    for (std::uint32_t k = 0; k < st.d; ++k) {
      /* sw * e^{i phi} * (vr + i vi) */
      sum_re[k] += sw * (cp * vr[k] - sp * vi[k]);
      sum_im[k] += sw * (cp * vi[k] + sp * vr[k]);
    }
  }
  const double coh_sq = vec_norm_sq_dispatch(sum_re.data(), sum_im.data(), st.d, use_avx2);
  res.coherent_norm_sq = coh_sq;
  res.incoherent_norm_sq = inc_sq;
  res.delta_int = coh_sq - inc_sq;
  res.ok = std::isfinite(res.delta_int);
  res.reason = res.ok ? "OK" : "NODATA:non-finite-witness";
  return res;
}

} /* namespace cyber::frontier */
