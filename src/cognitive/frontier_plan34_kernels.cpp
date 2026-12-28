/* Plan 34 physics-grounded CPU kernels: Q4 TT-MPS EinSort, PSL advisory,
 * K3 Kron-Schur RG compactor.  Classical deterministic CPU arithmetic only;
 * no quantum state, hardware, or speedup is claimed. */

#include "cyber/frontier_plan34_kernels.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <string>
#include <utility>
#include <vector>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_PLAN34_X86 1
#endif

namespace cyber::frontier {
namespace {

std::string nodata(const char* reason) { return std::string("NODATA:") + reason; }

/* ------------------------------------------------------------------------- */
/* Runtime AVX2 dispatch counters (REQ-34-07).  Never a compile-time #ifdef:  */
/* the kernels are always compiled on x86_64 with target("avx2,fma") and the  */
/* CPUID check selects at runtime (CW_34_09).                                  */
/* ------------------------------------------------------------------------- */
std::atomic<std::uint64_t> g_tt_mps_avx2_calls{0};
std::atomic<std::uint64_t> g_tt_mps_scalar_calls{0};
std::atomic<std::uint64_t> g_mv_avx2_calls{0};
std::atomic<std::uint64_t> g_mv_scalar_calls{0};

template <typename T>
void append_le(std::string& out, T value) {
  for (std::size_t i = 0; i < sizeof(T); ++i) {
    out.push_back(static_cast<char>(
        (static_cast<unsigned long long>(value) >> (8 * i)) & 0xffu));
  }
}

/* ------------------------------------------------------------------------- */
/* TT-MPS helpers                                                            */
/* ------------------------------------------------------------------------- */
bool tt_order_valid(const std::vector<uint32_t>& order, std::size_t n,
                    bool& unstated, bool& invalid) {
  unstated = order.empty();
  invalid = false;
  if (unstated) return false;
  if (order.size() != n) {
    invalid = true;
    return false;
  }
  std::vector<uint8_t> seen(n, 0);
  for (uint32_t v : order) {
    if (v >= n || seen[v] != 0) {
      invalid = true;
      return false;
    }
    seen[v] = 1;
  }
  return true;
}

/* TT bond contraction for one (dense index, physical index) block:
 *   out[r] = sum_a cur_row[a] * t_base[a * phys_rr + r]
 * The scalar oracle accumulates over a in increasing order for every r. */
void tt_bond_block_scalar(const double* cur_row, const double* t_base,
                          uint32_t rank, uint32_t rank_right,
                          uint32_t phys_rr, double* out) {
  for (uint32_t r = 0; r < rank_right; ++r) {
    double acc = 0.0;
    for (uint32_t a = 0; a < rank; ++a) {
      acc += cur_row[a] * t_base[static_cast<std::size_t>(a) * phys_rr + r];
    }
    out[r] = acc;
  }
}

#if defined(CYBER_PLAN34_X86) && (defined(__GNUC__) || defined(__clang__))
/* AVX2 twin: vectorizes over the right bond index r.  The accumulation over
 * the left bond a is still strictly increasing per lane, and mul/add are
 * separate intrinsics (no FMA contraction), so every lane reproduces the
 * scalar accumulation exactly: bit-identical by construction. */
__attribute__((noinline, noipa, target("avx2,fma")))
void tt_bond_block_avx2(const double* cur_row, const double* t_base,
                        uint32_t rank, uint32_t rank_right,
                        uint32_t phys_rr, double* out) {
  uint32_t r = 0;
  for (; r + 4u <= rank_right; r += 4u) {
    __m256d acc = _mm256_setzero_pd();
    for (uint32_t a = 0; a < rank; ++a) {
      const __m256d c = _mm256_set1_pd(cur_row[a]);
      const __m256d tv =
          _mm256_loadu_pd(t_base + static_cast<std::size_t>(a) * phys_rr + r);
      acc = _mm256_add_pd(acc, _mm256_mul_pd(c, tv));
    }
    _mm256_storeu_pd(out + r, acc);
  }
  for (; r < rank_right; ++r) {
    double acc = 0.0;
    for (uint32_t a = 0; a < rank; ++a) {
      acc += cur_row[a] * t_base[static_cast<std::size_t>(a) * phys_rr + r];
    }
    out[r] = acc;
  }
}
#endif

/* ------------------------------------------------------------------------- */
/* PSL dense symmetric Laplacian eigensolver (cyclic Jacobi, deterministic)  */
/* ------------------------------------------------------------------------- */
bool jacobi_eigenvalues(std::vector<double> a, uint32_t n,
                        std::vector<double>& eig) {
  eig.clear();
  if (n == 0u) return false;
  if (a.size() != static_cast<std::size_t>(n) * n) return false;
  for (double v : a) {
    if (!std::isfinite(v)) return false;
  }
  const uint32_t max_sweeps = 80u;
  for (uint32_t sweep = 0; sweep < max_sweeps; ++sweep) {
    double off = 0.0;
    for (uint32_t p = 0; p < n; ++p) {
      for (uint32_t q = p + 1; q < n; ++q) {
        const double apq = a[static_cast<std::size_t>(p) * n + q];
        off += apq * apq;
      }
    }
    if (off <= 1e-26) break;
    for (uint32_t p = 0; p < n; ++p) {
      for (uint32_t q = p + 1; q < n; ++q) {
        const std::size_t ip = static_cast<std::size_t>(p) * n;
        const std::size_t iq = static_cast<std::size_t>(q) * n;
        const double apq = a[ip + q];
        if (std::abs(apq) <= 1e-18) continue;
        const double app = a[ip + p];
        const double aqq = a[iq + q];
        const double tau = (aqq - app) / (2.0 * apq);
        double t = 0.0;
        if (tau >= 0.0) {
          t = 1.0 / (tau + std::sqrt(1.0 + tau * tau));
        } else {
          t = -1.0 / (-tau + std::sqrt(1.0 + tau * tau));
        }
        const double c = 1.0 / std::sqrt(1.0 + t * t);
        const double s = t * c;
        for (uint32_t k = 0; k < n; ++k) {
          if (k == p || k == q) continue;
          const double akp = a[static_cast<std::size_t>(k) * n + p];
          const double akq = a[static_cast<std::size_t>(k) * n + q];
          const double np = c * akp - s * akq;
          const double nq = s * akp + c * akq;
          a[static_cast<std::size_t>(k) * n + p] = np;
          a[static_cast<std::size_t>(p) * n + k] = np;
          a[static_cast<std::size_t>(k) * n + q] = nq;
          a[static_cast<std::size_t>(q) * n + k] = nq;
        }
        const double new_pp = c * c * app - 2.0 * s * c * apq + s * s * aqq;
        const double new_qq = s * s * app + 2.0 * s * c * apq + c * c * aqq;
        a[ip + p] = new_pp;
        a[iq + q] = new_qq;
        a[ip + q] = 0.0;
        a[iq + p] = 0.0;
      }
    }
  }
  eig.resize(n);
  for (uint32_t i = 0; i < n; ++i) {
    eig[i] = a[static_cast<std::size_t>(i) * n + i];
    if (!std::isfinite(eig[i])) return false;
  }
  std::sort(eig.begin(), eig.end());
  return true;
}

bool psl_edges_valid(const std::vector<PslEdge>& edges, uint32_t n) {
  for (const PslEdge& e : edges) {
    if (e.u >= n || e.v >= n) return false;
    if (!std::isfinite(e.weight) || e.weight < 0.0) return false;
    if (!std::isfinite(e.rho_u) || !std::isfinite(e.rho_v)) return false;
  }
  return true;
}

std::vector<double> build_psl_laplacian(uint32_t n,
                                        const std::vector<PslEdge>& edges,
                                        double threshold) {
  std::vector<double> L(static_cast<std::size_t>(n) * n, 0.0);
  if (n == 0u) return L;
  for (const PslEdge& e : edges) {
    if (e.weight < threshold) continue;
    const std::size_t iu = static_cast<std::size_t>(e.u) * n + e.u;
    const std::size_t iv = static_cast<std::size_t>(e.v) * n + e.v;
    if (e.u == e.v) continue;
    const double w = e.weight;
    const double ru = e.rho_u;
    const double rv = e.rho_v;
    L[iu] += w * ru * ru;
    L[iv] += w * rv * rv;
    const std::size_t iuv = static_cast<std::size_t>(e.u) * n + e.v;
    const std::size_t ivu = static_cast<std::size_t>(e.v) * n + e.u;
    L[iuv] -= w * ru * rv;
    L[ivu] -= w * ru * rv;
  }
  return L;
}

} // namespace

bool tt_mps_avx2_available() noexcept {
#if defined(CYBER_PLAN34_X86) && (defined(__GNUC__) || defined(__clang__))
  return __builtin_cpu_supports("avx2") != 0 &&
         __builtin_cpu_supports("fma") != 0;
#else
  return false;
#endif
}

std::uint64_t tt_mps_avx2_calls() noexcept {
  return g_tt_mps_avx2_calls.load(std::memory_order_relaxed);
}

std::uint64_t tt_mps_scalar_calls() noexcept {
  return g_tt_mps_scalar_calls.load(std::memory_order_relaxed);
}

void tt_mps_reset_dispatch_counters() noexcept {
  g_tt_mps_avx2_calls.store(0, std::memory_order_relaxed);
  g_tt_mps_scalar_calls.store(0, std::memory_order_relaxed);
}

bool mv_avx2_available() noexcept {
#if defined(CYBER_PLAN34_X86) && (defined(__GNUC__) || defined(__clang__))
  return __builtin_cpu_supports("avx2") != 0 &&
         __builtin_cpu_supports("fma") != 0;
#else
  return false;
#endif
}

std::uint64_t mv_avx2_calls() noexcept {
  return g_mv_avx2_calls.load(std::memory_order_relaxed);
}

std::uint64_t mv_scalar_calls() noexcept {
  return g_mv_scalar_calls.load(std::memory_order_relaxed);
}

void mv_reset_dispatch_counters() noexcept {
  g_mv_avx2_calls.store(0, std::memory_order_relaxed);
  g_mv_scalar_calls.store(0, std::memory_order_relaxed);
}

/* ========================================================================== */
/* Q4: TT-MPS with explicit EinSort ordering                                   */
/* ========================================================================== */
TtMpsResult tt_mps_einsort_contract(const TtMpsModel& model, bool use_avx2) {
  TtMpsResult out;
  const std::size_t n = model.sites.size();
  if (n == 0u) {
    out.reason = nodata("empty-model");
    return out;
  }
  bool unstated = false;
  bool invalid = false;
  if (!tt_order_valid(model.einsort_order, n, unstated, invalid)) {
    if (unstated) {
      out.reason = nodata("ordering-unstated"); /* CW_34_13 */
    } else {
      out.reason = nodata("ordering-invalid");
    }
    return out;
  }
  out.num_sites = static_cast<uint32_t>(n);

  uint32_t rank_max = 1;
  for (std::size_t i = 0; i < n; ++i) {
    const TtMpsTensor& t = model.sites[i];
    if (t.rank_left == 0u || t.rank_right == 0u || t.physical == 0u) {
      out.reason = nodata("invalid-tensor-shape");
      return out;
    }
    if (t.rank_left > kTtMpsMaxRank || t.rank_right > kTtMpsMaxRank) {
      out.reason = nodata("rank-exceeds-32");
      return out;
    }
    rank_max = std::max({rank_max, t.rank_left, t.rank_right});
    const std::uint64_t need =
        static_cast<std::uint64_t>(t.rank_left) * t.physical * t.rank_right;
    if (need != t.data.size()) {
      out.reason = nodata("data-size-mismatch");
      return out;
    }
    for (double v : t.data) {
      if (!std::isfinite(v)) {
        out.reason = nodata("nonfinite-tensor");
        return out;
      }
    }
    if (i == 0u && t.rank_left != 1u) {
      out.reason = nodata("bond-mismatch");
      return out;
    }
    if (i + 1u < n && t.rank_right != model.sites[i + 1u].rank_left) {
      out.reason = nodata("bond-mismatch");
      return out;
    }
    if (i + 1u == n && t.rank_right != 1u) {
      out.reason = nodata("bond-mismatch");
      return out;
    }
  }
  out.rank_max = rank_max;

  std::uint64_t total_dim = 1u;
  std::vector<std::uint64_t> phys(n);
  for (std::size_t i = 0; i < n; ++i) {
    phys[i] = model.sites[i].physical;
    if (total_dim > (1u << 22) / phys[i]) {
      out.reason = nodata("dim-overflow");
      return out;
    }
    total_dim *= phys[i];
  }

  /* Standard TT contraction in logical site order (site 0 most significant). */
  std::vector<double> cur(static_cast<std::size_t>(phys[0]) *
                              model.sites[0].rank_right,
                          0.0);
  const TtMpsTensor& first = model.sites[0];
  for (uint32_t p = 0; p < first.physical; ++p) {
    for (uint32_t r = 0; r < first.rank_right; ++r) {
      cur[static_cast<std::size_t>(p) * first.rank_right + r] =
          first.data[(static_cast<std::size_t>(p) * first.rank_right) + r];
    }
  }
  std::uint64_t cur_dim = phys[0];
  uint32_t cur_rank = first.rank_right;
  const bool avx2_path = use_avx2 && tt_mps_avx2_available();
  if (avx2_path) {
    g_tt_mps_avx2_calls.fetch_add(1, std::memory_order_relaxed);
  } else {
    g_tt_mps_scalar_calls.fetch_add(1, std::memory_order_relaxed);
  }
  for (std::size_t i = 1; i < n; ++i) {
    const TtMpsTensor& t = model.sites[i];
    std::vector<double> next(static_cast<std::size_t>(cur_dim * t.physical) *
                                 t.rank_right,
                             0.0);
    const uint32_t phys_rr = t.physical * t.rank_right;
    for (std::uint64_t idx = 0; idx < cur_dim; ++idx) {
      const double* cur_row =
          cur.data() + static_cast<std::size_t>(idx) * cur_rank;
      for (uint32_t p = 0; p < t.physical; ++p) {
        double* out_ptr =
            next.data() +
            (static_cast<std::size_t>(idx) * t.physical + p) * t.rank_right;
        const double* t_base =
            t.data.data() + static_cast<std::size_t>(p) * t.rank_right;
        if (avx2_path) {
#if defined(CYBER_PLAN34_X86) && (defined(__GNUC__) || defined(__clang__))
          tt_bond_block_avx2(cur_row, t_base, cur_rank, t.rank_right, phys_rr,
                             out_ptr);
#else
          tt_bond_block_scalar(cur_row, t_base, cur_rank, t.rank_right,
                               phys_rr, out_ptr);
#endif
        } else {
          tt_bond_block_scalar(cur_row, t_base, cur_rank, t.rank_right, phys_rr,
                               out_ptr);
        }
      }
    }
    cur_dim *= phys[i];
    cur_rank = t.rank_right;
    cur.swap(next);
  }
  if (cur_rank != 1u || cur.size() != static_cast<std::size_t>(cur_dim)) {
    out.reason = nodata("contraction-shape-error");
    return out;
  }

  /* Permute digits into explicit einsort_order layout. */
  std::vector<std::uint64_t> base_stride(n, 1);
  std::uint64_t stride = 1;
  for (std::size_t i = n; i-- > 0;) {
    base_stride[i] = stride;
    stride *= phys[i];
  }
  std::vector<std::uint64_t> out_stride(n, 1);
  stride = 1;
  for (std::size_t p = n; p-- > 0;) {
    out_stride[p] = stride;
    stride *= phys[model.einsort_order[p]];
  }
  std::vector<double> dense(static_cast<std::size_t>(cur_dim), 0.0);
  std::vector<uint32_t> digits(n, 0);
  for (std::uint64_t base_idx = 0; base_idx < cur_dim; ++base_idx) {
    std::uint64_t rem = base_idx;
    for (std::size_t i = 0; i < n; ++i) {
      digits[i] = static_cast<uint32_t>(rem / base_stride[i]);
      rem %= base_stride[i];
    }
    std::uint64_t out_idx = 0;
    for (std::size_t p = 0; p < n; ++p) {
      out_idx += static_cast<std::uint64_t>(digits[model.einsort_order[p]]) *
                 out_stride[p];
    }
    dense[static_cast<std::size_t>(out_idx)] = cur[static_cast<std::size_t>(base_idx)];
  }
  out.dense = std::move(dense);
  out.ok = true;
  out.reason = "OK";

  std::string order_bytes;
  append_le(order_bytes, static_cast<std::uint64_t>(n));
  for (uint32_t v : model.einsort_order) append_le(order_bytes, v);
  for (std::size_t i = 0; i < n; ++i) append_le(order_bytes, phys[i]);
  out.order_receipt_sha256 = cyber::core::sha256_hex(order_bytes);
  return out;
}

/* ========================================================================== */
/* PSL: Persistent Sheaf Laplacian advisory filtration                         */
/* ========================================================================== */
PslResult psl_advisory_score(uint32_t num_nodes,
                             const std::vector<PslEdge>& pre_edges,
                             const std::vector<PslEdge>& post_edges,
                             const std::vector<double>& thresholds) {
  PslResult out;
  out.num_nodes = num_nodes;
  if (num_nodes == 0u) {
    out.reason = nodata("empty-graph");
    return out;
  }
  if (thresholds.empty()) {
    out.reason = nodata("no-thresholds");
    return out;
  }
  for (double t : thresholds) {
    if (!std::isfinite(t)) {
      out.reason = nodata("nonfinite-threshold");
      return out;
    }
  }
  if (!psl_edges_valid(pre_edges, num_nodes) ||
      !psl_edges_valid(post_edges, num_nodes)) {
    out.reason = nodata("invalid-edge");
    return out;
  }

  double risk = 0.0;
  for (double t : thresholds) {
    std::vector<double> eig_pre;
    std::vector<double> eig_post;
    const std::vector<double> lap_pre =
        build_psl_laplacian(num_nodes, pre_edges, t);
    const std::vector<double> lap_post =
        build_psl_laplacian(num_nodes, post_edges, t);
    if (!jacobi_eigenvalues(lap_pre, num_nodes, eig_pre) ||
        !jacobi_eigenvalues(lap_post, num_nodes, eig_post)) {
      out.reason = nodata("psl-eigensolver-failed");
      return out;
    }
    auto gap_of = [](const std::vector<double>& eig) {
      if (eig.size() < 2u) return 0.0;
      double g = eig[1];
      if (g < 0.0 && g > -1e-8) g = 0.0;
      return g;
    };
    const double gap_pre = gap_of(eig_pre);
    const double gap_post = gap_of(eig_post);
    out.gaps_pre.push_back(gap_pre);
    out.gaps_post.push_back(gap_post);
    if (!std::isfinite(gap_pre) || !std::isfinite(gap_post) ||
        gap_pre < -1e-6 || gap_post < -1e-6) {
      out.reason = nodata("psl-negative-gap");
      return out;
    }
    double r = 0.0;
    if (gap_pre > 1e-9) {
      r = (gap_pre - gap_post) / gap_pre;
    } else if (gap_post > gap_pre + 1e-9) {
      r = 0.0; /* gap increased: no downward risk */
    }
    r = std::clamp(r, 0.0, 1.0);
    risk = std::max(risk, r);
  }
  out.advisory_risk = risk;
  out.ok = true;
  out.reason = "OK";
  out.advisory_label = "ADVISORY_ONLY";
  return out;
}

PslGateResult psl_subordinate_to_exact(const PslResult& psl,
                                       const Plan34ExactH1& exact) {
  PslGateResult out;
  if (!exact.present) {
    out.reason = "NODATA:exact-h1-missing";
    return out;
  }
  if (exact.dim_h1 < 0) {
    out.reason = "NODATA:invalid-exact-h1";
    return out;
  }
  out.exact_dim_h1 = exact.dim_h1;
  out.advisory_risk = psl.advisory_risk;
  if (exact.dim_h1 > 0) {
    out.ok = true;
    out.refused = true;
    out.reason = "REFUSE:sheaf-h1"; /* CW_34_14: advisory cannot override */
    return out;
  }
  if (!psl.ok) {
    out.ok = false;
    out.reason = "NODATA:psl-unavailable";
    return out;
  }
  out.ok = true;
  out.refused = false;
  out.reason = "OK:exact-h1-zero";
  return out;
}

/* ========================================================================== */
/* K3: exact Kron-Schur complement                                            */
/* ========================================================================== */
KronSchurResult kron_schur_complement(const std::vector<double>& matrix,
                                      uint32_t n,
                                      uint32_t boundary_n) {
  KronSchurResult out;
  out.boundary_n = boundary_n;
  if (n == 0u || boundary_n > n ||
      matrix.size() != static_cast<std::size_t>(n) * n) {
    out.reason = nodata("invalid-shape");
    return out;
  }
  double max_abs = 0.0;
  for (double v : matrix) {
    if (!std::isfinite(v)) {
      out.reason = nodata("nonfinite-matrix");
      return out;
    }
    max_abs = std::max(max_abs, std::abs(v));
  }
  const uint32_t b = boundary_n;
  const uint32_t k = n - boundary_n;
  out.interior_n = k;
  if (k == 0u) {
    out.schur.assign(static_cast<std::size_t>(b) * b, 0.0);
    for (uint32_t i = 0; i < b; ++i) {
      for (uint32_t j = 0; j < b; ++j) {
        out.schur[static_cast<std::size_t>(i) * b + j] =
            matrix[static_cast<std::size_t>(i) * n + j];
      }
    }
    out.ok = true;
    out.reason = "OK";
    return out;
  }
  if (b == 0u) {
    out.schur.clear();
    out.ok = true;
    out.reason = "OK";
    return out;
  }

  /* Invert A_II with Gauss-Jordan and partial pivoting in long double. */
  std::vector<long double> aug(static_cast<std::size_t>(k) * 2u * k, 0.0L);
  for (uint32_t i = 0; i < k; ++i) {
    for (uint32_t j = 0; j < k; ++j) {
      aug[static_cast<std::size_t>(i) * 2u * k + j] =
          static_cast<long double>(
              matrix[static_cast<std::size_t>(b + i) * n + (b + j)]);
    }
    aug[static_cast<std::size_t>(i) * 2u * k + k + i] = 1.0L;
  }
  const long double eps =
      1e-12L * std::max(1.0L, static_cast<long double>(max_abs));
  for (uint32_t col = 0; col < k; ++col) {
    uint32_t pivot = col;
    long double best = std::abs(aug[static_cast<std::size_t>(col) * 2u * k + col]);
    for (uint32_t r = col + 1; r < k; ++r) {
      const long double v =
          std::abs(aug[static_cast<std::size_t>(r) * 2u * k + col]);
      if (v > best) {
        best = v;
        pivot = r;
      }
    }
    if (!(best > eps) || !std::isfinite(static_cast<double>(best))) {
      out.reason = nodata("uninvertible-interior");
      return out;
    }
    if (pivot != col) {
      for (uint32_t c = 0; c < 2u * k; ++c) {
        std::swap(aug[static_cast<std::size_t>(col) * 2u * k + c],
                  aug[static_cast<std::size_t>(pivot) * 2u * k + c]);
      }
    }
    const long double diag =
        aug[static_cast<std::size_t>(col) * 2u * k + col];
    for (uint32_t c = 0; c < 2u * k; ++c) {
      aug[static_cast<std::size_t>(col) * 2u * k + c] /= diag;
    }
    for (uint32_t r = 0; r < k; ++r) {
      if (r == col) continue;
      const long double factor =
          aug[static_cast<std::size_t>(r) * 2u * k + col];
      if (factor == 0.0L) continue;
      for (uint32_t c = 0; c < 2u * k; ++c) {
        aug[static_cast<std::size_t>(r) * 2u * k + c] -=
            factor * aug[static_cast<std::size_t>(col) * 2u * k + c];
      }
    }
    ++out.pivots_used;
  }

  /* M = A_BI * A_II^-1  (b x k). */
  std::vector<long double> m1(static_cast<std::size_t>(b) * k, 0.0L);
  for (uint32_t i = 0; i < b; ++i) {
    for (uint32_t j = 0; j < k; ++j) {
      long double acc = 0.0L;
      for (uint32_t l = 0; l < k; ++l) {
        const long double abi = static_cast<long double>(
            matrix[static_cast<std::size_t>(i) * n + (b + l)]);
        const long double inv =
            aug[static_cast<std::size_t>(l) * 2u * k + k + j];
        acc += abi * inv;
      }
      m1[static_cast<std::size_t>(i) * k + j] = acc;
    }
  }

  /* S = A_BB - M * A_IB. */
  out.schur.assign(static_cast<std::size_t>(b) * b, 0.0);
  for (uint32_t i = 0; i < b; ++i) {
    for (uint32_t j = 0; j < b; ++j) {
      long double acc = static_cast<long double>(
          matrix[static_cast<std::size_t>(i) * n + j]);
      for (uint32_t l = 0; l < k; ++l) {
        const long double aib = static_cast<long double>(
            matrix[static_cast<std::size_t>(b + l) * n + j]);
        acc -= m1[static_cast<std::size_t>(i) * k + l] * aib;
      }
      const double val = static_cast<double>(acc);
      if (!std::isfinite(val)) {
        out.reason = nodata("nonfinite-schur");
        return out;
      }
      out.schur[static_cast<std::size_t>(i) * b + j] = val;
    }
  }
  out.ok = true;
  out.reason = "OK";
  return out;
}

/* ========================================================================== */
/* MV: exact Mayer-Vietoris seam bookkeeping                                   */
/* ========================================================================== */
namespace {

struct MvKey {
  uint32_t u{0};
  uint32_t v{0};
  std::int64_t rho_u{1};
  std::int64_t rho_v{1};
};

bool operator<(const MvKey& a, const MvKey& b) {
  if (a.u != b.u) return a.u < b.u;
  if (a.v != b.v) return a.v < b.v;
  if (a.rho_u != b.rho_u) return a.rho_u < b.rho_u;
  return a.rho_v < b.rho_v;
}

bool operator==(const MvKey& a, const MvKey& b) {
  return a.u == b.u && a.v == b.v && a.rho_u == b.rho_u && a.rho_v == b.rho_v;
}

MvKey mv_key(const MvEdge& e) { return MvKey{e.u, e.v, e.rho_u, e.rho_v}; }

MvEdge mv_edge(const MvKey& k) { return MvEdge{k.u, k.v, k.rho_u, k.rho_v}; }

std::map<MvKey, uint32_t> mv_multiset(const std::vector<MvEdge>& edges) {
  std::map<MvKey, uint32_t> counts;
  for (const MvEdge& e : edges) ++counts[mv_key(e)];
  return counts;
}

std::vector<MvEdge> mv_from_counts(const std::map<MvKey, uint32_t>& counts) {
  std::vector<MvEdge> out;
  for (const auto& [key, count] : counts) {
    for (uint32_t i = 0; i < count; ++i) out.push_back(mv_edge(key));
  }
  return out;
}

std::vector<MvEdge> mv_intersection(const std::vector<MvEdge>& a,
                                    const std::vector<MvEdge>& b) {
  const std::map<MvKey, uint32_t> ca = mv_multiset(a);
  const std::map<MvKey, uint32_t> cb = mv_multiset(b);
  std::map<MvKey, uint32_t> out;
  for (const auto& [key, na] : ca) {
    const auto it = cb.find(key);
    if (it == cb.end()) continue;
    out[key] = std::min(na, it->second);
  }
  return mv_from_counts(out);
}

std::vector<MvEdge> mv_union_edges(const std::vector<MvEdge>& a,
                                   const std::vector<MvEdge>& b) {
  std::map<MvKey, uint32_t> ca = mv_multiset(a);
  const std::map<MvKey, uint32_t> cb = mv_multiset(b);
  for (const auto& [key, nb] : cb) {
    uint32_t& na = ca[key];
    na = std::max(na, nb);
  }
  return mv_from_counts(ca);
}

/* Multiset difference base -= remove; false when remove is not a submultiset. */
bool mv_subtract(std::map<MvKey, uint32_t>& base,
                 const std::vector<MvEdge>& remove) {
  for (const MvEdge& e : remove) {
    const auto it = base.find(mv_key(e));
    if (it == base.end() || it->second == 0u) return false;
    if (--it->second == 0u) base.erase(it);
  }
  return true;
}

enum class MvRankStatus { Ok, Overflow };

/* Fraction-free Bareiss elimination over Z (== rank over Q).  Entries stay
 * integral by the Bareiss identity; exact division by the previous pivot is
 * checked and a non-exact step is treated as overflow (never silently wrong).
 * __int128 intermediates with per-operation overflow detection. */
MvRankStatus bareiss_rank(std::vector<__int128>& a, uint32_t rows,
                          uint32_t cols, uint32_t& rank) {
  rank = 0;
  __int128 prev = 1;
  const std::size_t stride = cols;
  for (uint32_t col = 0; col < cols && rank < rows; ++col) {
    uint32_t pivot = rank;
    while (pivot < rows && a[static_cast<std::size_t>(pivot) * stride + col] == 0) {
      ++pivot;
    }
    if (pivot == rows) continue;
    if (pivot != rank) {
      for (uint32_t j = 0; j < cols; ++j) {
        std::swap(a[static_cast<std::size_t>(pivot) * stride + j],
                  a[static_cast<std::size_t>(rank) * stride + j]);
      }
    }
    const __int128 pv = a[static_cast<std::size_t>(rank) * stride + col];
    for (uint32_t i = rank + 1; i < rows; ++i) {
      for (uint32_t j = col + 1; j < cols; ++j) {
        __int128 t1 = 0;
        __int128 t2 = 0;
        __int128 num = 0;
        if (__builtin_mul_overflow(a[static_cast<std::size_t>(i) * stride + j],
                                   pv, &t1)) {
          return MvRankStatus::Overflow;
        }
        if (__builtin_mul_overflow(a[static_cast<std::size_t>(i) * stride + col],
                                   a[static_cast<std::size_t>(rank) * stride + j],
                                   &t2)) {
          return MvRankStatus::Overflow;
        }
        if (__builtin_sub_overflow(t1, t2, &num)) return MvRankStatus::Overflow;
        if (prev != 1 && prev != -1) {
          if (num % prev != 0) return MvRankStatus::Overflow;
          num /= prev;
        } else if (prev == -1) {
          num = -num;
        }
        a[static_cast<std::size_t>(i) * stride + j] = num;
      }
      a[static_cast<std::size_t>(i) * stride + col] = 0;
    }
    prev = pv;
    ++rank;
  }
  return MvRankStatus::Ok;
}

/* 4 MiB of __int128 entries: a hard, documented working-set cap. */
constexpr std::uint64_t kMvMaxMatrixEntries = 1u << 22;

#if defined(CYBER_PLAN34_X86) && (defined(__GNUC__) || defined(__clang__))
__attribute__((noinline, noipa, target("avx2,fma")))
void mv_apply_avx2_impl(const MvEdge* edges, uint32_t count, const double* x,
                       double* y) {
  uint32_t e = 0;
  for (; e + 4u <= count; e += 4u) {
    const __m256d ru = _mm256_set_pd(
        static_cast<double>(edges[e + 3].rho_u),
        static_cast<double>(edges[e + 2].rho_u),
        static_cast<double>(edges[e + 1].rho_u),
        static_cast<double>(edges[e].rho_u));
    const __m256d rv = _mm256_set_pd(
        static_cast<double>(edges[e + 3].rho_v),
        static_cast<double>(edges[e + 2].rho_v),
        static_cast<double>(edges[e + 1].rho_v),
        static_cast<double>(edges[e].rho_v));
    const __m256d xu =
        _mm256_set_pd(x[edges[e + 3].u], x[edges[e + 2].u], x[edges[e + 1].u],
                      x[edges[e].u]);
    const __m256d xv =
        _mm256_set_pd(x[edges[e + 3].v], x[edges[e + 2].v], x[edges[e + 1].v],
                      x[edges[e].v]);
    _mm256_storeu_pd(
        y + e, _mm256_sub_pd(_mm256_mul_pd(ru, xu), _mm256_mul_pd(rv, xv)));
  }
  for (; e < count; ++e) {
    y[e] = static_cast<double>(edges[e].rho_u) * x[edges[e].u] -
           static_cast<double>(edges[e].rho_v) * x[edges[e].v];
  }
}
#endif

void mv_apply_scalar_impl(const MvEdge* edges, uint32_t count, const double* x,
                          double* y) {
  for (uint32_t e = 0; e < count; ++e) {
    y[e] = static_cast<double>(edges[e].rho_u) * x[edges[e].u] -
           static_cast<double>(edges[e].rho_v) * x[edges[e].v];
  }
}

uint32_t uf_find(std::vector<uint32_t>& parent, uint32_t v) {
  while (parent[v] != v) {
    parent[v] = parent[parent[v]];
    v = parent[v];
  }
  return v;
}

/* Dense Cholesky (lower) of a symmetric positive-definite matrix, in place. */
bool cholesky_factor(std::vector<double>& a, uint32_t n) {
  for (uint32_t i = 0; i < n; ++i) {
    for (uint32_t j = 0; j <= i; ++j) {
      double sum = a[static_cast<std::size_t>(i) * n + j];
      for (uint32_t k = 0; k < j; ++k) {
        sum -= a[static_cast<std::size_t>(i) * n + k] *
               a[static_cast<std::size_t>(j) * n + k];
      }
      if (i == j) {
        if (!(sum > 0.0) || !std::isfinite(sum)) return false;
        a[static_cast<std::size_t>(i) * n + i] = std::sqrt(sum);
      } else {
        const double d = a[static_cast<std::size_t>(j) * n + j];
        if (!(d > 0.0)) return false;
        a[static_cast<std::size_t>(i) * n + j] = sum / d;
      }
    }
  }
  return true;
}

bool cholesky_solve(const std::vector<double>& l, uint32_t n,
                    const std::vector<double>& b, std::vector<double>& x) {
  std::vector<double> y(n, 0.0);
  for (uint32_t i = 0; i < n; ++i) {
    double sum = b[i];
    for (uint32_t k = 0; k < i; ++k) {
      sum -= l[static_cast<std::size_t>(i) * n + k] * y[k];
    }
    const double d = l[static_cast<std::size_t>(i) * n + i];
    if (!(std::abs(d) > 0.0)) return false;
    y[i] = sum / d;
  }
  x.assign(n, 0.0);
  for (uint32_t i = n; i-- > 0;) {
    double sum = y[i];
    for (uint32_t k = i + 1; k < n; ++k) {
      sum -= l[static_cast<std::size_t>(k) * n + i] * x[k];
    }
    const double d = l[static_cast<std::size_t>(i) * n + i];
    if (!(std::abs(d) > 0.0)) return false;
    x[i] = sum / d;
    if (!std::isfinite(x[i])) return false;
  }
  return true;
}

} // namespace

namespace {

/* Assemble the MV audit from already-computed exact pieces. */
MvSplitReport mv_split_from_parts(const MvCohomology& part_a,
                                  const MvCohomology& part_b,
                                  const MvCohomology& intersection,
                                  const MvCohomology& unioned,
                                  uint32_t seam_edges) {
  MvSplitReport out;
  out.part_a = part_a;
  out.part_b = part_b;
  out.intersection = intersection;
  out.unioned = unioned;
  out.seam_edges = seam_edges;
  if (!part_a.ok || !part_b.ok || !intersection.ok || !unioned.ok) {
    out.reason = !part_a.ok      ? part_a.reason
                 : !part_b.ok    ? part_b.reason
                 : !intersection.ok ? intersection.reason
                                 : unioned.reason;
    return out;
  }
  out.connecting_rank =
      static_cast<std::int64_t>(intersection.dim_h0) -
      static_cast<std::int64_t>(part_a.dim_h0) -
      static_cast<std::int64_t>(part_b.dim_h0) +
      static_cast<std::int64_t>(unioned.dim_h0);
  out.predicted_h1 = static_cast<std::int64_t>(part_a.dim_h1) +
                     static_cast<std::int64_t>(part_b.dim_h1) -
                     static_cast<std::int64_t>(intersection.dim_h1) +
                     out.connecting_rank;
  out.exact_h1 = static_cast<std::int64_t>(unioned.dim_h1);
  out.drift = out.predicted_h1 - out.exact_h1;
  if (out.drift != 0) {
    out.reason = nodata("seam-drift");
    return out;
  }
  out.ok = true;
  out.reason = "OK:mv-exact";
  return out;
}

} // namespace

MvCohomology mv_exact_cohomology(const MvComplex& complex) {
  MvCohomology out;
  out.num_vertices = complex.num_vertices;
  out.num_edges = static_cast<uint32_t>(complex.edges.size());
  for (const MvEdge& e : complex.edges) {
    if (e.u >= complex.num_vertices || e.v >= complex.num_vertices) {
      out.reason = nodata("invalid-edge");
      return out;
    }
  }
  const std::uint64_t rows = complex.edges.size();
  const std::uint64_t cols = complex.num_vertices;
  if (rows != 0 && cols > std::numeric_limits<std::uint64_t>::max() / rows) {
    out.reason = nodata("dimension-overflow");
    return out;
  }
  if (rows * cols > kMvMaxMatrixEntries) {
    out.reason = nodata("exceeds-budget");
    return out;
  }
  std::vector<__int128> matrix(static_cast<std::size_t>(rows * cols), 0);
  for (std::uint64_t e = 0; e < rows; ++e) {
    const MvEdge& edge = complex.edges[static_cast<std::size_t>(e)];
    matrix[static_cast<std::size_t>(e) * cols + edge.u] +=
        static_cast<__int128>(edge.rho_u);
    matrix[static_cast<std::size_t>(e) * cols + edge.v] -=
        static_cast<__int128>(edge.rho_v);
  }
  uint32_t rank = 0;
  if (bareiss_rank(matrix, static_cast<uint32_t>(rows),
                   static_cast<uint32_t>(cols), rank) != MvRankStatus::Ok) {
    out.reason = nodata("rank-overflow");
    return out;
  }
  out.rank_delta0 = rank;
  out.dim_h0 = complex.num_vertices - rank;
  out.dim_h1 = out.num_edges - rank;
  out.euler_h0_minus_h1 =
      static_cast<std::int64_t>(out.dim_h0) -
      static_cast<std::int64_t>(out.dim_h1);
  out.euler_verified =
      out.euler_h0_minus_h1 == static_cast<std::int64_t>(complex.num_vertices) -
                                   static_cast<std::int64_t>(out.num_edges);
  if (!out.euler_verified) {
    out.reason = nodata("euler-mismatch");
    return out;
  }
  std::string bytes;
  append_le(bytes, static_cast<std::uint64_t>(out.num_vertices));
  append_le(bytes, static_cast<std::uint64_t>(out.num_edges));
  append_le(bytes, static_cast<std::uint64_t>(out.rank_delta0));
  append_le(bytes, static_cast<std::uint64_t>(out.dim_h0));
  append_le(bytes, static_cast<std::uint64_t>(out.dim_h1));
  for (const MvEdge& e : complex.edges) {
    append_le(bytes, static_cast<std::uint64_t>(e.u));
    append_le(bytes, static_cast<std::uint64_t>(e.v));
    append_le(bytes, static_cast<std::uint64_t>(e.rho_u));
    append_le(bytes, static_cast<std::uint64_t>(e.rho_v));
  }
  out.cert_sha256 = cyber::core::sha256_hex(bytes);
  out.ok = true;
  out.reason = "OK";
  return out;
}

MvSplitReport mv_split_report(const MvComplex& a, const MvComplex& b) {
  if (a.num_vertices != b.num_vertices) {
    MvSplitReport out;
    out.reason = nodata("vertex-count-mismatch");
    return out;
  }
  const std::vector<MvEdge> inter = mv_intersection(a.edges, b.edges);
  const std::vector<MvEdge> uni = mv_union_edges(a.edges, b.edges);
  return mv_split_from_parts(
      mv_exact_cohomology(a), mv_exact_cohomology(b),
      mv_exact_cohomology(MvComplex{a.num_vertices, inter}),
      mv_exact_cohomology(MvComplex{a.num_vertices, uni}),
      static_cast<uint32_t>(inter.size()));
}

MvGoodCoverPrediction mv_predict_good_cover_from_parts(
    const MvCohomology& part_a, const MvCohomology& part_b,
    const MvCohomology& intersection) {
  MvGoodCoverPrediction out;
  if (!part_a.ok || !part_b.ok || !intersection.ok) {
    out.reason = !part_a.ok ? part_a.reason
                            : (!part_b.ok ? part_b.reason : intersection.reason);
    return out;
  }
  out.h1_a = static_cast<std::int64_t>(part_a.dim_h1);
  out.h1_b = static_cast<std::int64_t>(part_b.dim_h1);
  out.h1_intersection = static_cast<std::int64_t>(intersection.dim_h1);
  out.good_cover = part_a.dim_h0 == 1u && part_b.dim_h0 == 1u &&
                   intersection.dim_h0 == 1u;
  if (!out.good_cover) {
    out.reason = nodata("not-a-good-cover");
    return out;
  }
  /* Connecting map H1(X) -> H0(I) vanishes for a good cover, so
   * h1(X) = h1(A) + h1(B) - h1(I) without ever ranking X. */
  out.predicted_h1 = out.h1_a + out.h1_b - out.h1_intersection;
  out.ok = true;
  out.reason = "OK:good-cover";
  return out;
}

MvGoodCoverPrediction mv_predict_good_cover(const MvComplex& a,
                                            const MvComplex& b) {
  if (a.num_vertices != b.num_vertices) {
    MvGoodCoverPrediction out;
    out.reason = nodata("vertex-count-mismatch");
    return out;
  }
  return mv_predict_good_cover_from_parts(
      mv_exact_cohomology(a), mv_exact_cohomology(b),
      mv_exact_cohomology(
          MvComplex{a.num_vertices, mv_intersection(a.edges, b.edges)}));
}

MvSeamReport mv_incremental_seam(const MvComplex& base,
                                 const std::vector<MvEdge>& add,
                                 const std::vector<MvEdge>& remove) {
  MvSeamReport out;
  out.added_edges = static_cast<uint32_t>(add.size());
  out.removed_edges = static_cast<uint32_t>(remove.size());
  out.before = mv_exact_cohomology(base);
  if (!out.before.ok) {
    out.reason = out.before.reason;
    return out;
  }
  std::map<MvKey, uint32_t> base_counts = mv_multiset(base.edges);
  if (!mv_subtract(base_counts, remove)) {
    out.reason = nodata("remove-not-present");
    return out;
  }
  const std::vector<MvEdge> base_after = mv_from_counts(base_counts);
  const std::vector<MvEdge> after_edges = mv_union_edges(base_after, add);
  const MvComplex after_complex{base.num_vertices, after_edges};
  out.after = mv_exact_cohomology(after_complex);
  if (!out.after.ok) {
    out.reason = out.after.reason;
    return out;
  }
  /* Reuse already-computed ranks: base_after == base when nothing is removed,
   * and the union rank is exactly out.after. */
  const std::vector<MvEdge> seam = mv_intersection(base_after, add);
  const MvCohomology part_a = remove.empty()
                                  ? out.before
                                  : mv_exact_cohomology(
                                        MvComplex{base.num_vertices, base_after});
  out.split = mv_split_from_parts(
      part_a, mv_exact_cohomology(MvComplex{base.num_vertices, add}),
      mv_exact_cohomology(MvComplex{base.num_vertices, seam}), out.after,
      static_cast<uint32_t>(seam.size()));
  out.drift = out.split.drift;
  /* Revert: X - add + remove must be the original multiset exactly. */
  std::map<MvKey, uint32_t> back = mv_multiset(after_edges);
  bool ok_revert = mv_subtract(back, add);
  if (ok_revert) {
    for (const MvEdge& e : remove) ++back[mv_key(e)];
    out.round_trip_exact = back == mv_multiset(base.edges);
  }
  if (!out.split.ok) {
    out.reason = out.split.reason;
    return out;
  }
  if (out.drift != 0) {
    out.reason = nodata("seam-drift");
    return out;
  }
  if (!out.round_trip_exact) {
    out.reason = nodata("round-trip-mismatch");
    return out;
  }
  out.ok = true;
  out.reason = "OK:seam-exact";
  return out;
}

MvIdentityBaseline mv_identity_baseline(const MvComplex& complex) {
  MvIdentityBaseline out;
  const MvCohomology coh = mv_exact_cohomology(complex);
  if (!coh.ok) {
    out.reason = coh.reason;
    return out;
  }
  std::vector<uint32_t> parent(complex.num_vertices);
  for (uint32_t i = 0; i < complex.num_vertices; ++i) parent[i] = i;
  for (const MvEdge& e : complex.edges) {
    const uint32_t ru = uf_find(parent, e.u);
    const uint32_t rv = uf_find(parent, e.v);
    if (ru != rv) parent[ru] = rv;
  }
  uint32_t components = 0;
  for (uint32_t i = 0; i < complex.num_vertices; ++i) {
    if (uf_find(parent, i) == i) ++components;
  }
  const std::int64_t constant_h1 =
      static_cast<std::int64_t>(complex.edges.size()) -
      static_cast<std::int64_t>(complex.num_vertices) +
      static_cast<std::int64_t>(components);
  if (constant_h1 < 0) {
    out.reason = nodata("euler-mismatch");
    return out;
  }
  out.constant_sheaf_h1 = static_cast<uint32_t>(constant_h1);
  out.sheaf_h1 = coh.dim_h1;
  out.matches_identity = out.sheaf_h1 == out.constant_sheaf_h1;
  out.ok = true;
  out.reason = out.matches_identity ? "OK:identity-baseline"
                                    : "OK:twisted-transport";
  return out;
}

MvApplyResult mv_delta0_apply(const MvComplex& complex,
                              const std::vector<double>& x, bool use_avx2) {
  MvApplyResult out;
  if (x.size() != complex.num_vertices) {
    out.reason = nodata("vector-size-mismatch");
    return out;
  }
  for (double v : x) {
    if (!std::isfinite(v)) {
      out.reason = nodata("nonfinite-vector");
      return out;
    }
  }
  for (const MvEdge& e : complex.edges) {
    if (e.u >= complex.num_vertices || e.v >= complex.num_vertices) {
      out.reason = nodata("invalid-edge");
      return out;
    }
  }
  const uint32_t count = static_cast<uint32_t>(complex.edges.size());
  out.y.assign(count, 0.0);
  const bool avx2 = use_avx2 && mv_avx2_available();
  if (avx2) {
    g_mv_avx2_calls.fetch_add(1, std::memory_order_relaxed);
#if defined(CYBER_PLAN34_X86) && (defined(__GNUC__) || defined(__clang__))
    mv_apply_avx2_impl(complex.edges.data(), count, x.data(), out.y.data());
#else
    mv_apply_scalar_impl(complex.edges.data(), count, x.data(), out.y.data());
#endif
  } else {
    g_mv_scalar_calls.fetch_add(1, std::memory_order_relaxed);
    mv_apply_scalar_impl(complex.edges.data(), count, x.data(), out.y.data());
  }
  out.used_avx2 = avx2;
  out.ok = true;
  out.reason = "OK";
  return out;
}

/* ========================================================================== */
/* M1: unified exact-H1 + MV + SO(8) Wilson + advisory PSL / Sheaf-ADMM        */
/* ========================================================================== */
namespace {

/* The graph Laplacian is the MV-coboundary normal operator:
 *   L = sum_e w_e (rho_u e_u - rho_v e_v)(...)^T. */
bool build_sheaf_laplacian(uint32_t n, const std::vector<PslEdge>& edges,
                           std::vector<double>& lap) {
  lap.assign(static_cast<std::size_t>(n) * n, 0.0);
  for (const PslEdge& e : edges) {
    if (e.u >= n || e.v >= n) return false;
    if (!std::isfinite(e.weight) || e.weight < 0.0) return false;
    if (!std::isfinite(e.rho_u) || !std::isfinite(e.rho_v)) return false;
    if (e.u == e.v) continue;
    const std::size_t iu = static_cast<std::size_t>(e.u) * n + e.u;
    const std::size_t iv = static_cast<std::size_t>(e.v) * n + e.v;
    const std::size_t iuv = static_cast<std::size_t>(e.u) * n + e.v;
    const std::size_t ivu = static_cast<std::size_t>(e.v) * n + e.u;
    lap[iu] += e.weight * e.rho_u * e.rho_u;
    lap[iv] += e.weight * e.rho_v * e.rho_v;
    lap[iuv] -= e.weight * e.rho_u * e.rho_v;
    lap[ivu] -= e.weight * e.rho_u * e.rho_v;
  }
  return true;
}

} // namespace

AdmmConsensusResult admm_consensus_advisory(
    uint32_t num_nodes, const std::vector<PslEdge>& edges,
    const std::vector<double>& observed, double lambda, double rho,
    uint32_t iterations) {
  AdmmConsensusResult out;
  if (num_nodes == 0) {
    out.reason = nodata("invalid-graph");
    return out;
  }
  if (observed.size() != num_nodes) {
    out.reason = nodata("observed-size-mismatch");
    return out;
  }
  if (!std::isfinite(lambda) || lambda < 0.0 || !std::isfinite(rho) ||
      rho <= 0.0 || iterations == 0 || iterations > 1000000u) {
    out.reason = nodata("invalid-parameter");
    return out;
  }
  for (double v : observed) {
    if (!std::isfinite(v)) {
      out.reason = nodata("nonfinite-observed");
      return out;
    }
  }
  std::vector<double> lap;
  if (!build_sheaf_laplacian(num_nodes, edges, lap)) {
    out.reason = nodata("invalid-graph");
    return out;
  }
  std::vector<double> m = lap;
  for (uint32_t i = 0; i < num_nodes; ++i) {
    m[static_cast<std::size_t>(i) * num_nodes + i] += rho;
  }
  if (!cholesky_factor(m, num_nodes)) {
    out.reason = nodata("factorization-failed");
    return out;
  }
  std::vector<double> x = observed;
  std::vector<double> z = observed;
  std::vector<double> u(num_nodes, 0.0);
  std::vector<double> z_old = z;
  std::vector<double> rhs(num_nodes, 0.0);
  const double denom = lambda + rho;
  for (uint32_t it = 0; it < iterations; ++it) {
    for (uint32_t i = 0; i < num_nodes; ++i) {
      rhs[i] = rho * (z[i] - u[i]);
    }
    if (!cholesky_solve(m, num_nodes, rhs, x)) {
      out.reason = nodata("nonfinite-iterate");
      return out;
    }
    z_old = z;
    for (uint32_t i = 0; i < num_nodes; ++i) {
      z[i] = (rho * (x[i] + u[i]) + lambda * observed[i]) / denom;
      u[i] += x[i] - z[i];
      if (!std::isfinite(x[i]) || !std::isfinite(z[i]) ||
          !std::isfinite(u[i])) {
        out.reason = nodata("nonfinite-iterate");
        return out;
      }
    }
  }
  double objective = 0.0;
  for (uint32_t i = 0; i < num_nodes; ++i) {
    double lx = 0.0;
    for (uint32_t j = 0; j < num_nodes; ++j) {
      lx += lap[static_cast<std::size_t>(i) * num_nodes + j] * x[j];
    }
    objective += 0.5 * x[i] * lx + 0.5 * lambda * (x[i] - observed[i]) *
                                      (x[i] - observed[i]);
  }
  double primal = 0.0;
  double dual = 0.0;
  for (uint32_t i = 0; i < num_nodes; ++i) {
    primal += (x[i] - z[i]) * (x[i] - z[i]);
    dual += (z[i] - z_old[i]) * (z[i] - z_old[i]);
  }
  out.objective = objective;
  out.primal_residual = std::sqrt(primal);
  out.dual_residual = rho * std::sqrt(dual);
  out.iterations = iterations;
  out.x = std::move(x);
  out.ok = true;
  out.reason = "OK";
  return out;
}

M1Report m1_unified_report(const M1Options& options) {
  M1Report out;
  std::string mv_status = "skip";
  std::string wilson_status = "skip";
  std::string psl_status = "skip";
  std::string admm_status = "skip";
  bool mv_ok = true;
  bool wilson_ok = true;
  bool psl_ok = true;
  bool admm_ok = true;

  auto finalize = [&]() {
    out.mv_ok = mv_ok;
    out.wilson_ok = wilson_ok;
    out.psl_ok = psl_ok;
    out.admm_ok = admm_ok;
    out.advisory_complete = mv_ok && wilson_ok && psl_ok && admm_ok;
    out.component_status = "mv=" + mv_status + ";wilson=" + wilson_status +
                           ";psl=" + psl_status + ";admm=" + admm_status;
  };

  auto run_components = [&]() {
    if (options.run_mv &&
        (options.mv_base.num_vertices > 0 || !options.mv_add.empty() ||
         !options.mv_remove.empty())) {
      const MvSeamReport seam = mv_incremental_seam(
          options.mv_base, options.mv_add, options.mv_remove);
      mv_ok = seam.ok;
      out.mv_drift = seam.drift;
      out.mv_round_trip_exact = seam.round_trip_exact;
      mv_status = seam.ok ? "OK:seam-exact" : seam.reason;
    }
    if (options.run_wilson && !options.wilson_cycle.empty()) {
      const WilsonAction wa = wilson_action_avx2(options.wilson_cycle);
      wilson_ok = wa.ok;
      out.wilson_s_w = wa.s_w;
      out.wilson_used_avx2 = wa.used_avx2;
      wilson_status = wa.ok ? (wa.used_avx2 ? "OK:avx2" : "OK:scalar-fallback")
                            : wa.reason;
    }
    if (options.run_psl && !options.psl_thresholds.empty()) {
      const PslResult ps = psl_advisory_score(
          options.mv_base.num_vertices, options.psl_pre, options.psl_post,
          options.psl_thresholds);
      psl_ok = ps.ok;
      out.psl_advisory_risk = ps.advisory_risk;
      psl_status = ps.ok ? "OK:advisory" : ps.reason;
    }
    if (options.run_admm && !options.admm_observed.empty()) {
      const AdmmConsensusResult ad = admm_consensus_advisory(
          options.mv_base.num_vertices, options.psl_pre, options.admm_observed,
          options.admm_lambda, options.admm_rho, options.admm_iterations);
      admm_ok = ad.ok;
      out.admm_objective = ad.objective;
      out.admm_primal_residual = ad.primal_residual;
      out.admm_dual_residual = ad.dual_residual;
      out.admm_iterations_used = ad.iterations;
      admm_status = ad.ok ? "OK:advisory" : ad.reason;
    }
  };

  if (!options.exact_h1.present) {
    run_components();
    finalize();
    out.decision = "NODATA:exact-h1-missing";
    return out;
  }
  if (options.exact_h1.dim_h1 < 0) {
    run_components();
    finalize();
    out.decision = "NODATA:invalid-exact-h1";
    return out;
  }
  out.exact_dim_h1 = options.exact_h1.dim_h1;
  run_components();
  finalize();
  if (options.exact_h1.dim_h1 > 0) {
    /* CW_34_14: the exact obstruction refuses no matter what every advisory
     * component says. */
    out.ok = true;
    out.refused = true;
    out.decision = "REFUSE:sheaf-h1";
    return out;
  }
  if (!mv_ok) {
    out.decision = mv_status.rfind("NODATA:", 0) == 0 ? mv_status
                                                      : "NODATA:mv-unknown";
    return out;
  }
  if (out.mv_drift != 0) {
    out.decision = "NODATA:mv-seam-drift";
    return out;
  }
  out.ok = true;
  out.refused = false;
  out.decision = "OK:exact-h1-zero";
  return out;
}

} // namespace cyber::frontier
