/* Wave 4 Lane 4A (Q3, Plan 37 A8): 8-trajectory packed __m256 AVX2 Discrete,
 * Heated (Nose-Hoover), and Higher-Order (3-body) Simulated Bifurcation.
 * Classical CPU dynamical-system heuristic only; no quantum speedup claimed.
 * Runtime CPUID dispatch (ADR-0004): zero compile-time #if defined(__AVX2__). */

#include "cyber/frontier_sb_qubo.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <limits>
#include <vector>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_SB_X86_64 1
#endif

namespace cyber::frontier {
namespace {

std::atomic<std::uint64_t> g_sb_avx2_calls{0};
std::atomic<std::uint64_t> g_sb_scalar_calls{0};

constexpr std::uint32_t kTraj = kSbNumTrajectories;

std::uint64_t splitmix64(std::uint64_t& state) noexcept {
  std::uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

float rand_uniform(std::uint64_t& state, float lo, float hi) noexcept {
  const double u = static_cast<double>(splitmix64(state) >> 11) * (1.0 / 9007199254740992.0);
  return static_cast<float>(lo + (hi - lo) * u);
}

float compute_auto_c0(const SbProblem& p) noexcept {
  double sum_sq = 0.0;
  const std::uint32_t n = p.n;
  for (std::uint32_t i = 0; i < n; ++i) {
    for (std::uint32_t j = 0; j < n; ++j) {
      if (i == j) continue;
      const double v = static_cast<double>(p.J[static_cast<std::size_t>(i) * n + j]);
      sum_sq += v * v;
    }
  }
  const double denom_count = static_cast<double>(n) * static_cast<double>(n > 1u ? (n - 1u) : 1u);
  double sigma = std::sqrt(sum_sq / denom_count);
  for (const SbHyperEdge3& e : p.hyper3) {
    sigma = std::max(sigma, std::abs(static_cast<double>(e.weight)) * 0.5);
  }
  if (!(sigma > 1e-8) || !std::isfinite(sigma)) return 0.5f;
  const double c0 = 0.5 / (sigma * std::sqrt(static_cast<double>(n)));
  return static_cast<float>(std::clamp(c0, 1e-4, 10.0));
}

bool validate_problem(const SbProblem& p, std::string& reason) {
  if (p.n == 0u) {
    reason = "NODATA:empty-problem";
    return false;
  }
  if (p.n > kSbMaxVars) {
    reason = "NODATA:vars-exceed-512";
    return false;
  }
  const std::size_t nn = static_cast<std::size_t>(p.n) * p.n;
  if (p.J.size() != nn) {
    reason = "NODATA:coupling-shape-mismatch";
    return false;
  }
  if (!p.h.empty() && p.h.size() != p.n) {
    reason = "NODATA:field-shape-mismatch";
    return false;
  }
  for (float v : p.J) {
    if (!std::isfinite(v)) {
      reason = "NODATA:non-finite-coupling";
      return false;
    }
  }
  for (float v : p.h) {
    if (!std::isfinite(v)) {
      reason = "NODATA:non-finite-field";
      return false;
    }
  }
  for (const SbHyperEdge3& e : p.hyper3) {
    if (e.i >= p.n || e.j >= p.n || e.k >= p.n) {
      reason = "NODATA:hyperedge-index-out-of-range";
      return false;
    }
    if (e.i == e.j || e.j == e.k || e.i == e.k) {
      reason = "NODATA:hyperedge-duplicate-index";
      return false;
    }
    if (!std::isfinite(e.weight)) {
      reason = "NODATA:non-finite-hyperedge-weight";
      return false;
    }
  }
  reason = "OK";
  return true;
}

/* SoA buffer: n spins x 8 packed trajectories, 32-byte aligned. */
struct alignas(32) SbWorkBuffers {
  std::uint32_t n{0};
  std::vector<float> x;     /* n * 8 */
  std::vector<float> y;     /* n * 8 */
  std::vector<float> sgn;   /* n * 8 */
  std::vector<float> field; /* n * 8 */
  alignas(32) float gamma[kTraj]{};
};

void sb_run_scalar(const SbProblem& p,
                   const SbConfig& cfg,
                   float c0,
                   SbWorkBuffers& buf) noexcept {
  const std::uint32_t n = p.n;
  const bool heated = (cfg.variant == SbVariant::Heated);
  const bool use_hyper = !p.hyper3.empty();
  const float inv_n = 1.0f / static_cast<float>(n);
  const float a0 = cfg.a0;
  const float dt = cfg.dt;
  const float inv_steps = cfg.steps > 1u ? 1.0f / static_cast<float>(cfg.steps - 1u) : 1.0f;
  const float inv_tau = 1.0f / std::max(cfg.nh_tau, 1e-3f);
  const bool has_h = !p.h.empty();

  for (std::uint32_t step = 0; step < cfg.steps; ++step) {
    const float frac = static_cast<float>(step) * inv_steps;
    const float a_t = a0 * frac;
    const float detune = a0 - a_t;
    const float t_eff = cfg.temp_init + (cfg.temp_final - cfg.temp_init) * frac;

    /* Discretize signs sgn(x_i) in {-1, +1} for all 8 trajectories. */
    for (std::uint32_t i = 0; i < n; ++i) {
      const std::size_t base = static_cast<std::size_t>(i) * kTraj;
      for (std::uint32_t r = 0; r < kTraj; ++r) {
        buf.sgn[base + r] = buf.x[base + r] >= 0.0f ? 1.0f : -1.0f;
      }
    }

    /* Pairwise field + linear bias. */
    for (std::uint32_t i = 0; i < n; ++i) {
      const float* row = p.J.data() + static_cast<std::size_t>(i) * n;
      const float hi = has_h ? p.h[i] : 0.0f;
      const std::size_t ibase = static_cast<std::size_t>(i) * kTraj;
      for (std::uint32_t r = 0; r < kTraj; ++r) buf.field[ibase + r] = hi;
      for (std::uint32_t j = 0; j < n; ++j) {
        const float jij = row[j];
        if (jij == 0.0f) continue;
        const std::size_t jbase = static_cast<std::size_t>(j) * kTraj;
        for (std::uint32_t r = 0; r < kTraj; ++r) {
          buf.field[ibase + r] += jij * buf.sgn[jbase + r];
        }
      }
    }

    /* Higher-order 3-body hyperedge bundle gradient directly (zero aux vars). */
    if (use_hyper) {
      for (const SbHyperEdge3& e : p.hyper3) {
        const float w = e.weight;
        const std::size_t bi = static_cast<std::size_t>(e.i) * kTraj;
        const std::size_t bj = static_cast<std::size_t>(e.j) * kTraj;
        const std::size_t bk = static_cast<std::size_t>(e.k) * kTraj;
        for (std::uint32_t r = 0; r < kTraj; ++r) {
          const float si = buf.sgn[bi + r];
          const float sj = buf.sgn[bj + r];
          const float sk = buf.sgn[bk + r];
          buf.field[bi + r] += w * sj * sk;
          buf.field[bj + r] += w * si * sk;
          buf.field[bk + r] += w * si * sj;
        }
      }
    }

    /* Momentum kick. */
    float kinetic[kTraj]{};
    for (std::uint32_t i = 0; i < n; ++i) {
      const std::size_t base = static_cast<std::size_t>(i) * kTraj;
      for (std::uint32_t r = 0; r < kTraj; ++r) {
        const float yi =
            buf.y[base + r] + (-detune * buf.x[base + r] + c0 * buf.field[base + r]) * dt;
        buf.y[base + r] = yi;
        kinetic[r] += yi * yi;
      }
    }

    /* HbSB Nose-Hoover thermostat: gamma_dot = (1/N sum y^2 - T_eff(t)) / tau. */
    float damp[kTraj];
    if (heated) {
      for (std::uint32_t r = 0; r < kTraj; ++r) {
        const float gdot = (kinetic[r] * inv_n - t_eff) * inv_tau;
        float g = buf.gamma[r] + gdot * dt;
        g = std::clamp(g, -4.0f, 4.0f);
        buf.gamma[r] = g;
        damp[r] = std::exp(-g * dt);
      }
    } else {
      for (std::uint32_t r = 0; r < kTraj; ++r) damp[r] = 1.0f;
    }

    /* Position drift + inelastic wall at |x_i| = 1. */
    for (std::uint32_t i = 0; i < n; ++i) {
      const std::size_t base = static_cast<std::size_t>(i) * kTraj;
      for (std::uint32_t r = 0; r < kTraj; ++r) {
        float yi = buf.y[base + r] * damp[r];
        float xi = buf.x[base + r] + a0 * yi * dt;
        if (xi > 1.0f) {
          xi = 1.0f;
          yi = 0.0f;
        } else if (xi < -1.0f) {
          xi = -1.0f;
          yi = 0.0f;
        }
        buf.x[base + r] = xi;
        buf.y[base + r] = yi;
      }
    }
  }
}

#if defined(CYBER_SB_X86_64)
__attribute__((noinline, target("avx2,fma")))
void sb_run_avx2(const SbProblem& p,
                 const SbConfig& cfg,
                 float c0,
                 SbWorkBuffers& buf) noexcept {
  const std::uint32_t n = p.n;
  const bool heated = (cfg.variant == SbVariant::Heated);
  const bool use_hyper = !p.hyper3.empty();
  const float inv_n = 1.0f / static_cast<float>(n);
  const float a0 = cfg.a0;
  const float dt = cfg.dt;
  const float inv_steps = cfg.steps > 1u ? 1.0f / static_cast<float>(cfg.steps - 1u) : 1.0f;
  const float inv_tau = 1.0f / std::max(cfg.nh_tau, 1e-3f);
  const bool has_h = !p.h.empty();

  const __m256 v_zero = _mm256_setzero_ps();
  const __m256 v_one = _mm256_set1_ps(1.0f);
  const __m256 v_neg_one = _mm256_set1_ps(-1.0f);
  const __m256 v_c0 = _mm256_set1_ps(c0);
  const __m256 v_dt = _mm256_set1_ps(dt);
  const __m256 v_a0dt = _mm256_set1_ps(a0 * dt);

  for (std::uint32_t step = 0; step < cfg.steps; ++step) {
    const float frac = static_cast<float>(step) * inv_steps;
    const float a_t = a0 * frac;
    const __m256 v_neg_detune = _mm256_set1_ps(-(a0 - a_t));
    const float t_eff = cfg.temp_init + (cfg.temp_final - cfg.temp_init) * frac;

    /* Discretize signs sgn(x_i) in {-1, +1} across 8 lanes. */
    for (std::uint32_t i = 0; i < n; ++i) {
      const std::size_t base = static_cast<std::size_t>(i) * kTraj;
      const __m256 xi = _mm256_loadu_ps(buf.x.data() + base);
      const __m256 ge = _mm256_cmp_ps(xi, v_zero, _CMP_GE_OQ);
      const __m256 si = _mm256_blendv_ps(v_neg_one, v_one, ge);
      _mm256_storeu_ps(buf.sgn.data() + base, si);
    }

    /* Pairwise field + linear bias. */
    for (std::uint32_t i = 0; i < n; ++i) {
      const float* row = p.J.data() + static_cast<std::size_t>(i) * n;
      __m256 fi = _mm256_set1_ps(has_h ? p.h[i] : 0.0f);
      for (std::uint32_t j = 0; j < n; ++j) {
        const float jij = row[j];
        if (jij == 0.0f) continue;
        const __m256 sj = _mm256_loadu_ps(buf.sgn.data() + static_cast<std::size_t>(j) * kTraj);
        fi = _mm256_fmadd_ps(_mm256_set1_ps(jij), sj, fi);
      }
      _mm256_storeu_ps(buf.field.data() + static_cast<std::size_t>(i) * kTraj, fi);
    }

    /* Higher-order 3-body hyperedge bundle gradient directly (zero aux vars). */
    if (use_hyper) {
      for (const SbHyperEdge3& e : p.hyper3) {
        const __m256 vw = _mm256_set1_ps(e.weight);
        const std::size_t bi = static_cast<std::size_t>(e.i) * kTraj;
        const std::size_t bj = static_cast<std::size_t>(e.j) * kTraj;
        const std::size_t bk = static_cast<std::size_t>(e.k) * kTraj;
        const __m256 si = _mm256_loadu_ps(buf.sgn.data() + bi);
        const __m256 sj = _mm256_loadu_ps(buf.sgn.data() + bj);
        const __m256 sk = _mm256_loadu_ps(buf.sgn.data() + bk);
        const __m256 fi = _mm256_fmadd_ps(vw, _mm256_mul_ps(sj, sk), _mm256_loadu_ps(buf.field.data() + bi));
        const __m256 fj = _mm256_fmadd_ps(vw, _mm256_mul_ps(si, sk), _mm256_loadu_ps(buf.field.data() + bj));
        const __m256 fk = _mm256_fmadd_ps(vw, _mm256_mul_ps(si, sj), _mm256_loadu_ps(buf.field.data() + bk));
        _mm256_storeu_ps(buf.field.data() + bi, fi);
        _mm256_storeu_ps(buf.field.data() + bj, fj);
        _mm256_storeu_ps(buf.field.data() + bk, fk);
      }
    }

    /* Momentum kick + kinetic accumulation. */
    __m256 v_kin = _mm256_setzero_ps();
    for (std::uint32_t i = 0; i < n; ++i) {
      const std::size_t base = static_cast<std::size_t>(i) * kTraj;
      const __m256 xi = _mm256_loadu_ps(buf.x.data() + base);
      const __m256 fi = _mm256_loadu_ps(buf.field.data() + base);
      const __m256 acc = _mm256_fmadd_ps(v_neg_detune, xi, _mm256_mul_ps(v_c0, fi));
      const __m256 yi = _mm256_fmadd_ps(acc, v_dt, _mm256_loadu_ps(buf.y.data() + base));
      _mm256_storeu_ps(buf.y.data() + base, yi);
      v_kin = _mm256_fmadd_ps(yi, yi, v_kin);
    }

    /* HbSB Nose-Hoover thermostat across 8 lanes. */
    __m256 v_damp = v_one;
    if (heated) {
      alignas(32) float kin_arr[kTraj];
      alignas(32) float damp_arr[kTraj];
      _mm256_store_ps(kin_arr, v_kin);
      for (std::uint32_t r = 0; r < kTraj; ++r) {
        const float gdot = (kin_arr[r] * inv_n - t_eff) * inv_tau;
        float g = std::clamp(buf.gamma[r] + gdot * dt, -4.0f, 4.0f);
        buf.gamma[r] = g;
        damp_arr[r] = std::exp(-g * dt);
      }
      v_damp = _mm256_load_ps(damp_arr);
    }

    /* Position drift + inelastic wall at |x_i| = 1. */
    for (std::uint32_t i = 0; i < n; ++i) {
      const std::size_t base = static_cast<std::size_t>(i) * kTraj;
      __m256 yi = _mm256_mul_ps(_mm256_loadu_ps(buf.y.data() + base), v_damp);
      __m256 xi = _mm256_fmadd_ps(v_a0dt, yi, _mm256_loadu_ps(buf.x.data() + base));
      const __m256 over = _mm256_cmp_ps(xi, v_one, _CMP_GT_OQ);
      const __m256 under = _mm256_cmp_ps(xi, v_neg_one, _CMP_LT_OQ);
      const __m256 hit = _mm256_or_ps(over, under);
      xi = _mm256_blendv_ps(xi, v_one, over);
      xi = _mm256_blendv_ps(xi, v_neg_one, under);
      yi = _mm256_andnot_ps(hit, yi);
      _mm256_storeu_ps(buf.x.data() + base, xi);
      _mm256_storeu_ps(buf.y.data() + base, yi);
    }
  }
}
#endif

} /* namespace */

bool sb_avx2_available() noexcept {
#if defined(CYBER_SB_X86_64) && (defined(__GNUC__) || defined(__clang__))
  static const bool ok =
      (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
  return ok;
#else
  return false;
#endif
}

std::uint64_t sb_avx2_calls() noexcept {
  return g_sb_avx2_calls.load(std::memory_order_relaxed);
}

std::uint64_t sb_scalar_calls() noexcept {
  return g_sb_scalar_calls.load(std::memory_order_relaxed);
}

void sb_reset_counters() noexcept {
  g_sb_avx2_calls.store(0u, std::memory_order_relaxed);
  g_sb_scalar_calls.store(0u, std::memory_order_relaxed);
}

double sb_ising_energy(const SbProblem& problem,
                       const std::int8_t* spins) noexcept {
  if (spins == nullptr || problem.n == 0u ||
      problem.J.size() != static_cast<std::size_t>(problem.n) * problem.n) {
    return std::numeric_limits<double>::quiet_NaN();
  }
  const std::uint32_t n = problem.n;
  double pair = 0.0;
  for (std::uint32_t i = 0; i < n; ++i) {
    const double si = static_cast<double>(spins[i]);
    const float* row = problem.J.data() + static_cast<std::size_t>(i) * n;
    for (std::uint32_t j = 0; j < n; ++j) {
      if (i == j) continue;
      pair += static_cast<double>(row[j]) * si * static_cast<double>(spins[j]);
    }
  }
  double lin = 0.0;
  if (problem.h.size() == n) {
    for (std::uint32_t i = 0; i < n; ++i) {
      lin += static_cast<double>(problem.h[i]) * static_cast<double>(spins[i]);
    }
  }
  double tri = 0.0;
  for (const SbHyperEdge3& e : problem.hyper3) {
    if (e.i < n && e.j < n && e.k < n) {
      tri += static_cast<double>(e.weight) *
             static_cast<double>(spins[e.i]) *
             static_cast<double>(spins[e.j]) *
             static_cast<double>(spins[e.k]);
    }
  }
  return -0.5 * pair - lin - tri;
}

double sb_ising_energy(const SbProblem& problem,
                       const std::vector<std::int8_t>& spins) noexcept {
  if (spins.size() != problem.n) {
    return std::numeric_limits<double>::quiet_NaN();
  }
  return sb_ising_energy(problem, spins.data());
}

SbResult sb_solve(const SbProblem& problem, const SbConfig& cfg) {
  SbResult res;
  if (!validate_problem(problem, res.reason)) return res;
  if (cfg.steps == 0u || !(cfg.dt > 0.0f) || !(cfg.a0 > 0.0f) ||
      !std::isfinite(cfg.dt) || !std::isfinite(cfg.a0) ||
      !std::isfinite(cfg.temp_init) || !std::isfinite(cfg.temp_final) ||
      !std::isfinite(cfg.nh_tau) || cfg.nh_tau <= 0.0f) {
    res.reason = "NODATA:invalid-config";
    return res;
  }

  const std::uint32_t n = problem.n;
  const float c0 = (cfg.c0 > 0.0f && std::isfinite(cfg.c0))
                       ? cfg.c0
                       : compute_auto_c0(problem);

  SbWorkBuffers buf;
  buf.n = n;
  const std::size_t total = static_cast<std::size_t>(n) * kTraj;
  buf.x.assign(total, 0.0f);
  buf.y.assign(total, 0.0f);
  buf.sgn.assign(total, 1.0f);
  buf.field.assign(total, 0.0f);

  std::uint64_t rng = cfg.seed ^ 0xA5A5F00DBABE1234ULL;
  for (std::uint32_t i = 0; i < n; ++i) {
    const std::size_t base = static_cast<std::size_t>(i) * kTraj;
    for (std::uint32_t r = 0; r < kTraj; ++r) {
      buf.x[base + r] = rand_uniform(rng, -0.1f, 0.1f);
      buf.y[base + r] = rand_uniform(rng, -0.1f, 0.1f);
    }
  }

  const bool use_avx2 = cfg.use_avx2 && sb_avx2_available();
  res.used_avx2 = use_avx2;
#if defined(CYBER_SB_X86_64)
  if (use_avx2) {
    g_sb_avx2_calls.fetch_add(1u, std::memory_order_relaxed);
    sb_run_avx2(problem, cfg, c0, buf);
  } else {
    g_sb_scalar_calls.fetch_add(1u, std::memory_order_relaxed);
    sb_run_scalar(problem, cfg, c0, buf);
  }
#else
  g_sb_scalar_calls.fetch_add(1u, std::memory_order_relaxed);
  sb_run_scalar(problem, cfg, c0, buf);
#endif

  double best_e = std::numeric_limits<double>::infinity();
  std::uint32_t best_r = 0u;
  std::vector<std::int8_t> cand(n, 1);
  double x_sum = 0.0;
  for (std::uint32_t r = 0; r < kTraj; ++r) {
    for (std::uint32_t i = 0; i < n; ++i) {
      const float xi = buf.x[static_cast<std::size_t>(i) * kTraj + r];
      cand[i] = xi >= 0.0f ? std::int8_t{1} : std::int8_t{-1};
      x_sum += static_cast<double>(xi);
    }
    const double e = sb_ising_energy(problem, cand);
    res.traj_energies[r] = e;
    res.final_gamma[r] = buf.gamma[r];
    if (e < best_e) {
      best_e = e;
      best_r = r;
      res.best_spins = cand;
    }
  }

  res.best_energy = best_e;
  res.best_trajectory = best_r;
  res.final_x_checksum = static_cast<float>(x_sum);
  res.steps_run = cfg.steps;
  res.ok = std::isfinite(best_e);
  res.reason = res.ok ? "OK" : "NODATA:non-finite-energy";
  return res;
}

SbResult sb_greedy_descent(const SbProblem& problem,
                           std::uint64_t seed,
                           std::uint32_t restarts) {
  SbResult res;
  if (!validate_problem(problem, res.reason)) return res;
  if (restarts == 0u) restarts = 1u;

  const std::uint32_t n = problem.n;
  std::uint64_t rng = seed ^ 0x13579BDF2468ACE0ULL;
  double best_e = std::numeric_limits<double>::infinity();
  std::vector<std::int8_t> spins(n, 1);

  for (std::uint32_t r = 0; r < restarts; ++r) {
    for (std::uint32_t i = 0; i < n; ++i) {
      spins[i] = (splitmix64(rng) & 1ULL) ? std::int8_t{1} : std::int8_t{-1};
    }
    double cur_e = sb_ising_energy(problem, spins);
    for (std::uint32_t pass = 0; pass < 32u; ++pass) {
      bool improved = false;
      for (std::uint32_t i = 0; i < n; ++i) {
        spins[i] = static_cast<std::int8_t>(-spins[i]);
        const double trial_e = sb_ising_energy(problem, spins);
        if (trial_e < cur_e - 1e-12) {
          cur_e = trial_e;
          improved = true;
        } else {
          spins[i] = static_cast<std::int8_t>(-spins[i]);
        }
      }
      if (!improved) break;
    }
    if (r < kTraj) res.traj_energies[r] = cur_e;
    if (cur_e < best_e) {
      best_e = cur_e;
      res.best_trajectory = r < kTraj ? r : 0u;
      res.best_spins = spins;
    }
  }
  res.best_energy = best_e;
  res.steps_run = restarts;
  res.ok = std::isfinite(best_e);
  res.reason = res.ok ? "OK" : "NODATA:non-finite-energy";
  return res;
}

} /* namespace cyber::frontier */
