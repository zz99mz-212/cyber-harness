/* Plan 34 extra physics-grounded CPU kernels: PGA G(3,0,1) geometry,
 * Floquet coupled-Ising parity watchdog, Hilbert interference branch score.
 * Classical deterministic CPU arithmetic only; no quantum speedup claim. */

#include "cyber/frontier_plan34_extra_kernels.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_PLAN34X_X86 1
#endif

namespace cyber::frontier {
namespace {

std::string nodata(const char* reason) { return std::string("NODATA:") + reason; }

bool finite_value(double v) { return std::isfinite(v); }

std::uint64_t splitmix64_next(std::uint64_t& state) noexcept {
  state += 0x9E3779B97F4A7C15ULL;
  std::uint64_t z = state;
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

double splitmix64_unit(std::uint64_t& state) noexcept {
  return static_cast<double>(splitmix64_next(state) >> 11) *
         (1.0 / 9007199254740992.0);
}

/* ------------------------------------------------------------------------- */
/* PGA G(3,0,1)                                                              */
/* ------------------------------------------------------------------------- */
int pga_grade(std::uint32_t blade) noexcept {
  return __builtin_popcount(blade);
}

/* metric square of basis vector i (0-based): e1..e3 -> +1, e4 -> 0. */
constexpr int pga_metric_square(int vec) { return vec < 3 ? 1 : 0; }

struct PgaBladeProduct {
  std::uint8_t result{0};
  std::int8_t sign{0};
};

constexpr PgaBladeProduct pga_blade_product(int a, int b) {
  int result = a ^ b;
  int sign = 1;
  for (int i = 0; i < 4; ++i) {
    if ((a & (1 << i)) == 0) continue;
    for (int j = 0; j < i; ++j) {
      if ((b & (1 << j)) != 0) sign = -sign;
    }
    if ((b & (1 << i)) != 0) sign *= pga_metric_square(i);
  }
  return PgaBladeProduct{static_cast<std::uint8_t>(result),
                         static_cast<std::int8_t>(sign)};
}

constexpr auto pga_make_table() {
  std::array<std::array<PgaBladeProduct, kPgaDim>, kPgaDim> table{};
  for (int i = 0; i < static_cast<int>(kPgaDim); ++i) {
    for (int j = 0; j < static_cast<int>(kPgaDim); ++j) {
      table[static_cast<std::size_t>(i)][static_cast<std::size_t>(j)] =
          pga_blade_product(i, j);
    }
  }
  return table;
}

constexpr auto kPgaTable = pga_make_table();

bool pga_finite(const PgaMultivector& a) noexcept {
  for (double v : a.c) {
    if (!finite_value(v)) return false;
  }
  return true;
}

PgaMultivector pga_gp_scalar_impl(const PgaMultivector& a,
                                 const PgaMultivector& b) noexcept {
  PgaMultivector out;
  for (std::size_t i = 0; i < kPgaDim; ++i) {
    if (a.c[i] == 0.0) continue;
    for (std::size_t j = 0; j < kPgaDim; ++j) {
      if (b.c[j] == 0.0) continue;
      const PgaBladeProduct t = kPgaTable[i][j];
      if (t.sign == 0) continue;
      const double prod = a.c[i] * b.c[j];
      if (t.sign > 0) {
        out.c[t.result] += prod;
      } else {
        out.c[t.result] -= prod;
      }
    }
  }
  return out;
}

std::atomic<std::uint64_t> g_pga_avx2_calls{0};
std::atomic<std::uint64_t> g_pga_scalar_calls{0};

#if defined(CYBER_PLAN34X_X86) && (defined(__GNUC__) || defined(__clang__))
__attribute__((target("avx2,fma"))) void pga_gp_batch4_avx2_impl(
    const double* a, const double* b, double* out) noexcept {
  for (std::size_t k = 0; k < kPgaDim; ++k) {
    _mm256_storeu_pd(out + k * 4, _mm256_setzero_pd());
  }
  for (std::size_t i = 0; i < kPgaDim; ++i) {
    const __m256d av = _mm256_loadu_pd(a + i * 4);
    for (std::size_t j = 0; j < kPgaDim; ++j) {
      const PgaBladeProduct t = kPgaTable[i][j];
      if (t.sign == 0) continue;
      const __m256d bv = _mm256_loadu_pd(b + j * 4);
      const __m256d prod = _mm256_mul_pd(av, bv);
      double* dst = out + static_cast<std::size_t>(t.result) * 4;
      const __m256d acc = _mm256_loadu_pd(dst);
      _mm256_storeu_pd(dst, t.sign > 0 ? _mm256_add_pd(acc, prod)
                                      : _mm256_sub_pd(acc, prod));
    }
  }
}
#endif

/* ------------------------------------------------------------------------- */
/* Floquet Ising watchdog                                                    */
/* ------------------------------------------------------------------------- */
std::uint32_t words_for(std::uint32_t bits) noexcept {
  return (bits + 63u) / 64u;
}

std::uint32_t popcount_words(const std::vector<std::uint64_t>& words,
                             std::uint32_t num_bits) noexcept {
  std::uint32_t total = 0;
  for (std::size_t w = 0; w < words.size(); ++w) {
    std::uint64_t v = words[w];
    if ((w + 1) * 64 > num_bits) {
      const std::uint32_t rem = num_bits - static_cast<std::uint32_t>(w * 64);
      if (rem < 64) v &= ((1ULL << rem) - 1ULL);
    }
    total += static_cast<std::uint32_t>(__builtin_popcountll(v));
  }
  return total;
}

std::uint32_t hamming_words(const std::vector<std::uint64_t>& a,
                            const std::vector<std::uint64_t>& b,
                            std::uint32_t num_bits) noexcept {
  std::uint32_t total = 0;
  for (std::size_t w = 0; w < a.size(); ++w) {
    std::uint64_t v = a[w] ^ b[w];
    if ((w + 1) * 64 > num_bits) {
      const std::uint32_t rem = num_bits - static_cast<std::uint32_t>(w * 64);
      if (rem < 64) v &= ((1ULL << rem) - 1ULL);
    }
    total += static_cast<std::uint32_t>(__builtin_popcountll(v));
  }
  return total;
}

/* ------------------------------------------------------------------------- */
/* Hilbert interference                                                      */
/* ------------------------------------------------------------------------- */
std::atomic<std::uint64_t> g_hilbert_avx2_calls{0};
std::atomic<std::uint64_t> g_hilbert_scalar_calls{0};

void hilbert_coherent_scalar(const double* re, const double* im,
                             std::size_t n, double z_re, double z_im,
                             double* out) noexcept {
  for (std::size_t k = 0; k < n; ++k) {
    out[k] = re[k] * z_re + im[k] * z_im;
  }
}

#if defined(CYBER_PLAN34X_X86) && (defined(__GNUC__) || defined(__clang__))
__attribute__((target("avx2,fma"))) void hilbert_coherent_avx2_impl(
    const double* re, const double* im, std::size_t n, double z_re, double z_im,
    double* out) noexcept {
  const __m256d vzr = _mm256_set1_pd(z_re);
  const __m256d vzi = _mm256_set1_pd(z_im);
  std::size_t k = 0;
  for (; k + 4 <= n; k += 4) {
    const __m256d r = _mm256_loadu_pd(re + k);
    const __m256d m = _mm256_loadu_pd(im + k);
    const __m256d a = _mm256_mul_pd(r, vzr);
    const __m256d b = _mm256_mul_pd(m, vzi);
    _mm256_storeu_pd(out + k, _mm256_add_pd(a, b));
  }
  for (; k < n; ++k) out[k] = re[k] * z_re + im[k] * z_im;
}
#endif

} // namespace

/* ========================================================================= */
/* PGA public API                                                            */
/* ========================================================================= */
PgaMultivector pga_zero() noexcept { return PgaMultivector{}; }

PgaMultivector pga_basis(std::uint32_t blade) noexcept {
  PgaMultivector out;
  if (blade < kPgaDim) out.c[blade] = 1.0;
  return out;
}

PgaMultivector pga_reverse(const PgaMultivector& a) noexcept {
  PgaMultivector out;
  for (std::uint32_t k = 0; k < kPgaDim; ++k) {
    const int g = pga_grade(k);
    const int sign = ((g * (g - 1) / 2) % 2 == 0) ? 1 : -1;
    out.c[k] = sign * a.c[k];
  }
  return out;
}

double pga_norm_squared(const PgaMultivector& a) noexcept {
  /* Scalar part of A reverse(A), the Clifford norm. */
  const PgaMultivector ar = pga_reverse(a);
  double scalar = 0.0;
  for (std::uint32_t i = 0; i < kPgaDim; ++i) {
    if (a.c[i] == 0.0) continue;
    for (std::uint32_t j = 0; j < kPgaDim; ++j) {
      if (ar.c[j] == 0.0) continue;
      const PgaBladeProduct t = kPgaTable[i][j];
      if (t.sign != 0 && t.result == 0) scalar += t.sign * a.c[i] * ar.c[j];
    }
  }
  return scalar;
}

PgaResult pga_geometric_product(const PgaMultivector& a,
                               const PgaMultivector& b) {
  PgaResult r;
  if (!pga_finite(a) || !pga_finite(b)) {
    r.reason = nodata("nonfinite-input");
    return r;
  }
  r.ok = true;
  r.reason = "OK";
  r.value = pga_gp_scalar_impl(a, b);
  return r;
}

PgaResult pga_rotor(const double axis[3], double angle) {
  PgaResult r;
  if (axis == nullptr || !finite_value(axis[0]) || !finite_value(axis[1]) ||
      !finite_value(axis[2]) || !finite_value(angle)) {
    r.reason = nodata("nonfinite-input");
    return r;
  }
  const double norm = std::sqrt(axis[0] * axis[0] + axis[1] * axis[1] +
                                axis[2] * axis[2]);
  if (!(norm > 1e-15)) {
    r.reason = nodata("zero-axis");
    return r;
  }
  const double nx = axis[0] / norm;
  const double ny = axis[1] / norm;
  const double nz = axis[2] / norm;
  /* Unit bivector B = nz e12 - ny e13 + nx e23; R = exp(-angle/2 B)
   * = cos(angle/2) - sin(angle/2) B (B^2 = -1). */
  const double c = std::cos(0.5 * angle);
  const double s = std::sin(0.5 * angle);
  PgaMultivector rotor;
  rotor.c[0] = c;
  rotor.c[3] = -s * nz;       /* e12 */
  rotor.c[5] = s * ny;        /* e13: -s * (-ny) */
  rotor.c[6] = -s * nx;       /* e23 */
  r.ok = true;
  r.reason = "OK";
  r.value = rotor;
  return r;
}

PgaResult pga_translator(const double translation[3]) {
  PgaResult r;
  if (translation == nullptr || !finite_value(translation[0]) ||
      !finite_value(translation[1]) || !finite_value(translation[2])) {
    r.reason = nodata("nonfinite-input");
    return r;
  }
  PgaMultivector t;
  t.c[0] = 1.0;
  t.c[9] = 0.5 * translation[0];  /* e14 */
  t.c[10] = 0.5 * translation[1]; /* e24 */
  t.c[12] = 0.5 * translation[2]; /* e34 */
  r.ok = true;
  r.reason = "OK";
  r.value = t;
  return r;
}

PgaResult pga_make_motor(const double axis[3], double angle,
                        const double translation[3]) {
  PgaResult rr = pga_rotor(axis, angle);
  if (!rr.ok) return rr;
  PgaResult tr = pga_translator(translation);
  if (!tr.ok) return tr;
  PgaResult r;
  r.ok = true;
  r.reason = "OK";
  r.value = pga_gp_scalar_impl(rr.value, tr.value);
  return r;
}

PgaResult pga_sandwich(const PgaMultivector& motor, const PgaMultivector& x) {
  PgaResult r;
  if (!pga_finite(motor) || !pga_finite(x)) {
    r.reason = nodata("nonfinite-input");
    return r;
  }
  const PgaMultivector rev = pga_reverse(motor);
  r.ok = true;
  r.reason = "OK";
  r.value = pga_gp_scalar_impl(pga_gp_scalar_impl(motor, x), rev);
  return r;
}

PgaPlaneResult pga_plane_coords(const PgaMultivector& plane) {
  PgaPlaneResult r;
  for (double v : plane.c) {
    if (!finite_value(v)) {
      r.reason = nodata("nonfinite-input");
      return r;
    }
  }
  r.ok = true;
  r.reason = "OK";
  r.nx = plane.c[1];  /* e1 */
  r.ny = plane.c[2];  /* e2 */
  r.nz = plane.c[4];  /* e3 */
  r.offset = plane.c[8]; /* e4 */
  return r;
}

bool pga_avx2_available() noexcept {
#if defined(CYBER_PLAN34X_X86) && (defined(__GNUC__) || defined(__clang__))
  return __builtin_cpu_supports("avx2") != 0 &&
         __builtin_cpu_supports("fma") != 0;
#else
  return false;
#endif
}

std::uint64_t pga_avx2_calls() noexcept { return g_pga_avx2_calls.load(); }
std::uint64_t pga_scalar_calls() noexcept { return g_pga_scalar_calls.load(); }
void pga_reset_dispatch_counters() noexcept {
  g_pga_avx2_calls.store(0);
  g_pga_scalar_calls.store(0);
}

void pga_geometric_product_batch4_scalar(const double* a, const double* b,
                                        double* out) {
  for (std::size_t lane = 0; lane < 4; ++lane) {
    PgaMultivector av;
    PgaMultivector bv;
    for (std::size_t k = 0; k < kPgaDim; ++k) {
      av.c[k] = a[k * 4 + lane];
      bv.c[k] = b[k * 4 + lane];
    }
    const PgaMultivector cv = pga_gp_scalar_impl(av, bv);
    for (std::size_t k = 0; k < kPgaDim; ++k) out[k * 4 + lane] = cv.c[k];
  }
}

void pga_geometric_product_batch4(const double* a, const double* b, double* out,
                                 bool use_avx2) {
  const bool avx2 = use_avx2 && pga_avx2_available();
#if defined(CYBER_PLAN34X_X86) && (defined(__GNUC__) || defined(__clang__))
  if (avx2) {
    g_pga_avx2_calls.fetch_add(1);
    pga_gp_batch4_avx2_impl(a, b, out);
    return;
  }
#else
  (void)avx2;
#endif
  g_pga_scalar_calls.fetch_add(1);
  pga_geometric_product_batch4_scalar(a, b, out);
}

/* ========================================================================= */
/* Floquet Ising watchdog                                                    */
/* ========================================================================= */
FloquetIsingConfig floquet_ising_ring_config(std::uint32_t num_spins,
                                            double coupling, double flip_error,
                                            std::uint64_t seed) {
  FloquetIsingConfig cfg;
  cfg.num_spins = num_spins;
  cfg.words_per_row = words_for(num_spins);
  cfg.coupling = coupling;
  cfg.flip_error = flip_error;
  cfg.seed = seed;
  cfg.adjacency.assign(
      static_cast<std::size_t>(num_spins) * cfg.words_per_row, 0ULL);
  if (num_spins == 0) return cfg;
  for (std::uint32_t i = 0; i < num_spins; ++i) {
    const std::uint32_t left = (i + num_spins - 1) % num_spins;
    const std::uint32_t right = (i + 1) % num_spins;
    const std::uint32_t nbrs[2] = {left, right};
    for (std::uint32_t n : nbrs) {
      cfg.adjacency[static_cast<std::size_t>(i) * cfg.words_per_row +
                    (n >> 6)] |= (1ULL << (n & 63));
    }
  }
  return cfg;
}

FloquetIsingResult floquet_ising_watchdog(const FloquetIsingConfig& cfg) {
  FloquetIsingResult r;
  if (cfg.num_spins == 0) {
    r.reason = nodata("zero-spins");
    return r;
  }
  if (cfg.periods == 0) {
    r.reason = nodata("zero-periods");
    return r;
  }
  const std::uint32_t words = words_for(cfg.num_spins);
  if (cfg.words_per_row != words ||
      cfg.adjacency.size() !=
          static_cast<std::size_t>(cfg.num_spins) * words) {
    r.reason = nodata("adjacency-size-mismatch");
    return r;
  }
  if (!cfg.field.empty() && cfg.field.size() != cfg.num_spins) {
    r.reason = nodata("field-size-mismatch");
    return r;
  }
  if (!finite_value(cfg.coupling)) {
    r.reason = nodata("nonfinite-parameter");
    return r;
  }
  for (double h : cfg.field) {
    if (!finite_value(h)) {
      r.reason = nodata("nonfinite-parameter");
      return r;
    }
  }
  if (!(cfg.flip_error >= 0.0 && cfg.flip_error <= 0.5)) {
    r.reason = nodata("invalid-flip-error");
    return r;
  }

  std::uint64_t rng = cfg.seed;
  std::vector<std::uint64_t> state(words, 0ULL);
  if (!cfg.initial_state.empty()) {
    if (cfg.initial_state.size() != words) {
      r.reason = nodata("initial-state-size-mismatch");
      return r;
    }
    state = cfg.initial_state;
  } else {
    for (std::uint32_t i = 0; i < cfg.num_spins; ++i) {
      if (((splitmix64_next(rng) >> 33) & 1ULL) != 0) {
        state[i >> 6] |= (1ULL << (i & 63));
      }
    }
  }

  std::vector<std::uint64_t> prev1(words, 0ULL);
  std::vector<std::uint64_t> prev2(words, 0ULL);
  bool have_prev1 = false;
  bool have_prev2 = false;

  r.order_history.reserve(cfg.periods);
  r.parity_overlap_history.reserve(cfg.periods);

  std::uint32_t low_streak = 0;
  std::uint32_t overlap_count = 0;
  double overlap_sum = 0.0;
  std::uint32_t alt_count = 0;
  double alt_sum = 0.0;
  std::uint32_t sign_flips = 0;
  std::uint32_t sign_pairs = 0;
  double prev_sign = 0.0;
  bool have_sign = false;
  const std::uint32_t second_half = cfg.periods / 2;

  for (std::uint32_t t = 0; t < cfg.periods; ++t) {
    std::vector<std::uint64_t> next(words, 0ULL);
    for (std::uint32_t i = 0; i < cfg.num_spins; ++i) {
      std::uint32_t ones = 0;
      std::uint32_t degree = 0;
      for (std::uint32_t w = 0; w < words; ++w) {
        const std::uint64_t adj =
            cfg.adjacency[static_cast<std::size_t>(i) * words + w];
        ones += static_cast<std::uint32_t>(
            __builtin_popcountll(state[w] & adj));
        degree += static_cast<std::uint32_t>(__builtin_popcountll(adj));
      }
      /* sum_j s_j over neighbours = (#up) - (#down) = 2*ones - degree. */
      const double field =
          cfg.coupling * (2.0 * static_cast<double>(ones) -
                          static_cast<double>(degree)) +
          (cfg.field.empty() ? 0.0 : cfg.field[i]);
      bool bit = field < 0.0; /* s_next = -sign(field); bit 1 => s = +1 */
      if (cfg.flip_error > 0.0 && splitmix64_unit(rng) < cfg.flip_error) {
        bit = !bit;
      }
      if (bit) next[i >> 6] |= (1ULL << (i & 63));
    }

    prev2 = prev1;
    have_prev2 = have_prev1;
    prev1 = state;
    have_prev1 = true;
    state = std::move(next);

    const double m =
        2.0 * static_cast<double>(popcount_words(state, cfg.num_spins)) /
            static_cast<double>(cfg.num_spins) -
        1.0;
    r.order_history.push_back(m);

    double overlap = 0.0;
    bool have_overlap = false;
    if (have_prev2) {
      const std::uint32_t diff = hamming_words(state, prev2, cfg.num_spins);
      overlap = 1.0 - static_cast<double>(diff) /
                          static_cast<double>(cfg.num_spins);
      have_overlap = true;
      if (t >= second_half) {
        ++overlap_count;
        overlap_sum += overlap;
      }
    }
    r.parity_overlap_history.push_back(have_overlap ? overlap : 0.0);

    if (have_prev1 && t >= second_half) {
      const std::uint32_t flipped = hamming_words(state, prev1, cfg.num_spins);
      alt_sum += static_cast<double>(flipped) /
                 static_cast<double>(cfg.num_spins);
      ++alt_count;
    }

    const double sign = (m > 0.0) ? 1.0 : ((m < 0.0) ? -1.0 : 0.0);
    if (have_sign && sign != 0.0 && prev_sign != 0.0) {
      ++sign_pairs;
      if (sign != prev_sign) ++sign_flips;
    }
    if (sign != 0.0) {
      prev_sign = sign;
      have_sign = true;
    }

    if (std::abs(m) < cfg.order_threshold) {
      ++low_streak;
      if (!r.lock_lost && low_streak >= cfg.lock_periods) {
        r.lock_lost = true;
        r.lock_loss_step = t + 1 - cfg.lock_periods;
      }
    } else {
      low_streak = 0;
    }
  }

  r.parity_fidelity =
      overlap_count == 0 ? 0.0 : overlap_sum / static_cast<double>(overlap_count);
  r.alternation_fraction =
      alt_count == 0 ? 0.0 : alt_sum / static_cast<double>(alt_count);
  r.period2_detected =
      !r.lock_lost && overlap_count > 0 && r.parity_fidelity > 0.9 &&
      r.alternation_fraction > 0.9 && sign_pairs > 0 &&
      static_cast<double>(sign_flips) / static_cast<double>(sign_pairs) > 0.9;

  std::uint64_t checksum = 0xCBF29CE484222325ULL;
  for (std::uint64_t w : state) {
    checksum ^= w;
    checksum *= 0x100000001B3ULL;
  }
  r.state_checksum = checksum;
  r.ok = true;
  r.reason = "OK";
  return r;
}

double toggle_majority_fidelity(std::uint32_t num_bits,
                               double flip_error) noexcept {
  if (num_bits == 0) return 0.0;
  if (!(flip_error >= 0.0 && flip_error <= 0.5)) return 0.0;
  if (flip_error == 0.0) return 1.0;
  const double p = 1.0 - flip_error;
  const double q = flip_error;
  const std::uint32_t n = num_bits;
  /* Binomial pmf with a stable recurrence; long double avoids underflow for
   * the small-q tail that still carries all the mass. */
  long double pmf = std::pow(static_cast<long double>(q), n);
  long double expected = 0.0L;
  long double mass = 0.0L;
  for (std::uint32_t k = 0; k <= n; ++k) {
    const long double max_part =
        static_cast<long double>(std::max(k, n - k));
    expected += max_part * pmf;
    mass += pmf;
    if (k < n) {
      pmf *= static_cast<long double>(n - k) /
             static_cast<long double>(k + 1) *
             static_cast<long double>(p) / static_cast<long double>(q);
    }
  }
  if (!(mass > 0.0L)) return 0.0;
  const long double out = expected / mass / static_cast<long double>(n);
  return static_cast<double>(out);
}

FloquetNoiseSweep floquet_noise_sweep(const std::vector<double>& flip_errors,
                                     std::uint32_t num_spins,
                                     std::uint64_t seed,
                                     std::uint32_t periods) {
  FloquetNoiseSweep sweep;
  if (num_spins == 0 || periods == 0 || flip_errors.empty()) {
    sweep.reason = nodata("invalid-sweep-config");
    return sweep;
  }
  double delta_sum = 0.0;
  for (std::size_t i = 0; i < flip_errors.size(); ++i) {
    const double eps = flip_errors[i];
    if (!(eps >= 0.0 && eps <= 0.5)) {
      sweep.reason = nodata("invalid-flip-error");
      sweep.points.clear();
      return sweep;
    }
    const FloquetIsingConfig cfg =
        floquet_ising_ring_config(num_spins, 1.0, eps, seed + i);
    const FloquetIsingResult wd = floquet_ising_watchdog(cfg);
    if (!wd.ok) {
      sweep.reason = wd.reason;
      sweep.points.clear();
      return sweep;
    }
    FloquetNoisePoint point;
    point.flip_error = eps;
    point.watchdog_fidelity = wd.parity_fidelity;
    point.control_fidelity = toggle_majority_fidelity(num_spins, eps);
    point.delta = point.watchdog_fidelity - point.control_fidelity;
    delta_sum += point.delta;
    sweep.points.push_back(point);
  }
  sweep.mean_delta = delta_sum / static_cast<double>(sweep.points.size());
  sweep.watchdog_beats_control = sweep.mean_delta > 0.0;
  sweep.ok = true;
  sweep.reason = "OK";
  return sweep;
}

/* ========================================================================= */
/* Hilbert interference                                                      */
/* ========================================================================= */
bool hilbert_avx2_available() noexcept {
#if defined(CYBER_PLAN34X_X86) && (defined(__GNUC__) || defined(__clang__))
  return __builtin_cpu_supports("avx2") != 0 &&
         __builtin_cpu_supports("fma") != 0;
#else
  return false;
#endif
}

std::uint64_t hilbert_avx2_calls() noexcept {
  return g_hilbert_avx2_calls.load();
}
std::uint64_t hilbert_scalar_calls() noexcept {
  return g_hilbert_scalar_calls.load();
}
void hilbert_reset_dispatch_counters() noexcept {
  g_hilbert_avx2_calls.store(0);
  g_hilbert_scalar_calls.store(0);
}

HilbertInterferenceResult hilbert_interference_scores(
    const std::vector<double>& re, const std::vector<double>& im,
    const std::vector<double>& weights, bool use_avx2) {
  HilbertInterferenceResult r;
  if (re.empty()) {
    r.reason = nodata("empty-branches");
    return r;
  }
  if (re.size() != im.size() || re.size() != weights.size()) {
    r.reason = nodata("size-mismatch");
    return r;
  }
  for (std::size_t k = 0; k < re.size(); ++k) {
    if (!finite_value(re[k]) || !finite_value(im[k]) ||
        !finite_value(weights[k])) {
      r.reason = nodata("nonfinite-input");
      return r;
    }
    if (weights[k] < 0.0) {
      r.reason = nodata("negative-weight");
      return r;
    }
  }

  double z_re = 0.0;
  double z_im = 0.0;
  for (std::size_t k = 0; k < re.size(); ++k) {
    const double s = std::sqrt(weights[k]);
    z_re += s * re[k];
    z_im += s * im[k];
  }

  r.coherent_score.assign(re.size(), 0.0);
  const bool avx2 = use_avx2 && hilbert_avx2_available();
  if (avx2) {
    g_hilbert_avx2_calls.fetch_add(1);
#if defined(CYBER_PLAN34X_X86) && (defined(__GNUC__) || defined(__clang__))
    hilbert_coherent_avx2_impl(re.data(), im.data(), re.size(), z_re, z_im,
                               r.coherent_score.data());
#endif
  } else {
    g_hilbert_scalar_calls.fetch_add(1);
    hilbert_coherent_scalar(re.data(), im.data(), re.size(), z_re, z_im,
                            r.coherent_score.data());
  }
  r.used_avx2 = avx2;

  r.mixture_score.assign(re.size(), 0.0);
  for (std::size_t k = 0; k < re.size(); ++k) {
    r.mixture_score[k] = weights[k] * (re[k] * re[k] + im[k] * im[k]);
    r.mixture_total += r.mixture_score[k];
  }
  r.coherent_total = z_re * z_re + z_im * z_im;
  r.interference_excess = r.coherent_total - r.mixture_total;
  r.ok = true;
  r.reason = "OK";
  return r;
}

} // namespace cyber::frontier
