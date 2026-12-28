#include "cyber/science.hpp"

#include "cyber/cognitive.hpp"

#include <immintrin.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <map>
#include <mutex>
#include <numeric>
#include <utility>

/* Plan 30 REQ-30-29 (RT-4): per-function ISA dispatch. The TU baseline is the
 * scalar reference; the AVX2 kernels below carry their own target attribute so
 * this file still compiles with -mno-avx2. matmul()/spmv_csr() re-check the
 * attested rung at runtime (std::call_once) and use their scalar twins when
 * AVX2 is unavailable. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_SCI_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_SCI_AVX2
#endif

namespace cyber::science {

const char* to_string(NoData code) noexcept {
    switch (code) {
    case NoData::None: return "none";
    case NoData::InvalidInput: return "invalid-input";
    case NoData::DimensionMismatch: return "dimension-mismatch";
    case NoData::NonFinite: return "non-finite";
    case NoData::NotPositiveDefinite: return "not-positive-definite";
    case NoData::Singular: return "singular";
    case NoData::NotConverged: return "not-converged";
    case NoData::Overflow: return "overflow";
    case NoData::NotPowerOfTwo: return "not-power-of-two";
    case NoData::Infeasible: return "infeasible";
    case NoData::Unbounded: return "unbounded";
    case NoData::NewtonFailed: return "newton-failed";
    case NoData::StepUnderflow: return "step-underflow";
    case NoData::EmptyPolynomial: return "empty-polynomial";
    case NoData::Unsupported: return "unsupported";
    }
    return "unknown";
}

namespace {

constexpr double kEps = 1e-12;

/* Runtime rung check, resolved once per process (see bivector_curvature.cpp). */
bool avx2_ok() noexcept {
    static std::once_flag once;
    static bool enabled = false;
    std::call_once(once, [] { enabled = cyber::cognitive::avx2_attested(); });
    return enabled;
}

bool all_finite(const Vec& v) noexcept {
    for (double x : v) {
        if (!std::isfinite(x)) return false;
    }
    return true;
}

double dot(const Vec& a, const Vec& b) noexcept {
    double s = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i) s += a[i] * b[i];
    return s;
}

double norm2(const Vec& v) noexcept { return std::sqrt(dot(v, v)); }

double norm_inf(const Vec& v) noexcept {
    double m = 0.0;
    for (double x : v) m = std::max(m, std::abs(x));
    return m;
}

/* Solve A x = b in place with partial pivoting. Returns false when singular. */
bool lu_factor_solve(Vec A, Vec b, std::size_t n, Vec& x) {
    for (std::size_t col = 0; col < n; ++col) {
        std::size_t piv = col;
        double best = std::abs(A[col * n + col]);
        for (std::size_t r = col + 1; r < n; ++r) {
            const double v = std::abs(A[r * n + col]);
            if (v > best) {
                best = v;
                piv = r;
            }
        }
        if (!(best > 1e-14)) return false;
        if (piv != col) {
            for (std::size_t c = 0; c < n; ++c) {
                std::swap(A[col * n + c], A[piv * n + c]);
            }
            std::swap(b[col], b[piv]);
        }
        const double d = A[col * n + col];
        for (std::size_t r = col + 1; r < n; ++r) {
            const double f = A[r * n + col] / d;
            if (f == 0.0) continue;
            A[r * n + col] = 0.0;
            for (std::size_t c = col + 1; c < n; ++c) {
                A[r * n + c] -= f * A[col * n + c];
            }
            b[r] -= f * b[col];
        }
    }
    x.assign(n, 0.0);
    for (std::size_t ii = n; ii-- > 0;) {
        double s = b[ii];
        for (std::size_t c = ii + 1; c < n; ++c) s -= A[ii * n + c] * x[c];
        x[ii] = s / A[ii * n + ii];
    }
    for (double v : x) {
        if (!std::isfinite(v)) return false;
    }
    return true;
}

OdeResult ode_fail(NoData code, const std::string& detail = {}) {
    OdeResult r;
    r.ok = false;
    r.nodata_reason = std::string("NODATA:") + to_string(code);
    if (!detail.empty()) r.nodata_reason += ":" + detail;
    return r;
}

/* Internal radix-2 transform. inverse == true uses sign +1 and divides by n. */
Result<std::vector<Complex>> fft_impl(const std::vector<Complex>& x, bool inverse) {
    const std::size_t n = x.size();
    if (n == 0) return make_nodata<std::vector<Complex>>(NoData::InvalidInput, "empty");
    if ((n & (n - 1)) != 0) {
        return make_nodata<std::vector<Complex>>(NoData::NotPowerOfTwo);
    }
    for (const Complex& c : x) {
        if (!std::isfinite(c.real()) || !std::isfinite(c.imag())) {
            return make_nodata<std::vector<Complex>>(NoData::NonFinite);
        }
    }
    std::vector<Complex> a = x;
    for (std::size_t i = 1, j = 0; i < n; ++i) {
        std::size_t bit = n >> 1;
        for (; (j & bit) != 0; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) std::swap(a[i], a[j]);
    }
    constexpr double kPi = 3.141592653589793238462643383279502884;
    const double sign = inverse ? 1.0 : -1.0;
    for (std::size_t len = 2;; len <<= 1) {
        const double ang = sign * 2.0 * kPi / static_cast<double>(len);
        const Complex wlen(std::cos(ang), std::sin(ang));
        for (std::size_t i = 0; i < n; i += len) {
            Complex w(1.0, 0.0);
            const std::size_t half = len >> 1;
            for (std::size_t j = 0; j < half; ++j) {
                const Complex u = a[i + j];
                const Complex v = a[i + j + half] * w;
                a[i + j] = u + v;
                a[i + j + half] = u - v;
                w *= wlen;
            }
        }
        if (len == n) break;
    }
    if (inverse) {
        const double inv_n = 1.0 / static_cast<double>(n);
        for (Complex& c : a) c *= inv_n;
    }
    return make_ok(std::move(a));
}

std::uint64_t rotl64(std::uint64_t x, int k) noexcept {
    return (x << k) | (x >> (64 - k));
}

/* ---- rational helpers ---- */

std::uint64_t abs_u64(std::int64_t v) noexcept {
    return v < 0 ? static_cast<std::uint64_t>(-(v + 1)) + 1u
                : static_cast<std::uint64_t>(v);
}

Result<Rational> normalize_r(__int128 num, __int128 den) {
    if (den == 0) return make_nodata<Rational>(NoData::InvalidInput, "zero-denominator");
    if (den < 0) {
        num = -num;
        den = -den;
    }
    const __int128 an = num < 0 ? -num : num;
    std::uint64_t g = std::gcd(static_cast<std::uint64_t>(an),
                              static_cast<std::uint64_t>(den));
    if (g > 1) {
        num /= static_cast<__int128>(g);
        den /= static_cast<__int128>(g);
    }
    constexpr __int128 kMin = static_cast<__int128>(std::numeric_limits<std::int64_t>::min());
    constexpr __int128 kMax = static_cast<__int128>(std::numeric_limits<std::int64_t>::max());
    if (num < kMin || num > kMax || den > kMax) {
        return make_nodata<Rational>(NoData::Overflow);
    }
    return make_ok(Rational{static_cast<std::int64_t>(num),
                            static_cast<std::int64_t>(den)});
}

void poly_trim(std::vector<Rational>& p) {
    while (!p.empty() && p.back().num == 0) p.pop_back();
}

Result<std::vector<Rational>> poly_mod(const std::vector<Rational>& a,
                                       const std::vector<Rational>& b) {
    if (b.empty()) return make_nodata<std::vector<Rational>>(NoData::EmptyPolynomial);
    std::vector<Rational> r = a;
    poly_trim(r);
    while (!r.empty() && r.size() >= b.size()) {
        auto q = rational_div(r.back(), b.back());
        if (!q.ok) return make_nodata<std::vector<Rational>>(q.code, q.nodata_reason);
        const std::size_t shift = r.size() - b.size();
        for (std::size_t i = 0; i < b.size(); ++i) {
            auto t = rational_mul(q.value, b[i]);
            if (!t.ok) return make_nodata<std::vector<Rational>>(t.code, t.nodata_reason);
            auto s = rational_sub(r[i + shift], t.value);
            if (!s.ok) return make_nodata<std::vector<Rational>>(s.code, s.nodata_reason);
            r[i + shift] = s.value;
        }
        poly_trim(r);
    }
    return make_ok(std::move(r));
}

/* ---- simplex ---- */

constexpr double kLpEps = 1e-10;

struct Tableau {
    std::size_t              m = 0;
    std::size_t              n = 0;
    std::vector<std::vector<double>> t; /* (m+1) x (n+1), last col rhs */
    std::vector<std::size_t>  basis;
};

/*
 * Recompute the objective row from basis. The row stores -r_j where
 * r_j = c_j - c_B^T B^-1 A_j is the reduced cost, and the RHS stores the
 * objective value c_B^T B^-1 b. With that convention the ordinary pivot row
 * operation keeps both entries consistent.
 */
void rebuild_objective(Tableau& T, const std::vector<double>& cost) {
    for (std::size_t j = 0; j < T.n; ++j) {
        double v = -cost[j];
        for (std::size_t i = 0; i < T.m; ++i) v += cost[T.basis[i]] * T.t[i][j];
        T.t[T.m][j] = v;
    }
    double obj = 0.0;
    for (std::size_t i = 0; i < T.m; ++i) obj += cost[T.basis[i]] * T.t[i][T.n];
    T.t[T.m][T.n] = obj;
}

enum class SimplexStatus { Optimal, Unbounded, IterationLimit };

void pivot(Tableau& T, std::size_t leave, std::size_t enter) {
    const double piv = T.t[leave][enter];
    for (std::size_t j = 0; j <= T.n; ++j) T.t[leave][j] /= piv;
    for (std::size_t i = 0; i <= T.m; ++i) {
        if (i == leave) continue;
        const double f = T.t[i][enter];
        if (f == 0.0) continue;
        for (std::size_t j = 0; j <= T.n; ++j) T.t[i][j] -= f * T.t[leave][j];
    }
    T.basis[leave] = enter;
}

SimplexStatus simplex_run(Tableau& T, const std::vector<double>& cost,
                          const std::vector<bool>& allowed) {
    rebuild_objective(T, cost);
    constexpr std::size_t kMaxIter = 200000;
    for (std::size_t it = 0; it < kMaxIter; ++it) {
        std::size_t enter = T.n;
        for (std::size_t j = 0; j < T.n; ++j) {
            if (allowed[j] && T.t[T.m][j] < -kLpEps) {
                enter = j;
                break;
            }
        }
        if (enter == T.n) return SimplexStatus::Optimal;
        std::size_t leave = T.m;
        double best_ratio = std::numeric_limits<double>::infinity();
        for (std::size_t i = 0; i < T.m; ++i) {
            if (T.t[i][enter] > kLpEps) {
                const double ratio = T.t[i][T.n] / T.t[i][enter];
                if (ratio < best_ratio - 1e-15 ||
                    (std::abs(ratio - best_ratio) <= 1e-15 &&
                     (leave == T.m || T.basis[i] < T.basis[leave]))) {
                    best_ratio = ratio;
                    leave = i;
                }
            }
        }
        if (leave == T.m) return SimplexStatus::Unbounded;
        pivot(T, leave, enter);
    }
    return SimplexStatus::IterationLimit;
}

LpResult lp_impl(const Vec& c, const std::vector<Vec>& A, const Vec& b) {
    LpResult out;
    const std::size_t m = A.size();
    const std::size_t n = c.size();
    if (b.size() != m) {
        out.code = NoData::DimensionMismatch;
        out.nodata_reason = "NODATA:dimension-mismatch:b";
        return out;
    }
    for (const Vec& row : A) {
        if (row.size() != n) {
            out.code = NoData::DimensionMismatch;
            out.nodata_reason = "NODATA:dimension-mismatch:A";
            return out;
        }
    }
    if (!all_finite(c) || !all_finite(b)) {
        out.code = NoData::NonFinite;
        out.nodata_reason = "NODATA:non-finite";
        return out;
    }
    for (const Vec& row : A) {
        if (!all_finite(row)) {
            out.code = NoData::NonFinite;
            out.nodata_reason = "NODATA:non-finite:A";
            return out;
        }
    }

    const std::size_t slack_base = n;
    const std::size_t art_base = n + m;
    const std::size_t N = n + 2 * m;

    Tableau T;
    T.m = m;
    T.n = N;
    T.t.assign(m + 1, std::vector<double>(N + 1, 0.0));
    T.basis.assign(m, 0);

    for (std::size_t i = 0; i < m; ++i) {
        const double sgn = b[i] >= 0.0 ? 1.0 : -1.0;
        for (std::size_t j = 0; j < n; ++j) T.t[i][j] = sgn * A[i][j];
        T.t[i][slack_base + i] = sgn;
        T.t[i][art_base + i] = 1.0;
        T.t[i][N] = sgn * b[i];
        T.basis[i] = b[i] >= 0.0 ? slack_base + i : art_base + i;
    }

    std::vector<double> phase1(N, 0.0);
    for (std::size_t i = 0; i < m; ++i) phase1[art_base + i] = -1.0;
    std::vector<bool> allow1(N, true);
    SimplexStatus s1 = simplex_run(T, phase1, allow1);
    if (s1 != SimplexStatus::Optimal) {
        out.code = s1 == SimplexStatus::Unbounded ? NoData::Unbounded
                                                 : NoData::NotConverged;
        out.nodata_reason = std::string("NODATA:") + to_string(out.code) + ":phase1";
        return out;
    }
    if (T.t[T.m][N] < -1e-8) {
        out.code = NoData::Infeasible;
        out.nodata_reason = "NODATA:infeasible";
        return out;
    }

    /* Drive any artificial left in the basis at zero out, so it cannot grow
     * during phase 2 and absorb infeasibility. */
    for (std::size_t i = 0; i < m; ++i) {
        if (T.basis[i] < art_base) continue;
        std::size_t pick = N;
        for (std::size_t j = 0; j < art_base; ++j) {
            if (std::abs(T.t[i][j]) > 1e-9) {
                pick = j;
                break;
            }
        }
        if (pick != N) pivot(T, i, pick);
    }

    std::vector<double> phase2(N, 0.0);
    for (std::size_t j = 0; j < n; ++j) phase2[j] = c[j];
    std::vector<bool> allow2(N, true);
    for (std::size_t i = 0; i < m; ++i) allow2[art_base + i] = false;
    SimplexStatus s2 = simplex_run(T, phase2, allow2);
    if (s2 != SimplexStatus::Optimal) {
        out.code = s2 == SimplexStatus::Unbounded ? NoData::Unbounded
                                                 : NoData::NotConverged;
        out.nodata_reason = std::string("NODATA:") + to_string(out.code) + ":phase2";
        return out;
    }

    Vec x(n, 0.0);
    for (std::size_t i = 0; i < m; ++i) {
        if (T.basis[i] < n) x[T.basis[i]] = T.t[i][N];
    }
    for (double& v : x) {
        if (std::abs(v) < 1e-12) v = 0.0;
        if (!std::isfinite(v)) {
            out.code = NoData::NonFinite;
            out.nodata_reason = "NODATA:non-finite:solution";
            return out;
        }
    }
    out.x = std::move(x);
    out.objective = dot(c, out.x);
    out.ok = true;
    return out;
}

} // namespace

/* ------------------------------------------------------------------ */
/* Linear algebra                                                     */
/* ------------------------------------------------------------------ */

Vec matmul_scalar(const Vec& A, const Vec& B, std::size_t M, std::size_t N,
                  std::size_t K) {
    Vec C(M * N, 0.0);
    for (std::size_t i = 0; i < M; ++i) {
        for (std::size_t j = 0; j < N; ++j) {
            double s = 0.0;
            for (std::size_t k = 0; k < K; ++k) s += A[i * K + k] * B[k * N + j];
            C[i * N + j] = s;
        }
    }
    return C;
}

CYBER_SCI_AVX2 Result<Vec> matmul(const Vec& A, const Vec& B, std::size_t M, std::size_t N,
                   std::size_t K) {
    if (M != 0 && K != 0 && A.size() != M * K) {
        return make_nodata<Vec>(NoData::DimensionMismatch, "A");
    }
    if (K != 0 && N != 0 && B.size() != K * N) {
        return make_nodata<Vec>(NoData::DimensionMismatch, "B");
    }
    if (A.size() != M * K || B.size() != K * N) {
        return make_nodata<Vec>(NoData::DimensionMismatch);
    }
    if (!all_finite(A) || !all_finite(B)) {
        return make_nodata<Vec>(NoData::NonFinite);
    }
    /* Scalar control: same per-output k-order as the 4-lane accumulator, so
     * the fallback is bit-identical to the AVX2 path. */
    if (!avx2_ok()) return make_ok(matmul_scalar(A, B, M, N, K));
    Vec C(M * N, 0.0);
    for (std::size_t i = 0; i < M; ++i) {
        std::size_t j = 0;
        for (; j + 4 <= N; j += 4) {
            __m256d acc = _mm256_setzero_pd();
            for (std::size_t k = 0; k < K; ++k) {
                const __m256d a = _mm256_set1_pd(A[i * K + k]);
                const __m256d b = _mm256_loadu_pd(&B[k * N + j]);
                acc = _mm256_add_pd(acc, _mm256_mul_pd(a, b));
            }
            _mm256_storeu_pd(&C[i * N + j], acc);
        }
        for (; j < N; ++j) {
            double s = 0.0;
            for (std::size_t k = 0; k < K; ++k) s += A[i * K + k] * B[k * N + j];
            C[i * N + j] = s;
        }
    }
    return make_ok(std::move(C));
}

Vec spmv_csr_scalar(const CsrMatrix& A, const Vec& x) {
    Vec y(A.rows, 0.0);
    for (std::size_t i = 0; i < A.rows; ++i) {
        const std::size_t p = A.row_ptr[i];
        const std::size_t e = A.row_ptr[i + 1];
        double acc[4] = {0.0, 0.0, 0.0, 0.0};
        std::size_t k = p;
        for (; k + 4 <= e; k += 4) {
            for (std::size_t l = 0; l < 4; ++l) {
                acc[l] += A.values[k + l] * x[A.col_idx[k + l]];
            }
        }
        double s = (acc[0] + acc[1]) + (acc[2] + acc[3]);
        for (; k < e; ++k) s += A.values[k] * x[A.col_idx[k]];
        y[i] = s;
    }
    return y;
}

CYBER_SCI_AVX2 Result<Vec> spmv_csr(const CsrMatrix& A, const Vec& x) {
    if (A.row_ptr.size() != A.rows + 1) {
        return make_nodata<Vec>(NoData::DimensionMismatch, "row_ptr");
    }
    if (A.col_idx.size() != A.values.size()) {
        return make_nodata<Vec>(NoData::DimensionMismatch, "nnz");
    }
    if (x.size() != A.cols) {
        return make_nodata<Vec>(NoData::DimensionMismatch, "x");
    }
    if (A.row_ptr.empty() || A.row_ptr[0] != 0 ||
        A.row_ptr[A.rows] != A.values.size()) {
        return make_nodata<Vec>(NoData::InvalidInput, "row_ptr-range");
    }
    for (std::size_t i = 0; i < A.rows; ++i) {
        if (A.row_ptr[i] > A.row_ptr[i + 1]) {
            return make_nodata<Vec>(NoData::InvalidInput, "row_ptr-order");
        }
    }
    for (std::uint32_t c : A.col_idx) {
        if (c >= A.cols) return make_nodata<Vec>(NoData::InvalidInput, "col-index");
    }
    if (!all_finite(x) || !all_finite(A.values)) {
        return make_nodata<Vec>(NoData::NonFinite);
    }
    /* Scalar control: identical 4-lane accumulation order and horizontal
     * reduction, so the fallback is bit-identical to the AVX2 path. */
    if (!avx2_ok()) return make_ok(spmv_csr_scalar(A, x));
    Vec y(A.rows, 0.0);
    for (std::size_t i = 0; i < A.rows; ++i) {
        const std::size_t p = A.row_ptr[i];
        const std::size_t e = A.row_ptr[i + 1];
        __m256d acc = _mm256_setzero_pd();
        std::size_t k = p;
        for (; k + 4 <= e; k += 4) {
            const __m256d v = _mm256_loadu_pd(&A.values[k]);
            const __m128i idx =
                _mm_loadu_si128(reinterpret_cast<const __m128i*>(&A.col_idx[k]));
            const __m256d xv = _mm256_i32gather_pd(x.data(), idx, 8);
            acc = _mm256_add_pd(acc, _mm256_mul_pd(v, xv));
        }
        alignas(32) double lanes[4];
        _mm256_store_pd(lanes, acc);
        double s = (lanes[0] + lanes[1]) + (lanes[2] + lanes[3]);
        for (; k < e; ++k) s += A.values[k] * x[A.col_idx[k]];
        y[i] = s;
    }
    return make_ok(std::move(y));
}

Result<Vec> cholesky(const Vec& A, std::size_t n) {
    if (A.size() != n * n) return make_nodata<Vec>(NoData::DimensionMismatch);
    if (!all_finite(A)) return make_nodata<Vec>(NoData::NonFinite);
    double scale = 1.0;
    for (double v : A) scale = std::max(scale, std::abs(v));
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j < i; ++j) {
            if (std::abs(A[i * n + j] - A[j * n + i]) > 1e-10 * scale) {
                return make_nodata<Vec>(NoData::InvalidInput, "not-symmetric");
            }
        }
    }
    Vec L(n * n, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j <= i; ++j) {
            double sum = A[i * n + j];
            for (std::size_t k = 0; k < j; ++k) sum -= L[i * n + k] * L[j * n + k];
            if (i == j) {
                if (!(sum > 0.0) || !std::isfinite(sum)) {
                    return make_nodata<Vec>(NoData::NotPositiveDefinite);
                }
                L[i * n + j] = std::sqrt(sum);
            } else {
                if (!(L[j * n + j] > 0.0)) {
                    return make_nodata<Vec>(NoData::NotPositiveDefinite);
                }
                L[i * n + j] = sum / L[j * n + j];
            }
        }
    }
    return make_ok(std::move(L));
}

Result<Vec> lu_solve(const Vec& A, const Vec& b, std::size_t n) {
    if (A.size() != n * n || b.size() != n) {
        return make_nodata<Vec>(NoData::DimensionMismatch);
    }
    if (!all_finite(A) || !all_finite(b)) return make_nodata<Vec>(NoData::NonFinite);
    Vec x;
    if (!lu_factor_solve(A, b, n, x)) return make_nodata<Vec>(NoData::Singular);
    return make_ok(std::move(x));
}

EigenResult jacobi_eigen(const Vec& A, std::size_t n, double tol,
                        std::size_t max_sweeps) {
    EigenResult out;
    if (A.size() != n * n || n == 0) {
        out.code = NoData::DimensionMismatch;
        out.nodata_reason = "NODATA:dimension-mismatch";
        return out;
    }
    if (!all_finite(A)) {
        out.code = NoData::NonFinite;
        out.nodata_reason = "NODATA:non-finite";
        return out;
    }
    double scale = 1.0;
    for (double v : A) scale = std::max(scale, std::abs(v));
    Vec S = A;
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j < i; ++j) {
            if (std::abs(S[i * n + j] - S[j * n + i]) > 1e-10 * scale) {
                out.code = NoData::InvalidInput;
                out.nodata_reason = "NODATA:invalid-input:not-symmetric";
                return out;
            }
            const double avg = 0.5 * (S[i * n + j] + S[j * n + i]);
            S[i * n + j] = avg;
            S[j * n + i] = avg;
        }
    }
    Vec V(n * n, 0.0);
    for (std::size_t i = 0; i < n; ++i) V[i * n + i] = 1.0;
    if (max_sweeps == 0) max_sweeps = 100 * n * n;

    for (std::size_t sweep = 0; sweep < max_sweeps; ++sweep) {
        double off = 0.0;
        for (std::size_t p = 0; p < n; ++p) {
            for (std::size_t q = p + 1; q < n; ++q) off += S[p * n + q] * S[p * n + q];
        }
        if (std::sqrt(off) <= tol * scale) {
            out.values.resize(n);
            for (std::size_t i = 0; i < n; ++i) out.values[i] = S[i * n + i];
            out.vectors = std::move(V);
            out.ok = true;
            return out;
        }
        for (std::size_t p = 0; p < n; ++p) {
            for (std::size_t q = p + 1; q < n; ++q) {
                const double apq = S[p * n + q];
                if (std::abs(apq) <= 1e-300) continue;
                const double app = S[p * n + p];
                const double aqq = S[q * n + q];
                const double theta = (aqq - app) / (2.0 * apq);
                const double t = (theta >= 0 ? 1.0 : -1.0) /
                                 (std::abs(theta) + std::sqrt(theta * theta + 1.0));
                const double c = 1.0 / std::sqrt(t * t + 1.0);
                const double s = t * c;
                for (std::size_t k = 0; k < n; ++k) {
                    const double skp = S[k * n + p];
                    const double skq = S[k * n + q];
                    S[k * n + p] = c * skp - s * skq;
                    S[k * n + q] = s * skp + c * skq;
                }
                for (std::size_t k = 0; k < n; ++k) {
                    const double spk = S[p * n + k];
                    const double sqk = S[q * n + k];
                    S[p * n + k] = c * spk - s * sqk;
                    S[q * n + k] = s * spk + c * sqk;
                }
                for (std::size_t k = 0; k < n; ++k) {
                    const double vkp = V[k * n + p];
                    const double vkq = V[k * n + q];
                    V[k * n + p] = c * vkp - s * vkq;
                    V[k * n + q] = s * vkp + c * vkq;
                }
            }
        }
    }
    out.code = NoData::NotConverged;
    out.nodata_reason = "NODATA:not-converged";
    return out;
}

Result<Vec> conjugate_gradient(const Vec& A, const Vec& b, std::size_t n,
                               double tol, std::size_t max_iter) {
    if (A.size() != n * n || b.size() != n) {
        return make_nodata<Vec>(NoData::DimensionMismatch);
    }
    if (!all_finite(A) || !all_finite(b)) return make_nodata<Vec>(NoData::NonFinite);
    if (!(tol > 0.0)) return make_nodata<Vec>(NoData::InvalidInput, "tol");
    if (max_iter == 0) max_iter = 20 * n;
    Vec x(n, 0.0);
    Vec r = b;
    Vec p = r;
    double rsold = dot(r, r);
    if (std::sqrt(rsold) <= tol) return make_ok(std::move(x));
    for (std::size_t it = 0; it < max_iter; ++it) {
        Vec Ap(n, 0.0);
        for (std::size_t i = 0; i < n; ++i) {
            double s = 0.0;
            for (std::size_t j = 0; j < n; ++j) s += A[i * n + j] * p[j];
            Ap[i] = s;
        }
        const double pAp = dot(p, Ap);
        if (!(pAp > 0.0) || !std::isfinite(pAp)) {
            return make_nodata<Vec>(NoData::NotPositiveDefinite);
        }
        const double alpha = rsold / pAp;
        for (std::size_t i = 0; i < n; ++i) {
            x[i] += alpha * p[i];
            r[i] -= alpha * Ap[i];
        }
        const double rsnew = dot(r, r);
        if (!std::isfinite(rsnew)) return make_nodata<Vec>(NoData::NonFinite);
        if (std::sqrt(rsnew) <= tol) return make_ok(std::move(x));
        const double beta = rsnew / rsold;
        for (std::size_t i = 0; i < n; ++i) p[i] = r[i] + beta * p[i];
        rsold = rsnew;
    }
    return make_nodata<Vec>(NoData::NotConverged);
}

/* ------------------------------------------------------------------ */
/* Spectral / Krylov                                                  */
/* ------------------------------------------------------------------ */

namespace {

constexpr double kPi = 3.141592653589793238462643383279502884;

/* Structural validation shared by the scalar oracle and the AVX2 path. */
bool csr_ok(const CsrMatrix& A, std::size_t xsize) noexcept {
    if (A.row_ptr.size() != A.rows + 1) return false;
    if (A.col_idx.size() != A.values.size()) return false;
    if (xsize != A.cols) return false;
    if (A.row_ptr.empty() || A.row_ptr[0] != 0 ||
        A.row_ptr[A.rows] != A.values.size()) {
        return false;
    }
    for (std::size_t i = 0; i < A.rows; ++i) {
        if (A.row_ptr[i] > A.row_ptr[i + 1]) return false;
    }
    for (std::uint32_t c : A.col_idx) {
        if (c >= A.cols) return false;
    }
    return all_finite(A.values);
}

/* Chebyshev coefficient of the low-pass series (see the header contract). */
double cheb_coeff(std::size_t k) noexcept {
    if (k == 0) return 1.0;
    const double kk = static_cast<double>(k);
    return (4.0 / kPi) * (-std::sin(kk * kPi / 2.0) / kk);
}

/*
 * Shared Lanczos core. `spmv` maps (A, v) -> A v and is either the AVX2
 * spmv_csr or the bit-identical scalar oracle. Everything else (dot, axpy,
 * reorthogonalisation) is deterministic scalar arithmetic, so the two paths
 * agree bit-for-bit on this build.
 */
template <class Spmv>
LanczosResult lanczos_core(const CsrMatrix& A, const Vec& v0, std::size_t m,
                           double tol, Spmv spmv) {
    LanczosResult out;
    const std::size_t n = A.rows;
    if (n == 0 || A.cols != n || v0.size() != n || m == 0 || !(tol > 0.0) ||
        !csr_ok(A, n) || !all_finite(v0)) {
        out.breakdown = true;
        return out;
    }
    const double v0n = norm2(v0);
    if (!(v0n > 0.0)) {
        out.breakdown = true;
        return out;
    }

    std::vector<Vec> q;
    q.reserve(std::min(m, n) + 1);
    Vec q0 = v0;
    for (double& v : q0) v /= v0n;
    q.push_back(std::move(q0));

    const std::size_t maxit = std::min(m, n);
    for (std::size_t j = 0; j < maxit; ++j) {
        Vec w = spmv(A, q[j]);
        const double anorm = norm2(w);
        const double a = dot(w, q[j]);
        for (std::size_t i = 0; i < n; ++i) w[i] -= a * q[j][i];
        if (j > 0) {
            const double bprev = out.beta[j - 1];
            for (std::size_t i = 0; i < n; ++i) w[i] -= bprev * q[j - 1][i];
        }
        /* Two-pass full reorthogonalisation (a single pass loses accuracy
         * once the Krylov basis starts to lose orthogonality). */
        for (int pass = 0; pass < 2; ++pass) {
            for (std::size_t i = 0; i <= j; ++i) {
                const double c = dot(q[i], w);
                if (c == 0.0) continue;
                for (std::size_t k = 0; k < n; ++k) w[k] -= c * q[i][k];
            }
        }
        const double b = norm2(w);
        out.alpha.push_back(a);
        out.beta.push_back(b);
        ++out.iterations;
        if (!(b > tol * std::max(1.0, anorm))) {
            /* Invariant subspace: no q_{j+1} exists. */
            out.breakdown = true;
            break;
        }
        Vec qn(n);
        for (std::size_t i = 0; i < n; ++i) qn[i] = w[i] / b;
        q.push_back(std::move(qn));
    }
    out.q = std::move(q);

    const std::size_t k = out.iterations;
    if (k > 0) {
        Vec T(k * k, 0.0);
        for (std::size_t i = 0; i < k; ++i) {
            T[i * k + i] = out.alpha[i];
            if (i + 1 < k) {
                T[i * k + (i + 1)] = out.beta[i];
                T[(i + 1) * k + i] = out.beta[i];
            }
        }
        const EigenResult e = jacobi_eigen(T, k);
        if (e.ok) {
            out.ritz = e.values;
            std::sort(out.ritz.begin(), out.ritz.end());
        }
    }
    return out;
}

template <class Spmv>
Vec chebyshev_core(const CsrMatrix& A, const Vec& x, std::size_t degree,
                   double lo, double hi, Spmv spmv) {
    if (!std::isfinite(lo) || !std::isfinite(hi) || !(hi > lo)) return {};
    if (!csr_ok(A, x.size()) || !all_finite(x)) return {};
    if (degree == 0) return x;

    const double span = hi - lo;
    const double shift = lo + hi;
    const std::size_t n = x.size();
    const auto tA = [&](const Vec& v) {
        const Vec Av = spmv(A, v);
        Vec out(n);
        for (std::size_t i = 0; i < n; ++i) {
            out[i] = (2.0 * Av[i] - shift * v[i]) / span;
        }
        return out;
    };

    Vec tm2 = x; /* T_0 */
    Vec y(n, 0.0);
    for (std::size_t i = 0; i < n; ++i) y[i] = cheb_coeff(0) * tm2[i];
    Vec tm1 = tA(x); /* T_1 */
    {
        const double c1 = cheb_coeff(1);
        for (std::size_t i = 0; i < n; ++i) y[i] += c1 * tm1[i];
    }
    for (std::size_t k = 2; k <= degree; ++k) {
        const Vec tTm1 = tA(tm1);
        Vec tk(n);
        for (std::size_t i = 0; i < n; ++i) tk[i] = 2.0 * tTm1[i] - tm2[i];
        const double ck = cheb_coeff(k);
        if (ck != 0.0) {
            for (std::size_t i = 0; i < n; ++i) y[i] += ck * tk[i];
        }
        tm2 = std::move(tm1);
        tm1 = std::move(tk);
    }
    return y;
}

} // namespace

LanczosResult lanczos(const CsrMatrix& A, const std::vector<double>& v0,
                      std::size_t m, double tol) {
    const auto spmv = [](const CsrMatrix& M, const Vec& v) {
        const Result<Vec> r = spmv_csr(M, v);
        return r.ok ? r.value : Vec{};
    };
    return lanczos_core(A, v0, m, tol, spmv);
}

LanczosResult lanczos_scalar(const CsrMatrix& A, const std::vector<double>& v0,
                             std::size_t m, double tol) {
    const auto spmv = [](const CsrMatrix& M, const Vec& v) {
        return spmv_csr_scalar(M, v);
    };
    return lanczos_core(A, v0, m, tol, spmv);
}

std::vector<double> chebyshev_filter(const CsrMatrix& A,
                                    const std::vector<double>& x,
                                    std::size_t degree, double lo, double hi) {
    const auto spmv = [](const CsrMatrix& M, const Vec& v) {
        const Result<Vec> r = spmv_csr(M, v);
        return r.ok ? r.value : Vec{};
    };
    return chebyshev_core(A, x, degree, lo, hi, spmv);
}

std::vector<double> chebyshev_filter_scalar(const CsrMatrix& A,
                                           const std::vector<double>& x,
                                           std::size_t degree, double lo,
                                           double hi) {
    const auto spmv = [](const CsrMatrix& M, const Vec& v) {
        return spmv_csr_scalar(M, v);
    };
    return chebyshev_core(A, x, degree, lo, hi, spmv);
}

RmtEdge marchenko_pastur_edge(std::size_t n, std::size_t dims, double sigma,
                              double observed_max) {
    RmtEdge e;
    e.observed_max = observed_max;
    if (n == 0 || dims == 0 || !(sigma > 0.0) || !std::isfinite(sigma)) {
        e.mp_upper = std::numeric_limits<double>::quiet_NaN();
        e.ratio = std::numeric_limits<double>::quiet_NaN();
        e.above_noise = false;
        return e;
    }
    /* lambda_+ = sigma^2 (1 + sqrt(p/n))^2 */
    const double root = std::sqrt(static_cast<double>(dims) /
                                  static_cast<double>(n));
    e.mp_upper = sigma * sigma * (1.0 + root) * (1.0 + root);
    e.ratio = observed_max / e.mp_upper;
    /* Finite-size guard: the edge fluctuation is O(n^{-2/3}) (Tracy-Widom).
     * We do not model the TW law, only this scale, so a value inside the
     * guard is reported as not-above-noise (ambiguous), never as certified
     * noise. */
    const double guard = 1.0 + 3.0 * std::pow(static_cast<double>(n), -2.0 / 3.0);
    e.above_noise = observed_max > e.mp_upper * guard;
    return e;
}

/* ------------------------------------------------------------------ */
/* ODE                                                                */
/* ------------------------------------------------------------------ */

OdeResult rk4(const OdeFunc& f, const Vec& y0, double t0, double t1, double h) {
    if (!(h > 0.0) || !std::isfinite(h) || !std::isfinite(t0) ||
        !std::isfinite(t1) || t1 < t0) {
        return ode_fail(NoData::InvalidInput);
    }
    if (!all_finite(y0)) return ode_fail(NoData::NonFinite, "y0");
    Vec y = y0;
    double t = t0;
    double last = 0.0;
    std::size_t steps = 0;
    while (t < t1) {
        const double step = std::min(h, t1 - t);
        if (!(step > 0.0)) break;
        const Vec k1 = f(t, y);
        if (k1.size() != y.size() || !all_finite(k1)) return ode_fail(NoData::NonFinite, "k1");
        Vec yt(y.size());
        for (std::size_t i = 0; i < y.size(); ++i) yt[i] = y[i] + 0.5 * step * k1[i];
        const Vec k2 = f(t + 0.5 * step, yt);
        if (k2.size() != y.size() || !all_finite(k2)) return ode_fail(NoData::NonFinite, "k2");
        for (std::size_t i = 0; i < y.size(); ++i) yt[i] = y[i] + 0.5 * step * k2[i];
        const Vec k3 = f(t + 0.5 * step, yt);
        if (k3.size() != y.size() || !all_finite(k3)) return ode_fail(NoData::NonFinite, "k3");
        for (std::size_t i = 0; i < y.size(); ++i) yt[i] = y[i] + step * k3[i];
        const Vec k4 = f(t + step, yt);
        if (k4.size() != y.size() || !all_finite(k4)) return ode_fail(NoData::NonFinite, "k4");
        for (std::size_t i = 0; i < y.size(); ++i) {
            y[i] += step / 6.0 * (k1[i] + 2.0 * k2[i] + 2.0 * k3[i] + k4[i]);
        }
        if (!all_finite(y)) return ode_fail(NoData::NonFinite, "state");
        t += step;
        last = step;
        ++steps;
        if (steps > 100000000) return ode_fail(NoData::NotConverged, "step-limit");
    }
    OdeResult r;
    r.y = std::move(y);
    r.h_last = last;
    r.steps = steps;
    r.ok = true;
    return r;
}

OdeResult rkf45(const OdeFunc& f, const Vec& y0, double t0, double t1,
                double h_init, double tol, double h_min, double h_max) {
    if (!(h_init > 0.0) || !(tol > 0.0) || !(h_min > 0.0) || !(h_max >= h_min) ||
        !std::isfinite(t0) || !std::isfinite(t1) || t1 < t0) {
        return ode_fail(NoData::InvalidInput);
    }
    if (!all_finite(y0)) return ode_fail(NoData::NonFinite, "y0");
    Vec y = y0;
    double t = t0;
    double h = std::min(h_init, h_max);
    double last = 0.0;
    std::size_t steps = 0;
    std::size_t rejects = 0;
    while (t < t1) {
        if (h < h_min) return ode_fail(NoData::StepUnderflow);
        double step = std::min(h, t1 - t);
        if (!(step > 0.0)) break;

        const Vec k1 = f(t, y);
        if (k1.size() != y.size() || !all_finite(k1)) return ode_fail(NoData::NonFinite, "k1");
        Vec yt(y.size());
        for (std::size_t i = 0; i < y.size(); ++i) yt[i] = y[i] + step * (0.25 * k1[i]);
        const Vec k2 = f(t + step * 0.25, yt);
        if (k2.size() != y.size() || !all_finite(k2)) return ode_fail(NoData::NonFinite, "k2");
        for (std::size_t i = 0; i < y.size(); ++i) {
            yt[i] = y[i] + step * (3.0 / 32.0 * k1[i] + 9.0 / 32.0 * k2[i]);
        }
        const Vec k3 = f(t + step * 3.0 / 8.0, yt);
        if (k3.size() != y.size() || !all_finite(k3)) return ode_fail(NoData::NonFinite, "k3");
        for (std::size_t i = 0; i < y.size(); ++i) {
            yt[i] = y[i] + step * (1932.0 / 2197.0 * k1[i] - 7200.0 / 2197.0 * k2[i] +
                                  7296.0 / 2197.0 * k3[i]);
        }
        const Vec k4 = f(t + step * 12.0 / 13.0, yt);
        if (k4.size() != y.size() || !all_finite(k4)) return ode_fail(NoData::NonFinite, "k4");
        for (std::size_t i = 0; i < y.size(); ++i) {
            yt[i] = y[i] + step * (439.0 / 216.0 * k1[i] - 8.0 * k2[i] +
                                  3680.0 / 513.0 * k3[i] - 845.0 / 4104.0 * k4[i]);
        }
        const Vec k5 = f(t + step, yt);
        if (k5.size() != y.size() || !all_finite(k5)) return ode_fail(NoData::NonFinite, "k5");
        for (std::size_t i = 0; i < y.size(); ++i) {
            yt[i] = y[i] + step * (-8.0 / 27.0 * k1[i] + 2.0 * k2[i] -
                                  3544.0 / 2565.0 * k3[i] + 1859.0 / 4104.0 * k4[i] -
                                  11.0 / 40.0 * k5[i]);
        }
        const Vec k6 = f(t + step * 0.5, yt);
        if (k6.size() != y.size() || !all_finite(k6)) return ode_fail(NoData::NonFinite, "k6");

        Vec y4(y.size());
        Vec y5(y.size());
        double err = 0.0;
        for (std::size_t i = 0; i < y.size(); ++i) {
            y4[i] = y[i] + step * (25.0 / 216.0 * k1[i] + 1408.0 / 2565.0 * k3[i] +
                                  2197.0 / 4104.0 * k4[i] - 0.2 * k5[i]);
            y5[i] = y[i] + step * (16.0 / 135.0 * k1[i] + 6656.0 / 12825.0 * k3[i] +
                                  28561.0 / 56430.0 * k4[i] - 9.0 / 50.0 * k5[i] +
                                  2.0 / 55.0 * k6[i]);
            const double scale = tol * (1.0 + std::max(std::abs(y[i]), std::abs(y5[i])));
            err = std::max(err, std::abs(y5[i] - y4[i]) / scale);
        }
        if (!std::isfinite(err)) return ode_fail(NoData::NonFinite, "error");

        if (err <= 1.0) {
            y = y5;
            t += step;
            last = step;
            ++steps;
            const double factor = err > 0.0 ? 0.9 * std::pow(1.0 / err, 0.2) : 5.0;
            h = std::min(h_max, step * std::clamp(factor, 0.2, 5.0));
        } else {
            const double factor = 0.9 * std::pow(1.0 / std::max(err, 1e-16), 0.2);
            h = step * std::clamp(factor, 0.1, 0.5);
            ++rejects;
            if (rejects > 10000000) return ode_fail(NoData::NotConverged, "reject-limit");
        }
        if (steps > 10000000) return ode_fail(NoData::NotConverged, "step-limit");
    }
    OdeResult r;
    r.y = std::move(y);
    r.h_last = last;
    r.steps = steps;
    r.ok = true;
    return r;
}

OdeResult implicit_euler(const OdeFunc& f, const Vec& y0, double t0, double t1,
                         double h, double newton_tol, std::size_t max_newton) {
    if (!(h > 0.0) || !(newton_tol > 0.0) || max_newton == 0 ||
        !std::isfinite(t0) || !std::isfinite(t1) || t1 < t0) {
        return ode_fail(NoData::InvalidInput);
    }
    if (!all_finite(y0)) return ode_fail(NoData::NonFinite, "y0");
    const std::size_t n = y0.size();
    Vec y = y0;
    double t = t0;
    double last = 0.0;
    std::size_t steps = 0;
    while (t < t1) {
        const double step = std::min(h, t1 - t);
        if (!(step > 0.0)) break;
        const double tn = t + step;
        Vec yn = y;
        bool converged = false;
        for (std::size_t it = 0; it < max_newton; ++it) {
            const Vec fy = f(tn, yn);
            if (fy.size() != n || !all_finite(fy)) return ode_fail(NoData::NonFinite, "f");
            Vec g(n);
            for (std::size_t i = 0; i < n; ++i) g[i] = yn[i] - y[i] - step * fy[i];
            if (norm_inf(g) <= newton_tol) {
                converged = true;
                break;
            }
            Vec J(n * n, 0.0);
            for (std::size_t j = 0; j < n; ++j) {
                const double delta = 1e-7 * (1.0 + std::abs(yn[j]));
                Vec yp = yn;
                Vec ym = yn;
                yp[j] += delta;
                ym[j] -= delta;
                const Vec fp = f(tn, yp);
                const Vec fm = f(tn, ym);
                if (fp.size() != n || fm.size() != n || !all_finite(fp) || !all_finite(fm)) {
                    return ode_fail(NoData::NonFinite, "jacobian");
                }
                for (std::size_t i = 0; i < n; ++i) {
                    const double df = (fp[i] - fm[i]) / (2.0 * delta);
                    J[i * n + j] = (i == j ? 1.0 : 0.0) - step * df;
                }
            }
            Vec rhs(n);
            for (std::size_t i = 0; i < n; ++i) rhs[i] = -g[i];
            Vec delta;
            if (!lu_factor_solve(J, rhs, n, delta)) {
                return ode_fail(NoData::Singular, "jacobian");
            }
            for (std::size_t i = 0; i < n; ++i) yn[i] += delta[i];
            if (!all_finite(yn)) return ode_fail(NoData::NonFinite, "newton");
        }
        if (!converged) return ode_fail(NoData::NewtonFailed);
        y = std::move(yn);
        t = tn;
        last = step;
        ++steps;
        if (steps > 100000000) return ode_fail(NoData::NotConverged, "step-limit");
    }
    OdeResult r;
    r.y = std::move(y);
    r.h_last = last;
    r.steps = steps;
    r.ok = true;
    return r;
}

/* ------------------------------------------------------------------ */
/* FFT                                                                */
/* ------------------------------------------------------------------ */

Result<std::vector<Complex>> fft(const std::vector<Complex>& x) {
    return fft_impl(x, false);
}

Result<std::vector<Complex>> ifft(const std::vector<Complex>& x) {
    return fft_impl(x, true);
}

Result<std::vector<Complex>> rfft(const Vec& x) {
    if (x.empty() || (x.size() & (x.size() - 1)) != 0) {
        return make_nodata<std::vector<Complex>>(x.empty() ? NoData::InvalidInput
                                                          : NoData::NotPowerOfTwo);
    }
    if (!all_finite(x)) return make_nodata<std::vector<Complex>>(NoData::NonFinite);
    std::vector<Complex> c(x.size());
    for (std::size_t i = 0; i < x.size(); ++i) c[i] = Complex(x[i], 0.0);
    auto r = fft(c);
    if (!r.ok) return r;
    r.value.resize(x.size() / 2 + 1);
    return r;
}

Result<Vec> irfft(const std::vector<Complex>& x, std::size_t n) {
    if (n == 0 || (n & (n - 1)) != 0) {
        return make_nodata<Vec>(n == 0 ? NoData::InvalidInput : NoData::NotPowerOfTwo);
    }
    if (x.size() != n / 2 + 1) return make_nodata<Vec>(NoData::DimensionMismatch);
    std::vector<Complex> full(n, Complex(0.0, 0.0));
    full[0] = x[0];
    for (std::size_t k = 1; k < n / 2; ++k) {
        full[k] = x[k];
        full[n - k] = std::conj(x[k]);
    }
    if (n > 1) full[n / 2] = x[n / 2];
    auto r = ifft(full);
    if (!r.ok) return make_nodata<Vec>(r.code, r.nodata_reason);
    Vec out(n);
    for (std::size_t i = 0; i < n; ++i) out[i] = r.value[i].real();
    return make_ok(std::move(out));
}

/* ------------------------------------------------------------------ */
/* Monte Carlo                                                        */
/* ------------------------------------------------------------------ */

Xoshiro256::Xoshiro256(std::uint64_t seed) noexcept {
    std::uint64_t z = seed;
    for (int i = 0; i < 4; ++i) {
        z += 0x9e3779b97f4a7c15ULL;
        std::uint64_t x = z;
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
        x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
        s[i] = x ^ (x >> 31);
    }
}

std::uint64_t Xoshiro256::next_u64() noexcept {
    const std::uint64_t result = rotl64(s[1] * 5, 7) * 9;
    const std::uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotl64(s[3], 45);
    return result;
}

double Xoshiro256::uniform() noexcept {
    return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
}

namespace {

McResult mc_fail(NoData code, const std::string& detail = {}) {
    McResult r;
    r.code = code;
    r.nodata_reason = std::string("NODATA:") + to_string(code);
    if (!detail.empty()) r.nodata_reason += ":" + detail;
    return r;
}

McResult mc_finish(double mean, double m2, std::size_t n, std::size_t samples) {
    McResult r;
    r.mean = mean;
    r.samples = samples;
    if (n < 2) return mc_fail(NoData::InvalidInput, "samples");
    r.stderr = std::sqrt(std::max(0.0, m2 / static_cast<double>(n - 1)) /
                         static_cast<double>(n));
    if (!std::isfinite(r.mean) || !std::isfinite(r.stderr)) {
        return mc_fail(NoData::NonFinite);
    }
    r.ok = true;
    return r;
}

} // namespace

McResult mc_integrate(const std::function<double(double)>& f, double a,
                      double b, std::size_t n, Xoshiro256& rng) {
    if (n < 2 || !std::isfinite(a) || !std::isfinite(b) || a == b) {
        return mc_fail(NoData::InvalidInput);
    }
    const double width = b - a;
    double mean = 0.0;
    double m2 = 0.0;
    std::size_t count = 0;
    for (std::size_t i = 0; i < n; ++i) {
        const double u = rng.uniform();
        const double g = width * f(a + width * u);
        if (!std::isfinite(g)) return mc_fail(NoData::NonFinite, "sample");
        ++count;
        const double d = g - mean;
        mean += d / static_cast<double>(count);
        m2 += d * (g - mean);
    }
    return mc_finish(mean, m2, count, count);
}

McResult mc_integrate_antithetic(const std::function<double(double)>& f, double a,
                                 double b, std::size_t n, Xoshiro256& rng) {
    if (n < 2 || (n % 2) != 0 || !std::isfinite(a) || !std::isfinite(b) || a == b) {
        return mc_fail(NoData::InvalidInput);
    }
    const double width = b - a;
    const std::size_t pairs = n / 2;
    double mean = 0.0;
    double m2 = 0.0;
    std::size_t count = 0;
    for (std::size_t i = 0; i < pairs; ++i) {
        const double u = rng.uniform();
        const double g1 = width * f(a + width * u);
        const double g2 = width * f(a + width * (1.0 - u));
        if (!std::isfinite(g1) || !std::isfinite(g2)) {
            return mc_fail(NoData::NonFinite, "sample");
        }
        const double g = 0.5 * (g1 + g2);
        ++count;
        const double d = g - mean;
        mean += d / static_cast<double>(count);
        m2 += d * (g - mean);
    }
    return mc_finish(mean, m2, count, n);
}

/* ------------------------------------------------------------------ */
/* Optimisation                                                       */
/* ------------------------------------------------------------------ */

Result<Vec> gradient_descent(const ScalarFunc& f, const GradFunc& grad,
                             const Vec& x0, double lr, std::size_t max_iter,
                             double tol) {
    if (x0.empty() || !(lr > 0.0) || max_iter == 0 || !(tol > 0.0)) {
        return make_nodata<Vec>(NoData::InvalidInput);
    }
    if (!all_finite(x0)) return make_nodata<Vec>(NoData::NonFinite);
    Vec x = x0;
    for (std::size_t it = 0; it < max_iter; ++it) {
        const Vec g = grad(x);
        if (g.size() != x.size() || !all_finite(g)) {
            return make_nodata<Vec>(NoData::NonFinite, "gradient");
        }
        if (norm2(g) <= tol) return make_ok(std::move(x));
        for (std::size_t i = 0; i < x.size(); ++i) x[i] -= lr * g[i];
        if (!all_finite(x)) return make_nodata<Vec>(NoData::NonFinite, "iterate");
        const double fx = f(x);
        if (!std::isfinite(fx)) return make_nodata<Vec>(NoData::NonFinite, "objective");
    }
    return make_nodata<Vec>(NoData::NotConverged);
}

Result<Vec> adam(const ScalarFunc& f, const GradFunc& grad, const Vec& x0,
                 double lr, std::size_t max_iter, double tol) {
    if (x0.empty() || !(lr > 0.0) || max_iter == 0 || !(tol > 0.0)) {
        return make_nodata<Vec>(NoData::InvalidInput);
    }
    if (!all_finite(x0)) return make_nodata<Vec>(NoData::NonFinite);
    constexpr double beta1 = 0.9;
    constexpr double beta2 = 0.999;
    constexpr double eps = 1e-8;
    Vec x = x0;
    Vec m(x.size(), 0.0);
    Vec v(x.size(), 0.0);
    double b1 = 1.0;
    double b2 = 1.0;
    for (std::size_t it = 0; it < max_iter; ++it) {
        const Vec g = grad(x);
        if (g.size() != x.size() || !all_finite(g)) {
            return make_nodata<Vec>(NoData::NonFinite, "gradient");
        }
        if (norm2(g) <= tol) return make_ok(std::move(x));
        b1 *= beta1;
        b2 *= beta2;
        for (std::size_t i = 0; i < x.size(); ++i) {
            m[i] = beta1 * m[i] + (1.0 - beta1) * g[i];
            v[i] = beta2 * v[i] + (1.0 - beta2) * g[i] * g[i];
            const double mhat = m[i] / (1.0 - b1);
            const double vhat = v[i] / (1.0 - b2);
            x[i] -= lr * mhat / (std::sqrt(vhat) + eps);
        }
        if (!all_finite(x)) return make_nodata<Vec>(NoData::NonFinite, "iterate");
        const double fx = f(x);
        if (!std::isfinite(fx)) return make_nodata<Vec>(NoData::NonFinite, "objective");
    }
    return make_nodata<Vec>(NoData::NotConverged);
}

Result<Vec> nelder_mead(const ScalarFunc& f, const Vec& x0, std::size_t max_iter,
                       double tol) {
    const std::size_t n = x0.size();
    if (n == 0 || max_iter == 0 || !(tol > 0.0)) {
        return make_nodata<Vec>(NoData::InvalidInput);
    }
    if (!all_finite(x0)) return make_nodata<Vec>(NoData::NonFinite);
    std::vector<Vec> simplex(n + 1, x0);
    for (std::size_t i = 0; i < n; ++i) {
        const double d = x0[i] != 0.0 ? 0.05 * x0[i] : 0.00025;
        simplex[i + 1][i] += d;
    }
    std::vector<double> fv(n + 1, 0.0);
    for (std::size_t i = 0; i <= n; ++i) {
        fv[i] = f(simplex[i]);
        if (!std::isfinite(fv[i])) return make_nodata<Vec>(NoData::NonFinite, "objective");
    }
    std::vector<std::size_t> order(n + 1);
    std::iota(order.begin(), order.end(), 0);
    const auto sort_simplex = [&]() {
        std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
            if (fv[a] != fv[b]) return fv[a] < fv[b];
            return a < b;
        });
        std::vector<Vec> s2(n + 1);
        std::vector<double> f2(n + 1);
        for (std::size_t i = 0; i <= n; ++i) {
            s2[i] = simplex[order[i]];
            f2[i] = fv[order[i]];
        }
        simplex.swap(s2);
        fv.swap(f2);
    };
    sort_simplex();

    for (std::size_t it = 0; it < max_iter; ++it) {
        double spread = 0.0;
        for (std::size_t i = 1; i <= n; ++i) spread = std::max(spread, std::abs(fv[i] - fv[0]));
        double diam = 0.0;
        for (std::size_t i = 1; i <= n; ++i) {
            double d2 = 0.0;
            for (std::size_t j = 0; j < n; ++j) {
                const double d = simplex[i][j] - simplex[0][j];
                d2 += d * d;
            }
            diam = std::max(diam, std::sqrt(d2));
        }
        if (spread <= tol && diam <= tol) return make_ok(simplex[0]);

        Vec centroid(n, 0.0);
        for (std::size_t i = 0; i < n; ++i) {
            for (std::size_t j = 0; j < n; ++j) centroid[j] += simplex[i][j];
        }
        for (std::size_t j = 0; j < n; ++j) centroid[j] /= static_cast<double>(n);

        Vec reflected(n);
        for (std::size_t j = 0; j < n; ++j) reflected[j] = centroid[j] + (centroid[j] - simplex[n][j]);
        const double fr = f(reflected);
        if (!std::isfinite(fr)) return make_nodata<Vec>(NoData::NonFinite, "objective");

        if (fr < fv[0]) {
            Vec expanded(n);
            for (std::size_t j = 0; j < n; ++j) expanded[j] = centroid[j] + 2.0 * (centroid[j] - simplex[n][j]);
            const double fe = f(expanded);
            if (!std::isfinite(fe)) return make_nodata<Vec>(NoData::NonFinite, "objective");
            if (fe < fr) {
                simplex[n] = expanded;
                fv[n] = fe;
            } else {
                simplex[n] = reflected;
                fv[n] = fr;
            }
        } else if (fr < fv[n - 1]) {
            simplex[n] = reflected;
            fv[n] = fr;
        } else {
            Vec contracted(n);
            if (fr < fv[n]) {
                for (std::size_t j = 0; j < n; ++j) contracted[j] = centroid[j] + 0.5 * (reflected[j] - centroid[j]);
            } else {
                for (std::size_t j = 0; j < n; ++j) contracted[j] = centroid[j] + 0.5 * (simplex[n][j] - centroid[j]);
            }
            const double fc = f(contracted);
            if (!std::isfinite(fc)) return make_nodata<Vec>(NoData::NonFinite, "objective");
            if (fc < std::min(fr, fv[n])) {
                simplex[n] = contracted;
                fv[n] = fc;
            } else {
                for (std::size_t i = 1; i <= n; ++i) {
                    for (std::size_t j = 0; j < n; ++j) {
                        simplex[i][j] = simplex[0][j] + 0.5 * (simplex[i][j] - simplex[0][j]);
                    }
                    fv[i] = f(simplex[i]);
                    if (!std::isfinite(fv[i])) return make_nodata<Vec>(NoData::NonFinite, "objective");
                }
            }
        }
        sort_simplex();
    }
    return make_nodata<Vec>(NoData::NotConverged);
}

double qubo_energy(const Qubo& p, const std::vector<int>& x) {
    double e = 0.0;
    for (std::size_t i = 0; i < p.n; ++i) {
        if (x[i] == 0) continue;
        for (std::size_t j = 0; j < p.n; ++j) {
            if (x[j] == 0) continue;
            e += p.q[i * p.n + j];
        }
    }
    return e;
}

double qubo_brute_force_best(const Qubo& p, std::vector<int>* best_x) {
    if (p.n == 0 || p.n > 24 || p.q.size() != p.n * p.n) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    double best = std::numeric_limits<double>::infinity();
    std::vector<int> x(p.n, 0);
    std::vector<int> bx(p.n, 0);
    const std::uint64_t total = std::uint64_t{1} << p.n;
    for (std::uint64_t mask = 0; mask < total; ++mask) {
        for (std::size_t i = 0; i < p.n; ++i) x[i] = static_cast<int>((mask >> i) & 1u);
        const double e = qubo_energy(p, x);
        if (e < best) {
            best = e;
            bx = x;
        }
    }
    if (best_x) *best_x = std::move(bx);
    return best;
}

SaResult simulated_annealing_qubo(const Qubo& p, std::uint64_t seed,
                                  std::size_t sweeps, double t_start,
                                  double t_end, double best_known_energy) {
    SaResult out;
    out.best_known_energy = best_known_energy;
    if (p.n == 0 || p.q.size() != p.n * p.n || sweeps == 0 ||
        !(t_start > 0.0) || !(t_end > 0.0) || t_end > t_start ||
        !all_finite(p.q)) {
        out.code = NoData::InvalidInput;
        out.nodata_reason = "NODATA:invalid-input";
        return out;
    }
    Xoshiro256 rng(seed);
    std::vector<int> x(p.n, 0);
    for (std::size_t i = 0; i < p.n; ++i) x[i] = static_cast<int>(rng.next_u64() & 1u);
    double e = qubo_energy(p, x);
    std::vector<int> best = x;
    double best_e = e;
    for (std::size_t sweep = 0; sweep < sweeps; ++sweep) {
        const double frac = sweeps > 1 ? static_cast<double>(sweep) / static_cast<double>(sweeps - 1) : 1.0;
        const double temp = std::max(1e-12, t_start * std::pow(t_end / t_start, frac));
        for (std::size_t k = 0; k < p.n; ++k) {
            x[k] = 1 - x[k];
            const double ne = qubo_energy(p, x);
            const double d = ne - e;
            bool accept = d <= 0.0;
            if (!accept) accept = rng.uniform() < std::exp(-d / temp);
            if (accept) {
                e = ne;
                if (e < best_e) {
                    best_e = e;
                    best = x;
                }
            } else {
                x[k] = 1 - x[k];
            }
        }
    }
    out.best = std::move(best);
    out.best_energy = best_e;
    out.steps = sweeps;
    out.matched_best_known = std::isfinite(best_known_energy) &&
                             best_e <= best_known_energy + 1e-9;
    out.ok = true;
    return out;
}

/* ------------------------------------------------------------------ */
/* Exact arithmetic                                                   */
/* ------------------------------------------------------------------ */

Result<Rational> rational(std::int64_t num, std::int64_t den) {
    return normalize_r(num, den);
}

Result<Rational> rational_add(const Rational& a, const Rational& b) {
    const __int128 n = static_cast<__int128>(a.num) * b.den +
                       static_cast<__int128>(b.num) * a.den;
    const __int128 d = static_cast<__int128>(a.den) * b.den;
    return normalize_r(n, d);
}

Result<Rational> rational_sub(const Rational& a, const Rational& b) {
    const __int128 n = static_cast<__int128>(a.num) * b.den -
                       static_cast<__int128>(b.num) * a.den;
    const __int128 d = static_cast<__int128>(a.den) * b.den;
    return normalize_r(n, d);
}

Result<Rational> rational_mul(const Rational& a, const Rational& b) {
    std::uint64_t g1 = std::gcd(abs_u64(a.num), static_cast<std::uint64_t>(b.den));
    std::uint64_t g2 = std::gcd(abs_u64(b.num), static_cast<std::uint64_t>(a.den));
    const __int128 an = static_cast<__int128>(a.num) / static_cast<__int128>(g1);
    const __int128 ad = static_cast<__int128>(a.den) / static_cast<__int128>(g2);
    const __int128 bn = static_cast<__int128>(b.num) / static_cast<__int128>(g2);
    const __int128 bd = static_cast<__int128>(b.den) / static_cast<__int128>(g1);
    return normalize_r(an * bn, ad * bd);
}

Result<Rational> rational_div(const Rational& a, const Rational& b) {
    if (b.num == 0) return make_nodata<Rational>(NoData::InvalidInput, "division-by-zero");
    const Rational recip{b.den, b.num};
    return rational_mul(a, recip);
}

bool rational_equal(const Rational& a, const Rational& b) noexcept {
    return a.num == b.num && a.den == b.den;
}

Result<std::vector<Rational>> poly_gcd(const std::vector<Rational>& a,
                                       const std::vector<Rational>& b) {
    std::vector<Rational> x = a;
    std::vector<Rational> y = b;
    poly_trim(x);
    poly_trim(y);
    if (x.empty() && y.empty()) {
        return make_ok(std::vector<Rational>{});
    }
    if (x.empty()) {
        auto t = rational_div(Rational{1, 1}, y.back());
        if (!t.ok) return make_nodata<std::vector<Rational>>(t.code, t.nodata_reason);
        for (Rational& c : y) {
            auto r = rational_mul(c, t.value);
            if (!r.ok) return make_nodata<std::vector<Rational>>(r.code, r.nodata_reason);
            c = r.value;
        }
        return make_ok(std::move(y));
    }
    if (y.empty()) {
        auto t = rational_div(Rational{1, 1}, x.back());
        if (!t.ok) return make_nodata<std::vector<Rational>>(t.code, t.nodata_reason);
        for (Rational& c : x) {
            auto r = rational_mul(c, t.value);
            if (!r.ok) return make_nodata<std::vector<Rational>>(r.code, r.nodata_reason);
            c = r.value;
        }
        return make_ok(std::move(x));
    }
    std::size_t guard = 0;
    while (!y.empty()) {
        if (++guard > 100000) {
            return make_nodata<std::vector<Rational>>(NoData::NotConverged);
        }
        auto rem = poly_mod(x, y);
        if (!rem.ok) return make_nodata<std::vector<Rational>>(rem.code, rem.nodata_reason);
        x = std::move(y);
        y = std::move(rem.value);
        poly_trim(y);
    }
    if (x.empty()) return make_ok(std::vector<Rational>{});
    auto t = rational_div(Rational{1, 1}, x.back());
    if (!t.ok) return make_nodata<std::vector<Rational>>(t.code, t.nodata_reason);
    for (Rational& c : x) {
        auto r = rational_mul(c, t.value);
        if (!r.ok) return make_nodata<std::vector<Rational>>(r.code, r.nodata_reason);
        c = r.value;
    }
    return make_ok(std::move(x));
}

/* ------------------------------------------------------------------ */
/* Constraint solving                                                 */
/* ------------------------------------------------------------------ */

LpResult lp_simplex(const Vec& c, const std::vector<Vec>& A, const Vec& b) {
    return lp_impl(c, A, b);
}

IlpResult branch_and_bound_integer(const IlpProblem& p, std::size_t max_nodes) {
    IlpResult out;
    const std::size_t n = p.c.size();
    if (n == 0 || p.b.size() != p.A.size() || p.integer.size() != n) {
        out.code = NoData::DimensionMismatch;
        out.nodata_reason = "NODATA:dimension-mismatch";
        return out;
    }
    out.code = NoData::Infeasible;
    out.nodata_reason = "NODATA:infeasible";
    double best = -std::numeric_limits<double>::infinity();
    Vec best_x;
    std::vector<std::pair<std::vector<Vec>, Vec>> stack;
    stack.emplace_back(p.A, p.b);
    std::size_t nodes = 0;
    while (!stack.empty()) {
        if (nodes >= max_nodes) {
            out.code = NoData::NotConverged;
            out.nodata_reason = "NODATA:not-converged:node-limit";
            out.nodes = nodes;
            return out;
        }
        auto [A, b] = std::move(stack.back());
        stack.pop_back();
        ++nodes;
        LpResult lp = lp_impl(p.c, A, b);
        if (!lp.ok) {
            if (lp.code == NoData::Infeasible || lp.code == NoData::Unbounded) continue;
            out.code = lp.code;
            out.nodata_reason = lp.nodata_reason;
            out.nodes = nodes;
            return out;
        }
        if (lp.objective <= best + 1e-9) continue;
        std::size_t branch = n;
        double frac_best = 0.0;
        for (std::size_t j = 0; j < n; ++j) {
            if (!p.integer[j]) continue;
            const double v = lp.x[j];
            const double frac = std::abs(v - std::round(v));
            if (frac > 1e-7 && frac > frac_best) {
                frac_best = frac;
                branch = j;
            }
        }
        if (branch == n) {
            if (lp.objective > best) {
                best = lp.objective;
                best_x = lp.x;
                for (std::size_t j = 0; j < n; ++j) {
                    if (p.integer[j]) best_x[j] = std::round(best_x[j]);
                }
                out.ok = true;
                out.code = NoData::None;
                out.nodata_reason.clear();
            }
            continue;
        }
        const double v = lp.x[branch];
        const double lo = std::floor(v);
        const double hi = std::ceil(v);
        {
            std::vector<Vec> A2 = A;
            Vec b2 = b;
            Vec row(n, 0.0);
            row[branch] = 1.0;
            A2.push_back(std::move(row));
            b2.push_back(lo);
            stack.emplace_back(std::move(A2), std::move(b2));
        }
        {
            std::vector<Vec> A2 = A;
            Vec b2 = b;
            Vec row(n, 0.0);
            row[branch] = -1.0;
            A2.push_back(std::move(row));
            b2.push_back(-hi);
            stack.emplace_back(std::move(A2), std::move(b2));
        }
    }
    out.nodes = nodes;
    if (out.ok) {
        out.x = std::move(best_x);
        out.objective = best;
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* Sheaf cohomology / Laplacian                                       */
/* ------------------------------------------------------------------ */

SheafResult sheaf_laplacian(const SheafGraph& g, double tol) {
    SheafResult out;
    const std::size_t d = g.stalk_dim;
    const std::size_t de = g.edge_dim;
    if (g.vertices == 0 || d == 0 || de == 0) {
        out.code = NoData::InvalidInput;
        out.nodata_reason = "NODATA:invalid-input:empty-sheaf";
        return out;
    }
    if (!(tol > 0.0) || !std::isfinite(tol)) {
        out.code = NoData::InvalidInput;
        out.nodata_reason = "NODATA:invalid-input:tol";
        return out;
    }
    if (!g.weights.empty() && g.weights.size() != g.edges.size()) {
        out.code = NoData::DimensionMismatch;
        out.nodata_reason = "NODATA:dimension-mismatch:weights";
        return out;
    }
    if (!g.weights.empty() && !all_finite(g.weights)) {
        out.code = NoData::NonFinite;
        out.nodata_reason = "NODATA:non-finite:weights";
        return out;
    }
    for (const SheafEdge& e : g.edges) {
        if (e.u >= g.vertices || e.v >= g.vertices) {
            out.code = NoData::InvalidInput;
            out.nodata_reason = "NODATA:invalid-input:edge-endpoint";
            return out;
        }
        if (e.restriction_u.size() != de * d ||
            e.restriction_v.size() != de * d) {
            out.code = NoData::DimensionMismatch;
            out.nodata_reason = "NODATA:dimension-mismatch:restriction";
            return out;
        }
        if (!all_finite(e.restriction_u) || !all_finite(e.restriction_v)) {
            out.code = NoData::NonFinite;
            out.nodata_reason = "NODATA:non-finite:restriction";
            return out;
        }
    }

    const std::size_t n = g.vertices * d;
    Vec L(n * n, 0.0);
    for (std::size_t ei = 0; ei < g.edges.size(); ++ei) {
        const SheafEdge& e = g.edges[ei];
        const double w = g.weights.empty() ? 1.0 : g.weights[ei];
        for (std::size_t a = 0; a < d; ++a) {
            for (std::size_t b = 0; b < d; ++b) {
                double ruu = 0.0, rvv = 0.0, ruv = 0.0, rvu = 0.0;
                for (std::size_t k = 0; k < de; ++k) {
                    const double ua = e.restriction_u[k * d + a];
                    const double ub = e.restriction_u[k * d + b];
                    const double va = e.restriction_v[k * d + a];
                    const double vb = e.restriction_v[k * d + b];
                    ruu += ua * ub;
                    rvv += va * vb;
                    ruv += ua * vb;
                    rvu += va * ub;
                }
                L[(e.u * d + a) * n + (e.u * d + b)] += w * ruu;
                L[(e.v * d + a) * n + (e.v * d + b)] += w * rvv;
                L[(e.u * d + a) * n + (e.v * d + b)] -= w * ruv;
                L[(e.v * d + a) * n + (e.u * d + b)] -= w * rvu;
            }
        }
    }

    /* Dense spectrum (exact multiplicity) for the nullity. */
    const EigenResult ev = jacobi_eigen(L, n, 1e-12);
    if (!ev.ok) {
        out.code = ev.code;
        out.nodata_reason = ev.nodata_reason;
        return out;
    }
    Vec eig = ev.values;
    std::sort(eig.begin(), eig.end());
    double maxabs = 0.0;
    for (double v : eig) maxabs = std::max(maxabs, std::abs(v));
    const double thr = tol * std::max(1.0, maxabs);
    std::size_t nullity = 0;
    double smallest = 0.0;
    bool have = false;
    for (double v : eig) {
        if (std::abs(v) <= thr) {
            ++nullity;
        } else if (v > 0.0 && !have) {
            smallest = v;
            have = true;
        }
    }

    /* Smallest non-zero eigenvalue via Lanczos (as requested). */
    CsrMatrix A;
    A.rows = n;
    A.cols = n;
    A.row_ptr.reserve(n + 1);
    A.row_ptr.push_back(0);
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j < n; ++j) {
            const double v = L[i * n + j];
            if (v != 0.0) {
                A.col_idx.push_back(static_cast<std::uint32_t>(j));
                A.values.push_back(v);
            }
        }
        A.row_ptr.push_back(A.col_idx.size());
    }
    Vec v0(n);
    for (std::size_t i = 0; i < n; ++i) {
        v0[i] = std::sin(0.37 * static_cast<double>(i + 1)) +
                0.1 * static_cast<double>(i + 1);
    }
    const LanczosResult lr = lanczos(A, v0, n);
    double lz = 0.0;
    for (double r : lr.ritz) {
        if (r > thr) {
            lz = r;
            break;
        }
    }
    if (lz > 0.0) smallest = lz;

    /* Base-graph components -> expected flat-sheaf nullity d*C. */
    std::vector<std::size_t> parent(g.vertices);
    std::iota(parent.begin(), parent.end(), std::size_t{0});
    const std::function<std::size_t(std::size_t)> find = [&](std::size_t x) {
        while (parent[x] != x) {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        return x;
    };
    for (const SheafEdge& e : g.edges) {
        const std::size_t ru = find(e.u), rv = find(e.v);
        if (ru != rv) parent[ru] = rv;
    }
    std::size_t comps = 0;
    for (std::size_t i = 0; i < g.vertices; ++i) {
        if (find(i) == i) ++comps;
    }
    const std::size_t expected = d * comps;

    out.laplacian = std::move(L);
    out.smallest_nonzero = smallest;
    out.nullity = nullity;
    out.expected_nullity = expected;
    out.obstruction_dim = expected > nullity ? expected - nullity : 0;
    out.ok = true;
    return out;
}

/* ------------------------------------------------------------------ */
/* Persistent homology                                                */
/* ------------------------------------------------------------------ */

namespace {

/* Fixed-size GF(2) column over `bits` simplices. */
struct BitColumn {
    std::vector<std::uint64_t> words;

    explicit BitColumn(std::size_t bits = 0)
        : words((bits + 63) / 64, 0) {}

    void set(std::size_t i) { words[i >> 6] |= (std::uint64_t{1} << (i & 63)); }
    bool empty() const {
        for (std::uint64_t w : words) {
            if (w != 0) return false;
        }
        return true;
    }
    std::size_t low() const {
        for (std::size_t wi = words.size(); wi-- > 0;) {
            const std::uint64_t v = words[wi];
            if (v != 0) {
                std::size_t b = 63;
                while ((v >> b) == 0) --b;
                return wi * 64 + b;
            }
        }
        return std::numeric_limits<std::size_t>::max();
    }
    void xor_with(const BitColumn& o) {
        for (std::size_t i = 0; i < words.size(); ++i) words[i] ^= o.words[i];
    }
};

} // namespace

PersistenceResult persistent_homology(
    std::size_t num_vertices, const std::vector<SimplexEdge>& edges,
    const std::vector<SimplexTriangle>& triangles) {
    PersistenceResult out;
    if (num_vertices == 0) {
        out.code = NoData::InvalidInput;
        out.nodata_reason = "NODATA:invalid-input:no-vertices";
        return out;
    }
    for (const SimplexEdge& e : edges) {
        if (e.u >= num_vertices || e.v >= num_vertices || e.u == e.v) {
            out.code = NoData::InvalidInput;
            out.nodata_reason = "NODATA:invalid-input:edge";
            return out;
        }
    }
    std::map<std::uint64_t, std::size_t> edge_index;
    for (std::size_t i = 0; i < edges.size(); ++i) {
        const std::size_t a = std::min(edges[i].u, edges[i].v);
        const std::size_t b = std::max(edges[i].u, edges[i].v);
        const std::uint64_t key =
            static_cast<std::uint64_t>(a) * num_vertices + b;
        if (edge_index.count(key) != 0) {
            out.code = NoData::InvalidInput;
            out.nodata_reason = "NODATA:invalid-input:duplicate-edge";
            return out;
        }
        edge_index[key] = i;
    }
    auto lookup_edge = [&](std::size_t a, std::size_t b,
                           std::size_t& idx) -> bool {
        const std::size_t lo = std::min(a, b), hi = std::max(a, b);
        const auto it =
            edge_index.find(static_cast<std::uint64_t>(lo) * num_vertices + hi);
        if (it == edge_index.end()) return false;
        idx = it->second;
        return true;
    };

    struct Simplex {
        std::int64_t filt;
        int          dim;
        std::size_t  idx;
    };
    std::vector<Simplex> sims;
    sims.reserve(num_vertices + edges.size() + triangles.size());
    for (std::size_t v = 0; v < num_vertices; ++v) sims.push_back({0, 0, v});
    for (std::size_t e = 0; e < edges.size(); ++e) {
        sims.push_back({edges[e].weight, 1, e});
    }
    std::vector<std::int64_t> tri_filt(triangles.size(), 0);
    for (std::size_t t = 0; t < triangles.size(); ++t) {
        std::size_t e0 = 0, e1 = 0, e2 = 0;
        if (!lookup_edge(triangles[t].a, triangles[t].b, e0) ||
            !lookup_edge(triangles[t].b, triangles[t].c, e1) ||
            !lookup_edge(triangles[t].a, triangles[t].c, e2)) {
            out.code = NoData::InvalidInput;
            out.nodata_reason = "NODATA:invalid-input:triangle-edge";
            return out;
        }
        tri_filt[t] = std::max({edges[e0].weight, edges[e1].weight,
                               edges[e2].weight});
        sims.push_back({tri_filt[t], 2, t});
    }
    std::sort(sims.begin(), sims.end(), [](const Simplex& a, const Simplex& b) {
        if (a.filt != b.filt) return a.filt < b.filt;
        if (a.dim != b.dim) return a.dim < b.dim;
        return a.idx < b.idx;
    });

    const std::size_t N = sims.size();
    std::vector<std::size_t> vg(num_vertices, 0);
    std::vector<std::size_t> eg(edges.size(), 0);
    std::vector<std::size_t> tg(triangles.size(), 0);
    for (std::size_t pos = 0; pos < N; ++pos) {
        if (sims[pos].dim == 0) vg[sims[pos].idx] = pos;
        else if (sims[pos].dim == 1) eg[sims[pos].idx] = pos;
        else tg[sims[pos].idx] = pos;
    }

    auto boundary = [&](std::size_t pos) {
        BitColumn col(N);
        const Simplex& s = sims[pos];
        if (s.dim == 1) {
            col.set(vg[edges[s.idx].u]);
            col.set(vg[edges[s.idx].v]);
        } else if (s.dim == 2) {
            const SimplexTriangle& t = triangles[s.idx];
            std::size_t e0 = 0, e1 = 0, e2 = 0;
            lookup_edge(t.a, t.b, e0);
            lookup_edge(t.b, t.c, e1);
            lookup_edge(t.a, t.c, e2);
            col.set(eg[e0]);
            col.set(eg[e1]);
            col.set(eg[e2]);
        }
        return col;
    };

    std::map<std::size_t, BitColumn> low_to_col;
    std::vector<char> paired_low(N, 0);
    std::vector<char> positive(N, 0);
    std::vector<std::pair<std::size_t, std::size_t>> reduction_pairs;
    for (std::size_t j = 0; j < N; ++j) {
        BitColumn col = boundary(j);
        while (!col.empty()) {
            const std::size_t l = col.low();
            const auto it = low_to_col.find(l);
            if (it == low_to_col.end()) break;
            col.xor_with(it->second);
        }
        if (col.empty()) {
            positive[j] = 1;
        } else {
            const std::size_t l = col.low();
            low_to_col[l] = std::move(col);
            paired_low[l] = 1;
            reduction_pairs.emplace_back(l, j);
        }
    }

    /* H0 by union-find over edges sorted by (weight, index). */
    std::vector<std::size_t> order(edges.size());
    std::iota(order.begin(), order.end(), std::size_t{0});
    std::stable_sort(order.begin(), order.end(),
                     [&](std::size_t a, std::size_t b) {
                         return edges[a].weight < edges[b].weight;
                     });
    std::vector<std::size_t> uf(num_vertices);
    std::iota(uf.begin(), uf.end(), std::size_t{0});
    const std::function<std::size_t(std::size_t)> uf_find = [&](std::size_t x) {
        while (uf[x] != x) {
            uf[x] = uf[uf[x]];
            x = uf[x];
        }
        return x;
    };
    for (std::size_t e : order) {
        const std::size_t ru = uf_find(edges[e].u);
        const std::size_t rv = uf_find(edges[e].v);
        if (ru != rv) {
            uf[ru] = rv;
            out.pairs.push_back({0, 0, edges[e].weight, false});
        }
    }
    for (std::size_t v = 0; v < num_vertices; ++v) {
        if (uf_find(v) == v) {
            out.pairs.push_back(
                {0, 0, std::numeric_limits<std::int64_t>::max(), true});
        }
    }

    /* H1 from the GF(2) reduction pairs with a 1-simplex birth. */
    for (const auto& p : reduction_pairs) {
        if (sims[p.first].dim == 1) {
            out.pairs.push_back({1, sims[p.first].filt, sims[p.second].filt,
                                 false});
            ++out.h1_killed;
        }
    }
    for (std::size_t pos = 0; pos < N; ++pos) {
        if (sims[pos].dim == 1 && positive[pos] && !paired_low[pos]) {
            out.pairs.push_back(
                {1, sims[pos].filt, std::numeric_limits<std::int64_t>::max(),
                 true});
        }
    }
    for (std::size_t pos = 0; pos < N; ++pos) {
        if (sims[pos].dim == 1 && positive[pos]) ++out.h1_generators;
    }

    std::sort(out.pairs.begin(), out.pairs.end(),
              [](const PersistencePair& a, const PersistencePair& b) {
                  if (a.dim != b.dim) return a.dim < b.dim;
                  if (a.birth != b.birth) return a.birth < b.birth;
                  return a.death < b.death;
              });
    out.ok = true;
    return out;
}

/* ------------------------------------------------------------------ */
/* Entropic optimal transport (Sinkhorn)                              */
/* ------------------------------------------------------------------ */

SinkhornResult sinkhorn(const Vec& p, const Vec& q, const Vec& cost,
                        std::size_t m, std::size_t n, double epsilon,
                        double tol, std::size_t max_iter) {
    SinkhornResult out;
    if (m == 0 || n == 0 || p.size() != m || q.size() != n ||
        cost.size() != m * n) {
        out.code = NoData::DimensionMismatch;
        out.nodata_reason = "NODATA:dimension-mismatch";
        return out;
    }
    if (!(epsilon > 0.0) || !std::isfinite(epsilon) || !(tol > 0.0) ||
        max_iter == 0) {
        out.code = NoData::InvalidInput;
        out.nodata_reason = "NODATA:invalid-input:epsilon";
        return out;
    }
    if (!all_finite(p) || !all_finite(q) || !all_finite(cost)) {
        out.code = NoData::NonFinite;
        out.nodata_reason = "NODATA:non-finite";
        return out;
    }
    double sp = 0.0, sq = 0.0, cmin = std::numeric_limits<double>::infinity();
    for (std::size_t i = 0; i < m; ++i) {
        if (p[i] < 0.0) {
            out.code = NoData::InvalidInput;
            out.nodata_reason = "NODATA:invalid-input:p-negative";
            return out;
        }
        sp += p[i];
    }
    for (std::size_t j = 0; j < n; ++j) {
        if (q[j] < 0.0) {
            out.code = NoData::InvalidInput;
            out.nodata_reason = "NODATA:invalid-input:q-negative";
            return out;
        }
        sq += q[j];
    }
    for (double c : cost) cmin = std::min(cmin, c);
    if (!(sp > 0.0) || !(sq > 0.0) ||
        std::abs(sp - sq) > 1e-9 * std::max(1.0, std::max(sp, sq))) {
        out.code = NoData::InvalidInput;
        out.nodata_reason = "NODATA:invalid-input:mass";
        return out;
    }

    Vec K(m * n, 0.0);
    for (std::size_t i = 0; i < m * n; ++i) {
        K[i] = std::exp(-(cost[i] - cmin) / epsilon);
    }
    Vec u(m, 1.0), v(n, 1.0);
    Vec transport(m * n, 0.0);
    double err = std::numeric_limits<double>::infinity();
    std::size_t it = 0;
    for (; it < max_iter; ++it) {
        for (std::size_t i = 0; i < m; ++i) {
            double kv = 0.0;
            for (std::size_t j = 0; j < n; ++j) kv += K[i * n + j] * v[j];
            if (!(kv > 0.0) || !std::isfinite(kv)) {
                out.code = NoData::NotConverged;
                out.nodata_reason = "NODATA:not-converged:underflow";
                out.iterations = it;
                return out;
            }
            u[i] = p[i] / kv;
        }
        for (std::size_t j = 0; j < n; ++j) {
            double ku = 0.0;
            for (std::size_t i = 0; i < m; ++i) ku += K[i * n + j] * u[i];
            if (!(ku > 0.0) || !std::isfinite(ku)) {
                out.code = NoData::NotConverged;
                out.nodata_reason = "NODATA:not-converged:underflow";
                out.iterations = it;
                return out;
            }
            v[j] = q[j] / ku;
        }
        err = 0.0;
        for (std::size_t i = 0; i < m; ++i) {
            double row = 0.0;
            for (std::size_t j = 0; j < n; ++j) {
                transport[i * n + j] = u[i] * K[i * n + j] * v[j];
                row += transport[i * n + j];
            }
            err = std::max(err, std::abs(row - p[i]));
        }
        for (std::size_t j = 0; j < n; ++j) {
            double col = 0.0;
            for (std::size_t i = 0; i < m; ++i) col += transport[i * n + j];
            err = std::max(err, std::abs(col - q[j]));
        }
        if (!std::isfinite(err)) {
            out.code = NoData::NonFinite;
            out.nodata_reason = "NODATA:non-finite:marginal";
            out.iterations = it + 1;
            return out;
        }
        if (err <= tol) {
            ++it;
            out.converged = true;
            break;
        }
    }
    double c = 0.0;
    for (std::size_t i = 0; i < m * n; ++i) c += transport[i] * cost[i];
    out.transport = std::move(transport);
    out.cost = c;
    out.marginal_error = err;
    out.iterations = it;
    if (out.converged) {
        out.ok = true;
    } else {
        out.code = NoData::NotConverged;
        out.nodata_reason = "NODATA:not-converged:max-iter";
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* CountSketch / Johnson-Lindenstrauss                                 */
/* ------------------------------------------------------------------ */

namespace {

std::uint64_t splitmix64(std::uint64_t& state) noexcept {
    std::uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

} // namespace

CountSketch make_count_sketch(std::size_t input_dim, std::size_t output_dim,
                              std::uint64_t seed) {
    CountSketch s;
    s.input_dim = input_dim;
    s.output_dim = output_dim;
    s.seed = seed;
    s.bucket.resize(input_dim);
    s.sign.resize(input_dim);
    std::uint64_t state = seed;
    for (std::size_t j = 0; j < input_dim; ++j) {
        const std::uint64_t h = splitmix64(state);
        s.bucket[j] = output_dim == 0
                          ? 0u
                          : static_cast<std::uint32_t>(h % output_dim);
        s.sign[j] = ((h >> 63) & 1u) != 0 ? -1 : 1;
    }
    return s;
}

Vec count_sketch_apply(const CountSketch& s, const Vec& x) {
    Vec out(s.output_dim, 0.0);
    if (x.size() != s.input_dim || s.bucket.size() != s.input_dim) return out;
    for (std::size_t j = 0; j < s.input_dim; ++j) {
        out[s.bucket[j]] += static_cast<double>(s.sign[j]) * x[j];
    }
    return out;
}

SketchDistortion measure_sketch_distortion(std::size_t input_dim,
                                           std::size_t output_dim,
                                           std::size_t num_vectors,
                                           std::uint64_t seed, double delta) {
    SketchDistortion out;
    if (input_dim == 0 || output_dim == 0 || num_vectors < 2 ||
        !(delta > 0.0 && delta < 1.0)) {
        out.code = NoData::InvalidInput;
        out.nodata_reason = "NODATA:invalid-input";
        return out;
    }
    const CountSketch sketch =
        make_count_sketch(input_dim, output_dim, seed);
    Xoshiro256 rng(seed ^ 0x5a5a5a5aULL);
    std::vector<Vec> vectors(num_vectors, Vec(input_dim, 0.0));
    for (std::size_t k = 0; k < num_vectors; ++k) {
        for (std::size_t j = 0; j < input_dim; ++j) {
            vectors[k][j] = 2.0 * rng.uniform() - 1.0;
        }
    }
    double minr = std::numeric_limits<double>::infinity();
    double maxr = -std::numeric_limits<double>::infinity();
    double sum = 0.0;
    std::size_t pairs = 0;
    Vec diff(input_dim, 0.0);
    for (std::size_t a = 0; a < num_vectors; ++a) {
        for (std::size_t b = a + 1; b < num_vectors; ++b) {
            double true_norm = 0.0;
            for (std::size_t j = 0; j < input_dim; ++j) {
                diff[j] = vectors[a][j] - vectors[b][j];
                true_norm += diff[j] * diff[j];
            }
            if (!(true_norm > 0.0)) continue;
            const Vec sk = count_sketch_apply(sketch, diff);
            double sk_norm = 0.0;
            for (double v : sk) sk_norm += v * v;
            const double ratio = sk_norm / true_norm;
            minr = std::min(minr, ratio);
            maxr = std::max(maxr, ratio);
            sum += ratio;
            ++pairs;
        }
    }
    if (pairs == 0) {
        out.code = NoData::InvalidInput;
        out.nodata_reason = "NODATA:invalid-input:no-pairs";
        return out;
    }
    out.min_ratio = minr;
    out.max_ratio = maxr;
    out.mean_ratio = sum / static_cast<double>(pairs);
    out.jl_eps = std::sqrt(8.0 * std::log(2.0 / delta) /
                          static_cast<double>(output_dim));
    out.target_lower = std::max(0.0, 1.0 - out.jl_eps);
    out.target_upper = 1.0 + out.jl_eps;
    out.within_bound =
        out.min_ratio >= out.target_lower && out.max_ratio <= out.target_upper;
    out.pairs = pairs;
    out.ok = true;
    return out;
}

/* ------------------------------------------------------------------ */
/* Belief propagation on a binary pairwise MRF                        */
/* ------------------------------------------------------------------ */

namespace {

void normalize_pair(std::array<double, 2>& a) {
    const double s = a[0] + a[1];
    if (s > 0.0 && std::isfinite(s)) {
        a[0] /= s;
        a[1] /= s;
    }
}

} // namespace

BpResult belief_propagation(const BinaryMrf& mrf, double tol,
                            std::size_t max_iter) {
    BpResult out;
    const std::size_t n = mrf.nodes;
    if (n == 0 || mrf.unary.size() != 2 * n) {
        out.code = NoData::DimensionMismatch;
        out.nodata_reason = "NODATA:dimension-mismatch:unary";
        return out;
    }
    if (!(tol > 0.0) || max_iter == 0) {
        out.code = NoData::InvalidInput;
        out.nodata_reason = "NODATA:invalid-input:tol";
        return out;
    }
    if (!all_finite(mrf.unary)) {
        out.code = NoData::NonFinite;
        out.nodata_reason = "NODATA:non-finite:unary";
        return out;
    }
    for (const BinaryPairFactor& f : mrf.pairs) {
        if (f.i >= n || f.j >= n || f.i == f.j || f.factor.size() != 4) {
            out.code = NoData::InvalidInput;
            out.nodata_reason = "NODATA:invalid-input:pair";
            return out;
        }
        if (!all_finite(f.factor)) {
            out.code = NoData::NonFinite;
            out.nodata_reason = "NODATA:non-finite:factor";
            return out;
        }
    }
    const std::size_t E = mrf.pairs.size();
    std::vector<std::array<double, 2>> ab(E, {1.0, 1.0}); /* i -> j */
    std::vector<std::array<double, 2>> ba(E, {1.0, 1.0}); /* j -> i */

    const auto msg_into = [&](std::size_t f, std::size_t node)
        -> const std::array<double, 2>& {
        return mrf.pairs[f].i == node ? ba[f] : ab[f];
    };

    Vec prev(2 * n, 0.0);
    Vec marg(2 * n, 0.0);
    double residual = std::numeric_limits<double>::infinity();
    bool converged = false;
    std::size_t it = 0;
    for (it = 1; it <= max_iter; ++it) {
        std::vector<std::array<double, 2>> nab(E, {1.0, 1.0});
        std::vector<std::array<double, 2>> nba(E, {1.0, 1.0});
        for (std::size_t e = 0; e < E; ++e) {
            const std::size_t a = mrf.pairs[e].i;
            const std::size_t b = mrf.pairs[e].j;
            double pa[2] = {1.0, 1.0};
            double pb[2] = {1.0, 1.0};
            for (std::size_t f = 0; f < E; ++f) {
                if (f == e) continue;
                if (mrf.pairs[f].i == a || mrf.pairs[f].j == a) {
                    const auto& m = msg_into(f, a);
                    pa[0] *= m[0];
                    pa[1] *= m[1];
                }
                if (mrf.pairs[f].i == b || mrf.pairs[f].j == b) {
                    const auto& m = msg_into(f, b);
                    pb[0] *= m[0];
                    pb[1] *= m[1];
                }
            }
            const double wa0 = mrf.unary[a * 2 + 0] * pa[0];
            const double wa1 = mrf.unary[a * 2 + 1] * pa[1];
            const double wb0 = mrf.unary[b * 2 + 0] * pb[0];
            const double wb1 = mrf.unary[b * 2 + 1] * pb[1];
            const Vec& fac = mrf.pairs[e].factor;
            for (int xb = 0; xb < 2; ++xb) {
                nab[e][static_cast<std::size_t>(xb)] =
                    wa0 * fac[0 * 2 + xb] + wa1 * fac[1 * 2 + xb];
            }
            for (int xa = 0; xa < 2; ++xa) {
                nba[e][static_cast<std::size_t>(xa)] =
                    wb0 * fac[xa * 2 + 0] + wb1 * fac[xa * 2 + 1];
            }
            normalize_pair(nab[e]);
            normalize_pair(nba[e]);
        }
        ab.swap(nab);
        ba.swap(nba);

        for (std::size_t i = 0; i < n; ++i) {
            double m0 = mrf.unary[i * 2 + 0];
            double m1 = mrf.unary[i * 2 + 1];
            for (std::size_t f = 0; f < E; ++f) {
                if (mrf.pairs[f].i != i && mrf.pairs[f].j != i) continue;
                const auto& m = msg_into(f, i);
                m0 *= m[0];
                m1 *= m[1];
            }
            const double s = m0 + m1;
            if (!(s > 0.0) || !std::isfinite(s)) {
                out.code = NoData::NonFinite;
                out.nodata_reason = "NODATA:non-finite:marginal";
                out.iterations = it;
                return out;
            }
            marg[i * 2 + 0] = m0 / s;
            marg[i * 2 + 1] = m1 / s;
        }
        residual = 0.0;
        for (std::size_t k = 0; k < 2 * n; ++k) {
            residual = std::max(residual, std::abs(marg[k] - prev[k]));
        }
        prev = marg;
        if (residual <= tol) {
            converged = true;
            break;
        }
    }
    out.marginals = std::move(marg);
    out.max_residual = residual;
    out.iterations = converged ? it : max_iter;
    out.converged = converged;
    if (converged) {
        out.ok = true;
    } else {
        out.code = NoData::NotConverged;
        out.nodata_reason = "NODATA:not-converged:iterations=" +
                            std::to_string(out.iterations) +
                            ":residual=" + std::to_string(residual);
    }
    return out;
}

Result<Vec> mrf_exact_marginals(const BinaryMrf& mrf) {
    const std::size_t n = mrf.nodes;
    if (n == 0 || n > 24 || mrf.unary.size() != 2 * n) {
        return make_nodata<Vec>(NoData::DimensionMismatch, "unary");
    }
    if (!all_finite(mrf.unary)) return make_nodata<Vec>(NoData::NonFinite);
    for (const BinaryPairFactor& f : mrf.pairs) {
        if (f.i >= n || f.j >= n || f.factor.size() != 4) {
            return make_nodata<Vec>(NoData::InvalidInput, "pair");
        }
        if (!all_finite(f.factor)) return make_nodata<Vec>(NoData::NonFinite);
    }
    Vec marg(2 * n, 0.0);
    double Z = 0.0;
    const std::uint64_t total = std::uint64_t{1} << n;
    for (std::uint64_t mask = 0; mask < total; ++mask) {
        double w = 1.0;
        for (std::size_t i = 0; i < n; ++i) {
            w *= mrf.unary[i * 2 + ((mask >> i) & 1u)];
        }
        for (const BinaryPairFactor& f : mrf.pairs) {
            const std::size_t xi = static_cast<std::size_t>((mask >> f.i) & 1u);
            const std::size_t xj = static_cast<std::size_t>((mask >> f.j) & 1u);
            w *= f.factor[xi * 2 + xj];
        }
        if (!std::isfinite(w)) return make_nodata<Vec>(NoData::NonFinite);
        Z += w;
        for (std::size_t i = 0; i < n; ++i) {
            marg[i * 2 + ((mask >> i) & 1u)] += w;
        }
    }
    if (!(Z > 0.0) || !std::isfinite(Z)) {
        return make_nodata<Vec>(NoData::InvalidInput, "zero-partition");
    }
    for (double& v : marg) v /= Z;
    return make_ok(std::move(marg));
}

} // namespace cyber::science
