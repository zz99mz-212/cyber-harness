#pragma once

/*
 * cyber::science - deterministic scientific-computing foundation.
 *
 * Numerics for mathematics, science, engineering and simulation on top of the
 * harness:
 *
 *   - dense/sparse linear algebra (AVX2 matmul/SpMV + scalar oracles,
 *     Cholesky, LU with partial pivoting, Jacobi eigen, conjugate gradient)
 *   - ODE integrators (RK4, adaptive RKF45, implicit Euler with Newton)
 *   - radix-2 complex FFT (and inverse) plus a real transform through it
 *   - deterministic Monte Carlo (xoshiro256**) with a standard-error estimate
 *     and antithetic variates
 *   - optimisation (gradient descent, Adam, Nelder-Mead, simulated annealing
 *     for Ising/QUBO with a best-known comparison)
 *   - exact rational arithmetic with overflow checks and polynomial GCD
 *   - a small simplex LP and a branch-and-bound integer solver
 *
 * Design rules:
 *   - deterministic: identical inputs (and seeds) give identical outputs;
 *   - integer-exact where possible (the rational layer, QUBO energies);
 *   - AVX2 hot loops are paired with independent scalar oracles;
 *   - NODATA is never a silent number. Every function that cannot certify an
 *     answer returns `ok == false`, a typed `NoData` code and a machine
 *     readable reason instead of a value.
 */

#include <complex>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace cyber::science {

/* ------------------------------------------------------------------ */
/* NODATA                                                             */
/* ------------------------------------------------------------------ */

enum class NoData : uint8_t {
    None = 0,
    InvalidInput,
    DimensionMismatch,
    NonFinite,
    NotPositiveDefinite,
    Singular,
    NotConverged,
    Overflow,
    NotPowerOfTwo,
    Infeasible,
    Unbounded,
    NewtonFailed,
    StepUnderflow,
    EmptyPolynomial,
    Unsupported,
};

const char* to_string(NoData code) noexcept;

/*
 * A value-or-NODATA result. `ok == true` iff `code == NoData::None` and
 * `nodata_reason` is empty; `value` is only certified in that case.
 */
template <class T>
struct Result {
    T           value{};
    bool        ok = false;
    NoData      code = NoData::None;
    std::string nodata_reason;

    explicit operator bool() const noexcept { return ok; }
};

template <class T>
inline Result<T> make_ok(T value) {
    return Result<T>{std::move(value), true, NoData::None, {}};
}

template <class T>
inline Result<T> make_nodata(NoData code, std::string detail = {}) {
    std::string reason = std::string("NODATA:") + to_string(code);
    if (!detail.empty()) reason += ":" + detail;
    return Result<T>{T{}, false, code, std::move(reason)};
}

/* ------------------------------------------------------------------ */
/* Linear algebra                                                     */
/* ------------------------------------------------------------------ */

using Vec = std::vector<double>;
/* Row-major dense matrix, dimensions supplied alongside. */
using Matrix = std::vector<double>;

/*
 * C = A * B with A (M x K), B (K x N), C (M x N), all row-major.
 * `matmul` is the AVX2 hot loop. `matmul_scalar` is the independent scalar
 * oracle; without FMA or reassociation the two are bit-identical.
 */
Result<Vec> matmul(const Vec& A, const Vec& B, std::size_t M, std::size_t N,
                   std::size_t K);
Vec         matmul_scalar(const Vec& A, const Vec& B, std::size_t M,
                         std::size_t N, std::size_t K);

/* Compressed sparse row matrix (columns are 32-bit for AVX2 gather). */
struct CsrMatrix {
    std::size_t           rows = 0;
    std::size_t           cols = 0;
    std::vector<std::size_t>   row_ptr;
    std::vector<std::uint32_t> col_idx;
    std::vector<double>       values;
};

/*
 * y = A * x. `spmv_csr` is the AVX2 hot loop, `spmv_csr_scalar` the
 * bit-identical scalar oracle (same 4-lane accumulation and reduction order).
 */
Result<Vec> spmv_csr(const CsrMatrix& A, const Vec& x);
Vec         spmv_csr_scalar(const CsrMatrix& A, const Vec& x);

/*
 * Cholesky factorisation A = L * L^T of a symmetric positive-definite n x n
 * matrix (row-major). Returns the lower triangular L (row-major, upper part
 * zero). Non-symmetric, non-finite or non-PD input is NODATA.
 */
Result<Vec> cholesky(const Vec& A, std::size_t n);

/*
 * Solve A x = b by LU factorisation with partial pivoting. NODATA on a
 * dimension mismatch, non-finite input or a numerically singular matrix.
 */
Result<Vec> lu_solve(const Vec& A, const Vec& b, std::size_t n);

struct EigenResult {
    Vec         values;   /* eigenvalues */
    Vec         vectors;  /* n x n row-major; column j is eigenvector j */
    bool        ok = false;
    NoData      code = NoData::None;
    std::string nodata_reason;
};

/*
 * Cyclic Jacobi eigensolver for a small symmetric matrix (row-major n x n).
 * `max_sweeps == 0` selects 100 * n * n sweeps. NODATA if the matrix is not
 * symmetric, non-finite, or the rotations do not converge.
 */
EigenResult jacobi_eigen(const Vec& A, std::size_t n, double tol = 1e-12,
                        std::size_t max_sweeps = 0);

/*
 * Conjugate gradient for symmetric positive-definite A (n x n) and b.
 * `max_iter == 0` selects 20 * n. NODATA if a search direction is not a
 * descent direction (not SPD) or the tolerance is not reached.
 */
Result<Vec> conjugate_gradient(const Vec& A, const Vec& b, std::size_t n,
                               double tol = 1e-10, std::size_t max_iter = 0);

/* ------------------------------------------------------------------ */
/* Spectral / Krylov                                                  */
/* ------------------------------------------------------------------ */

/*
 * Lanczos tridiagonalisation of a symmetric operator A (n x n, CSR) from the
 * starting vector v0, with full reorthogonalisation (two passes).
 *
 * After k = `iterations` steps, A Q_k = Q_k T_k + beta_{k-1} q_k e_k^T with
 *   alpha[i] = q_i^T A q_i              (diagonal of T_k)
 *   beta[i]  = || residual_i ||        (beta[0..k-2] is the subdiagonal;
 *                                      beta[k-1] is the final residual norm)
 *   q[i]     = the i-th orthonormal Krylov vector (q.size() == k)
 *   ritz     = ascending eigenvalues of T_k from jacobi_eigen.
 *
 * The Ritz values converge to the extremal eigenvalues of A first (the
 * residual bound is |theta - lambda| <= beta^2 / gap), and with m >= n they
 * reproduce the whole spectrum up to rounding. A `breakdown` (residual norm
 * <= tol * max(1, ||A q_j||)) means the Krylov space is invariant; the process
 * stops cleanly, never dividing by zero. Deterministic. Invalid input
 * (non-square A, mismatched v0, m == 0, ||v0|| == 0) yields iterations == 0
 * and breakdown == true.
 */
struct LanczosResult {
    std::vector<double>              alpha;
    std::vector<double>              beta;
    std::vector<std::vector<double>>  q;
    bool                             breakdown = false;
    std::size_t                      iterations = 0;
    std::vector<double>              ritz; /* ascending eigenvalues of T_k */
};

LanczosResult lanczos(const CsrMatrix& A, const std::vector<double>& v0,
                      std::size_t m, double tol = 1e-10);

/*
 * Scalar-oracle twin of `lanczos`, driven by spmv_csr_scalar. `spmv_csr` is
 * documented bit-identical to the scalar oracle, so the two agree exactly on
 * this build; the pair exists so the AVX2 path can be checked independently.
 */
LanczosResult lanczos_scalar(const CsrMatrix& A, const std::vector<double>& v0,
                             std::size_t m, double tol = 1e-10);

/*
 * Chebyshev filter on [lo, hi]. With t(lambda) = (2 lambda - (hi+lo))/(hi-lo)
 * and T_k the Chebyshev polynomials,
 *   y = sum_{k=0}^{degree} c_k T_k(t(A)) x,
 *   c_0 = 1,  c_k = (4/pi) * (-sin(k pi / 2) / k)  for k >= 1.
 * The c_k are twice the L^2 Chebyshev coefficients of the ideal low-pass
 * indicator with cutoff (lo+hi)/2; c_0 is normalised to 1 so that degree == 0
 * returns x exactly. The polynomial approximates 2 on the low band and 0 on
 * the high band (a low-pass with unit gain at degree 0). Requires lo < hi and
 * a square A. Deterministic. Invalid input returns an empty vector.
 */
std::vector<double> chebyshev_filter(const CsrMatrix& A,
                                    const std::vector<double>& x,
                                    std::size_t degree, double lo, double hi);

/* Scalar-oracle twin of `chebyshev_filter`, driven by spmv_csr_scalar. */
std::vector<double> chebyshev_filter_scalar(const CsrMatrix& A,
                                           const std::vector<double>& x,
                                           std::size_t degree, double lo, double hi);

/*
 * Marchenko-Pastur upper spectral edge for an n x p white-noise matrix with
 * entry variance sigma^2 (n = samples/rows, dims = p features/columns):
 *   lambda_+ = sigma^2 (1 + sqrt(p/n))^2.
 * `observed_max` is a measured top eigenvalue of the sample covariance and
 * ratio = observed_max / lambda_+. `above_noise` is true iff observed_max
 * exceeds lambda_+ by more than the finite-size Tracy-Widom scale, using the
 * guard 1 + 3 n^{-2/3}. The sharp edge is asymptotic; the Tracy-Widom
 * distribution itself is NOT modelled here (a value inside the guard is
 * ambiguous, not certified noise).
 */
struct RmtEdge {
    double mp_upper = 0.0;
    double observed_max = 0.0;
    double ratio = 0.0;
    bool   above_noise = false;
};

RmtEdge marchenko_pastur_edge(std::size_t n, std::size_t dims, double sigma,
                              double observed_max);

/* ------------------------------------------------------------------ */
/* ODE                                                                */
/* ------------------------------------------------------------------ */

using OdeFunc = std::function<Vec(double, const Vec&)>;

struct OdeResult {
    Vec         y;
    double      h_last = 0.0;
    std::size_t steps = 0;
    bool        ok = false;
    std::string nodata_reason;
};

/* Fixed-step classical RK4 on [t0, t1]. */
OdeResult rk4(const OdeFunc& f, const Vec& y0, double t0, double t1, double h);

/*
 * Adaptive Runge-Kutta-Fehlberg 4(5) with embedded error control. The error
 * norm is max_i |err_i| / (tol * (1 + |y_i|)). NODATA if the step falls below
 * `h_min` before t1 (stiff / step underflow) or the state becomes non-finite.
 */
OdeResult rkf45(const OdeFunc& f, const Vec& y0, double t0, double t1,
                double h_init, double tol, double h_min = 1e-14,
                double h_max = 1.0);

/*
 * Implicit Euler with Newton iteration (numerical Jacobian, dense LU). Stable
 * on stiff systems. NODATA if Newton fails to converge or the Jacobian is
 * singular.
 */
OdeResult implicit_euler(const OdeFunc& f, const Vec& y0, double t0, double t1,
                         double h, double newton_tol = 1e-10,
                         std::size_t max_newton = 50);

/* ------------------------------------------------------------------ */
/* FFT                                                                */
/* ------------------------------------------------------------------ */

using Complex = std::complex<double>;

/* Radix-2 forward FFT (unnormalised, sign -1). NODATA unless power-of-two. */
Result<std::vector<Complex>> fft(const std::vector<Complex>& x);
/* Radix-2 inverse FFT (sign +1, divided by N). */
Result<std::vector<Complex>> ifft(const std::vector<Complex>& x);

/* Real input via the complex path: bins 0 .. N/2 (inclusive). */
Result<std::vector<Complex>> rfft(const Vec& x);
/* Reconstruct N real samples from bins 0 .. N/2. */
Result<Vec> irfft(const std::vector<Complex>& x, std::size_t n);

/* ------------------------------------------------------------------ */
/* Monte Carlo                                                        */
/* ------------------------------------------------------------------ */

/* Deterministic xoshiro256** generator, seeded through splitmix64. */
struct Xoshiro256 {
    std::uint64_t s[4]{};

    explicit Xoshiro256(std::uint64_t seed) noexcept;
    std::uint64_t next_u64() noexcept;
    double        uniform() noexcept; /* [0, 1) */
};

struct McResult {
    double      mean = 0.0;
    double      stderr = 0.0;
    std::size_t samples = 0;
    bool        ok = false;
    NoData      code = NoData::None;
    std::string nodata_reason;
};

/*
 * Plain Monte Carlo estimate of integral_a^b f(x) dx with the sample-standard-
 * error estimate. Requires n >= 2. NODATA on a bad interval or non-finite
 * sample.
 */
McResult mc_integrate(const std::function<double(double)>& f, double a,
                      double b, std::size_t n, Xoshiro256& rng);

/*
 * Antithetic-variate variant: n must be even, pairs (u, 1-u) are averaged
 * before the standard-error estimate.
 */
McResult mc_integrate_antithetic(const std::function<double(double)>& f,
                                 double a, double b, std::size_t n,
                                 Xoshiro256& rng);

/* ------------------------------------------------------------------ */
/* Optimisation                                                       */
/* ------------------------------------------------------------------ */

using ScalarFunc = std::function<double(const Vec&)>;
using GradFunc = std::function<Vec(const Vec&)>;

/* Fixed-learning-rate gradient descent; stops when ||grad||_2 <= tol. */
Result<Vec> gradient_descent(const ScalarFunc& f, const GradFunc& grad,
                             const Vec& x0, double lr, std::size_t max_iter,
                             double tol);

/* Adam (beta1 = 0.9, beta2 = 0.999, eps = 1e-8), deterministic. */
Result<Vec> adam(const ScalarFunc& f, const GradFunc& grad, const Vec& x0,
                 double lr, std::size_t max_iter, double tol);

/* Derivative-free Nelder-Mead simplex minimiser. */
Result<Vec> nelder_mead(const ScalarFunc& f, const Vec& x0,
                       std::size_t max_iter, double tol);

/* QUBO: minimise x^T Q x over x in {0,1}^n with Q row-major n x n. */
struct Qubo {
    std::size_t n = 0;
    Vec         q;
};

double qubo_energy(const Qubo& p, const std::vector<int>& x);
/* Exhaustive minimum (n <= 24) used as the best-known oracle. */
double qubo_brute_force_best(const Qubo& p, std::vector<int>* best_x = nullptr);

struct SaResult {
    std::vector<int> best;
    double           best_energy = 0.0;
    double           best_known_energy = 0.0;
    bool             matched_best_known = false;
    std::size_t      steps = 0;
    bool             ok = false;
    NoData           code = NoData::None;
    std::string      nodata_reason;
};

/*
 * Simulated annealing for a QUBO with geometric cooling from t_start to
 * t_end over `sweeps` sweeps. `best_known_energy` is compared against the
 * returned best (pass NaN when unknown).
 */
SaResult simulated_annealing_qubo(const Qubo& p, std::uint64_t seed,
                                  std::size_t sweeps, double t_start,
                                  double t_end, double best_known_energy);

/* ------------------------------------------------------------------ */
/* Exact arithmetic                                                   */
/* ------------------------------------------------------------------ */

/* Normalised rational: den > 0 and gcd(|num|, den) == 1. */
struct Rational {
    std::int64_t num = 0;
    std::int64_t den = 1;
};

Result<Rational> rational(std::int64_t num, std::int64_t den);
Result<Rational> rational_add(const Rational& a, const Rational& b);
Result<Rational> rational_sub(const Rational& a, const Rational& b);
Result<Rational> rational_mul(const Rational& a, const Rational& b);
Result<Rational> rational_div(const Rational& a, const Rational& b);
bool             rational_equal(const Rational& a, const Rational& b) noexcept;

/*
 * Monic polynomial GCD over the rationals. Coefficients are ascending
 * (index 0 is the constant term). NODATA on rational overflow.
 */
Result<std::vector<Rational>> poly_gcd(const std::vector<Rational>& a,
                                       const std::vector<Rational>& b);

/* ------------------------------------------------------------------ */
/* Constraint solving                                                 */
/* ------------------------------------------------------------------ */

struct LpResult {
    Vec         x;
    double      objective = 0.0;
    bool        ok = false;
    NoData      code = NoData::None;
    std::string nodata_reason;
};

/*
 * Maximise c^T x subject to A x <= b and x >= 0 (dense simplex, two-phase so
 * negative right-hand sides are supported). NODATA on infeasible/unbounded.
 */
LpResult lp_simplex(const Vec& c, const std::vector<Vec>& A, const Vec& b);

struct IlpProblem {
    Vec         c;              /* maximise c^T x */
    std::vector<Vec> A;         /* A x <= b */
    Vec         b;
    std::vector<int> integer;   /* 1 => x_j must be integral */
};

struct IlpResult {
    Vec         x;
    double      objective = 0.0;
    std::size_t nodes = 0;
    bool        ok = false;
    NoData      code = NoData::None;
    std::string nodata_reason;
};

/* Branch-and-bound over the LP relaxation for tiny integer programs. */
IlpResult branch_and_bound_integer(const IlpProblem& p,
                                   std::size_t max_nodes = 100000);

/* ------------------------------------------------------------------ */
/* Sheaf cohomology / Laplacian                                       */
/* ------------------------------------------------------------------ */

/*
 * A cellular sheaf on a graph. Every vertex carries a stalk of dimension
 * `stalk_dim`; every edge carries a stalk of dimension `edge_dim`. For an
 * edge e = (u, v) the restriction maps are row-major matrices
 *   restriction_u : stalk(u) -> stalk(e)   (edge_dim x stalk_dim)
 *   restriction_v : stalk(v) -> stalk(e).
 * The coboundary is (B x)_e = F_{u⊴e} x_u - F_{v⊴e} x_v and the sheaf
 * Laplacian is L = B^T W B with the per-edge weights in `weights`
 * (empty means all ones).
 *
 * `nullity` is dim ker L = dim H^0 (global sections). For a flat connection
 * on a graph with C components and d-dimensional stalks the expected nullity
 * is d*C; `obstruction_dim` is the deficit max(0, expected - nullity), and
 * `smallest_nonzero` is the smallest positive eigenvalue (via Lanczos).
 */
struct SheafEdge {
    std::size_t u = 0;
    std::size_t v = 0;
    Vec         restriction_u;
    Vec         restriction_v;
};

struct SheafGraph {
    std::size_t             vertices = 0;
    std::size_t             stalk_dim = 0;
    std::size_t             edge_dim = 0;
    std::vector<SheafEdge>  edges;
    Vec                     weights; /* one per edge, or empty for all ones */
};

struct SheafResult {
    Vec         laplacian;       /* (V*d) x (V*d) dense, row-major */
    double      smallest_nonzero = 0.0;
    std::size_t nullity = 0;
    std::size_t expected_nullity = 0;
    std::size_t obstruction_dim = 0;
    bool        ok = false;
    NoData      code = NoData::None;
    std::string nodata_reason;
};

SheafResult sheaf_laplacian(const SheafGraph& g, double tol = 1e-9);

/* ------------------------------------------------------------------ */
/* Persistent homology                                                */
/* ------------------------------------------------------------------ */

struct SimplexEdge {
    std::size_t  u = 0;
    std::size_t  v = 0;
    std::int64_t weight = 0;
};

struct SimplexTriangle {
    std::size_t a = 0;
    std::size_t b = 0;
    std::size_t c = 0;
};

struct PersistencePair {
    std::size_t  dim = 0;
    std::int64_t birth = 0;
    std::int64_t death = 0; /* INT64_MAX when essential */
    bool         essential = false;
};

struct PersistenceResult {
    std::vector<PersistencePair> pairs; /* sorted by (dim, birth, death) */
    std::size_t h1_generators = 0;       /* H1 classes born (cycle edges) */
    std::size_t h1_killed = 0;           /* H1 classes filled by triangles */
    bool        ok = false;
    NoData      code = NoData::None;
    std::string nodata_reason;
};

/*
 * 0- and 1-dimensional persistence of a small filtered simplicial complex.
 * Vertices are born at filtration 0, edges at their integer `weight`, and a
 * triangle at the maximum weight of its three edges. H0 bars come from a
 * union-find over edges sorted by weight; H1 classes are born on cycle edges
 * and paired with filling triangles by exact GF(2) column reduction of the
 * boundary matrix. Integer arithmetic only; no rounding.
 */
PersistenceResult persistent_homology(
    std::size_t num_vertices, const std::vector<SimplexEdge>& edges,
    const std::vector<SimplexTriangle>& triangles);

/* ------------------------------------------------------------------ */
/* Entropic optimal transport (Sinkhorn)                              */
/* ------------------------------------------------------------------ */

struct SinkhornResult {
    Vec         transport;      /* m x n optimal plan, row-major */
    double      cost = 0.0;      /* <C, transport> */
    double      marginal_error = 0.0; /* max row/column marginal deviation */
    std::size_t iterations = 0;
    bool        converged = false;
    bool        ok = false;
    NoData      code = NoData::None;
    std::string nodata_reason;
};

/*
 * Entropic OT between histograms p (m) and q (n) with cost matrix C (m x n)
 * row-major: minimise <C, T> - epsilon H(T) subject to T 1 = p, T^T 1 = q.
 * Row/column scaling (Sinkhorn) on K = exp(-(C - min C)/epsilon). p and q
 * must have equal total mass. Reports convergence, cost and the marginal
 * error; non-convergence within `max_iter` is NODATA.
 */
SinkhornResult sinkhorn(const Vec& p, const Vec& q, const Vec& cost,
                        std::size_t m, std::size_t n, double epsilon,
                        double tol = 1e-10, std::size_t max_iter = 10000);

/* ------------------------------------------------------------------ */
/* CountSketch / Johnson-Lindenstrauss                                 */
/* ------------------------------------------------------------------ */

struct CountSketch {
    std::size_t                input_dim = 0;
    std::size_t                output_dim = 0;
    std::uint64_t              seed = 0;
    std::vector<std::uint32_t>  bucket; /* one bucket per input coordinate */
    std::vector<int>           sign;   /* +1 / -1 per input coordinate */
};

/* Deterministic seeded CountSketch: one nonzero per input column. */
CountSketch make_count_sketch(std::size_t input_dim, std::size_t output_dim,
                              std::uint64_t seed);
Vec         count_sketch_apply(const CountSketch& s, const Vec& x);

struct SketchDistortion {
    double      min_ratio = 0.0; /* min ||S d||^2 / ||d||^2 over pairs */
    double      max_ratio = 0.0;
    double      mean_ratio = 0.0;
    double      jl_eps = 0.0;    /* theoretical epsilon for m, delta */
    double      target_lower = 0.0;
    double      target_upper = 0.0;
    bool        within_bound = false;
    std::size_t pairs = 0;
    bool        ok = false;
    NoData      code = NoData::None;
    std::string nodata_reason;
};

/*
 * Draw `num_vectors` deterministic pseudo-random vectors in R^input_dim,
 * embed them with a seeded CountSketch into `output_dim` dimensions and
 * measure the squared-L2 distortion ratio of every pair. The theoretical
 * epsilon is the conservative JL rate sqrt(8 ln(2/delta)/output_dim);
 * `within_bound` is true iff every measured ratio lies in [1-eps, 1+eps].
 */
SketchDistortion measure_sketch_distortion(std::size_t input_dim,
                                           std::size_t output_dim,
                                           std::size_t num_vectors,
                                           std::uint64_t seed,
                                           double delta = 0.05);

/* ------------------------------------------------------------------ */
/* Belief propagation on a binary pairwise MRF                        */
/* ------------------------------------------------------------------ */

struct BinaryPairFactor {
    std::size_t i = 0;
    std::size_t j = 0;
    Vec         factor; /* 2x2 row-major: [f(0,0) f(0,1) f(1,0) f(1,1)] */
};

struct BinaryMrf {
    std::size_t                  nodes = 0;
    Vec                          unary; /* nodes*2 potentials */
    std::vector<BinaryPairFactor> pairs;
};

struct BpResult {
    Vec         marginals; /* nodes*2, each node normalised */
    double      max_residual = 0.0;
    std::size_t iterations = 0;
    bool        converged = false;
    bool        ok = false;
    NoData      code = NoData::None;
    std::string nodata_reason;
};

/*
 * Sum-product belief propagation. Exact on trees; on loopy graphs it is a
 * fixed point of the Bethe free energy and only approximate. Non-convergence
 * within `max_iter` is NODATA and the reason records the iteration count and
 * the final residual.
 */
BpResult belief_propagation(const BinaryMrf& mrf, double tol = 1e-10,
                            std::size_t max_iter = 1000);

/* Exact marginals by enumeration over all 2^n assignments (n <= 24). */
Result<Vec> mrf_exact_marginals(const BinaryMrf& mrf);

} // namespace cyber::science
