/* Standalone tests for cyber::geometry (Plan 47 / R58 dimensionality geometry).
 *
 * Build (no build-file edits):
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -fPIC -Iinclude src/cognitive/dimensionality_geometry.cpp \
 *       tests/test_dimensionality_geometry.cpp -o <scratch>/test_dim_geometry
 *
 * Covered: spectral/effective dimension (rank-5 in 32D vs isotropic control,
 * cut-wire zeroing), TwoNN/MLE intrinsic dimension (1D/2D manifolds, S^2 in
 * 64D, shuffled control, duplicate fail-closed), principal angles/Grassmann
 * distance, bivector coupling, Procrustes/holonomy, causal cones, DOF budget,
 * forensic top-k/66-plane lens, NaN/empty fail-closed and determinism.
 */

#include "cyber/dimensionality_geometry.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <utility>
#include <vector>

using namespace cyber::geometry;

namespace {

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);        \
            ++g_failures;                                                      \
        }                                                                      \
    } while (0)

bool approx(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::fabs(a - b) <= tol;
}

bool nodata_ok(const std::string& s) {
    return s.rfind("NODATA:", 0) == 0;
}

uint64_t g_rng = 0x243F6A8885A308D3ULL;

uint64_t splitmix() {
    uint64_t z = (g_rng += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double uniform01() {
    const uint64_t u = splitmix() >> 11;
    return static_cast<double>(u) * (1.0 / 9007199254740992.0);
}

double uniform_range(double lo, double hi) {
    return lo + (hi - lo) * uniform01();
}

double normal01() {
    double u1 = uniform01();
    if (u1 < 1e-300) u1 = 1e-300;
    const double u2 = uniform01();
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(2.0 * 3.14159265358979323846 * u2);
}

std::vector<double> random_basis(size_t rows, size_t cols) {
    std::vector<double> raw(rows * cols);
    for (double& v : raw) v = normal01();
    std::vector<double> q;
    std::string err;
    const bool ok = orthonormalize_columns(raw.data(), rows, cols, q, &err);
    if (!ok) {
        std::printf("FAIL random_basis: %s\n", err.c_str());
        ++g_failures;
    }
    return q;
}

bool columns_orthonormal(const std::vector<double>& q, size_t d, size_t k,
                         double tol = 1e-9) {
    for (size_t a = 0; a < k; ++a) {
        for (size_t b = 0; b < k; ++b) {
            double dot = 0.0;
            for (size_t r = 0; r < d; ++r) dot += q[r * k + a] * q[r * k + b];
            const double target = (a == b) ? 1.0 : 0.0;
            if (!(std::fabs(dot - target) <= tol)) return false;
        }
    }
    return true;
}

std::vector<double> make_line_data(size_t n, size_t d) {
    const std::vector<double> dir = random_basis(d, 1);
    std::vector<double> x(n * d, 0.0);
    for (size_t i = 0; i < n; ++i) {
        const double t = uniform_range(-1.0, 1.0);
        for (size_t r = 0; r < d; ++r) x[i * d + r] = t * dir[r];
    }
    return x;
}

std::vector<double> make_2d_data(size_t n, size_t d) {
    const std::vector<double> basis = random_basis(d, 2);
    std::vector<double> x(n * d, 0.0);
    for (size_t i = 0; i < n; ++i) {
        const double u = uniform_range(-1.0, 1.0);
        const double v = uniform_range(-1.0, 1.0);
        for (size_t r = 0; r < d; ++r) {
            x[i * d + r] = u * basis[r * 2 + 0] + v * basis[r * 2 + 1];
        }
    }
    return x;
}

std::vector<double> make_sphere_data(size_t n, size_t d) {
    const std::vector<double> basis = random_basis(d, 3);
    std::vector<double> x(n * d, 0.0);
    for (size_t i = 0; i < n; ++i) {
        const double g0 = normal01();
        const double g1 = normal01();
        const double g2 = normal01();
        const double nrm = std::sqrt(g0 * g0 + g1 * g1 + g2 * g2);
        const double u0 = g0 / nrm, u1 = g1 / nrm, u2 = g2 / nrm;
        for (size_t r = 0; r < d; ++r) {
            x[i * d + r] = u0 * basis[r * 3 + 0] + u1 * basis[r * 3 + 1] +
                           u2 * basis[r * 3 + 2];
        }
    }
    return x;
}

/* Rank-5 embedded in 32D. */
std::vector<double> make_rank5_data(size_t n, size_t d) {
    const std::vector<double> basis = random_basis(d, 5);
    std::vector<double> x(n * d, 0.0);
    double c[5];
    for (size_t i = 0; i < n; ++i) {
        for (double& v : c) v = normal01();
        for (size_t r = 0; r < d; ++r) {
            double val = 0.0;
            for (size_t a = 0; a < 5; ++a) val += c[a] * basis[r * 5 + a];
            x[i * d + r] = val + 1e-7 * normal01();
        }
    }
    return x;
}

void test_spectral() {
    const size_t n = 300, d = 32;
    const std::vector<double> x = make_rank5_data(n, d);
    const SpectralSummary s = compute_spectral_summary(x.data(), n, d, 8, nullptr);
    CHECK(s.valid);
    CHECK(s.nodata.empty());
    CHECK(s.rows == n && s.cols == d);
    CHECK(s.rank == 5);
    CHECK(approx(s.stable_rank, 5.0, 0.6));
    CHECK(approx(s.participation_ratio, 5.0, 0.6));
    CHECK(approx(s.effective_rank, 5.0, 0.6));
    CHECK(s.spectrum.size() == d);
    CHECK(s.top_energy_fractions.size() == 8);
    CHECK(approx(s.explained_energy, 1.0, 1e-6));
    double frac_sum = 0.0;
    for (double f : s.top_energy_fractions) frac_sum += f;
    CHECK(approx(frac_sum, s.explained_energy, 1e-12));
    for (size_t i = 0; i + 1 < s.spectrum.size(); ++i) {
        CHECK(s.spectrum[i] >= s.spectrum[i + 1] - 1e-12);
    }

    /* Determinism: repeat is bit-identical. */
    const SpectralSummary s2 = compute_spectral_summary(x.data(), n, d, 8, nullptr);
    CHECK(s2.valid && s2.rank == s.rank);
    CHECK(s2.stable_rank == s.stable_rank);
    CHECK(s2.participation_ratio == s.participation_ratio);
    CHECK(s2.effective_rank == s.effective_rank);
    CHECK(s2.explained_energy == s.explained_energy);
    CHECK(s2.top_energy_fractions == s.top_energy_fractions);
    CHECK(s2.spectrum == s.spectrum);

    /* Isotropic Gaussian control: full nominal rank, much higher effective
     * rank and lower top-5 energy concentration. */
    std::vector<double> iso(600 * 32);
    for (double& v : iso) v = normal01();
    const SpectralSummary si = compute_spectral_summary(iso.data(), 600, 32, 5, nullptr);
    CHECK(si.valid);
    CHECK(si.rank == 32);
    CHECK(si.effective_rank > 12.0);
    CHECK(si.effective_rank > s.effective_rank + 5.0);
    CHECK(si.participation_ratio > 12.0);
    CHECK(si.explained_energy < s.explained_energy - 0.05);

    /* Center option: non-zero mean inflates uncentered total variance. */
    std::vector<double> shifted = x;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < d; ++j) shifted[i * d + j] += 10.0;
    }
    SpectralOptions centered_opts;
    centered_opts.center = true;
    SpectralOptions raw_opts;
    raw_opts.center = false;
    const SpectralSummary sc = compute_spectral_summary(shifted.data(), n, d, 4, &centered_opts);
    const SpectralSummary su = compute_spectral_summary(shifted.data(), n, d, 4, &raw_opts);
    CHECK(sc.valid && su.valid);
    CHECK(su.total_variance > sc.total_variance * 10.0);
    CHECK(approx(sc.stable_rank, s.stable_rank, 1e-6));
    CHECK(sc.effective_rank > 0.0 && su.effective_rank > 0.0);
    CHECK(sc.top_energy_fractions.size() == 4 && su.top_energy_fractions.size() == 4);

    /* Cut-wire: zeroing one of three active dimensions collapses rank 3->2
     * and drops effective rank. */
    const size_t nd = 240, dd = 8;
    std::vector<double> diag(nd * dd, 0.0);
    for (size_t i = 0; i < nd; ++i) {
        diag[i * dd + 0] = normal01();
        diag[i * dd + 1] = normal01();
        diag[i * dd + 2] = normal01();
    }
    const SpectralSummary before = compute_spectral_summary(diag.data(), nd, dd, 4, nullptr);
    CHECK(before.valid && before.rank == 3);
    CHECK(approx(before.effective_rank, 3.0, 0.25));
    std::vector<double> cut = diag;
    for (size_t i = 0; i < nd; ++i) cut[i * dd + 2] = 0.0;
    const SpectralSummary after = compute_spectral_summary(cut.data(), nd, dd, 4, nullptr);
    CHECK(after.valid && after.rank == 2);
    CHECK(after.effective_rank < before.effective_rank - 0.5);
    CHECK(approx(after.stable_rank, 2.0, 0.25));

    /* Zero variance is explicit rank 0, not a fabricated dimension. */
    std::vector<double> zeros(50 * 4, 0.0);
    const SpectralSummary sz = compute_spectral_summary(zeros.data(), 50, 4, 4, nullptr);
    CHECK(sz.valid && sz.rank == 0 && sz.effective_rank == 0.0 &&
          sz.stable_rank == 0.0 && sz.participation_ratio == 0.0);

    /* Degenerate max_dirs == 0. */
    const SpectralSummary sd0 = compute_spectral_summary(x.data(), n, d, 0, nullptr);
    CHECK(sd0.valid && sd0.top_energy_fractions.empty() && sd0.explained_energy == 0.0);
}

void test_intrinsic() {
    /* 1D line in 8D. */
    const size_t n1 = 320, d1 = 8;
    const std::vector<double> line = make_line_data(n1, d1);
    const IntrinsicDimensionResult two_line =
        intrinsic_dimension_twonn(line.data(), n1, d1);
    const IntrinsicDimensionResult mle_line =
        intrinsic_dimension_mle(line.data(), n1, d1, 10);
    CHECK(two_line.valid && mle_line.valid);
    CHECK(two_line.estimate > 0.7 && two_line.estimate < 1.5);
    CHECK(mle_line.estimate > 0.7 && mle_line.estimate < 1.6);
    CHECK(two_line.points_used >= 300 && mle_line.points_used >= 300);
    CHECK(two_line.k == 2 && mle_line.k == 10);
    CHECK(std::isfinite(two_line.std_error) && std::isfinite(mle_line.std_error));

    /* Determinism. */
    const IntrinsicDimensionResult two_line2 =
        intrinsic_dimension_twonn(line.data(), n1, d1);
    const IntrinsicDimensionResult mle_line2 =
        intrinsic_dimension_mle(line.data(), n1, d1, 10);
    CHECK(two_line2.estimate == two_line.estimate &&
          two_line2.std_error == two_line.std_error);
    CHECK(mle_line2.estimate == mle_line.estimate &&
          mle_line2.std_error == mle_line.std_error);

    /* 2D plane in 16D. */
    const size_t n2 = 400, d2 = 16;
    const std::vector<double> plane = make_2d_data(n2, d2);
    const IntrinsicDimensionResult two_plane =
        intrinsic_dimension_twonn(plane.data(), n2, d2);
    const IntrinsicDimensionResult mle_plane =
        intrinsic_dimension_mle(plane.data(), n2, d2, 10);
    CHECK(two_plane.valid && mle_plane.valid);
    CHECK(two_plane.estimate > 1.5 && two_plane.estimate < 2.7);
    CHECK(mle_plane.estimate > 1.5 && mle_plane.estimate < 2.8);
    CHECK(two_plane.estimate > two_line.estimate + 0.4);
    CHECK(mle_plane.estimate > mle_line.estimate + 0.4);

    /* Sphere S^2 embedded in 64D: intrinsic dimension ~2. */
    const size_t ns = 500, ds = 64;
    const std::vector<double> sphere = make_sphere_data(ns, ds);
    const IntrinsicDimensionResult two_sphere =
        intrinsic_dimension_twonn(sphere.data(), ns, ds);
    const IntrinsicDimensionResult mle_sphere =
        intrinsic_dimension_mle(sphere.data(), ns, ds, 10);
    CHECK(two_sphere.valid && mle_sphere.valid);
    CHECK(two_sphere.estimate > 1.5 && two_sphere.estimate < 2.8);
    CHECK(mle_sphere.estimate > 1.5 && mle_sphere.estimate < 2.9);
    CHECK(two_sphere.estimate < 6.0 && mle_sphere.estimate < 6.0);

    /* Shuffled-column control: destroying the 1D manifold raises intrinsic
     * dimension well above the aligned line. */
    std::vector<double> shuffled = line;
    for (size_t col = 0; col < d1; ++col) {
        for (size_t i = n1; i > 1; --i) {
            const size_t j = static_cast<size_t>(splitmix() % i);
            std::swap(shuffled[(i - 1) * d1 + col], shuffled[j * d1 + col]);
        }
    }
    const IntrinsicDimensionResult two_shuf =
        intrinsic_dimension_twonn(shuffled.data(), n1, d1);
    const IntrinsicDimensionResult mle_shuf =
        intrinsic_dimension_mle(shuffled.data(), n1, d1, 10);
    CHECK(two_shuf.valid && mle_shuf.valid);
    CHECK(two_shuf.estimate > two_line.estimate + 0.8);
    CHECK(mle_shuf.estimate > mle_line.estimate + 0.5);
    CHECK(two_shuf.estimate > 1.8);

    /* Degenerate duplicates fail closed. */
    std::vector<double> dup(60 * 4, 1.25);
    const IntrinsicDimensionResult two_dup =
        intrinsic_dimension_twonn(dup.data(), 60, 4);
    const IntrinsicDimensionResult mle_dup =
        intrinsic_dimension_mle(dup.data(), 60, 4, 5);
    CHECK(!two_dup.valid && nodata_ok(two_dup.nodata));
    CHECK(!mle_dup.valid && nodata_ok(mle_dup.nodata));
    /* Second copy of a single point is still degenerate. */
    std::vector<double> two_pts = {0, 0, 1, 1, 2, 2};
    const IntrinsicDimensionResult two_small =
        intrinsic_dimension_twonn(two_pts.data(), 3, 2);
    CHECK(!two_small.valid && nodata_ok(two_small.nodata));
    /* Invalid k bounds. */
    const IntrinsicDimensionResult bad_k1 =
        intrinsic_dimension_mle(line.data(), n1, d1, 1);
    const IntrinsicDimensionResult bad_k2 =
        intrinsic_dimension_mle(line.data(), n1, d1, 5000);
    CHECK(!bad_k1.valid && nodata_ok(bad_k1.nodata));
    CHECK(!bad_k2.valid && nodata_ok(bad_k2.nodata));
}

void test_principal_angles() {
    const size_t d = 4;
    const size_t k = 2;
    std::vector<double> q1(d * k, 0.0);
    q1[0 * k + 0] = 1.0; /* col0 = e0 */
    q1[1 * k + 1] = 1.0; /* col1 = e1 */

    /* Identical subspaces -> zero angles. */
    const PrincipalAngles same = principal_angles(q1.data(), d, k, q1.data(), k);
    CHECK(same.valid && same.k == 2);
    CHECK(approx(same.angles[0], 0.0, 1e-9));
    CHECK(approx(same.angles[1], 0.0, 1e-9));
    CHECK(approx(same.grassmann_distance, 0.0, 1e-9));
    CHECK(approx(same.max_principal_angle, 0.0, 1e-9));

    /* Both axes rotated by known angle alpha into (e0,e2) / (e1,e3). */
    const double alpha = 0.7;
    const double ca = std::cos(alpha), sa = std::sin(alpha);
    std::vector<double> q2(d * k, 0.0);
    q2[0 * k + 0] = ca;
    q2[2 * k + 0] = sa;
    q2[1 * k + 1] = ca;
    q2[3 * k + 1] = sa;
    const PrincipalAngles rot = principal_angles(q1.data(), d, k, q2.data(), k);
    CHECK(rot.valid && rot.k == 2);
    CHECK(approx(rot.angles[0], alpha, 1e-8));
    CHECK(approx(rot.angles[1], alpha, 1e-8));
    CHECK(approx(rot.cosines[0], ca, 1e-8));
    CHECK(approx(rot.max_principal_angle, alpha, 1e-8));
    CHECK(approx(rot.grassmann_distance, std::sqrt(2.0) * alpha, 1e-8));
    CHECK(approx(rot.chordal_distance, std::sqrt(2.0) * sa, 1e-8));

    /* Orthogonal subspaces -> pi/2. */
    std::vector<double> q3(d * k, 0.0);
    q3[2 * k + 0] = 1.0;
    q3[3 * k + 1] = 1.0;
    const PrincipalAngles orth = principal_angles(q1.data(), d, k, q3.data(), k);
    CHECK(orth.valid);
    CHECK(approx(orth.max_principal_angle, 3.14159265358979323846 / 2.0, 1e-8));
    CHECK(approx(orth.angles[0], 3.14159265358979323846 / 2.0, 1e-8));
    CHECK(approx(orth.grassmann_distance,
                 std::sqrt(2.0) * 3.14159265358979323846 / 2.0, 1e-8));
    CHECK(approx(orth.cosines[0], 0.0, 1e-8));

    /* Mixed: one common axis, one at beta. */
    const double beta = 0.4;
    std::vector<double> q4(d * k, 0.0);
    q4[0 * k + 0] = 1.0;
    q4[1 * k + 1] = std::cos(beta);
    q4[2 * k + 1] = std::sin(beta);
    const PrincipalAngles mixed = principal_angles(q1.data(), d, k, q4.data(), k);
    CHECK(mixed.valid);
    CHECK(approx(mixed.angles[0], 0.0, 1e-8));
    CHECK(approx(mixed.angles[1], beta, 1e-8));
    CHECK(approx(mixed.max_principal_angle, beta, 1e-8));

    /* Unequal ranks: k1=2 vs k2=1. */
    const PrincipalAngles partial = principal_angles(q1.data(), d, k, q1.data(), 1);
    CHECK(partial.valid && partial.k == 1);
    CHECK(approx(partial.angles[0], 0.0, 1e-9));

    /* Orthonormalization helper (raw non-orthogonal columns). */
    std::vector<double> raw = {1.0, 1.0, 0.0, 1.0, 0.0, 1.0}; /* 3x2 row-major */
    std::vector<double> qo;
    std::string err;
    CHECK(orthonormalize_columns(raw.data(), 3, 2, qo, &err));
    CHECK(columns_orthonormal(qo, 3, 2));
    const PrincipalAngles raw_same =
        principal_angles(raw.data(), 3, 2, raw.data(), 2, false);
    CHECK(raw_same.valid && approx(raw_same.grassmann_distance, 0.0, 1e-9));
    std::vector<double> dep = {1.0, 2.0, 0.0, 0.0}; /* 2x2 identical cols */
    std::vector<double> qdep;
    CHECK(!orthonormalize_columns(dep.data(), 2, 2, qdep, &err));
    CHECK(nodata_ok(err));

    /* Determinism. */
    const PrincipalAngles rot2 = principal_angles(q1.data(), d, k, q2.data(), k);
    CHECK(rot2.angles == rot.angles && rot2.cosines == rot.cosines &&
          rot2.grassmann_distance == rot.grassmann_distance);

    /* Shuffled control destroys alignment. */
    const size_t ds = 8, ks = 2;
    const std::vector<double> qa = random_basis(ds, ks);
    const PrincipalAngles aligned =
        principal_angles(qa.data(), ds, ks, qa.data(), ks);
    CHECK(aligned.valid && approx(aligned.grassmann_distance, 0.0, 1e-9));
    std::vector<double> qb = qa;
    for (size_t i = qb.size(); i > 1; --i) {
        const size_t j = static_cast<size_t>(splitmix() % i);
        std::swap(qb[i - 1], qb[j]);
    }
    const PrincipalAngles scrambled =
        principal_angles(qa.data(), ds, ks, qb.data(), ks, false);
    CHECK(scrambled.valid);
    CHECK(scrambled.grassmann_distance > aligned.grassmann_distance + 0.5);
    CHECK(scrambled.max_principal_angle > 0.3);
}

void test_bivector() {
    const double theta = 0.6;
    std::vector<double> rot = {0.0, -theta, theta, 0.0};
    const BivectorCoupling b = bivector_coupling(rot.data(), 2);
    CHECK(b.valid && b.k == 2);
    CHECK(b.skew.size() == 4);
    CHECK(approx(b.skew[0], 0.0, 1e-15));
    CHECK(approx(b.skew[3], 0.0, 1e-15));
    CHECK(approx(b.skew[1], -theta, 1e-12));
    CHECK(approx(b.skew[2], theta, 1e-12));
    CHECK(approx(b.skew[1] + b.skew[2], 0.0, 1e-12));
    CHECK(b.pairwise_plane_energy.size() == 1);
    CHECK(approx(b.pairwise_plane_energy[0], 2.0 * theta * theta, 1e-12));
    CHECK(approx(b.skew_frobenius, std::sqrt(2.0) * theta, 1e-12));
    CHECK(approx(b.symmetric_frobenius, 0.0, 1e-12));
    CHECK(approx(b.skew_fraction, 1.0, 1e-12));
    CHECK(approx(b.skew_frobenius * b.skew_frobenius,
                 b.pairwise_plane_energy[0], 1e-12));

    /* k=12 gives C(12,2)=66 planes; skew is exactly antisymmetric. */
    const size_t k = 12;
    std::vector<double> a(k * k);
    for (double& v : a) v = uniform_range(-1.0, 1.0);
    const BivectorCoupling bc = bivector_coupling(a.data(), k);
    CHECK(bc.valid && bc.k == 12);
    CHECK(bc.skew.size() == 144);
    CHECK(bc.pairwise_plane_energy.size() == 66);
    for (size_t i = 0; i < k; ++i) {
        CHECK(approx(bc.skew[i * k + i], 0.0, 1e-15));
        for (size_t j = 0; j < k; ++j) {
            CHECK(approx(bc.skew[i * k + j] + bc.skew[j * k + i], 0.0, 1e-12));
            CHECK(approx(bc.skew[i * k + j], 0.5 * (a[i * k + j] - a[j * k + i]),
                         1e-12));
        }
    }
    double sum_e = 0.0;
    for (double e : bc.pairwise_plane_energy) sum_e += e;
    CHECK(approx(sum_e, bc.skew_frobenius * bc.skew_frobenius, 1e-10));
    CHECK(approx(bc.skew_frobenius * bc.skew_frobenius +
                     bc.symmetric_frobenius * bc.symmetric_frobenius,
                 bc.total_frobenius * bc.total_frobenius, 1e-10));
    CHECK(bc.skew_fraction > 0.0 && bc.skew_fraction < 1.0);
    CHECK(approx(bc.skew_fraction,
                 bc.skew_frobenius / bc.total_frobenius, 1e-12));
    /* Plane index ordering: C(k,2) entries all distinct. */
    for (size_t i = 0; i < k; ++i) {
        for (size_t j = i + 1; j < k; ++j) {
            const size_t idx = bivector_plane_index(k, i, j);
            CHECK(idx < 66);
            if (i == 0 && j == 1) CHECK(idx == 0);
            if (i == 10 && j == 11) CHECK(idx == 65);
        }
    }
    const BivectorCoupling bc2 = bivector_coupling(a.data(), k);
    CHECK(bc2.skew == bc.skew &&
          bc2.pairwise_plane_energy == bc.pairwise_plane_energy);
}

void test_transport_holonomy() {
    const size_t d = 6, k = 3;
    std::vector<double> b0(d * k, 0.0);
    for (size_t j = 0; j < k; ++j) b0[j * k + j] = 1.0; /* cols e0,e1,e2 */

    /* Identity path: all layers identical -> zero holonomy, zero drift. */
    const size_t L = 4;
    std::vector<double> same(L * d * k);
    for (size_t l = 0; l < L; ++l) {
        std::copy(b0.begin(), b0.end(), same.begin() + l * d * k);
    }
    const LayerTransportResult id =
        layer_transport_holonomy(same.data(), L, d, k, true);
    CHECK(id.valid && id.layers == L && id.k == k && id.closed_loop);
    CHECK(approx(id.holonomy_angle, 0.0, 1e-9));
    CHECK(approx(id.holonomy_frobenius, 0.0, 1e-9));
    CHECK(approx(id.subspace_drift, 0.0, 1e-9));
    CHECK(approx(id.mean_subspace_drift, 0.0, 1e-9));
    CHECK(approx(id.procrustes_residual, 0.0, 1e-9));
    CHECK(id.step_angles.size() == L);
    for (double ang : id.step_angles) CHECK(approx(ang, 0.0, 1e-9));
    CHECK(id.composite_rotation.size() == k * k);
    for (size_t i = 0; i < k; ++i) {
        for (size_t j = 0; j < k; ++j) {
            const double target = (i == j) ? 1.0 : 0.0;
            CHECK(approx(id.composite_rotation[i * k + j], target, 1e-9));
        }
    }

    /* Known rotation path: each layer basis is B0 * Q^l, Q=rot(pi/8) in the
     * (0,1) plane plus identity on axis 2. Open 4-layer path (closed_loop
     * false) composes Q^3 -> holonomy angle 3*pi/8. */
    const double alpha = 3.14159265358979323846 / 8.0;
    const double ca = std::cos(alpha), sa = std::sin(alpha);
    std::vector<double> q(k * k, 0.0);
    q[0 * k + 0] = ca;
    q[0 * k + 1] = -sa;
    q[1 * k + 0] = sa;
    q[1 * k + 1] = ca;
    q[2 * k + 2] = 1.0;
    std::vector<double> path(L * d * k, 0.0);
    std::vector<double> cur = b0;
    for (size_t l = 0; l < L; ++l) {
        std::copy(cur.begin(), cur.end(), path.begin() + l * d * k);
        std::vector<double> next(d * k, 0.0);
        for (size_t row = 0; row < d; ++row) {
            for (size_t col = 0; col < k; ++col) {
                double acc = 0.0;
                for (size_t t = 0; t < k; ++t) {
                    acc += cur[row * k + t] * q[t * k + col];
                }
                next[row * k + col] = acc;
            }
        }
        cur.swap(next);
    }
    const LayerTransportResult rot =
        layer_transport_holonomy(path.data(), L, d, k, false);
    CHECK(rot.valid && !rot.closed_loop);
    const double expected_angle = 3.0 * alpha; /* (L-1)*alpha = 3*pi/8 */
    const double expected_frob =
        std::sqrt(4.0 - 4.0 * std::cos(3.0 * alpha));
    CHECK(approx(rot.holonomy_angle, expected_angle, 1e-8));
    CHECK(approx(rot.holonomy_frobenius, expected_frob, 1e-8));
    CHECK(approx(rot.subspace_drift, 0.0, 1e-8));
    CHECK(approx(rot.procrustes_residual, 0.0, 1e-8));
    CHECK(rot.step_angles.size() == L - 1);
    for (double ang : rot.step_angles) CHECK(approx(ang, alpha, 1e-8));

    /* Same frame path closed into a cycle: closing leg cancels the cumulative
     * frame rotation (pure-gauge loop) -> zero holonomy, zero drift. */
    const LayerTransportResult rot_closed =
        layer_transport_holonomy(path.data(), L, d, k, true);
    CHECK(rot_closed.valid && rot_closed.closed_loop);
    CHECK(approx(rot_closed.holonomy_angle, 0.0, 1e-8));
    CHECK(approx(rot_closed.holonomy_frobenius, 0.0, 1e-8));
    CHECK(approx(rot_closed.subspace_drift, 0.0, 1e-8));
    CHECK(rot_closed.step_angles.size() == L);

    /* Direct Procrustes helper: from B0 to B0*Q => R = Q. */
    std::vector<double> to(d * k, 0.0);
    for (size_t row = 0; row < d; ++row) {
        for (size_t col = 0; col < k; ++col) {
            double acc = 0.0;
            for (size_t t = 0; t < k; ++t) acc += b0[row * k + t] * q[t * k + col];
            to[row * k + col] = acc;
        }
    }
    std::vector<double> r;
    std::string err;
    CHECK(procrustes_rotation(b0.data(), to.data(), d, k, r, &err));
    CHECK(r.size() == k * k);
    for (size_t i = 0; i < k * k; ++i) CHECK(approx(r[i], q[i], 1e-8));

    /* Open path with one transition: same rotation angle, no closing leg. */
    const LayerTransportResult open =
        layer_transport_holonomy(path.data(), 2, d, k, false);
    CHECK(open.valid && !open.closed_loop);
    CHECK(open.step_angles.size() == 1);
    CHECK(approx(open.holonomy_angle, alpha, 1e-8));
    CHECK(approx(open.subspace_drift, 0.0, 1e-8));

    /* Nonzero subspace drift: e0,e1 vs e1,e2 in 4D => principal angles
     * [0, pi/2], Grassmann distance pi/2. */
    const size_t d2 = 4, k2 = 2;
    std::vector<double> bases(2 * d2 * k2, 0.0);
    bases[0 * d2 * k2 + 0 * k2 + 0] = 1.0;
    bases[0 * d2 * k2 + 1 * k2 + 1] = 1.0;
    bases[1 * d2 * k2 + 1 * k2 + 0] = 1.0;
    bases[1 * d2 * k2 + 2 * k2 + 1] = 1.0;
    const LayerTransportResult drift =
        layer_transport_holonomy(bases.data(), 2, d2, k2, true);
    CHECK(drift.valid);
    CHECK(approx(drift.subspace_drift, 3.14159265358979323846 / 2.0, 1e-8));
    CHECK(approx(drift.mean_subspace_drift, 3.14159265358979323846 / 2.0, 1e-8));
    CHECK(drift.procrustes_residual > 0.1);

    /* Closed loop over varying subspaces has genuine curvature: use three
     * deterministic random orthonormal 2D bases in 4D.  The composite is
     * orthogonal, matches the ordered product of the step rotations, and its
     * reported holonomy matches its own trace/Frobenius norm. */
    const size_t dc = 4, kc = 2;
    std::vector<double> cb(3 * dc * kc, 0.0);
    std::vector<double> rq0 = random_basis(dc, kc);
    std::vector<double> rq1 = random_basis(dc, kc);
    std::vector<double> rq2 = random_basis(dc, kc);
    std::copy(rq0.begin(), rq0.end(), cb.begin());
    std::copy(rq1.begin(), rq1.end(), cb.begin() + dc * kc);
    std::copy(rq2.begin(), rq2.end(), cb.begin() + 2 * dc * kc);
    const LayerTransportResult cyc_res =
        layer_transport_holonomy(cb.data(), 3, dc, kc, true);
    CHECK(cyc_res.valid);
    CHECK(cyc_res.composite_rotation.size() == kc * kc);
    CHECK(cyc_res.step_rotations.size() == 3 * kc * kc);
    double trace = 0.0;
    for (size_t i = 0; i < kc; ++i) trace += cyc_res.composite_rotation[i * kc + i];
    for (size_t a = 0; a < kc; ++a) {
        for (size_t b = 0; b < kc; ++b) {
            double dot = 0.0;
            for (size_t r = 0; r < kc; ++r) {
                dot += cyc_res.composite_rotation[r * kc + a] *
                       cyc_res.composite_rotation[r * kc + b];
            }
            CHECK(approx(dot, (a == b) ? 1.0 : 0.0, 1e-8));
        }
    }
    /* Manual ordered product R0 * R1 * R2. */
    std::vector<double> prod(kc * kc, 0.0);
    for (size_t i = 0; i < kc; ++i) prod[i * kc + i] = 1.0;
    for (size_t s = 0; s < 3; ++s) {
        std::vector<double> next(kc * kc, 0.0);
        const double* rs = cyc_res.step_rotations.data() + s * kc * kc;
        for (size_t i = 0; i < kc; ++i) {
            for (size_t t = 0; t < kc; ++t) {
                for (size_t j = 0; j < kc; ++j) {
                    next[i * kc + j] += prod[i * kc + t] * rs[t * kc + j];
                }
            }
        }
        prod.swap(next);
    }
    for (size_t i = 0; i < kc * kc; ++i) {
        CHECK(approx(cyc_res.composite_rotation[i], prod[i], 1e-10));
    }
    CHECK(cyc_res.holonomy_frobenius > 0.1);
    CHECK(approx(cyc_res.holonomy_frobenius,
                 std::sqrt(std::max(0.0, 2.0 * static_cast<double>(kc) - 2.0 * trace)),
                 1e-8));
    CHECK(approx(cyc_res.holonomy_angle, std::acos(std::max(-1.0, std::min(1.0, trace / 2.0))),
                 1e-8));
    CHECK(cyc_res.subspace_drift > 0.1);
    CHECK(cyc_res.procrustes_residual > 0.01);

    /* Determinism. */
    const LayerTransportResult rot2 =
        layer_transport_holonomy(path.data(), L, d, k, false);
    CHECK(rot2.holonomy_angle == rot.holonomy_angle &&
          rot2.holonomy_frobenius == rot.holonomy_frobenius &&
          rot2.composite_rotation == rot.composite_rotation);
}

void test_causal_cone() {
    const size_t n = 5;
    std::vector<double> adj(n * n, 0.0);
    adj[0 * n + 1] = 0.7;
    adj[0 * n + 2] = 0.2;
    adj[1 * n + 3] = 1.0;
    adj[2 * n + 3] = 0.5;
    adj[3 * n + 4] = 0.9;
    adj[4 * n + 0] = -1.0; /* negative is not an edge */

    std::vector<uint8_t> r;
    CHECK(causal_cone(adj.data(), n, 0, r));
    CHECK(r.size() == n);
    for (size_t i = 0; i < n; ++i) CHECK(r[i] == 1);
    CHECK(causal_cone(adj.data(), n, 4, r));
    CHECK(r[4] == 1 && r[0] == 0 && r[1] == 0 && r[2] == 0 && r[3] == 0);
    CHECK(causal_cone(adj.data(), n, 1, r));
    CHECK(r.size() == n);
    CHECK(r[1] == 1 && r[3] == 1 && r[4] == 1);
    CHECK(r[0] == 0 && r[2] == 0);
    CHECK(causal_cone(adj.data(), n, 2, r));
    CHECK(r[2] == 1 && r[3] == 1 && r[4] == 1 && r[0] == 0 && r[1] == 0);

    /* Determinism. */
    std::vector<uint8_t> r2;
    CHECK(causal_cone(adj.data(), n, 0, r2));
    std::vector<uint8_t> r3;
    CHECK(causal_cone(adj.data(), n, 0, r3));
    CHECK(r2.size() == r3.size());
    bool same_bits = true;
    for (size_t i = 0; i < r2.size(); ++i) {
        if (r2[i] != r3[i]) same_bits = false;
    }
    CHECK(same_bits);

    /* Cycle: 0->1->2->0 and 2->3. */
    const size_t m = 4;
    std::vector<double> cyc(m * m, 0.0);
    cyc[0 * m + 1] = 1.0;
    cyc[1 * m + 2] = 1.0;
    cyc[2 * m + 0] = 1.0;
    cyc[2 * m + 3] = 1.0;
    CHECK(causal_cone(cyc.data(), m, 0, r));
    for (size_t i = 0; i < m; ++i) CHECK(r[i] == 1);
    CHECK(causal_cone(cyc.data(), m, 3, r));
    CHECK(r[3] == 1 && r[0] == 0 && r[1] == 0 && r[2] == 0);
    /* Multi-seed overload. */
    const std::vector<size_t> seeds = {1, 3};
    CHECK(causal_cone(cyc.data(), m, seeds, r));
    for (size_t i = 0; i < m; ++i) CHECK(r[i] == 1);
    const size_t seed_arr[2] = {3, 2};
    CHECK(causal_cone(cyc.data(), m, seed_arr, 2, r));
    for (size_t i = 0; i < m; ++i) CHECK(r[i] == 1);

    /* Out-of-range seed and non-finite fail closed. */
    r.assign(m, 1);
    CHECK(!causal_cone(cyc.data(), m, 99, r));
    CHECK(r.empty());
    std::vector<double> bad = cyc;
    bad[1] = std::numeric_limits<double>::quiet_NaN();
    CHECK(!causal_cone(bad.data(), m, 0, r));
    CHECK(r.empty());
    CHECK(!causal_cone(nullptr, m, 0, r));
}

void test_dof_budget() {
    const size_t n = 400, d = 4;
    std::vector<double> raw(n * d);
    for (double& v : raw) v = normal01();
    /* Center columns, orthonormalize, then scale to exact variances. */
    for (size_t c = 0; c < d; ++c) {
        double mean = 0.0;
        for (size_t i = 0; i < n; ++i) mean += raw[i * d + c];
        mean /= static_cast<double>(n);
        for (size_t i = 0; i < n; ++i) raw[i * d + c] -= mean;
    }
    std::vector<double> q;
    std::string err;
    CHECK(orthonormalize_columns(raw.data(), n, d, q, &err));
    const double var[4] = {4.0, 1.0, 0.25, 0.25};
    std::vector<double> x(n * d);
    for (size_t i = 0; i < n; ++i) {
        for (size_t c = 0; c < d; ++c) {
            x[i * d + c] = q[i * d + c] * std::sqrt(var[c] * static_cast<double>(n));
        }
    }
    const std::vector<double> w = {1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0};
    const DofBudget db = compute_dof_budget(x.data(), n, d, w.data(), 2);
    CHECK(db.valid);
    CHECK(db.samples == n && db.ambient_dim == d && db.readout_dim == 2);
    CHECK(db.active_dim == 2);
    CHECK(approx(db.total_variance, 5.5, 1e-8));
    CHECK(approx(db.active_variance, 5.0, 1e-8));
    CHECK(approx(db.gauge_variance, 0.5, 1e-8));
    CHECK(approx(db.active_fraction, 5.0 / 5.5, 1e-8));
    CHECK(approx(db.gauge_fraction, 0.5 / 5.5, 1e-8));
    CHECK(approx(db.active_fraction + db.gauge_fraction, 1.0, 1e-12));
    CHECK(db.covariance_eigenvalues.size() == d);
    CHECK(approx(db.covariance_eigenvalues[0], 4.0, 1e-8));
    CHECK(approx(db.covariance_eigenvalues[1], 1.0, 1e-8));
    CHECK(approx(db.covariance_eigenvalues[2], 0.25, 1e-8));
    CHECK(approx(db.covariance_eigenvalues[3], 0.25, 1e-8));
    double entropy = 0.0;
    for (size_t i = 0; i < d; ++i) {
        const double p = var[i] / 5.5;
        entropy -= p * std::log(p);
    }
    CHECK(approx(db.effective_rank, std::exp(entropy), 1e-7));

    /* Redundant readout row: rank of W stays 2. */
    const std::vector<double> w_red = {1.0, 0.0, 0.0, 0.0,
                                       0.0, 1.0, 0.0, 0.0,
                                       2.0, 0.0, 0.0, 0.0};
    const DofBudget dbr = compute_dof_budget(x.data(), n, d, w_red.data(), 3);
    CHECK(dbr.valid && dbr.active_dim == 2);
    CHECK(approx(dbr.active_variance, 5.0, 1e-8));
    CHECK(approx(dbr.active_fraction, 5.0 / 5.5, 1e-8));

    /* Zero readout W: everything is gauge/read-null. */
    std::vector<double> w0(4, 0.0);
    const DofBudget dbz = compute_dof_budget(x.data(), n, d, w0.data(), 1);
    CHECK(dbz.valid && dbz.active_dim == 0);
    CHECK(approx(dbz.active_variance, 0.0, 1e-12));
    CHECK(approx(dbz.gauge_variance, 5.5, 1e-8));
    CHECK(approx(dbz.active_fraction, 0.0, 1e-12));
    CHECK(approx(dbz.gauge_fraction, 1.0, 1e-8));

    /* Determinism. */
    const DofBudget db2 = compute_dof_budget(x.data(), n, d, w.data(), 2);
    CHECK(db2.active_variance == db.active_variance &&
          db2.gauge_variance == db.gauge_variance &&
          db2.effective_rank == db.effective_rank &&
          db2.covariance_eigenvalues == db.covariance_eigenvalues);

    /* Centered zero-variance data: explicit zero fractions. */
    std::vector<double> constant(n * d, 3.0);
    const DofBudget dbc = compute_dof_budget(constant.data(), n, d, w.data(), 2);
    CHECK(dbc.valid && dbc.total_variance == 0.0 &&
          dbc.active_fraction == 0.0 && dbc.gauge_fraction == 0.0);
}

void test_forensic_lens() {
    const size_t n = 300, d = 32;
    const std::vector<double> x = make_rank5_data(n, d);

    /* k=5 captures the rank-5 subspace with tiny residual. */
    const TopKGeometry top5 = select_top_k_directions(x.data(), n, d, 5);
    CHECK(top5.valid && top5.k == 5 && top5.ambient_dim == d);
    CHECK(top5.directions.size() == d * 5);
    CHECK(top5.eigenvalues.size() == 5);
    CHECK(columns_orthonormal(top5.directions, d, 5, 1e-8));
    CHECK(top5.explained_energy > 0.999999);
    CHECK(top5.projection_residual < 1e-6);
    for (size_t i = 0; i + 1 < top5.eigenvalues.size(); ++i) {
        CHECK(top5.eigenvalues[i] >= top5.eigenvalues[i + 1] - 1e-12);
    }
    const TopKGeometry top5b = select_top_k_directions(x.data(), n, d, 5);
    CHECK(top5b.directions == top5.directions &&
          top5b.eigenvalues == top5.eigenvalues);

    /* Default k=12 lens on rank-5 data: 12 orthonormal directions, nearly all
     * energy explained, residual honest and tiny. */
    const TopKGeometry top12r = select_top_k_directions(x.data(), n, d);
    CHECK(top12r.valid && top12r.k == kForensicLensK);
    CHECK(top12r.directions.size() == d * 12);
    CHECK(columns_orthonormal(top12r.directions, d, 12, 1e-7));
    CHECK(top12r.explained_energy > 0.999999);
    CHECK(top12r.projection_residual < 1e-6);

    /* k=12 on isotropic 32D data: partial energy and positive residual. */
    std::vector<double> iso(500 * d);
    for (double& v : iso) v = normal01();
    const TopKGeometry top12i = select_top_k_directions(iso.data(), 500, d, 12);
    CHECK(top12i.valid && top12i.k == 12);
    CHECK(columns_orthonormal(top12i.directions, d, 12, 1e-7));
    CHECK(top12i.explained_energy > 0.25 && top12i.explained_energy < 0.98);
    CHECK(top12i.projection_residual > 0.02);
    CHECK(approx(top12i.projection_residual, 1.0 - top12i.explained_energy, 1e-12));

    /* Sample-space path: d > Jacobi cap with small n (600D, 4 samples) and
     * n < d below the cap (300D, 50 samples).  Both stay orthonormal with a
     * deterministic null-space completion for the remaining k directions. */
    {
        const size_t dh = 600, nh = 4;
        const std::vector<double> bh = random_basis(dh, 2);
        std::vector<double> xh(nh * dh, 0.0);
        const double coef[4][2] = {{1.0, 0.0}, {0.0, 1.0}, {1.0, 1.0}, {2.0, -1.0}};
        for (size_t i = 0; i < nh; ++i) {
            for (size_t r = 0; r < dh; ++r) {
                xh[i * dh + r] = coef[i][0] * bh[r * 2 + 0] +
                                 coef[i][1] * bh[r * 2 + 1];
            }
        }
        const TopKGeometry th = select_top_k_directions(xh.data(), nh, dh);
        CHECK(th.valid && th.k == 12);
        CHECK(th.directions.size() == dh * 12);
        CHECK(columns_orthonormal(th.directions, dh, 12, 1e-7));
        CHECK(th.explained_energy > 0.999999);
        CHECK(th.projection_residual < 1e-6);

        const size_t dm = 300, nm = 50;
        const std::vector<double> bm = random_basis(dm, 3);
        std::vector<double> xm(nm * dm, 0.0);
        for (size_t i = 0; i < nm; ++i) {
            const double c0 = normal01(), c1 = normal01(), c2 = normal01();
            for (size_t r = 0; r < dm; ++r) {
                xm[i * dm + r] = c0 * bm[r * 3 + 0] + c1 * bm[r * 3 + 1] +
                                 c2 * bm[r * 3 + 2];
            }
        }
        const TopKGeometry tm = select_top_k_directions(xm.data(), nm, dm, 8);
        CHECK(tm.valid && tm.k == 8);
        CHECK(tm.directions.size() == dm * 8);
        CHECK(columns_orthonormal(tm.directions, dm, 8, 1e-7));
        CHECK(tm.explained_energy > 0.999999);
        CHECK(tm.projection_residual < 1e-6);
    }

    /* Bivector projection onto known 2D active subspace: rank-2 data in 6D
     * with rotation operator confined to that plane. */
    const size_t nb = 200, db = 6;
    std::vector<double> xb(nb * db, 0.0);
    for (size_t i = 0; i < nb; ++i) {
        xb[i * db + 0] = normal01();
        xb[i * db + 1] = normal01();
    }
    const double theta = 0.6;
    std::vector<double> op(db * db, 0.0);
    op[0 * db + 1] = -theta;
    op[1 * db + 0] = theta;
    const TopKBivector tb =
        bivector_for_top_k(xb.data(), nb, db, op.data(), db, 2);
    CHECK(tb.valid && tb.k == 2 && tb.ambient_dim == db);
    CHECK(tb.directions.size() == db * 2);
    CHECK(columns_orthonormal(tb.directions, db, 2, 1e-8));
    CHECK(tb.pairwise_plane_energy.size() == 1);
    CHECK(approx(tb.pairwise_plane_energy[0], 2.0 * theta * theta, 1e-8));
    CHECK(tb.coupling.valid && tb.coupling.k == 2);
    CHECK(tb.coupling.skew.size() == 4);
    CHECK(tb.coupling.pairwise_plane_energy.size() == 1);
    CHECK(approx(tb.coupling.skew_frobenius, std::sqrt(2.0) * theta, 1e-8));
    CHECK(approx(tb.coupling.symmetric_frobenius, 0.0, 1e-8));
    CHECK(tb.operator_residual < 1e-7);
    CHECK(tb.explained_energy > 0.999999);
    CHECK(tb.projection_residual < 1e-6);

    /* Default k=12 yields 66 planes with a full 32D ambient operator. */
    std::vector<double> op32(d * d);
    for (double& v : op32) v = uniform_range(-1.0, 1.0);
    const TopKBivector t12 =
        bivector_for_top_k(x.data(), n, d, op32.data(), d);
    CHECK(t12.valid && t12.k == 12);
    CHECK(t12.directions.size() == d * 12);
    CHECK(columns_orthonormal(t12.directions, d, 12, 1e-7));
    CHECK(t12.pairwise_plane_energy.size() == 66);
    CHECK(t12.coupling.valid && t12.coupling.k == 12);
    CHECK(t12.coupling.skew.size() == 144);
    CHECK(t12.explained_energy > 0.0 && t12.explained_energy <= 1.0);
    CHECK(t12.projection_residual >= 0.0 && t12.projection_residual <= 1.0);
    CHECK(t12.operator_residual >= 0.0 && t12.operator_residual <= 1.0);
    /* Configurable k gives C(k,2) planes. */
    const TopKBivector t5 =
        bivector_for_top_k(x.data(), n, d, op32.data(), d, 5);
    CHECK(t5.valid && t5.k == 5);
    CHECK(t5.pairwise_plane_energy.size() == 10);
    CHECK(t5.coupling.pairwise_plane_energy == t5.pairwise_plane_energy);

    /* Determinism. */
    const TopKBivector t12b =
        bivector_for_top_k(x.data(), n, d, op32.data(), d);
    CHECK(t12b.directions == t12.directions &&
          t12b.pairwise_plane_energy == t12.pairwise_plane_energy &&
          t12b.operator_residual == t12.operator_residual);

    /* Operator dimension mismatch / bad k fail closed. */
    const TopKBivector mismatch =
        bivector_for_top_k(x.data(), n, d, op32.data(), d - 1, 12);
    CHECK(!mismatch.valid && nodata_ok(mismatch.nodata));
    const TopKGeometry bad_k =
        select_top_k_directions(x.data(), n, d, static_cast<uint32_t>(d + 1));
    CHECK(!bad_k.valid && nodata_ok(bad_k.nodata));
    const TopKGeometry zero_k = select_top_k_directions(x.data(), n, d, 0);
    CHECK(!zero_k.valid && nodata_ok(zero_k.nodata));
}

void test_fail_closed() {
    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();
    std::vector<double> bad = {1.0, 2.0, nan, 4.0, 5.0, 6.0};

    const SpectralSummary s = compute_spectral_summary(bad.data(), 2, 3, 2, nullptr);
    CHECK(!s.valid && nodata_ok(s.nodata));
    const SpectralSummary s_empty =
        compute_spectral_summary(nullptr, 0, 3, 2, nullptr);
    CHECK(!s_empty.valid && nodata_ok(s_empty.nodata));
    const SpectralSummary s_inf = compute_spectral_summary(&inf, 1, 1, 1, nullptr);
    CHECK(!s_inf.valid && nodata_ok(s_inf.nodata));

    const IntrinsicDimensionResult t_bad =
        intrinsic_dimension_twonn(bad.data(), 2, 3);
    const IntrinsicDimensionResult m_bad =
        intrinsic_dimension_mle(bad.data(), 2, 3, 2);
    const IntrinsicDimensionResult t_empty =
        intrinsic_dimension_twonn(nullptr, 0, 3);
    CHECK(!t_bad.valid && nodata_ok(t_bad.nodata));
    CHECK(!m_bad.valid && nodata_ok(m_bad.nodata));
    CHECK(!t_empty.valid && nodata_ok(t_empty.nodata));

    const PrincipalAngles pa_bad = principal_angles(bad.data(), 3, 1, bad.data(), 1);
    const PrincipalAngles pa_empty = principal_angles(nullptr, 0, 1, nullptr, 1);
    CHECK(!pa_bad.valid && nodata_ok(pa_bad.nodata));
    CHECK(!pa_empty.valid && nodata_ok(pa_empty.nodata));

    const BivectorCoupling bc_bad = bivector_coupling(bad.data(), 2);
    const BivectorCoupling bc_empty = bivector_coupling(nullptr, 0);
    CHECK(!bc_bad.valid && nodata_ok(bc_bad.nodata));
    CHECK(!bc_empty.valid && nodata_ok(bc_empty.nodata));

    std::vector<double> r;
    std::string err;
    std::vector<double> basis = {1.0, 0.0, 0.0, 1.0, 0.0, 0.0};
    std::vector<double> bad_basis = {nan, 0.0, 0.0, 1.0, 0.0, 0.0};
    CHECK(!procrustes_rotation(bad_basis.data(), basis.data(), 3, 2, r, &err));
    CHECK(nodata_ok(err));
    CHECK(!procrustes_rotation(nullptr, basis.data(), 3, 2, r, &err));
    const LayerTransportResult lt_bad =
        layer_transport_holonomy(bad_basis.data(), 1, 3, 2, false);
    const LayerTransportResult lt_empty =
        layer_transport_holonomy(nullptr, 0, 3, 2, false);
    CHECK(!lt_bad.valid && nodata_ok(lt_bad.nodata));
    CHECK(!lt_empty.valid && nodata_ok(lt_empty.nodata));

    std::vector<double> adj = {0.0, 1.0, 0.0, 0.0};
    std::vector<uint8_t> reach;
    CHECK(!causal_cone(nullptr, 2, 0, reach));
    CHECK(!causal_cone(adj.data(), 0, 0, reach));
    std::vector<double> bad_adj = {0.0, nan, 0.0, 0.0};
    CHECK(!causal_cone(bad_adj.data(), 2, 0, reach));
    CHECK(reach.empty());

    std::vector<double> x = {1.0, 0.0, 2.0, 0.0, 3.0, 0.0, 4.0, 0.0};
    std::vector<double> w = {1.0, 0.0};
    std::vector<double> w_bad = {nan, 0.0};
    const DofBudget db_bad = compute_dof_budget(x.data(), 4, 2, w_bad.data(), 1);
    const DofBudget db_empty = compute_dof_budget(nullptr, 4, 2, w.data(), 1);
    CHECK(!db_bad.valid && nodata_ok(db_bad.nodata));
    CHECK(!db_empty.valid && nodata_ok(db_empty.nodata));

    const TopKGeometry tk_bad = select_top_k_directions(bad.data(), 2, 3, 2);
    const TopKGeometry tk_empty = select_top_k_directions(nullptr, 0, 3, 2);
    CHECK(!tk_bad.valid && nodata_ok(tk_bad.nodata));
    CHECK(!tk_empty.valid && nodata_ok(tk_empty.nodata));
    std::vector<double> op = {0.0, -1.0, 1.0, 0.0, 0.0, 0.0,
                              0.0, 0.0, 0.0, 0.0, 0.0, 0.0};
    std::vector<double> op_bad = op;
    op_bad[3] = inf;
    std::vector<double> xb = {1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0,
                              1.0, 1.0, 0.0, 2.0, 0.0, 0.0};
    const TopKBivector tb_bad =
        bivector_for_top_k(xb.data(), 5, 3, op_bad.data(), 3, 2);
    CHECK(!tb_bad.valid && nodata_ok(tb_bad.nodata));
}

} // namespace

int main() {
    test_spectral();
    test_intrinsic();
    test_principal_angles();
    test_bivector();
    test_transport_holonomy();
    test_causal_cone();
    test_dof_budget();
    test_forensic_lens();
    test_fail_closed();

    std::printf("%s: %d checks, %d failures\n",
                g_failures == 0 ? "PASS" : "FAIL", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
