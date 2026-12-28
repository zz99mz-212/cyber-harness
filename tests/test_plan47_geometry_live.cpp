/* Plan 47 live geometry test: estimator completeness, finite guards and the
 * aggregated hidden-state probe / layer-stack analyzer seam.
 *
 * Build (no build-file edits; registration in Makefile/CMakeLists is owned by
 * the build owners):
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -fPIC -Iinclude src/cognitive/dimensionality_geometry.cpp \
 *       tests/test_plan47_geometry_live.cpp -o <scratch>/test_plan47_geometry_live
 *
 * Covers: PCA-threshold and correlation-dimension estimators on known
 * synthetic geometries (plane / low-rank / isotropic high-rank), probe
 * aggregation with per-estimator typed absence, direct-call parity,
 * determinism, float32 overload parity, layer-stack drift + closed-loop
 * holonomy (Grassmann triangle, two-subspace principal angle, identity path),
 * and NaN/Inf/overflow/degenerate fail-closure.  k=12 is exercised only as a
 * labeled forensic lens; no physical-spacetime claim is made or tested.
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

bool in_range(double v, double lo, double hi) {
    return std::isfinite(v) && v >= lo && v <= hi;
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
    if (!orthonormalize_columns(raw.data(), rows, cols, q, &err)) {
        std::printf("FAIL random_basis: %s\n", err.c_str());
        ++g_failures;
    }
    return q;
}

/* n samples in the span of `basis` (d x r) with Gaussian coordinates. */
std::vector<double> make_manifold_data(size_t n, size_t d,
                                       const std::vector<double>& basis,
                                       size_t r) {
    std::vector<double> x(n * d, 0.0);
    std::vector<double> coeff(r);
    for (size_t i = 0; i < n; ++i) {
        for (double& c : coeff) c = normal01();
        for (size_t row = 0; row < d; ++row) {
            double val = 0.0;
            for (size_t j = 0; j < r; ++j) val += coeff[j] * basis[row * r + j];
            x[i * d + row] = val;
        }
    }
    return x;
}

std::vector<double> make_rank_data(size_t n, size_t d, size_t r) {
    return make_manifold_data(n, d, random_basis(d, r), r);
}

/* Layer block in an explicit plane given by orthonormal columns. */
std::vector<double> make_plane_layer(size_t n, size_t d,
                                     const std::vector<double>& q, size_t k) {
    return make_manifold_data(n, d, q, k);
}

std::vector<float> to_f32(const std::vector<double>& v) {
    std::vector<float> out(v.size());
    for (size_t i = 0; i < v.size(); ++i) out[i] = static_cast<float>(v[i]);
    return out;
}

/* ============================================================================
 * 1. New estimators: PCA-threshold dimension.
 * ========================================================================== */

void test_pca_dimension() {
    const size_t n = 320, d = 12, r = 3;
    const std::vector<double> x = make_rank_data(n, d, r);

    const PcaDimensionResult pca = intrinsic_dimension_pca(x.data(), n, d, 0.95);
    CHECK(pca.valid && pca.nodata.empty());
    CHECK(pca.samples == n && pca.ambient_dim == d);
    CHECK(pca.components == r);
    CHECK(approx(pca.explained_energy, 1.0, 1e-9));
    CHECK(approx(pca.projection_residual, 0.0, 1e-9));
    CHECK(in_range(pca.participation_dimension, 1.0, static_cast<double>(r) + 1e-6));
    CHECK(in_range(pca.entropy_dimension, 1.0, static_cast<double>(r) + 1e-6));
    CHECK(pca.cumulative_energy.size() == d);
    for (size_t i = 0; i + 1 < pca.cumulative_energy.size(); ++i) {
        CHECK(pca.cumulative_energy[i] <= pca.cumulative_energy[i + 1] + 1e-12);
    }
    CHECK(approx(pca.cumulative_energy.back(), 1.0, 1e-9));

    /* Threshold monotonicity on a full-rank isotropic cloud. */
    std::vector<double> iso(400 * d);
    for (double& v : iso) v = normal01();
    const PcaDimensionResult p90 = intrinsic_dimension_pca(iso.data(), 400, d, 0.90);
    const PcaDimensionResult p95 = intrinsic_dimension_pca(iso.data(), 400, d, 0.95);
    const PcaDimensionResult p99 = intrinsic_dimension_pca(iso.data(), 400, d, 0.99);
    CHECK(p90.valid && p95.valid && p99.valid);
    CHECK(p90.components <= p95.components);
    CHECK(p95.components <= p99.components);
    CHECK(p95.components >= 4);
    CHECK(p95.participation_dimension > 5.0);

    /* Determinism. */
    const PcaDimensionResult pca2 = intrinsic_dimension_pca(x.data(), n, d, 0.95);
    CHECK(pca2.components == pca.components);
    CHECK(pca2.explained_energy == pca.explained_energy);
    CHECK(pca2.cumulative_energy == pca.cumulative_energy);

    /* Zero variance is a 0-dimensional point cloud, not a fabricated dim. */
    std::vector<double> zeros(40 * 4, 0.0);
    const PcaDimensionResult pz = intrinsic_dimension_pca(zeros.data(), 40, 4, 0.95);
    CHECK(pz.valid && pz.components == 0 && pz.explained_energy == 0.0);

    /* Fail closed. */
    const double nan = std::numeric_limits<double>::quiet_NaN();
    CHECK(intrinsic_dimension_pca(x.data(), n, d, 0.0).nodata ==
          "NODATA:invalid-options");
    CHECK(intrinsic_dimension_pca(x.data(), n, d, 1.5).nodata ==
          "NODATA:invalid-options");
    CHECK(intrinsic_dimension_pca(x.data(), n, d, nan).nodata ==
          "NODATA:invalid-options");
    std::vector<double> bad = x;
    bad[7] = nan;
    const PcaDimensionResult pbad = intrinsic_dimension_pca(bad.data(), n, d, 0.95);
    CHECK(!pbad.valid && nodata_ok(pbad.nodata));
    const PcaDimensionResult pempty = intrinsic_dimension_pca(nullptr, 0, d, 0.95);
    CHECK(!pempty.valid && nodata_ok(pempty.nodata));
}

/* ============================================================================
 * 2. New estimators: correlation dimension.
 * ========================================================================== */

void test_correlation_dimension() {
    /* 1D line in 8D. */
    const std::vector<double> line = make_rank_data(320, 8, 1);
    const IntrinsicDimensionResult c_line =
        intrinsic_dimension_correlation(line.data(), 320, 8);
    CHECK(c_line.valid && c_line.k == 0);
    CHECK(in_range(c_line.estimate, 0.7, 1.5));
    CHECK(std::isfinite(c_line.std_error));
    CHECK(c_line.points_used == 320);

    /* 2D plane in 16D. */
    const std::vector<double> plane = make_rank_data(400, 16, 2);
    const IntrinsicDimensionResult c_plane =
        intrinsic_dimension_correlation(plane.data(), 400, 16);
    CHECK(c_plane.valid);
    CHECK(in_range(c_plane.estimate, 1.5, 2.7));
    CHECK(c_plane.estimate > c_line.estimate + 0.4);

    /* 3D subspace in 16D. */
    const std::vector<double> space3 = make_rank_data(400, 16, 3);
    const IntrinsicDimensionResult c_3 =
        intrinsic_dimension_correlation(space3.data(), 400, 16);
    CHECK(c_3.valid);
    CHECK(in_range(c_3.estimate, 2.3, 3.8));
    CHECK(c_3.estimate > c_plane.estimate + 0.4);

    /* Isotropic high-rank control: no low-dimensional collapse. */
    std::vector<double> iso(400 * 16);
    for (double& v : iso) v = normal01();
    const IntrinsicDimensionResult c_iso =
        intrinsic_dimension_correlation(iso.data(), 400, 16);
    CHECK(c_iso.valid);
    CHECK(c_iso.estimate > c_plane.estimate + 1.0);

    /* Determinism. */
    const IntrinsicDimensionResult c_plane2 =
        intrinsic_dimension_correlation(plane.data(), 400, 16);
    CHECK(c_plane2.estimate == c_plane.estimate);
    CHECK(c_plane2.std_error == c_plane.std_error);

    /* Subsample cap: points_used equals max_points (deterministic stride). */
    const IntrinsicDimensionResult c_cap =
        intrinsic_dimension_correlation(plane.data(), 400, 16, 128);
    CHECK(c_cap.valid && c_cap.points_used == 128);

    /* Fail closed: duplicates, NaN, too few points. */
    std::vector<double> dup(60 * 4, 1.25);
    const IntrinsicDimensionResult c_dup =
        intrinsic_dimension_correlation(dup.data(), 60, 4);
    CHECK(!c_dup.valid && nodata_ok(c_dup.nodata));
    std::vector<double> bad = plane;
    bad[3] = std::numeric_limits<double>::infinity();
    const IntrinsicDimensionResult c_bad =
        intrinsic_dimension_correlation(bad.data(), 400, 16);
    CHECK(!c_bad.valid && nodata_ok(c_bad.nodata));
    const IntrinsicDimensionResult c_small =
        intrinsic_dimension_correlation(plane.data(), 400, 16, 2);
    CHECK(!c_small.valid && nodata_ok(c_small.nodata));
    const IntrinsicDimensionResult c_null =
        intrinsic_dimension_correlation(nullptr, 0, 16);
    CHECK(!c_null.valid && nodata_ok(c_null.nodata));
}

/* ============================================================================
 * 3. Plan 47 estimator completeness + finite guards (compact live sweep).
 * ========================================================================== */

void test_plan47_estimator_sweep() {
    const size_t n = 240, d = 12;
    const std::vector<double> x = make_rank_data(n, d, 4);

    /* H1 spectral / effective dimension. */
    const SpectralSummary s = compute_spectral_summary(x.data(), n, d, 12, nullptr);
    CHECK(s.valid && s.rank == 4);
    CHECK(in_range(s.stable_rank, 1.0, 4.0 + 1e-6));
    CHECK(in_range(s.participation_ratio, 1.0, 4.0 + 1e-6));
    CHECK(in_range(s.effective_rank, 1.0, 4.0 + 1e-6));
    CHECK(std::isfinite(s.explained_energy) && s.explained_energy <= 1.0 + 1e-12);

    /* H2 intrinsic dimension (TwoNN + MLE + correlation + PCA). */
    const IntrinsicDimensionResult two = intrinsic_dimension_twonn(x.data(), n, d);
    const IntrinsicDimensionResult mle = intrinsic_dimension_mle(x.data(), n, d, 10);
    const IntrinsicDimensionResult cor =
        intrinsic_dimension_correlation(x.data(), n, d);
    const PcaDimensionResult pca = intrinsic_dimension_pca(x.data(), n, d, 0.95);
    CHECK(two.valid && mle.valid && cor.valid && pca.valid);
    CHECK(in_range(two.estimate, 2.5, 5.5));
    CHECK(in_range(mle.estimate, 2.5, 5.5));
    CHECK(in_range(cor.estimate, 2.5, 5.5));
    CHECK(pca.components == 4);

    /* H3 principal angles. */
    const std::vector<double> q1 = random_basis(8, 2);
    std::vector<double> q2 = q1;
    for (size_t row = 0; row < 8; ++row) {
        q2[row * 2 + 0] = -q1[row * 2 + 0];
        q2[row * 2 + 1] = -q1[row * 2 + 1];
    }
    const PrincipalAngles same = principal_angles(q1.data(), 8, 2, q2.data(), 2);
    CHECK(same.valid && same.k == 2);
    CHECK(approx(same.grassmann_distance, 0.0, 1e-9));
    CHECK(approx(same.max_principal_angle, 0.0, 1e-9));

    /* H4 bivector: k=12 lens -> C(12,2)=66 planes, exact antisymmetry. */
    std::vector<double> op(12 * 12, 0.0);
    for (size_t i = 0; i < 12; ++i) {
        for (size_t j = i + 1; j < 12; ++j) {
            op[i * 12 + j] = 0.05 * static_cast<double>((i + 1) * (j + 1));
            op[j * 12 + i] = -op[i * 12 + j];
        }
    }
    const BivectorCoupling bc = bivector_coupling(op.data(), 12);
    CHECK(bc.valid && bc.k == 12);
    CHECK(bc.skew.size() == 144);
    CHECK(bc.pairwise_plane_energy.size() == 66);
    for (size_t i = 0; i < 12; ++i) {
        CHECK(approx(bc.skew[i * 12 + i], 0.0, 0.0));
        for (size_t j = 0; j < 12; ++j) {
            CHECK(approx(bc.skew[i * 12 + j], -bc.skew[j * 12 + i], 1e-15));
        }
    }
    double plane_sum = 0.0;
    for (double e : bc.pairwise_plane_energy) plane_sum += e;
    CHECK(approx(plane_sum, bc.skew_frobenius * bc.skew_frobenius, 1e-12));

    /* H5 layer transport: identity path -> 0; known rotation recovers angle. */
    std::vector<double> bases(3 * 4 * 2, 0.0);
    for (size_t l = 0; l < 3; ++l) {
        bases[(l * 4 + 0) * 2 + 0] = 1.0;
        bases[(l * 4 + 1) * 2 + 1] = 1.0;
    }
    const LayerTransportResult id =
        layer_transport_holonomy(bases.data(), 3, 4, 2, false);
    CHECK(id.valid);
    const double theta = 0.3;
    std::vector<double> rot_bases(2 * 4 * 2, 0.0);
    rot_bases[(0 * 4 + 0) * 2 + 0] = 1.0;
    rot_bases[(0 * 4 + 1) * 2 + 1] = 1.0;
    rot_bases[(1 * 4 + 0) * 2 + 0] = std::cos(theta);
    rot_bases[(1 * 4 + 1) * 2 + 0] = std::sin(theta);
    rot_bases[(1 * 4 + 0) * 2 + 1] = -std::sin(theta);
    rot_bases[(1 * 4 + 1) * 2 + 1] = std::cos(theta);
    const LayerTransportResult rot =
        layer_transport_holonomy(rot_bases.data(), 2, 4, 2, false);
    CHECK(rot.valid);
    CHECK(approx(rot.holonomy_angle, theta, 1e-6));
    CHECK(approx(rot.step_angles[0], theta, 1e-6));

    /* H6 causal cone: exact reachable set on a chain + cycle. */
    const std::vector<double> chain = {
        0, 1, 0, 0,
        0, 0, 1, 0,
        0, 0, 0, 1,
        0, 0, 0, 0,
    };
    std::vector<uint8_t> reach;
    CHECK(causal_cone(chain.data(), 4, 0, reach));
    CHECK(reach == std::vector<uint8_t>({1, 1, 1, 1}));
    CHECK(causal_cone(chain.data(), 4, 2, reach));
    CHECK(reach == std::vector<uint8_t>({0, 0, 1, 1}));
    const std::vector<double> cycle = {
        0, 1, 0,
        0, 0, 1,
        1, 0, 0,
    };
    CHECK(causal_cone(cycle.data(), 3, 1, reach));
    CHECK(reach == std::vector<uint8_t>({1, 1, 1}));

    /* H7 active-vs-gauge DOF partitions the variance exactly. */
    std::vector<double> w = {1, 0, 0, 0, 0, 1, 0, 0}; /* 2 x 4 */
    const std::vector<double> xd = make_rank_data(64, 4, 3);
    const DofBudget db = compute_dof_budget(xd.data(), 64, 4, w.data(), 2);
    CHECK(db.valid && db.active_dim == 2);
    CHECK(approx(db.active_fraction + db.gauge_fraction, 1.0, 1e-9));
    CHECK(in_range(db.effective_rank, 1.0, 3.0 + 1e-6));

    /* H8 forensic k=12 lens: 66 planes and an honest residual.  The constant
     * kForensicLensK is a lens, not a model dimension; the ambient dimension
     * here is 16, so the lens is a strict projection whenever rank > 12. */
    CHECK(kForensicLensK == 12);
    const std::vector<double> wide = make_rank_data(200, 16, 5);
    const TopKGeometry tk =
        select_top_k_directions(wide.data(), 200, 16, kForensicLensK);
    CHECK(tk.valid && tk.k == 12 && tk.ambient_dim == 16);
    CHECK(tk.directions.size() == 16 * 12);
    CHECK(in_range(tk.explained_energy, 0.0, 1.0));
    CHECK(approx(tk.explained_energy + tk.projection_residual, 1.0, 1e-12));
    CHECK(approx(tk.projection_residual, 0.0, 1e-9)); /* rank 5 <= 12 */

    std::vector<double> rich(200 * 16);
    for (double& v : rich) v = normal01();
    const TopKGeometry tk_rich =
        select_top_k_directions(rich.data(), 200, 16, kForensicLensK);
    CHECK(tk_rich.valid && tk_rich.k == 12);
    CHECK(tk_rich.projection_residual > 0.0); /* rank 16 > 12 lens */
    CHECK(approx(tk_rich.explained_energy + tk_rich.projection_residual, 1.0, 1e-12));

    std::vector<double> op16(16 * 16, 0.0);
    for (size_t i = 0; i < 16; ++i) {
        for (size_t j = i + 1; j < 16; ++j) {
            op16[i * 16 + j] = 0.02 * static_cast<double>(i + j + 1);
            op16[j * 16 + i] = -op16[i * 16 + j];
        }
    }
    const TopKBivector tb =
        bivector_for_top_k(wide.data(), 200, 16, op16.data(), 16, kForensicLensK);
    CHECK(tb.valid && tb.k == 12);
    CHECK(tb.pairwise_plane_energy.size() == 66);
    CHECK(tb.coupling.pairwise_plane_energy.size() == 66);
    CHECK(in_range(tb.operator_residual, 0.0, 1.0));
    CHECK(in_range(tb.projection_residual, 0.0, 1.0));
}

/* ============================================================================
 * 4. Aggregated hidden-state probe.
 * ========================================================================== */

void test_probe_hidden_states() {
    const size_t n = 300, d = 16;

    /* Low-rank / plane geometry: rank 3 in 16D. */
    const std::vector<double> low = make_rank_data(n, d, 3);
    const GeometryProbe p_low = probe_hidden_states(low.data(), n, d);
    CHECK(p_low.valid && p_low.nodata.empty());
    CHECK(p_low.samples == n && p_low.ambient_dim == d);
    CHECK(p_low.spectral.valid && p_low.spectral.rank == 3);
    CHECK(p_low.pca.valid && p_low.pca.components == 3);
    CHECK(p_low.twonn.valid && p_low.mle.valid && p_low.correlation.valid);
    CHECK(in_range(p_low.intrinsic_dim, 2.0, 5.0));
    CHECK(p_low.intrinsic_estimators_used == 3);
    CHECK(p_low.intrinsic_nodata.empty());
    CHECK(p_low.forensic.valid && p_low.forensic.k == kForensicLensK);
    CHECK(p_low.forensic.projection_residual < 1e-6);
    CHECK(in_range(p_low.effective_dim, 1.0, 3.0 + 1e-6));

    /* Isotropic high-rank control. */
    std::vector<double> iso(n * d);
    for (double& v : iso) v = normal01();
    const GeometryProbe p_iso = probe_hidden_states(iso.data(), n, d);
    CHECK(p_iso.valid);
    CHECK(p_iso.spectral.rank == d);
    CHECK(p_iso.effective_dim > p_low.effective_dim + 3.0);
    CHECK(p_iso.intrinsic_dim > p_low.intrinsic_dim);
    CHECK(p_iso.forensic.projection_residual > p_low.forensic.projection_residual);

    /* Parity: the probe fields equal the direct public calls. */
    SpectralOptions opts;
    opts.center = true;
    const SpectralSummary direct_s =
        compute_spectral_summary(low.data(), n, d, kForensicLensK, &opts);
    CHECK(direct_s.valid);
    CHECK(p_low.spectral.rank == direct_s.rank);
    CHECK(p_low.spectral.effective_rank == direct_s.effective_rank);
    CHECK(p_low.spectral.stable_rank == direct_s.stable_rank);
    CHECK(p_low.spectral.participation_ratio == direct_s.participation_ratio);
    CHECK(p_low.spectral.spectrum == direct_s.spectrum);
    const TopKGeometry direct_tk =
        select_top_k_directions(low.data(), n, d, kForensicLensK, true);
    CHECK(direct_tk.valid);
    CHECK(p_low.forensic.directions == direct_tk.directions);
    CHECK(p_low.forensic.eigenvalues == direct_tk.eigenvalues);
    CHECK(p_low.forensic.explained_energy == direct_tk.explained_energy);

    /* Determinism: repeat is bit-identical. */
    const GeometryProbe p_low2 = probe_hidden_states(low.data(), n, d);
    CHECK(p_low2.spectral.spectrum == p_low.spectral.spectrum);
    CHECK(p_low2.twonn.estimate == p_low.twonn.estimate);
    CHECK(p_low2.mle.estimate == p_low.mle.estimate);
    CHECK(p_low2.correlation.estimate == p_low.correlation.estimate);
    CHECK(p_low2.pca.cumulative_energy == p_low.pca.cumulative_energy);
    CHECK(p_low2.intrinsic_dim == p_low.intrinsic_dim);

    /* Float32 overload parity (values exactly representable in float32). */
    std::vector<double> exact(low.size());
    for (size_t i = 0; i < low.size(); ++i) {
        exact[i] = std::floor(low[i] * 64.0) / 64.0;
    }
    const std::vector<float> exact_f = to_f32(exact);
    const GeometryProbe p_d = probe_hidden_states(exact.data(), n, d);
    const GeometryProbe p_f = probe_hidden_states_f32(exact_f.data(), n, d);
    CHECK(p_f.valid && p_d.valid);
    CHECK(p_f.spectral.effective_rank == p_d.spectral.effective_rank);
    CHECK(p_f.twonn.estimate == p_d.twonn.estimate);
    CHECK(p_f.intrinsic_dim == p_d.intrinsic_dim);
    CHECK(p_f.forensic.directions == p_d.forensic.directions);

    /* Per-estimator typed absence is preserved: n=10 breaks MLE (k >= m)
     * while the spectral probe stays valid, and k=12 > d=6 leaves the
     * forensic lens typed absent. */
    const std::vector<double> tiny = make_rank_data(10, 6, 2);
    const GeometryProbe p_tiny = probe_hidden_states(tiny.data(), 10, 6);
    CHECK(p_tiny.valid);
    CHECK(!p_tiny.mle.valid && nodata_ok(p_tiny.mle.nodata));
    CHECK(p_tiny.twonn.valid);
    CHECK(p_tiny.intrinsic_estimators_used >= 1);
    CHECK(!p_tiny.forensic.valid && nodata_ok(p_tiny.forensic.nodata));

    /* Fail closed. */
    const double nan = std::numeric_limits<double>::quiet_NaN();
    std::vector<double> bad = low;
    bad[5] = nan;
    const GeometryProbe p_bad = probe_hidden_states(bad.data(), n, d);
    CHECK(!p_bad.valid && nodata_ok(p_bad.nodata));
    CHECK(p_bad.forensic.directions.empty());
    const GeometryProbe p_empty = probe_hidden_states(nullptr, 0, d);
    CHECK(!p_empty.valid && nodata_ok(p_empty.nodata));
    GeometryProbeConfig bad_cfg;
    bad_cfg.forensic_k = 0;
    CHECK(probe_hidden_states(low.data(), n, d, &bad_cfg).nodata ==
          "NODATA:invalid-options");
    bad_cfg = GeometryProbeConfig{};
    bad_cfg.intrinsic_k = 1;
    CHECK(probe_hidden_states(low.data(), n, d, &bad_cfg).nodata ==
          "NODATA:invalid-options");
    bad_cfg = GeometryProbeConfig{};
    bad_cfg.pca_target_energy = 0.0;
    CHECK(probe_hidden_states(low.data(), n, d, &bad_cfg).nodata ==
          "NODATA:invalid-options");

    /* Unstable magnitude: finite inputs whose products overflow fail closed. */
    std::vector<double> huge(20 * 4, 0.0);
    for (size_t i = 0; i < huge.size(); ++i) {
        huge[i] = (i % 2 == 0 ? 1.0 : -1.0) * 1e308 * (1.0 + 0.25 * (i % 3));
    }
    const GeometryProbe p_huge = probe_hidden_states(huge.data(), 20, 4);
    CHECK(!p_huge.valid && nodata_ok(p_huge.nodata));
    const PcaDimensionResult pca_huge =
        intrinsic_dimension_pca(huge.data(), 20, 4, 0.9);
    CHECK(!pca_huge.valid && nodata_ok(pca_huge.nodata));
}

/* ============================================================================
 * 5. Layer-stack analyzer: drift, holonomy and determinism.
 * ========================================================================== */

void test_layer_stack_analyzer() {
    const size_t n = 32, d = 3, k = 2;
    GeometryProbeConfig cfg;
    cfg.forensic_k = static_cast<uint32_t>(k);

    /* Grassmann triangle: plane(e1,e2) -> plane(e1,e3) -> plane(e2,e3).
     * The closed Procrustes transport has holonomy Frobenius 2 and angle pi/2
     * (same fixture as the cyber-llama holonomy test). */
    std::vector<double> b0(3 * 2, 0.0), b1(3 * 2, 0.0), b2(3 * 2, 0.0);
    b0[0 * 2 + 0] = 1.0; b0[1 * 2 + 1] = 1.0;
    b1[0 * 2 + 0] = 1.0; b1[2 * 2 + 1] = 1.0;
    b2[1 * 2 + 0] = 1.0; b2[2 * 2 + 1] = 1.0;
    const std::vector<double> l0 = make_plane_layer(n, d, b0, k);
    const std::vector<double> l1 = make_plane_layer(n, d, b1, k);
    const std::vector<double> l2 = make_plane_layer(n, d, b2, k);
    std::vector<double> stack = l0;
    stack.insert(stack.end(), l1.begin(), l1.end());
    stack.insert(stack.end(), l2.begin(), l2.end());

    const HiddenStackGeometry tri =
        analyze_hidden_layer_stack(stack.data(), 3, n, d, &cfg);
    CHECK(tri.valid && tri.nodata.empty());
    CHECK(tri.layers == 3 && tri.samples == n && tri.ambient_dim == d);
    CHECK(tri.per_layer.size() == 3);
    CHECK(!tri.per_layer[0].drift_valid);
    CHECK(tri.per_layer[0].drift_nodata == "NODATA:no-previous-layer");
    CHECK(tri.per_layer[1].drift_valid);
    CHECK(tri.per_layer[2].drift_valid);
    CHECK(tri.holonomy.valid && tri.holonomy.k == k);
    CHECK(approx(tri.holonomy.holonomy_frobenius, 2.0, 1e-6));
    CHECK(approx(tri.holonomy.holonomy_angle, 3.14159265358979323846 / 2.0, 1e-6));
    CHECK(tri.mean_layer_drift > 0.0);
    CHECK(tri.max_layer_drift >= tri.mean_layer_drift);

    /* Two-subspace principal angle: layer 1 rotated by theta in the e1-e3
     * plane, e2 shared.  Per-layer drift equals theta exactly. */
    const double theta = 0.4;
    std::vector<double> r1(3 * 2, 0.0);
    r1[0 * 2 + 0] = std::cos(theta);
    r1[2 * 2 + 0] = std::sin(theta);
    r1[1 * 2 + 1] = 1.0;
    const std::vector<double> lr = make_plane_layer(n, d, r1, k);
    std::vector<double> pair = l0;
    pair.insert(pair.end(), lr.begin(), lr.end());
    const HiddenStackGeometry two =
        analyze_hidden_layer_stack(pair.data(), 2, n, d, &cfg);
    CHECK(two.valid);
    CHECK(two.per_layer[1].drift_valid);
    CHECK(approx(two.per_layer[1].grassmann_drift, theta, 1e-6));
    CHECK(approx(two.per_layer[1].max_principal_angle, theta, 1e-6));

    /* Identity stack: zero drift and zero holonomy. */
    std::vector<double> id_stack = l0;
    id_stack.insert(id_stack.end(), l0.begin(), l0.end());
    id_stack.insert(id_stack.end(), l0.begin(), l0.end());
    const HiddenStackGeometry id =
        analyze_hidden_layer_stack(id_stack.data(), 3, n, d, &cfg);
    CHECK(id.valid && id.holonomy.valid);
    CHECK(approx(id.holonomy.holonomy_frobenius, 0.0, 1e-9));
    CHECK(approx(id.holonomy.holonomy_angle, 0.0, 1e-9));
    CHECK(approx(id.max_layer_drift, 0.0, 1e-9));

    /* Determinism. */
    const HiddenStackGeometry tri2 =
        analyze_hidden_layer_stack(stack.data(), 3, n, d, &cfg);
    CHECK(tri2.holonomy.holonomy_angle == tri.holonomy.holonomy_angle);
    CHECK(tri2.holonomy.composite_rotation == tri.holonomy.composite_rotation);
    CHECK(tri2.per_layer[1].grassmann_drift == tri.per_layer[1].grassmann_drift);

    /* Float32 overload parity (values quantized to exact float32 fractions). */
    std::vector<double> stack_exact(stack.size());
    for (size_t i = 0; i < stack.size(); ++i) {
        stack_exact[i] = std::floor(stack[i] * 64.0) / 64.0;
    }
    const std::vector<float> stack_f = to_f32(stack_exact);
    const HiddenStackGeometry tri_q =
        analyze_hidden_layer_stack(stack_exact.data(), 3, n, d, &cfg);
    const HiddenStackGeometry tri_f =
        analyze_hidden_layer_stack_f32(stack_f.data(), 3, n, d, &cfg);
    CHECK(tri_q.valid && tri_f.valid);
    CHECK(tri_f.holonomy.holonomy_angle == tri_q.holonomy.holonomy_angle);
    CHECK(tri_f.per_layer[1].grassmann_drift == tri_q.per_layer[1].grassmann_drift);

    /* Single layer: valid stack, one-step closed loop is the identity. */
    const HiddenStackGeometry one =
        analyze_hidden_layer_stack(l0.data(), 1, n, d, &cfg);
    CHECK(one.valid && one.holonomy.valid);
    CHECK(approx(one.holonomy.holonomy_frobenius, 0.0, 1e-9));

    /* Fail closed. */
    const double nan = std::numeric_limits<double>::quiet_NaN();
    std::vector<double> bad = stack;
    bad[stack.size() - 3] = nan;
    const HiddenStackGeometry s_bad =
        analyze_hidden_layer_stack(bad.data(), 3, n, d, &cfg);
    CHECK(!s_bad.valid && nodata_ok(s_bad.nodata));
    const HiddenStackGeometry s_empty =
        analyze_hidden_layer_stack(nullptr, 0, n, d, &cfg);
    CHECK(!s_empty.valid && nodata_ok(s_empty.nodata));
    GeometryProbeConfig bad_cfg = cfg;
    bad_cfg.pca_target_energy = 2.0;
    CHECK(analyze_hidden_layer_stack(stack.data(), 3, n, d, &bad_cfg).nodata ==
          "NODATA:invalid-options");
    /* forensic_k > d: stack still valid, holonomy typed absent. */
    const HiddenStackGeometry wide =
        analyze_hidden_layer_stack(l0.data(), 1, n, d);
    CHECK(wide.valid && !wide.holonomy.valid && nodata_ok(wide.holonomy.nodata));
}

} // namespace

int main() {
    test_pca_dimension();
    test_correlation_dimension();
    test_plan47_estimator_sweep();
    test_probe_hidden_states();
    test_layer_stack_analyzer();

    std::printf("%s: %d checks, %d failures\n",
                g_failures == 0 ? "PASS" : "FAIL", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
