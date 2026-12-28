/*
 * Standalone tests for Plan 31 E04/E05 (Lane P31-L11.5):
 *   include/cyber/frontier_plasma.hpp  + src/cognitive/frontier_plasma.cpp
 *   include/cyber/frontier_wilson.hpp  + src/cognitive/frontier_wilson.cpp
 *
 * Build (private scratch directory; never the shared build/):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -Iinclude tests/test_frontier_plasma_wilson.cpp \
 *       src/cognitive/frontier_plasma.cpp src/cognitive/frontier_wilson.cpp \
 *       -o /tmp/opencode/p31l115_build/test_frontier_plasma_wilson \
 *   && /tmp/opencode/p31l115_build/test_frontier_plasma_wilson
 *
 * No Python, no Node: the Cholesky oracle and all gauge transforms are C++.
 */

#include "cyber/frontier_plasma.hpp"
#include "cyber/frontier_wilson.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <numbers>
#include <random>
#include <string>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s\n", name);
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", name);
    }
}

bool near(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

double norm3(const double v[3]) {
    return std::sqrt(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
}

/* ------------------------------------------------------------------------- */
/* Independent dense Cholesky oracle (double).                                */
/* ------------------------------------------------------------------------- */

std::vector<double> cholesky_solve(const std::vector<double>& a_in,
                                   const std::vector<double>& b, std::size_t n,
                                   bool* ok) {
    *ok = false;
    std::vector<double> a = a_in;
    for (std::size_t j = 0; j < n; ++j) {
        double d = a[j * n + j];
        for (std::size_t k = 0; k < j; ++k) d -= a[j * n + k] * a[j * n + k];
        if (!(d > 0.0) || !std::isfinite(d)) return {};
        const double l = std::sqrt(d);
        a[j * n + j] = l;
        for (std::size_t i = j + 1; i < n; ++i) {
            double s = a[i * n + j];
            for (std::size_t k = 0; k < j; ++k) s -= a[i * n + k] * a[j * n + k];
            a[i * n + j] = s / l;
        }
    }
    std::vector<double> y(n, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        double s = b[i];
        for (std::size_t k = 0; k < i; ++k) s -= a[i * n + k] * y[k];
        y[i] = s / a[i * n + i];
    }
    std::vector<double> x(n, 0.0);
    for (std::size_t ii = n; ii-- > 0;) {
        double s = y[ii];
        for (std::size_t k = ii + 1; k < n; ++k) s -= a[k * n + ii] * x[k];
        x[ii] = s / a[ii * n + ii];
    }
    *ok = true;
    return x;
}

/* ------------------------------------------------------------------------- */
/* E04: Debye CG                                                              */
/* ------------------------------------------------------------------------- */

std::vector<cyber::frontier::DebyeEdge> make_context_graph(uint32_t n,
                                                           std::mt19937_64& rng) {
    std::uniform_real_distribution<float> w(0.5f, 1.5f);
    std::uniform_int_distribution<uint32_t> pick(0, n - 1);
    std::vector<cyber::frontier::DebyeEdge> edges;
    edges.reserve(2u * n);
    for (uint32_t i = 0; i + 1 < n; ++i) edges.push_back({i, i + 1, w(rng)}); // connected
    for (uint32_t k = 0; k < n; ++k) {
        const uint32_t i = pick(rng);
        const uint32_t j = pick(rng);
        if (i != j) edges.push_back({i, j, w(rng)});
    }
    return edges;
}

void test_cg_matches_cholesky() {
    using namespace cyber::frontier;
    const uint32_t n = 48;
    std::mt19937_64 rng(0xC0FFEE1234ull);
    const auto edges = make_context_graph(n, rng);
    const DebyeBuild build = make_debye_operator(n, 2.0, edges);
    check(build.ok, "E04: Debye operator builds from context graph");
    if (!build.ok) return;

    std::uniform_real_distribution<float> rho_d(-1.0f, 1.0f);
    std::vector<float> rho(n);
    for (float& v : rho) v = rho_d(rng);

    bool chol_ok = false;
    const std::vector<double> oracle =
        cholesky_solve(build.op.dense_double(),
                       std::vector<double>(rho.begin(), rho.end()), n, &chol_ok);
    check(chol_ok, "E04: dense Cholesky oracle succeeds (operator is SPD)");
    if (!chol_ok) return;

    for (int variant = 0; variant < 2; ++variant) {
        const bool use_avx2 = (variant == 0);
        DebyeCgConfig cfg;
        cfg.max_iterations = 16;
        cfg.tolerance      = 1e-7;
        cfg.use_avx2       = use_avx2;
        const DebyeCgResult res = debye_cg_solve(build.op, rho, cfg);
        check(res.converged, use_avx2 ? "E04: AVX2 CG converges"
                                     : "E04: scalar CG converges");
        check(res.iterations <= kMaxCgIterations, "E04: CG respects k_cg <= 16");
        check(res.used_avx2 == (use_avx2 && plasma_avx2_available()),
              "E04: CG reports the path it actually used");

        double max_err = 0.0;
        double l2 = 0.0;
        double ref2 = 0.0;
        for (uint32_t i = 0; i < n; ++i) {
            const double d = static_cast<double>(res.phi[i]) - oracle[i];
            max_err = std::max(max_err, std::abs(d));
            l2 += d * d;
            ref2 += oracle[i] * oracle[i];
        }
        const double rel_err = std::sqrt(l2 / std::max(ref2, 1e-300));
        std::printf("       [info] CG max|dphi|=%.3e rel=%.3e iters=%u rr=%.3e\n",
                    max_err, rel_err, res.iterations, res.relative_residual);
        check(max_err <= 1e-5, "E04: CG solution matches Cholesky within 1e-5 (max)");
        check(rel_err <= 1e-5, "E04: CG solution matches Cholesky within 1e-5 (L2)");
    }
}

void test_cg_iteration_cap() {
    using namespace cyber::frontier;
    const uint32_t n = 64;
    std::vector<DebyeEdge> chain;
    for (uint32_t i = 0; i + 1 < n; ++i) chain.push_back({i, i + 1, 1.0f});
    const DebyeBuild build = make_debye_operator(n, 0.05, chain); // ill-conditioned
    check(build.ok, "E04: ill-conditioned operator builds");
    if (!build.ok) return;

    std::mt19937_64 rng(0xBADF00Dull);
    std::uniform_real_distribution<float> rho_d(-1.0f, 1.0f);
    std::vector<float> rho(n);
    for (float& v : rho) v = rho_d(rng);
    DebyeCgConfig cfg;
    cfg.max_iterations = 999; // must clamp
    cfg.tolerance      = 1e-14;
    cfg.use_avx2       = true;
    const DebyeCgResult res = debye_cg_solve(build.op, rho, cfg);
    check(res.iterations == kMaxCgIterations, "E04: CG clamps k_cg to 16");
    check(!res.converged, "E04: CG never claims unmeasured convergence");
    check(res.reason == "NODATA:cg-not-converged", "E04: non-convergence is typed NODATA");
}

void test_landau() {
    using namespace cyber::frontier;
    const auto d = landau_echo_damping(1.0, 1.0, 1.0, 0.1);
    const double gamma =
        -std::sqrt(std::numbers::pi / 8.0) * 1.0 * std::exp(-0.5 - 1.5);
    check(d.ok, "E04: Landau damping computes");
    check(near(d.gamma_L, gamma, 1e-12), "E04: gamma_L matches the stated formula");
    check(near(d.weight, std::exp(gamma * 0.1), 1e-12), "E04: w = exp(gamma_L * dt)");
    check(d.weight > 0.0 && d.weight < 1.0, "E04: echo weight damps (0 < w < 1)");

    const auto bad = landau_echo_damping(0.0, 1.0, 1.0, 0.1);
    check(!bad.ok && bad.reason == "NODATA:wavenumber-unmeasured",
          "E04: Landau refuses k = 0 (typed NODATA)");
}

void test_boris() {
    using namespace cyber::frontier;
    BorisState s{};
    s.v[0] = 1.0;
    s.v[1] = 0.2;
    s.v[2] = -0.3;
    const double E[3] = {0.05, -0.1, 0.2};
    const double B[3] = {0.3, -0.4, 0.5};
    const bool ok = boris_push(s, 2.0, E, B, 0.05);
    check(ok, "E04: Boris step runs");

    /* Pure magnetic rotation preserves |v| exactly. */
    BorisState r{};
    r.v[0] = 1.0;
    r.v[1] = 0.2;
    r.v[2] = -0.3;
    const double zero_e[3] = {0.0, 0.0, 0.0};
    const double v_before = norm3(r.v);
    boris_push(r, 2.0, zero_e, B, 0.05);
    check(near(norm3(r.v), v_before, 1e-12),
          "E04: Boris magnetic sub-step preserves |v| (rotation)");

    /* Volume preservation: numerical Jacobian of the velocity map, det = 1. */
    const double qm = 2.0;
    const double dt = 0.05;
    const auto vel_map = [&](const double vin[3], double vout[3]) {
        BorisState t{};
        for (int a = 0; a < 3; ++a) t.v[a] = vin[a];
        boris_push(t, qm, E, B, dt);
        for (int a = 0; a < 3; ++a) vout[a] = t.v[a];
    };
    const double base[3] = {1.0, 0.2, -0.3};
    double out0[3];
    vel_map(base, out0);
    double J[3][3];
    const double h = 1e-6;
    for (int a = 0; a < 3; ++a) {
        double vin[3] = {base[0], base[1], base[2]};
        vin[a] += h;
        double out[3];
        vel_map(vin, out);
        for (int b = 0; b < 3; ++b) J[b][a] = (out[b] - out0[b]) / h;
    }
    const double det = J[0][0] * (J[1][1] * J[2][2] - J[1][2] * J[2][1]) -
                       J[0][1] * (J[1][0] * J[2][2] - J[1][2] * J[2][0]) +
                       J[0][2] * (J[1][0] * J[2][1] - J[1][1] * J[2][0]);
    std::printf("       [info] Boris velocity-map det J = %.12f\n", det);
    check(near(det, 1.0, 1e-8),
          "E04: Boris velocity map has unit Jacobian (volume preserving)");
}

void test_tokamak() {
    using namespace cyber::frontier;
    TokamakInputs in; // mem_measured = false
    TokamakVerdict v = evaluate_tokamak_confinement(in);
    check(!v.admit_allowed && v.reason == "NODATA:memory-unmeasured",
          "E04: Tokamak fails closed with NODATA:memory-unmeasured");

    in.mem_measured       = true;
    in.mem_target_bytes   = 2147483648.0;
    in.mem_headroom_bytes = 2147483648.0;
    in.active_lanes       = 12.0;
    in.max_lanes          = 24.0;
    in.seals_per_min      = 100.0;
    v = evaluate_tokamak_confinement(in);
    check(v.admit_allowed && v.q_safety > kTokamakSafetyMargin &&
              v.reason == "CONFINED",
          "E04: Tokamak admits when q > 1.25");

    in.active_lanes  = 1.0;
    in.seals_per_min = 0.1;
    in.wait_edges    = 24.0;
    v = evaluate_tokamak_confinement(in);
    check(!v.admit_allowed && v.q_safety < kTokamakSafetyMargin &&
              v.reason.rfind("THROTTLE", 0) == 0,
          "E04: Tokamak throttles when q < 1.25");

    const TokamakSafetyFactor sf = tokamak_safety_factor(0.5, 100.0, 1.0, 1.0);
    check(sf.ok && near(sf.q, 50.0, 1e-12), "E04: q(r) = r B_phi / (R0 B_theta)");
    const TokamakSafetyFactor bad =
        tokamak_safety_factor(0.5, std::numeric_limits<double>::quiet_NaN(), 1.0, 1.0);
    check(!bad.ok && bad.reason == "NODATA:toroidal-field-unmeasured",
          "E04: q(r) refuses unmeasured inputs");
}

/* ------------------------------------------------------------------------- */
/* E05: SO(8) Wilson loop                                                     */
/* ------------------------------------------------------------------------- */

using cyber::frontier::LinkMatrixSO8;
using cyber::frontier::So8Double;

void generator(double A[8][8], int p, int q, double theta) {
    for (int i = 0; i < 8; ++i)
        for (int j = 0; j < 8; ++j) A[i][j] = 0.0;
    A[p][q] = theta;
    A[q][p] = -theta;
}

So8Double random_so8_double(std::mt19937_64& rng, double scale) {
    std::normal_distribution<double> nd(0.0, scale);
    double A[8][8];
    for (int i = 0; i < 8; ++i)
        for (int j = 0; j < 8; ++j) A[i][j] = 0.0;
    for (int i = 0; i < 8; ++i)
        for (int j = i + 1; j < 8; ++j) {
            A[i][j] = nd(rng);
            A[j][i] = -A[i][j];
        }
    const auto r = cyber::frontier::cayley_so8_double(A);
    return r.link;
}

LinkMatrixSO8 random_so8_float(std::mt19937_64& rng, double scale) {
    return cyber::frontier::so8_to_float(random_so8_double(rng, scale));
}

void test_cayley_orthogonal() {
    using namespace cyber::frontier;
    std::mt19937_64 rng(99);
    double A[8][8];
    std::normal_distribution<double> nd(0.0, 0.5);
    for (int i = 0; i < 8; ++i)
        for (int j = 0; j < 8; ++j) A[i][j] = 0.0;
    for (int i = 0; i < 8; ++i)
        for (int j = i + 1; j < 8; ++j) {
            A[i][j] = nd(rng);
            A[j][i] = -A[i][j];
        }
    const So8LinkResult r = cayley_so8(A);
    check(r.ok, "E05: Cayley accepts an antisymmetric generator");
    check(so8_orthogonality_error(r.link) < 1e-5,
          "E05: Cayley image is orthogonal (U^T U = I)");

    A[0][1] = 1.0;
    A[1][0] = 1.0; // symmetric, not antisymmetric
    const So8LinkResult bad = cayley_so8(A);
    check(!bad.ok && bad.reason == "NODATA:generator-not-antisymmetric",
          "E05: Cayley refuses a non-antisymmetric generator");
}

void test_avx2_matmul_matches_scalar() {
    using namespace cyber::frontier;
    std::mt19937_64 rng(1234);
    for (int t = 0; t < 8; ++t) {
        const LinkMatrixSO8 a = random_so8_float(rng, 0.7);
        const LinkMatrixSO8 b = random_so8_float(rng, 0.7);
        const LinkMatrixSO8 va = mul_so8_avx2(a, b);
        const LinkMatrixSO8 vs = mul_so8_scalar(a, b);
        double max_d = 0.0;
        for (int i = 0; i < 8; ++i)
            for (int j = 0; j < 8; ++j)
                max_d = std::max(max_d, std::abs(static_cast<double>(va.m[i][j]) -
                                                static_cast<double>(vs.m[i][j])));
        check(max_d <= 1e-5, "E05: AVX2 8x8 matmul == scalar double oracle");
    }
}

void test_gauge_invariance_and_nonvacuity() {
    using namespace cyber::frontier;
    std::mt19937_64 rng(7);
    std::vector<So8Double> links;
    std::vector<So8Double> gauge;
    for (int i = 0; i < 4; ++i) {
        links.push_back(random_so8_double(rng, 0.6));
        gauge.push_back(random_so8_double(rng, 0.5));
    }
    std::vector<So8Double> transformed(4);
    for (int i = 0; i < 4; ++i) {
        const So8Double g_head = gauge[static_cast<std::size_t>((i + 1) % 4)];
        const So8Double g_tail = so8_transpose_double(gauge[static_cast<std::size_t>(i)]);
        transformed[static_cast<std::size_t>(i)] =
            mul_so8_double(mul_so8_double(g_head, links[static_cast<std::size_t>(i)]),
                           g_tail);
    }
    const WilsonAction before = wilson_action_double(links);
    const WilsonAction after  = wilson_action_double(transformed);
    check(before.ok && after.ok, "E05: double Wilson action computes");
    const double gauge_err = std::abs(before.s_w - after.s_w);
    std::printf("       [info] gauge-invariance |dS_W| = %.3e\n", gauge_err);
    check(gauge_err < 1e-6,
          "E05: S_W invariant under random SO(8) vertex gauge transforms (< 1e-6)");
    check(before.s_w >= -1e-12, "E05: S_W >= 0 for an SO(8) holonomy");

    /* Non-vacuity (a): a non-orthogonal U breaks S_W >= 0 and the Frobenius
     * identity S_W = ||H - I||_F^2 / 16. */
    std::vector<So8Double> bad_links{So8Double::identity()};
    bad_links[0].m[0][0] = 1.5;
    const WilsonAction bad = wilson_action_double(bad_links);
    check(bad.s_w < 0.0, "E05: non-orthogonal U yields S_W < 0 (non-vacuity)");
    check(std::abs(bad.s_w - bad.s_w_frobenius) > 1e-3,
          "E05: non-orthogonal U breaks the Frobenius identity");
    check(bad.holonomy_orthogonality_error > 0.5,
          "E05: non-orthogonal U is detected by the orthogonality error");

    /* Non-vacuity (b): independent (inconsistent) gauges per link are not a
     * gauge transform and must change the action. */
    std::vector<So8Double> inconsistent(4);
    for (int i = 0; i < 4; ++i) {
        const So8Double& g = gauge[static_cast<std::size_t>(i)];
        inconsistent[static_cast<std::size_t>(i)] =
            mul_so8_double(mul_so8_double(g, links[static_cast<std::size_t>(i)]),
                           so8_transpose_double(g));
    }
    const WilsonAction inc = wilson_action_double(inconsistent);
    check(std::abs(inc.s_w - before.s_w) > 1e-3,
          "E05: inconsistent gauges change S_W (gauge test is non-vacuous)");
}

void test_abelian_vs_nonabelian() {
    using namespace cyber::frontier;
    double A1[8][8];
    double A2[8][8];
    double A3[8][8];
    generator(A1, 0, 1, 0.6);
    generator(A2, 2, 3, 0.6); // disjoint plane: commutes with A1
    generator(A3, 1, 2, 0.6); // overlaps A1 on axis 1: does not commute

    const So8Double U = cayley_so8_double(A1).link;
    const So8Double V = cayley_so8_double(A2).link;
    const So8Double W = cayley_so8_double(A3).link;

    const std::vector<So8Double> abelian{U, V, so8_transpose_double(U),
                                         so8_transpose_double(V)};
    const WilsonAction ra = wilson_action_double(abelian);
    check(ra.ok && std::abs(ra.s_w) < 1e-9,
          "E05: commutative Abelian cycle gives S_W ~ 0");

    const std::vector<So8Double> nonabelian{U, W, so8_transpose_double(U),
                                           so8_transpose_double(W)};
    const WilsonAction rn = wilson_action_double(nonabelian);
    check(rn.ok && rn.s_w > 1e-4, "E05: non-commuting cycle gives S_W > 0");
    check(rn.s_w > ra.s_w + 1e-4,
          "E05: non-Abelian action exceeds the Abelian control");

    const std::vector<LinkMatrixSO8> nf{
        so8_to_float(U), so8_to_float(W),
        so8_to_float(so8_transpose_double(U)),
        so8_to_float(so8_transpose_double(W))};
    const WilsonAction rv = wilson_action_avx2(nf);
    const WilsonAction rs = wilson_action_scalar(nf);
    check(rv.ok && rs.ok, "E05: float Wilson path computes");
    check(std::abs(rv.s_w - rn.s_w) < 1e-4,
          "E05: AVX2 Wilson action matches the double oracle");
    check(std::abs(rv.s_w - rs.s_w) < 1e-5,
          "E05: AVX2 Wilson action matches the scalar float oracle");
}

} // namespace

int main() {
    std::printf("== Plan 31 E04/E05 tests (Lane P31-L11.5) ==\n");
    std::printf("   AVX2+FMA attested: %s\n",
                cyber::frontier::plasma_avx2_available() ? "yes" : "no");

    test_cg_matches_cholesky();
    test_cg_iteration_cap();
    test_landau();
    test_boris();
    test_tokamak();

    test_cayley_orthogonal();
    test_avx2_matmul_matches_scalar();
    test_gauge_invariance_and_nonvacuity();
    test_abelian_vs_nonabelian();

    std::printf("== %d passed, %d failed ==\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
