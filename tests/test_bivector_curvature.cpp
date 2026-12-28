/* Standalone invariant tests for the 12-D bivector / rotor / Riemann layer
 * (Plan 30 §9.3.2, Plan 13 §10-§11). Mathematical invariants only: the 12
 * axes are independent state variables, not spacetime coordinates, and a
 * nonzero Riemann component is a path-dependence diagnostic, never gravity
 * (plans/recon/DIMENSIONALITY.md, AGENTS.md §7).
 *
 * Build (no Makefile target is added by this lane):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude -c \
 *       src/cognitive/bivector_curvature.cpp -o build/w2_bv/bivector_curvature.o
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_bivector_curvature.cpp \
 *       build/w2_bv/bivector_curvature.o -Lbuild -Wl,-rpath,$PWD/build \
 *       -lcyber_harness -o build/w2_bv/test_bivector_curvature
 *   ulimit -v 6291456 && ./build/w2_bv/test_bivector_curvature
 *
 * The dense helpers live in cyber::substrate::detail with external linkage
 * (bivector_curvature.cpp); this file mirrors the exact prototypes it consumes,
 * the same convention test_substrate12d.cpp uses for the rotor/metrology
 * detail entry points.
 */

#include "cyber/substrate12d.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace cyber::substrate::detail {

struct MetricJet12 {
    double g[kGen2Slots]{};                 // g_ij
    double dg[kAxes][kGen2Slots]{};         // dg[k][i*12+j] = d_k g_ij
    double d2g[kAxes][kAxes][kGen2Slots]{}; // d2g[k][l][i*12+j] = d_k d_l g_ij
};

void    bivector12_dense(const Bivector12& B, double out[kGen2Slots]) noexcept;
int64_t bivector12_bilinear(const Bivector12& B, const int32_t u[kAxes], const int32_t v[kAxes]) noexcept;
bool    matrix12_exp(const double A[kGen2Slots], double R[kGen2Slots]) noexcept;
bool    bivector12_rotor_exp(const Bivector12& B, double theta, double R[kGen2Slots]) noexcept;
void    sphere_metric12_jet(const double x[kAxes], double radius, MetricJet12& m) noexcept;
void    random_metric12_jet(uint64_t& rng, const double x[kAxes], MetricJet12& m) noexcept;
bool    riemann12_from_jet(const MetricJet12& m, double R[kAxes][kAxes][kAxes][kAxes]) noexcept;
bool    sectional_curvature12(const double R[kAxes][kAxes][kAxes][kAxes],
                             const double g[kGen2Slots],
                             const double u[kAxes], const double v[kAxes],
                             double& K) noexcept;

} // namespace cyber::substrate::detail

using namespace cyber::substrate;
using cyber::substrate::detail::MetricJet12;

namespace {

int g_failures = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);         \
            ++g_failures;                                                      \
        }                                                                      \
    } while (0)

uint64_t g_rng = 0x123456789ABCDEF0ULL;

uint64_t splitmix64() {
    uint64_t z = (g_rng += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double uniform(double lo, double hi) {
    const uint64_t u = splitmix64() >> 11; // 53 mantissa bits
    return lo + (hi - lo) * (static_cast<double>(u) * (1.0 / 9007199254740992.0));
}

int32_t rand_i32(int32_t lo, int32_t hi) {
    const uint64_t span = static_cast<uint64_t>(static_cast<int64_t>(hi) - lo + 1);
    return static_cast<int32_t>(static_cast<int64_t>(lo) + static_cast<int64_t>(splitmix64() % span));
}

constexpr uint32_t ix(uint32_t i, uint32_t j) { return i * kAxes + j; }

double max_abs(const double* a, size_t n) {
    double m = 0.0;
    for (size_t i = 0; i < n; ++i) m = std::max(m, std::abs(a[i]));
    return m;
}

/* ---------------- (a) 66-plane bivector antisymmetry -------------------- */

void test_bivector_antisymmetry() {
    constexpr uint32_t kSamples = 1000;
    uint32_t plane_mismatch = 0;
    uint32_t diag_nonzero = 0;
    uint32_t dense_mismatch = 0;
    uint32_t bilinear_mismatch = 0;
    uint32_t checked_planes = 0;

    for (uint32_t s = 0; s < kSamples; ++s) {
        Bivector12 B;
        for (uint32_t p = 0; p < kPlaneCount; ++p) B.w[p] = rand_i32(-32768, 32767);
        for (uint32_t p = kPlaneCount; p < kPlaneStride; ++p) B.w[p] = 0;

        for (uint32_t i = 0; i < kAxes; ++i) {
            if (B.at(i, i) != 0) ++diag_nonzero;
            for (uint32_t j = 0; j < kAxes; ++j) {
                ++checked_planes;
                if (B.at(i, j) != -B.at(j, i)) ++plane_mismatch;
            }
        }

        double dense[kGen2Slots];
        cyber::substrate::detail::bivector12_dense(B, dense);
        for (uint32_t i = 0; i < kAxes; ++i) {
            for (uint32_t j = 0; j < kAxes; ++j) {
                if (dense[ix(i, j)] != -dense[ix(j, i)]) ++dense_mismatch;
            }
        }

        int32_t u[kAxes], v[kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) { u[i] = rand_i32(-512, 512); v[i] = rand_i32(-512, 512); }
        const int64_t uv = cyber::substrate::detail::bivector12_bilinear(B, u, v);
        const int64_t vu = cyber::substrate::detail::bivector12_bilinear(B, v, u);
        if (uv != -vu) ++bilinear_mismatch;
    }

    std::printf("[a] bivector antisymmetry: %u samples, %u matrix entries checked, "
                "plane mismatches=%u diagonal-nonzero=%u dense mismatches=%u "
                "u^T B v + v^T B u mismatches=%u\n",
                kSamples, checked_planes, plane_mismatch, diag_nonzero, dense_mismatch,
                bilinear_mismatch);
    CHECK(plane_mismatch == 0);
    CHECK(diag_nonzero == 0);
    CHECK(dense_mismatch == 0);
    CHECK(bilinear_mismatch == 0);
}

/* ---------------- (b) rotor exponential / BCH --------------------------- */

void test_rotor_and_bch() {
    /* Norm preservation and orthogonality of exp(theta * B). */
    Bivector12 B;
    for (uint32_t p = 0; p < kPlaneCount; ++p) B.w[p] = rand_i32(-32768, 32767);
    for (uint32_t p = kPlaneCount; p < kPlaneStride; ++p) B.w[p] = 0;

    double R[kGen2Slots];
    double worst_norm = 0.0;
    double worst_orth = 0.0;
    for (double theta : {0.05, 0.3, 1.0}) {
        CHECK(cyber::substrate::detail::bivector12_rotor_exp(B, theta, R));
        for (uint32_t trial = 0; trial < 64; ++trial) {
            double v[kAxes];
            double vv = 0.0;
            for (uint32_t i = 0; i < kAxes; ++i) { v[i] = uniform(-1.0, 1.0); vv += v[i] * v[i]; }
            vv = std::sqrt(vv);
            for (uint32_t i = 0; i < kAxes; ++i) v[i] /= vv;
            double rv[kAxes] = {};
            for (uint32_t i = 0; i < kAxes; ++i) {
                for (uint32_t j = 0; j < kAxes; ++j) rv[i] += R[ix(i, j)] * v[j];
            }
            double n = 0.0;
            for (uint32_t i = 0; i < kAxes; ++i) n += rv[i] * rv[i];
            worst_norm = std::max(worst_norm, std::abs(1.0 - std::sqrt(n)));
        }
        double dev = 0.0;
        for (uint32_t i = 0; i < kAxes; ++i) {
            for (uint32_t j = 0; j < kAxes; ++j) {
                double acc = 0.0;
                for (uint32_t k = 0; k < kAxes; ++k) acc += R[ix(k, i)] * R[ix(k, j)];
                dev = std::max(dev, std::abs(acc - ((i == j) ? 1.0 : 0.0)));
            }
        }
        worst_orth = std::max(worst_orth, dev);
    }
    std::printf("[b] rotor norm: max |1 - |Rv|| = %.3e, max |R^T R - I| = %.3e\n",
                worst_norm, worst_orth);
    CHECK(worst_norm < 1e-14);
    CHECK(worst_orth < 1e-14);

    /* The module's 2nd-order BCH term plane_holonomy(A,i,j) = sum_k A_ik A_kj
     * (exact int64, Q32 units) against the dense A^2 in the same Q32 units. */
    double A[kGen2Slots];
    cyber::substrate::detail::bivector12_dense(B, A);
    double worst_holonomy = 0.0;
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            double a2 = 0.0;
            for (uint32_t k = 0; k < kAxes; ++k) a2 += A[ix(i, k)] * A[ix(k, j)];
            const double ph = static_cast<double>(plane_holonomy(B, static_cast<int>(i), static_cast<int>(j)));
            worst_holonomy = std::max(worst_holonomy, std::abs(a2 - ph));
        }
    }
    std::printf("[b] 2nd-order BCH plane_holonomy vs dense A^2 (Q32): max |diff| = %.3e\n", worst_holonomy);
    CHECK(worst_holonomy == 0.0);

    /* From here on the bivectors are in radians (Q16 / 65536). */
    for (uint32_t p = 0; p < kGen2Slots; ++p) A[p] /= static_cast<double>(kOneQ16);

    /* Single-rotor 2nd-order truncation residual: exp(tA) - (I + tA + t^2/2 A^2)
     * must scale as t^3 (ratio ~1000 per decade). */
    double prev1 = 0.0;
    bool first1 = true;
    for (double t : {1e-2, 1e-3, 1e-4}) {
        double E[kGen2Slots];
        double M[kGen2Slots];
        for (uint32_t p = 0; p < kGen2Slots; ++p) M[p] = A[p] * t;
        CHECK(cyber::substrate::detail::matrix12_exp(M, E));
        double pred[kGen2Slots];
        for (uint32_t i = 0; i < kAxes; ++i) {
            for (uint32_t j = 0; j < kAxes; ++j) {
                double a2 = 0.0;
                for (uint32_t k = 0; k < kAxes; ++k) a2 += A[ix(i, k)] * A[ix(k, j)];
                pred[ix(i, j)] = ((i == j) ? 1.0 : 0.0) + t * A[ix(i, j)] + 0.5 * t * t * a2;
            }
        }
        double diff[kGen2Slots];
        for (uint32_t p = 0; p < kGen2Slots; ++p) diff[p] = E[p] - pred[p];
        const double res = max_abs(diff, kGen2Slots);
        std::printf("[b] theta=%.0e  single-rotor residual=%.6e  residual/theta^3=%.4f",
                    t, res, res / (t * t * t));
        if (!first1) std::printf("  ratio=%.1f", prev1 / res);
        std::printf("\n");
        if (!first1) CHECK(prev1 / res > 900.0 && prev1 / res < 1100.0);
        prev1 = res;
        first1 = false;
    }

    /* Two-rotor BCH: exp(tA) exp(tB) vs exp(t(A+B) + t^2/2 [A,B]) (2nd order).
     * Residual must scale as t^3. */
    Bivector12 B2;
    for (uint32_t p = 0; p < kPlaneCount; ++p) B2.w[p] = rand_i32(-32768, 32767);
    for (uint32_t p = kPlaneCount; p < kPlaneStride; ++p) B2.w[p] = 0;
    double Bm[kGen2Slots];
    cyber::substrate::detail::bivector12_dense(B2, Bm);
    for (uint32_t p = 0; p < kGen2Slots; ++p) Bm[p] /= static_cast<double>(kOneQ16);

    double sum[kGen2Slots];
    double comm[kGen2Slots];
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            double ab = 0.0, ba = 0.0;
            for (uint32_t k = 0; k < kAxes; ++k) {
                ab += A[ix(i, k)] * Bm[ix(k, j)];
                ba += Bm[ix(i, k)] * A[ix(k, j)];
            }
            sum[ix(i, j)] = A[ix(i, j)] + Bm[ix(i, j)];
            comm[ix(i, j)] = ab - ba;
        }
    }

    double prev2 = 0.0;
    bool first2 = true;
    for (double t : {1e-2, 1e-3, 1e-4}) {
        double At[kGen2Slots], Bt[kGen2Slots];
        for (uint32_t p = 0; p < kGen2Slots; ++p) { At[p] = A[p] * t; Bt[p] = Bm[p] * t; }
        double Ra[kGen2Slots], Rb[kGen2Slots], Rc[kGen2Slots], tmp[kGen2Slots];
        CHECK(cyber::substrate::detail::matrix12_exp(At, Ra));
        CHECK(cyber::substrate::detail::matrix12_exp(Bt, Rb));
        for (uint32_t i = 0; i < kAxes; ++i) {
            for (uint32_t j = 0; j < kAxes; ++j) {
                double acc = 0.0;
                for (uint32_t k = 0; k < kAxes; ++k) acc += Ra[ix(i, k)] * Rb[ix(k, j)];
                Rc[ix(i, j)] = acc;
            }
        }
        double M[kGen2Slots];
        for (uint32_t p = 0; p < kGen2Slots; ++p) M[p] = sum[p] * t + 0.5 * comm[p] * t * t;
        CHECK(cyber::substrate::detail::matrix12_exp(M, tmp));
        double diff[kGen2Slots];
        for (uint32_t p = 0; p < kGen2Slots; ++p) diff[p] = Rc[p] - tmp[p];
        const double res = max_abs(diff, kGen2Slots);
        std::printf("[b] theta=%.0e  two-rotor BCH residual=%.6e  residual/theta^3=%.4f",
                    t, res, res / (t * t * t));
        if (!first2) std::printf("  ratio=%.1f", prev2 / res);
        std::printf("\n");
        if (!first2) CHECK(prev2 / res > 900.0 && prev2 / res < 1100.0);
        prev2 = res;
        first2 = false;
    }
}

/* ---------------- (c) Riemann-like tensor symmetries -------------------- */

struct SymResiduals {
    double antisym_first = 0.0;
    double antisym_last = 0.0;
    double pair_swap = 0.0;
    double bianchi = 0.0;
    double section_antisym_first = 0.0;
    double section_antisym_last = 0.0;
    double section_pair_swap = 0.0;
    double section_bianchi = 0.0;
    uint32_t tensors = 0;
    uint32_t sections = 0;
};

void accumulate_symmetries(const double R[kAxes][kAxes][kAxes][kAxes],
                           const double g[kGen2Slots], SymResiduals& out) {
    double scale = 0.0;
    for (uint32_t i = 0; i < kAxes; ++i)
        for (uint32_t j = 0; j < kAxes; ++j)
            for (uint32_t k = 0; k < kAxes; ++k)
                for (uint32_t l = 0; l < kAxes; ++l) scale = std::max(scale, std::abs(R[i][j][k][l]));
    if (scale == 0.0) scale = 1.0;

    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            for (uint32_t k = 0; k < kAxes; ++k) {
                for (uint32_t l = 0; l < kAxes; ++l) {
                    out.antisym_first = std::max(out.antisym_first,
                                                 std::abs(R[i][j][k][l] + R[j][i][k][l]) / scale);
                    out.antisym_last = std::max(out.antisym_last,
                                                std::abs(R[i][j][k][l] + R[i][j][l][k]) / scale);
                    out.pair_swap = std::max(out.pair_swap,
                                             std::abs(R[i][j][k][l] - R[k][l][i][j]) / scale);
                    out.bianchi = std::max(out.bianchi,
                                           std::abs(R[i][j][k][l] + R[i][k][l][j] + R[i][l][j][k]) / scale);
                }
            }
        }
    }
    ++out.tensors;

    /* Random sections: contract with four random vectors and check the same
     * identities on the scalar R(u,v,w,z). */
    for (uint32_t s = 0; s < 16; ++s) {
        double u[kAxes], v[kAxes], w[kAxes], z[kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) {
            u[i] = uniform(-1.0, 1.0); v[i] = uniform(-1.0, 1.0);
            w[i] = uniform(-1.0, 1.0); z[i] = uniform(-1.0, 1.0);
        }
        auto sec = [&](const double* a, const double* b, const double* c, const double* d) {
            double acc = 0.0;
            for (uint32_t i = 0; i < kAxes; ++i)
                for (uint32_t j = 0; j < kAxes; ++j)
                    for (uint32_t k = 0; k < kAxes; ++k)
                        for (uint32_t l = 0; l < kAxes; ++l)
                            acc += R[i][j][k][l] * a[i] * b[j] * c[k] * d[l];
            return acc;
        };
        const double s_uvwz = sec(u, v, w, z);
        const double s_vuwz = sec(v, u, w, z);
        const double s_uvzw = sec(u, v, z, w);
        const double s_wzuv = sec(w, z, u, v);
        const double s_uwzv = sec(u, w, z, v);
        const double s_uzvw = sec(u, z, v, w);
        const double vs = std::max({std::abs(s_uvwz), std::abs(s_vuwz), std::abs(s_uvzw),
                                    std::abs(s_wzuv), 1e-30});
        out.section_antisym_first = std::max(out.section_antisym_first, std::abs(s_uvwz + s_vuwz) / vs);
        out.section_antisym_last = std::max(out.section_antisym_last, std::abs(s_uvwz + s_uvzw) / vs);
        out.section_pair_swap = std::max(out.section_pair_swap, std::abs(s_uvwz - s_wzuv) / vs);
        out.section_bianchi = std::max(out.section_bianchi,
                                       std::abs(s_uvwz + s_uwzv + s_uzvw) / vs);
        ++out.sections;
    }
    (void)g;
}

void test_riemann_symmetries() {
    static double R[kAxes][kAxes][kAxes][kAxes];
    SymResiduals res;

    /* The synthetic sphere metric (analytic derivatives). */
    {
        double x[kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) x[i] = uniform(-0.8, 0.8);
        MetricJet12 m;
        cyber::substrate::detail::sphere_metric12_jet(x, 1.7, m);
        CHECK(cyber::substrate::detail::riemann12_from_jet(m, R));
        accumulate_symmetries(R, m.g, res);
    }

    /* Random quadratic metrics (exact polynomial derivatives). */
    for (int trial = 0; trial < 5; ++trial) {
        double x[kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) x[i] = uniform(-0.3, 0.3);
        MetricJet12 m;
        uint64_t seed = 0xC0FFEEULL + static_cast<uint64_t>(trial) * 7919ULL;
        cyber::substrate::detail::random_metric12_jet(seed, x, m);
        CHECK(cyber::substrate::detail::riemann12_from_jet(m, R));
        accumulate_symmetries(R, m.g, res);
    }

    std::printf("[c] Riemann symmetries over %u tensors / %u random sections (normalised):\n",
                res.tensors, res.sections);
    std::printf("    components: -R(jikl) %.3e  -R(ijlk) %.3e  R(klij) %.3e  Bianchi %.3e\n",
                res.antisym_first, res.antisym_last, res.pair_swap, res.bianchi);
    std::printf("    sections:   -R(vuwz) %.3e  -R(uvzw) %.3e  R(wzuv) %.3e  Bianchi %.3e\n",
                res.section_antisym_first, res.section_antisym_last,
                res.section_pair_swap, res.section_bianchi);
    CHECK(res.antisym_first < 1e-12);
    CHECK(res.antisym_last < 1e-12);
    CHECK(res.pair_swap < 1e-12);
    CHECK(res.bianchi < 1e-12);
    CHECK(res.section_antisym_first < 1e-10);
    CHECK(res.section_antisym_last < 1e-10);
    CHECK(res.section_pair_swap < 1e-10);
    CHECK(res.section_bianchi < 1e-10);
}

/* ---------------- (d) known space: round 12-sphere --------------------- */

void test_known_space() {
    static double R[kAxes][kAxes][kAxes][kAxes];
    for (double radius : {1.0, 2.5}) {
        const double target = 1.0 / (radius * radius);
        double worst = 0.0;
        uint32_t measured = 0;
        uint32_t degenerate = 0;
        for (int trial = 0; trial < 20; ++trial) {
            double x[kAxes];
            for (uint32_t i = 0; i < kAxes; ++i) x[i] = uniform(-0.8, 0.8);
            MetricJet12 m;
            cyber::substrate::detail::sphere_metric12_jet(x, radius, m);
            if (!cyber::substrate::detail::riemann12_from_jet(m, R)) continue;
            for (int p = 0; p < 8; ++p) {
                double u[kAxes], v[kAxes];
                for (uint32_t i = 0; i < kAxes; ++i) { u[i] = uniform(-1.0, 1.0); v[i] = uniform(-1.0, 1.0); }
                double K = 0.0;
                if (!cyber::substrate::detail::sectional_curvature12(R, m.g, u, v, K)) {
                    ++degenerate;
                    continue;
                }
                worst = std::max(worst, std::abs(K - target));
                ++measured;
            }
        }
        std::printf("[d] round 12-sphere radius %.1f: analytic K=1/R^2=%.9f  "
                    "max |K - 1/R^2| = %.3e over %u sections (%u degenerate skipped)\n",
                    radius, target, worst, measured, degenerate);
        CHECK(measured == 160);
        CHECK(worst < 1e-9);
    }
}

} // namespace

int main() {
    test_bivector_antisymmetry();
    test_rotor_and_bch();
    test_riemann_symmetries();
    test_known_space();
    if (g_failures == 0) {
        std::printf("test_bivector_curvature: all checks passed\n");
        return 0;
    }
    std::printf("test_bivector_curvature: %d check(s) failed\n", g_failures);
    return 1;
}
