/* Standalone tests for E10 - Entropic optimal transport (log-domain
 * unbalanced Sinkhorn-Knopp) + Adaptive Conformal Inference
 * (Plan 31 §6 E10, Appendix D.3, lane P31-L12.4, CW_31_30).
 *
 * Build (the Makefile entry is owned by the parent lane):
 *   scripts/verify/mem_capped.sh g++ -std=c++23 -O3 -mavx2 -mfma \
 *       -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -Iinclude \
 *       tests/test_frontier_sinkhorn_conformal.cpp \
 *       src/cognitive/frontier_sinkhorn_conformal.cpp \
 *       -o /tmp/opencode/p31l124_test && /tmp/opencode/p31l124_test
 *
 * Covers: determinism (same problem twice -> identical assignment), ACI
 * violation-rate band on a heavy-tailed latency stream with the q_hat = 0
 * ablation exceeding it (non-vacuity), +inf slots never assigned, overflow
 * freedom at extreme costs, and AVX2 == scalar kernels/oracle parity.
 */

#include "cyber/frontier_sinkhorn_conformal.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <random>
#include <vector>

using namespace cyber::frontier;

namespace {

int g_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

using u32 = std::uint32_t;
using u64 = std::uint64_t;
using u8 = std::uint8_t;

double rel_err(double got, double ref) {
    const double d = std::fabs(got - ref);
    return d / (1.0 + std::fabs(ref));
}

SinkhornProblem random_problem(std::mt19937_64& rng, u32 n, u32 m) {
    std::uniform_real_distribution<float> cost(0.5f, 5.0f);
    SinkhornProblem pb;
    pb.n_tasks = n;
    pb.m_slots = m;
    pb.cost.resize(static_cast<size_t>(n) * m);
    for (size_t k = 0; k < pb.cost.size(); ++k) {
        pb.cost[k] = (k % 17 == 5) ? kInfiniteCost : cost(rng);
    }
    pb.demand.assign(n, 1.0f);
    pb.supply.assign(m, 2.0f);
    pb.cfg.max_iters = 300;
    pb.cfg.tol = 1e-7;
    return pb;
}

/* ========================================================================== */
/* 1. Determinism, capacity, primal-dual gap certificate                       */
/* ========================================================================== */
void test_determinism_and_gap() {
    std::mt19937_64 rng(0x51a4c0deULL);
    const SinkhornProblem pb = random_problem(rng, 64, 32);

    const SinkhornResult r1 = solve_unbalanced_sinkhorn(pb);
    const SinkhornResult r2 = solve_unbalanced_sinkhorn(pb);

    CHECK(r1.valid);
    CHECK(r1.converged);
    CHECK(r1.assigned == r2.assigned);
    CHECK(r1.f == r2.f);
    CHECK(r1.g == r2.g);
    CHECK(r1.primal_dual_gap == r2.primal_dual_gap);

    /* The gap certificate is a lower bound: it never goes negative and is
     * tight once the dual potentials have converged. */
    CHECK(r1.primal_dual_gap >= -1e-9);
    CHECK(r1.primal_dual_gap < 1e-3);

    /* Independent re-evaluation of the certificate at the returned
     * potentials agrees with the solver's own report. */
    double primal = 0.0, dual = 0.0;
    const double gap = sinkhorn_primal_dual_gap(pb, r1.f.data(), r1.g.data(), &primal, &dual);
    CHECK(rel_err(gap, r1.primal_dual_gap) < 1e-9);
    CHECK(rel_err(primal, r1.primal) < 1e-9);
    CHECK(rel_err(dual, r1.dual) < 1e-9);

    /* Capacities respected, every task at most one slot, transport cost is
     * exactly the rounded assignment cost. */
    std::vector<u32> used(pb.m_slots, 0);
    double cost = 0.0;
    u32 assigned = 0;
    for (u32 i = 0; i < pb.n_tasks; ++i) {
        const int32_t j = r1.assigned[i];
        if (j < 0) continue;
        ++used[static_cast<u32>(j)];
        cost += static_cast<double>(pb.cost[static_cast<size_t>(i) * pb.m_slots + static_cast<u32>(j)]);
        ++assigned;
    }
    for (u32 j = 0; j < pb.m_slots; ++j) CHECK(used[j] <= 2);
    CHECK(assigned == r1.assigned_count);
    CHECK(rel_err(cost, r1.transport_cost) < 1e-12);

    std::printf("[determinism] gap=%.3e primal=%.6f dual=%.6f assigned=%u shed=%u iters=%u\n",
                r1.primal_dual_gap, r1.primal, r1.dual, r1.assigned_count, r1.shed_count,
                r1.iterations);
}

/* ========================================================================== */
/* 2. ACI on a heavy-tailed latency stream + q_hat = 0 ablation (non-vacuity)  */
/* ========================================================================== */
double aci_stream_rate(const AciConfig& cfg, u64 seed, u32 steps, u32 burnin,
                       u32* violations_out) {
    std::mt19937_64 rng(seed);
    std::uniform_real_distribution<double> u(0.0, 1.0);
    AciState state;
    aci_init(state, cfg);
    u32 violations = 0, total = 0;
    for (u32 t = 0; t < steps; ++t) {
        /* Heavy-tailed (Pareto shape 1.5) latency overrun on top of a point
         * prediction; a Gaussian/EWMA buffer is exactly what fails here. */
        const double overrun = std::pow(1.0 - u(rng), -1.0 / 1.5) - 1.0;
        const double y_hat = 1.0;
        const AciStep s = aci_step(state, y_hat, y_hat + overrun);
        if (t >= burnin) {
            violations += s.violation ? 1u : 0u;
            ++total;
        }
    }
    if (violations_out != nullptr) *violations_out = violations;
    return total > 0 ? static_cast<double>(violations) / total : 0.0;
}

void test_aci_heavy_tail() {
    AciConfig cfg;
    cfg.alpha_target = 0.05;
    cfg.eta = 0.01;
    cfg.alpha_min = 0.005;
    cfg.alpha_max = 0.5;
    cfg.window = 250;

    u32 viol = 0;
    const double rate = aci_stream_rate(cfg, 0xACE5EEDULL, 40000, 2000, &viol);
    std::printf("[aci] alpha_target=0.05 rate=%.4f (%u/38000)\n", rate, viol);
    CHECK(rate >= 0.03);
    CHECK(rate <= 0.07);

    /* CW_31_10 cut-wire: removing the conformal cushion (q_hat -> 0) must
     * measurably exceed the band.  Same stream, same RNG seed. */
    AciConfig ablated = cfg;
    ablated.force_q_zero = true;
    u32 viol0 = 0;
    const double rate0 = aci_stream_rate(ablated, 0xACE5EEDULL, 40000, 2000, &viol0);
    std::printf("[aci-ablation] q_hat=0 rate=%.4f (%u/38000)\n", rate0, viol0);
    CHECK(rate0 > 0.07);
    CHECK(rate0 > rate);

    /* Exchangeable sanity: the finite-sample bound P(viol) <= alpha holds for
     * i.i.d. residuals with a fixed alpha too (no ACI adaptation needed). */
    AciConfig fixed = cfg;
    fixed.eta = 0.0;
    const double fixed_rate = aci_stream_rate(fixed, 0xACE5EEDULL, 40000, 2000, nullptr);
    std::printf("[aci-fixed-alpha] rate=%.4f\n", fixed_rate);
    CHECK(fixed_rate <= 0.07);
}

/* ========================================================================== */
/* 3. +inf slots are never assigned; hard floors become +inf                   */
/* ========================================================================== */
void test_infinite_slots() {
    const u32 n = 8, m = 4;
    SinkhornProblem pb;
    pb.n_tasks = n;
    pb.m_slots = m;
    pb.cost.assign(n * m, 1.0f);
    pb.cost[0 * m + 0] = kInfiniteCost;
    pb.cost[1 * m + 1] = kInfiniteCost;
    pb.cost[2 * m + 2] = kInfiniteCost;
    for (u32 j = 0; j < m; ++j) pb.cost[3 * m + j] = kInfiniteCost; /* task 3: no slot */
    pb.demand.assign(n, 1.0f);
    pb.supply.assign(m, 1.0f);
    pb.cfg.max_iters = 100;
    pb.cfg.tol = 1e-7;

    const SinkhornResult r = solve_unbalanced_sinkhorn(pb);
    CHECK(r.valid);
    for (u32 i = 0; i < n; ++i) {
        const int32_t j = r.assigned[i];
        if (j < 0) continue;
        CHECK(std::isfinite(pb.cost[static_cast<size_t>(i) * m + static_cast<u32>(j)]));
    }
    CHECK(r.assigned[3] == kShedSlot);
    CHECK(r.shed_count >= 1);

    /* At most m tasks can be served by m unit-capacity slots; the rest are
     * shed, not OOM-assigned. */
    CHECK(r.assigned_count <= m);

    /* The conformal cost builder turns hard floors into +inf and applies the
     * weights, so a hard-floored slot can never be assigned. */
    std::vector<float> latency(n * m, 2.0f), vram(n * m, 1.0f), thermal(n * m, 0.5f);
    std::vector<float> tokens(n * m, 10.0f), prefix(n * m, 0.0f);
    std::vector<u8> floor_mask(n * m, 0);
    floor_mask[2 * m + 3] = 1;
    ConformalCostSpec spec;
    spec.n_tasks = n;
    spec.m_slots = m;
    spec.latency = latency.data();
    spec.vram = vram.data();
    spec.thermal = thermal.data();
    spec.token_cost = tokens.data();
    spec.prefix_miss = prefix.data();
    spec.hard_floor = floor_mask.data();
    spec.w_latency = 2.0f;
    spec.w_vram = 0.5f;
    spec.w_thermal = 1.0f;
    spec.w_token = 0.1f;
    spec.w_prefix = 1.0f;
    std::vector<float> built(n * m, 0.0f);
    CHECK(build_conformal_cost(spec, built.data()));
    CHECK(built[2 * m + 3] == kInfiniteCost);
    CHECK(std::fabs(built[0] - (2.0f * 2.0f + 0.5f * 1.0f + 0.5f + 0.1f * 10.0f)) < 1e-5f);
    std::printf("[infinite] assigned=%u shed=%u\n", r.assigned_count, r.shed_count);
}

/* ========================================================================== */
/* 4. Overflow-free at extreme costs                                          */
/* ========================================================================== */
void test_overflow_free() {
    const u32 n = 16, m = 8;
    SinkhornProblem pb;
    pb.n_tasks = n;
    pb.m_slots = m;
    pb.cost.assign(n * m, 0.0f);
    /* Costs live in R_+ u {+inf} (Plan 31 E10); extreme finite magnitudes
     * plus infeasible entries. */
    const float extremes[4] = {0.0f, 1.0e30f, 3.0e38f, kInfiniteCost};
    for (u32 i = 0; i < n; ++i) {
        for (u32 j = 0; j < m; ++j) {
            pb.cost[static_cast<size_t>(i) * m + j] = extremes[(i * 7 + j * 3) % 4];
        }
    }
    for (u32 j = 0; j < m; ++j) pb.cost[static_cast<size_t>(5) * m + j] = 3.0e38f; /* whole row huge */
    pb.cost[6 * m + 0] = kInfiniteCost;
    pb.cost[6 * m + 1] = kInfiniteCost;
    pb.demand.assign(n, 1.0f);
    pb.supply.assign(m, 2.0f);
    pb.cfg.eps = 1e-3f;
    pb.cfg.tau = 1e-2f;
    pb.cfg.max_iters = 50;
    pb.cfg.tol = 1e-6;

    const SinkhornResult r = solve_unbalanced_sinkhorn(pb);
    CHECK(r.valid);
    for (u32 i = 0; i < n; ++i) CHECK(std::isfinite(r.f[i]));
    for (u32 j = 0; j < m; ++j) CHECK(std::isfinite(r.g[j]));
    for (size_t k = 0; k < r.plan.size(); ++k) CHECK(!std::isnan(r.plan[k]));
    CHECK(!std::isnan(r.primal_dual_gap));
    CHECK(r.primal_dual_gap >= -1e-6);
    CHECK(r.overflow_free);
    std::printf("[overflow] gap=%.3e f0=%.3e g0=%.3e\n", r.primal_dual_gap, r.f[0], r.g[0]);
}

/* ========================================================================== */
/* 5. AVX2 == scalar (exp, lse for 64x32, solver)                              */
/* ========================================================================== */
void test_avx2_parity() {
    std::mt19937_64 rng(0xA7F2ULL);
    std::uniform_real_distribution<float> uni(-80.0f, 80.0f);
    std::uniform_real_distribution<float> pos(0.5f, 5.0f);

    /* exp kernel: AVX2 bit-identical to the scalar Estrin, and both within
     * 1e-5 relative of the double-precision oracle. */
    constexpr u32 kExpN = 1024;
    std::vector<float> xs(kExpN), ya(kExpN), ys(kExpN);
    for (u32 k = 0; k < kExpN; ++k) xs[k] = uni(rng);
    exp_estrin_avx2(xs.data(), ya.data(), kExpN);
    for (u32 k = 0; k < kExpN; ++k) ys[k] = exp_estrin_scalar(xs[k]);
    double worst_exp = 0.0;
    u32 bitwise_mismatch = 0;
    for (u32 k = 0; k < kExpN; ++k) {
        if (ya[k] != ys[k]) ++bitwise_mismatch;
        worst_exp = std::max(worst_exp,
                             std::fabs(static_cast<double>(ya[k]) - std::exp(static_cast<double>(xs[k]))) /
                                 std::exp(static_cast<double>(xs[k])));
    }
    std::printf("[avx2-exp] worst_rel=%.3e bitwise_mismatch=%u\n", worst_exp, bitwise_mismatch);
    CHECK(bitwise_mismatch == 0);
    CHECK(worst_exp < 1e-5);

    /* lse on the full 64x32 conformalized cost matrix, rows and columns. */
    std::vector<float> mat(64 * 32);
    for (size_t k = 0; k < mat.size(); ++k) {
        mat[k] = (k % 23 == 11) ? kInfiniteCost : pos(rng);
    }
    double worst_lse = 0.0;
    for (u32 i = 0; i < 64; ++i) {
        const float* row = mat.data() + static_cast<size_t>(i) * 32;
        worst_lse = std::max(worst_lse, rel_err(lse_row_avx2(row, 32), lse_row_scalar_oracle(row, 32)));
    }
    std::vector<float> mt(32 * 64);
    for (u32 i = 0; i < 64; ++i) {
        for (u32 j = 0; j < 32; ++j) mt[static_cast<size_t>(j) * 64 + i] = mat[static_cast<size_t>(i) * 32 + j];
    }
    for (u32 j = 0; j < 32; ++j) {
        const float* col = mt.data() + static_cast<size_t>(j) * 64;
        worst_lse = std::max(worst_lse, rel_err(lse_row_avx2(col, 64), lse_row_scalar_oracle(col, 64)));
    }
    std::printf("[avx2-lse] worst_rel=%.3e\n", worst_lse);
    CHECK(worst_lse < 1e-5);

    /* Solver: the AVX2 and scalar lse paths must produce the same dispatch
     * and equivalent potentials/certificate. */
    std::mt19937_64 srng(0x5eed51a4ULL);
    SinkhornProblem pb = random_problem(srng, 64, 32);
    pb.cfg.use_avx2 = true;
    const SinkhornResult ra = solve_unbalanced_sinkhorn(pb);
    pb.cfg.use_avx2 = false;
    const SinkhornResult rs = solve_unbalanced_sinkhorn(pb);
    double worst_pot = 0.0;
    for (u32 i = 0; i < pb.n_tasks; ++i) worst_pot = std::max(worst_pot, std::fabs(static_cast<double>(ra.f[i] - rs.f[i])));
    for (u32 j = 0; j < pb.m_slots; ++j) worst_pot = std::max(worst_pot, std::fabs(static_cast<double>(ra.g[j] - rs.g[j])));
    std::printf("[avx2-solver] pot_delta=%.3e gap_avx2=%.3e gap_scalar=%.3e assignments_equal=%d\n",
                worst_pot, ra.primal_dual_gap, rs.primal_dual_gap, ra.assigned == rs.assigned ? 1 : 0);
    CHECK(ra.assigned == rs.assigned);
    CHECK(worst_pot < 1e-3);
    CHECK(rel_err(ra.primal_dual_gap, rs.primal_dual_gap) < 1e-3);
}

/* ========================================================================== */
/* 6. Unbalanced relaxation sheds instead of forcing infeasible mass          */
/* ========================================================================== */
void test_unbalanced_shedding() {
    const u32 n = 8, m = 2;
    SinkhornProblem pb;
    pb.n_tasks = n;
    pb.m_slots = m;
    pb.cost.assign(n * m, 1.0f);
    pb.demand.assign(n, 1.0f);
    pb.supply.assign(m, 1.0f); /* only 2 units of capacity for 8 units of demand */
    pb.cfg.max_iters = 200;
    pb.cfg.tol = 1e-8;
    const SinkhornResult r = solve_unbalanced_sinkhorn(pb);
    CHECK(r.valid);
    CHECK(r.assigned_count <= m);
    CHECK(r.shed_count >= n - m);
    /* The relaxation is finite and the marginals over-shoot capacity instead
     * of diverging: P1_i / a stays bounded. */
    CHECK(std::isfinite(r.primal_dual_gap));
    std::printf("[unbalanced] assigned=%u shed=%u gap=%.3e\n", r.assigned_count, r.shed_count,
                r.primal_dual_gap);
}

} // namespace

int main() {
    test_determinism_and_gap();
    test_aci_heavy_tail();
    test_infinite_slots();
    test_overflow_free();
    test_avx2_parity();
    test_unbalanced_shedding();
    if (g_failures != 0) {
        std::printf("FAILED: %d check(s)\n", g_failures);
        return 1;
    }
    std::printf("PASS\n");
    return 0;
}
