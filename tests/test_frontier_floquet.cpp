/* Standalone tests for E01 Floquet DTC phase-locked scheduler.
 * Plan 31 §6 (E01), Appendix C.1, CW_31_21. Lane P31-L11.2.
 *
 * Build (private, never the shared build/):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude \
 *       tests/test_frontier_floquet.cpp src/cognitive/frontier_floquet.cpp \
 *       -o /tmp/opencode/p31l112_test && /tmp/opencode/p31l112_test
 *
 * Covers: AVX2 coupling == independent double scalar oracle; chi_k high when
 * locked and low under random phases; non-vacuity (randomizing phi_ij collapses
 * chi_k and the lock coherence); deterministic same-seed trajectory; k=2
 * period-2 structure; anti-phase/in-phase AST lock semantics; prethermal gate.
 */

#include "cyber/frontier_floquet.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <numbers>
#include <vector>

using namespace cyber::frontier;

static int g_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

namespace {

constexpr double kPi = std::numbers::pi;

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed != 0 ? seed : 0x9e3779b97f4a7c15ull) {}
    uint64_t next() noexcept {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
    float uniform(float lo, float hi) noexcept {
        const double u = static_cast<double>(next() >> 40) * (1.0 / 16777216.0);
        return static_cast<float>(static_cast<double>(lo) +
                                  u * (static_cast<double>(hi) - static_cast<double>(lo)));
    }
};

/* Wrap an angle difference into (-pi, pi]. */
double wrap_pi(double x) {
    x = std::fmod(x + kPi, 2.0 * kPi);
    if (x < 0.0) x += 2.0 * kPi;
    return x - kPi;
}

/* ---------------------------------------------------------------------------
 * 1. AVX2 coupling matvec == independent scalar double oracle.
 * ------------------------------------------------------------------------ */
void test_coupling_oracle() {
    for (uint32_t lanes : {7u, 24u, 32u}) {
        FloquetSwarmState st{};
        st.active_lanes = lanes;
        st.coupling_k = 1.2f;
        Rng rng(0xC0FFEEull + lanes);
        for (uint32_t i = 0; i < kMaxSwarmLanes; ++i) st.theta[i] = rng.uniform(0.0f, 6.2831853f);
        for (uint32_t i = 0; i < kMaxSwarmLanes; ++i) {
            for (uint32_t j = 0; j < kMaxSwarmLanes; ++j) {
                const size_t ij = static_cast<size_t>(i) * kMaxSwarmLanes + j;
                st.J_cos_phi[ij] = rng.uniform(-1.0f, 1.0f);
                st.J_sin_phi[ij] = rng.uniform(-1.0f, 1.0f);
            }
        }
        floquet_refresh_trig(st);
        alignas(32) std::array<float, kMaxSwarmLanes> f_avx{};
        alignas(32) std::array<float, kMaxSwarmLanes> f_sca{};
        floquet_coupling_avx2(st, f_avx.data());
        floquet_coupling_scalar(st, f_sca.data());
        double max_diff = 0.0;
        for (uint32_t i = 0; i < kMaxSwarmLanes; ++i) {
            max_diff = std::max(max_diff,
                                std::fabs(static_cast<double>(f_avx[i]) -
                                          static_cast<double>(f_sca[i])));
        }
        std::printf("coupling L=%u: max |avx2 - oracle| = %.3e\n", lanes, max_diff);
        CHECK(max_diff <= 1.0e-5);
    }
}

/* ---------------------------------------------------------------------------
 * 2/3. Subharmonic order parameter under locked vs randomized phi_ij.
 * ------------------------------------------------------------------------ */
struct SwarmResult {
    float chi_median{0.0f};
    float chi_p10{0.0f};
    float chi_p90{0.0f};
    float chi_geo{0.0f};
    float coherence_mean{0.0f};
    std::vector<float> chi_series;
};

SwarmResult run_swarm(uint64_t seed, bool randomize_phi, uint32_t k, uint32_t warmup,
                      uint32_t measure) {
    FloquetSwarmState st{};
    st.active_lanes = 24;
    st.subharmonic_k = k;
    st.window = 12;
    st.coupling_k = 1.2f;
    st.chi_melt = 0.05f;
    st.melt_limit = 8;
    Rng rng(seed);
    for (uint32_t i = 0; i < st.active_lanes; ++i) {
        st.theta[i] = rng.uniform(0.0f, 6.2831853f);
        st.detune[i] = 0.0f; /* DTC locks at the exact subharmonic drive. */
    }
    for (uint32_t i = 0; i < st.active_lanes; ++i) {
        for (uint32_t j = 0; j < st.active_lanes; ++j) {
            if (i == j) continue;
            const float phi = randomize_phi ? rng.uniform(0.0f, 6.2831853f) : 0.0f;
            floquet_set_pair(st, i, j, 1.0f, phi);
        }
    }
    for (uint32_t t = 0; t < warmup; ++t) step_floquet_swarm(st, true);

    SwarmResult out;
    out.chi_series.reserve(measure);
    double coh_sum = 0.0;
    for (uint32_t t = 0; t < measure; ++t) {
        step_floquet_swarm(st, true);
        out.chi_series.push_back(st.chi_k);
        double c = 0.0;
        double s = 0.0;
        for (uint32_t i = 0; i < st.active_lanes; ++i) {
            c += std::cos(static_cast<double>(st.theta[i]));
            s += std::sin(static_cast<double>(st.theta[i]));
        }
        coh_sum += std::hypot(c, s) / static_cast<double>(st.active_lanes);
    }
    std::vector<float> sorted = out.chi_series;
    std::sort(sorted.begin(), sorted.end());
    out.chi_median = sorted[sorted.size() / 2];
    out.chi_p10 = sorted[sorted.size() / 10];
    out.chi_p90 = sorted[sorted.size() * 9 / 10];
    double log_sum = 0.0;
    for (float v : out.chi_series) log_sum += std::log(std::max(static_cast<double>(v), 1.0e-30));
    out.chi_geo = static_cast<float>(std::exp(log_sum / static_cast<double>(out.chi_series.size())));
    out.coherence_mean = static_cast<float>(coh_sum / measure);
    return out;
}

void test_order_parameter_and_nonvacuity() {
    const SwarmResult locked = run_swarm(0x1234ull, false, 2, 160, 64);
    const SwarmResult randomized = run_swarm(0x1234ull, true, 2, 160, 64);

    std::printf("chi_k locked median = %.3e p10 = %.3e p90 = %.3e geo = %.3e (coherence %.3f)\n",
                locked.chi_median, locked.chi_p10, locked.chi_p90, locked.chi_geo,
                locked.coherence_mean);
    std::printf("chi_k random median = %.3e p10 = %.3e p90 = %.3e geo = %.3e (coherence %.3f)\n",
                randomized.chi_median, randomized.chi_p10, randomized.chi_p90,
                randomized.chi_geo, randomized.coherence_mean);

    /* Locked: phases collapse to one subharmonic clock -> |Z_1| cancels. */
    CHECK(locked.chi_median > 1.0e5f);
    CHECK(locked.coherence_mean > 0.90f);
    /* Random phi_ij: frustrated swarm, no kT lock.  Note the common drive
     * still makes the mean phasor k-periodic, so chi_k (a ratio) does not fall
     * to O(1); what must collapse is the lock itself (coherence) and the ratio
     * relative to the locked case.  The absolute O(1) null is the estimator
     * control in test_estimator_random_null(). */
    CHECK(randomized.chi_median < 1.0e3f);
    CHECK(randomized.coherence_mean < 0.60f);
    /* Non-vacuity: the null must collapse the order parameter by orders of
     * magnitude, not merely tie it. */
    CHECK(locked.chi_median > 100.0f * randomized.chi_median);
    CHECK(locked.coherence_mean > randomized.coherence_mean + 0.30f);
}

/* Estimator null: a genuinely random mean-phasor history must give chi_k = O(1).
 * This isolates the order parameter from the drive-induced periodicity. */
void test_estimator_random_null() {
    Rng rng(0xABCDEFull);
    std::vector<float> chis;
    chis.reserve(200);
    for (int trial = 0; trial < 200; ++trial) {
        FloquetSwarmState st{};
        st.active_lanes = 24;
        st.window = 12;
        st.subharmonic_k = 2;
        for (uint32_t r = 0; r < kMaxOrderWindow; ++r) {
            const float u = rng.uniform(0.0f, 6.2831853f);
            st.hist_cos[r] = std::cos(u);
            st.hist_sin[r] = std::sin(u);
        }
        st.hist_fill = kMaxOrderWindow;
        st.hist_pos = 0;
        for (uint32_t i = 0; i < st.active_lanes; ++i) st.theta[i] = rng.uniform(0.0f, 6.2831853f);
        floquet_refresh_trig(st);
        floquet_update_order(st);
        chis.push_back(st.chi_k);
    }
    std::sort(chis.begin(), chis.end());
    const float median = chis[chis.size() / 2];
    std::printf("chi_k random-phasor null median = %.3e\n", median);
    CHECK(median < 10.0f);
}

/* ---------------------------------------------------------------------------
 * 4. Same seed -> bit-identical trajectory.
 * ------------------------------------------------------------------------ */
FloquetSwarmState build_deterministic_swarm(uint64_t seed) {
    FloquetSwarmState st{};
    st.active_lanes = 24;
    st.subharmonic_k = 3;
    st.window = 12;
    st.coupling_k = 0.9f;
    Rng rng(seed);
    for (uint32_t i = 0; i < st.active_lanes; ++i) {
        st.theta[i] = rng.uniform(0.0f, 6.2831853f);
        st.detune[i] = rng.uniform(-0.02f, 0.02f);
    }
    for (uint32_t i = 0; i < st.active_lanes; ++i) {
        for (uint32_t j = 0; j < st.active_lanes; ++j) {
            if (i == j) continue;
            floquet_set_pair(st, i, j, rng.uniform(0.0f, 1.0f), rng.uniform(0.0f, 6.2831853f));
        }
    }
    return st;
}

void test_determinism() {
    FloquetSwarmState a = build_deterministic_swarm(0xDEADBEEFull);
    FloquetSwarmState b = build_deterministic_swarm(0xDEADBEEFull);
    for (uint32_t t = 0; t < 200; ++t) {
        step_floquet_swarm(a, true);
        step_floquet_swarm(b, true);
    }
    CHECK(std::memcmp(a.theta, b.theta, sizeof a.theta) == 0);
    CHECK(std::memcmp(a.sin_th, b.sin_th, sizeof a.sin_th) == 0);
    CHECK(std::memcmp(a.cos_th, b.cos_th, sizeof a.cos_th) == 0);
    CHECK(std::memcmp(&a.chi_k, &b.chi_k, sizeof a.chi_k) == 0);
    CHECK(std::memcmp(&a.chi_1, &b.chi_1, sizeof a.chi_1) == 0);
    CHECK(a.melt_ticks == b.melt_ticks);
}

/* ---------------------------------------------------------------------------
 * 5. k=2 -> period-2 structure.
 * ------------------------------------------------------------------------ */
void test_period2() {
    FloquetSwarmState st{};
    st.active_lanes = 1;
    st.subharmonic_k = 2;
    st.window = 12;
    st.theta[0] = 0.3f;

    const float th0 = st.theta[0];
    step_floquet_swarm(st, true);
    const float th1 = st.theta[0];
    step_floquet_swarm(st, true);
    const float th2 = st.theta[0];

    const double d1 = std::fabs(std::fabs(wrap_pi(static_cast<double>(th1) - static_cast<double>(th0))) -
                               kPi);
    const double d2 = std::fabs(wrap_pi(static_cast<double>(th2) - static_cast<double>(th0)));
    std::printf("k=2 period-2: |dtheta - pi| = %.3e, |theta(n+2)-theta(n)| = %.3e\n", d1, d2);
    CHECK(d1 < 1.0e-5);
    CHECK(d2 < 1.0e-5);

    for (uint32_t t = 0; t < 24; ++t) step_floquet_swarm(st, true);
    std::printf("k=2 chi_k = %.3e, chi_1 = %.3e\n", st.chi_k, st.chi_1);
    CHECK(st.chi_k > 1.0e4f);
    CHECK(st.chi_1 < 1.0e-5f);
}

/* ---------------------------------------------------------------------------
 * 6. AST lock semantics: anti-phase for conflicts, in-phase for PrefixCache.
 * ------------------------------------------------------------------------ */
void test_lock_semantics() {
    FloquetSwarmState st{};
    st.active_lanes = 4;

    floquet_configure_ast_pair(st, 0, 1, /*compatible=*/false, /*prefix=*/false, 2.0f);
    CHECK(st.J_cos_phi[0 * kMaxSwarmLanes + 1] < -1.9f);
    CHECK(st.J_cos_phi[1 * kMaxSwarmLanes + 0] < -1.9f);
    CHECK(std::fabs(st.J_sin_phi[0 * kMaxSwarmLanes + 1]) < 1.0e-5f);

    floquet_configure_ast_pair(st, 2, 3, /*compatible=*/false, /*prefix=*/true, 2.0f);
    CHECK(st.J_cos_phi[2 * kMaxSwarmLanes + 3] > 1.9f);
    CHECK(st.J_cos_phi[3 * kMaxSwarmLanes + 2] > 1.9f);
    CHECK(std::fabs(st.J_sin_phi[2 * kMaxSwarmLanes + 3]) < 1.0e-5f);

    /* Out-of-range writes are ignored (no OOB). */
    floquet_set_pair(st, kMaxSwarmLanes, 0, 1.0f, 0.0f);
    floquet_set_pair(st, 0, kMaxSwarmLanes, 1.0f, 0.0f);
}

/* ---------------------------------------------------------------------------
 * 7. Melt detector and Magnus prethermal gate.
 * ------------------------------------------------------------------------ */
void test_melt_and_prethermal() {
    FloquetSwarmState st{};
    st.active_lanes = 8;
    st.window = 4;
    st.chi_melt = 0.05f;
    st.melt_limit = 3;
    st.chi_k = 1.0f;
    CHECK(!floquet_melt_update(st)); // window not filled yet
    st.hist_fill = 4;
    st.chi_k = 0.01f;
    CHECK(!floquet_melt_update(st));
    CHECK(!floquet_melt_update(st));
    CHECK(floquet_melt_update(st));
    CHECK(st.locked[0] == 0);
    st.chi_k = 1.0f;
    CHECK(!floquet_melt_update(st));
    CHECK(st.locked[0] == 1);

    /* Prethermal: omega = pi at k=2. With weak coupling pi > 2*||J||_inf. */
    FloquetSwarmState weak{};
    weak.active_lanes = 24;
    weak.subharmonic_k = 2;
    for (uint32_t i = 0; i < weak.active_lanes; ++i)
        for (uint32_t j = 0; j < weak.active_lanes; ++j)
            if (i != j) floquet_set_pair(weak, i, j, 0.01f, 0.0f);
    CHECK(floquet_prethermal_plateau(weak));
    std::printf("prethermal weak: omega=%.4f ||J||=%.4f plateau=%d\n",
                static_cast<double>(floquet_drive_frequency(weak)),
                static_cast<double>(floquet_coupling_norm(weak)),
                static_cast<int>(floquet_prethermal_plateau(weak)));

    FloquetSwarmState strong{};
    strong.active_lanes = 24;
    strong.subharmonic_k = 2;
    for (uint32_t i = 0; i < strong.active_lanes; ++i)
        for (uint32_t j = 0; j < strong.active_lanes; ++j)
            if (i != j) floquet_set_pair(strong, i, j, 1.0f, 0.0f);
    CHECK(!floquet_prethermal_plateau(strong));
    std::printf("prethermal strong: omega=%.4f ||J||=%.4f plateau=%d\n",
                static_cast<double>(floquet_drive_frequency(strong)),
                static_cast<double>(floquet_coupling_norm(strong)),
                static_cast<int>(floquet_prethermal_plateau(strong)));
}

} // namespace

int main() {
    test_coupling_oracle();
    test_order_parameter_and_nonvacuity();
    test_estimator_random_null();
    test_determinism();
    test_period2();
    test_lock_semantics();
    test_melt_and_prethermal();

    if (g_failures == 0) {
        std::printf("frontier_floquet: ALL TESTS PASSED\n");
        return 0;
    }
    std::printf("frontier_floquet: %d FAILURE(S)\n", g_failures);
    return 1;
}
