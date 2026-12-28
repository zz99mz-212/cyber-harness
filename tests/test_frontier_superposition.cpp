/* Standalone tests for the classical amplitude-interference hypothesis
 * selection kernel (cyber/frontier_superposition.hpp).
 *
 * Build (private, never the shared build/):
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -fPIC -Iinclude src/cognitive/frontier_superposition.cpp \
 *       tests/test_frontier_superposition.cpp -o <scratch>/test_frontier_superposition
 *
 * Covers: K=1 reduction; phase-cancellation fixture with matched incoherent
 * control; zero phase + zero coupling behaviour; determinism and finite
 * guards; entropy/coherence invariants; scalar vs AVX2 parity; cut-wire.
 */

#include "cyber/frontier_superposition.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <limits>
#include <numbers>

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

Hypothesis make_h(uint64_t id, double amplitude, double phase, double energy = 0.0,
                  double groundedness = 1.0) {
    return Hypothesis{id, amplitude, phase, energy, groundedness};
}

bool near(double a, double b, double tol = 1.0e-12) {
    return std::fabs(a - b) <= tol;
}

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed != 0 ? seed : 0x9e3779b97f4a7c15ull) {}
    uint64_t next() noexcept {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
    double uniform(double lo, double hi) noexcept {
        const double u = static_cast<double>(next() >> 11) * 0x1p-53;
        return lo + u * (hi - lo);
    }
};

/* H0 has the larger amplitude, but H1 sits at anti-phase and the coupling
 * flips it for target 0 and aligns it for target 1. */
struct CancellationFixture {
    Hypothesis h[2];
    double coupling[4]; // row-major theta_jm
};

CancellationFixture cancellation_fixture() {
    CancellationFixture f{};
    f.h[0] = make_h(1, 1.0, 0.0);
    f.h[1] = make_h(2, 0.9, kPi);
    f.coupling[0] = 0.0; // theta_00
    f.coupling[1] = 0.0; // theta_01
    f.coupling[2] = 0.0; // theta_10
    f.coupling[3] = kPi; // theta_11
    return f;
}

/* ---------------------------------------------------------------------------
 * 1. K=1 reduces to the incoherent control.
 * ------------------------------------------------------------------------ */
void test_k1_matches_incoherent() {
    const Hypothesis h = make_h(11, 0.7, 1.3, 2.0, 0.5);
    const double coupling[1] = {0.4};
    SuperpositionConfig cfg;
    cfg.k = 1;

    SuperpositionResult coh{};
    CHECK(collapse_superposition(&h, 1, coupling, cfg, &coh) == 0);
    CHECK(coh.finite);
    CHECK(coh.selected_index == 0);
    CHECK(coh.effective_k == 1);
    CHECK(near(coh.collapse_mass[0], 1.0));
    CHECK(near(coh.raw_weights[0], 0.49, 1.0e-15));
    CHECK(near(coh.entropy, 0.0));
    CHECK(near(coh.phase_coherence, 1.0, 1.0e-9));

    cfg.use_interference = false;
    SuperpositionResult inc{};
    CHECK(collapse_superposition(&h, 1, coupling, cfg, &inc) == 0);
    CHECK(near(coh.raw_weights[0], inc.raw_weights[0], 1.0e-15));
    std::printf("k=1: coherent w=%.17g incoherent w=%.17g\n", coh.raw_weights[0],
                inc.raw_weights[0]);
}

/* ---------------------------------------------------------------------------
 * 2. Phase cancellation: naive amplitudes favour H0, interference picks H1.
 * ------------------------------------------------------------------------ */
void test_phase_cancellation() {
    const CancellationFixture f = cancellation_fixture();
    SuperpositionConfig cfg;
    cfg.k = 2;

    SuperpositionResult coh{};
    CHECK(collapse_superposition(f.h, 2, f.coupling, cfg, &coh) == 0);
    CHECK(coh.selected_index == 1);
    CHECK(near(coh.raw_weights[0], 0.01, 1.0e-12));
    CHECK(near(coh.raw_weights[1], 3.61, 1.0e-12));
    CHECK(coh.raw_weights[1] > coh.raw_weights[0]);

    /* Matched control: without interference the larger amplitude wins. */
    cfg.use_interference = false;
    SuperpositionResult inc{};
    CHECK(collapse_superposition(f.h, 2, f.coupling, cfg, &inc) == 0);
    CHECK(inc.selected_index == 0);
    CHECK(near(inc.raw_weights[0], 1.0, 1.0e-15));
    CHECK(near(inc.raw_weights[1], 0.81, 1.0e-15));

    std::printf("cancellation: coherent w={%.6f, %.6f} -> H%u; incoherent w={%.6f, %.6f} -> H%u\n",
                coh.raw_weights[0], coh.raw_weights[1], coh.selected_index,
                inc.raw_weights[0], inc.raw_weights[1], inc.selected_index);
}

/* ---------------------------------------------------------------------------
 * 3. Zero phase + zero coupling.
 *
 * With theta_jm == 0 and phi_j == 0 the coherent sum is target-independent:
 * w_m = (sum_j r_j)^2 for every m, so the coherent path is exactly uniform and
 * selects index 0 by tie-break.  The amplitude^2 ranking is recovered by the
 * incoherent control (w_m = r_m^2).  This is the honest behaviour of the
 * specified phasor formula, not a defect.
 * ------------------------------------------------------------------------ */
void test_zero_phase_zero_coupling() {
    Hypothesis h[3] = {make_h(1, 0.2, 0.0), make_h(2, 0.9, 0.0), make_h(3, 0.5, 0.0)};
    const double zero_coupling[9] = {};
    SuperpositionConfig cfg;
    cfg.k = 3;

    SuperpositionResult coh{};
    CHECK(collapse_superposition(h, 3, zero_coupling, cfg, &coh) == 0);
    for (uint32_t m = 0; m < 3; ++m) {
        CHECK(near(coh.raw_weights[m], 1.6 * 1.6, 1.0e-12));
        CHECK(near(coh.collapse_mass[m], 1.0 / 3.0, 1.0e-12));
    }
    CHECK(coh.selected_index == 0); // tie-break: lowest index

    cfg.use_interference = false;
    SuperpositionResult inc{};
    CHECK(collapse_superposition(h, 3, zero_coupling, cfg, &inc) == 0);
    CHECK(near(inc.raw_weights[0], 0.04, 1.0e-15));
    CHECK(near(inc.raw_weights[1], 0.81, 1.0e-15));
    CHECK(near(inc.raw_weights[2], 0.25, 1.0e-15));
    CHECK(inc.selected_index == 1); // amplitude^2 ranking: H1 > H2 > H0
    CHECK(inc.raw_weights[1] > inc.raw_weights[2]);
    CHECK(inc.raw_weights[2] > inc.raw_weights[0]);

    std::printf("zero-phase zero-coupling: coherent uniform masses, incoherent "
                "w={%.4f, %.4f, %.4f} -> H%u\n",
                inc.raw_weights[0], inc.raw_weights[1], inc.raw_weights[2],
                inc.selected_index);
}

/* ---------------------------------------------------------------------------
 * 4. Determinism and finite guards (fail closed).
 * ------------------------------------------------------------------------ */
void test_determinism_and_guards() {
    const CancellationFixture f = cancellation_fixture();
    SuperpositionConfig cfg;
    cfg.k = 2;

    SuperpositionResult a{};
    SuperpositionResult b{};
    CHECK(collapse_superposition(f.h, 2, f.coupling, cfg, &a) == 0);
    CHECK(collapse_superposition(f.h, 2, f.coupling, cfg, &b) == 0);
    CHECK(a.selected_index == b.selected_index);
    CHECK(a.effective_k == b.effective_k);
    CHECK(a.phase_coherence == b.phase_coherence);
    CHECK(a.entropy == b.entropy);
    for (uint32_t m = 0; m < 2; ++m) {
        CHECK(a.collapse_mass[m] == b.collapse_mass[m]);
        CHECK(a.raw_weights[m] == b.raw_weights[m]);
    }

    SuperpositionResult out{};
    Hypothesis bad = make_h(9, 1.0, 0.0);

    bad.amplitude = std::nan("");
    CHECK(collapse_superposition(&bad, 1, nullptr, cfg, &out) < 0);
    CHECK(!out.finite);

    bad.amplitude = -0.5;
    CHECK(collapse_superposition(&bad, 1, nullptr, cfg, &out) < 0);

    bad.amplitude = std::numeric_limits<double>::infinity();
    CHECK(collapse_superposition(&bad, 1, nullptr, cfg, &out) < 0);

    bad = make_h(9, 1.0, std::nan(""));
    CHECK(collapse_superposition(&bad, 1, nullptr, cfg, &out) < 0);

    bad = make_h(9, 1.0, 0.0);
    CHECK(collapse_superposition(&bad, 0, nullptr, cfg, &out) < 0);
    CHECK(collapse_superposition(&bad, kMaxSuperpositionK + 1, nullptr, cfg, &out) < 0);
    CHECK(collapse_superposition(nullptr, 1, nullptr, cfg, &out) < 0);
    CHECK(collapse_superposition(&bad, 1, nullptr, cfg, nullptr) < 0);

    const double nan_coupling[1] = {std::nan("")};
    CHECK(collapse_superposition(&bad, 1, nan_coupling, cfg, &out) < 0);

    cfg.coupling_mode = 7;
    CHECK(collapse_superposition(&bad, 1, nullptr, cfg, &out) < 0);

    std::printf("guards: NaN/Inf/negative amplitude, NaN phase/coupling, k=0/k=%u, "
                "null args, bad mode all rejected\n",
                static_cast<unsigned>(kMaxSuperpositionK + 1));
}

/* ---------------------------------------------------------------------------
 * 5. Entropy / coherence invariants.
 * ------------------------------------------------------------------------ */
void test_invariants() {
    const double zero_coupling[16] = {};

    /* Uniform amplitudes, aligned phases, no coupling: masses 1/k, S = ln k,
     * coherence = (sum a)^2 / sum a^2 = k for unit amplitudes. */
    Hypothesis uni[4] = {make_h(1, 1.0, 0.0), make_h(2, 1.0, 0.0), make_h(3, 1.0, 0.0),
                         make_h(4, 1.0, 0.0)};
    SuperpositionConfig cfg;
    cfg.k = 4;
    SuperpositionResult res{};
    CHECK(collapse_superposition(uni, 4, zero_coupling, cfg, &res) == 0);
    for (uint32_t m = 0; m < 4; ++m) CHECK(near(res.collapse_mass[m], 0.25));
    CHECK(near(res.entropy, std::log(4.0)));
    CHECK(near(res.phase_coherence, 4.0, 1.0e-9));
    CHECK(res.effective_k == 4);

    /* Two equal amplitudes in anti-phase: the phasor sum cancels. */
    Hypothesis anti[2] = {make_h(1, 1.0, 0.0), make_h(2, 1.0, kPi)};
    cfg.k = 2;
    SuperpositionResult cancel{};
    CHECK(collapse_superposition(anti, 2, zero_coupling, cfg, &cancel) == 0);
    CHECK(near(cancel.phase_coherence, 0.0, 1.0e-12));
    CHECK(near(cancel.raw_weights[0], 0.0, 1.0e-24));
    CHECK(near(cancel.raw_weights[1], 0.0, 1.0e-24));
    CHECK(near(cancel.entropy, 0.0));
    CHECK(cancel.effective_k == 0);

    /* Generic fixture: masses conserve total probability, entropy bounded. */
    const CancellationFixture f = cancellation_fixture();
    SuperpositionResult gen{};
    CHECK(collapse_superposition(f.h, 2, f.coupling, cfg, &gen) == 0);
    double mass_sum = 0.0;
    for (uint32_t m = 0; m < 2; ++m) mass_sum += gen.collapse_mass[m];
    CHECK(near(mass_sum, 1.0));
    CHECK(gen.entropy >= 0.0);
    CHECK(gen.entropy <= std::log(2.0) + 1.0e-12);
    CHECK(gen.phase_coherence >= 0.0);

    std::printf("invariants: uniform S=%.6f coherence=%.6f; anti-phase coherence=%.3e; "
                "generic mass sum=%.15f\n",
                res.entropy, res.phase_coherence, cancel.phase_coherence, mass_sum);
}

/* ---------------------------------------------------------------------------
 * 6. Scalar oracle vs AVX2 path parity.
 * ------------------------------------------------------------------------ */
void test_scalar_avx2_parity() {
    if (!superposition_avx2_available()) {
        std::printf("parity: SKIP (AVX2+FMA not available on this host)\n");
        return;
    }
    Rng rng(0x5EED1234ull);
    double max_weight_diff = 0.0;
    double max_mass_diff = 0.0;
    for (int trial = 0; trial < 24; ++trial) {
        const uint32_t k = 1u + static_cast<uint32_t>(trial) % kMaxSuperpositionK;
        Hypothesis h[kMaxSuperpositionK]{};
        for (uint32_t j = 0; j < k; ++j) {
            h[j] = make_h(rng.next(), rng.uniform(0.05, 1.5), rng.uniform(-kPi, kPi),
                          rng.uniform(-2.0, 2.0), rng.uniform(0.0, 1.0));
        }
        std::array<double, kMaxSuperpositionK * kMaxSuperpositionK> coupling{};
        for (uint32_t j = 0; j < k; ++j) {
            for (uint32_t m = 0; m < k; ++m) {
                coupling[static_cast<size_t>(j) * k + m] = rng.uniform(-kPi, kPi);
            }
        }
        SuperpositionConfig cfg;
        cfg.k = k;
        cfg.use_interference = (trial % 3) != 0;
        cfg.phase_gain = rng.uniform(0.5, 1.5);
        cfg.energy_tilt = rng.uniform(0.0, 0.2);
        cfg.decoherence = (trial % 4 == 0) ? 1.0 : ((trial % 5 == 0) ? 0.3 : 0.0);
        cfg.coupling_mode = static_cast<uint32_t>(trial % 2);

        SuperpositionResult avx{};
        SuperpositionResult sca{};
        CHECK(collapse_superposition(h, k, coupling.data(), cfg, &avx) == 0);
        CHECK(collapse_superposition_scalar(h, k, coupling.data(), cfg, &sca) == 0);
        CHECK(avx.selected_index == sca.selected_index);
        CHECK(avx.effective_k == sca.effective_k);
        max_mass_diff = std::max(max_mass_diff, std::fabs(avx.phase_coherence - sca.phase_coherence));
        max_mass_diff = std::max(max_mass_diff, std::fabs(avx.entropy - sca.entropy));
        for (uint32_t m = 0; m < k; ++m) {
            max_weight_diff =
                std::max(max_weight_diff, std::fabs(avx.raw_weights[m] - sca.raw_weights[m]));
            max_mass_diff =
                std::max(max_mass_diff, std::fabs(avx.collapse_mass[m] - sca.collapse_mass[m]));
            CHECK(near(avx.raw_weights[m], sca.raw_weights[m], 1.0e-12));
            CHECK(near(avx.collapse_mass[m], sca.collapse_mass[m], 1.0e-12));
        }
    }
    std::printf("parity: max |avx2 - scalar| weight=%.3e mass/diag=%.3e\n", max_weight_diff,
                max_mass_diff);
}

/* ---------------------------------------------------------------------------
 * 7. Cut-wire: flipping interference or zeroing phases changes the selection.
 * ------------------------------------------------------------------------ */
void test_cut_wire() {
    CancellationFixture f = cancellation_fixture();
    SuperpositionConfig cfg;
    cfg.k = 2;

    SuperpositionResult on{};
    CHECK(collapse_superposition(f.h, 2, f.coupling, cfg, &on) == 0);
    CHECK(on.selected_index == 1);

    cfg.use_interference = false; // cut wire 1
    SuperpositionResult off{};
    CHECK(collapse_superposition(f.h, 2, f.coupling, cfg, &off) == 0);
    CHECK(off.selected_index == 0);
    CHECK(off.selected_index != on.selected_index);

    cfg.use_interference = true;
    f.h[1].phase = 0.0; // cut wire 2: phases disabled
    SuperpositionResult flat{};
    CHECK(collapse_superposition(f.h, 2, f.coupling, cfg, &flat) == 0);
    CHECK(flat.selected_index == 0);
    CHECK(flat.selected_index != on.selected_index);

    std::printf("cut-wire: interference on -> H%u, off -> H%u, phases zeroed -> H%u\n",
                on.selected_index, off.selected_index, flat.selected_index);
}

} // namespace

int main() {
    test_k1_matches_incoherent();
    test_phase_cancellation();
    test_zero_phase_zero_coupling();
    test_determinism_and_guards();
    test_invariants();
    test_scalar_avx2_parity();
    test_cut_wire();

    if (g_failures == 0) {
        std::printf("frontier_superposition: ALL TESTS PASSED\n");
        return 0;
    }
    std::printf("frontier_superposition: %d FAILURE(S)\n", g_failures);
    return 1;
}
