/* Standalone tests for Plan 31 L12.3 (E09, CW_31_29):
 *   - Cl(3,0)^64 non-commutative associative Clifford binding,
 *   - Clifford reverse / exact algebraic unbinding / versor sandwich,
 *   - 12-D port-Hamiltonian Yoshida-4 symplectic step vs the Euler control,
 *   - AVX2 twin vs scalar twin (bit-identical) and the double Cayley reference.
 *
 * Build (private, never in the shared build/):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_frontier_clifford_hdc.cpp \
 *       src/cognitive/frontier_clifford_hdc.cpp -o /tmp/opencode/p31l123_test \
 *       && /tmp/opencode/p31l123_test
 */

#include "cyber/frontier_clifford_hdc.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

/* Deterministic SplitMix64 + Box-Muller, so every run is reproducible. */
struct Rng {
    uint64_t state;

    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
    }
    double gauss() noexcept {
        double u1 = uniform();
        if (u1 < 1e-12) u1 = 1e-12;
        const double u2 = uniform();
        return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2);
    }
};

using cyber::frontier::Blade;
using cyber::frontier::CliffordHV512;
using cyber::frontier::EnergyDrift;
using cyber::frontier::StateManifold12D;
using cyber::frontier::clifford_bind;
using cyber::frontier::clifford_grade_project;
using cyber::frontier::clifford_mul;
using cyber::frontier::clifford_mul_avx2;
using cyber::frontier::clifford_mul_reference;
using cyber::frontier::clifford_mul_scalar;
using cyber::frontier::clifford_norm;
using cyber::frontier::clifford_reverse;
using cyber::frontier::clifford_rotor;
using cyber::frontier::clifford_sandwich;
using cyber::frontier::clifford_unbind;
using cyber::frontier::hamiltonian_energy_12d;
using cyber::frontier::kManifoldAxes;
using cyber::frontier::step_euler_12d;
using cyber::frontier::step_yoshida4_12d;

CliffordHV512 random_hv(Rng& rng, double scale) {
    CliffordHV512 h;
    for (uint32_t blade = 0; blade < CliffordHV512::kBlades; ++blade) {
        float* dst = h.blade(blade);
        for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
            dst[block] = static_cast<float>(scale * rng.gauss());
        }
    }
    return h;
}

/* Random pure grade-1 vector (e1, e2, e3 only). */
CliffordHV512 random_vector(Rng& rng, double scale) {
    CliffordHV512 v;
    for (uint32_t blade = 1; blade <= 3; ++blade) {
        float* dst = v.blade(blade);
        for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
            dst[block] = static_cast<float>(scale * rng.gauss());
        }
    }
    return v;
}

CliffordHV512 subtract(const CliffordHV512& A, const CliffordHV512& B) {
    CliffordHV512 D;
    for (uint32_t blade = 0; blade < CliffordHV512::kBlades; ++blade) {
        const float* a = A.blade(blade);
        const float* b = B.blade(blade);
        float* d = D.blade(blade);
        for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
            d[block] = a[block] - b[block];
        }
    }
    return D;
}

double distance(const CliffordHV512& A, const CliffordHV512& B) {
    return clifford_norm(subtract(A, B));
}

double max_abs_diff(const CliffordHV512& A, const CliffordHV512& B) {
    double worst = 0.0;
    for (uint32_t blade = 0; blade < CliffordHV512::kBlades; ++blade) {
        const float* a = A.blade(blade);
        const float* b = B.blade(blade);
        for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
            const double d =
                std::fabs(static_cast<double>(a[block]) - static_cast<double>(b[block]));
            if (d > worst) worst = d;
        }
    }
    return worst;
}

CliffordHV512 basis_blade(Blade blade) {
    CliffordHV512 h;
    h.blade(static_cast<uint32_t>(blade))[0] = 1.0f;
    return h;
}

/* (AB + BA) / 2 - the product with the commutator (for vectors, the wedge
 * term) removed. Exactly commutative because float addition is. */
CliffordHV512 symmetric_product(const CliffordHV512& A, const CliffordHV512& B) {
    CliffordHV512 ab;
    CliffordHV512 ba;
    clifford_mul_reference(A, B, ab);
    clifford_mul_reference(B, A, ba);
    CliffordHV512 out;
    for (uint32_t blade = 0; blade < CliffordHV512::kBlades; ++blade) {
        for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
            out.blade(blade)[block] =
                0.5f * (ab.blade(blade)[block] + ba.blade(blade)[block]);
        }
    }
    return out;
}

/* ====================================================================== */

void test_basis_relations() {
    const CliffordHV512 e1 = basis_blade(Blade::E1);
    const CliffordHV512 e2 = basis_blade(Blade::E2);
    const CliffordHV512 e12 = basis_blade(Blade::E12);
    const CliffordHV512 e23 = basis_blade(Blade::E23);
    const CliffordHV512 e31 = basis_blade(Blade::E31);

    CliffordHV512 p;
    CliffordHV512 neg_e12 = e12;
    neg_e12.e12[0] = -1.0f;
    CliffordHV512 neg_e31 = e31;
    neg_e31.e31[0] = -1.0f;

    clifford_mul_reference(e1, e2, p);
    check(max_abs_diff(p, e12) == 0.0, "e1 e2 == e12");
    clifford_mul_reference(e2, e1, p);
    check(max_abs_diff(p, neg_e12) == 0.0,
          "e2 e1 == -e12 (the product is non-commutative)");

    clifford_mul_reference(e1, e1, p);
    check(p.s[0] == 1.0f && clifford_norm(p) == 1.0, "e1 e1 == +1");

    clifford_mul_reference(e12, e23, p);
    check(max_abs_diff(p, neg_e31) == 0.0, "e12 e23 == -e31");
    clifford_mul_reference(e31, e23, p);
    check(p.e12[0] == 1.0f, "e31 e23 == +e12");

    /* Blade square signs: grade k blade squares to (-1)^{k(k-1)/2}. */
    clifford_mul_reference(e12, e12, p);
    check(p.s[0] == -1.0f, "e12 e12 == -1");
    clifford_mul_reference(e31, e31, p);
    check(p.s[0] == -1.0f, "e31 e31 == -1");
}

void test_reverse_involution() {
    Rng rng{0x5EED0001};
    const CliffordHV512 A = random_hv(rng, 0.5);
    const CliffordHV512 twice = clifford_reverse(clifford_reverse(A));
    check(max_abs_diff(twice, A) == 0.0, "reverse(reverse(A)) == A exactly");
    check(distance(clifford_reverse(A), A) > 0.0, "reverse is not the identity (non-vacuity)");
}

void test_associativity() {
    Rng rng{0x5EED0002};
    /* Small scale keeps the triple product around unit magnitude so an
     * absolute 1e-6 tolerance is meaningful. */
    const CliffordHV512 A = random_hv(rng, 0.05);
    const CliffordHV512 B = random_hv(rng, 0.05);
    const CliffordHV512 C = random_hv(rng, 0.05);

    CliffordHV512 ab;
    CliffordHV512 bc;
    CliffordHV512 left;
    CliffordHV512 right;
    clifford_mul_reference(A, B, ab);
    clifford_mul_reference(ab, C, left);
    clifford_mul_reference(B, C, bc);
    clifford_mul_reference(A, bc, right);

    const double diff = max_abs_diff(left, right);
    std::printf("associativity max|(AB)C - A(BC)| = %.3e\n", diff);
    check(diff < 1e-6, "(AB)C == A(BC) within 1e-6");
    check(clifford_norm(left) > 0.0, "associativity operand is non-zero (non-vacuity)");
}

void test_non_commutativity() {
    Rng rng{0x5EED0003};
    const CliffordHV512 u = random_vector(rng, 0.5);
    const CliffordHV512 v = random_vector(rng, 0.5);
    CliffordHV512 uv;
    CliffordHV512 vu;
    clifford_mul_reference(u, v, uv);
    clifford_mul_reference(v, u, vu);

    const double commutator = distance(uv, vu);
    const double wedge = clifford_norm(clifford_grade_project(uv, 2));
    std::printf("non-commutativity ||uv-vu|| = %.6f, 2||u^v|| = %.6f\n", commutator, 2.0 * wedge);
    check(wedge > 1e-3, "u ^ v is non-zero (non-vacuity)");
    check(commutator > 1e-3, "uv != vu when the wedge term is non-zero");
    check(std::fabs(commutator - 2.0 * wedge) < 1e-5, "||uv - vu|| == 2||u ^ v||");
}

void test_versor_round_trip() {
    Rng rng{0x5EED0004};
    const CliffordHV512 R = clifford_rotor(0.7, Blade::E12);
    const CliffordHV512 X = random_hv(rng, 0.1);

    /* R reverse(R) == 1: the rotor is a unit versor. */
    CliffordHV512 unit;
    clifford_mul_reference(R, clifford_reverse(R), unit);
    CliffordHV512 one;
    for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) one.s[block] = 1.0f;
    check(max_abs_diff(unit, one) < 1e-6, "R reverse(R) == 1");

    const CliffordHV512 bound = clifford_bind(R, X);
    const CliffordHV512 recovered = clifford_unbind(R, bound);
    const double diff = max_abs_diff(recovered, X);
    std::printf("versor round trip max|reverse(R)(RX) - X| = %.3e\n", diff);
    check(diff < 1e-6, "reverse(R)*(R*X) == X within 1e-6");
    check(distance(bound, X) > 1e-3, "binding actually changes X (non-vacuity)");
}

void test_versor_sandwich() {
    Rng rng{0x5EED0005};
    const CliffordHV512 R = clifford_rotor(1.1, Blade::E23);
    const CliffordHV512 X = random_hv(rng, 0.2);
    const CliffordHV512 Xp = clifford_sandwich(R, X);

    bool grades_ok = true;
    for (uint32_t grade = 0; grade <= 3; ++grade) {
        const double before = clifford_norm(clifford_grade_project(X, grade));
        const double after = clifford_norm(clifford_grade_project(Xp, grade));
        const double tol = 1e-6 * (before > 1.0 ? before : 1.0);
        if (std::fabs(after - before) > tol) grades_ok = false;
    }
    check(grades_ok, "versor sandwich preserves every grade's norm");

    const double before = clifford_norm(X);
    const double after = clifford_norm(Xp);
    check(std::fabs(after - before) < 1e-6 * (before > 1.0 ? before : 1.0),
          "versor sandwich preserves the total norm");
    check(max_abs_diff(Xp, X) > 1e-3, "versor sandwich actually rotates X (non-vacuity)");
}

/* Directed order discrimination: f(a,b) vs f(b,a). With the full geometric
 * product the two orders are separated; symmetrizing (dropping the wedge term)
 * makes the candidates identical and the 2AFC collapses to chance. */
void test_directed_order_non_vacuity() {
    Rng rng{0x5EED0006};
    constexpr int kTrials = 64;
    constexpr double kNoise = 0.01;

    int correct_full = 0;
    int correct_symmetric = 0;
    double min_separation_full = 1e9;
    double max_separation_symmetric = 0.0;

    for (int trial = 0; trial < kTrials; ++trial) {
        const CliffordHV512 a = random_vector(rng, 0.5);
        const CliffordHV512 b = random_vector(rng, 0.5);
        const bool label_ab = (trial % 2 == 0); // balanced ground truth

        CliffordHV512 probe;
        clifford_mul_reference(label_ab ? a : b, label_ab ? b : a, probe);
        for (uint32_t blade = 0; blade < CliffordHV512::kBlades; ++blade) {
            for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
                probe.blade(blade)[block] += static_cast<float>(kNoise * rng.gauss());
            }
        }

        CliffordHV512 cand_ab;
        CliffordHV512 cand_ba;
        clifford_mul_reference(a, b, cand_ab);
        clifford_mul_reference(b, a, cand_ba);
        const double sep_full = distance(cand_ab, cand_ba);
        if (sep_full < min_separation_full) min_separation_full = sep_full;
        const bool guess_ab_full = distance(probe, cand_ab) <= distance(probe, cand_ba);
        if (guess_ab_full == label_ab) ++correct_full;

        const CliffordHV512 sym_ab = symmetric_product(a, b);
        const CliffordHV512 sym_ba = symmetric_product(b, a);
        const double sep_sym = distance(sym_ab, sym_ba);
        if (sep_sym > max_separation_symmetric) max_separation_symmetric = sep_sym;
        const bool guess_ab_sym = distance(probe, sym_ab) <= distance(probe, sym_ba);
        if (guess_ab_sym == label_ab) ++correct_symmetric;
    }

    const double accuracy_full = static_cast<double>(correct_full) / kTrials;
    const double accuracy_symmetric = static_cast<double>(correct_symmetric) / kTrials;
    std::printf("directed 2AFC: full = %.3f, wedge-dropped = %.3f, "
                "min separation = %.3e, symmetric separation = %.3e\n",
                accuracy_full, accuracy_symmetric, min_separation_full,
                max_separation_symmetric);

    check(min_separation_full > 1e-3, "full product separates the two orders");
    check(max_separation_symmetric < 1e-7, "dropping the wedge term makes the orders identical");
    check(accuracy_full > 0.95, "full product discriminates directed order");
    check(std::fabs(accuracy_symmetric - 0.5) < 0.05,
          "wedge-dropped product collapses to chance (~50%)");
}

void test_yoshida_energy() {
    std::array<double, kManifoldAxes> omega_sq{};
    for (uint32_t i = 0; i < kManifoldAxes; ++i) {
        omega_sq[i] = 1.0 + 0.2 * static_cast<double>(i);
    }

    StateManifold12D start;
    for (uint32_t i = 0; i < kManifoldAxes; ++i) {
        start.q[i] = 0.5 + 0.1 * static_cast<double>(i);
        start.p[i] = 0.2 * static_cast<double>(static_cast<int>(i % 3) - 1);
    }

    const double initial = hamiltonian_energy_12d(start, omega_sq);
    StateManifold12D yoshida = start;
    StateManifold12D euler = start;
    EnergyDrift yoshida_drift;
    yoshida_drift.initial = initial;
    EnergyDrift euler_drift;
    euler_drift.initial = initial;

    constexpr int kSteps = 10000;
    constexpr double kDt = 0.01;
    for (int step = 0; step < kSteps; ++step) {
        step_yoshida4_12d(yoshida, omega_sq, kDt);
        yoshida_drift.observe(hamiltonian_energy_12d(yoshida, omega_sq));
    }
    for (int step = 0; step < kSteps; ++step) {
        step_euler_12d(euler, omega_sq, kDt);
        euler_drift.observe(hamiltonian_energy_12d(euler, omega_sq));
    }

    std::printf("energy drift over %d steps: Yoshida-4 max rel = %.3e, Euler max rel = %.3e\n",
                kSteps, yoshida_drift.max_rel, euler_drift.max_rel);
    check(yoshida_drift.samples == static_cast<uint64_t>(kSteps), "Yoshida drift sampled every step");
    check(yoshida_drift.max_rel < 1e-6, "Yoshida-4 energy drift is bounded (< 1e-6 relative)");
    check(euler_drift.max_rel > 0.5, "Euler control drifts substantially (non-vacuity)");
    check(euler_drift.max_rel > 1000.0 * yoshida_drift.max_rel,
          "Yoshida drift is far below the Euler control");
}

void test_avx2_scalar_parity() {
    Rng rng{0x5EED0007};
    bool bit_identical = true;
    double worst_reference = 0.0;
    for (int trial = 0; trial < 8; ++trial) {
        const CliffordHV512 A = random_hv(rng, 0.5);
        const CliffordHV512 B = random_hv(rng, 0.5);
        CliffordHV512 C_scalar;
        CliffordHV512 C_avx2;
        CliffordHV512 C_reference;
        clifford_mul_scalar(A, B, C_scalar);
        clifford_mul_avx2(A, B, C_avx2);
        clifford_mul_reference(A, B, C_reference);
        if (std::memcmp(&C_scalar, &C_avx2, sizeof(CliffordHV512)) != 0) bit_identical = false;
        const double ref_diff = max_abs_diff(C_reference, C_scalar);
        if (ref_diff > worst_reference) worst_reference = ref_diff;
    }
    std::printf("AVX2 vs scalar: bit-identical = %s; double reference max diff = %.3e\n",
                bit_identical ? "yes" : "no", worst_reference);
    check(bit_identical, "AVX2 twin is bit-identical to the scalar twin");
    check(worst_reference < 1e-5, "double Cayley reference agrees with the float twin");

    /* The production dispatcher must agree with the AVX2 twin on this host. */
    Rng rng2{0x5EED0008};
    const CliffordHV512 A = random_hv(rng2, 0.5);
    const CliffordHV512 B = random_hv(rng2, 0.5);
    CliffordHV512 C_dispatch;
    CliffordHV512 C_avx2;
    clifford_mul(A, B, C_dispatch);
    clifford_mul_avx2(A, B, C_avx2);
    check(std::memcmp(&C_dispatch, &C_avx2, sizeof(CliffordHV512)) == 0,
          "production dispatch matches the AVX2 twin on this host");
}

double vec_l2_norm(const std::vector<float>& v) {
    double s = 0.0;
    for (float x : v) s += static_cast<double>(x) * static_cast<double>(x);
    return std::sqrt(s);
}

double vec_l2_dist(const std::vector<float>& a, const std::vector<float>& b) {
    double s = 0.0;
    const size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; ++i) {
        const double d = static_cast<double>(a[i]) - static_cast<double>(b[i]);
        s += d * d;
    }
    return std::sqrt(s);
}

void test_bind_relation_rotor_path() {
    using cyber::frontier::bind_relation_rotor_path;
    using cyber::frontier::kCliffordDimension;

    const std::vector<float> zero_sig = bind_relation_rotor_path({}, {});
    check(zero_sig.size() == kCliffordDimension && vec_l2_norm(zero_sig) == 0.0,
          "empty rotor path returns 512 zeros");

    /* Sparse/disjoint 1-hot vectors (dim 8) must still preserve non-commutative order. */
    std::vector<float> a(8, 0.0f), b(8, 0.0f), c(8, 0.0f);
    a[0] = 1.0f;
    b[3] = 1.0f;
    c[6] = 1.0f;

    const std::vector<float> abc = bind_relation_rotor_path({a, b, c}, {0.6, 1.1});
    const std::vector<float> acb = bind_relation_rotor_path({a, c, b}, {0.6, 1.1});
    const std::vector<float> abc_zero_phi = bind_relation_rotor_path({a, b, c}, {0.0, 0.0});
    const std::vector<float> abc_swap_phi = bind_relation_rotor_path({a, b, c}, {1.1, 0.6});

    check(abc.size() == kCliffordDimension, "rotor path signature size == 512");
    check(std::fabs(vec_l2_norm(abc) - 1.0) < 1e-5, "rotor path signature is unit-L2 normalized");
    check(vec_l2_dist(abc, acb) > 0.1,
          "non-commutative rotor path distinguishes A->B->C from A->C->B");
    check(vec_l2_dist(abc, abc_zero_phi) > 0.05,
          "edge phases measurably move rotor path signature vs zero-phase control");
    check(vec_l2_dist(abc, abc_swap_phi) > 0.05,
          "swapping edge phases across non-commuting rotor planes moves signature");

    /* Determinism check. */
    const std::vector<float> abc2 = bind_relation_rotor_path({a, b, c}, {0.6, 1.1});
    check(vec_l2_dist(abc, abc2) == 0.0, "rotor path signature is deterministic");

    /* Commutative bag-of-nodes control is invariant under permutation. */
    std::vector<float> bag_abc(8, 0.0f), bag_acb(8, 0.0f);
    for (size_t i = 0; i < 8; ++i) {
        bag_abc[i] = a[i] + b[i] + c[i];
        bag_acb[i] = a[i] + c[i] + b[i];
    }
    check(vec_l2_dist(bag_abc, bag_acb) == 0.0,
          "commutative bag-of-nodes control collapses hop order");

    /* Exact 512-dim multivector input path. */
    std::vector<float> v512_a(kCliffordDimension, 0.0f);
    std::vector<float> v512_b(kCliffordDimension, 0.0f);
    v512_a[64] = 1.0f;   /* E1 block 0 */
    v512_b[128] = 1.0f;  /* E2 block 0 */
    const std::vector<float> ab512 = bind_relation_rotor_path({v512_a, v512_b}, {0.4});
    const std::vector<float> ba512 = bind_relation_rotor_path({v512_b, v512_a}, {0.4});
    check(std::fabs(vec_l2_norm(ab512) - 1.0) < 1e-5, "512-dim rotor path is unit normalized");
    check(vec_l2_dist(ab512, ba512) > 0.1, "512-dim rotor path distinguishes A->B from B->A");

    std::printf("rotor path: d(ABC,ACB)=%.4f d(phi,0)=%.4f d(swap)=%.4f d512(AB,BA)=%.4f\n",
                vec_l2_dist(abc, acb), vec_l2_dist(abc, abc_zero_phi),
                vec_l2_dist(abc, abc_swap_phi), vec_l2_dist(ab512, ba512));
}

} // namespace

int main() {
    test_basis_relations();
    test_reverse_involution();
    test_associativity();
    test_non_commutativity();
    test_versor_round_trip();
    test_versor_sandwich();
    test_directed_order_non_vacuity();
    test_yoshida_energy();
    test_avx2_scalar_parity();
    test_bind_relation_rotor_path();

    std::printf("=== test_frontier_clifford_hdc summary: %d passed, %d failed ===\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
