/*
 * Plan 31 L12.3 (E09, CW_31_29): Cl(3,0)^64 non-commutative Clifford binding
 * and the 12-D Yoshida-4 symplectic step.
 *
 * Classical CPU algebra only: the (3,0) signature is algebraic, not physical
 * spacetime (plans/recon/DIMENSIONALITY.md), and no quantum speedup is
 * claimed. The AVX2 twin is a straight-line 64-vector FMA kernel over the
 * grade-major SoA; the scalar twin keeps the same accumulation order so the
 * two are bit-identical.
 */

/* Plan 30 L7.5a ISA discipline: parse the standard library with the AVX
 * baseline off so its `always_inline` members stay legal callees for the
 * baseline-target scalar functions. Project headers and <immintrin.h> follow
 * the pop so AVX2-target definitions still see the command-line ISA. */
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__) && !defined(__clang__)
#pragma GCC push_options
#pragma GCC target("no-avx,no-avx2,no-fma")
#endif
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {
/* ODR-use the libstdc++ always_inline members instantiated under -mavx2 while
 * the AVX baseline is off, so their single instantiation keeps baseline
 * options. */
[[maybe_unused]] void ymm_audit_baseline_instantiations(
    std::array<double, 12>& manifold, std::array<float, 512>& hv) noexcept {
    (void)manifold.data();
    (void)hv.data();
}
} // namespace
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__) && !defined(__clang__)
#pragma GCC pop_options
#endif

#include "cyber/frontier_clifford_hdc.hpp"

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

/* Per-function ISA dispatch: the AVX2 kernel carries its own target attribute
 * so this TU stays baseline-safe if the global -mavx2 flag is ever removed. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_FCH_AVX2 __attribute__((target("avx2,fma")))
#if defined(__GNUC__) && !defined(__clang__)
#define CYBER_FCH_BASE __attribute__((target("no-avx,no-avx2,no-fma")))
#else
#define CYBER_FCH_BASE
#endif
#else
#define CYBER_FCH_AVX2
#define CYBER_FCH_BASE
#endif

namespace cyber::frontier {

namespace {

/* Basis blades as signed canonical bitmasks. Bit i is e_{i+1}. The slot order
 * is the grade-major SoA order; e31 = e3 e1 = -e13, hence the -1 at slot 6. */
constexpr uint8_t kBladeMask[8] = {0u, 1u, 2u, 4u, 3u, 6u, 5u, 7u};
constexpr int8_t kBladeSign[8] = {1, 1, 1, 1, 1, 1, -1, 1};

/* Sign of reducing the concatenated basis sequence to canonical form:
 * adjacent equal factors cancel with e_i e_i = +1 (no sign change), adjacent
 * inversions swap with a sign change. The reduction is confluent, so the
 * order of the rewrites does not matter. */
constexpr int8_t canonical_sign(uint8_t m1, uint8_t m2) {
    int seq[6] = {0, 0, 0, 0, 0, 0};
    int n = 0;
    for (int i = 0; i < 3; ++i) {
        if (((m1 >> i) & 1u) != 0u) seq[n++] = i;
    }
    for (int i = 0; i < 3; ++i) {
        if (((m2 >> i) & 1u) != 0u) seq[n++] = i;
    }
    int sign = 1;
    bool changed = true;
    while (changed) {
        changed = false;
        for (int i = 0; i + 1 < n; ++i) {
            if (seq[i] == seq[i + 1]) {
                for (int t = i; t + 2 < n; ++t) seq[t] = seq[t + 2];
                n -= 2;
                changed = true;
                break;
            }
            if (seq[i] > seq[i + 1]) {
                const int tmp = seq[i];
                seq[i] = seq[i + 1];
                seq[i + 1] = tmp;
                sign = -sign;
                changed = true;
                break;
            }
        }
    }
    return static_cast<int8_t>(sign);
}

struct CayleyTable {
    uint8_t out[8][8];
    int8_t sign[8][8];
};

constexpr CayleyTable build_cayley() {
    CayleyTable t{};
    for (int i = 0; i < 8; ++i) {
        for (int j = 0; j < 8; ++j) {
            const uint8_t mask = static_cast<uint8_t>(kBladeMask[i] ^ kBladeMask[j]);
            int idx = 0;
            while (kBladeMask[idx] != mask) ++idx;
            const int product_sign = canonical_sign(kBladeMask[i], kBladeMask[j]);
            const int total = static_cast<int>(kBladeSign[i]) * static_cast<int>(kBladeSign[j]) *
                              product_sign * static_cast<int>(kBladeSign[idx]);
            t.out[i][j] = static_cast<uint8_t>(idx);
            t.sign[i][j] = static_cast<int8_t>(total);
        }
    }
    return t;
}

constexpr CayleyTable kCayley = build_cayley();

/* Spot-check the table against the algebra's defining relations. */
static_assert(kCayley.out[1][2] == 4 && kCayley.sign[1][2] == 1, "e1 e2 = e12");
static_assert(kCayley.out[2][1] == 4 && kCayley.sign[2][1] == -1, "e2 e1 = -e12");
static_assert(kCayley.out[1][1] == 0 && kCayley.sign[1][1] == 1, "e1 e1 = +1");
static_assert(kCayley.out[4][5] == 6 && kCayley.sign[4][5] == -1, "e12 e23 = -e31");
static_assert(kCayley.out[6][5] == 4 && kCayley.sign[6][5] == 1, "e31 e23 = e12");

CYBER_FCH_BASE void mul_scalar_impl(const CliffordHV512& A, const CliffordHV512& B,
                     CliffordHV512& C) noexcept {
    const float* a[8];
    const float* b[8];
    float* c[8];
    for (uint32_t i = 0; i < 8; ++i) {
        a[i] = A.blade(i);
        b[i] = B.blade(i);
        c[i] = C.blade(i);
    }
    for (uint32_t k = 0; k < 8; ++k) {
        for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) c[k][blk] = 0.0f;
    }
    for (uint32_t k = 0; k < 8; ++k) {
        for (uint32_t i = 0; i < 8; ++i) {
            for (uint32_t j = 0; j < 8; ++j) {
                if (kCayley.out[i][j] != k) continue;
                if (kCayley.sign[i][j] > 0) {
                    for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) {
                        c[k][blk] = std::fma(a[i][blk], b[j][blk], c[k][blk]);
                    }
                } else {
                    for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) {
                        c[k][blk] = std::fma(-a[i][blk], b[j][blk], c[k][blk]);
                    }
                }
            }
        }
    }
}

CYBER_FCH_BASE void mul_reference_impl(const CliffordHV512& A, const CliffordHV512& B,
                        CliffordHV512& C) noexcept {
    const float* a[8];
    const float* b[8];
    float* c[8];
    for (uint32_t i = 0; i < 8; ++i) {
        a[i] = A.blade(i);
        b[i] = B.blade(i);
        c[i] = C.blade(i);
    }
    double acc[8][CliffordHV512::kBlocks] = {};
    for (uint32_t k = 0; k < 8; ++k) {
        for (uint32_t i = 0; i < 8; ++i) {
            for (uint32_t j = 0; j < 8; ++j) {
                if (kCayley.out[i][j] != k) continue;
                const double sign = (kCayley.sign[i][j] > 0) ? 1.0 : -1.0;
                for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) {
                    acc[k][blk] += sign * static_cast<double>(a[i][blk]) *
                                   static_cast<double>(b[j][blk]);
                }
            }
        }
    }
    for (uint32_t k = 0; k < 8; ++k) {
        for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) {
            c[k][blk] = static_cast<float>(acc[k][blk]);
        }
    }
}

} // namespace

CYBER_FCH_BASE CliffordHV512 clifford_reverse(const CliffordHV512& A) noexcept {
    CliffordHV512 R = A;
    for (uint32_t index = 0; index < 8; ++index) {
        const uint32_t grade = CliffordHV512::grade_of(index);
        const int8_t sign = ((grade * (grade - 1u) / 2u) % 2u == 0u) ? 1 : -1;
        if (sign > 0) continue;
        float* dst = R.blade(index);
        for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) dst[blk] = -dst[blk];
    }
    return R;
}

CYBER_FCH_BASE void clifford_mul_scalar(const CliffordHV512& A, const CliffordHV512& B,
                         CliffordHV512& C) noexcept {
    mul_scalar_impl(A, B, C);
}

CYBER_FCH_AVX2 void clifford_mul_avx2(const CliffordHV512& A, const CliffordHV512& B,
                                CliffordHV512& C) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    const float* a[8];
    const float* b[8];
    float* c[8];
    for (uint32_t i = 0; i < 8; ++i) {
        a[i] = A.blade(i);
        b[i] = B.blade(i);
        c[i] = C.blade(i);
    }
    /* 64 blocks = 8 aligned YMM chunks. The block axis is the SIMD lane axis,
     * so every load/store is contiguous and no shuffle is ever needed. */
    for (uint32_t chunk = 0; chunk < CliffordHV512::kBlocks / 8; ++chunk) {
        const uint32_t base = chunk * 8;
        for (uint32_t k = 0; k < 8; ++k) {
            __m256 acc = _mm256_setzero_ps();
            for (uint32_t i = 0; i < 8; ++i) {
                const __m256 av = _mm256_loadu_ps(a[i] + base);
                for (uint32_t j = 0; j < 8; ++j) {
                    if (kCayley.out[i][j] != k) continue;
                    const __m256 bv = _mm256_loadu_ps(b[j] + base);
                    acc = (kCayley.sign[i][j] > 0) ? _mm256_fmadd_ps(av, bv, acc)
                                                  : _mm256_fnmadd_ps(av, bv, acc);
                }
            }
            _mm256_storeu_ps(c[k] + base, acc);
        }
    }
#else
    mul_scalar_impl(A, B, C);
#endif
}

CYBER_FCH_BASE void clifford_mul_reference(const CliffordHV512& A, const CliffordHV512& B,
                            CliffordHV512& C) noexcept {
    mul_reference_impl(A, B, C);
}

CYBER_FCH_BASE void clifford_mul(const CliffordHV512& A, const CliffordHV512& B,
                  CliffordHV512& C) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    if (__builtin_cpu_supports("avx2") != 0 && __builtin_cpu_supports("fma") != 0) {
        clifford_mul_avx2(A, B, C);
        return;
    }
#endif
    clifford_mul_scalar(A, B, C);
}

CYBER_FCH_BASE CliffordHV512 clifford_bind(const CliffordHV512& A, const CliffordHV512& B) noexcept {
    CliffordHV512 C;
    clifford_mul(A, B, C);
    return C;
}

CYBER_FCH_BASE CliffordHV512 clifford_unbind(const CliffordHV512& versor,
                              const CliffordHV512& bound) noexcept {
    CliffordHV512 out;
    clifford_mul(clifford_reverse(versor), bound, out);
    return out;
}

CYBER_FCH_BASE CliffordHV512 clifford_sandwich(const CliffordHV512& versor,
                                const CliffordHV512& X) noexcept {
    CliffordHV512 rotated;
    clifford_mul(versor, X, rotated);
    CliffordHV512 out;
    clifford_mul(rotated, clifford_reverse(versor), out);
    return out;
}

CYBER_FCH_BASE CliffordHV512 clifford_rotor(double theta, Blade plane) noexcept {
    CliffordHV512 R;
    const uint32_t index = static_cast<uint32_t>(plane);
    if (CliffordHV512::grade_of(index) != 2u) return R; // identity for a non-bivector
    const double half = 0.5 * theta;
    const float cosine = static_cast<float>(std::cos(half));
    const float sine = static_cast<float>(-std::sin(half)); // exp(-theta/2 B) = cos - sin B
    float* dst = R.blade(index);
    for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) {
        R.s[blk] = cosine;
        dst[blk] = sine;
    }
    return R;
}

CYBER_FCH_BASE CliffordHV512 clifford_grade_project(const CliffordHV512& A, uint32_t grade) noexcept {
    CliffordHV512 out;
    for (uint32_t index = 0; index < 8; ++index) {
        if (CliffordHV512::grade_of(index) != grade) continue;
        const float* src = A.blade(index);
        float* dst = out.blade(index);
        for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) dst[blk] = src[blk];
    }
    return out;
}

CYBER_FCH_BASE double clifford_norm(const CliffordHV512& A) noexcept {
    double sum = 0.0;
    for (uint32_t index = 0; index < 8; ++index) {
        const float* src = A.blade(index);
        for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) {
            const double v = static_cast<double>(src[blk]);
            sum += v * v;
        }
    }
    return std::sqrt(sum);
}

namespace {

CYBER_FCH_BASE uint64_t fch_splitmix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

CYBER_FCH_BASE void clifford_scale_inplace(CliffordHV512& A, float scale) noexcept {
    for (uint32_t index = 0; index < 8; ++index) {
        float* dst = A.blade(index);
        for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) {
            dst[blk] *= scale;
        }
    }
}

CYBER_FCH_BASE void clifford_axpy_inplace(CliffordHV512& dst, float weight,
                                          const CliffordHV512& src) noexcept {
    for (uint32_t index = 0; index < 8; ++index) {
        float* d = dst.blade(index);
        const float* s = src.blade(index);
        for (uint32_t blk = 0; blk < CliffordHV512::kBlocks; ++blk) {
            d[blk] = std::fma(weight, s[blk], d[blk]);
        }
    }
}

CYBER_FCH_BASE CliffordHV512 encode_node_multivector(const std::vector<float>& vec) noexcept {
    CliffordHV512 out;
    if (vec.empty()) return out;

    if (vec.size() == kCliffordDimension) {
        for (uint32_t index = 0; index < kCliffordBlades; ++index) {
            float* dst = out.blade(index);
            const size_t offset = static_cast<size_t>(index) * kCliffordBlocks;
            for (uint32_t blk = 0; blk < kCliffordBlocks; ++blk) {
                dst[blk] = vec[offset + blk];
            }
        }
        return out;
    }

    if (vec.size() <= 3u) {
        const float x = vec[0];
        const float y = vec.size() > 1u ? vec[1] : 0.0f;
        const float z = vec.size() > 2u ? vec[2] : 0.0f;
        for (uint32_t blk = 0; blk < kCliffordBlocks; ++blk) {
            out.e1[blk] = x;
            out.e2[blk] = y;
            out.e3[blk] = z;
        }
        return out;
    }

    /* Deterministic grade-1 projection with shared block 0 + 4 hashed blocks
     * so even sparse/disjoint 1-hot vectors retain non-zero wedge commutator. */
    for (size_t i = 0; i < vec.size(); ++i) {
        const float val = vec[i];
        if (val == 0.0f) continue;
        const uint64_t h = fch_splitmix64(static_cast<uint64_t>(i) + 1ULL);
        const double theta = static_cast<double>(i) * 2.399963229728653; /* golden angle */
        const double u = (static_cast<double>(h & 0xFFFFu) / 32767.5) - 1.0;
        const double r = std::sqrt(std::max(0.0, 1.0 - u * u));
        const float wx = static_cast<float>(r * std::cos(theta));
        const float wy = static_cast<float>(r * std::sin(theta));
        const float wz = static_cast<float>(u);

        out.e1[0] = std::fma(val, wx, out.e1[0]);
        out.e2[0] = std::fma(val, wy, out.e2[0]);
        out.e3[0] = std::fma(val, wz, out.e3[0]);

        const uint32_t base_blk = static_cast<uint32_t>((h >> 16) & (kCliffordBlocks - 1u));
        const uint32_t stride = static_cast<uint32_t>(((h >> 24) & 30u) | 1u);
        for (uint32_t k = 0; k < 4u; ++k) {
            const uint32_t blk = (base_blk + k * stride) & (kCliffordBlocks - 1u);
            if (blk == 0u) continue;
            const float sign = ((k & 1u) == 0u) ? 1.0f : -1.0f;
            out.e1[blk] = std::fma(sign * val, wx, out.e1[blk]);
            out.e2[blk] = std::fma(sign * val, wy, out.e2[blk]);
            out.e3[blk] = std::fma(sign * val, wz, out.e3[blk]);
        }
    }
    return out;
}

} // namespace

CYBER_FCH_BASE std::vector<float> bind_relation_rotor_path(
    const std::vector<std::vector<float>>& node_vecs,
    const std::vector<double>& edge_phases) {
    std::vector<float> flat(kCliffordDimension, 0.0f);
    if (node_vecs.empty()) return flat;

    static constexpr double kDefaultHopPhase = 3.14159265358979323846 / 4.0;
    static constexpr Blade kPlanes[3] = {Blade::E12, Blade::E23, Blade::E31};

    CliffordHV512 acc;
    CliffordHV512 path_state;
    bool initialized = false;

    for (size_t h = 0; h < node_vecs.size(); ++h) {
        CliffordHV512 node = encode_node_multivector(node_vecs[h]);
        const double node_norm = clifford_norm(node);
        if (node_norm > 1e-12) {
            clifford_scale_inplace(node, static_cast<float>(1.0 / node_norm));
        }

        if (!initialized) {
            path_state = node;
            acc = path_state;
            initialized = true;
            continue;
        }

        const double phi = (h - 1u < edge_phases.size()) ? edge_phases[h - 1u] : kDefaultHopPhase;
        const CliffordHV512 rotor = clifford_rotor(phi, kPlanes[(h - 1u) % 3u]);
        CliffordHV512 rotated_node;
        clifford_mul(rotor, node, rotated_node);
        CliffordHV512 next_state;
        clifford_mul(path_state, rotated_node, next_state);
        path_state = next_state;

        const double state_norm = clifford_norm(path_state);
        if (state_norm > 1e-12) {
            clifford_scale_inplace(path_state, static_cast<float>(1.0 / state_norm));
        }

        const float weight = static_cast<float>(1.0 / std::sqrt(static_cast<double>(h + 1u)));
        clifford_axpy_inplace(acc, weight, path_state);
    }

    const double total_norm = clifford_norm(acc);
    if (total_norm > 1e-12) {
        clifford_scale_inplace(acc, static_cast<float>(1.0 / total_norm));
    }

    for (uint32_t index = 0; index < kCliffordBlades; ++index) {
        const float* src = acc.blade(index);
        const size_t offset = static_cast<size_t>(index) * kCliffordBlocks;
        for (uint32_t blk = 0; blk < kCliffordBlocks; ++blk) {
            flat[offset + blk] = src[blk];
        }
    }
    return flat;
}

/* ---------------------------------------------------------------- 12-D --- */

CYBER_FCH_BASE void step_yoshida4_12d(StateManifold12D& s,
                      const std::array<double, kManifoldAxes>& omega_sq,
                      double dt) noexcept {
    for (int stage = 0; stage < 3; ++stage) {
        const double c = kYoshidaC[stage] * dt;
        const double d = kYoshidaD[stage] * dt;
        for (uint32_t i = 0; i < kManifoldAxes; ++i) s.q[i] += c * s.p[i];
        for (uint32_t i = 0; i < kManifoldAxes; ++i) s.p[i] -= d * omega_sq[i] * s.q[i];
    }
    const double c3 = kYoshidaC[3] * dt;
    for (uint32_t i = 0; i < kManifoldAxes; ++i) s.q[i] += c3 * s.p[i];
}

CYBER_FCH_BASE void step_leapfrog_12d(StateManifold12D& s,
                      const std::array<double, kManifoldAxes>& omega_sq,
                      double dt) noexcept {
    const double half = 0.5 * dt;
    for (uint32_t i = 0; i < kManifoldAxes; ++i) s.p[i] -= half * omega_sq[i] * s.q[i];
    for (uint32_t i = 0; i < kManifoldAxes; ++i) s.q[i] += dt * s.p[i];
    for (uint32_t i = 0; i < kManifoldAxes; ++i) s.p[i] -= half * omega_sq[i] * s.q[i];
}

CYBER_FCH_BASE void step_euler_12d(StateManifold12D& s,
                    const std::array<double, kManifoldAxes>& omega_sq,
                    double dt) noexcept {
    /* Explicit Euler: both updates read the pre-step state. */
    std::array<double, kManifoldAxes> q_old = s.q;
    for (uint32_t i = 0; i < kManifoldAxes; ++i) {
        s.q[i] += dt * s.p[i];
        s.p[i] -= dt * omega_sq[i] * q_old[i];
    }
}

CYBER_FCH_BASE double hamiltonian_energy_12d(const StateManifold12D& s,
                              const std::array<double, kManifoldAxes>& omega_sq) noexcept {
    double energy = 0.0;
    for (uint32_t i = 0; i < kManifoldAxes; ++i) {
        energy += 0.5 * (s.p[i] * s.p[i] + omega_sq[i] * s.q[i] * s.q[i]);
    }
    return energy;
}

CYBER_FCH_BASE void EnergyDrift::observe(double energy) noexcept {
    const double delta = energy - initial;
    const double abs_drift = (delta < 0.0) ? -delta : delta;
    if (abs_drift > max_abs) max_abs = abs_drift;
    const double scale = (initial < 0.0) ? -initial : initial;
    const double rel_drift = (scale > 0.0) ? abs_drift / scale : abs_drift;
    if (rel_drift > max_rel) max_rel = rel_drift;
    ++samples;
}

} // namespace cyber::frontier
