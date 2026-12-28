/* Standalone tests for the 12-D mathematical substrate kernels.
 * Build:
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_substrate12d.cpp \
 *       src/cognitive/substrate12d.cpp -o /tmp/b15 && /tmp/b15
 *
 * Usage: ./test_substrate12d [--emit-json <dir>]
 *   --emit-json <dir>  also write the G12 raw artifact (dims.json) from this
 *                      run's measurements into <dir>; nothing is written when
 *                      an assertion failed.
 *
 * dims.json carries the G12 dimension keys (certify_receipts.cpp probe_g12):
 * effective_dim_2d / effective_dim_3d are the 5-estimator Effective-Dimension
 * Metrology's measured participation ratio on the 2-D plane and 3-D ball
 * controls (each must read 2.0 / 3.0 +/- 0.25). The full estimator report
 * (participation_ratio, stable_rank, pca_95, pca_99, levina_bickel_mle,
 * grassberger_procaccia) is emitted for both controls, plus the module's own
 * mandatory negative controls (neg_ctrl_2d_pr / neg_ctrl_3d_pr) and
 * passed_negative_controls.
 */

#include "cyber/substrate12d.hpp"

/* The 5-estimator Effective-Dimension Metrology (EffectiveDimReport /
 * effective_dimension_metrology) lives in cyber::substrate::detail in
 * src/cognitive/substrate12d.cpp but is not re-declared in the public header.
 * The test declares the exact report layout it consumes; any layout drift shows
 * up immediately because the measured known-dimension controls below must read
 * 2.0 / 3.0 +/- 0.25 or the assertions fail. */
namespace cyber::substrate::detail {
struct EffectiveDimReport {
    double   participation_ratio{0.0};  // (sum lambda)^2 / sum lambda^2
    double   stable_rank{0.0};           // ||Sigma||_F^2 / ||Sigma||_2^2
    uint32_t pca_95_dims{0};
    uint32_t pca_99_dims{0};
    double   levina_bickel_mle{0.0};
    double   grassberger_procaccia{0.0};
    double   neg_ctrl_2d_pr{0.0};        // mandatory 2-D control, must read 2.0 +/- 0.25
    double   neg_ctrl_3d_pr{0.0};        // mandatory 3-D control, must read 3.0 +/- 0.25
    double   neg_ctrl_12d_pr{0.0};       // mandatory isotropic 12-D control, must read 12.0 +/- 0.25
    double   max_vif_collinearity{0.0};
    bool     passed_negative_controls{false};
};
EffectiveDimReport effective_dimension_metrology(const double* samples, size_t n_samples,
                                                 uint32_t dim) noexcept;
const char* effective_dim_control_verdict(const EffectiveDimReport& report) noexcept;

/* 66-plane SO(12) Givens rotor (Plan 30 L1d-blocked). The production entry
 * points live in detail with external linkage; this mirrors the exact layouts
 * the test consumes (same convention as EffectiveDimReport above). */
struct Rotor12Stats {
    uint32_t planes{0};
    uint32_t within_tile{0};
    uint32_t cross_tile{0};
    uint32_t block_elements{0};
    uint32_t table_bytes{0};
};
Rotor12Stats rotor12_stats() noexcept;
void rotor12_apply_blocked(const Bivector12& angles_q16, const int32_t* in, int32_t* out,
                           size_t n_vectors) noexcept;
} // namespace cyber::substrate::detail

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <new>
#include <string>
#include <utility>
#include <vector>

using namespace cyber::substrate;

/* ---------------------------------------------------------------------------
 * Allocation instrumentation for the rotor no-dense-tensor check. Every
 * dynamic allocation in this process (the test and the linked substrate TU)
 * is counted and its byte size recorded. Around a warmed rotor call both
 * counters must be unchanged: the 66-plane rotor allocates nothing, and in
 * particular never a dense 2^12 = 4096-element tensor.
 * ------------------------------------------------------------------------- */
namespace {
std::atomic<size_t> g_alloc_calls{0};
std::atomic<size_t> g_alloc_max_bytes{0};

void note_alloc(size_t n) noexcept {
    g_alloc_calls.fetch_add(1, std::memory_order_relaxed);
    size_t prev = g_alloc_max_bytes.load(std::memory_order_relaxed);
    while (n > prev &&
           !g_alloc_max_bytes.compare_exchange_weak(prev, n, std::memory_order_relaxed)) {
    }
}
void* tracked_alloc(size_t n) {
    note_alloc(n);
    void* p = std::malloc(n ? n : 1);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}
void* tracked_aligned_alloc(size_t n, size_t alignment) {
    note_alloc(n);
    void* p = nullptr;
    if (posix_memalign(&p, alignment, n ? n : alignment) != 0) throw std::bad_alloc();
    return p;
}
} // namespace

void* operator new(std::size_t n) { return tracked_alloc(n); }
void* operator new[](std::size_t n) { return tracked_alloc(n); }
void* operator new(std::size_t n, std::align_val_t a) {
    return tracked_aligned_alloc(n, static_cast<size_t>(a));
}
void* operator new[](std::size_t n, std::align_val_t a) {
    return tracked_aligned_alloc(n, static_cast<size_t>(a));
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
void operator delete(void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete[](void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete(void* p, std::size_t, std::align_val_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t, std::align_val_t) noexcept { std::free(p); }

static int g_failures = 0;

/* Facts recorded by the run, consumed by write_g12_dims_artifact(). Every
 * estimator field comes from an actual effective_dimension_metrology() call:
 * the 2-D plane control is the reference run (bare JSON keys) and the 3-D box
 * control is emitted beside it with a _3d suffix. */
struct DimsFacts {
    /* 2-D plane control (reference run). */
    double   participation_ratio = 0.0;
    double   stable_rank = 0.0;
    unsigned pca_95 = 0;
    unsigned pca_99 = 0;
    double   levina_bickel_mle = 0.0;
    double   grassberger_procaccia = 0.0;
    /* 3-D box control. */
    double   participation_ratio_3d = 0.0;
    double   stable_rank_3d = 0.0;
    unsigned pca_95_3d = 0;
    unsigned pca_99_3d = 0;
    double   levina_bickel_mle_3d = 0.0;
    double   grassberger_procaccia_3d = 0.0;
    /* Known-dimension effective-dimension fields G12 requires. */
    double   effective_dim_2d = 0.0;
    double   effective_dim_3d = 0.0;
    /* The module's own mandatory synthetic 2-D/3-D/12-D negative controls. */
    double   neg_ctrl_2d_pr = 0.0;
    double   neg_ctrl_3d_pr = 0.0;
    double   neg_ctrl_12d_pr = 0.0;
    /* Isotropic 12-D cloud measured through the same 5-estimator report. */
    double   isotropic_12d_pr = 0.0;
    bool     passed_negative_controls = false;
    bool     control_verdict_red = false;
    bool     typed_absence = false;
    unsigned plane_samples = 0;
    unsigned box_samples = 0;
};
static DimsFacts g_dims;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);         \
            ++g_failures;                                                      \
        }                                                                      \
    } while (0)

namespace {

uint64_t g_rng = 0x123456789ABCDEF0ULL;

uint64_t splitmix64() {
    uint64_t z = (g_rng += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

int32_t rand_i32(int32_t lo, int32_t hi) {
    const uint64_t span = static_cast<uint64_t>(static_cast<int64_t>(hi) - lo + 1);
    return static_cast<int32_t>(static_cast<int64_t>(lo) + static_cast<int64_t>(splitmix64() % span));
}

bool is_permutation_of_4096(const std::vector<uint64_t>& keys) {
    if (keys.size() != 4096) return false;
    std::vector<uint64_t> sorted = keys;
    std::sort(sorted.begin(), sorted.end());
    return std::adjacent_find(sorted.begin(), sorted.end()) == sorted.end();
}

void test_counts() {
    static_assert(kPlaneCount == 66);
    static_assert(kSym2Slots == 78);
    static_assert(kGen2Slots == 144);
    static_assert(kPlaneCount == kAxes * (kAxes - 1) / 2);
    static_assert(kSym2Slots == kAxes * (kAxes + 1) / 2);
    static_assert(kGen2Slots == kAxes * kAxes);
    static_assert(Bivector12::plane_count() == 66);
    static_assert(subspace_count(3) == 220);
    static_assert(subspace_count(4) == 495);
    static_assert(subspace_count(6) == 924);
    static_assert(binom(12, 2) == 66);

    CHECK(kPlaneCount == 66);
    CHECK(kSym2Slots == 78);
    CHECK(kGen2Slots == 144);
    CHECK(subspace_count(3) == 220);
    CHECK(subspace_count(4) == 495);
    CHECK(subspace_count(6) == 924);
}

void test_index_encoders() {
    /* Every 12-bit coordinate pattern (4096 of them): round-trip + bijection. */
    std::vector<uint64_t> pack_keys, morton_keys, hilbert_keys;
    pack_keys.reserve(4096);
    morton_keys.reserve(4096);
    hilbert_keys.reserve(4096);

    for (uint32_t n = 0; n < 4096; ++n) {
        uint8_t c[kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) c[i] = static_cast<uint8_t>((n >> i) & 1u);

        uint8_t rt[kAxes];

        const uint64_t pk = pack_12d(c);
        unpack_12d(pk, rt);
        CHECK(std::equal(rt, rt + kAxes, c));
        pack_keys.push_back(pk);

        const uint64_t mk = morton_encode(c);
        morton_decode(mk, rt);
        CHECK(std::equal(rt, rt + kAxes, c));
        morton_keys.push_back(mk);

        const uint64_t hk = hilbert_encode(c);
        hilbert_decode(hk, rt);
        CHECK(std::equal(rt, rt + kAxes, c));
        hilbert_keys.push_back(hk);
    }
    CHECK(is_permutation_of_4096(pack_keys));
    CHECK(is_permutation_of_4096(morton_keys));
    CHECK(is_permutation_of_4096(hilbert_keys));

    /* Matched control: a deliberately non-injective encoder (axis 11 erased)
     * must be rejected by the same round-trip/permutation batteries. This is
     * what makes the bijection checks above non-vacuous. */
    std::vector<uint64_t> broken_keys;
    broken_keys.reserve(4096);
    bool broken_roundtrip = true;
    for (uint32_t n = 0; n < 4096; ++n) {
        uint8_t c[kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) c[i] = static_cast<uint8_t>((n >> i) & 1u);
        uint8_t truncated[kAxes];
        std::copy(c, c + kAxes, truncated);
        truncated[11] = 0; // two distinct inputs now collide
        broken_keys.push_back(pack_12d(truncated));
        uint8_t rt[kAxes];
        unpack_12d(broken_keys.back(), rt);
        broken_roundtrip = broken_roundtrip && std::equal(rt, rt + kAxes, c);
    }
    CHECK(!broken_roundtrip);
    CHECK(!is_permutation_of_4096(broken_keys));

    /* Full 5-bit range: random round-trips. */
    for (uint32_t trial = 0; trial < 4096; ++trial) {
        uint8_t c[kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) c[i] = static_cast<uint8_t>(splitmix64() & 31u);
        uint8_t rt[kAxes];

        unpack_12d(pack_12d(c), rt);
        CHECK(std::equal(rt, rt + kAxes, c));
        morton_decode(morton_encode(c), rt);
        CHECK(std::equal(rt, rt + kAxes, c));
        hilbert_decode(hilbert_encode(c), rt);
        CHECK(std::equal(rt, rt + kAxes, c));
    }

    /* Boundary point: all coordinates at 31. */
    uint8_t hi[kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) hi[i] = 31;
    uint8_t rt[kAxes];
    unpack_12d(pack_12d(hi), rt);
    CHECK(std::equal(rt, rt + kAxes, hi));
    hilbert_decode(hilbert_encode(hi), rt);
    CHECK(std::equal(rt, rt + kAxes, hi));
}

void test_bivector() {
    /* Antisymmetry is enforced by at()/set(). */
    Bivector12 b;
    b.clear();
    b.set(3, 7, 12345);
    CHECK(b.at(3, 7) == 12345);
    CHECK(b.at(7, 3) == -12345);
    CHECK(b.at(5, 5) == 0);
    b.set(7, 3, -999); // writes canonical slot (3,7) = +999
    CHECK(b.at(3, 7) == 999);
    CHECK(b.at(7, 3) == -999);
    b.set(2, 2, 77); // diagonal is ignored
    CHECK(b.at(2, 2) == 0);

    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            CHECK(b.at(i, j) == -b.at(j, i));
        }
    }

    /* Matched control for antisymmetry: the same predicate must reject a full
     * matrix whose (0,1) and (1,0) entries are not negatives. */
    int32_t full[kGen2Slots] = {};
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) full[Gen2::slot(i, j)] = b.at(i, j);
    }
    auto is_antisymmetric12 = [](const int32_t m[kGen2Slots]) {
        for (uint32_t i = 0; i < kAxes; ++i) {
            for (uint32_t j = 0; j < kAxes; ++j) {
                if (m[Gen2::slot(i, j)] != -m[Gen2::slot(j, i)]) return false;
            }
        }
        return true;
    };
    CHECK(is_antisymmetric12(full));
    full[Gen2::slot(0, 1)] += 1; // deliberately break the antisymmetry
    CHECK(!is_antisymmetric12(full));

    /* AVX2 vs scalar, bit-identical, over random Q16 vectors. */
    for (uint32_t trial = 0; trial < 2000; ++trial) {
        Bivector12 B;
        for (uint32_t p = 0; p < kPlaneCount; ++p) B.w[p] = rand_i32(-4 * kOneQ16, 4 * kOneQ16);
        int32_t v[kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) v[i] = rand_i32(-4 * kOneQ16, 4 * kOneQ16);

        int32_t out_s[kAxes], out_v[kAxes];
        apply_bivector_scalar(B, v, out_s);
        apply_bivector_avx2(B, v, out_v);
        for (uint32_t i = 0; i < kAxes; ++i) CHECK(out_s[i] == out_v[i]);
    }

    /* The unit plane bivector (value ONE_Q16) is the exact 90-degree rotation
     * on the (i,j) plane: out_i = v_j, out_j = -v_i, all other lanes 0. Under
     * Q16 multiply mul_q16(ONE_Q16, x) == x exactly, so the in-plane norm is
     * preserved with zero rounding. (For a general angle A is the rotation
     * generator, not the rotation itself, so only the in-plane norm is checked.) */
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = i + 1; j < kAxes; ++j) {
            Bivector12 R;
            R.clear();
            R.set(i, j, kOneQ16);
            int32_t v[kAxes];
            for (uint32_t t = 0; t < kAxes; ++t) v[t] = rand_i32(-kOneQ16, kOneQ16);

            int32_t out[kAxes];
            apply_bivector_scalar(R, v, out);
            CHECK(out[i] == v[j]);
            CHECK(out[j] == -v[i]);
            for (uint32_t t = 0; t < kAxes; ++t) {
                if (t != i && t != j) CHECK(out[t] == 0);
            }
            const int64_t norm_in  = static_cast<int64_t>(v[i]) * v[i] + static_cast<int64_t>(v[j]) * v[j];
            const int64_t norm_out = static_cast<int64_t>(out[i]) * out[i] + static_cast<int64_t>(out[j]) * out[j];
            CHECK(norm_in == norm_out);
        }
    }

    /* Matched control: the same in-plane norm check must reject a
     * non-orthogonal plane map. Scaling the generator by 2 gives
     * out = 2*(v_j, -v_i), whose norm is 4x the input, so
     * "rotation is an isometry" is not vacuously true. */
    {
        Bivector12 S;
        S.clear();
        S.set(0, 1, 2 * kOneQ16);
        int32_t v[kAxes] = {};
        v[0] = kOneQ16;
        v[1] = kOneQ16;
        int32_t out[kAxes];
        apply_bivector_scalar(S, v, out);
        CHECK(out[0] == 2 * v[1]);
        CHECK(out[1] == -2 * v[0]);
        const int64_t in_norm  = static_cast<int64_t>(v[0]) * v[0] +
                                 static_cast<int64_t>(v[1]) * v[1];
        const int64_t out_norm = static_cast<int64_t>(out[0]) * out[0] +
                                 static_cast<int64_t>(out[1]) * out[1];
        CHECK(out_norm == 4 * in_norm);
        CHECK(out_norm != in_norm);
    }
}

void test_tensor_slots() {
    int32_t full[kGen2Slots];
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            full[i * kAxes + j] = static_cast<int32_t>(100u * i + j);
        }
    }
    CHECK(!is_symmetric(full));

    /* Symmetrise and check pack/unpack. */
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = i + 1; j < kAxes; ++j) full[j * kAxes + i] = full[i * kAxes + j];
    }
    CHECK(is_symmetric(full));

    const Sym2 s = pack_sym2(full);
    int32_t back[kGen2Slots];
    unpack_sym2(s, back);
    for (uint32_t p = 0; p < kGen2Slots; ++p) CHECK(back[p] == full[p]);

    const Gen2 g = pack_gen2(full);
    int32_t gback[kGen2Slots];
    unpack_gen2(g, gback);
    for (uint32_t p = 0; p < kGen2Slots; ++p) CHECK(gback[p] == full[p]);

    CHECK(sym2_matches_gen2(s, g));

    /* A non-symmetric general tensor must not match its symmetric packing. */
    Gen2 bad = g;
    bad.c[Gen2::slot(0, 5)] += 1;
    CHECK(!sym2_matches_gen2(s, bad));

    /* Slot bijections. */
    std::vector<uint32_t> sym_seen, gen_seen;
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = i; j < kAxes; ++j) sym_seen.push_back(Sym2::slot(i, j));
        for (uint32_t j = 0; j < kAxes; ++j) gen_seen.push_back(Gen2::slot(i, j));
    }
    std::sort(sym_seen.begin(), sym_seen.end());
    std::sort(gen_seen.begin(), gen_seen.end());
    for (uint32_t p = 0; p < kSym2Slots; ++p) CHECK(sym_seen[p] == p);
    for (uint32_t p = 0; p < kGen2Slots; ++p) CHECK(gen_seen[p] == p);
}

void test_subspaces() {
    const uint32_t ks[3] = {3, 4, 6};
    for (uint32_t ki = 0; ki < 3; ++ki) {
        const uint32_t k = ks[ki];
        const uint32_t count = subspace_count(k);

        /* Enumerate all C(12,k) masks and check rank is a permutation. */
        std::vector<uint32_t> ranks;
        ranks.reserve(count);
        for (uint32_t mask = 0; mask < (1u << kAxes); ++mask) {
            if (static_cast<uint32_t>(__builtin_popcount(mask)) != k) continue;
            const uint32_t idx = subspace_index(static_cast<uint16_t>(mask));
            CHECK(idx < count);
            CHECK(subspace_mask(idx, k) == static_cast<uint16_t>(mask));
            ranks.push_back(idx);
        }
        CHECK(ranks.size() == count);
        std::sort(ranks.begin(), ranks.end());
        for (uint32_t p = 0; p < count; ++p) CHECK(ranks[p] == p);
    }
}

void test_fwht() {
    /* AVX2 == scalar, and involution H(H(x)) == 4096*x. */
    for (uint32_t trial = 0; trial < 32; ++trial) {
        std::vector<int32_t> base(kCubeSize);
        for (uint32_t i = 0; i < kCubeSize; ++i) base[i] = rand_i32(-16, 16);

        std::vector<int32_t> a = base;
        std::vector<int32_t> b = base;
        fwht4096_scalar(a.data());
        fwht4096_avx2(b.data());
        for (uint32_t i = 0; i < kCubeSize; ++i) CHECK(a[i] == b[i]);

        fwht4096_scalar(a.data()); // second application
        for (uint32_t i = 0; i < kCubeSize; ++i) CHECK(a[i] == 4096 * base[i]);

        /* Matched control: zeta is NOT an involution, so the H(H(x)) check
         * above discriminates a genuine order-2 transform. zeta twice maps
         * delta_0 to 2^{popcount(S)}: at S=1 that is 2, not the original 0. */
        std::vector<int32_t> ctl(kCubeSize, 0);
        ctl[0] = 1;
        zeta4096_scalar(ctl.data());
        zeta4096_scalar(ctl.data());
        CHECK(ctl[1] == 2);
    }
}

void test_mobius() {
    /* mobius is the exact inverse of zeta; AVX2 == scalar. */
    for (uint32_t trial = 0; trial < 16; ++trial) {
        std::vector<int32_t> base(kCubeSize);
        for (uint32_t i = 0; i < kCubeSize; ++i) base[i] = rand_i32(-32, 32);

        std::vector<int32_t> z = base;
        zeta4096_scalar(z.data());

        std::vector<int32_t> m = z;
        mobius4096_scalar(m.data());
        for (uint32_t i = 0; i < kCubeSize; ++i) CHECK(m[i] == base[i]);

        std::vector<int32_t> ma = z;
        mobius4096_avx2(ma.data());
        for (uint32_t i = 0; i < kCubeSize; ++i) CHECK(ma[i] == m[i]);

        /* mobius on the raw signal, then zeta, also returns the signal. */
        std::vector<int32_t> r = base;
        mobius4096_scalar(r.data());
        zeta4096_scalar(r.data());
        for (uint32_t i = 0; i < kCubeSize; ++i) CHECK(r[i] == base[i]);

        /* Matched control: zeta applied twice is not the identity, so the
         * inverse property checked above is not vacuous. */
        std::vector<int32_t> zz(kCubeSize, 0);
        zz[0] = 1;
        zeta4096_scalar(zz.data());
        zeta4096_scalar(zz.data());
        CHECK(zz[1] == 2);
        CHECK(zz[1] != 0);
    }
}

void test_curvature() {
    Bivector12 base;
    base.clear();
    base.set(4, 9, 3 * kOneQ16);
    base.set(2, 6, -kOneQ16);

    /* Flat control: every sample identical -> no defect. */
    std::vector<Bivector12> flat(8, base);
    CurvatureReport rep = curvature_report(flat);
    CHECK(!rep.defect_detected);
    CHECK(rep.total_curvature == 0);
    CHECK(rep.defect_plane == -1);

    /* Plane holonomy of the zero connection is zero. */
    Bivector12 zero;
    zero.clear();
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) CHECK(plane_holonomy(zero, static_cast<int>(i), static_cast<int>(j)) == 0);
    }

    /* Planted defect in plane (0,1): one sample carries an extra component. */
    std::vector<Bivector12> planted = flat;
    planted[3].set(0, 1, 8 * kOneQ16);
    CurvatureReport p = curvature_report(planted);
    CHECK(p.defect_detected);
    CHECK(p.total_curvature > 0);
    CHECK(p.defect_plane == static_cast<int32_t>(plane_index(0, 1)));
    CHECK(p.offending_elements > 0);

    /* A single-sample report is NODATA (nothing to compare) -> no defect. */
    std::vector<Bivector12> one{base};
    CHECK(!curvature_report(one).defect_detected);
    CHECK(!curvature_report({}).defect_detected);
}

void test_determinism() {
    uint8_t c[kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) c[i] = static_cast<uint8_t>((i * 7u + 3u) & 31u);

    const uint64_t p1 = pack_12d(c), p2 = pack_12d(c);
    const uint64_t m1 = morton_encode(c), m2 = morton_encode(c);
    const uint64_t h1 = hilbert_encode(c), h2 = hilbert_encode(c);
    CHECK(p1 == p2);
    CHECK(m1 == m2);
    CHECK(h1 == h2);

    Bivector12 B;
    for (uint32_t p = 0; p < kPlaneCount; ++p) B.w[p] = static_cast<int32_t>(p * 31u + 5u);
    int32_t v[kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) v[i] = static_cast<int32_t>(i * 1000 + 7);
    int32_t a1[kAxes], a2[kAxes], b1[kAxes], b2[kAxes];
    apply_bivector_scalar(B, v, a1);
    apply_bivector_scalar(B, v, a2);
    apply_bivector_avx2(B, v, b1);
    apply_bivector_avx2(B, v, b2);
    for (uint32_t i = 0; i < kAxes; ++i) {
        CHECK(a1[i] == a2[i]);
        CHECK(b1[i] == b2[i]);
        CHECK(a1[i] == b1[i]);
    }

    std::vector<int32_t> f(kCubeSize);
    for (uint32_t i = 0; i < kCubeSize; ++i) f[i] = static_cast<int32_t>(i % 13) - 6;
    std::vector<int32_t> f1 = f, f2 = f;
    fwht4096_scalar(f1.data());
    fwht4096_scalar(f2.data());
    for (uint32_t i = 0; i < kCubeSize; ++i) CHECK(f1[i] == f2[i]);
}

/* ---------------------------------------------------------------------------
 * Data layout: the 66 live planes are padded to 72 (9 AVX2 lanes) and the
 * whole bivector is 32-byte aligned so every plane block is register-sized.
 * ------------------------------------------------------------------------- */
void test_layout() {
    static_assert(kPlaneStride == 72);
    static_assert(kPlanePad == 6);
    static_assert(sizeof(Bivector12) == 288);
    static_assert(alignof(Bivector12) == 32);
    CHECK(Bivector12::plane_stride() == 72);
    CHECK(sizeof(Bivector12) == 288);
    CHECK(alignof(Bivector12) == 32);

    Bivector12 b;
    b.clear();
    for (uint32_t p = 0; p < kPlaneStride; ++p) CHECK(b.w[p] == 0);
    for (uint32_t p = 0; p < kPlaneCount; ++p) b.w[p] = static_cast<int32_t>(p + 1);
    for (uint32_t p = kPlaneCount; p < kPlaneStride; ++p) CHECK(b.w[p] == 0);
    CHECK(reinterpret_cast<uintptr_t>(&b) % 32 == 0);
}

/* ---------------------------------------------------------------------------
 * 5-estimator Effective-Dimension Metrology on known-dimensional controls:
 * a uniform 32x32 grid in a 2-D plane and a uniform 16^3 grid in a 3-D box,
 * both embedded in R^12. Their population covariance has exactly two / three
 * equal non-zero eigenvalues, so the measured participation ratio must be
 * 2.0 / 3.0. The estimator's own mandatory 2-D/3-D negative controls are
 * checked and recorded beside them.
 * ------------------------------------------------------------------------- */
void test_effective_dimension_controls() {
    using cyber::substrate::detail::effective_dimension_metrology;
    using cyber::substrate::detail::EffectiveDimReport;

    constexpr size_t kPlaneN = 32 * 32;
    std::vector<double> plane(kPlaneN * kAxes, 0.0);
    for (size_t i = 0; i < kPlaneN; ++i) {
        plane[i * kAxes + 0] = static_cast<double>(i % 32);
        plane[i * kAxes + 1] = static_cast<double>(i / 32);
    }
    constexpr size_t kBoxN = 16 * 16 * 16;
    std::vector<double> box(kBoxN * kAxes, 0.0);
    for (size_t i = 0; i < kBoxN; ++i) {
        box[i * kAxes + 0] = static_cast<double>(i % 16);
        box[i * kAxes + 1] = static_cast<double>((i / 16) % 16);
        box[i * kAxes + 2] = static_cast<double>(i / 256);
    }

    const EffectiveDimReport two = effective_dimension_metrology(plane.data(), kPlaneN, kAxes);
    const EffectiveDimReport three = effective_dimension_metrology(box.data(), kBoxN, kAxes);

    /* Isotropic 12-D cloud: uniform in [-1,1]^12. Its population covariance is
     * a multiple of the identity, so the participation ratio must read 12. */
    constexpr size_t kIsoN = 2048;
    std::vector<double> iso(kIsoN * kAxes, 0.0);
    for (size_t i = 0; i < kIsoN; ++i) {
        for (uint32_t a = 0; a < kAxes; ++a) {
            iso[i * kAxes + a] =
                static_cast<double>(static_cast<int64_t>(splitmix64() % 2001u) - 1000) / 1000.0;
        }
    }
    const EffectiveDimReport iso12 = effective_dimension_metrology(iso.data(), kIsoN, kAxes);

    g_dims.participation_ratio = two.participation_ratio;
    g_dims.stable_rank = two.stable_rank;
    g_dims.pca_95 = two.pca_95_dims;
    g_dims.pca_99 = two.pca_99_dims;
    g_dims.levina_bickel_mle = two.levina_bickel_mle;
    g_dims.grassberger_procaccia = two.grassberger_procaccia;
    g_dims.participation_ratio_3d = three.participation_ratio;
    g_dims.stable_rank_3d = three.stable_rank;
    g_dims.pca_95_3d = three.pca_95_dims;
    g_dims.pca_99_3d = three.pca_99_dims;
    g_dims.levina_bickel_mle_3d = three.levina_bickel_mle;
    g_dims.grassberger_procaccia_3d = three.grassberger_procaccia;
    g_dims.effective_dim_2d = two.participation_ratio;
    g_dims.effective_dim_3d = three.participation_ratio;
    g_dims.neg_ctrl_2d_pr = two.neg_ctrl_2d_pr;
    g_dims.neg_ctrl_3d_pr = three.neg_ctrl_3d_pr;
    g_dims.neg_ctrl_12d_pr = two.neg_ctrl_12d_pr;
    g_dims.isotropic_12d_pr = iso12.participation_ratio;
    g_dims.plane_samples = static_cast<unsigned>(kPlaneN);
    g_dims.box_samples = static_cast<unsigned>(kBoxN);
    g_dims.passed_negative_controls =
        two.passed_negative_controls && three.passed_negative_controls &&
        iso12.passed_negative_controls;

    std::printf("effective-dim: 2d=%.4f 3d=%.4f iso12d=%.4f (neg-ctrl %.4f / %.4f / %.4f)\n",
                two.participation_ratio, three.participation_ratio, iso12.participation_ratio,
                two.neg_ctrl_2d_pr, three.neg_ctrl_3d_pr, two.neg_ctrl_12d_pr);
    std::printf("estimators 2d: pr=%.4f sr=%.4f pca95=%u pca99=%u mle=%.4f gp=%.4f\n",
                two.participation_ratio, two.stable_rank, two.pca_95_dims, two.pca_99_dims,
                two.levina_bickel_mle, two.grassberger_procaccia);
    std::printf("estimators 3d: pr=%.4f sr=%.4f pca95=%u pca99=%u mle=%.4f gp=%.4f\n",
                three.participation_ratio, three.stable_rank, three.pca_95_dims,
                three.pca_99_dims, three.levina_bickel_mle, three.grassberger_procaccia);

    /* Known-dimension controls: a 2-D plane must measure 2 and a 3-D box 3.
     * These assertions are what make dims.json non-vacuous. */
    CHECK(std::fabs(two.participation_ratio - 2.0) <= 0.25);
    CHECK(std::fabs(three.participation_ratio - 3.0) <= 0.25);
    CHECK(std::fabs(two.stable_rank - 2.0) <= 0.25);
    CHECK(std::fabs(three.stable_rank - 3.0) <= 0.25);
    CHECK(two.pca_95_dims == 2);
    CHECK(two.pca_99_dims == 2);
    CHECK(three.pca_95_dims == 3);
    CHECK(three.pca_99_dims == 3);
    CHECK(two.passed_negative_controls);
    CHECK(three.passed_negative_controls);
    CHECK(iso12.passed_negative_controls);
    CHECK(std::fabs(iso12.participation_ratio - 12.0) <= 0.25);
    CHECK(std::fabs(two.neg_ctrl_12d_pr - 12.0) <= 0.25);

    /* Fail-closed verdict: an out-of-band (or unmeasured) report can only
     * produce the RED string. */
    using cyber::substrate::detail::effective_dim_control_verdict;
    EffectiveDimReport out_of_band = two;
    out_of_band.neg_ctrl_3d_pr = 7.0;
    out_of_band.passed_negative_controls = false;
    g_dims.control_verdict_red =
        std::string(effective_dim_control_verdict(out_of_band)) ==
            "RED:effective-dim-control-failed" &&
        std::string(effective_dim_control_verdict(two)) != "RED:effective-dim-control-failed";
    CHECK(g_dims.control_verdict_red);

    /* Typed absence: out-of-range input fails closed to a zeroed report. */
    const EffectiveDimReport absent = effective_dimension_metrology(nullptr, 0, kAxes + 1);
    g_dims.typed_absence = absent.participation_ratio == 0.0 && !absent.passed_negative_controls;
    CHECK(g_dims.typed_absence);
    CHECK(std::string(effective_dim_control_verdict(absent)) == "RED:effective-dim-control-failed");
}

/* ---------------------------------------------------------------------------
 * 66-plane SO(12) Givens rotor: orthogonal, det +1, no dense tensor.
 * ------------------------------------------------------------------------- */
void test_rotor12() {
    using cyber::substrate::detail::Rotor12Stats;
    using cyber::substrate::detail::rotor12_apply_blocked;
    using cyber::substrate::detail::rotor12_stats;

    const Rotor12Stats stats = rotor12_stats();
    CHECK(stats.planes == 66);
    CHECK(stats.within_tile == 18);
    CHECK(stats.cross_tile == 48);
    CHECK(stats.planes == stats.within_tile + stats.cross_tile);
    CHECK(stats.block_elements == 341 * kAxes); // 4092
    CHECK(stats.block_elements < kCubeSize);    // never the dense 2^12 tensor
    CHECK(stats.table_bytes == kPlaneCount * 2u * sizeof(double));

    Bivector12 angles;
    for (uint32_t p = 0; p < kPlaneCount; ++p) angles.w[p] = rand_i32(-kOneQ16, kOneQ16);

    /* The integer Q16 path rounds its output, so the 12 basis vectors are
     * scaled by S = 2^28: llround error is then < 2e-9 relative and the
     * reconstructed R stays orthogonal well inside 1e-6. */
    constexpr int32_t S = 1 << 28;
    std::vector<int32_t> in(kAxes * kAxes, 0), out(kAxes * kAxes, 0);
    for (uint32_t j = 0; j < kAxes; ++j) in[j * kAxes + j] = S;

    /* Warm the lazily built plane order, then prove the call performs no heap
     * allocation at all -- hence no 4096-element dense tensor. */
    rotor12_apply_blocked(angles, in.data(), out.data(), kAxes);
    const size_t calls_before = g_alloc_calls.load(std::memory_order_relaxed);
    const size_t max_before = g_alloc_max_bytes.load(std::memory_order_relaxed);
    rotor12_apply_blocked(angles, in.data(), out.data(), kAxes);
    const size_t call_allocs = g_alloc_calls.load(std::memory_order_relaxed) - calls_before;
    const size_t call_max_bytes = g_alloc_max_bytes.load(std::memory_order_relaxed) - max_before;
    CHECK(call_allocs == 0);
    CHECK(call_max_bytes == 0);

    double R[kAxes][kAxes];
    for (uint32_t j = 0; j < kAxes; ++j) {
        for (uint32_t i = 0; i < kAxes; ++i) {
            R[i][j] = static_cast<double>(out[j * kAxes + i]) / static_cast<double>(S);
        }
    }

    /* R^T R == I within 1e-6. */
    double max_orth_err = 0.0;
    for (uint32_t a = 0; a < kAxes; ++a) {
        for (uint32_t b = 0; b < kAxes; ++b) {
            double dot = 0.0;
            for (uint32_t i = 0; i < kAxes; ++i) dot += R[i][a] * R[i][b];
            const double target = (a == b) ? 1.0 : 0.0;
            max_orth_err = std::max(max_orth_err, std::fabs(dot - target));
        }
    }
    CHECK(max_orth_err <= 1e-6);

    /* det(R) == +1: a proper rotation, not a reflection. */
    double A[kAxes][kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) A[i][j] = R[i][j];
    }
    double det = 1.0;
    for (uint32_t c = 0; c < kAxes; ++c) {
        uint32_t piv = c;
        for (uint32_t r = c + 1; r < kAxes; ++r) {
            if (std::fabs(A[r][c]) > std::fabs(A[piv][c])) piv = r;
        }
        if (piv != c) {
            for (uint32_t t = 0; t < kAxes; ++t) std::swap(A[c][t], A[piv][t]);
            det = -det;
        }
        if (std::fabs(A[c][c]) < 1e-300) {
            det = 0.0;
            break;
        }
        det *= A[c][c];
        for (uint32_t r = c + 1; r < kAxes; ++r) {
            const double f = A[r][c] / A[c][c];
            for (uint32_t t = c; t < kAxes; ++t) A[r][t] -= f * A[c][t];
        }
    }
    CHECK(std::fabs(det - 1.0) <= 1e-6);

    /* Matched controls: the same orthogonality and determinant metrics must
     * reject a non-orthogonal matrix and a reflection, so neither check is
     * vacuous. */
    double max_orth_err_bad = 0.0;
    {
        double N[kAxes][kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) {
            for (uint32_t j = 0; j < kAxes; ++j) N[i][j] = R[i][j];
        }
        N[0][0] *= 1.5; // no longer orthogonal
        for (uint32_t a = 0; a < kAxes; ++a) {
            for (uint32_t b = 0; b < kAxes; ++b) {
                double dot = 0.0;
                for (uint32_t i = 0; i < kAxes; ++i) dot += N[i][a] * N[i][b];
                const double target = (a == b) ? 1.0 : 0.0;
                max_orth_err_bad = std::max(max_orth_err_bad, std::fabs(dot - target));
            }
        }
    }
    CHECK(max_orth_err_bad > 1e-6);

    double det_reflection = 1.0;
    {
        double F[kAxes][kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) {
            for (uint32_t j = 0; j < kAxes; ++j) F[i][j] = R[i][j];
        }
        for (uint32_t t = 0; t < kAxes; ++t) F[0][t] = -F[0][t]; // reflect one row
        for (uint32_t c = 0; c < kAxes; ++c) {
            uint32_t piv = c;
            for (uint32_t r = c + 1; r < kAxes; ++r) {
                if (std::fabs(F[r][c]) > std::fabs(F[piv][c])) piv = r;
            }
            if (piv != c) {
                for (uint32_t t = 0; t < kAxes; ++t) std::swap(F[c][t], F[piv][t]);
                det_reflection = -det_reflection;
            }
            if (std::fabs(F[c][c]) < 1e-300) {
                det_reflection = 0.0;
                break;
            }
            det_reflection *= F[c][c];
            for (uint32_t r = c + 1; r < kAxes; ++r) {
                const double f = F[r][c] / F[c][c];
                for (uint32_t t = c; t < kAxes; ++t) F[r][t] -= f * F[c][t];
            }
        }
    }
    CHECK(std::fabs(det_reflection + 1.0) <= 1e-6); // a reflection fails det == +1

    std::printf("rotor12: planes=%u (%u within-tile + %u cross-tile), block=%u elem (<%u), "
                "table=%u B, max|R^T R - I|=%.3e, det=%.9f, heap allocs during call=%zu\n",
                stats.planes, stats.within_tile, stats.cross_tile, stats.block_elements, kCubeSize,
                stats.table_bytes, max_orth_err, det, call_allocs);
}

/* ---------------------------------------------------------------------------
 * Zero-ULP parity: every element of every AVX2 twin equals the scalar oracle
 * on full-range random int32 inputs (wrapping arithmetic included).
 * ------------------------------------------------------------------------- */
void test_bit_parity_zero_ulp() {
    constexpr uint32_t kTrials = 64;
    uint64_t fwht_diffs = 0;
    uint64_t mobius_diffs = 0;
    uint64_t bivector_diffs = 0;
    uint64_t elements = 0;

    for (uint32_t t = 0; t < kTrials; ++t) {
        std::vector<int32_t> base(kCubeSize);
        for (uint32_t i = 0; i < kCubeSize; ++i) base[i] = static_cast<int32_t>(splitmix64());

        std::vector<int32_t> a = base;
        std::vector<int32_t> b = base;
        fwht4096_scalar(a.data());
        fwht4096_avx2(b.data());
        for (uint32_t i = 0; i < kCubeSize; ++i) fwht_diffs += (a[i] != b[i]) ? 1u : 0u;

        a = base;
        b = base;
        mobius4096_scalar(a.data());
        mobius4096_avx2(b.data());
        for (uint32_t i = 0; i < kCubeSize; ++i) mobius_diffs += (a[i] != b[i]) ? 1u : 0u;

        elements += 2u * kCubeSize;
    }

    constexpr uint32_t kBivectorTrials = 4096;
    for (uint32_t t = 0; t < kBivectorTrials; ++t) {
        Bivector12 B;
        for (uint32_t p = 0; p < kPlaneCount; ++p) B.w[p] = static_cast<int32_t>(splitmix64());
        int32_t v[kAxes];
        for (uint32_t i = 0; i < kAxes; ++i) v[i] = static_cast<int32_t>(splitmix64());

        int32_t out_s[kAxes];
        int32_t out_v[kAxes];
        apply_bivector_scalar(B, v, out_s);
        apply_bivector_avx2(B, v, out_v);
        for (uint32_t i = 0; i < kAxes; ++i) bivector_diffs += (out_s[i] != out_v[i]) ? 1u : 0u;
        elements += kAxes;
    }

    CHECK(fwht_diffs == 0);
    CHECK(mobius_diffs == 0);
    CHECK(bivector_diffs == 0);
    std::printf("zero-ULP parity over %llu elements: fwht4096=%llu diff, mobius4096=%llu diff, "
                "apply_bivector=%llu diff\n",
                static_cast<unsigned long long>(elements),
                static_cast<unsigned long long>(fwht_diffs),
                static_cast<unsigned long long>(mobius_diffs),
                static_cast<unsigned long long>(bivector_diffs));
}

/* ---------------------------------------------------------------------------
 * Measurement harness: CPU-time clock (std::clock), minimum of N trials.
 * These are measurements, never assertions of a win: a kernel below the 1.3x
 * target is reported as NODATA. Only bit-parity is a hard check.
 * ------------------------------------------------------------------------- */
namespace {

volatile int32_t s_sink = 0;

double cpu_seconds() {
    return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
}

template <typename Fn>
double best_cpu_seconds(Fn fn, int trials, int iters) {
    double best = 1e300;
    for (int t = 0; t < trials; ++t) {
        const double t0 = cpu_seconds();
        for (int it = 0; it < iters; ++it) fn(it);
        const double dt = cpu_seconds() - t0;
        if (dt < best) best = dt;
    }
    return best / static_cast<double>(iters);
}

} // namespace

void test_kernel_bench() {
    constexpr int kTrials = 9;
    constexpr double kTarget = 1.3;

    /* ---------------- apply_bivector (12-vector, 66 planes) -------------- */
    Bivector12 B;
    for (uint32_t p = 0; p < kPlaneCount; ++p) B.w[p] = rand_i32(-4 * kOneQ16, 4 * kOneQ16);
    int32_t v0[kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) v0[i] = rand_i32(-4 * kOneQ16, 4 * kOneQ16);

    {
        int32_t os[kAxes], ov[kAxes];
        apply_bivector_scalar(B, v0, os);
        apply_bivector_avx2(B, v0, ov);
        for (uint32_t i = 0; i < kAxes; ++i) CHECK(os[i] == ov[i]);
    }

    constexpr int kApplyIters = 200000;
    int32_t vs[kAxes];
    std::copy(v0, v0 + kAxes, vs);
    const double apply_s = best_cpu_seconds([&](int it) {
        int32_t o[kAxes];
        apply_bivector_scalar(B, vs, o);
        vs[static_cast<uint32_t>(it) % kAxes] ^= o[(static_cast<uint32_t>(it) + 5u) % kAxes];
    }, kTrials, kApplyIters);
    s_sink = vs[0];

    int32_t vv[kAxes];
    std::copy(v0, v0 + kAxes, vv);
    const double apply_v = best_cpu_seconds([&](int it) {
        int32_t o[kAxes];
        apply_bivector_avx2(B, vv, o);
        vv[static_cast<uint32_t>(it) % kAxes] ^= o[(static_cast<uint32_t>(it) + 5u) % kAxes];
    }, kTrials, kApplyIters);
    s_sink = vv[0];

    /* ---------------- FWHT over the 4096-point cube ---------------------- */
    std::vector<int32_t> fbase(kCubeSize);
    for (uint32_t i = 0; i < kCubeSize; ++i) fbase[i] = rand_i32(-16, 16);
    {
        std::vector<int32_t> a = fbase, b = fbase;
        fwht4096_scalar(a.data());
        fwht4096_avx2(b.data());
        for (uint32_t i = 0; i < kCubeSize; ++i) CHECK(a[i] == b[i]);
        /* Involution H(H(x)) == 4096*x on the AVX2 path. */
        fwht4096_avx2(b.data());
        for (uint32_t i = 0; i < kCubeSize; ++i) CHECK(b[i] == 4096 * fbase[i]);
    }
    constexpr int kTransformIters = 2000;
    std::vector<int32_t> fb = fbase;
    const double fwht_s = best_cpu_seconds([&](int) { fwht4096_scalar(fb.data()); },
                                          kTrials, kTransformIters);
    s_sink = fb[0];
    fb = fbase;
    const double fwht_v = best_cpu_seconds([&](int) { fwht4096_avx2(fb.data()); },
                                          kTrials, kTransformIters);
    s_sink = fb[0];

    /* ---------------- Moebius transform over 4096 ----------------------- */
    {
        std::vector<int32_t> a = fbase, b = fbase;
        mobius4096_scalar(a.data());
        mobius4096_avx2(b.data());
        for (uint32_t i = 0; i < kCubeSize; ++i) CHECK(a[i] == b[i]);
    }
    std::vector<int32_t> mb = fbase;
    const double mob_s = best_cpu_seconds([&](int) { mobius4096_scalar(mb.data()); },
                                         kTrials, kTransformIters);
    s_sink = mb[0];
    mb = fbase;
    const double mob_v = best_cpu_seconds([&](int) { mobius4096_avx2(mb.data()); },
                                         kTrials, kTransformIters);
    s_sink = mb[0];

    /* ---------------- Speedup table (measurement, not a claim) ---------- */
    struct Row {
        const char* name;
        double scalar;
        double avx2;
    };
    const Row rows[3] = {
        {"apply_bivector", apply_s, apply_v},
        {"fwht4096", fwht_s, fwht_v},
        {"mobius4096", mob_s, mob_v},
    };

    std::printf("\n%-16s %12s %12s %10s  %s\n", "kernel", "scalar_us", "avx2_us",
                "speedup", "status");
    for (const Row& r : rows) {
        const double speedup = r.scalar / r.avx2;
        const char* status = (speedup >= kTarget) ? "MEASURED" : "NODATA (<1.3x)";
        std::printf("%-16s %12.4f %12.4f %9.2fx  %s\n", r.name, r.scalar * 1e6,
                    r.avx2 * 1e6, speedup, status);
    }

    /* ---------------- Roofline: achieved ops/s and GB/s ----------------- */
    struct RoofRow {
        SubstrateKernel k;
        double avx2_seconds;
    };
    const RoofRow roof[3] = {
        {SubstrateKernel::BivectorApply, apply_v},
        {SubstrateKernel::Fwht4096, fwht_v},
        {SubstrateKernel::Mobius4096, mob_v},
    };
    std::printf("\n%-16s %12s %12s %12s %14s\n", "kernel", "bytes", "ops",
                "GB/s", "ops/s");
    for (const RoofRow& r : roof) {
        const RooflineCounts c = roofline_counts(r.k);
        const double gbps = static_cast<double>(c.bytes_moved) / r.avx2_seconds / 1e9;
        const double ops = static_cast<double>(c.ops) / r.avx2_seconds;
        std::printf("%-16s %12llu %12llu %12.3f %14.3e\n", substrate_kernel_name(r.k),
                    static_cast<unsigned long long>(c.bytes_moved),
                    static_cast<unsigned long long>(c.ops), gbps, ops);
    }

    /* ---------------- Dispatch must not pick a grossly slower path -------- */
    /* apply_bivector_backend() caches its own 5-trial/100k-iteration CPU-time
     * microbenchmark; the timings above are an independent best-of-9 run. Two
     * independent microsecond-scale measurements on a shared host disagree by
     * well over 5% under load (this lane's gate run observed ~16%), so a tight
     * cross-check would be a coin flip, not a property. What is a real
     * property: the dispatched path is never grossly slower than the other,
     * and the choice is cached for the process. The dispatched entry point's
     * bit-identity to the scalar oracle is checked just below as a hard
     * assertion. */
    const ApplyBackend chosen = apply_bivector_backend();
    const bool dispatch_is_avx2 = (chosen == ApplyBackend::Avx2);
    const double chosen_us = (dispatch_is_avx2 ? apply_v : apply_s) * 1e6;
    const double other_us  = (dispatch_is_avx2 ? apply_s : apply_v) * 1e6;
    const double inversion = other_us > 0.0 ? chosen_us / other_us : 0.0;
    std::printf("\napply_bivector dispatch -> %s  (measured scalar %.4f us, avx2 %.4f us, "
                "chosen/other %.3fx)\n",
                apply_backend_name(chosen), apply_s * 1e6, apply_v * 1e6, inversion);
    CHECK(inversion <= 2.0);
    CHECK(apply_bivector_backend() == chosen);
    /* The dispatched entry point is bit-identical to the scalar oracle. */
    {
        int32_t od[kAxes], os[kAxes];
        apply_bivector(B, v0, od);
        apply_bivector_scalar(B, v0, os);
        for (uint32_t i = 0; i < kAxes; ++i) CHECK(od[i] == os[i]);
    }
}

/* ---------------------------------------------------------------------------
 * Locality: 4096 random points (5-bit per axis). Sort each point set by the
 * curve key and measure the mean coordinate-space step between consecutive
 * points -- the smaller the step, the more spatial locality a fixed-size
 * cache line covering a key range has. Lower is better for every column.
 * ------------------------------------------------------------------------- */
void test_locality() {
    constexpr uint32_t kPts = 4096;
    std::vector<std::array<uint8_t, kAxes>> pts(kPts);
    for (auto& p : pts) {
        for (auto& c : p) c = static_cast<uint8_t>(splitmix64() & 31u);
    }

    struct Enc {
        const char* name;
        uint64_t (*fn)(const uint8_t*);
    };
    const Enc encs[3] = {
        {"mixed-radix", pack_12d},
        {"morton", morton_encode},
        {"hilbert", hilbert_encode},
    };

    std::printf("\n%-16s %12s %12s %12s\n", "curve", "mean_L1", "mean_Linf",
                "mean_Hamming");
    for (const Enc& e : encs) {
        std::vector<std::pair<uint64_t, uint32_t>> order(kPts);
        for (uint32_t i = 0; i < kPts; ++i) order[i] = {e.fn(pts[i].data()), i};
        std::sort(order.begin(), order.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });

        double l1 = 0.0, linf = 0.0, ham = 0.0;
        for (uint32_t k = 1; k < kPts; ++k) {
            const auto& a = pts[order[k - 1].second];
            const auto& b = pts[order[k].second];
            uint32_t sum = 0, maxd = 0, chg = 0;
            for (uint32_t ax = 0; ax < kAxes; ++ax) {
                const uint32_t d = (a[ax] > b[ax]) ? (a[ax] - b[ax]) : (b[ax] - a[ax]);
                sum += d;
                if (d > maxd) maxd = d;
                if (d != 0) ++chg;
            }
            l1 += static_cast<double>(sum);
            linf += static_cast<double>(maxd);
            ham += static_cast<double>(chg);
        }
        const double n = static_cast<double>(kPts - 1);
        std::printf("%-16s %12.3f %12.3f %12.3f\n", e.name, l1 / n, linf / n, ham / n);
    }
}

/* ---------------------------------------------------------- artifact emit --
 * `--emit-json <dir>` writes the exact raw artifact certify-v1's G12 probe
 * consumes (dims.json) into <dir>. Every value is measured by this run;
 * nothing is written when an assertion failed (the process still exits
 * non-zero), so a failed run can never be classified PASS. */
std::string json_number(double value) {
    char buffer[64];
    std::snprintf(buffer, sizeof buffer, "%.17g", value);
    return buffer;
}

bool write_g12_dims_artifact(const std::filesystem::path& dir) {
    const auto jb = [](bool value) { return std::string(value ? "true" : "false"); };
    std::string body = "{";
    /* G12 probe keys (certify_receipts.cpp probe_g12). */
    body += "\"effective_dim_2d\":" + json_number(g_dims.effective_dim_2d);
    body += ",\"effective_dim_3d\":" + json_number(g_dims.effective_dim_3d);
    /* 5-estimator Effective-Dimension Metrology, 2-D plane reference run. */
    body += ",\"participation_ratio\":" + json_number(g_dims.participation_ratio);
    body += ",\"stable_rank\":" + json_number(g_dims.stable_rank);
    body += ",\"pca_95\":" + std::to_string(g_dims.pca_95);
    body += ",\"pca_99\":" + std::to_string(g_dims.pca_99);
    body += ",\"levina_bickel_mle\":" + json_number(g_dims.levina_bickel_mle);
    body += ",\"grassberger_procaccia\":" + json_number(g_dims.grassberger_procaccia);
    /* Same estimators on the 3-D box control. */
    body += ",\"participation_ratio_3d\":" + json_number(g_dims.participation_ratio_3d);
    body += ",\"stable_rank_3d\":" + json_number(g_dims.stable_rank_3d);
    body += ",\"pca_95_3d\":" + std::to_string(g_dims.pca_95_3d);
    body += ",\"pca_99_3d\":" + std::to_string(g_dims.pca_99_3d);
    body += ",\"levina_bickel_mle_3d\":" + json_number(g_dims.levina_bickel_mle_3d);
    body += ",\"grassberger_procaccia_3d\":" + json_number(g_dims.grassberger_procaccia_3d);
    /* The module's own mandatory negative controls + fail-closed flag. */
    body += ",\"neg_ctrl_2d_pr\":" + json_number(g_dims.neg_ctrl_2d_pr);
    body += ",\"neg_ctrl_3d_pr\":" + json_number(g_dims.neg_ctrl_3d_pr);
    body += ",\"neg_ctrl_12d_pr\":" + json_number(g_dims.neg_ctrl_12d_pr);
    body += ",\"isotropic_12d_pr\":" + json_number(g_dims.isotropic_12d_pr);
    body += ",\"passed_negative_controls\":" + jb(g_dims.passed_negative_controls);
    body += ",\"control_verdict_red\":" + jb(g_dims.control_verdict_red);
    body += ",\"typed_absence\":" + jb(g_dims.typed_absence);
    body += ",\"plane_samples\":" + std::to_string(g_dims.plane_samples);
    body += ",\"box_samples\":" + std::to_string(g_dims.box_samples);
    body += ",\"substrate_failures\":" + std::to_string(g_failures);
    body += "}";

    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const std::filesystem::path path = dir / "dims.json";
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::printf("test_substrate12d: cannot write %s\n", path.string().c_str());
        return false;
    }
    out << body << "\n";
    out.flush();
    if (!out) {
        std::printf("test_substrate12d: write failed for %s\n", path.string().c_str());
        return false;
    }
    std::printf("G12 artifacts: %s\n", path.string().c_str());
    return true;
}

} // namespace

int main(int argc, char** argv) {
    std::string emit_dir;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--emit-json" && i + 1 < argc) {
            emit_dir = argv[++i];
        } else {
            std::printf("usage: %s [--emit-json <dir>]\n", argv[0]);
            return 2;
        }
    }

    test_counts();
    test_index_encoders();
    test_bivector();
    test_tensor_slots();
    test_subspaces();
    test_fwht();
    test_mobius();
    test_curvature();
    test_determinism();
    test_layout();
    test_effective_dimension_controls();
    test_rotor12();
    test_bit_parity_zero_ulp();
    test_kernel_bench();
    test_locality();

    if (!emit_dir.empty()) {
        if (g_failures == 0) {
            if (!write_g12_dims_artifact(emit_dir)) return 1;
        } else {
            std::printf("test_substrate12d: not writing G12 artifacts: %d failure(s)\n",
                        g_failures);
        }
    }

    if (g_failures == 0) {
        std::printf("test_substrate12d: all checks passed\n");
        return 0;
    }
    std::printf("test_substrate12d: %d check(s) failed\n", g_failures);
    return 1;
}
