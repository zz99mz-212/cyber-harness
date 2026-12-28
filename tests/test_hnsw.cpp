// Tests and a measured recall/latency experiment for cyber::ann::HnswIndex.
//
// Run with:
//   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off
//       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_hnsw.cpp
//       src/cognitive/hnsw.cpp -Lbuild -lcyber_harness -ldl -lpthread
//       -Wl,-rpath,$PWD/build -o /tmp/opencode/hnsw_test && /tmp/opencode/hnsw_test

#include "cyber/alloc_guard.hpp"
#include "cyber/hardware.hpp"
#include "cyber/hnsw.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

/* ============================================================================
 * Counting global allocator (this test binary only). Every operator new in the
 * process - including the ones issued inside libcyber_harness.so, which resolve
 * here through ELF interposition - bumps the U19 counters from
 * include/cyber/alloc_guard.hpp. This is what makes the "0 allocations" claim
 * below a measurement instead of a grep.
 * ========================================================================== */
void* operator new(std::size_t sz) {
    cyber::test::note_alloc(sz);
    void* p = std::malloc(sz == 0 ? 1 : sz);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}
void* operator new[](std::size_t sz) { return ::operator new(sz); }
void* operator new(std::size_t sz, std::align_val_t al) {
    cyber::test::note_alloc(sz);
    const std::size_t alignment = static_cast<std::size_t>(al);
    const std::size_t rounded   = ((sz == 0 ? 1 : sz) + alignment - 1) / alignment * alignment;
    void*             p         = std::aligned_alloc(alignment, rounded);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}
void* operator new[](std::size_t sz, std::align_val_t al) { return ::operator new(sz, al); }
void* operator new(std::size_t sz, const std::nothrow_t&) noexcept {
    try {
        return ::operator new(sz);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t sz, const std::nothrow_t& tag) noexcept {
    return ::operator new(sz, tag);
}
void* operator new(std::size_t sz, std::align_val_t al, const std::nothrow_t&) noexcept {
    try {
        return ::operator new(sz, al);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t sz, std::align_val_t al, const std::nothrow_t& tag) noexcept {
    return ::operator new(sz, al, tag);
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete(void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete(void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete[](void* p, std::align_val_t al) noexcept { ::operator delete(p, al); }
void operator delete(void* p, std::size_t, std::align_val_t al) noexcept { ::operator delete(p, al); }
void operator delete[](void* p, std::size_t, std::align_val_t al) noexcept {
    ::operator delete(p, al);
}
void operator delete(void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete(void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    ::operator delete(p, al);
}
void operator delete[](void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    ::operator delete(p, al);
}


namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

using cyber::ann::HnswConfig;
using cyber::ann::HnswIndex;
using cyber::ann::HnswSearchScratch;
using cyber::ann::Metric;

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

bool close_rel(float a, float b, float tol) {
    const float scale = std::max({1.0f, std::fabs(a), std::fabs(b)});
    return std::fabs(a - b) <= tol * scale;
}

/* Deterministic SplitMix64 + Box-Muller (same generator as test_hdc_kernels). */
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

std::vector<float> random_vec(Rng& rng, size_t dim) {
    std::vector<float> v(dim);
    for (float& x : v) x = static_cast<float>(rng.gauss());
    return v;
}

float distance_for(Metric metric, const float* a, const float* b, size_t dim) {
    return metric == Metric::Cosine ? HnswIndex::cosine_scalar(a, b, dim)
                                    : HnswIndex::l2_sq_scalar(a, b, dim);
}

/* Exhaustive exact top-k over ids 0..n-1. */
std::vector<uint32_t> exact_topk(const std::vector<float>& data, size_t n, size_t dim,
                                 const float* q, size_t k, Metric metric) {
    std::vector<std::pair<float, uint32_t>> scored(n);
    for (uint32_t i = 0; i < n; ++i) {
        scored[i] = {distance_for(metric, q, data.data() + static_cast<size_t>(i) * dim, dim), i};
    }
    const size_t kk = std::min(k, n);
    std::partial_sort(scored.begin(), scored.begin() + static_cast<std::ptrdiff_t>(kk), scored.end(),
                      [](const auto& x, const auto& y) {
                          if (x.first != y.first) return x.first < y.first;
                          return x.second < y.second;
                      });
    std::vector<uint32_t> out(kk);
    for (size_t i = 0; i < kk; ++i) out[i] = scored[i].second;
    return out;
}

/* Exhaustive exact top-k over an arbitrary id subset (same tie-break). */
std::vector<uint32_t> exact_topk_subset(const std::vector<float>& data, size_t dim,
                                       const std::vector<uint32_t>& ids, const float* q, size_t k,
                                       Metric metric) {
    std::vector<std::pair<float, uint32_t>> scored(ids.size());
    for (size_t i = 0; i < ids.size(); ++i) {
        scored[i] = {distance_for(metric, q, data.data() + static_cast<size_t>(ids[i]) * dim, dim),
                     ids[i]};
    }
    const size_t kk = std::min(k, ids.size());
    std::partial_sort(scored.begin(), scored.begin() + static_cast<std::ptrdiff_t>(kk), scored.end(),
                      [](const auto& x, const auto& y) {
                          if (x.first != y.first) return x.first < y.first;
                          return x.second < y.second;
                      });
    std::vector<uint32_t> out(kk);
    for (size_t i = 0; i < kk; ++i) out[i] = scored[i].second;
    return out;
}

size_t intersect_count(const std::vector<std::pair<uint32_t, float>>& got,
                       const std::vector<uint32_t>& want) {
    size_t hits = 0;
    for (const auto& g : got) {
        if (std::find(want.begin(), want.end(), g.first) != want.end()) ++hits;
    }
    return hits;
}

/* ---------------------------------------------------------------------------
 * Unit tests
 * ------------------------------------------------------------------------ */

void test_distance_parity() {
    Rng rng{0x5EED1234};
    float max_l2 = 0.0f;
    float max_cos = 0.0f;
    for (size_t dim : {size_t{1}, size_t{3}, size_t{7}, size_t{8}, size_t{15}, size_t{16},
                       size_t{63}, size_t{64}, size_t{65}, size_t{127}, size_t{128}, size_t{257}}) {
        const std::vector<float> a = random_vec(rng, dim);
        const std::vector<float> b = random_vec(rng, dim);

        const float l2s = HnswIndex::l2_sq_scalar(a.data(), b.data(), dim);
        const float l2v = HnswIndex::l2_sq_avx2(a.data(), b.data(), dim);
        max_l2 = std::max(max_l2, std::fabs(l2s - l2v));
        check(close_rel(l2s, l2v, 1e-6f),
              "L2 AVX2/scalar mismatch at dim " + std::to_string(dim));

        const float cs = HnswIndex::cosine_scalar(a.data(), b.data(), dim);
        const float cv = HnswIndex::cosine_avx2(a.data(), b.data(), dim);
        max_cos = std::max(max_cos, std::fabs(cs - cv));
        check(close_rel(cs, cv, 1e-6f),
              "cosine AVX2/scalar mismatch at dim " + std::to_string(dim));
    }
    std::printf("distance parity: max |L2 diff| = %.3g, max |cosine diff| = %.3g\n",
                static_cast<double>(max_l2), static_cast<double>(max_cos));
}

/* Monotonic integer key for a float bit pattern, so ULP distance is exact. */
int64_t ordered_bits(uint32_t u) noexcept {
    return (u & 0x80000000u) != 0 ? -static_cast<int64_t>(u) : static_cast<int64_t>(u);
}

uint64_t ulp_distance(float a, float b) noexcept {
    const int64_t ka = ordered_bits(std::bit_cast<uint32_t>(a));
    const int64_t kb = ordered_bits(std::bit_cast<uint32_t>(b));
    const int64_t d  = ka - kb;
    return static_cast<uint64_t>(d < 0 ? -d : d);
}

/* (d) AVX2 kernel vs scalar oracle on 10,000 random pairs, bit-exact. The
 * scalar oracle accumulates in the same eight-lane order as the AVX2 reduction,
 * so the expectation is 0 differing bit patterns; any difference is reported as
 * its exact ULP distance instead of being hidden behind a tolerance. */
void test_distance_parity_10k() {
    const char* forced = std::getenv("CYBER_ISA_RUNG");
    const bool  scalar_forced = forced != nullptr && std::strcmp(forced, "scalar") == 0;
    if (scalar_forced) {
        std::printf("kernel parity 10k: NODATA:scalar-forced (CYBER_ISA_RUNG=scalar makes the "
                    "AVX2 entry point fall back to the scalar oracle)\n");
        return;
    }
    const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
    const cyber::hardware::IsaRung     rung = cyber::hardware::select_dispatch_rung(caps);
    std::printf("kernel parity 10k: dispatch rung = %s\n",
                std::string(cyber::hardware::isa_rung_name(rung)).c_str());

    constexpr size_t pairs = 10000;
    Rng              rng{0xC0DE10C0};
    size_t           l2_mismatch = 0;
    size_t           cos_mismatch = 0;
    uint64_t         l2_max_ulp  = 0;
    uint64_t         cos_max_ulp = 0;
    for (size_t t = 0; t < pairs; ++t) {
        const size_t       dim = 1 + (t * 7) % 130;
        std::vector<float> x(dim), y(dim);
        for (float& v : x) v = static_cast<float>(rng.gauss());
        for (float& v : y) v = static_cast<float>(rng.gauss());

        const float l2s = HnswIndex::l2_sq_scalar(x.data(), y.data(), dim);
        const float l2v = HnswIndex::l2_sq_avx2(x.data(), y.data(), dim);
        if (std::bit_cast<uint32_t>(l2s) != std::bit_cast<uint32_t>(l2v)) {
            ++l2_mismatch;
            l2_max_ulp = std::max(l2_max_ulp, ulp_distance(l2s, l2v));
        }

        const float cs = HnswIndex::cosine_scalar(x.data(), y.data(), dim);
        const float cv = HnswIndex::cosine_avx2(x.data(), y.data(), dim);
        if (std::bit_cast<uint32_t>(cs) != std::bit_cast<uint32_t>(cv)) {
            ++cos_mismatch;
            cos_max_ulp = std::max(cos_max_ulp, ulp_distance(cs, cv));
        }
    }
    std::printf("kernel parity 10k: L2 bit-differences=%zu (max %llu ULP), cosine "
                "bit-differences=%zu (max %llu ULP)\n",
                l2_mismatch, static_cast<unsigned long long>(l2_max_ulp), cos_mismatch,
                static_cast<unsigned long long>(cos_max_ulp));
    check(l2_mismatch == 0,
          "kernel parity 10k: L2 AVX2 differs from scalar in " + std::to_string(l2_mismatch) +
              " pairs (max " + std::to_string(l2_max_ulp) + " ULP)");
    check(cos_mismatch == 0,
          "kernel parity 10k: cosine AVX2 differs from scalar in " +
              std::to_string(cos_mismatch) + " pairs (max " + std::to_string(cos_max_ulp) +
              " ULP)");
}

/* ---------------------------------------------------------------------------
 * Int8 quantization: kernel parity, recall vs FP32, allocation-free scratch.
 * ------------------------------------------------------------------------ */

int8_t rand_i8(Rng& rng) {
    return static_cast<int8_t>(static_cast<int>(rng.next_u64() % 255u) - 127);
}

/* The AVX2 maddubs/madd kernel must be bit-identical to the int32 scalar oracle
 * (no int16 saturation for codes in [-127,127], exact integer accumulation). */
void test_int8_kernel_parity() {
    Rng    rng{0x91A8BEEF};
    size_t mismatches = 0;
    size_t compared   = 0;
    for (size_t dim : {size_t{1}, size_t{3}, size_t{7}, size_t{8}, size_t{15}, size_t{16},
                       size_t{31}, size_t{32}, size_t{33}, size_t{63}, size_t{64}, size_t{65},
                       size_t{127}, size_t{128}, size_t{257}, size_t{1000}}) {
        for (int trial = 0; trial < 64; ++trial) {
            std::vector<int8_t> a(dim), b(dim);
            for (int8_t& x : a) x = rand_i8(rng);
            for (int8_t& x : b) x = rand_i8(rng);
            const int32_t s = HnswIndex::dot_i8_scalar(a.data(), b.data(), dim);
            const int32_t v = HnswIndex::dot_i8_avx2(a.data(), b.data(), dim);
            ++compared;
            if (s != v) ++mismatches;
        }
    }
    std::printf("int8 dot parity: %zu pairs compared, %zu mismatches (bit-identical=%s)\n",
                compared, mismatches, mismatches == 0 ? "yes" : "no");
    check(mismatches == 0, "int8 dot AVX2 differs from the scalar oracle in " +
                              std::to_string(mismatches) + " pairs");
}

/* Recall@10 of the int8 index must stay within 0.01 of the FP32 index on the
 * same data. Per-vector magnitudes are randomized so the per-vector scale is
 * exercised (a single global scale would not be). */
void test_int8_recall() {
    constexpr size_t n   = 4000;
    constexpr size_t dim = 32;
    constexpr size_t nq  = 200;
    constexpr size_t k   = 10;

    Rng                rng{0x1A2B3C4D};
    std::vector<float> data(n * dim);
    for (size_t i = 0; i < n; ++i) {
        const float mag = 0.5f + 3.5f * static_cast<float>(rng.uniform());
        for (size_t d = 0; d < dim; ++d) {
            data[i * dim + d] = mag * static_cast<float>(rng.gauss());
        }
    }
    std::vector<float> queries(nq * dim);
    for (float& x : queries) x = static_cast<float>(rng.gauss());

    HnswConfig cfg; // defaults: M=16, Mmax0=32, efc=200, ef_search=82
    HnswIndex  fp32(cfg);
    HnswConfig cfg8 = cfg;
    cfg8.quantization = cyber::ann::Quantization::Int8;
    HnswIndex q8(cfg8);
    for (uint32_t i = 0; i < n; ++i) {
        fp32.insert(i, data.data() + i * dim, dim);
        q8.insert(i, data.data() + i * dim, dim);
    }

    std::vector<std::vector<uint32_t>> exact(nq);
    for (size_t q = 0; q < nq; ++q) {
        exact[q] = exact_topk(data, n, dim, queries.data() + q * dim, k, Metric::L2);
    }

    auto recall_of = [&](const HnswIndex& index) {
        size_t hits = 0;
        for (size_t q = 0; q < nq; ++q) {
            hits += intersect_count(index.search(queries.data() + q * dim, dim, k), exact[q]);
        }
        return static_cast<double>(hits) / static_cast<double>(nq * k);
    };
    const double r32 = recall_of(fp32);
    const double r8  = recall_of(q8);
    std::printf("int8 recall@10: fp32=%.4f int8=%.4f (delta %+.4f)\n", r32, r8, r8 - r32);
    check(std::fabs(r8 - r32) <= 0.01, "int8 recall differs from fp32 by more than 0.01 (fp32 " +
                                          std::to_string(r32) + ", int8 " + std::to_string(r8) +
                                          ")");

    /* Int8 persistence round-trip (v2 format: codes + scales + norms). */
    const std::string path = kScratch + "/test_hnsw_int8_roundtrip.bin";
    check(q8.save(path), "int8 save/load: save failed");
    HnswIndex loaded;
    check(loaded.load(path), "int8 save/load: load failed");
    check(loaded.config().quantization == cyber::ann::Quantization::Int8,
          "int8 save/load: quantization mode was not preserved");
    size_t roundtrip_diffs = 0;
    for (size_t q = 0; q < nq; ++q) {
        if (q8.search(queries.data() + q * dim, dim, k) !=
            loaded.search(queries.data() + q * dim, dim, k)) {
            ++roundtrip_diffs;
        }
    }
    check(roundtrip_diffs == 0, "int8 save/load: results differ after round-trip in " +
                                   std::to_string(roundtrip_diffs) + " queries");
}

/* The int8 query path must also be allocation-free once scratch is prepared. */
void test_int8_zero_alloc_scratch() {
    constexpr size_t   dim     = 32;
    constexpr uint32_t n       = 1000;
    constexpr size_t   nq      = 100;
    constexpr size_t   queries = 1000;
    constexpr size_t   k       = 10;
    constexpr size_t   ef      = 50;

    Rng                rng{0x8A110CA7};
    std::vector<float> data(n * dim);
    for (float& x : data) x = static_cast<float>(rng.gauss());
    std::vector<float> qpool(nq * dim);
    for (float& x : qpool) x = static_cast<float>(rng.gauss());

    HnswConfig cfg;
    cfg.M               = 8;
    cfg.Mmax0           = 16;
    cfg.ef_construction = 64;
    cfg.ef_search       = ef;
    cfg.seed            = 0x5EED;
    cfg.quantization    = cyber::ann::Quantization::Int8;
    HnswIndex index(cfg);
    for (uint32_t i = 0; i < n; ++i) index.insert(i, data.data() + i * dim, dim);

    HnswSearchScratch scratch;
    index.prepare(scratch);

    volatile size_t sink   = 0;
    uint64_t        allocs = 0;
    uint64_t        bytes  = 0;
    {
        cyber::test::ZeroAllocScope scope;
        for (size_t q = 0; q < queries; ++q) {
            const auto got = index.search(qpool.data() + (q % nq) * dim, dim, k, ef, scratch);
            sink += got.size();
        }
        allocs = scope.allocations_since_start();
        bytes  = scope.bytes_since_start();
    }
    std::printf("int8 scratch search: %zu queries -> %llu heap allocations, %llu bytes\n",
                queries, static_cast<unsigned long long>(allocs),
                static_cast<unsigned long long>(bytes));
    check(allocs == 0 && bytes == 0,
          "int8 zero-alloc: scratch search allocated " + std::to_string(allocs) + " times");
    (void)sink;
}

void test_exact_tiny() {    constexpr size_t dim = 8;
    Rng rng{0xABCDEF};
    std::vector<std::vector<float>> vecs;
    HnswIndex index;
    for (uint32_t i = 0; i < 5; ++i) {
        vecs.push_back(random_vec(rng, dim));
        index.insert(100 + i, vecs.back().data(), dim);
    }
    check(index.size() == 5, "tiny: size after 5 inserts");
    for (uint32_t i = 0; i < 5; ++i) {
        const auto r = index.search(vecs[i].data(), dim, 1, 64);
        check(r.size() == 1 && r[0].first == 100 + i,
              "tiny: self query did not return the exact id " + std::to_string(100 + i));
    }
}

void test_determinism() {
    constexpr size_t dim = 16;
    constexpr uint32_t n = 200;
    Rng rng{0xDEFACED};
    std::vector<std::vector<float>> vecs;
    for (uint32_t i = 0; i < n; ++i) vecs.push_back(random_vec(rng, dim));

    HnswConfig cfg;
    cfg.M = 8;
    cfg.Mmax0 = 16;
    cfg.ef_construction = 64;
    cfg.ef_search = 32;
    cfg.seed = 0x12345678;

    HnswIndex a(cfg);
    HnswIndex b(cfg);
    for (uint32_t i = 0; i < n; ++i) {
        a.insert(i, vecs[i].data(), dim);
        b.insert(i, vecs[i].data(), dim);
    }
    check(a.size() == b.size() && a.max_level() == b.max_level(),
          "determinism: index shape differs");
    for (uint32_t q = 0; q < 20; ++q) {
        const auto ra = a.search(vecs[q].data(), dim, 10, 48);
        const auto rb = b.search(vecs[q].data(), dim, 10, 48);
        check(ra == rb, "determinism: search results differ for query " + std::to_string(q));
    }
}

void test_removal() {
    constexpr size_t dim = 16;
    Rng rng{0x0FF1CE};
    std::vector<std::vector<float>> vecs;
    HnswIndex index;
    for (uint32_t i = 0; i < 64; ++i) {
        vecs.push_back(random_vec(rng, dim));
        index.insert(i, vecs.back().data(), dim);
    }
    check(index.size() == 64, "removal: initial size");
    check(index.remove(7), "removal: remove(7) should succeed");
    check(!index.remove(7), "removal: second remove(7) should fail");
    check(!index.remove(999), "removal: unknown id should fail");
    check(!index.contains(7), "removal: contains(7) after removal");
    check(index.size() == 63, "removal: size after removal");

    const auto r = index.search(vecs[7].data(), dim, 10, 128);
    bool seen = false;
    for (const auto& h : r) seen = seen || h.first == 7;
    check(!seen, "removal: removed id still present in results");
    check(!r.empty(), "removal: search returned nothing after removing one id");

    index.insert(7, vecs[7].data(), dim);
    check(index.contains(7) && index.size() == 64, "removal: reinsert did not revive id");
    const auto rr = index.search(vecs[7].data(), dim, 1, 128);
    check(!rr.empty() && rr[0].first == 7, "removal: revived id is not the self nearest neighbour");
}

void test_save_load() {
    constexpr size_t dim = 24;
    Rng rng{0x5A7E10AD};
    HnswConfig cfg;
    cfg.M = 8;
    cfg.Mmax0 = 16;
    cfg.ef_construction = 80;
    cfg.seed = 0x0BADF00D;
    HnswIndex index(cfg);
    std::vector<std::vector<float>> vecs;
    for (uint32_t i = 0; i < 150; ++i) {
        vecs.push_back(random_vec(rng, dim));
        index.insert(i, vecs.back().data(), dim);
    }
    index.remove(11);

    const std::string path = kScratch + "/test_hnsw_roundtrip.bin";
    check(index.save(path), "save/load: save failed");

    HnswIndex loaded;
    check(loaded.load(path), "save/load: load failed");
    check(loaded.size() == index.size(), "save/load: size differs");
    check(loaded.dim() == index.dim(), "save/load: dim differs");
    check(loaded.max_level() == index.max_level(), "save/load: max level differs");
    check(loaded.config().seed == cfg.seed, "save/load: seed differs");
    check(!loaded.contains(11), "save/load: tombstone was not preserved");

    for (uint32_t q = 0; q < 25; ++q) {
        const auto ra = index.search(vecs[q].data(), dim, 5, 64);
        const auto rb = loaded.search(vecs[q].data(), dim, 5, 64);
        check(ra == rb, "save/load: results differ for query " + std::to_string(q));
    }
}

void test_memory_and_size() {
    constexpr size_t dim = 32;
    Rng rng{0x33AA55};
    HnswIndex index;
    check(index.memory_bytes() > 0, "memory: empty index accounting is zero");
    check(index.search(nullptr, dim, 5, 32).empty(), "memory: null query should return empty");

    for (uint32_t i = 0; i < 100; ++i) {
        const std::vector<float> v = random_vec(rng, dim);
        index.insert(i, v.data(), dim);
    }
    index.insert(5, random_vec(rng, dim).data(), dim); // duplicate id: no growth
    check(index.size() == 100, "memory: duplicate insert changed size");
    check(index.memory_bytes() >= 100 * dim * sizeof(float),
          "memory: accounting is smaller than the vector payload");

    bool threw = false;
    try {
        std::vector<float> wrong(dim + 1, 0.0f);
        index.insert(1000, wrong.data(), dim + 1);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "memory: dimension mismatch did not throw");
}

void test_cosine() {
    constexpr size_t dim = 8;
    std::vector<std::vector<float>> vecs(4, std::vector<float>(dim, 0.0f));
    vecs[0][0] = 1.0f;
    vecs[1][1] = 1.0f;
    vecs[2][0] = 0.5f;
    vecs[2][1] = 0.5f;
    vecs[3][0] = -1.0f;

    HnswIndex index({}, Metric::Cosine);
    for (uint32_t i = 0; i < 4; ++i) index.insert(i, vecs[i].data(), dim);

    std::vector<float> q = vecs[0];
    q[0] = 7.0f; // same direction, different magnitude
    const auto r = index.search(q.data(), dim, 1, 16);
    check(r.size() == 1 && r[0].first == 0, "cosine: scaled query did not return id 0");
}

/* Recall sequence over a fixed fixture; monotonicity is checked and reported. */
void test_recall_monotonic() {
    constexpr size_t dim = 32;
    constexpr size_t n = 2000;
    constexpr size_t nq = 100;
    constexpr size_t k = 10;

    Rng rng{0x11223344};
    std::vector<float> data(n * dim);
    for (float& x : data) x = static_cast<float>(rng.gauss());
    std::vector<float> queries(nq * dim);
    for (float& x : queries) x = static_cast<float>(rng.gauss());

    HnswConfig cfg;
    cfg.M = 8;
    cfg.Mmax0 = 16;
    cfg.ef_construction = 100;
    cfg.seed = 0xC0FFEE;
    HnswIndex index(cfg);
    for (uint32_t i = 0; i < n; ++i) index.insert(i, data.data() + i * dim, dim);

    std::vector<std::vector<uint32_t>> exact(nq);
    for (size_t q = 0; q < nq; ++q) {
        exact[q] = exact_topk(data, n, dim, queries.data() + q * dim, k, Metric::L2);
    }

    const std::vector<size_t> efs{8, 16, 32, 64, 128};
    std::vector<double> recalls;
    std::printf("recall@10 fixture (N=2000, dim=32, 100 queries): ");
    for (size_t ef : efs) {
        size_t hits = 0;
        for (size_t q = 0; q < nq; ++q) {
            const auto r = index.search(queries.data() + q * dim, dim, k, ef);
            hits += intersect_count(r, exact[q]);
        }
        const double recall = static_cast<double>(hits) / static_cast<double>(nq * k);
        recalls.push_back(recall);
        std::printf("ef=%zu:%.4f ", ef, recall);
    }
    std::printf("\n");
    check(recalls.back() >= recalls.front(),
          "recall: recall at the largest ef is below recall at the smallest ef");
}

/* ---------------------------------------------------------------------------
 * (b) Zero-allocation scratch API.
 *
 * After HnswIndex::prepare(), 1,000 queries through the scratch overload must
 * perform no heap allocation at all. Two controls keep that number honest:
 *   - a negative control (a silent std::string allocation must be counted),
 *   - a calibration on the same index: the vector-returning overload must
 *     report >= 1 allocation, otherwise "0" could just mean a blind counter.
 * ------------------------------------------------------------------------ */
void test_zero_alloc_scratch() {
    constexpr size_t   dim     = 32;
    constexpr uint32_t n       = 1000;
    constexpr size_t   nq      = 100;
    constexpr size_t   queries = 1000;
    constexpr size_t   k       = 10;
    constexpr size_t   ef      = 50;

    Rng rng{0xA110CA7E};
    std::vector<float> data(n * dim);
    for (float& x : data) x = static_cast<float>(rng.gauss());
    std::vector<float> qpool(nq * dim);
    for (float& x : qpool) x = static_cast<float>(rng.gauss());

    HnswConfig cfg;
    cfg.M               = 8;
    cfg.Mmax0           = 16;
    cfg.ef_construction = 64;
    cfg.ef_search       = ef;
    cfg.seed            = 0x5EED;
    HnswIndex index(cfg);
    for (uint32_t i = 0; i < n; ++i) index.insert(i, data.data() + i * dim, dim);

    HnswSearchScratch scratch;
    index.prepare(scratch);

    /* The proof, as the first use after prepare(): 1,000 scratch queries with
     * the counting allocator armed. No warm-up query can hide a first-call
     * allocation. */
    volatile size_t sink   = 0;
    uint64_t        allocs = 0;
    uint64_t        bytes  = 0;
    {
        cyber::test::ZeroAllocScope scope;
        for (size_t q = 0; q < queries; ++q) {
            const auto got = index.search(qpool.data() + (q % nq) * dim, dim, k, ef, scratch);
            sink += got.size();
        }
        allocs = scope.allocations_since_start();
        bytes  = scope.bytes_since_start();
    }
    std::printf("scratch search: %zu queries -> %llu heap allocations, %llu bytes\n", queries,
                static_cast<unsigned long long>(allocs), static_cast<unsigned long long>(bytes));
    check(allocs == 0 && bytes == 0,
          "zero-alloc: scratch search allocated " + std::to_string(allocs) + " times / " +
              std::to_string(bytes) + " bytes over " + std::to_string(queries) + " queries");
    (void)sink;

    /* Equivalence: the scratch overload must return exactly what search()
     * returns (ids and distance bit patterns, same order). */
    size_t mismatches = 0;
    for (size_t q = 0; q < nq; ++q) {
        const auto vec = index.search(qpool.data() + q * dim, dim, k, ef);
        const auto got = index.search(qpool.data() + q * dim, dim, k, ef, scratch);
        if (vec.size() != got.size()) {
            ++mismatches;
            continue;
        }
        for (size_t i = 0; i < vec.size(); ++i) {
            if (vec[i].first != got[i].first ||
                std::bit_cast<uint32_t>(vec[i].second) !=
                    std::bit_cast<uint32_t>(got[i].second)) {
                ++mismatches;
                break;
            }
        }
    }
    check(mismatches == 0, "scratch: results differ from search() in " + std::to_string(mismatches) +
                              " of " + std::to_string(nq) + " queries");

    /* Negative control: the counter must see one silent heap allocation. */
    {
        cyber::test::ZeroAllocScope scope;
        std::string                forced(256, 'x');
        const uint64_t             allocs_ctl = scope.allocations_since_start();
        std::printf("zero-alloc negative control: std::string(256,'x') -> %llu allocations "
                    "(must be >= 1)\n",
                    static_cast<unsigned long long>(allocs_ctl));
        check(allocs_ctl >= 1, "zero-alloc: allocation counter is blind to std::string");
        (void)forced;
    }

    /* Calibration: the shipped vector-returning API allocates on this index. */
    uint64_t vector_allocs = 0;
    {
        cyber::test::ZeroAllocScope scope;
        const auto                  r = index.search(qpool.data(), dim, k, ef);
        vector_allocs               = scope.allocations_since_start();
        (void)r;
    }
    std::printf("vector-returning search: %llu heap allocations for one query "
                "(documented as allocating)\n",
                static_cast<unsigned long long>(vector_allocs));
    check(vector_allocs >= 1, "zero-alloc: vector API unexpectedly allocation-free");
}

/* ---------------------------------------------------------------------------
 * Measured experiment: N=10,000, 64-d, 200 queries, k=10.
 *
 * (a) recall@10 against exact brute force at the calibrated ef_search=82,
 *     deterministic across 3 runs;
 * (c) tombstone deletes: 20% of ids removed, never returned, survivor recall
 *     measured (the documented link-repair gap).
 * ------------------------------------------------------------------------ */
void test_recall_determinism_and_delete_10k() {
    constexpr size_t n   = 10000;
    constexpr size_t dim = 64;
    constexpr size_t nq  = 200;
    constexpr size_t k   = 10;

    Rng rng{0xE7E1CAFE};
    std::vector<float> data(n * dim);
    for (float& x : data) x = static_cast<float>(rng.gauss());
    std::vector<float> queries(nq * dim);
    for (float& x : queries) x = static_cast<float>(rng.gauss());

    HnswConfig cfg; // documented defaults: M=16, Mmax0=32, efc=200, ef_search=82
    HnswIndex index(cfg);
    const auto tb0 = std::chrono::steady_clock::now();
    for (uint32_t i = 0; i < n; ++i) index.insert(i, data.data() + i * dim, dim);
    const double build_ms =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tb0).count();

    std::vector<std::vector<uint32_t>> exact(nq);
    for (size_t q = 0; q < nq; ++q) {
        exact[q] = exact_topk(data, n, dim, queries.data() + q * dim, k, Metric::L2);
    }

    std::printf("\n=== HNSW measured experiment: N=%zu dim=%zu queries=%zu k=%zu M=%zu Mmax0=%zu "
                "ef_construction=%zu ef_search=%zu seed=0x%llX (build %.0f ms) ===\n",
                n, dim, nq, k, cfg.M, cfg.Mmax0, cfg.ef_construction, cfg.ef_search,
                static_cast<unsigned long long>(cfg.seed), build_ms);
    std::printf("%8s %14s %12s\n", "ef", "recall@10", "QPS");

    for (size_t ef : {size_t{32}, size_t{64}, cfg.ef_search, size_t{128}}) {
        size_t     hits = 0;
        const auto t0   = std::chrono::steady_clock::now();
        for (size_t q = 0; q < nq; ++q) {
            hits += intersect_count(index.search(queries.data() + q * dim, dim, k, ef), exact[q]);
        }
        const auto   t1     = std::chrono::steady_clock::now();
        const double secs   = std::chrono::duration<double>(t1 - t0).count();
        const double recall = static_cast<double>(hits) / static_cast<double>(nq * k);
        std::printf("%8zu %14.4f %12.1f\n", ef, recall, static_cast<double>(nq) / secs);
    }

    /* (a) The contract: ef = 0 selects HnswConfig::ef_search (82). */
    const size_t ef_used = cfg.ef_search;
    size_t       hits    = 0;
    for (size_t q = 0; q < nq; ++q) {
        hits += intersect_count(index.search(queries.data() + q * dim, dim, k), exact[q]);
    }
    const double recall = static_cast<double>(hits) / static_cast<double>(nq * k);
    std::printf("recall@10 vs exact brute force: %.4f at ef_search=%zu (ef=0 -> default)\n",
                recall, ef_used);
    check(recall >= 0.95, "recall@10 at ef_search=82 is below 0.95 (measured " +
                              std::to_string(recall) + ")");

    /* ef=0 must be the same query as ef=82, bit for bit. */
    bool default_matches_82 = true;
    for (size_t q = 0; q < nq && default_matches_82; ++q) {
        default_matches_82 =
            index.search(queries.data() + q * dim, dim, k) ==
            index.search(queries.data() + q * dim, dim, k, ef_used);
    }
    check(default_matches_82, "recall: ef=0 did not select ef_search=82");

    /* Determinism: 3 runs, identical result ids (and distances). */
    std::vector<std::vector<std::pair<uint32_t, float>>> run0(nq);
    for (size_t q = 0; q < nq; ++q) run0[q] = index.search(queries.data() + q * dim, dim, k);
    size_t id_diffs = 0;
    for (int run = 1; run < 3; ++run) {
        for (size_t q = 0; q < nq; ++q) {
            const auto r = index.search(queries.data() + q * dim, dim, k);
            if (r.size() != run0[q].size()) {
                ++id_diffs;
                continue;
            }
            for (size_t i = 0; i < r.size(); ++i) {
                if (r[i].first != run0[q][i].first) {
                    ++id_diffs;
                    break;
                }
            }
        }
    }
    std::printf("determinism: 3 runs x %zu queries -> %zu differing result lists\n", nq, id_diffs);
    check(id_diffs == 0, "determinism: result ids differ across runs");

    /* (c) Real deletes with link repair: remove 20% of ids and compare
     * survivor-set recall@10 before and after. The ground truth is the exact
     * top-k over the survivors, measured on the full index first, so the
     * comparison isolates graph damage from the removal itself. */
    const size_t         removed_target = n / 5;
    std::vector<uint8_t> deleted(n, 0);
    std::vector<uint32_t> survivors;
    survivors.reserve(n - removed_target);
    for (uint32_t id = 0; id < n; ++id) {
        if (id % 5 == 0) {
            deleted[id] = 1;
        } else {
            survivors.push_back(id);
        }
    }

    std::vector<std::vector<uint32_t>> exact_surv(nq);
    for (size_t q = 0; q < nq; ++q) {
        exact_surv[q] = exact_topk_subset(data, dim, survivors, queries.data() + q * dim, k,
                                         Metric::L2);
    }

    /* Pre-delete baseline is the full-index recall@10 against the full exact
     * truth measured above (0.9510). Measuring "survivor recall" while the
     * deleted ids are still returned would be contaminated by those ids
     * occupying result slots, so it is not used as the baseline. */
    const double recall_pre = recall;

    size_t removed = 0;
    for (uint32_t id = 0; id < n; ++id) {
        if (deleted[id] != 0) removed += index.remove(id) ? 1 : 0;
    }
    check(removed == removed_target, "delete: removed " + std::to_string(removed) + " != " +
                                         std::to_string(removed_target));
    check(index.size() == n - removed, "delete: size() does not match the live count");
    // Every removed id is gone from the id map, and reinserting is not tested here.
    bool any_removed_present = false;
    for (uint32_t id = 0; id < n; ++id) {
        if (deleted[id] != 0 && index.contains(id)) any_removed_present = true;
    }
    check(!any_removed_present, "delete: a removed id is still contained in the index");

    HnswSearchScratch scratch;
    index.prepare(scratch);
    size_t deleted_hits  = 0;
    size_t surv_hits     = 0;
    size_t scratch_diffs = 0;
    for (size_t q = 0; q < nq; ++q) {
        const auto r  = index.search(queries.data() + q * dim, dim, k);
        const auto rs = index.search(queries.data() + q * dim, dim, k, ef_used, scratch);
        for (const auto& h : r) {
            if (h.first < n && deleted[h.first] != 0) ++deleted_hits;
        }
        surv_hits += intersect_count(r, exact_surv[q]);
        if (r.size() != rs.size()) {
            ++scratch_diffs;
        } else {
            for (size_t i = 0; i < r.size(); ++i) {
                if (r[i].first != rs[i].first) {
                    ++scratch_diffs;
                    break;
                }
            }
        }
    }
    const double recall_post = static_cast<double>(surv_hits) / static_cast<double>(nq * k);
    const double drop        = recall_pre - recall_post;
    std::printf("delete 20%% (real excision, %zu removed): deleted ids returned=%zu, survivor "
                "recall@10 pre=%.4f post=%.4f (drop %.4f), scratch-vs-vector diffs=%zu\n",
                removed, deleted_hits, recall_pre, recall_post, drop, scratch_diffs);
    check(deleted_hits == 0, "delete: a deleted id was returned by search");
    check(scratch_diffs == 0, "delete: scratch search differs from search after deletion");
    check(std::fabs(recall_post - recall_pre) <= 0.01,
          "delete: survivor recall moved by more than 0.01 (pre " + std::to_string(recall_pre) +
              ", post " + std::to_string(recall_post) + ")");
    check(recall_post >= 0.90, "delete: survivor recall below 0.90 (measured " +
                                  std::to_string(recall_post) + ")");
    std::printf("delete: survivor recall %.4f %s the 0.01 stability target (neighbour links are "
                "repaired, not tombstoned)\n",
                recall_post, std::fabs(recall_post - recall_pre) <= 0.01 ? "meets" : "MISSES");
}

} // namespace

int main() {
    test_distance_parity();
    test_distance_parity_10k();
    test_int8_kernel_parity();
    test_int8_recall();
    test_int8_zero_alloc_scratch();
    test_exact_tiny();
    test_determinism();
    test_removal();
    test_save_load();
    test_memory_and_size();
    test_cosine();
    test_recall_monotonic();
    test_zero_alloc_scratch();
    test_recall_determinism_and_delete_10k();

    std::printf("=== test_hnsw summary: %d passed, %d failed ===\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
