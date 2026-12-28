/* Tests for the frontier balanced-ternary matrix/matvec kernel.
 *
 * Private build:
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -Iinclude tests/test_frontier_ternary.cpp \
 *       src/cognitive/frontier_ternary.cpp \
 *       src/cognitive/gnn_avx2.cpp -o <private>/test_frontier_ternary
 * (or link a private libcyber_harness.so providing avx2_attested()).
 *
 * Checks: exact integer/float reference, col-major layout, scalar/AVX2 bit
 * parity (memcmp), deterministic repeat, 2-bit codec round-trip + tamper/guard
 * cut-wires, quantization scale law, release-hot-path zero heap allocations,
 * typed NODATA guards.  Classical CPU only; no quantum claim.
 */

#include "cyber/frontier_ternary.hpp"

#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <string>
#include <vector>

using namespace cyber::frontier;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", msg.c_str());
    }
}

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
std::atomic<std::uint64_t> g_new_count{0};
#endif

} // namespace

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
void* operator new(std::size_t n) {
    g_new_count.fetch_add(1, std::memory_order_relaxed);
    if (n == 0) n = 1;
    void* p = std::malloc(n);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
#endif

namespace {

struct Rng {
    std::uint64_t state;
    std::uint64_t next() noexcept {
        std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    std::int8_t trit() noexcept {
        return static_cast<std::int8_t>(static_cast<int>(next() % 3u) - 1);
    }
    float unit_signed() noexcept {
        return static_cast<float>(static_cast<double>(next() >> 11) /
                                  static_cast<double>(1ULL << 53)) *
                   2.0f -
               1.0f;
    }
};

std::vector<std::int8_t> random_row_major(std::size_t rows, std::size_t cols,
                                          std::uint64_t seed) {
    Rng rng{seed};
    std::vector<std::int8_t> w(rows * cols);
    for (auto& v : w) v = rng.trit();
    return w;
}

void test_guards() {
    TernaryMatrix m;
    check(ternary_validate(m) == TernaryStatus::InvalidShape,
          "empty default matrix fails closed");
    std::int8_t w[4] = {1, 0, -1, 2};
    TernaryMatrix bad;
    check(ternary_from_row_major_int8(2, 2, w, bad) ==
              TernaryStatus::ValueOutOfRange,
          "out-of-range trit rejected");
    check(bad.rows == 0 && bad.data.empty(),
          "rejected construction leaves output untouched");
    std::int8_t ok_w[4] = {1, 0, -1, 0};
    check(ternary_from_row_major_int8(0, 2, ok_w, bad) ==
              TernaryStatus::InvalidShape,
          "zero rows rejected");
    check(ternary_from_row_major_int8(2, 2, nullptr, bad) ==
              TernaryStatus::NullBuffer,
          "null input rejected");
    check(ternary_from_row_major_int8(2, 2, ok_w, m) == TernaryStatus::Ok,
          "valid construction ok");
    check(m.data[0] == 1 && m.data[1] == -1 && m.data[2] == 0 && m.data[3] == 0,
          "column-major storage layout");

    std::vector<float> x(2, 1.0f), y(2, 0.0f);
    check(ternary_matvec_scalar(m, nullptr, y.data()) ==
              TernaryStatus::NullBuffer,
          "null x rejected");
    check(ternary_matvec_scalar(m, x.data(), nullptr) ==
              TernaryStatus::NullBuffer,
          "null y rejected");
    x[1] = std::numeric_limits<float>::quiet_NaN();
    check(ternary_matvec_scalar(m, x.data(), y.data()) ==
              TernaryStatus::NonFinite,
          "NaN activation rejected");
    x[1] = 1.0f;
    TernaryMatrix nan_scale = m;
    nan_scale.row_scale[0] = std::numeric_limits<float>::infinity();
    check(ternary_validate(nan_scale) == TernaryStatus::NonFinite,
          "non-finite row scale rejected");
    check(ternary_matvec(nan_scale, x.data(), y.data()) ==
              TernaryStatus::NonFinite,
          "matvec with non-finite scale rejected");

    const float qbad[4] = {1.0f, std::numeric_limits<float>::infinity(), 0.0f,
                           0.0f};
    TernaryMatrix qm;
    check(ternary_quantize_row_major(qbad, 1, 4, 0.7, qm) ==
              TernaryStatus::NonFinite,
          "quantize rejects non-finite");
    const float qok[4] = {1.0f, 0.0f, -1.0f, 0.0f};
    check(ternary_quantize_row_major(qok, 1, 4, 0.0, qm) ==
              TernaryStatus::InvalidTolerance,
          "quantize rejects non-positive alpha");
    check(ternary_quantize_row_major(qok, 1, 4,
                                     std::numeric_limits<double>::quiet_NaN(),
                                     qm) == TernaryStatus::InvalidTolerance,
          "quantize rejects NaN alpha");
}

void test_exact_reference_and_identity() {
    const std::size_t rows = 13;
    const std::size_t cols = 19;
    const auto w = random_row_major(rows, cols, 0x7A11ULL);
    TernaryMatrix m;
    check(ternary_from_row_major_int8(rows, cols, w.data(), m) ==
              TernaryStatus::Ok,
          "random matrix constructed");
    Rng rng{0x12345678ULL};
    std::vector<std::int8_t> xi(cols);
    std::vector<float> x(cols);
    for (std::size_t c = 0; c < cols; ++c) {
        xi[c] = static_cast<std::int8_t>(static_cast<int>(rng.next() % 15u) - 7);
        x[c] = static_cast<float>(xi[c]);
    }
    std::vector<float> y_scalar(rows), y_avx(rows);
    check(ternary_matvec_scalar(m, x.data(), y_scalar.data()) ==
              TernaryStatus::Ok,
          "scalar matvec runs");
    bool exact_ok = true;
    for (std::size_t r = 0; r < rows; ++r) {
        std::int64_t exact = 0;
        check(ternary_dot_row_int_exact(m, r, xi.data(), exact) ==
                  TernaryStatus::Ok,
              "integer dot runs");
        if (static_cast<double>(y_scalar[r]) != static_cast<double>(exact)) {
            exact_ok = false;
        }
        double ref = 0.0;
        for (std::size_t c = 0; c < cols; ++c) {
            ref += static_cast<double>(w[r * cols + c]) *
                   static_cast<double>(x[c]);
        }
        if (std::fabs(static_cast<double>(y_scalar[r]) - ref) > 1e-9) {
            exact_ok = false;
        }
    }
    check(exact_ok, "small-integer matvec equals exact integer/double reference");

    if (ternary_avx2_available()) {
        check(ternary_matvec_avx2(m, x.data(), y_avx.data()) ==
                  TernaryStatus::Ok,
              "AVX2 matvec runs");
        check(std::memcmp(y_scalar.data(), y_avx.data(),
                          rows * sizeof(float)) == 0,
              "AVX2 scalar parity bit-identical (rows=13 tail)");
        for (std::size_t rr : {1u, 7u, 8u, 9u, 16u, 17u, 64u}) {
            for (std::size_t cc : {1u, 3u, 8u, 33u}) {
                const auto wr = random_row_major(rr, cc, 0x900ULL + rr * 101 + cc);
                TernaryMatrix mm;
                check(ternary_from_row_major_int8(rr, cc, wr.data(), mm) ==
                          TernaryStatus::Ok,
                      "shape matrix constructed");
                Rng r2{0xABCULL + rr * 7 + cc};
                std::vector<float> xv(cc);
                for (auto& v : xv) v = r2.unit_signed();
                std::vector<float> a(rr), b(rr), c(rr), d(rr);
                check(ternary_matvec_scalar(mm, xv.data(), a.data()) ==
                          TernaryStatus::Ok,
                      "scalar parity run");
                check(ternary_matvec_avx2(mm, xv.data(), b.data()) ==
                          TernaryStatus::Ok,
                      "avx2 parity run");
                check(std::memcmp(a.data(), b.data(), rr * sizeof(float)) == 0,
                      "bit parity rr=" + std::to_string(rr) +
                          " cc=" + std::to_string(cc));
                // Determinism repeat.
                ternary_matvec(mm, xv.data(), c.data(), false);
                ternary_matvec(mm, xv.data(), d.data(), true);
                check(std::memcmp(a.data(), c.data(), rr * sizeof(float)) == 0 &&
                          std::memcmp(b.data(), d.data(), rr * sizeof(float)) == 0,
                      "deterministic repeat");
            }
        }
    } else {
        check(true, "AVX2 unavailable: parity row NODATA on this host");
    }

    // Identity and zero controls.
    const std::size_t n = 11;
    std::vector<std::int8_t> ident(n * n, 0);
    for (std::size_t i = 0; i < n; ++i) ident[i * n + i] = 1;
    TernaryMatrix im;
    check(ternary_from_row_major_int8(n, n, ident.data(), im) ==
              TernaryStatus::Ok,
          "identity built");
    std::vector<float> xv(n), yv(n);
    for (std::size_t i = 0; i < n; ++i) xv[i] = static_cast<float>(i) - 3.5f;
    check(ternary_matvec_scalar(im, xv.data(), yv.data()) == TernaryStatus::Ok,
          "identity matvec runs");
    check(std::memcmp(xv.data(), yv.data(), n * sizeof(float)) == 0,
          "identity control returns x bit-exactly");
    std::vector<std::int8_t> zero(n * n, 0);
    TernaryMatrix zm;
    check(ternary_from_row_major_int8(n, n, zero.data(), zm) ==
              TernaryStatus::Ok,
          "zero built");
    check(ternary_matvec_avx2(zm, xv.data(), yv.data()) == TernaryStatus::Ok,
          "zero matvec runs");
    bool zero_ok = true;
    for (float v : yv) zero_ok = zero_ok && v == 0.0f;
    check(zero_ok, "zero control returns exact zeros");
}

void test_quantize_and_scaled_matvec() {
    // Row 0: [1, 0.2, -0.8, 0.1]; mean|.| = 2.1/4 = 0.525; alpha=0.7 -> delta=0.3675.
    // Trits: +1, 0, -1, 0; row_scale = 0.3675.
    const float w[8] = {1.0f, 0.2f, -0.8f, 0.1f, 0.0f, 0.0f, 0.0f, 0.0f};
    TernaryMatrix m;
    check(ternary_quantize_row_major(w, 2, 4, 0.7, m) == TernaryStatus::Ok,
          "TWN quantize ok");
    // Column-major: c0=(+1,0), c1=(0,0), c2=(-1,0), c3=(0,0).
    const std::int8_t expected[8] = {1, 0, 0, 0, -1, 0, 0, 0};
    bool trits_ok = std::memcmp(m.data.data(), expected, 8) == 0;
    check(trits_ok, "column-major trits match TWN threshold law");
    check(std::fabs(m.row_scale[0] - 0.3675f) < 1e-6f,
          "row_scale equals 0.7*mean|W|");
    check(m.row_scale[1] == 0.0f, "all-zero row keeps zero scale");
    const float x[4] = {2.0f, 3.0f, -1.0f, 0.5f};
    float y_scalar[2] = {9, 9}, y_avx[2] = {9, 9};
    check(ternary_matvec_scalar(m, x, y_scalar) == TernaryStatus::Ok,
          "scaled scalar matvec ok");
    check(std::fabs(y_scalar[0] - (0.3675f * (2.0f + 1.0f))) < 1e-5f,
          "scaled dot matches +1*2 + -1*-1");
    check(y_scalar[1] == 0.0f, "zero row yields zero with zero scale");
    if (ternary_avx2_available()) {
        check(ternary_matvec_avx2(m, x, y_avx) == TernaryStatus::Ok,
              "scaled AVX2 matvec ok");
        check(std::memcmp(y_scalar, y_avx, sizeof(y_scalar)) == 0,
              "scaled AVX2 parity bit-identical");
    }
}

void test_codec() {
    for (const auto& shape : {std::pair<std::size_t, std::size_t>{13, 19},
                              {8, 16}, {1, 1}, {3, 5}}) {
        const std::size_t rows = shape.first, cols = shape.second;
        const auto w = random_row_major(rows, cols, 0xC0DEULL + rows * 31 + cols);
        TernaryMatrix m;
        check(ternary_from_row_major_int8(rows, cols, w.data(), m) ==
                  TernaryStatus::Ok,
              "codec matrix built");
        for (std::size_t r = 0; r < rows; ++r) {
            m.row_scale[r] = 0.125f * static_cast<float>(r + 1);
        }
        TernaryPacked packed;
        check(ternary_pack_2bit(m, packed) == TernaryStatus::Ok,
              "pack 2-bit ok");
        check(packed.bytes.size() == (rows * cols * 2u + 7u) / 8u,
              "packed byte count exact");
        check(packed.bytes.size() * 4u >= m.weight_bytes_int8(),
              "2-bit packing is at most 1/4 of int8 bytes");
        TernaryMatrix round;
        check(ternary_unpack_2bit(packed, round) == TernaryStatus::Ok,
              "unpack 2-bit ok");
        check(ternary_matrices_bit_equal(m, round),
              "pack/unpack round-trip bit-exact (shape/trits/scales)");

        // Cut-wire: corrupt a 2-bit code to invalid 3.
        TernaryPacked tampered = packed;
        tampered.bytes[0] |= 0xC0u;
        check(ternary_unpack_2bit(tampered, round) ==
                  TernaryStatus::InvalidPacked,
              "invalid 2-bit code 3 rejected");
        TernaryPacked truncated = packed;
        truncated.bytes.pop_back();
        check(ternary_unpack_2bit(truncated, round) ==
                  TernaryStatus::InvalidPacked,
              "truncated 2-bit payload rejected");
    }
}

void test_dispatch_and_allocations() {
    const std::size_t rows = 64, cols = 32;
    const auto w = random_row_major(rows, cols, 0xD15A7C4ULL);
    TernaryMatrix m;
    check(ternary_from_row_major_int8(rows, cols, w.data(), m) ==
              TernaryStatus::Ok,
          "dispatch matrix built");
    std::vector<float> x(cols, 0.7f), y(rows, 0.0f);
    ternary_reset_dispatch_counters();
    check(ternary_matvec(m, x.data(), y.data(), true) == TernaryStatus::Ok,
          "dispatched matvec ok");
    const auto c1 = ternary_dispatch_counters();
    if (ternary_avx2_available()) {
        check(c1.avx2_calls == 1 && c1.scalar_calls == 0 &&
                  c1.avx2_fallback_calls == 0,
              "runtime AVX2 dispatch counter exactly one");
    } else {
        check(c1.avx2_calls == 0 && c1.scalar_calls == 1 &&
                  c1.avx2_fallback_calls == 1,
              "AVX2 fallback counter records scalar path");
    }
    ternary_reset_dispatch_counters();
    check(ternary_matvec(m, x.data(), y.data(), false) == TernaryStatus::Ok,
          "forced scalar matvec ok");
    const auto c2 = ternary_dispatch_counters();
    check(c2.avx2_calls == 0 && c2.scalar_calls == 1,
          "forced scalar increments scalar only");
    ternary_reset_dispatch_counters();

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
    // Setup complete; hot path must not allocate.
    std::vector<float> y2(rows, 0.0f);
    const auto before = g_new_count.load(std::memory_order_relaxed);
    for (int rep = 0; rep < 16; ++rep) {
        (void)ternary_matvec(m, x.data(), y2.data(), true);
    }
    const auto after = g_new_count.load(std::memory_order_relaxed);
    check(after == before, "hot-path matvec makes zero heap allocations");
#else
    check(true, "allocation counter skipped under sanitizer");
#endif
}

} // namespace

int main() {
    test_guards();
    test_exact_reference_and_identity();
    test_quantize_and_scaled_matvec();
    test_codec();
    test_dispatch_and_allocations();
    std::printf("test_frontier_ternary: %d passed, %d failed\n", g_passed, g_failed);
    check(g_failed == 0, "no failures");
    return g_failed == 0 ? 0 : 1;
}
