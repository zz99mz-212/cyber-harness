#include <cstring>
#include <random>
#include <vector>

#include "cyberui/raster/span_ops.hpp"
#include "test_util.hpp"

using namespace cyberui;

namespace {

struct Rng {
    std::mt19937 gen{0xC0FFEE};
    std::uint32_t u32() { return gen(); }
    std::uint8_t u8() { return static_cast<std::uint8_t>(gen() & 0xFF); }
};

}  // namespace

void run() {
    Rng rng;
    const bool have_avx2 = avx2_available();
    std::printf("avx2: %s\n", have_avx2 ? "available (comparing kernels)" : "unavailable (skipping parity)");

    for (int trial = 0; trial < 400; ++trial) {
        const int n = static_cast<int>(rng.u32() % 71);  // includes non-multiples of 4
        std::vector<std::uint8_t> src(static_cast<std::size_t>(n) * 4);
        std::vector<std::uint8_t> base(static_cast<std::size_t>(n) * 4);
        std::vector<std::uint8_t> cov(static_cast<std::size_t>(n));
        for (auto& b : src) b = rng.u8();
        for (auto& b : base) b = rng.u8();
        for (auto& c : cov) c = rng.u8();
        const std::uint32_t color = rng.u32();

        // Compare with vector equality, not memcmp: for n == 0 data() may be
        // null and memcmp(nullptr, nullptr, 0) is undefined behaviour.
        std::vector<std::uint8_t> s1 = base, s2 = base;
        blend_span_scalar(s1.data(), src.data(), n);
        blend_span_avx2(s2.data(), src.data(), n);
        if (have_avx2) CHECK(s1 == s2);

        std::vector<std::uint8_t> f1 = base, f2 = base;
        fill_span_scalar(f1.data(), color, cov.data(), n);
        fill_span_avx2(f2.data(), color, cov.data(), n);
        if (have_avx2) CHECK(f1 == f2);

        std::vector<std::uint8_t> e1 = base, e2 = base;
        erase_span_scalar(e1.data(), cov.data(), n);
        erase_span_avx2(e2.data(), cov.data(), n);
        if (have_avx2) CHECK(e1 == e2);
    }

    // Length sweep x unaligned pointers: every tail (n % 4) and every byte
    // offset must stay byte-identical, not just vector-aligned runs.
    if (have_avx2) {
        for (int n = 0; n <= 16; ++n) {
            for (int off = 0; off < 4; ++off) {
                std::uint8_t src[4 + 64];
                std::uint8_t cov[16];
                std::uint8_t a[4 + 64];
                std::uint8_t b[4 + 64];
                for (auto& x : src) x = rng.u8();
                for (auto& x : cov) x = rng.u8();
                for (auto& x : a) x = rng.u8();

                std::memcpy(b, a, sizeof a);
                blend_span_scalar(a + off, src + off, n);
                blend_span_avx2(b + off, src + off, n);
                CHECK(std::memcmp(a, b, sizeof a) == 0);

                std::memcpy(b, a, sizeof a);
                const std::uint32_t color = rng.u32();
                fill_span_scalar(a + off, color, cov, n);
                fill_span_avx2(b + off, color, cov, n);
                CHECK(std::memcmp(a, b, sizeof a) == 0);

                std::memcpy(b, a, sizeof a);
                erase_span_scalar(a + off, cov, n);
                erase_span_avx2(b + off, cov, n);
                CHECK(std::memcmp(a, b, sizeof a) == 0);
            }
        }

        // Every 8-bit coverage value (the 255-identity is where rounding
        // bugs hide) must agree with the scalar oracle.
        for (int c = 0; c < 256; ++c) {
            const std::uint8_t coverage[2] = {static_cast<std::uint8_t>(c),
                                             static_cast<std::uint8_t>(255 - c)};
            std::uint8_t f1[8] = {1, 2, 3, 4, 5, 6, 7, 8};
            std::uint8_t f2[8];
            std::memcpy(f2, f1, sizeof f1);
            fill_span_scalar(f1, 0x10203040u, coverage, 2);
            fill_span_avx2(f2, 0x10203040u, coverage, 2);
            CHECK(std::memcmp(f1, f2, sizeof f1) == 0);

            std::uint8_t e1[8] = {9, 8, 7, 6, 5, 4, 3, 2};
            std::uint8_t e2[8];
            std::memcpy(e2, e1, sizeof e1);
            erase_span_scalar(e1, coverage, 2);
            erase_span_avx2(e2, coverage, 2);
            CHECK(std::memcmp(e1, e2, sizeof e1) == 0);
        }
    }

    // Oracle properties (scalar), independent of AVX2 availability.
    std::uint8_t dst[8] = {10, 20, 30, 200, 1, 2, 3, 4};
    const std::uint8_t transparent[4] = {0, 0, 0, 0};
    blend_span_scalar(dst, transparent, 1);
    CHECK(dst[0] == 10 && dst[3] == 200);

    std::uint8_t opaque_dst[4] = {1, 2, 3, 4};
    const std::uint8_t opaque_src[4] = {50, 60, 70, 255};
    blend_span_scalar(opaque_dst, opaque_src, 1);
    CHECK(opaque_dst[0] == 50 && opaque_dst[3] == 255);

    std::uint8_t cov0[4] = {9, 9, 9, 9};
    std::uint8_t zero = 0;
    fill_span_scalar(cov0, 0xFFFFFFFFu, &zero, 1);
    CHECK(cov0[0] == 9 && cov0[3] == 9);

    std::uint8_t cov255[4] = {0, 0, 0, 0};
    std::uint8_t full = 255;
    fill_span_scalar(cov255, 0xFF302010u, &full, 1);  // r=0x10 g=0x20 b=0x30 a=255
    CHECK(cov255[0] == 0x10 && cov255[1] == 0x20 && cov255[2] == 0x30 && cov255[3] == 255);

    std::uint8_t erase_dst[4] = {100, 150, 200, 250};
    std::uint8_t no_cov = 0;
    erase_span_scalar(erase_dst, &no_cov, 1);
    CHECK(erase_dst[0] == 100 && erase_dst[3] == 250);
}
TEST_MAIN()
