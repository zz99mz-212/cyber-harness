/* Micro-benchmark + independent scalar oracle for cyber::core::crc32c_scalar.
 *
 * The oracle below is a second, literal implementation of the reflected
 * CRC-32C recurrence (poly 0x82F63B78).  Any semantic change to the target
 * function is caught here before the timed workload runs, which is what makes
 * this a real correctness gate as well as a TOST timing workload.
 */
#include "cyber/core.hpp"

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <vector>

namespace {

uint32_t ref_crc32c(const uint8_t* p, size_t n, uint32_t seed) noexcept {
    constexpr uint32_t POLY = 0x82F63B78u;
    uint32_t crc = ~seed;
    for (size_t i = 0; i < n; ++i) {
        crc ^= p[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ POLY) : (crc >> 1);
        }
    }
    return ~crc;
}

} // namespace

int main() {
    constexpr size_t kBytes  = 1u << 18; /* 256 KiB working set */
    constexpr int    kRepeat = 8;

    std::vector<uint8_t> buf(kBytes);
    uint32_t lcg = 0x12345678u;
    for (size_t i = 0; i < kBytes; ++i) {
        lcg = lcg * 1664525u + 1013904223u;
        buf[i] = static_cast<uint8_t>(lcg >> 24);
    }

    const size_t   lens[]  = {0, 1, 7, 64, 4096, kBytes};
    const uint32_t seeds[] = {0u, 1u, 0xDEADBEEFu};
    for (size_t n : lens) {
        for (uint32_t s : seeds) {
            if (cyber::core::crc32c_scalar(buf.data(), n, s) != ref_crc32c(buf.data(), n, s)) {
                std::printf("crc32c_bench MISMATCH len=%zu seed=%08x\n", n, s);
                return 2;
            }
        }
    }

    const auto now_ns = []() {
        timespec ts{};
        ::clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull +
               static_cast<uint64_t>(ts.tv_nsec);
    };
    uint32_t acc = 0;
    uint64_t best_ns = UINT64_MAX;
    for (int round = 0; round < 7; ++round) {
        const uint64_t t0 = now_ns();
        for (int r = 0; r < kRepeat; ++r) {
            acc ^= cyber::core::crc32c_scalar(buf.data(), kBytes, static_cast<uint32_t>(r));
        }
        const uint64_t dt = now_ns() - t0;
        if (dt < best_ns) best_ns = dt;
    }
    const double bytes = static_cast<double>(kBytes) * static_cast<double>(kRepeat);
    std::printf("crc32c_bench ok acc=%08x metric_ns=%.6f\n", acc,
                static_cast<double>(best_ns) / bytes);
    return 0;
}
