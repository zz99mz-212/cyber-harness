// Standalone TOST timing workload.
//
// Usage:  bench_tost --bench <symbol> [--iters N]
//
// It is linked together with the target translation unit ({SRC}), so the
// symbol under test resolves to whatever definition that file ships. The
// harness prints exactly one metric line on stdout:
//
//     metric_ns=<double>
//
// where the value is the mean wall time of one call in nanoseconds. That is
// the contract the autonomous pipeline parses (see
// CycleRequest::bench_cmd_template in cyber/pipeline.hpp).
//
// C++ has no reflection over an arbitrary function signature, so the dispatch
// below is an explicit, typed registry: each supported symbol gets a workload
// that calls it with real arguments and consumes the result. An unknown symbol
// is a typed refusal (exit 2), never a fabricated measurement.

#include "cyber/core.hpp"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

volatile std::uint64_t g_sink = 0;

template <typename Fn>
double time_calls(Fn&& fn, int iters) {
    // Warm up once so page faults and lazy binding are outside the sample.
    g_sink += static_cast<std::uint64_t>(fn());
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) {
        g_sink += static_cast<std::uint64_t>(fn());
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double total_ns =
        std::chrono::duration<double, std::nano>(t1 - t0).count();
    return total_ns / static_cast<double>(iters);
}

std::vector<std::uint8_t> make_input(std::size_t n) {
    std::vector<std::uint8_t> v(n);
    std::uint32_t x = 0x12345678u;
    for (auto& b : v) {
        x = x * 1664525u + 1013904223u;
        b = static_cast<std::uint8_t>(x >> 24);
    }
    return v;
}

} // namespace

int main(int argc, char** argv) {
    std::string symbol;
    int iters = 0;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--bench") == 0 && i + 1 < argc) {
            symbol = argv[++i];
        } else if (std::strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iters = std::atoi(argv[++i]);
        }
    }
    if (symbol.empty()) {
        std::fprintf(stderr, "usage: %s --bench <symbol> [--iters N]\n", argv[0]);
        return 2;
    }

    const std::vector<std::uint8_t> input = make_input(1u << 20);
    const void* data = input.data();
    const std::size_t len = input.size();

    double ns_per_call = 0.0;
    if (symbol == "crc32c_scalar") {
        const int n = iters > 0 ? iters : 64;
        ns_per_call = time_calls(
            [&]() { return cyber::core::crc32c_scalar(data, len, 0u); }, n);
    } else if (symbol == "sha256_scalar") {
        const int n = iters > 0 ? iters : 8;
        ns_per_call = time_calls(
            [&]() { return cyber::core::sha256_scalar(data, len)[0]; }, n);
    } else {
        std::fprintf(stderr, "bench_tost: unsupported symbol '%s'\n", symbol.c_str());
        return 2;
    }

    std::printf("metric_ns=%.6f\n", ns_per_call);
    std::fprintf(stderr, "bench_tost: symbol=%s sink=%llu\n", symbol.c_str(),
                 static_cast<unsigned long long>(g_sink));
    return 0;
}
