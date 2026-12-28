#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"
#include "cyber/harness_abi.h"
#include "cyber/metrology.hpp"
#include "cyber/net_search.hpp"
#include "cyber/pmu_feedback.hpp"
#include "cyber/storage.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <numeric>
#include <string>
#include <vector>

#if defined(__linux__)
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

namespace {

using Clock = std::chrono::steady_clock;

double elapsed_sec(Clock::time_point t0, Clock::time_point t1) noexcept {
    return std::chrono::duration<double>(t1 - t0).count();
}

double elapsed_ms(Clock::time_point t0, Clock::time_point t1) noexcept {
    return std::chrono::duration<double, std::milli>(t1 - t0).count();
}

/* ---------------------------------------------------------------------------
 * Honest verdict accounting.
 *
 * A BENCH_CHECK failure unwinds the current benchmark instead of aborting the
 * process, so the suite can record FAIL and derive the printed verdict and exit
 * code from what actually ran.  Every benchmark reports an outcome; VERDICT is
 * PASS only when all of them are Ok.
 * ------------------------------------------------------------------------- */
struct BenchFailure {
    const char* message;
};

uint64_t g_parity_failures = 0;

[[noreturn]] void bench_check_failed(const char* file, int line, const char* msg) {
    std::fprintf(stderr, "[BENCH FAIL] %s:%d: %s\n", file, line, msg);
    throw BenchFailure{msg};
}

#define BENCH_CHECK(cond, msg)                                                                  \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            bench_check_failed(__FILE__, __LINE__, (msg));                                      \
        }                                                                                       \
    } while (0)

/* AVX2-vs-scalar parity checks: a failure is both a benchmark failure and a
 * counted bit diff, so the printed AVX2_SCALAR_BIT_DIFFS line stays derived. */
#define BENCH_PARITY(cond, msg)                                                                 \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            g_parity_failures = g_parity_failures + 1;                                           \
            bench_check_failed(__FILE__, __LINE__, (msg));                                      \
        }                                                                                       \
    } while (0)

enum class BenchStatus { Ok, Fail, NoData };

struct BenchOutcome {
    std::string name;
    BenchStatus status = BenchStatus::Ok;
    std::string detail;  /* reason for Fail / NoData */
};

struct SplitMix64 {
    uint64_t state = 0xCAFEBABE12345678ULL;
    uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
};

std::string read_sysfs_line(const std::string& path) {
    std::ifstream ifs(path);
    std::string line;
    if (ifs && std::getline(ifs, line)) {
        return line;
    }
    return "";
}

/* ---------------------------------------------------------------------------
 * Roofline discipline (Plan 30 REQ-30-29 / section 2.3).
 *
 * The legacy sections above measure wall-clock throughput only; a
 * wall-clock-only claim is not a roofline.  The helpers below supply the
 * three ingredients a roofline needs:
 *   - exact arithmetic against synthetic counters: operational intensity
 *     (FLOP/byte), achieved GFLOP/s and % of peak, checked against a
 *     hand-computed reference;
 *   - real perf_event_open counters through cyber::hw::PmuScope, typed
 *     NODATA when the kernel refuses them (never a 0 counter);
 *   - a machine balance point (peak FLOP/s / peak byte/s) so a kernel is
 *     classified memory-bound (AI below the balance) or compute-bound
 *     (AI above it).
 * ------------------------------------------------------------------------- */

constexpr double kNotMeasured = std::numeric_limits<double>::quiet_NaN();

/* STREAM-triad best bandwidth measured by section 2; NaN until then. */
double g_stream_best_gbps = kNotMeasured;

/* Sink for measured kernel results so the optimiser cannot delete them. */
volatile double g_kernel_sink = 0.0;

struct RooflineArithmetic {
    double      ai       = kNotMeasured; /* FLOP/byte */
    double      flops_s  = kNotMeasured; /* FLOP/s */
    double      gflops   = kNotMeasured; /* GFLOP/s */
    double      pct_peak = kNotMeasured; /* % of peak FLOP/s */
    const char* nodata   = nullptr;      /* typed absence reason, never a fake 0 */

    bool measured() const noexcept { return nodata == nullptr; }
};

/* Roofline arithmetic.  A missing denominator or peak is typed absence: every
 * field stays NaN and `nodata` names the reason - a 0.0 is never reported. */
RooflineArithmetic roofline_arithmetic(uint64_t ops, uint64_t bytes, double seconds,
                                       double peak_flops_s) noexcept {
    RooflineArithmetic r;
    if (bytes == 0) {
        r.nodata = "NODATA:zero-bytes";
        return r;
    }
    if (!(seconds > 0.0)) {
        r.nodata = "NODATA:unmeasurable-time";
        return r;
    }
    if (!(peak_flops_s > 0.0)) {
        r.nodata = "NODATA:peak-unknown";
        return r;
    }
    r.ai       = static_cast<double>(ops) / static_cast<double>(bytes);
    r.flops_s  = static_cast<double>(ops) / seconds;
    r.gflops   = r.flops_s / 1e9;
    r.pct_peak = 100.0 * r.flops_s / peak_flops_s;
    return r;
}

/* Documented classification: below the machine balance the kernel is
 * bandwidth-limited, at or above it the compute roof binds. */
const char* classify_roofline(double ai, double balance) noexcept {
    if (!(ai > 0.0) || !(balance > 0.0)) return "NODATA:unclassified";
    return ai < balance ? "memory-bound" : "compute-bound";
}

/* Exact, locale-free serialization of a double for receipt hashing. */
std::string hex_double(double v) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%a", v);
    return std::string(buf);
}

/* Picks a physical core's primary thread by requiring the cpu to be the first
 * entry of its own thread_siblings_list.  On this host 0..7 are primary
 * threads and 8..15 their SMT siblings, so an SMT sibling is never returned. */
int pick_physical_core() {
#if defined(__linux__)
    const long online = ::sysconf(_SC_NPROCESSORS_ONLN);
    for (int cpu = 0; cpu < 8; ++cpu) {
        if (online > 0 && cpu >= online) break;
        const std::string siblings = read_sysfs_line(
            "/sys/devices/system/cpu/cpu" + std::to_string(cpu) + "/topology/thread_siblings_list");
        if (siblings.empty()) continue;
        try {
            if (std::stoi(siblings.substr(0, siblings.find(','))) == cpu) return cpu;
        } catch (...) {
        }
    }
#endif
    return 0;
}

bool pin_this_thread(int cpu) {
#if defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return ::sched_setaffinity(0, sizeof(set), &set) == 0;
#else
    (void)cpu;
    return false;
#endif
}

/* Nominal max clock from sysfs; NaN when the host does not expose cpufreq. */
double read_max_freq_ghz(int cpu) {
    const std::string khz = read_sysfs_line(
        "/sys/devices/system/cpu/cpu" + std::to_string(cpu) + "/cpufreq/scaling_max_freq");
    if (khz.empty()) return kNotMeasured;
    try {
        return std::stod(khz) / 1e6;
    } catch (...) {
        return kNotMeasured;
    }
}

/* Best-of-N wall clock; NaN when the clock cannot resolve any pass. */
template <typename Fn>
double best_seconds(Fn&& fn, int trials) {
    double best = kNotMeasured;
    for (int t = 0; t < trials; ++t) {
        const auto   t0   = Clock::now();
        const double sink = fn();
        const auto   t1   = Clock::now();
        g_kernel_sink     = sink;
        const double sec  = elapsed_sec(t0, t1);
        if (!(sec > 0.0)) continue;
        if (!(best > 0.0) || sec < best) best = sec;
    }
    return best;
}

/* Memory-bound probe: streaming array sum.  1 add per 8-byte element gives an
 * arithmetic intensity of 0.125 FLOP/byte.  Four independent accumulators
 * keep the load ports busy without turning the kernel compute bound. */
double stream_sum(const double* a, size_t n) {
    double s0 = 0.0, s1 = 0.0, s2 = 0.0, s3 = 0.0;
    size_t i = 0;
    for (; n - i >= 4; i += 4) {
        s0 += a[i];
        s1 += a[i + 1];
        s2 += a[i + 2];
        s3 += a[i + 3];
    }
    for (; i < n; ++i) s0 += a[i];
    return (s0 + s1) + (s2 + s3);
}

#if defined(__x86_64__) || defined(__i386__)
/* Compute-bound probe: 64 AVX2 FMAs per 4 doubles = 512 FLOP per 32 bytes,
 * i.e. 128 FLOP per 8-byte element -> arithmetic intensity 16 FLOP/byte.
 * Eight independent accumulators hide the FMA latency. */
__attribute__((target("avx2,fma"))) double fma_chain_avx2(const double* a, size_t n) {
    __m256d acc0 = _mm256_set1_pd(1.0), acc1 = _mm256_set1_pd(1.0);
    __m256d acc2 = _mm256_set1_pd(1.0), acc3 = _mm256_set1_pd(1.0);
    __m256d acc4 = _mm256_set1_pd(1.0), acc5 = _mm256_set1_pd(1.0);
    __m256d acc6 = _mm256_set1_pd(1.0), acc7 = _mm256_set1_pd(1.0);
    const __m256d c = _mm256_set1_pd(1.0 + 1e-9);
    size_t i = 0;
    for (; n - i >= 4; i += 4) {
        const __m256d x = _mm256_loadu_pd(a + i);
#define CY_FMA8()                                                                               \
    do {                                                                                        \
        acc0 = _mm256_fmadd_pd(acc0, x, c);                                                      \
        acc1 = _mm256_fmadd_pd(acc1, x, c);                                                      \
        acc2 = _mm256_fmadd_pd(acc2, x, c);                                                      \
        acc3 = _mm256_fmadd_pd(acc3, x, c);                                                      \
        acc4 = _mm256_fmadd_pd(acc4, x, c);                                                      \
        acc5 = _mm256_fmadd_pd(acc5, x, c);                                                      \
        acc6 = _mm256_fmadd_pd(acc6, x, c);                                                      \
        acc7 = _mm256_fmadd_pd(acc7, x, c);                                                      \
    } while (0)
        CY_FMA8();
        CY_FMA8();
        CY_FMA8();
        CY_FMA8();
        CY_FMA8();
        CY_FMA8();
        CY_FMA8();
        CY_FMA8();
#undef CY_FMA8
    }
    __m256d t = _mm256_add_pd(_mm256_add_pd(acc0, acc1), _mm256_add_pd(acc2, acc3));
    t = _mm256_add_pd(t, _mm256_add_pd(_mm256_add_pd(acc4, acc5), _mm256_add_pd(acc6, acc7)));
    alignas(32) double out[4];
    _mm256_store_pd(out, t);
    return (out[0] + out[1]) + (out[2] + out[3]);
}
#endif

/* Portable fallback with the same static FLOP/byte counts. */
[[maybe_unused]] double fma_chain_scalar(const double* a, size_t n) {
    constexpr double kC = 1.0 + 1e-9;
    double acc0 = 1.0, acc1 = 1.0, acc2 = 1.0, acc3 = 1.0;
    double acc4 = 1.0, acc5 = 1.0, acc6 = 1.0, acc7 = 1.0;
    for (size_t i = 0; i < n; ++i) {
        const double x = a[i];
        for (int r = 0; r < 8; ++r) {
            acc0 = acc0 * x + kC;
            acc1 = acc1 * x + kC;
            acc2 = acc2 * x + kC;
            acc3 = acc3 * x + kC;
            acc4 = acc4 * x + kC;
            acc5 = acc5 * x + kC;
            acc6 = acc6 * x + kC;
            acc7 = acc7 * x + kC;
        }
    }
    return ((acc0 + acc1) + (acc2 + acc3)) + ((acc4 + acc5) + (acc6 + acc7));
}

double fma_chain(const double* a, size_t n) {
#if defined(__x86_64__) || defined(__i386__)
    return fma_chain_avx2(a, n);
#else
    return fma_chain_scalar(a, n);
#endif
}

/* 1. Hardware Cache Hierarchy from /sys/devices/system/cpu/cpu0/cache */
BenchOutcome report_hardware_cache_and_pmu() {
    std::printf("=== 1. Hardware Cache Hierarchy & PMU Snapshot ===\n");
    const auto pmu = cyber::metrology::HardwarePmu::sample();
    std::printf("sysfs_discovered=%s\n", pmu.cache.discovered_from_sysfs ? "true" : "false");
    std::printf("L1D=%llu B (%.1f KiB) | L2=%llu B (%.1f KiB) | L3=%llu B (%.2f MiB)\n",
                static_cast<unsigned long long>(pmu.cache.l1d_bytes),
                static_cast<double>(pmu.cache.l1d_bytes) / 1024.0,
                static_cast<unsigned long long>(pmu.cache.l2_bytes),
                static_cast<double>(pmu.cache.l2_bytes) / 1024.0,
                static_cast<unsigned long long>(pmu.cache.l3_bytes),
                static_cast<double>(pmu.cache.l3_bytes) / (1024.0 * 1024.0));

    for (int idx = 0; idx < 8; ++idx) {
        const std::string base = "/sys/devices/system/cpu/cpu0/cache/index" + std::to_string(idx);
        const std::string lvl = read_sysfs_line(base + "/level");
        const std::string typ = read_sysfs_line(base + "/type");
        const std::string sz  = read_sysfs_line(base + "/size");
        if (lvl.empty() && sz.empty()) {
            continue;
        }
        std::printf("  cpu0/cache/index%d: level=L%s type=%s size=%s\n",
                    idx, lvl.c_str(), typ.c_str(), sz.c_str());
    }

    std::printf("RAPL=%s | load1=%.2f (%s) | startup_VmRSS=%.2f MiB\n\n",
                pmu.rapl_status.c_str(), pmu.load1, pmu.load_status.c_str(), pmu.rss_mib);

    BenchOutcome outcome{"pmu_snapshot", BenchStatus::Ok, {}};
    if (pmu.rapl_status.rfind("NODATA", 0) == 0) {
        /* Missing hardware energy counter: the PMU-backed part is NODATA, not PASS. */
        outcome = {"pmu_snapshot", BenchStatus::NoData, pmu.rapl_status};
    } else if (!pmu.cache.discovered_from_sysfs) {
        outcome = {"pmu_snapshot", BenchStatus::NoData, "cache-geometry-unknown"};
    }
    return outcome;
}

/* 2. Real STREAM Triad DRAM Bandwidth (a[i] = b[i] + scalar * c[i]) */
BenchOutcome bench_stream_triad(uint64_t l3_bytes) {
    std::printf("=== 2. STREAM Triad DRAM Bandwidth Roofline ===\n");
    /* Ensure total working set (3 arrays of doubles) is well beyond L3 capacity */
    const uint64_t min_total_bytes = std::max<uint64_t>(256ULL * 1024ULL * 1024ULL, l3_bytes * 4ULL);
    const size_t n = static_cast<size_t>((min_total_bytes / (3ULL * sizeof(double)) + 7ULL) & ~7ULL);
    const size_t bytes_per_arr = n * sizeof(double);

    auto* a = static_cast<double*>(std::aligned_alloc(64, bytes_per_arr));
    auto* b = static_cast<double*>(std::aligned_alloc(64, bytes_per_arr));
    auto* c = static_cast<double*>(std::aligned_alloc(64, bytes_per_arr));
    BENCH_CHECK(a && b && c, "aligned_alloc failed for STREAM Triad");

    for (size_t i = 0; i < n; ++i) {
        a[i] = 0.0;
        b[i] = 1.5;
        c[i] = 2.25;
    }

    constexpr double kScalar = 3.0;
    constexpr int kTrials = 8;
    std::vector<double> gbps;
    gbps.reserve(kTrials);

    /* Warmup */
    for (size_t i = 0; i < n; ++i) {
        a[i] = b[i] + kScalar * c[i];
    }

    for (int t = 0; t < kTrials; ++t) {
        const auto t0 = Clock::now();
        for (size_t i = 0; i < n; ++i) {
            a[i] = b[i] + kScalar * c[i];
        }
        const auto t1 = Clock::now();
        const double sec = elapsed_sec(t0, t1);
        /* STREAM Triad standard traffic: 2 reads (b, c) + 1 write (a) = 24 bytes/elem */
        const double bw = (3.0 * static_cast<double>(n) * sizeof(double)) / sec / 1e9;
        gbps.push_back(bw);
    }

    /* Prevent dead-code elimination */
    volatile double sink = a[n / 2];
    BENCH_CHECK(std::fabs(sink - (1.5 + 3.0 * 2.25)) < 1e-9, "STREAM Triad numerical mismatch");

    std::sort(gbps.begin(), gbps.end());
    const double best_gbps = gbps.back();
    const double med_gbps  = gbps[gbps.size() / 2];
    /* Share the measured bandwidth roof with the roofline classification. */
    g_stream_best_gbps = best_gbps;

    std::printf("Array elements N=%zu (working set=%.1f MiB, >4x L3)\n",
                n, static_cast<double>(3ULL * bytes_per_arr) / (1024.0 * 1024.0));
    std::printf("STREAM Triad Best=%.2f GB/s | Median=%.2f GB/s (single-thread)\n",
                best_gbps, med_gbps);
    std::printf("Roofline dense 4-bit 4B-param decode ceiling (~2.2 GB/tok): %.2f tok/s (best BW)\n\n",
                best_gbps / 2.2);

    std::free(a);
    std::free(b);
    std::free(c);

    if (l3_bytes == 0) {
        /* Without L3 geometry we cannot prove the working set exceeds cache, so
         * the number may be a cache-bandwidth measurement mislabelled DRAM. */
        return {"stream_triad", BenchStatus::NoData, "l3-geometry-unknown"};
    }
    return {"stream_triad", BenchStatus::Ok, {}};
}

/* 3. AVX2 vs Scalar: 8-lane SHA-256 */
BenchOutcome bench_sha256_avx2_vs_scalar() {
    using namespace cyber::core;
    constexpr size_t kBufLen = 4096;
    constexpr int kIters = 1500;
    const uint64_t parity_before = g_parity_failures;
    SplitMix64 rng{0x123456789ABCDEF0ULL};

    std::array<std::vector<uint8_t>, 8> bufs;
    const uint8_t* ptrs[8]{};
    size_t lens[8]{};
    for (int lane = 0; lane < 8; ++lane) {
        bufs[lane].resize(kBufLen);
        for (size_t i = 0; i < kBufLen; ++i) {
            bufs[lane][i] = static_cast<uint8_t>(rng.next() & 0xFFu);
        }
        ptrs[lane] = bufs[lane].data();
        lens[lane] = kBufLen;
    }

    Sha256Digest avx_out[8]{};
    Sha256Digest sw_out[8]{};

    /* Verify exact bit identity first */
    sha256_batch8_avx2(ptrs, lens, avx_out);
    for (int lane = 0; lane < 8; ++lane) {
        sw_out[lane] = sha256_scalar(ptrs[lane], lens[lane]);
        BENCH_PARITY(avx_out[lane] == sw_out[lane], "SHA-256 AVX2 vs scalar bit diff");
    }

    const auto t0 = Clock::now();
    for (int it = 0; it < kIters; ++it) {
        sha256_batch8_avx2(ptrs, lens, avx_out);
    }
    const auto t1 = Clock::now();

    const auto t2 = Clock::now();
    for (int it = 0; it < kIters; ++it) {
        for (int lane = 0; lane < 8; ++lane) {
            sw_out[lane] = sha256_scalar(ptrs[lane], lens[lane]);
        }
    }
    const auto t3 = Clock::now();

    for (int lane = 0; lane < 8; ++lane) {
        BENCH_PARITY(avx_out[lane] == sw_out[lane], "SHA-256 post-bench bit diff");
    }

    const double avx_s = elapsed_sec(t0, t1);
    const double sw_s  = elapsed_sec(t2, t3);
    if (avx_s <= 0.0 || sw_s <= 0.0) {
        return {"sha256_avx2_vs_scalar", BenchStatus::NoData, "timer-resolution"};
    }
    const double total_mb = (static_cast<double>(kIters) * 8.0 * kBufLen) / 1e6;
    std::printf("[SHA-256 8-lane x 4 KiB] AVX2=%.2f MB/s (%.2f ms) | Scalar=%.2f MB/s (%.2f ms) | Speedup=%.2fx | BitDiffs=%llu\n",
                total_mb / avx_s, avx_s * 1e3, total_mb / sw_s, sw_s * 1e3, sw_s / avx_s,
                static_cast<unsigned long long>(g_parity_failures - parity_before));
    return {"sha256_avx2_vs_scalar", BenchStatus::Ok, {}};
}

/* 4. AVX2 vs Scalar: 256-lane FWHT */
BenchOutcome bench_fwht_avx2_vs_scalar() {
    using namespace cyber::cognitive;
    constexpr int kIters = 100000;
    const uint64_t parity_before = g_parity_failures;
    SplitMix64 rng{0xABCDEF0123456789ULL};

    alignas(32) std::array<int32_t, kFwhtLanes> src{};
    for (auto& v : src) {
        v = static_cast<int32_t>(rng.next() % 1024ULL) - 512;
    }

    alignas(32) std::array<int32_t, kFwhtLanes> avx_buf = src;
    alignas(32) std::array<int32_t, kFwhtLanes> sw_buf  = src;
    FWHTDebyeFieldMPNN::fwht256_avx2(avx_buf.data());
    FWHTDebyeFieldMPNN::fwht256_scalar(sw_buf.data());
    BENCH_PARITY(avx_buf == sw_buf, "FWHT-256 AVX2 vs scalar bit diff");

    volatile int32_t sink = 0;
    const auto t0 = Clock::now();
    for (int it = 0; it < kIters; ++it) {
        avx_buf = src;
        FWHTDebyeFieldMPNN::fwht256_avx2(avx_buf.data());
        sink = sink ^ avx_buf[0];
    }
    const auto t1 = Clock::now();

    const auto t2 = Clock::now();
    for (int it = 0; it < kIters; ++it) {
        sw_buf = src;
        FWHTDebyeFieldMPNN::fwht256_scalar(sw_buf.data());
        sink = sink ^ sw_buf[0];
    }
    const auto t3 = Clock::now();
    (void)sink;

    BENCH_PARITY(avx_buf == sw_buf, "FWHT-256 post-bench bit diff");

    const double avx_ms = elapsed_ms(t0, t1);
    const double sw_ms  = elapsed_ms(t2, t3);
    if (avx_ms <= 0.0 || sw_ms <= 0.0) {
        return {"fwht_avx2_vs_scalar", BenchStatus::NoData, "timer-resolution"};
    }
    const double avx_ns = (avx_ms * 1e6) / kIters;
    const double sw_ns  = (sw_ms * 1e6) / kIters;
    std::printf("[FWHT 256-lane int32]    AVX2=%.1f ns/op (%.2f ms) | Scalar=%.1f ns/op (%.2f ms) | Speedup=%.2fx | BitDiffs=%llu\n",
                avx_ns, avx_ms, sw_ns, sw_ms, sw_ms / avx_ms,
                static_cast<unsigned long long>(g_parity_failures - parity_before));
    return {"fwht_avx2_vs_scalar", BenchStatus::Ok, {}};
}

/* 5. AVX2 vs Scalar: MetaGNN Q16 */
BenchOutcome bench_metagnn_avx2_vs_scalar() {
    using namespace cyber::cognitive;
    constexpr uint32_t kNodes = 2048;
    constexpr uint32_t kDeg   = 8;
    constexpr int kIters      = 40;
    const uint64_t parity_before = g_parity_failures;
    SplitMix64 rng{0x9988776655443322ULL};

    CsrGraphView g;
    g.num_nodes = kNodes;
    g.row_offsets.assign(kNodes + 1u, 0u);
    g.col_indices.reserve(kNodes * kDeg);
    g.edge_family.reserve(kNodes * kDeg);
    g.edge_dir.reserve(kNodes * kDeg);

    for (uint32_t u = 0; u < kNodes; ++u) {
        for (uint32_t e = 0; e < kDeg; ++e) {
            g.col_indices.push_back(static_cast<uint32_t>(rng.next() % kNodes));
            g.edge_family.push_back(static_cast<uint8_t>(rng.next() % 15ULL));
            g.edge_dir.push_back(static_cast<uint8_t>(rng.next() & 1ULL));
        }
        g.row_offsets[u + 1u] = static_cast<uint32_t>(g.col_indices.size());
    }

    std::vector<std::array<int32_t, kLatentDim>> feats(kNodes);
    for (uint32_t u = 0; u < kNodes; ++u) {
        for (uint32_t d = 0; d < kLatentDim; ++d) {
            feats[u][d] = static_cast<int32_t>(rng.next() % (2 * kOneQ16)) - kOneQ16;
        }
    }

    MetaGNN gnn(0xC1BE2026ULL);
    MetaGnnOutput oa = gnn.forward_avx2(g, feats);
    MetaGnnOutput os = gnn.forward_scalar(g, feats);
    BENCH_PARITY(oa.embeddings == os.embeddings, "MetaGNN Q16 AVX2 vs scalar embedding bit diff");

    const auto t0 = Clock::now();
    for (int it = 0; it < kIters; ++it) {
        oa = gnn.forward_avx2(g, feats);
    }
    const auto t1 = Clock::now();

    const auto t2 = Clock::now();
    for (int it = 0; it < kIters; ++it) {
        os = gnn.forward_scalar(g, feats);
    }
    const auto t3 = Clock::now();

    BENCH_PARITY(oa.embeddings == os.embeddings, "MetaGNN Q16 post-bench bit diff");

    const double avx_ms = elapsed_ms(t0, t1) / kIters;
    const double sw_ms  = elapsed_ms(t2, t3) / kIters;
    if (avx_ms <= 0.0 || sw_ms <= 0.0) {
        return {"metagnn_avx2_vs_scalar", BenchStatus::NoData, "timer-resolution"};
    }
    std::printf("[MetaGNN Q16 2048N/16kE] AVX2=%.3f ms/pass | Scalar=%.3f ms/pass | Speedup=%.2fx | BitDiffs=%llu\n",
                avx_ms, sw_ms, sw_ms / avx_ms,
                static_cast<unsigned long long>(g_parity_failures - parity_before));
    return {"metagnn_avx2_vs_scalar", BenchStatus::Ok, {}};
}

/* 6. AVX2 vs Scalar: webl 8-wide sorted intersection */
BenchOutcome bench_webl_intersect_avx2_vs_scalar() {
    using namespace cyber::net_search;
    constexpr size_t kLen   = 8192;
    constexpr int    kIters = 2000;
    const uint64_t parity_before = g_parity_failures;
    SplitMix64 rng{0x7766554433221100ULL};

    std::vector<uint32_t> a(kLen), b(kLen), out_avx(kLen), out_sw(kLen);
    uint32_t ca = 0, cb = 0;
    for (size_t i = 0; i < kLen; ++i) {
        ca += static_cast<uint32_t>(1u + (rng.next() % 3u));
        cb += static_cast<uint32_t>(1u + (rng.next() % 3u));
        a[i] = ca;
        b[i] = cb;
    }

    const size_t n_avx = intersect_sorted_avx2(a.data(), a.size(), b.data(), b.size(), out_avx.data());
    const size_t n_sw  = intersect_sorted_scalar(a.data(), a.size(), b.data(), b.size(), out_sw.data());
    BENCH_PARITY(n_avx == n_sw, "webl intersection count mismatch");
    BENCH_PARITY(std::equal(out_avx.begin(), out_avx.begin() + static_cast<std::ptrdiff_t>(n_avx), out_sw.begin()),
                 "webl intersection element mismatch");

    volatile size_t sink = 0;
    const auto t0 = Clock::now();
    for (int it = 0; it < kIters; ++it) {
        sink = sink + intersect_sorted_avx2(a.data(), a.size(), b.data(), b.size(), out_avx.data());
    }
    const auto t1 = Clock::now();

    const auto t2 = Clock::now();
    for (int it = 0; it < kIters; ++it) {
        sink = sink + intersect_sorted_scalar(a.data(), a.size(), b.data(), b.size(), out_sw.data());
    }
    const auto t3 = Clock::now();
    (void)sink;

    const double avx_us = (elapsed_ms(t0, t1) * 1e3) / kIters;
    const double sw_us  = (elapsed_ms(t2, t3) * 1e3) / kIters;
    if (avx_us <= 0.0 || sw_us <= 0.0) {
        return {"webl_intersect_avx2_vs_scalar", BenchStatus::NoData, "timer-resolution"};
    }
    std::printf("[webl 8-wide intersect]  AVX2=%.2f us/op | Scalar=%.2f us/op | Speedup=%.2fx | Matches=%zu | BitDiffs=%llu\n\n",
                avx_us, sw_us, sw_us / avx_us, n_avx,
                static_cast<unsigned long long>(g_parity_failures - parity_before));
    return {"webl_intersect_avx2_vs_scalar", BenchStatus::Ok, {}};
}

/* 7. 50,000-node Dyson LOD projection (AVX2) */
BenchOutcome bench_dyson_lod_50k() {
    std::printf("=== 4. 50,000-Node Dyson 3D/4D LOD Projection (AVX2) ===\n");
    constexpr uint32_t kNodes = 50000;
    constexpr int kFrames = 200;
    constexpr double kLodBudgetMs = 16.67;  /* 60 FPS budget */

    alignas(32) const float cam_mat16[16] = {
        1.2f, 0.0f,  0.0f,  0.0f,
        0.0f, 1.2f,  0.0f,  0.0f,
        0.0f, 0.0f, -1.02f, -0.2f,
        0.0f, 0.0f, -1.0f,  180.0f
    };

    std::vector<CyberScreenVertex> verts(kNodes);
    /* Warmup initializes cached Dyson coordinates */
    const int32_t warm = cyber_kg_project_lod_avx2(cam_mat16, kNodes, verts.data());
    BENCH_CHECK(warm == static_cast<int32_t>(kNodes), "cyber_kg_project_lod_avx2 count mismatch");

    const auto t0 = Clock::now();
    for (int f = 0; f < kFrames; ++f) {
        const int32_t n = cyber_kg_project_lod_avx2(cam_mat16, kNodes, verts.data());
        BENCH_CHECK(n == static_cast<int32_t>(kNodes), "LOD frame projection count mismatch");
    }
    const auto t1 = Clock::now();

    const double ms_per_frame = elapsed_ms(t0, t1) / kFrames;
    if (ms_per_frame <= 0.0) {
        std::printf("50,000-node Dyson LOD: 0.000 ms/frame [NODATA:timer-resolution]\n\n");
        return {"dyson_lod_50k", BenchStatus::NoData, "timer-resolution"};
    }
    const double fps = 1000.0 / ms_per_frame;
    const bool within_budget = ms_per_frame < kLodBudgetMs;
    std::printf("50,000-node Dyson LOD: %.3f ms/frame (%.1f FPS equivalent; 60 FPS budget = %.2f ms) [%s]\n\n",
                ms_per_frame, fps, kLodBudgetMs, within_budget ? "PASS" : "FAIL");
    return within_budget ? BenchOutcome{"dyson_lod_50k", BenchStatus::Ok, {}}
                         : BenchOutcome{"dyson_lod_50k", BenchStatus::Fail, "60fps-budget-missed"};
}

/* 8. 100,000-node 3-hop BFS (Zero-Heap BumpArena + Mmap PCSR) */
BenchOutcome bench_bfs_100k_3hop() {
    using namespace cyber::storage;
    std::printf("=== 5. 100,000-Node 3-Hop BFS (Mmap PCSR + Zero-Heap BumpArena) ===\n");

    constexpr uint32_t kNodes = 100000;
    constexpr uint32_t kAvgDeg = 4;
    constexpr double kBfsBudgetMs = 5.0;
    const std::string pcsr_path = "build/bench_bfs_100k.pcsr";
    std::error_code ec;
    std::filesystem::remove(pcsr_path, ec);

    PcsrGraph g;
    BENCH_CHECK(g.create(pcsr_path, kNodes, kNodes * (kAvgDeg + 2u)), "100k PcsrGraph::create failed");

    SplitMix64 rng{0x55AA55AA12345678ULL};
    for (uint32_t u = 0; u < kNodes; ++u) {
        for (uint32_t e = 0; e < kAvgDeg; ++e) {
            const uint32_t dst = static_cast<uint32_t>(rng.next() % kNodes);
            BENCH_CHECK(g.insert_edge(u, dst, static_cast<uint16_t>((e % 139u) + 1u),
                                      static_cast<uint8_t>(e % 15u), 255u),
                        "100k PcsrGraph::insert_edge failed");
        }
    }

    cyber::core::BumpArena arena(8u * 1024u * 1024u);
    std::vector<uint32_t> out_cids(4096);

    constexpr int kQueries = 500;
    uint64_t total_visited = 0;

    /* Warmup */
    arena.reset();
    (void)g.bfs_k_hops(0u, 3u, arena, out_cids.data(), static_cast<uint32_t>(out_cids.size()));

    const auto t0 = Clock::now();
    for (int q = 0; q < kQueries; ++q) {
        arena.reset();
        const uint32_t root = static_cast<uint32_t>((q * 197) % static_cast<int>(kNodes));
        total_visited += g.bfs_k_hops(root, 3u, arena, out_cids.data(), static_cast<uint32_t>(out_cids.size()));
    }
    const auto t1 = Clock::now();

    const double avg_ms = elapsed_ms(t0, t1) / kQueries;
    if (avg_ms <= 0.0) {
        std::printf("100,000-node 3-hop BFS: 0.0000 ms/query [NODATA:timer-resolution]\n\n");
        g.close();
        std::filesystem::remove(pcsr_path, ec);
        return {"bfs_100k_3hop", BenchStatus::NoData, "timer-resolution"};
    }
    const double avg_visited = static_cast<double>(total_visited) / kQueries;
    const bool within_target = avg_ms < kBfsBudgetMs;
    std::printf("100,000-node / %u-edge 3-hop BFS: %.4f ms/query (avg %.1f nodes visited; <%.1f ms target) [%s]\n\n",
                g.edge_live_count(), avg_ms, avg_visited, kBfsBudgetMs, within_target ? "PASS" : "FAIL");

    g.close();
    std::filesystem::remove(pcsr_path, ec);

    return within_target ? BenchOutcome{"bfs_100k_3hop", BenchStatus::Ok, {}}
                         : BenchOutcome{"bfs_100k_3hop", BenchStatus::Fail, "5ms-target-missed"};
}

/* 0. What this benchmark measures and how its counters are obtained. */
BenchOutcome report_bench_characterization(int core, bool pinned) {
    std::printf("=== 0. Benchmark Characterization ===\n");
    std::printf("legacy sections 1-6: wall-clock only (steady_clock). They time STREAM\n"
                "  triad, 8-lane SHA-256, 256-lane FWHT, MetaGNN Q16, webl intersection,\n"
                "  Dyson LOD projection and 3-hop BFS. The only counters available there\n"
                "  are sysfs cache geometry, RAPL energy, /proc/loadavg and process RSS;\n"
                "  no perf_event counter is read. A wall-clock-only claim is a\n"
                "  throughput, not a roofline.\n");
    std::printf("roofline sections 7-10: real perf_event_open counters (cycles,\n"
                "  instructions, L1D read misses, LLC misses, branch misses) through\n"
                "  cyber::hw::PmuScope; operational intensity from static kernel\n"
                "  counts; machine balance = peak FLOP/s / peak byte/s.\n");
    std::printf("affinity: physical core %d, pin %s\n\n", core,
                pinned ? "succeeded" : "FAILED");
    return {"bench_characterization", pinned ? BenchStatus::Ok : BenchStatus::Fail,
            pinned ? std::string{} : std::string{"affinity-pin-failed"}};
}

/* 7. Roofline arithmetic exactness against synthetic counters. */
BenchOutcome bench_roofline_arithmetic() {
    std::printf("=== 7. Roofline Arithmetic Exactness (synthetic counters) ===\n");

    struct Case {
        const char* name;
        uint64_t    ops;
        uint64_t    bytes;
        double      seconds;
        double      peak_flops_s;
        double      ref_ai;
        double      ref_flops_s;
        double      ref_gflops;
        double      ref_pct;
    };
    /* Hand-computed references (all exact binary fractions):
     *   A: ops=2^22, bytes=2^20 -> AI=4 FLOP/byte; sec=2^-9, peak=2^34
     *      FLOP/s=2^31=2147483648 (2.147483648 GFLOP/s); %peak=2^31/2^34=12.5
     *   B: ops=3*2^20, bytes=2^19 -> AI=6 FLOP/byte; sec=2^-8, peak=3*2^33
     *      FLOP/s=3*2^28=805306368 (0.805306368 GFLOP/s); %peak=1/32=3.125 */
    const Case cases[] = {
        {"A", 1u << 22, 1u << 20, 1.0 / 512.0, std::ldexp(1.0, 34), 4.0, 2147483648.0,
         2.147483648, 12.5},
        {"B", 3u << 20, 1u << 19, 1.0 / 256.0, 3.0 * std::ldexp(1.0, 33), 6.0, 805306368.0,
         0.805306368, 3.125},
    };

    for (const Case& c : cases) {
        const RooflineArithmetic r =
            roofline_arithmetic(c.ops, c.bytes, c.seconds, c.peak_flops_s);
        BENCH_CHECK(r.measured(), "synthetic roofline point must be measured");
        std::printf("case %s: ops=%llu bytes=%llu sec=%s peak=%s\n",
                    c.name, static_cast<unsigned long long>(c.ops),
                    static_cast<unsigned long long>(c.bytes), hex_double(c.seconds).c_str(),
                    hex_double(c.peak_flops_s).c_str());
        std::printf("  computed : AI=%s FLOP/byte | FLOP/s=%s (%s GFLOP/s) | %%peak=%s\n",
                    hex_double(r.ai).c_str(), hex_double(r.flops_s).c_str(),
                    hex_double(r.gflops).c_str(), hex_double(r.pct_peak).c_str());
        std::printf("  reference: AI=%s FLOP/byte | FLOP/s=%s (%s GFLOP/s) | %%peak=%s\n",
                    hex_double(c.ref_ai).c_str(), hex_double(c.ref_flops_s).c_str(),
                    hex_double(c.ref_gflops).c_str(), hex_double(c.ref_pct).c_str());
        BENCH_CHECK(r.ai == c.ref_ai, "AI != hand-computed reference");
        BENCH_CHECK(r.flops_s == c.ref_flops_s, "FLOP/s != hand-computed reference");
        BENCH_CHECK(r.gflops == c.ref_gflops, "GFLOP/s != hand-computed reference");
        BENCH_CHECK(r.pct_peak == c.ref_pct, "%peak != hand-computed reference");
    }

    /* Typed absence: a missing denominator or peak is NODATA, never a 0.0. */
    const RooflineArithmetic no_bytes = roofline_arithmetic(1000, 0, 0.5, 1e10);
    const RooflineArithmetic no_time  = roofline_arithmetic(1000, 100, 0.0, 1e10);
    const RooflineArithmetic no_peak  = roofline_arithmetic(1000, 100, 0.5, 0.0);
    BENCH_CHECK(no_bytes.nodata != nullptr && std::strcmp(no_bytes.nodata, "NODATA:zero-bytes") == 0,
                "bytes=0 must be NODATA:zero-bytes");
    BENCH_CHECK(no_time.nodata != nullptr &&
                    std::strcmp(no_time.nodata, "NODATA:unmeasurable-time") == 0,
                "seconds=0 must be NODATA:unmeasurable-time");
    BENCH_CHECK(no_peak.nodata != nullptr && std::strcmp(no_peak.nodata, "NODATA:peak-unknown") == 0,
                "peak=0 must be NODATA:peak-unknown");
    BENCH_CHECK(!(no_bytes.ai == no_bytes.ai) && !(no_bytes.flops_s == no_bytes.flops_s) &&
                    !(no_time.gflops == no_time.gflops) && !(no_peak.pct_peak == no_peak.pct_peak),
                "typed absence must be NaN, never 0.0");
    std::printf("typed absence: bytes=0 -> %s | sec=0 -> %s | peak=0 -> %s (fields NaN, no 0.0)\n\n",
                no_bytes.nodata, no_time.nodata, no_peak.nodata);
    return {"roofline_arithmetic", BenchStatus::Ok, {}};
}

#if defined(__linux__)
/* Denies perf_event_open with EPERM.  Irreversible for the calling process,
 * so it is only ever installed in the forked probe child. */
bool install_perf_deny_seccomp() {
    sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(__NR_perf_event_open), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    sock_fprog prog{};
    prog.len    = static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0]));
    prog.filter = filter;
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
    return ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
}
#endif

/* Runs the blocked-PMU branch for real in a child process.  `ok` is true only
 * when every counter was absent and the reason was NODATA:pmu-paranoid. */
std::string run_seccomp_blocked_probe(bool* ok) {
    *ok = false;
#if defined(__linux__)
    int fds[2];
    if (::pipe(fds) != 0) return "NODATA:pipe-failed";
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return "NODATA:fork-failed";
    }
    if (pid == 0) {
        ::close(fds[0]);
        if (!install_perf_deny_seccomp()) {
            const char msg[] = "NODATA:seccomp-install-failed";
            const ssize_t w = ::write(fds[1], msg, sizeof(msg) - 1);
            (void)w;
            ::_exit(3);
        }
        cyber::hw::PmuScope                scope;
        const cyber::hw::PmuCounterSnapshot snap = scope.read();
        const bool all_absent = !snap.cycles && !snap.instructions && !snap.l1d_misses &&
                                !snap.llc_misses && !snap.branch_misses;
        const bool reason_ok = snap.nodata_reason == cyber::hw::kPmuNoDataParanoid;
        std::string msg = all_absent && reason_ok ? "OK:" : "BAD:";
        msg += std::string(snap.nodata_reason);
        const ssize_t w = ::write(fds[1], msg.data(), msg.size());
        (void)w;
        ::_exit(all_absent && reason_ok ? 0 : 1);
    }
    ::close(fds[1]);
    char          buf[64] = {};
    const ssize_t n       = ::read(fds[0], buf, sizeof(buf) - 1);
    ::close(fds[0]);
    int status = 0;
    if (::waitpid(pid, &status, 0) != pid) return "NODATA:waitpid-failed";
    const bool exited_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    *ok = exited_ok && n > 3;
    return n > 0 ? std::string(buf, static_cast<size_t>(n)) : std::string("NODATA:no-child-report");
#else
    return "NODATA:non-linux";
#endif
}

/* 8. PMU honesty: real counters when permitted, typed NODATA when refused. */
BenchOutcome bench_pmu_honesty(int core) {
    std::printf("=== 8. PMU Honesty (perf_event_open, pinned to core %d) ===\n", core);

    std::string blocked_reason;

    /* (i) Permitted path: real counters around a DRAM-sized streaming sum. */
    {
        constexpr size_t kBytes = 64ull << 20; /* 8x the 8 MiB L3 */
        const size_t     n      = kBytes / sizeof(double);
        std::vector<double> a(n);
        for (size_t i = 0; i < n; ++i) a[i] = 1.0 + static_cast<double>(i % 17) * 0.25;

        cyber::hw::PmuCounterSnapshot snap;
        {
            cyber::hw::PmuScope scope(core);
            g_kernel_sink = stream_sum(a.data(), n);
            snap          = scope.read();
        }

        const std::string_view reason =
            snap.nodata_reason.empty() ? std::string_view("NODATA:pmu-partial")
                                       : snap.nodata_reason;
        const auto print_counter = [reason](const char* name,
                                            const std::optional<uint64_t>& v) {
            if (v) {
                std::printf("  %-13s = %llu\n", name, static_cast<unsigned long long>(*v));
            } else {
                std::printf("  %-13s = %.*s\n", name, static_cast<int>(reason.size()),
                            reason.data());
            }
        };
        print_counter("cycles", snap.cycles);
        print_counter("instructions", snap.instructions);
        print_counter("l1d_misses", snap.l1d_misses);
        print_counter("llc_misses", snap.llc_misses);
        print_counter("branch_misses", snap.branch_misses);

        if (snap.blocked()) {
            blocked_reason = std::string(reason);
            std::printf("PMU_PERMITTED=0 reason=%s\n", blocked_reason.c_str());
        } else {
            BENCH_CHECK(snap.cycles.has_value() && *snap.cycles > 0,
                        "cycles must be non-zero when the PMU is permitted");
            BENCH_CHECK(snap.instructions.has_value() && *snap.instructions > 0,
                        "instructions must be non-zero when the PMU is permitted");
            BENCH_CHECK(snap.llc_misses.has_value() && *snap.llc_misses > 0,
                        "LLC misses must be non-zero for a DRAM-sized kernel");
            const double ipc = snap.ipc();
            std::printf("PMU_PERMITTED=1 IPC=%.3f (plausible band 0.1..5)\n", ipc);
            BENCH_CHECK(ipc >= 0.1 && ipc <= 5.0, "IPC outside the plausible 0.1..5 band");
        }
    }

    /* (ii) Cut-wire: when perf_event_open is refused, every counter must be
     * typed NODATA - the probe would fail if any 0 were reported instead. */
    bool              seccomp_ok = false;
    const std::string seccomp    = run_seccomp_blocked_probe(&seccomp_ok);
    std::printf("  seccomp cut-wire: %s (%s)\n\n", seccomp.c_str(),
                seccomp_ok ? "PASS" : "FAIL");
    BENCH_CHECK(seccomp_ok,
                "seccomp-blocked perf_event_open must be NODATA:pmu-paranoid with no 0 counter");

    if (!blocked_reason.empty()) {
        return {"pmu_honesty", BenchStatus::NoData, blocked_reason};
    }
    return {"pmu_honesty", BenchStatus::Ok, {}};
}

/* 9. Roofline classification against the machine balance point. */
BenchOutcome bench_roofline_classification(int core) {
    std::printf("=== 9. Roofline Classification vs Machine Balance ===\n");

    /* Compute-bound probe (also the compute roof): AI = 16 FLOP/byte. */
    constexpr size_t kFmaN = 1u << 18; /* 2 MiB, L2 resident */
    std::vector<double> fma_in(kFmaN);
    for (size_t i = 0; i < kFmaN; ++i) fma_in[i] = 0.5 + static_cast<double>(i % 13) * 0.25;
    g_kernel_sink      = fma_chain(fma_in.data(), kFmaN); /* warmup */
    const double fma_sec = best_seconds([&] { return fma_chain(fma_in.data(), kFmaN); }, 8);
    if (!(fma_sec > 0.0)) {
        return {"roofline_classification", BenchStatus::NoData, "timer-resolution"};
    }
    const double fma_ops    = static_cast<double>(kFmaN) * 128.0;
    const double fma_bytes  = static_cast<double>(kFmaN) * 8.0;
    const double fma_gflops = fma_ops / fma_sec / 1e9;
    const double fma_gbps   = fma_bytes / fma_sec / 1e9;
    const double fma_ai     = fma_ops / fma_bytes;

    /* Memory-bound probe: streaming sum, AI = 1 FLOP / 8 bytes = 0.125. */
    const size_t        sum_n = (size_t{64} << 20) / sizeof(double); /* 64 MiB */
    std::vector<double> sum_in(sum_n);
    for (size_t i = 0; i < sum_n; ++i) sum_in[i] = 1.0 + static_cast<double>(i % 17) * 0.25;
    g_kernel_sink       = stream_sum(sum_in.data(), sum_n); /* warmup */
    const double sum_sec = best_seconds([&] { return stream_sum(sum_in.data(), sum_n); }, 8);
    if (!(sum_sec > 0.0)) {
        return {"roofline_classification", BenchStatus::NoData, "timer-resolution"};
    }
    const double sum_ops    = static_cast<double>(sum_n);
    const double sum_bytes  = static_cast<double>(sum_n) * 8.0;
    const double sum_gbps   = sum_bytes / sum_sec / 1e9;
    const double sum_gflops = sum_ops / sum_sec / 1e9;
    const double sum_ai     = sum_ops / sum_bytes;

    /* Machine balance = measured compute roof / measured bandwidth roof.
     * The compute roof is a lower bound from the FMA probe; the bandwidth
     * roof is section 2's STREAM-triad best. */
    const double peak_gflops = fma_gflops;
    const double peak_gbps   = g_stream_best_gbps;
    const double balance     = (peak_gbps > 0.0) ? peak_gflops / peak_gbps : kNotMeasured;
    const double freq_ghz    = read_max_freq_ghz(core);
    const double balance_model =
        (freq_ghz > 0.0 && peak_gbps > 0.0) ? (freq_ghz * 8.0) / peak_gbps : kNotMeasured;

    std::printf("machine balance = %.4f FLOP/byte "
                "(%.3f GFLOP/s MEASURED:FMA-probe / %.3f GB/s MEASURED:STREAM-triad)\n",
                balance, peak_gflops, peak_gbps);
    if (balance_model == balance_model) {
        std::printf("machine balance model = %.4f FLOP/byte "
                    "(%.3f GFLOP/s MODEL:%.2fGHz*4lanes*2flop*1fma/cycle / %.3f GB/s)\n",
                    balance_model, freq_ghz * 8.0, freq_ghz, peak_gbps);
    }

    if (!(balance > 0.0)) {
        std::printf("classification: NODATA:machine-balance-unknown\n\n");
        return {"roofline_classification", BenchStatus::NoData, "machine-balance-unknown"};
    }

    const char* sum_class = classify_roofline(sum_ai, balance);
    const char* fma_class = classify_roofline(fma_ai, balance);
    std::printf("kernel stream_sum AI=%s FLOP/byte | %.3f GB/s (%5.1f%% of BW roof) | "
                "%.3f GFLOP/s (%5.1f%% of compute roof) -> %s\n",
                hex_double(sum_ai).c_str(), sum_gbps, 100.0 * sum_gbps / peak_gbps, sum_gflops,
                100.0 * sum_gflops / peak_gflops, sum_class);
    std::printf("kernel fma_chain  AI=%s FLOP/byte | %.3f GB/s (%5.1f%% of BW roof) | "
                "%.3f GFLOP/s (%5.1f%% of compute roof) -> %s\n",
                hex_double(fma_ai).c_str(), fma_gbps, 100.0 * fma_gbps / peak_gbps, fma_gflops,
                100.0 * fma_gflops / peak_gflops, fma_class);
    std::printf("(a read-only kernel may exceed the mixed read+write triad roof; the\n"
                " compute roof is a lower bound from the same FMA probe)\n\n");

    BENCH_CHECK(std::strcmp(sum_class, "memory-bound") == 0,
                "streaming sum must classify memory-bound");
    BENCH_CHECK(std::strcmp(fma_class, "compute-bound") == 0,
                "dense FMA chain must classify compute-bound");
    /* The empirical behaviour must agree with the label. */
    BENCH_CHECK(sum_gbps / peak_gbps > sum_gflops / peak_gflops,
                "memory-bound kernel must sit nearer the bandwidth roof");
    BENCH_CHECK(fma_gflops / peak_gflops > fma_gbps / peak_gbps,
                "compute-bound kernel must sit nearer the compute roof");
    return {"roofline_classification", BenchStatus::Ok, {}};
}

/* 10. Deterministic receipt over the arithmetic fields only. */
std::string roofline_receipt() {
    std::string out;
    const auto  add = [&out](const char* name, uint64_t ops, uint64_t bytes, double sec,
                            double peak, double balance) {
        const RooflineArithmetic r = roofline_arithmetic(ops, bytes, sec, peak);
        out += name;
        out += " ops=";
        out += std::to_string(ops);
        out += " bytes=";
        out += std::to_string(bytes);
        out += " sec=";
        out += hex_double(sec);
        out += " peak=";
        out += hex_double(peak);
        out += " ai=";
        out += hex_double(r.ai);
        out += " flops=";
        out += hex_double(r.flops_s);
        out += " pct=";
        out += hex_double(r.pct_peak);
        out += " class=";
        out += classify_roofline(r.ai, balance);
        out += '\n';
    };
    /* A fixed synthetic balance makes the classification deterministic too;
     * the measured balance is deliberately NOT part of the receipt. */
    constexpr double kReceiptBalance = 2.0;
    add("A", 1u << 22, 1u << 20, 1.0 / 512.0, std::ldexp(1.0, 34), kReceiptBalance);
    add("B", 3u << 20, 1u << 19, 1.0 / 256.0, 3.0 * std::ldexp(1.0, 33), kReceiptBalance);
    add("sum", 1u << 20, 1u << 23, 1.0 / 64.0, std::ldexp(1.0, 34), kReceiptBalance);
    add("fma", 1u << 27, 1u << 23, 1.0 / 64.0, std::ldexp(1.0, 34), kReceiptBalance);
    return out;
}

BenchOutcome bench_receipt_determinism() {
    std::printf("=== 10. Receipt Determinism ===\n");
    const std::string r1 = roofline_receipt();
    const std::string r2 = roofline_receipt();
    const std::string h1 = cyber::core::sha256_hex(r1);
    const std::string h2 = cyber::core::sha256_hex(r2);
    std::printf("RECEIPT_SHA256=%s\n", h1.c_str());
    std::printf("RECEIPT_SHA256_2=%s\n", h2.c_str());
    BENCH_CHECK(r1 == r2, "arithmetic receipt text differs between runs");
    BENCH_CHECK(h1 == h2, "receipt SHA differs between runs");
    std::printf("DETERMINISM=%s (measured counters are excluded by construction)\n\n",
                h1 == h2 ? "PASS" : "FAIL");
    return {"receipt_determinism", BenchStatus::Ok, {}};
}

} // namespace

int main() {
    std::printf("=== Cybernetic Harness v2 Hardware PMU Roofline & AVX2 Benchmark Suite ===\n\n");

    /* One thread on one physical core: never an SMT sibling. */
    const int  core   = pick_physical_core();
    const bool pinned = pin_this_thread(core);

    std::vector<BenchOutcome> outcomes;

    auto run_bench = [&outcomes](const char* name, auto&& fn) {
        try {
            outcomes.push_back(fn());
            if (outcomes.back().name.empty()) outcomes.back().name = name;
        } catch (const BenchFailure& f) {
            outcomes.push_back({name, BenchStatus::Fail, std::string("check-failed: ") + f.message});
        } catch (const std::exception& e) {
            outcomes.push_back({name, BenchStatus::Fail, std::string("exception: ") + e.what()});
        } catch (...) {
            outcomes.push_back({name, BenchStatus::Fail, "unknown-exception"});
        }
    };

    run_bench("bench_characterization",
              [core, pinned] { return report_bench_characterization(core, pinned); });
    run_bench("pmu_snapshot", [] { return report_hardware_cache_and_pmu(); });
    const auto geom = cyber::metrology::HardwarePmu::discover_cache_geometry();
    run_bench("stream_triad", [l3 = geom.l3_bytes] { return bench_stream_triad(l3); });

    std::printf("=== 3. AVX2 vs Scalar Speedups (bit-identity verified) ===\n");
    run_bench("sha256_avx2_vs_scalar", [] { return bench_sha256_avx2_vs_scalar(); });
    run_bench("fwht_avx2_vs_scalar", [] { return bench_fwht_avx2_vs_scalar(); });
    run_bench("metagnn_avx2_vs_scalar", [] { return bench_metagnn_avx2_vs_scalar(); });
    run_bench("webl_intersect_avx2_vs_scalar", [] { return bench_webl_intersect_avx2_vs_scalar(); });

    run_bench("dyson_lod_50k", [] { return bench_dyson_lod_50k(); });
    run_bench("bfs_100k_3hop", [] { return bench_bfs_100k_3hop(); });

    run_bench("roofline_arithmetic", [] { return bench_roofline_arithmetic(); });
    run_bench("pmu_honesty", [core] { return bench_pmu_honesty(core); });
    run_bench("roofline_classification", [core] { return bench_roofline_classification(core); });
    run_bench("receipt_determinism", [] { return bench_receipt_determinism(); });

    std::printf("=== 6. Live Process Memory Residency ===\n");
    std::printf("LIVE_VMRSS_MIB=%.2f\n", cyber::core::get_process_rss_mib());

    /* Cut-wire self-test hook: can only force a worse verdict (FAIL/NODATA),
     * never PASS, so it cannot mask a real failure. Off unless explicitly set. */
    if (const char* selftest = std::getenv("CYBER_ROOFLINE_SELFTEST"); selftest != nullptr && *selftest != '\0') {
        if (std::strcmp(selftest, "nodata") == 0) {
            outcomes.push_back({"selftest", BenchStatus::NoData, "cut-wire-selftest"});
        } else if (std::strcmp(selftest, "fail") == 0) {
            outcomes.push_back({"selftest", BenchStatus::Fail, "cut-wire-selftest"});
        } else {
            std::fprintf(stderr, "[BENCH] unknown CYBER_ROOFLINE_SELFTEST=%s (nodata|fail)\n", selftest);
        }
    }

    /* Aggregate: FAIL dominates, then NODATA, and PASS only when every
     * recorded benchmark is Ok. */
    BenchStatus worst = BenchStatus::Ok;
    std::string nodata_reason;
    for (const auto& o : outcomes) {
        if (o.status == BenchStatus::Fail) {
            worst = BenchStatus::Fail;
            break;
        }
        if (o.status == BenchStatus::NoData && worst == BenchStatus::Ok) {
            worst = BenchStatus::NoData;
            nodata_reason = o.detail.empty() ? "unspecified" : o.detail;
        }
    }

    std::string verdict;
    if (worst == BenchStatus::Fail) {
        verdict = "FAIL";
    } else if (worst == BenchStatus::NoData) {
        verdict = "NODATA:" + nodata_reason;
    } else {
        verdict = "PASS";
    }

    std::printf("\nBENCH_SECTIONS=%zu\n", outcomes.size());
    for (const auto& o : outcomes) {
        const char* status = (o.status == BenchStatus::Ok) ? "OK"
                           : (o.status == BenchStatus::Fail) ? "FAIL" : "NODATA";
        if (o.detail.empty()) {
            std::printf("SECTION %s %s\n", o.name.c_str(), status);
        } else {
            std::printf("SECTION %s %s:%s\n", o.name.c_str(), status, o.detail.c_str());
        }
    }
    std::printf("AVX2_SCALAR_BIT_DIFFS=%llu\n", static_cast<unsigned long long>(g_parity_failures));
    std::printf("VERDICT=%s\n", verdict.c_str());

    if (verdict == "PASS") return 0;
    if (verdict.rfind("NODATA", 0) == 0) return 3;
    return 1;
}
