#include "cyber/bottleneck.hpp"

#include "cyber/core.hpp"
#include "cyber/hardware.hpp"
#include "cyber/platform.hpp"

#include <sys/resource.h>

#if defined(__linux__)
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <time.h>
#include <vector>

namespace cyber::diag {
namespace {

/* ------------------------------------------------------------------------- */
/* Documented thresholds. Every classification below cites the one it used.  */
/* ------------------------------------------------------------------------- */

/* Ridge point fallback when the host clock is NODATA. 4 ops/byte sits between
 * a scalar core and an AVX2 core feeding DRAM; it is a MODEL, not a probe. */
constexpr double kDefaultRidgeOpsPerByte = 4.0;

/* An allocation-heavy run: at least this many allocations, or this many per
 * expected op, is treated as allocation-dominated. */
constexpr uint64_t kAllocationFloor = 1000;
constexpr double   kAllocationsPerOp = 0.01;

/* Page-fault pressure used only when the workload does NOT report an
 * allocation count: many minor faults over a small working set. */
constexpr uint64_t kFaultPressureFloor = 100000;

/* CPU/wall below this means the thread spent most of its time blocked. */
constexpr double kBlockedRatio = 0.6;

/* Stability bands for the wall-time coefficient of variation. */
constexpr double kCvStable = 0.05;
constexpr double kCvNoisy  = 0.30;

/* Minimum repeats before a class may be claimed. */
constexpr int kMinRepeatsForClass = 3;

/* ------------------------------------------------------------------------- */
/* Clock helpers                                                             */
/* ------------------------------------------------------------------------- */

double ts_diff_s(const timespec& a, const timespec& b) {
    return static_cast<double>(b.tv_sec - a.tv_sec) +
           static_cast<double>(b.tv_nsec - a.tv_nsec) * 1e-9;
}

timespec now(clockid_t id) {
    timespec t{};
    clock_gettime(id, &t);
    return t;
}

/* ------------------------------------------------------------------------- */
/* /proc and rusage sampling                                                 */
/* ------------------------------------------------------------------------- */

struct ProcSample {
    uint64_t rss_bytes  = 0;
    uint64_t hwm_bytes  = 0;
    uint64_t io_rchar   = 0;
    uint64_t io_wchar   = 0;
    uint64_t io_read    = 0;
    uint64_t io_write   = 0;
    uint64_t minflt     = 0;
    uint64_t majflt     = 0;
    uint64_t nvcsw      = 0; // voluntary context switches (blocked/yielded)
    uint64_t nivcsw     = 0; // involuntary context switches (preempted)
    bool     status_ok  = false;
    bool     io_ok      = false;
    bool     rusage_ok  = false;
};

uint64_t parse_trailing_u64(std::string_view line) {
    size_t i = line.size();
    while (i > 0 && (line[i - 1] < '0' || line[i - 1] > '9')) --i;
    size_t end = i;
    while (i > 0 && line[i - 1] >= '0' && line[i - 1] <= '9') --i;
    uint64_t v = 0;
    for (size_t k = i; k < end; ++k) v = v * 10 + static_cast<uint64_t>(line[k] - '0');
    return v;
}

ProcSample sample_proc() {
    ProcSample s;
    std::string err;

    std::string status;
    if (cyber::platform::self_status_text(&status, &err)) {
        std::size_t pos = 0;
        while (pos < status.size()) {
            std::size_t eol = status.find('\n', pos);
            if (eol == std::string::npos) eol = status.size();
            const std::string_view line(status.data() + pos, eol - pos);
            if (line.rfind("VmRSS:", 0) == 0) {
                s.rss_bytes = parse_trailing_u64(line) * 1024ull; // kB -> bytes
                s.status_ok = true;
            } else if (line.rfind("VmHWM:", 0) == 0) {
                s.hwm_bytes = parse_trailing_u64(line) * 1024ull;
                s.status_ok = true;
            }
            pos = eol + 1;
        }
    }

    std::string io;
    if (cyber::platform::proc_text("/proc/self/io", &io, &err)) {
        std::size_t pos = 0;
        while (pos < io.size()) {
            std::size_t eol = io.find('\n', pos);
            if (eol == std::string::npos) eol = io.size();
            const std::string_view line(io.data() + pos, eol - pos);
            const size_t colon = line.find(':');
            if (colon != std::string_view::npos) {
                const std::string_view key = line.substr(0, colon);
                const uint64_t v = parse_trailing_u64(line);
                if (key == "rchar") { s.io_rchar = v; s.io_ok = true; }
                else if (key == "wchar") { s.io_wchar = v; s.io_ok = true; }
                else if (key == "read_bytes") { s.io_read = v; s.io_ok = true; }
                else if (key == "write_bytes") { s.io_write = v; s.io_ok = true; }
            }
            pos = eol + 1;
        }
    }

    struct rusage ru {};
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
        s.minflt = static_cast<uint64_t>(ru.ru_minflt);
        s.majflt = static_cast<uint64_t>(ru.ru_majflt);
        s.nvcsw  = static_cast<uint64_t>(ru.ru_nvcsw);
        s.nivcsw = static_cast<uint64_t>(ru.ru_nivcsw);
        s.rusage_ok = true;
    }
    return s;
}

/* ------------------------------------------------------------------------- */
/* PMU (perf_event_open), read only when the kernel permits it               */
/* ------------------------------------------------------------------------- */

enum PmuIndex : int {
    PmuCycles = 0,
    PmuInstructions,
    PmuCacheReferences,
    PmuCacheMisses,
    PmuStalledFrontend,
    PmuStalledBackend,
    PmuBranchInstructions,
    PmuBranchMisses,
    PmuEventCount
};

struct PmuSamples {
    bool        ok = false;
    std::string status = "NODATA:pmu-unprivileged";
    uint64_t    value[PmuEventCount] = {};
    bool        field_ok[PmuEventCount] = {};
};

#if defined(__linux__)

constexpr uint64_t kPmuConfig[PmuEventCount] = {
    PERF_COUNT_HW_CPU_CYCLES,
    PERF_COUNT_HW_INSTRUCTIONS,
    PERF_COUNT_HW_CACHE_REFERENCES,
    PERF_COUNT_HW_CACHE_MISSES,
    PERF_COUNT_HW_STALLED_CYCLES_FRONTEND,
    PERF_COUNT_HW_STALLED_CYCLES_BACKEND,
    PERF_COUNT_HW_BRANCH_INSTRUCTIONS,
    PERF_COUNT_HW_BRANCH_MISSES,
};

long perf_event_open(struct perf_event_attr* attr) {
    return syscall(__NR_perf_event_open, attr, 0, -1, -1, 0);
}

class PmuSession {
public:
    PmuSession() { open_all(); }
    ~PmuSession() {
        for (int fd : fds_) {
            if (fd >= 0) ::close(fd);
        }
    }
    PmuSession(const PmuSession&) = delete;
    PmuSession& operator=(const PmuSession&) = delete;

    bool ok() const { return ok_; }
    const std::string& status() const { return status_; }

    void start() {
        if (!ok_) return;
        for (int i = 0; i < PmuEventCount; ++i) {
            if (fds_[i] < 0) continue;
            ioctl(fds_[i], PERF_EVENT_IOC_RESET, 0);
            ioctl(fds_[i], PERF_EVENT_IOC_ENABLE, 0);
        }
    }
    void stop() {
        if (!ok_) return;
        for (int i = 0; i < PmuEventCount; ++i) {
            if (fds_[i] >= 0) ioctl(fds_[i], PERF_EVENT_IOC_DISABLE, 0);
        }
    }
    void read(PmuSamples& out) {
        if (!ok_) return;
        for (int i = 0; i < PmuEventCount; ++i) {
            if (fds_[i] < 0) continue;
            uint64_t v = 0;
            const ssize_t n = ::read(fds_[i], &v, sizeof(v));
            if (n == static_cast<ssize_t>(sizeof(v))) {
                out.value[i] += v;
                out.field_ok[i] = true;
            }
        }
        out.ok = out.field_ok[PmuCycles];
        out.status = status_;
    }

private:
    void open_all() {
        for (int& fd : fds_) fd = -1;

        if (std::getenv("CYBER_DIAG_DISABLE_PMU") != nullptr) {
            status_ = "NODATA:pmu-disabled:test-seam";
            return;
        }

        for (int i = 0; i < PmuEventCount; ++i) {
            struct perf_event_attr attr {};
            attr.type = PERF_TYPE_HARDWARE;
            attr.size = sizeof(attr);
            attr.config = kPmuConfig[i];
            attr.disabled = 1;
            attr.exclude_kernel = 1;
            attr.exclude_hv = 1;
            attr.inherit = 0;

            const long fd = perf_event_open(&attr);
            if (fd < 0) {
                if (i == PmuCycles) {
                    if (errno == EPERM || errno == EACCES) {
                        status_ = "NODATA:pmu-unprivileged";
                    } else {
                        status_ = std::string("NODATA:pmu-unavailable:") + std::strerror(errno);
                    }
                    return;
                }
                continue; // this counter is unsupported; the others may work
            }
            fds_[i] = static_cast<int>(fd);
        }
        ok_ = fds_[PmuCycles] >= 0;
        if (ok_) status_ = "MEASURED:perf_event_open";
    }

    int         fds_[PmuEventCount] {};
    bool        ok_ = false;
    std::string status_ = "NODATA:pmu-unprivileged";
};

#else

/* No PMU backend outside Linux (the counters ride on perf_event_open). The
 * session never opens a counter and every read is a typed NODATA, never a
 * zero dressed up as a measurement. */
class PmuSession {
public:
    bool ok() const { return false; }
    const std::string& status() const { return status_; }
    void start() {}
    void stop() {}
    void read(PmuSamples& out) { out.status = status_; }

private:
    std::string status_ = cyber::platform::unsupported_platform_reason();
};

#endif

/* ------------------------------------------------------------------------- */
/* Machine balance: peak op rate is a MODEL, bandwidth is MEASURED once.     */
/* ------------------------------------------------------------------------- */

double measure_stream_gbps() {
    static double cached = -1.0;
    if (cached >= 0.0) return cached;

    constexpr size_t kBytes = 64ull << 20; // comfortably above any L3 here
    auto* buf = static_cast<uint64_t*>(std::aligned_alloc(64, kBytes));
    if (buf == nullptr) {
        cached = 0.0;
        return cached;
    }
    const size_t n = kBytes / sizeof(uint64_t);
    for (size_t i = 0; i < n; ++i) buf[i] = i * 2654435761ull;

    /* A single pass measures whatever the scheduler happened to do to us;
     * that one-shot estimate swung the derived ridge by 4x run to run. The
     * peak is the *best* (least preempted) pass: a MODEL that external load
     * can only lower, never raise. */
    constexpr int kPasses = 5;
    double best_sec = 0.0;
    uint64_t acc = 0;
    for (int pass = 0; pass < kPasses; ++pass) {
        const timespec t0 = now(CLOCK_MONOTONIC);
        for (size_t i = 0; i < n; ++i) acc += buf[i];
        const timespec t1 = now(CLOCK_MONOTONIC);
        const double sec = ts_diff_s(t0, t1);
        if (sec > 0.0 && (best_sec == 0.0 || sec < best_sec)) best_sec = sec;
    }

    std::free(buf);
    volatile uint64_t sink = acc;
    (void)sink;

    cached = best_sec > 0.0 ? static_cast<double>(kBytes) / best_sec / 1e9 : 0.0;
    return cached;
}

struct MachineBalance {
    double      peak_ops_per_s = 0.0;
    std::string ops_basis      = "NODATA:clock-unmodeled";
    double      peak_gbps      = 0.0;
    std::string bandwidth_basis = "NODATA:bandwidth-unmeasured";
    double      ridge          = kDefaultRidgeOpsPerByte;
    std::string state          = "MODEL:default-ridge";
};

MachineBalance derive_balance(const hardware::HardwareCaps& caps) {
    MachineBalance mb;

    /* MODEL: vector lanes per cycle for the attested ISA. 8-wide integer
     * AVX2, two vector ports; FMA doubles the floating-point rate. */
    double ops_per_cycle = 1.0;
    if (caps.avx2 && caps.fma) ops_per_cycle = 16.0;
    else if (caps.avx2) ops_per_cycle = 8.0;
    else if (caps.sse42) ops_per_cycle = 4.0;

    const uint32_t freq = caps.max_freq_mhz != 0 ? caps.max_freq_mhz : caps.base_freq_mhz;
    if (freq != 0) {
        mb.peak_ops_per_s = static_cast<double>(freq) * 1.0e6 * ops_per_cycle;
        mb.ops_basis = "MODEL:max_freq*isa_lanes";
    }

    mb.peak_gbps = measure_stream_gbps();
    if (mb.peak_gbps > 0.0) mb.bandwidth_basis = "MEASURED:read-stream";

    if (mb.peak_ops_per_s > 0.0 && mb.peak_gbps > 0.0) {
        mb.ridge = mb.peak_ops_per_s / (mb.peak_gbps * 1e9);
        mb.state = "OK:model-ops/measured-bandwidth";
    }
    return mb;
}

/* ------------------------------------------------------------------------- */
/* Aggregation                                                               */
/* ------------------------------------------------------------------------- */

struct Aggregate {
    size_t                 n = 0;
    double                 wall_sum = 0.0;
    double                 cpu_sum  = 0.0;
    std::vector<double>    wall;
    std::vector<double>    cpu;
    double                 wall_mean = 0.0;
    double                 wall_cv   = 0.0;
    uint64_t               rss_delta = 0;
    uint64_t               hwm_delta = 0;
    uint64_t               io_rchar = 0;
    uint64_t               io_wchar = 0;
    uint64_t               io_read = 0;
    uint64_t               io_write = 0;
    uint64_t               minflt = 0;
    uint64_t               majflt = 0;
    uint64_t               nvcsw = 0;
    uint64_t               nivcsw = 0;
    bool                   rss_ok = false;
    bool                   io_ok = false;
    bool                   rusage_ok = false;
    PmuSamples             pmu;
};

double stdev(const std::vector<double>& v, double mean) {
    if (v.size() < 2) return 0.0;
    double acc = 0.0;
    for (double x : v) acc += (x - mean) * (x - mean);
    return std::sqrt(acc / static_cast<double>(v.size() - 1));
}

uint32_t cache_level_for(uint64_t working_set, const hardware::HardwareCaps& caps) {
    if (working_set == 0) return 0;
    const uint64_t l1 = caps.cache(hardware::CacheId::L1d).size_bytes;
    const uint64_t l2 = caps.cache(hardware::CacheId::L2).size_bytes;
    const uint64_t l3 = caps.cache(hardware::CacheId::L3).size_bytes;
    if (l1 != 0 && working_set <= l1) return 1;
    if (l2 != 0 && working_set <= l2) return 2;
    if (l3 != 0 && working_set <= l3) return 3;
    return 4; // memory
}

std::string fmt(const char* format, ...) __attribute__((format(printf, 1, 2)));

std::string fmt(const char* format, ...) {
    char buf[512];
    va_list args;
    va_start(args, format);
    std::vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);
    return std::string(buf);
}

std::string experiment(ExperimentKind kind, const std::string& text) {
    return std::string(experiment_kind_name(kind)) + ": " + text;
}

/* A rate that was not measured is printed as NODATA, never as 0.0. */
std::string rate_str(bool have, double value) {
    return have ? fmt("%.4f", value) : std::string("NODATA:counter-absent");
}

/* Binds the *diagnosis* (name, class, typed absence), not noisy numbers. */
std::string pmu_digest(const std::string& name, BottleneckClass cls, const std::string& nodata) {
    std::string canon = "cyber.diag.pmu.v1\n";
    canon += "name=" + name + "\n";
    canon += std::string("class=") + bottleneck_class_name(cls) + "\n";
    canon += "nodata=" + nodata + "\n";
    return core::sha256_hex(canon);
}

std::vector<std::string> experiments_for(BottleneckClass cls) {
    using K = ExperimentKind;
    switch (cls) {
        case BottleneckClass::MemoryBound:
            return {
                experiment(K::Narrow, "tile the working set to L2 and re-measure GB/s against the DRAM ceiling"),
                experiment(K::NewOracle, "add a STREAM triad control to separate read from write bandwidth"),
                experiment(K::Simulation, "sweep prefetch distance against the measured miss rate"),
                experiment(K::Audit, "pre-touch every page and confirm the run is not fault-dominated"),
            };
        case BottleneckClass::ComputeBound:
            return {
                experiment(K::Repair, "vectorize the inner loop and re-measure IPC"),
                experiment(K::NewOracle, "add a scalar reference kernel to bound the attainable speedup"),
                experiment(K::Narrow, "shorten the dependency chain and re-measure ops/s"),
                experiment(K::Audit, "verify the op count is not inflated by dead iterations"),
            };
        case BottleneckClass::CacheBound:
            return {
                experiment(K::Narrow, "sweep stride from one cache line to the set size and locate the associativity cliff"),
                experiment(K::NewAxis, "add an L1-resident variant as the upper bound"),
                experiment(K::Simulation, "replay the access trace through a set-associative cache model"),
                experiment(K::Audit, "confirm the working set estimate from measured RSS, not the declared size"),
            };
        case BottleneckClass::LatencyBound:
            return {
                experiment(K::Narrow, "shorten the dependency chain and re-measure IPC"),
                experiment(K::Simulation, "model the loop under a perfect prefetcher to bound latency exposure"),
                experiment(K::NewOracle, "add an independent-stream variant to separate latency from bandwidth"),
            };
        case BottleneckClass::AllocationBound:
            return {
                experiment(K::Repair, "replace per-object malloc with an arena and re-measure faults"),
                experiment(K::NewAxis, "vary allocation size classes to separate arena from mmap paths"),
                experiment(K::Audit, "interpose the allocator and verify no hidden allocation in the timed region"),
                experiment(K::Narrow, "batch equal-sized allocations to cut metadata overhead"),
            };
        case BottleneckClass::LockContention:
            return {
                experiment(K::Repair, "replace the lock with per-thread sharding and re-measure wall/CPU"),
                experiment(K::Audit, "capture a lock-wait histogram to prove the blocked time"),
                experiment(K::Narrow, "shrink the critical section and re-measure"),
            };
        case BottleneckClass::BranchBound:
            return {
                experiment(K::Repair, "flatten the branchy inner loop (branchless select) and re-measure mispredicts"),
                experiment(K::Narrow, "sort/partition the input so the branch predictor sees runs"),
                experiment(K::Simulation, "replay the branch trace through a predictor model to locate the aliasing branch"),
                experiment(K::Audit, "confirm the mispredict count is not inflated by cold-start iterations"),
            };
        case BottleneckClass::FrontendBound:
            return {
                experiment(K::Repair, "shrink the hot code footprint / inline the hot path and re-measure IPC"),
                experiment(K::NewOracle, "add an I-cache-resident variant as the upper bound"),
                experiment(K::Simulation, "model fetch/decode width to separate stalls from dependencies"),
                experiment(K::Audit, "verify the frontend stalls are not an artifact of the measurement window"),
            };
        case BottleneckClass::Unknown:
        case BottleneckClass::NoData:
            return {
                experiment(K::NewOracle, "add a baseline workload with a known class to calibrate the thresholds"),
                experiment(K::Audit, "check perf_event_paranoid and re-run with the PMU permitted"),
                experiment(K::Narrow, "report expected_ops and the working set so a ratio can be formed"),
            };
    }
    return {};
}

std::vector<std::string> ceilings_for(const MachineBalance& mb, const hardware::HardwareCaps& caps) {
    std::vector<std::string> out;
    if (mb.peak_ops_per_s > 0.0) {
        out.push_back(fmt("compute: %.3f Gops/s (%s)", mb.peak_ops_per_s / 1e9, mb.ops_basis.c_str()));
    } else {
        out.push_back(std::string("compute: NODATA:clock-unmodeled"));
    }
    if (mb.peak_gbps > 0.0) {
        out.push_back(fmt("memory: %.3f GB/s (%s)", mb.peak_gbps, mb.bandwidth_basis.c_str()));
    } else {
        out.push_back(std::string("memory: NODATA:bandwidth-unmeasured"));
    }
    out.push_back(fmt("machine_balance: %.4f ops/byte (%s)", mb.ridge, mb.state.c_str()));
    out.push_back(fmt("cache: L1d=%llu L2=%llu L3=%llu bytes",
                      static_cast<unsigned long long>(caps.cache(hardware::CacheId::L1d).size_bytes),
                      static_cast<unsigned long long>(caps.cache(hardware::CacheId::L2).size_bytes),
                      static_cast<unsigned long long>(caps.cache(hardware::CacheId::L3).size_bytes)));
    return out;
}

} // namespace

const char* bottleneck_class_name(BottleneckClass cls) noexcept {
    switch (cls) {
        case BottleneckClass::MemoryBound: return "memory-bound";
        case BottleneckClass::ComputeBound: return "compute-bound";
        case BottleneckClass::CacheBound: return "cache-bound";
        case BottleneckClass::LatencyBound: return "latency-bound";
        case BottleneckClass::AllocationBound: return "allocation-bound";
        case BottleneckClass::LockContention: return "lock-contention";
        case BottleneckClass::Unknown: return "unknown";
        case BottleneckClass::NoData: return "nodata";
        case BottleneckClass::BranchBound: return "branch-bound";
        case BottleneckClass::FrontendBound: return "frontend-bound";
    }
    return "nodata";
}

const char* experiment_kind_name(ExperimentKind kind) noexcept {
    switch (kind) {
        case ExperimentKind::Repair: return "repair";
        case ExperimentKind::Narrow: return "narrow";
        case ExperimentKind::NewOracle: return "new-oracle";
        case ExperimentKind::NewAxis: return "new-axis";
        case ExperimentKind::Simulation: return "simulation";
        case ExperimentKind::Audit: return "audit";
    }
    return "audit";
}

BottleneckReport diagnose(const WorkloadSpec& spec, int repeats) {
    using hardware::CacheId;

    BottleneckReport report;
    std::vector<std::string> nodata;

    if (!spec.run) {
        report.cls = BottleneckClass::NoData;
        report.nodata = "NODATA:empty-workload";
        report.next_experiments = experiments_for(BottleneckClass::NoData);
        return report;
    }
    if (repeats <= 0) {
        report.cls = BottleneckClass::NoData;
        report.nodata = fmt("NODATA:insufficient-repeats:%d", repeats);
        report.next_experiments = experiments_for(BottleneckClass::NoData);
        return report;
    }

    const hardware::HardwareCaps caps = hardware::detect_hardware();
    const MachineBalance balance = derive_balance(caps);

    /* One untimed warmup: page in code and data so the timed repeats measure
     * the workload rather than first-touch faults. */
    if (repeats >= 2) spec.run();

    Aggregate agg;
    PmuSession pmu;

    const ProcSample base = sample_proc();
    uint64_t baseline_rss = base.rss_bytes;
    uint64_t baseline_hwm = base.hwm_bytes;
    agg.rss_ok = base.status_ok;
    agg.io_ok = base.io_ok;
    agg.rusage_ok = base.rusage_ok;

    for (int r = 0; r < repeats; ++r) {
        const ProcSample before = sample_proc();
        const timespec w0 = now(CLOCK_MONOTONIC);
        const timespec c0 = now(CLOCK_PROCESS_CPUTIME_ID);

        pmu.start();
        spec.run();
        pmu.stop();

        const timespec w1 = now(CLOCK_MONOTONIC);
        const timespec c1 = now(CLOCK_PROCESS_CPUTIME_ID);
        const ProcSample after = sample_proc();

        const double wall = ts_diff_s(w0, w1);
        const double cpu  = ts_diff_s(c0, c1);
        agg.wall.push_back(wall);
        agg.cpu.push_back(cpu);
        agg.wall_sum += wall;
        agg.cpu_sum += cpu;
        ++agg.n;

        if (after.rss_bytes > baseline_rss) {
            agg.rss_delta = std::max(agg.rss_delta, after.rss_bytes - baseline_rss);
        }
        if (after.hwm_bytes > baseline_hwm) {
            agg.hwm_delta = std::max(agg.hwm_delta, after.hwm_bytes - baseline_hwm);
        }
        if (before.io_ok && after.io_ok) {
            agg.io_rchar += after.io_rchar - before.io_rchar;
            agg.io_wchar += after.io_wchar - before.io_wchar;
            agg.io_read  += after.io_read - before.io_read;
            agg.io_write += after.io_write - before.io_write;
        }
        if (before.rusage_ok && after.rusage_ok) {
            agg.minflt += after.minflt - before.minflt;
            agg.majflt += after.majflt - before.majflt;
            agg.nvcsw  += after.nvcsw - before.nvcsw;
            agg.nivcsw += after.nivcsw - before.nivcsw;
        }
        pmu.read(agg.pmu);
    }

    agg.wall_mean = agg.n != 0 ? agg.wall_sum / static_cast<double>(agg.n) : 0.0;
    const double wall_sd = stdev(agg.wall, agg.wall_mean);
    agg.wall_cv = agg.wall_mean > 0.0 ? wall_sd / agg.wall_mean : 0.0;
    const double cpu_mean = agg.n != 0 ? agg.cpu_sum / static_cast<double>(agg.n) : 0.0;

    if (agg.wall_sum <= 0.0) {
        report.cls = BottleneckClass::NoData;
        report.nodata = "NODATA:zero-duration";
        report.next_experiments = experiments_for(BottleneckClass::NoData);
        return report;
    }

    const uint64_t working_set = spec.working_set_bytes != 0 ? spec.working_set_bytes : agg.rss_delta;
    const uint32_t cache_level = cache_level_for(working_set, caps);
    const double ops_total = static_cast<double>(spec.expected_ops) * static_cast<double>(agg.n);
    const double ops_per_s = ops_total / agg.wall_sum;
    const double gbps = static_cast<double>(working_set) * static_cast<double>(agg.n) /
                        agg.wall_sum / 1e9;
    const double ai = (spec.expected_ops != 0 && working_set != 0)
                          ? static_cast<double>(spec.expected_ops) / static_cast<double>(working_set)
                          : 0.0;

    const double minflt_per_run = agg.n != 0 ? static_cast<double>(agg.minflt) / static_cast<double>(agg.n) : 0.0;
    const double allocations_per_run = static_cast<double>(spec.allocation_count);
    const double allocations_per_op = spec.expected_ops != 0
                                          ? static_cast<double>(spec.allocation_count) /
                                                static_cast<double>(spec.expected_ops)
                                          : 0.0;
    const double cpu_over_wall = agg.wall_mean > 0.0 ? cpu_mean / agg.wall_mean : 1.0;

    /* The intrinsic CPU/wall ratio is the *best* run, not the mean: external
     * load (scheduler preemption, hypervisor steal) can only lower a run's
     * ratio, never raise it, while a workload that genuinely blocks is low in
     * every run. The mean let incidental preemption fake a lock-contention
     * class, and the report sha binds the class. */
    double cpu_over_wall_best = 1.0;
    if (!agg.wall.empty()) {
        double best = 0.0;
        for (size_t i = 0; i < agg.wall.size(); ++i) {
            if (agg.wall[i] > 0.0) best = std::max(best, agg.cpu[i] / agg.wall[i]);
        }
        cpu_over_wall_best = best > 0.0 ? best : 1.0;
    }

    /* Blocked *voluntarily* (lock, sleep, I/O) is evidence of lock contention;
     * preemption is involuntary and hypervisor steal shows neither, so the
     * low-ratio branch must not claim a lock from them. */
    const bool voluntary_blocking = agg.nvcsw != 0 && agg.nvcsw > agg.nivcsw;

    const bool pmu_ok = agg.pmu.ok && agg.pmu.field_ok[PmuCycles];
    const bool have_instr = pmu_ok && agg.pmu.field_ok[PmuInstructions];
    const bool have_refs = pmu_ok && agg.pmu.field_ok[PmuCacheReferences];
    const bool have_miss = pmu_ok && agg.pmu.field_ok[PmuCacheMisses];
    const bool have_stall_fe = pmu_ok && agg.pmu.field_ok[PmuStalledFrontend];
    const bool have_stall_be = pmu_ok && agg.pmu.field_ok[PmuStalledBackend];
    const bool have_branch_instr = pmu_ok && agg.pmu.field_ok[PmuBranchInstructions];
    const bool have_branch_miss  = pmu_ok && agg.pmu.field_ok[PmuBranchMisses];

    const double ipc = (have_instr && agg.pmu.value[PmuCycles] != 0)
                           ? static_cast<double>(agg.pmu.value[PmuInstructions]) /
                                 static_cast<double>(agg.pmu.value[PmuCycles])
                           : 0.0;
    const double miss_rate = (have_refs && have_miss && agg.pmu.value[PmuCacheReferences] != 0)
                                 ? static_cast<double>(agg.pmu.value[PmuCacheMisses]) /
                                       static_cast<double>(agg.pmu.value[PmuCacheReferences])
                                 : 0.0;

    /* The pure PMU classifier runs on the counters that were actually read, so
     * branch/frontend classes stay reachable in production when perf permits
     * them. Absent counters are simply not injected (typed absence). */
    BottleneckReport pmu_classification;
    if (pmu_ok) {
        PmuCounters injected;
        injected.cycles = agg.pmu.value[PmuCycles];
        if (have_instr) injected.instructions = agg.pmu.value[PmuInstructions];
        if (have_refs) injected.cache_references = agg.pmu.value[PmuCacheReferences];
        if (have_miss) injected.cache_misses = agg.pmu.value[PmuCacheMisses];
        if (have_stall_fe) injected.frontend_stalls = agg.pmu.value[PmuStalledFrontend];
        if (have_branch_instr) injected.branch_instructions = agg.pmu.value[PmuBranchInstructions];
        if (have_branch_miss) injected.branch_misses = agg.pmu.value[PmuBranchMisses];
        pmu_classification = classify_pmu(injected, spec.name);
    }

    /* ---- typed absence ---- */
    if (!pmu_ok) nodata.push_back(pmu.status());
    if (spec.expected_ops == 0) nodata.push_back("NODATA:expected-ops-unreported");
    if (working_set == 0) nodata.push_back("NODATA:working-set-unreported");
    if (repeats < kMinRepeatsForClass) nodata.push_back(fmt("NODATA:insufficient-repeats:%d", repeats));

    /* ---- evidence ---- */
    report.evidence.push_back(fmt(
        "wall_s=%.6f cpu_s=%.6f repeats=%zu cv=%.4f cpu_over_wall=%.3f cpu_over_wall_best=%.3f",
        agg.wall_mean, cpu_mean, agg.n, agg.wall_cv, cpu_over_wall, cpu_over_wall_best));
    if (agg.rss_ok) {
        report.evidence.push_back(fmt(
            "rss_delta_bytes=%llu hwm_delta_bytes=%llu",
            static_cast<unsigned long long>(agg.rss_delta),
            static_cast<unsigned long long>(agg.hwm_delta)));
    } else {
        report.evidence.push_back("rss_delta_bytes=NODATA:proc-status-unavailable");
    }
    if (agg.rusage_ok) {
        report.evidence.push_back(fmt(
            "minor_faults=%llu major_faults=%llu",
            static_cast<unsigned long long>(agg.minflt),
            static_cast<unsigned long long>(agg.majflt)));
    } else {
        report.evidence.push_back("page_faults=NODATA:getrusage-unavailable");
    }
    if (agg.io_ok) {
        report.evidence.push_back(fmt(
            "io_rchar=%llu io_wchar=%llu read_bytes=%llu write_bytes=%llu",
            static_cast<unsigned long long>(agg.io_rchar),
            static_cast<unsigned long long>(agg.io_wchar),
            static_cast<unsigned long long>(agg.io_read),
            static_cast<unsigned long long>(agg.io_write)));
    } else {
        report.evidence.push_back("io=NODATA:proc-io-unavailable");
    }
    report.evidence.push_back(fmt(
        "working_set_bytes=%llu cache_level=%u l1d=%llu l2=%llu l3=%llu",
        static_cast<unsigned long long>(working_set), cache_level,
        static_cast<unsigned long long>(caps.cache(CacheId::L1d).size_bytes),
        static_cast<unsigned long long>(caps.cache(CacheId::L2).size_bytes),
        static_cast<unsigned long long>(caps.cache(CacheId::L3).size_bytes)));
    report.evidence.push_back(fmt(
        "ops_per_s=%.3f gbps=%.3f arithmetic_intensity=%.4f machine_balance=%.4f",
        ops_per_s, gbps, ai, balance.ridge));

    if (pmu_ok) {
        /* Only counters that were actually read are printed. An event the
         * kernel refused is NODATA, never a zero that looks measured. */
        std::string line = fmt("pmu=MEASURED cycles=%llu",
                               static_cast<unsigned long long>(agg.pmu.value[PmuCycles]));
        line += have_instr
                    ? fmt(" instructions=%llu ipc=%.3f",
                          static_cast<unsigned long long>(agg.pmu.value[PmuInstructions]), ipc)
                    : std::string(" instructions=NODATA:event-unavailable ipc=NODATA");
        line += have_refs
                    ? fmt(" cache_references=%llu",
                          static_cast<unsigned long long>(agg.pmu.value[PmuCacheReferences]))
                    : std::string(" cache_references=NODATA:event-unavailable");
        line += have_miss
                    ? fmt(" cache_misses=%llu miss_rate=%.4f",
                          static_cast<unsigned long long>(agg.pmu.value[PmuCacheMisses]), miss_rate)
                    : std::string(" cache_misses=NODATA:event-unavailable miss_rate=NODATA");
        line += have_stall_fe
                    ? fmt(" stalled_frontend=%llu",
                          static_cast<unsigned long long>(agg.pmu.value[PmuStalledFrontend]))
                    : std::string(" stalled_frontend=NODATA:event-unavailable");
        line += have_stall_be
                    ? fmt(" stalled_backend=%llu",
                          static_cast<unsigned long long>(agg.pmu.value[PmuStalledBackend]))
                    : std::string(" stalled_backend=NODATA:event-unavailable");
        report.evidence.push_back(line);
    } else {
        report.evidence.push_back("pmu=" + pmu.status() + " (no PMU counters read)");
    }
    if (pmu_ok) {
        report.evidence.push_back(std::string("pmu_class=") +
                                  bottleneck_class_name(pmu_classification.cls));
    }
    if (spec.allocation_count != 0) {
        report.evidence.push_back(fmt(
            "allocations_per_run=%.0f allocations_per_op=%.4f", allocations_per_run,
            allocations_per_op));
    }

    report.ceilings = ceilings_for(balance, caps);

    /* ---- classification (ordered; each branch cites its threshold) ---- */
    BottleneckClass cls = BottleneckClass::Unknown;
    double confidence = 0.0;
    const bool have_ai = spec.expected_ops != 0 && working_set != 0;

    /* A low best-run CPU/wall ratio is only attributed to a lock when the
     * thread blocked *voluntarily*; otherwise it is external load and the
     * deterministic ai/cache model gets its say. The note is evidence only,
     * never part of the sha-bound diagnosis. */
    if (cpu_over_wall_best < kBlockedRatio && !voluntary_blocking) {
        report.evidence.push_back(fmt(
            "note: cpu_over_wall_best=%.3f < %.2f but nvcsw=%llu nivcsw=%llu "
            "(preemption/steal, not a lock wait)",
            cpu_over_wall_best, kBlockedRatio,
            static_cast<unsigned long long>(agg.nvcsw),
            static_cast<unsigned long long>(agg.nivcsw)));
    }

    if (spec.allocation_count >= kAllocationFloor ||
        (spec.expected_ops != 0 && allocations_per_op >= kAllocationsPerOp)) {
        cls = BottleneckClass::AllocationBound;
        confidence = 0.80;
        report.evidence.push_back(fmt(
            "decisive: allocations_per_run=%.0f >= %llu or allocations_per_op=%.4f >= %.2f",
            allocations_per_run, static_cast<unsigned long long>(kAllocationFloor),
            allocations_per_op, kAllocationsPerOp));
    } else if (spec.allocation_count == 0 && minflt_per_run >= static_cast<double>(kFaultPressureFloor) &&
               working_set != 0 && cache_level <= 2) {
        cls = BottleneckClass::AllocationBound;
        confidence = 0.45;
        report.evidence.push_back(fmt(
            "decisive: minor_faults_per_run=%.0f >= %llu with a <=L2 working set (MODEL:fault-pressure)",
            minflt_per_run, static_cast<unsigned long long>(kFaultPressureFloor)));
    } else if (voluntary_blocking && cpu_over_wall_best < kBlockedRatio) {
        cls = BottleneckClass::LockContention;
        confidence = 0.55;
        report.evidence.push_back(fmt(
            "decisive: cpu_over_wall_best=%.3f < %.2f and nvcsw=%llu > nivcsw=%llu (thread blocked)",
            cpu_over_wall_best, kBlockedRatio,
            static_cast<unsigned long long>(agg.nvcsw),
            static_cast<unsigned long long>(agg.nivcsw)));
    } else if (have_ai && ai >= balance.ridge && cache_level >= 1 && cache_level <= 2) {
        cls = BottleneckClass::ComputeBound;
        confidence = 0.60;
        report.evidence.push_back(fmt(
            "decisive: arithmetic_intensity=%.4f >= machine_balance=%.4f and working set fits L2",
            ai, balance.ridge));
        if (have_instr && ipc >= 1.0) {
            confidence += 0.15;
            report.evidence.push_back(fmt("corroboration: ipc=%.3f >= 1.0", ipc));
        }
    } else if (have_ai && ai < balance.ridge && (cache_level == 2 || cache_level == 3)) {
        cls = BottleneckClass::CacheBound;
        confidence = 0.60;
        report.evidence.push_back(fmt(
            "decisive: arithmetic_intensity=%.4f < machine_balance=%.4f and working set fits L3 (level %u)",
            ai, balance.ridge, cache_level));
        if (have_miss && miss_rate > 0.05) {
            confidence += 0.10;
            report.evidence.push_back(fmt("corroboration: miss_rate=%.4f > 0.05", miss_rate));
        }
    } else if (have_ai && ai < balance.ridge && cache_level == 4) {
        cls = BottleneckClass::MemoryBound;
        confidence = 0.60;
        report.evidence.push_back(fmt(
            "decisive: arithmetic_intensity=%.4f < machine_balance=%.4f and working set exceeds L3",
            ai, balance.ridge));
        if (have_miss && miss_rate > 0.10) {
            confidence += 0.10;
            report.evidence.push_back(fmt("corroboration: miss_rate=%.4f > 0.10", miss_rate));
        }
    } else if (pmu_ok && pmu_classification.cls == BottleneckClass::BranchBound) {
        cls = BottleneckClass::BranchBound;
        confidence = 0.70;
        report.evidence.push_back(
            "decisive: pmu classifier branch-bound (branch miss rate >= threshold)");
    } else if (pmu_ok && pmu_classification.cls == BottleneckClass::FrontendBound) {
        cls = BottleneckClass::FrontendBound;
        confidence = 0.60;
        report.evidence.push_back(
            "decisive: pmu classifier frontend-bound (low IPC + frontend stalls)");
    } else if (pmu_ok && have_instr && have_refs && have_miss && ipc < 1.0 && miss_rate < 0.05 &&
               have_stall_fe && agg.pmu.value[PmuStalledFrontend] * 2 > agg.pmu.value[PmuCycles]) {
        cls = BottleneckClass::LatencyBound;
        confidence = 0.50;
        report.evidence.push_back(fmt(
            "decisive: ipc=%.3f < 1.0, miss_rate=%.4f < 0.05, stalled_frontend > cycles/2",
            ipc, miss_rate));
    } else {
        cls = BottleneckClass::Unknown;
        std::string why = "NODATA:no-decisive-ratio";
        if (!have_ai) why = "NODATA:ops-or-working-set-unreported";
        else if (cache_level == 0) why = "NODATA:cache-geometry-unknown";
        nodata.push_back(why);
        report.evidence.push_back("decisive: none (thresholds not crossed)");
    }

    /* Too few repeats cannot support a class, whatever the ratio says. */
    if (repeats < kMinRepeatsForClass && cls != BottleneckClass::Unknown) {
        report.evidence.push_back("downgraded to unknown: insufficient repeats for a stable class");
        cls = BottleneckClass::Unknown;
        confidence = 0.0;
    }

    if (cls != BottleneckClass::Unknown) {
        if (agg.wall_cv < kCvStable) confidence += 0.10;
        else if (agg.wall_cv > kCvNoisy) confidence -= 0.15;
        if (pmu_ok) confidence += 0.05;
        confidence = std::clamp(confidence, 0.05, 0.95);
    }

    std::string joined;
    for (size_t i = 0; i < nodata.size(); ++i) {
        if (i != 0) joined += "; ";
        joined += nodata[i];
    }

    report.cls = cls;
    report.confidence = confidence;
    report.nodata = joined;
    report.next_experiments = experiments_for(cls);
    report.wall_seconds = agg.wall_mean;
    report.cpu_seconds = cpu_mean;
    report.ops_per_second = ops_per_s;
    report.gbps = gbps;
    report.arithmetic_intensity = ai;
    report.machine_balance = balance.ridge;
    report.ipc = ipc;
    report.cache_level = cache_level;

    /* sha256 binds the diagnosis, not the noisy measurements, so a repeated
     * diagnosis of a stable workload is reproducible. */
    std::string canon = "cyber.diag.bottleneck.v1\n";
    canon += "name=" + spec.name + "\n";
    canon += "source=" + spec.source_file + "\n";
    canon += "symbol=" + spec.symbol + "\n";
    canon += fmt("expected_ops=%llu\n", static_cast<unsigned long long>(spec.expected_ops));
    canon += fmt("working_set=%llu\n", static_cast<unsigned long long>(spec.working_set_bytes));
    canon += std::string("class=") + bottleneck_class_name(cls) + "\n";
    canon += "nodata=" + report.nodata + "\n";
    for (const std::string& e : report.next_experiments) canon += "experiment=" + e + "\n";
    report.sha256 = core::sha256_hex(canon);

    return report;
}

PmuRates derive_pmu_rates(const PmuCounters& counters) noexcept {
    PmuRates rates;
    if (counters.cycles && counters.instructions && *counters.cycles != 0) {
        rates.have_ipc = true;
        rates.ipc = static_cast<double>(*counters.instructions) /
                    static_cast<double>(*counters.cycles);
    }
    if (counters.cache_references && counters.cache_misses &&
        *counters.cache_references != 0) {
        rates.have_cache_miss_rate = true;
        rates.cache_miss_rate = static_cast<double>(*counters.cache_misses) /
                               static_cast<double>(*counters.cache_references);
    }
    if (counters.branch_instructions && counters.branch_misses &&
        *counters.branch_instructions != 0) {
        rates.have_branch_miss_rate = true;
        rates.branch_miss_rate = static_cast<double>(*counters.branch_misses) /
                                 static_cast<double>(*counters.branch_instructions);
    }
    if (counters.cycles && counters.frontend_stalls && *counters.cycles != 0) {
        rates.have_frontend_stall_fraction = true;
        rates.frontend_stall_fraction = static_cast<double>(*counters.frontend_stalls) /
                                       static_cast<double>(*counters.cycles);
    }
    return rates;
}

BottleneckReport classify_pmu(const PmuCounters& counters, std::string name) {
    BottleneckReport report;
    const PmuRates    rates = derive_pmu_rates(counters);

    const bool any_counter = counters.cycles || counters.instructions ||
                             counters.cache_references || counters.cache_misses ||
                             counters.branch_instructions || counters.branch_misses ||
                             counters.frontend_stalls;

    if (!any_counter) {
        report.cls    = BottleneckClass::NoData;
        report.nodata = "NODATA:pmu-unavailable";
        report.evidence.push_back("pmu=NODATA:pmu-unavailable (no counters supplied)");
        report.next_experiments = experiments_for(BottleneckClass::NoData);
        report.sha256 = pmu_digest(name, report.cls, report.nodata);
        return report;
    }

    report.evidence.push_back(
        "pmu=INJECTED ipc=" + rate_str(rates.have_ipc, rates.ipc) +
        " cache_miss_rate=" + rate_str(rates.have_cache_miss_rate, rates.cache_miss_rate) +
        " branch_miss_rate=" + rate_str(rates.have_branch_miss_rate, rates.branch_miss_rate) +
        " frontend_stall_fraction=" +
        rate_str(rates.have_frontend_stall_fraction, rates.frontend_stall_fraction));

    /* IPC needs both cycles and instructions; without it no class is
     * decidable and the absence is typed, never guessed. */
    if (!rates.have_ipc) {
        report.cls    = BottleneckClass::NoData;
        report.nodata = "NODATA:pmu-unavailable";
        report.evidence.push_back(
            "decisive: none - cycles and instructions are both required for IPC");
        report.next_experiments = experiments_for(BottleneckClass::NoData);
        report.sha256 = pmu_digest(name, report.cls, report.nodata);
        return report;
    }

    BottleneckClass cls        = BottleneckClass::Unknown;
    double          confidence = 0.0;

    /* Precedence: memory (LLC miss rate) > branch (mispredict rate) >
     * frontend (low IPC + stalls) > compute (high IPC, low misses). Each
     * branch cites the documented threshold it crossed. */
    if (rates.have_cache_miss_rate && rates.cache_miss_rate >= kPmuMemoryMissRate) {
        cls        = BottleneckClass::MemoryBound;
        confidence = 0.80;
        report.evidence.push_back(fmt(
            "decisive: cache_miss_rate=%.4f >= %.2f (LLC misses dominate)",
            rates.cache_miss_rate, kPmuMemoryMissRate));
    } else if (rates.have_branch_miss_rate && rates.branch_miss_rate >= kPmuBranchMissRate) {
        cls        = BottleneckClass::BranchBound;
        confidence = 0.80;
        report.evidence.push_back(fmt(
            "decisive: branch_miss_rate=%.4f >= %.2f (mispredicts dominate)",
            rates.branch_miss_rate, kPmuBranchMissRate));
    } else if (rates.ipc < kPmuFrontendIpc && rates.have_frontend_stall_fraction &&
               rates.frontend_stall_fraction >= kPmuFrontendStallFraction) {
        cls        = BottleneckClass::FrontendBound;
        confidence = 0.70;
        report.evidence.push_back(fmt(
            "decisive: ipc=%.3f < %.2f and frontend_stall_fraction=%.4f >= %.2f",
            rates.ipc, kPmuFrontendIpc, rates.frontend_stall_fraction,
            kPmuFrontendStallFraction));
    } else if (rates.ipc >= kPmuComputeIpc &&
               (!rates.have_cache_miss_rate || rates.cache_miss_rate < kPmuMemoryMissRate)) {
        cls        = BottleneckClass::ComputeBound;
        confidence = 0.60;
        report.evidence.push_back(fmt(
            "decisive: ipc=%.3f >= %.2f with no memory-miss signal", rates.ipc,
            kPmuComputeIpc));
    } else {
        report.nodata = "NODATA:no-decisive-ratio";
        report.evidence.push_back("decisive: none (thresholds not crossed)");
    }

    if (cls != BottleneckClass::Unknown) {
        report.confidence = std::clamp(confidence, 0.05, 0.95);
    }
    report.cls = cls;
    report.ipc = rates.ipc;
    report.next_experiments = experiments_for(cls);
    report.sha256 = pmu_digest(name, report.cls, report.nodata);
    return report;
}

BottleneckReport classify_pmu(const WallClockOnly& sample, std::string name) {
    BottleneckReport report;
    report.cls          = BottleneckClass::NoData;
    report.wall_seconds = sample.wall_seconds;
    report.nodata       = "NODATA:insufficient-evidence:wall-clock-only";
    report.evidence.push_back(fmt("wall_s=%.6f (no PMU counters)", sample.wall_seconds));
    report.evidence.push_back(
        "refused: wall-clock time alone cannot attribute a bottleneck");
    report.next_experiments = experiments_for(BottleneckClass::NoData);
    report.sha256 = pmu_digest(name, report.cls, report.nodata);
    return report;
}

} // namespace cyber::diag
