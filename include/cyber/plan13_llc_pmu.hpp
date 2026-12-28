#pragma once

/* Plan 13 M13-07 / REQ-D13-16: hardware cache/LLC PMU counter scope.
 *
 * The primary target is a real hardware LLC counter.  The scope first tries
 * to open the generic perf hardware-cache last-level-cache events
 * (PERF_TYPE_HW_CACHE, PERF_COUNT_HW_CACHE_LL, read/access and read/miss).
 * When the kernel/PMU refuses them the exact event, type, config and errno
 * are recorded as typed NODATA; that absence is never replaced by a zero.
 *
 * Independently it opens the core PMU events that are actually available:
 * the generic PERF_COUNT_HW_CACHE_MISSES / CACHE_REFERENCES and CPU cycles /
 * instructions.  On AMD Family 23 Model 8 (Zen 1) Linux maps generic
 * `cache-misses` to cpu/event=0x64,umask=0x09/, an L2 cache-request-status
 * event (AMD OSRR PMCx064 is the L2 cache event block; perf pmu-events names
 * 0x64/0x08 `l2_cache_req_stat.ls_rd_blk_c`).  It is therefore reported as a
 * hardware L2/core cache miss counter, NOT as an LLC counter.  The L3/LLC
 * uncore PMU (`amd_l3`) is not present on this host (amd-uncore is not
 * loaded and /sys/bus/event_source/devices/amd_l3 does not exist).
 *
 * Counters are reset+enabled around one caller-supplied region, disabled and
 * read back with the perf time_enabled/time_running fields so multiplexing is
 * detected and scaled explicitly.  Classical deterministic CPU measurement
 * only; no speedup claim is implied.
 */

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

#if defined(__linux__)
#include <linux/perf_event.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace cyber::plan13::pmu {

struct CounterReading {
    bool present = false;
    uint64_t value = 0;
    uint64_t scaled = 0;
    uint64_t time_enabled = 0;
    uint64_t time_running = 0;
    std::string status;
};

struct PmuEventInfo {
    std::string name;
    uint32_t type = 0;
    uint64_t config = 0;
    std::string status;
    int err = 0;
};

struct RegionMeasurement {
    bool valid = false;          /* core counters opened and read */
    bool llc_available = false;  /* true hardware LLC event opened */
    bool pinned = false;
    int pinned_cpu = -1;
    std::string status;
    std::string llc_status;      /* "ok" | "NODATA:pmu-open-failed:..." */
    std::string paranoid;
    PmuEventInfo llc_access;
    PmuEventInfo llc_miss;
    PmuEventInfo cache_misses;
    PmuEventInfo cache_references;
    PmuEventInfo cycles;
    PmuEventInfo instructions;
    CounterReading llc_acc;
    CounterReading llc;
    CounterReading cache;
    CounterReading refs;
    CounterReading cyc;
    CounterReading ins;
};

inline std::string read_trimmed_file(const char* path) {
    FILE* f = std::fopen(path, "rb");
    if (f == nullptr) return {};
    char buf[128];
    const size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
    std::fclose(f);
    std::string out(buf, n);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' ||
                            out.back() == ' ' || out.back() == '\t')) {
        out.pop_back();
    }
    return out;
}

inline std::string errno_text(int err) {
    const char* msg = std::strerror(err);
    return msg != nullptr ? std::string(msg) : std::string("unknown");
}

#if defined(__linux__)

class PmuRegionScope {
public:
    PmuRegionScope() {
        m_.paranoid = read_trimmed_file("/proc/sys/kernel/perf_event_paranoid");
        const uint64_t ll_base =
            static_cast<uint64_t>(PERF_COUNT_HW_CACHE_LL);
        m_.llc_access = {"llc_read_access", PERF_TYPE_HW_CACHE,
                         ll_base |
                             (static_cast<uint64_t>(
                                  PERF_COUNT_HW_CACHE_OP_READ)
                              << 8) |
                             (static_cast<uint64_t>(
                                  PERF_COUNT_HW_CACHE_RESULT_ACCESS)
                              << 16),
                         {}, 0};
        m_.llc_miss = {"llc_read_miss", PERF_TYPE_HW_CACHE,
                       ll_base |
                           (static_cast<uint64_t>(
                                PERF_COUNT_HW_CACHE_OP_READ)
                            << 8) |
                           (static_cast<uint64_t>(
                                PERF_COUNT_HW_CACHE_RESULT_MISS)
                            << 16),
                       {}, 0};
        m_.cache_misses = {"cache_misses", PERF_TYPE_HARDWARE,
                           PERF_COUNT_HW_CACHE_MISSES, {}, 0};
        m_.cache_references = {"cache_references", PERF_TYPE_HARDWARE,
                               PERF_COUNT_HW_CACHE_REFERENCES, {}, 0};
        m_.cycles = {"cycles", PERF_TYPE_HARDWARE,
                     PERF_COUNT_HW_CPU_CYCLES, {}, 0};
        m_.instructions = {"instructions", PERF_TYPE_HARDWARE,
                           PERF_COUNT_HW_INSTRUCTIONS, {}, 0};
        fd_llc_acc_ = open_event(m_.llc_access);
        fd_llc_ = open_event(m_.llc_miss);
        m_.llc_available = fd_llc_acc_ >= 0 && fd_llc_ >= 0;
        if (!m_.llc_available) {
            m_.llc_status = (fd_llc_ < 0) ? m_.llc_miss.status
                                          : m_.llc_access.status;
        } else {
            m_.llc_status = "ok";
        }
        fd_cache_ = open_event(m_.cache_misses);
        fd_refs_ = open_event(m_.cache_references);
        fd_cycles_ = open_event(m_.cycles);
        fd_ins_ = open_event(m_.instructions);
        if (fd_cache_ < 0) {
            m_.status = m_.cache_misses.status;
        } else if (fd_refs_ < 0) {
            m_.status = m_.cache_references.status;
        } else if (fd_cycles_ < 0) {
            m_.status = m_.cycles.status;
        } else if (fd_ins_ < 0) {
            m_.status = m_.instructions.status;
        } else {
            m_.status = "OK";
        }
        m_.valid = fd_cache_ >= 0 && fd_refs_ >= 0 && fd_cycles_ >= 0 &&
                   fd_ins_ >= 0;
        if (m_.valid) {
            m_.status = "OK:llc=" + m_.llc_status + ";core=ok";
        }
    }

    ~PmuRegionScope() {
        for (int fd : {fd_llc_acc_, fd_llc_, fd_cache_, fd_refs_, fd_cycles_,
                       fd_ins_}) {
            if (fd >= 0) ::close(fd);
        }
    }

    PmuRegionScope(const PmuRegionScope&) = delete;
    PmuRegionScope& operator=(const PmuRegionScope&) = delete;

    bool open() const noexcept { return m_.valid; }
    bool llc_available() const noexcept { return m_.llc_available; }

    bool begin() noexcept {
        bool ok = true;
        const auto prep = [&ok](int fd) {
            if (fd < 0) return;
            if (::ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
                ::ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
                ok = false;
            }
        };
        for (int fd : {fd_llc_acc_, fd_llc_, fd_cache_, fd_refs_, fd_cycles_,
                       fd_ins_}) {
            prep(fd);
        }
        return ok;
    }

    void end() noexcept {
        for (int fd : {fd_llc_acc_, fd_llc_, fd_cache_, fd_refs_, fd_cycles_,
                       fd_ins_}) {
            if (fd >= 0) (void)::ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
        }
    }

    RegionMeasurement finish() {
        if (fd_llc_acc_ >= 0) m_.llc_acc = read_one(fd_llc_acc_, "llc_read_access");
        if (fd_llc_ >= 0) m_.llc = read_one(fd_llc_, "llc_read_miss");
        m_.cache = read_one(fd_cache_, "cache_misses");
        m_.refs = read_one(fd_refs_, "cache_references");
        m_.cyc = read_one(fd_cycles_, "cycles");
        m_.ins = read_one(fd_ins_, "instructions");
        if (!m_.cache.present || !m_.refs.present || !m_.cyc.present ||
            !m_.ins.present) {
            m_.valid = false;
            m_.status = !m_.cache.present ? m_.cache.status
                                          : (!m_.refs.present ? m_.refs.status
                                                              : (!m_.cyc.present
                                                                     ? m_.cyc.status
                                                                     : m_.ins.status));
        }
        if (!m_.llc_available) {
            m_.llc_status = (fd_llc_ < 0) ? m_.llc_miss.status
                                          : m_.llc_acc.status;
        }
        return m_;
    }

    RegionMeasurement& measurement() noexcept { return m_; }

private:
    int open_event(PmuEventInfo& info) noexcept {
        perf_event_attr attr{};
        attr.type = info.type;
        attr.size = sizeof(attr);
        attr.config = info.config;
        attr.disabled = 1;
        attr.exclude_kernel = 1;
        attr.exclude_hv = 1;
        attr.inherit = 0;
        attr.read_format = PERF_FORMAT_TOTAL_TIME_ENABLED |
                           PERF_FORMAT_TOTAL_TIME_RUNNING;
        const long fd = ::syscall(__NR_perf_event_open, &attr, 0, -1, -1,
                                  static_cast<unsigned long>(PERF_FLAG_FD_CLOEXEC));
        if (fd < 0) {
            info.err = errno;
            info.status = "NODATA:pmu-open-failed:" + info.name +
                          ":type=" + std::to_string(info.type) +
                          ":config=0x" + hex64(info.config) +
                          ":errno=" + std::to_string(info.err) + ":" +
                          errno_text(info.err);
            return -1;
        }
        info.status = "ok";
        return static_cast<int>(fd);
    }

    static std::string hex64(uint64_t v) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%llx",
                      static_cast<unsigned long long>(v));
        return std::string(buf);
    }

    CounterReading read_one(int fd, const char* name) {
        CounterReading r;
        if (fd < 0) {
            r.status = "NODATA:pmu-open-failed:" + std::string(name);
            return r;
        }
        struct Raw {
            uint64_t value;
            uint64_t time_enabled;
            uint64_t time_running;
        } raw{};
        for (;;) {
            const ssize_t n = ::read(fd, &raw, sizeof(raw));
            if (n == static_cast<ssize_t>(sizeof(raw))) break;
            if (n < 0 && errno == EINTR) continue;
            r.status = "NODATA:pmu-read-failed:" + std::string(name) +
                       ":errno=" + std::to_string(errno) + ":" +
                       errno_text(errno);
            return r;
        }
        r.present = true;
        r.value = raw.value;
        r.time_enabled = raw.time_enabled;
        r.time_running = raw.time_running;
        if (raw.time_running > 0 && raw.time_enabled > raw.time_running) {
            const unsigned __int128 num =
                static_cast<unsigned __int128>(raw.value) * raw.time_enabled;
            r.scaled = static_cast<uint64_t>(num / raw.time_running);
        } else {
            r.scaled = raw.value;
        }
        r.status = "ok";
        return r;
    }

    RegionMeasurement m_;
    int fd_llc_acc_ = -1;
    int fd_llc_ = -1;
    int fd_cache_ = -1;
    int fd_refs_ = -1;
    int fd_cycles_ = -1;
    int fd_ins_ = -1;
};

template <typename Body>
RegionMeasurement measure_region(Body&& body) {
    RegionMeasurement result;
    result.paranoid = read_trimmed_file("/proc/sys/kernel/perf_event_paranoid");
    PmuRegionScope scope;
    if (!scope.open()) {
        result.valid = false;
        result.status = scope.measurement().status;
        result.llc_status = scope.measurement().llc_status;
        result.llc_access = scope.measurement().llc_access;
        result.llc_miss = scope.measurement().llc_miss;
        result.cache_misses = scope.measurement().cache_misses;
        result.cache_references = scope.measurement().cache_references;
        result.cycles = scope.measurement().cycles;
        result.instructions = scope.measurement().instructions;
        return result;
    }
    cpu_set_t previous;
    CPU_ZERO(&previous);
    bool affinity_saved = false;
    int cpu = -1;
    if (::sched_getaffinity(0, sizeof(previous), &previous) == 0) {
        for (int candidate = 0; candidate < CPU_SETSIZE; ++candidate) {
            if (!CPU_ISSET(candidate, &previous)) continue;
            cpu_set_t target;
            CPU_ZERO(&target);
            CPU_SET(candidate, &target);
            if (::sched_setaffinity(0, sizeof(target), &target) == 0) {
                cpu = candidate;
                affinity_saved = true;
            }
            break;
        }
    }
    if (!scope.begin()) {
        scope.end();
        if (affinity_saved) {
            (void)::sched_setaffinity(0, sizeof(previous), &previous);
        }
        result.valid = false;
        result.status = "NODATA:pmu-reset-enable-failed";
        return result;
    }
    body();
    scope.end();
    result = scope.finish();
    if (affinity_saved) {
        (void)::sched_setaffinity(0, sizeof(previous), &previous);
    }
    result.pinned = (cpu >= 0);
    result.pinned_cpu = cpu;
    return result;
}

#else

template <typename Body>
RegionMeasurement measure_region(Body&& body) {
    (void)body;
    RegionMeasurement result;
    result.status = "NODATA:non-linux";
    result.llc_status = "NODATA:non-linux";
    return result;
}

#endif

} // namespace cyber::plan13::pmu
