#include "cyber/pmu_feedback.hpp"

#include <algorithm>
#include <cerrno>

#if defined(__linux__)
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace cyber::hw {

bool PmuCounterSnapshot::measured_any() const noexcept {
    return cycles.has_value() || instructions.has_value() || l1d_misses.has_value() ||
           llc_misses.has_value() || branch_misses.has_value();
}

bool PmuCounterSnapshot::blocked() const noexcept { return !measured_any(); }

double PmuCounterSnapshot::ipc() const noexcept {
    if (!cycles || !instructions || *cycles == 0) return 0.0;
    /* cycles > 0 here, so the quotient is finite; instructions == 0 is a
     * genuine measured zero and yields 0.0. */
    return static_cast<double>(*instructions) / static_cast<double>(*cycles);
}

bool TmaL1Breakdown::complete() const noexcept {
    return retiring.has_value() && frontend_bound.has_value() && bad_speculation.has_value() &&
           backend_bound.has_value();
}

namespace {

/* Model constants for classify_tma_l1(). Each is a MODEL, not a probe of this
 * host; they only shape a share of the slot budget and are clamped. */
constexpr double kMaxRetireWidth       = 4.0;  /* sustained uops retired/cycle, conservative */
constexpr double kMispredictBubbleSlots = 15.0; /* branch resolution bubble on Zen+ */
constexpr double kLlcMissBubbleSlots    = 40.0; /* DRAM latency above an L3 hit */

double clamp01(double v) noexcept { return v < 0.0 ? 0.0 : (v > 1.0 ? 1.0 : v); }

#if defined(__linux__)
constexpr std::uint32_t kL1dReadMiss =
    static_cast<std::uint32_t>(PERF_COUNT_HW_CACHE_L1D) |
    (static_cast<std::uint32_t>(PERF_COUNT_HW_CACHE_OP_READ) << 8) |
    (static_cast<std::uint32_t>(PERF_COUNT_HW_CACHE_RESULT_MISS) << 16);

int open_hw_event(std::uint32_t type, std::uint64_t config, int cpu,
                  int* first_errno) noexcept {
    perf_event_attr attr{};
    attr.type           = type;
    attr.size           = sizeof(attr);
    attr.config         = config;
    attr.disabled       = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv     = 1;
    attr.inherit        = 0;

    /* O_CLOEXEC: a counter fd must never leak into a child process. */
    const long fd = ::syscall(__NR_perf_event_open, &attr, 0, cpu, -1,
                              static_cast<unsigned long>(PERF_FLAG_FD_CLOEXEC));
    if (fd < 0) {
        if (*first_errno == 0) *first_errno = errno;
        return -1;
    }
    return static_cast<int>(fd);
}

std::optional<std::uint64_t> read_counter(int fd, bool* failed) noexcept {
    if (fd < 0) return std::nullopt;
    std::uint64_t value = 0;
    for (;;) {
        const ssize_t n = ::read(fd, &value, sizeof(value));
        if (n == static_cast<ssize_t>(sizeof(value))) return value;
        if (n < 0 && errno == EINTR) continue;
        /* An opened counter that cannot be read is typed absence, never a 0. */
        if (failed != nullptr) *failed = true;
        return std::nullopt;
    }
}

std::string_view reason_for_errno(int err) noexcept {
    switch (err) {
        case EPERM:
        case EACCES: return kPmuNoDataParanoid;
        default: return kPmuNoDataUnsupported;
    }
}
#endif

} // namespace

TmaL1Breakdown classify_tma_l1(const PmuCounterSnapshot& snapshot) noexcept {
    TmaL1Breakdown out{};

    if (!snapshot.cycles || *snapshot.cycles == 0) {
        out.nodata_reason =
            snapshot.nodata_reason.empty() ? kPmuNoDataParanoid : snapshot.nodata_reason;
        return out;
    }

    const double slots = static_cast<double>(*snapshot.cycles);
    double used        = 0.0;

    if (snapshot.instructions) {
        out.retiring =
            clamp01(static_cast<double>(*snapshot.instructions) / (slots * kMaxRetireWidth));
        used = *out.retiring;
    }
    if (snapshot.branch_misses) {
        const double share =
            clamp01(static_cast<double>(*snapshot.branch_misses) * kMispredictBubbleSlots / slots);
        out.bad_speculation = std::min(share, 1.0 - used);
        used += *out.bad_speculation;
    }
    if (snapshot.llc_misses) {
        const double share =
            clamp01(static_cast<double>(*snapshot.llc_misses) * kLlcMissBubbleSlots / slots);
        out.backend_bound = std::min(share, 1.0 - used);
        used += *out.backend_bound;
    }
    if (out.retiring && out.bad_speculation && out.backend_bound) {
        out.frontend_bound = clamp01(1.0 - used);
    }

    if (!out.retiring && !out.frontend_bound && !out.bad_speculation && !out.backend_bound) {
        out.nodata_reason =
            snapshot.nodata_reason.empty() ? kPmuNoDataParanoid : snapshot.nodata_reason;
    }
    return out;
}

PmuScope::PmuScope(int physical_core_id) noexcept {
#if defined(__linux__)
    int cpu = -1;
    if (physical_core_id >= 0 && physical_core_id < CPU_SETSIZE) {
        cpu_set_t previous;
        CPU_ZERO(&previous);
        if (::sched_getaffinity(0, sizeof(previous), &previous) == 0) {
            cpu_set_t target;
            CPU_ZERO(&target);
            CPU_SET(physical_core_id, &target);
            if (::sched_setaffinity(0, sizeof(target), &target) == 0) {
                previous_affinity_ = previous;
                affinity_saved_   = true;
                cpu               = physical_core_id;
            }
        }
    }

    int first_errno = 0;
    fd_cycles_ = open_hw_event(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES, cpu, &first_errno);
    fd_instructions_ =
        open_hw_event(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS, cpu, &first_errno);
    fd_l1d_ = open_hw_event(PERF_TYPE_HW_CACHE, kL1dReadMiss, cpu, &first_errno);
    fd_llc_ = open_hw_event(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CACHE_MISSES, cpu, &first_errno);
    fd_branch_ =
        open_hw_event(PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_MISSES, cpu, &first_errno);

    int opened = 0;
    for (int* fd : {&fd_cycles_, &fd_instructions_, &fd_l1d_, &fd_llc_, &fd_branch_}) {
        if (*fd < 0) continue;
        if (::ioctl(*fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
            ::ioctl(*fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
            if (first_errno == 0) first_errno = errno;
            ::close(*fd);
            *fd = -1;
            continue;
        }
        ++opened;
    }

    if (opened == 0) {
        open_status_ = reason_for_errno(first_errno);
    } else if (opened < 5) {
        open_status_ = kPmuNoDataPartial;
    }
#else
    (void)physical_core_id;
    open_status_ = kPmuNoDataNonLinux;
#endif
}

PmuScope::~PmuScope() noexcept {
#if defined(__linux__)
    for (int fd : {fd_cycles_, fd_instructions_, fd_l1d_, fd_llc_, fd_branch_}) {
        if (fd < 0) continue;
        ::ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
        ::close(fd);
    }
    if (affinity_saved_) {
        ::sched_setaffinity(0, sizeof(previous_affinity_), &previous_affinity_);
    }
#endif
}

PmuCounterSnapshot PmuScope::read() const noexcept {
    PmuCounterSnapshot snapshot{};
#if defined(__linux__)
    /* Fail closed: a scope that recorded a hard refusal exposes no value at
     * all, even if a stray fd were somehow still open. */
    if (open_status_ == kPmuNoDataParanoid || open_status_ == kPmuNoDataUnsupported) {
        snapshot.nodata_reason = open_status_;
        return snapshot;
    }

    bool       read_failed = false;
    const auto take        = [this, &read_failed](int fd) noexcept {
        return read_counter(fd, &read_failed);
    };
    snapshot.cycles        = take(fd_cycles_);
    snapshot.instructions  = take(fd_instructions_);
    snapshot.l1d_misses    = take(fd_l1d_);
    snapshot.llc_misses    = take(fd_llc_);
    snapshot.branch_misses = take(fd_branch_);

    if (snapshot.blocked()) {
        snapshot.nodata_reason = open_status_.empty() ? kPmuNoDataParanoid : open_status_;
    } else if (!open_status_.empty()) {
        snapshot.nodata_reason = open_status_;
    } else if (read_failed) {
        /* Some counters opened but could not be read back: the snapshot is
         * partial, and says so instead of leaving the gap unexplained. */
        snapshot.nodata_reason = kPmuNoDataPartial;
    }
    return snapshot;
#else
    snapshot.nodata_reason = kPmuNoDataNonLinux;
    return snapshot;
#endif
}

bool PmuScope::pmu_open() const noexcept {
    return fd_cycles_ >= 0 || fd_instructions_ >= 0 || fd_l1d_ >= 0 || fd_llc_ >= 0 ||
           fd_branch_ >= 0;
}

std::string_view PmuScope::open_status() const noexcept { return open_status_; }

} // namespace cyber::hw
