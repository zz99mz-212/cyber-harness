#pragma once

/* ============================================================================
 * Resource governance (Plan 22 §4-§7).
 *
 * Memory and disk accounting, the 2-4 GiB budget window, admission control
 * and the reclaim ladder. Every measurement is either MEASURED or NODATA:
 * a default-constructed MemorySnapshot is fully NODATA, never a set of zeros
 * pretending to be measurements. Missing data fails closed (`NoData`, never
 * `Admit`).
 *
 * NODATA style mirrors `cyber::hardware`: an array indexed by field, where a
 * non-zero entry marks that field as unmeasured (`HwField` values start at 1).
 * ========================================================================== */

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/control.hpp"

/* The governor's constructors accept hardware caps by reference; only the
 * definition (src/core/resources.cpp) needs the complete type. */
namespace cyber::hardware {
struct HardwareCaps;
struct GpuIdentity;
struct GpuTelemetry;
}

namespace cyber::resources {

/* ------------------------------------------------------------ memory - */

/* One entry per memory measurement in MemorySnapshot. Values start at 1 so a
 * zeroed array means "measured"; a default-constructed snapshot instead marks
 * every entry NODATA. */
enum class HwField : uint8_t {
    Rss = 1,
    VmSize,
    Available,
    CgroupCurrent,
    CgroupMax,
    PsiSome,
    Count
};

inline constexpr size_t kMemoryFieldCount = static_cast<size_t>(HwField::Count);

struct MemorySnapshot {
    uint64_t rss_bytes             = 0;
    uint64_t vm_size_bytes         = 0;
    uint64_t available_bytes       = 0;
    uint64_t cgroup_current_bytes  = 0;
    uint64_t cgroup_max_bytes      = 0;
    double   psi_some_avg10       = 0.0;
    double   psi_some_avg60       = 0.0;
    double   psi_some_avg300      = 0.0;
    bool     cgroup_present       = false;
    bool     psi_present          = false;
    std::array<HwField, kMemoryFieldCount> nodata{};

    /* A fresh snapshot has measured nothing: every field is NODATA. */
    MemorySnapshot() noexcept {
        for (size_t i = 0; i < nodata.size(); ++i) {
            nodata[i] = static_cast<HwField>(i + 1);
        }
    }

    bool field_measured(HwField field) const noexcept {
        const size_t i = static_cast<size_t>(field);
        return i < nodata.size() && static_cast<uint8_t>(nodata[i]) == 0;
    }
    bool field_nodata(HwField field) const noexcept { return !field_measured(field); }
    void mark_nodata(HwField field) noexcept {
        const size_t i = static_cast<size_t>(field);
        if (i < nodata.size()) nodata[i] = field;
    }
    void mark_measured(HwField field) noexcept {
        const size_t i = static_cast<size_t>(field);
        if (i < nodata.size()) nodata[i] = static_cast<HwField>(0);
    }
};

/* Reads /proc/self/status (VmRSS, VmSize), /proc/meminfo (MemAvailable),
 * cgroup v2 memory.current/memory.max and memory.pressure. Anything that
 * cannot be read stays NODATA; the value is never 0-as-known. */
MemorySnapshot read_memory_snapshot() noexcept;

/* ------------------------------------------------------------ budgets - */

enum class MemoryClass : uint8_t {
    Cyberd = 0,
    GuiSurface,
    LocalInference,
    BuildWorkers,
    MmapSlab,
    ModelWeights,
    OsKernel,
    ControlBuffers,
    Count
};

inline constexpr size_t kMemoryClassCount = static_cast<size_t>(MemoryClass::Count);

struct ComponentBudget {
    uint64_t target_bytes = 0;
    uint64_t floor_bytes  = 0;
};

/* Admission reserve kept free inside the target window (Plan 22 §6.1). */
inline constexpr uint64_t kTargetReserveBytes = 256ull * 1024ull * 1024ull;
inline constexpr uint64_t kFloorReserveBytes  = 128ull * 1024ull * 1024ull;

struct MemoryBudget {
    uint64_t floor_bytes   = 2ull * 1024ull * 1024ull * 1024ull;
    uint64_t target_bytes  = 4ull * 1024ull * 1024ull * 1024ull;
    uint64_t ceiling_bytes = 8ull * 1024ull * 1024ull * 1024ull;
    std::array<ComponentBudget, kMemoryClassCount> components{};

    /* Saturating sum of the component targets. */
    uint64_t component_total() const noexcept;
    /* target - component_total(), saturated at 0. */
    uint64_t target_headroom() const noexcept;
    /* ceiling - component_total(), saturated at 0. */
    uint64_t ceiling_headroom() const noexcept;

    /* Fails if the window is inverted, if the components alone exceed the
     * ceiling or target, or if the target reserve no longer fits. When
     * `headroom_out` is non-null it receives target_headroom() either way. */
    bool validate(uint64_t* headroom_out = nullptr) const noexcept;
};

/* Plan 22 §6.1 canonical component table (target 3558 MiB, floor 1818 MiB;
 * 538 MiB / 230 MiB headroom inside the 4 GiB / 2 GiB windows). */
MemoryBudget plan22_default_budget() noexcept;

/* -------------------------------------------------------------- disk - */

enum class DiskClass : uint8_t {
    WorkspaceIndex = 0,
    WalCheckpoints,
    ModelWeights,
    BuildArtifacts,
    SlabTensor,
    LogsReceipts,
    Count
};

inline constexpr size_t kDiskClassCount = static_cast<size_t>(DiskClass::Count);

const char* disk_class_name(DiskClass disk_class) noexcept;

struct DiskClassUsage {
    uint64_t bytes = 0;
    uint64_t quota = 0;
};

struct DiskSnapshot {
    uint64_t total_bytes = 0;
    uint64_t free_bytes  = 0;
    std::array<DiskClassUsage, kDiskClassCount> classes{};
    bool valid = false;
};

struct DiskBudget {
    uint64_t per_class_quota[kDiskClassCount]{};
    uint64_t free_watermark_bytes     = 0;
    uint64_t daily_growth_budget_bytes = 0;
};

/* statvfs(3) for total/free plus a bounded walk of each class directory under
 * `root`, charging st_blocks * 512 (allocated bytes) rather than apparent size.
 * Class directories are `disk_class_name()` subdirectories of `root`.
 * `valid` is false when statvfs fails. */
DiskSnapshot read_disk_snapshot(const std::filesystem::path& root,
                                const DiskBudget& budget) noexcept;

/* ------------------------------------------------------ system mounts - */

/* The harness is aware of the whole SYSTEM, not one db directory: the mounted
 * filesystems and the storage devices behind them.
 *
 * Device class comes from /sys/class/block/<dev>/queue/rotational, .../removable
 * and the device model/size when readable:
 *   Nvme      : the block name starts with "nvme"
 *   Removable : removable == 1
 *   Hdd       : rotational == 1
 *   Ssd       : rotational == 0
 *   Unknown   : probed, but none of the above is known
 *   NoData    : the device could not be probed at all (never guessed)
 * SMART health is NODATA:unprivileged unless it is readable without root. */
enum class DeviceClass : uint8_t { NoData = 0, Hdd, Ssd, Nvme, Removable, Unknown, Count };
inline constexpr size_t kDeviceClassCount = static_cast<size_t>(DeviceClass::Count);
const char* device_class_name(DeviceClass device_class) noexcept;

/* Per-mount state, computed from statvfs available/total (available = f_bavail,
 * the space an unprivileged writer can actually use). ReadOnly dominates the
 * space states because no write can land on a read-only mount:
 *   ReadOnly : the mount is read-only
 *   Critical : free < 2 %  OR available < reserve
 *   LowSpace : free < 10 %
 *   InodeLow : free inodes < 5 % (only when the fs reports inodes)
 *   Ok       : otherwise
 *   NoData   : statvfs could not be read - never treated as Ok
 * The documented reserve kept free is min(1 GiB, 10 % of total). A default
 * entry is NoData with a nodata reason, never Ok. */
enum class MountState : uint8_t {
    NoData = 0,
    Ok,
    InodeLow,
    LowSpace,
    ReadOnly,
    Critical,
    Count
};
inline constexpr size_t kMountStateCount = static_cast<size_t>(MountState::Count);
const char* mount_state_name(MountState state) noexcept;

inline constexpr size_t kMaxMounts           = 64;
inline constexpr size_t kDeviceNameCapacity  = 128;
inline constexpr size_t kMountPointCapacity  = 256;
inline constexpr size_t kFsTypeCapacity      = 32;
inline constexpr size_t kDeviceModelCapacity = 64;
inline constexpr uint64_t kMountReserveBytes = 1ull << 30;

struct MountEntry {
    char device[kDeviceNameCapacity]{};
    char mount_point[kMountPointCapacity]{};
    char fs_type[kFsTypeCapacity]{};
    char model[kDeviceModelCapacity]{};

    bool read_only     = false; /* mount options contain "ro" */
    bool memory_backed = false; /* tmpfs/ramfs: kept and marked, never skipped */
    bool measured      = false; /* statvfs succeeded */
    bool nodata        = false; /* explicit, per mount: never silently skipped */
    std::string_view nodata_reason{}; /* static string, valid when nodata */

    uint64_t total_bytes     = 0;
    uint64_t free_bytes      = 0; /* f_bfree * frsize (includes reserved) */
    uint64_t available_bytes = 0; /* f_bavail * frsize (unprivileged) */
    uint64_t block_size      = 0;
    uint64_t inodes_total    = 0;
    uint64_t inodes_free     = 0;

    DeviceClass device_class = DeviceClass::NoData;
    bool removable           = false;
    bool rotational_known    = false;
    bool smart_readable      = false;
    const char* smart_health = "NODATA:unprivileged";
    uint64_t device_bytes    = 0;
    MountState state         = MountState::NoData;

    bool low_space() const noexcept; /* LowSpace or Critical */
    bool critical() const noexcept;
    bool inode_low() const noexcept;
};

/* Whole-system view. Summary totals are per mount (a filesystem mounted twice
 * is counted twice) and use available bytes for "free". No default summary is
 * ever Ok: with no measured mount worst_state() is NoData. */
struct MountTable {
    std::array<MountEntry, kMaxMounts> mounts{};
    size_t count          = 0;
    size_t skipped_pseudo = 0;
    size_t nodata_count   = 0;
    bool   truncated      = false;
    uint64_t total_bytes  = 0;
    uint64_t free_bytes   = 0;
    std::array<uint64_t, kDeviceClassCount> class_total_bytes{};
    std::array<uint64_t, kDeviceClassCount> class_free_bytes{};

    MountState worst_state() const noexcept;
    size_t measured_count() const noexcept;
    /* Exact mount point match, then longest mount-point prefix that contains
     * `path` on a path boundary. Null when nothing matches. */
    const MountEntry* find(const char* mount_point) const noexcept;
    const MountEntry* containing(const char* path) const noexcept;
};

/* Fixtures for injection: a statvfs-like block and a device probe. */
struct MountStatvfs {
    uint64_t block_size       = 0;
    uint64_t blocks           = 0;
    uint64_t blocks_free      = 0;
    uint64_t blocks_available = 0;
    uint64_t files            = 0;
    uint64_t files_free       = 0;
};

struct DeviceProbe {
    bool rotational_known = false;
    bool rotational       = false;
    bool removable_known  = false;
    bool removable        = false;
    uint64_t device_bytes = 0;
    char model[kDeviceModelCapacity]{};
};

using MountStatFn   = bool (*)(const char* mount_point, MountStatvfs& out, void* context);
using DeviceProbeFn = bool (*)(const char* block_device, DeviceProbe& out, void* context);

enum class MountSource : uint8_t { Mountinfo = 0, Mounts };

/* Parses /proc/self/mountinfo (fields 5/6 then the "-" separated fstype/source)
 * or /proc/mounts. Pseudo filesystems (proc, sysfs, cgroup, devpts, ...) are
 * skipped and counted; tmpfs/ramfs are kept but marked memory_backed. Every
 * kept mount either has statvfs measured or is marked nodata with a reason.
 * `stat_fn`/`device_fn` may be null (then the mount/device is NODATA). */
MountTable parse_mount_table(std::string_view text, MountSource source, MountStatFn stat_fn,
                             void* stat_context, DeviceProbeFn device_fn,
                             void* device_context) noexcept;

/* Live table: /proc/self/mountinfo (fallback /proc/mounts), statvfs(3) per
 * mount and /sys/class/block device probes. */
MountTable read_mount_table() noexcept;

/* --------------------------------------------------------- admission - */

enum class AdmissionVerdict { Admit, Reclaim, Reject, NoData };

/* The ladder is ordered: a larger index is a deeper reclaim. */
enum class ReclaimStep {
    None = 0,
    DropPageCache,
    EvictColdIndex,
    FlushAndCheckpointWal,
    ShrinkArena,
    DropLlmKv,
    RejectNewWork
};

/* Chargeable = max(VmRSS, cgroup memory.current) (Plan 22 §6.2).
 *  - NoData when neither source is measured,
 *  - Admit when chargeable + requested + reserve <= target,
 *  - Reclaim when it fits under the ceiling (out_step = ladder rung),
 *  - Reject when it is beyond the ceiling (out_step = RejectNewWork).
 * Arithmetic saturates: no overflow can turn a Reject into an Admit. */
AdmissionVerdict admit_work(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                            uint64_t requested_bytes, ReclaimStep* out_step) noexcept;

/* True only if the snapshot is valid, free - additional stays at or above the
 * watermark, and every class is within its quota. */
bool disk_within_budget(const DiskSnapshot& snapshot, const DiskBudget& budget,
                        uint64_t additional_bytes) noexcept;

/* ------------------------------------------------------ pressure (PSI) - */

/* Linux Pressure Stall Information. avg10/60/300 are the percentage of wall
 * time (over 10 s / 60 s / 300 s) during which some task was stalled on the
 * resource. A resource whose file cannot be read is NODATA, never 0-as-known. */
enum class PressureResource : uint8_t { Memory = 0, Cpu, Io, Count };
inline constexpr size_t kPressureResourceCount = static_cast<size_t>(PressureResource::Count);

enum class PressureClass : uint8_t { NoData = 0, Normal, Elevated, Critical };

const char* pressure_resource_name(PressureResource resource) noexcept;
const char* pressure_class_name(PressureClass pressure_class) noexcept;

struct PsiStat {
    double avg10  = 0.0;
    double avg60  = 0.0;
    double avg300 = 0.0;
    bool   measured = false;
};

struct PressureSample {
    std::array<PsiStat, kPressureResourceCount> resources{};
    bool any_measured() const noexcept;
};

/* Classification is on avg10 against these documented thresholds.
 * Memory is the OOM-relevant signal and is tuned tighter than cpu/io:
 *   memory: elevated >= 10 %, critical >= 40 %
 *   cpu:    elevated >= 25 %, critical >= 60 %
 *   io:     elevated >= 25 %, critical >= 60 %
 * A sample's class is the worst class over its measured resources. */
struct PressureThresholds {
    double elevated = 0.0;
    double critical = 0.0;
};
inline constexpr PressureThresholds kMemoryPressureThresholds{10.0, 40.0};
inline constexpr PressureThresholds kCpuPressureThresholds{25.0, 60.0};
inline constexpr PressureThresholds kIoPressureThresholds{25.0, 60.0};

PressureClass classify_pressure(const PressureSample& sample) noexcept;

/* Reads /proc/pressure/{memory,cpu,io} ("some" line). Missing files are NODATA. */
PressureSample read_pressure_sample() noexcept;

/* Sliding window of samples. "Sustained" means the class held by at least
 * half of the window (ceil), so one instantaneous spike cannot escalate the
 * decision state. The window is fixed-capacity and allocation-free. */
inline constexpr size_t kPressureWindowCapacity = 8;

struct PressureWindow {
    std::array<PressureSample, kPressureWindowCapacity> samples{};
    size_t count = 0;
    size_t next  = 0;

    void push(const PressureSample& sample) noexcept;
    void clear() noexcept;
    /* NoData when the window is empty or every sample is unmeasured. */
    PressureClass sustained_class() const noexcept;
    /* Class of the most recent sample (an instant, not a trend). */
    PressureClass latest_class() const noexcept;
};

/* --------------------------------------------------- cgroup envelope - */

/* Effective memory envelope: min(configured ceiling, cgroup memory.max if
 * enforced, MemAvailable - reserve if measured). The configured window is a
 * policy input, never a hard cap that ignores the real cgroup or the machine.
 * Missing sources are listed in `nodata`. */
struct MemoryEnvelope {
    uint64_t ceiling_bytes         = 0;
    uint64_t admit_threshold_bytes = 0;
    bool     cgroup_constrained    = false;
    bool     available_constrained = false;
    std::array<std::string_view, 4> nodata{};
    size_t   nodata_count = 0;
};

MemoryEnvelope effective_envelope(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                                  uint64_t reserve_bytes = kTargetReserveBytes) noexcept;

/* ---------------------------------------------------------- thermal - */

/* Thermal zones are read from /sys/class/thermal (each thermal_zoneN/temp).
 * No zone readable => NoData (never "cool"). Documented thresholds on the hottest
 * zone in degrees Celsius: Warm >= 70, Hot >= 85, Critical >= 95. */
enum class ThermalClass : uint8_t { NoData = 0, Normal, Warm, Hot, Critical };

struct ThermalSnapshot {
    double       max_celsius = 0.0;
    bool         measured    = false;
    ThermalClass thermal_class = ThermalClass::NoData;
    size_t       zone_count  = 0;
};

const char*     thermal_class_name(ThermalClass thermal_class) noexcept;
ThermalSnapshot read_thermal_snapshot() noexcept;

/* Explicit degradation, never silent: Normal/NoData keep the base, Warm uses
 * 3/4, Hot 1/2, Critical 1 worker (minimum 1 when base > 0). */
unsigned recommended_workers(unsigned base_workers, ThermalClass thermal_class) noexcept;

/* ------------------------------------------------- reclaim estimates - */

const char* reclaim_step_name(ReclaimStep step) noexcept;

/* Per-rung expected reclaim, in bytes. These are MODEL estimates derived from
 * the current snapshot, not measurements, and are reported as such:
 *   DropPageCache         5 % of chargeable, clamped to [64 MiB, 512 MiB]
 *   EvictColdIndex        128 MiB
 *   FlushAndCheckpointWal 64 MiB
 *   ShrinkArena           10 % of RSS, clamped to [32 MiB, 256 MiB]
 *   DropLlmKv             256 MiB
 * A rung deeper than the available data still returns its floor estimate. */
struct ReclaimEstimate {
    uint64_t expected_bytes = 0;
    bool     measured       = false;
};

ReclaimEstimate estimate_reclaim(ReclaimStep step, const MemorySnapshot& snapshot) noexcept;

/* A probe either performs and measures a rung, or reports NODATA. Returning
 * `measured == false` means the estimate is used as a MODEL. */
struct ReclaimOutcome {
    uint64_t reclaimed_bytes = 0;
    bool     measured        = false;
};
using ReclaimProbe = ReclaimOutcome (*)(ReclaimStep step, const MemorySnapshot& before,
                                       void* context);

/* Live probe: re-reads the snapshot and reports only the charge that actually
 * disappeared. It performs no reclaim action itself, so it usually reports a
 * measured 0 - which is the honest answer, and drives the ladder to reject. */
ReclaimOutcome remeasure_reclaim(ReclaimStep step, const MemorySnapshot& before,
                                void* context) noexcept;

/* ------------------------------------------------------- decision - */

inline constexpr size_t kDecisionNoteCapacity = 8;

/* One decision record. Everything unmeasured is NODATA (empty reasons plus a
 * `nodata` note), never 0-as-known. `projected_bytes` = chargeable + request
 * + reserve. `step` is the rung that would achieve admission (Reclaim) or
 * RejectNewWork (Reject). `modeled_reclaim_bytes` is the sum of the rung
 * estimates, and is MODEL unless a probe reported measured outcomes. */
struct ResourceDecision {
    AdmissionVerdict verdict    = AdmissionVerdict::NoData;
    ReclaimStep      step       = ReclaimStep::None;
    PressureClass    pressure_class = PressureClass::NoData;
    ThermalClass     thermal_class  = ThermalClass::NoData;
    uint64_t ceiling_bytes         = 0;
    uint64_t admit_threshold_bytes = 0;
    uint64_t projected_bytes       = 0;
    uint64_t modeled_reclaim_bytes = 0;
    std::array<std::string_view, kDecisionNoteCapacity> reasons{};
    size_t reason_count = 0;
    std::array<std::string_view, kDecisionNoteCapacity> nodata{};
    size_t nodata_count = 0;
    /* Disk awareness. `mount_point` is borrowed from the MountTable argument
     * (valid for as long as that table lives); it names the governing mount. */
    MountState  mount_state        = MountState::NoData;
    DeviceClass mount_device_class = DeviceClass::NoData;
    const char* mount_point        = nullptr;
};

/* Where each disk class writes. An empty entry means the layout is unknown, in
 * which case the decision conservatively considers every mount. */
struct MountPolicy {
    std::array<const char*, kDiskClassCount> class_mount{};
};

/* The single decision function.
 *
 * Chargeable = max(VmRSS, cgroup memory.current) when the cgroup limit is
 * enforced; when memory.max is unlimited the cgroup current covers the whole
 * scope, so only RSS is charged and "cgroup-max-unlimited" is noted.
 *
 * Policy:
 *  - no chargeable measurement            => NoData
 *  - sustained Critical pressure          => Reject (fail closed)
 *  - projected <= admit threshold, and pressure not Elevated => Admit
 *  - sustained Elevated pressure          => never Admit; at least one rung
 *  - otherwise walk the ladder from DropPageCache to DropLlmKv, applying the
 *    probe (or the MODEL estimate), re-evaluating after every rung, until the
 *    projection fits under the admit threshold (Reclaim) or the projection is
 *    under the ceiling with the ladder exhausted (Reclaim, deepest rung) or
 *    still above the ceiling (Reject). The ladder is fixed-length, so the loop
 *    always terminates.
 *
 * Disk overlay (only when `mounts` is non-null): the governing mount is
 * policy->class_mount[write_class] when both are given, else the worst measured
 * writable mount (a write cannot land on a read-only mount, so pin a policy to
 * test one). A Critical mount forces at least a Reclaim with the disk rung
 * (FlushAndCheckpointWal); a ReadOnly mount Rejects; LowSpace/InodeLow force a
 * Reclaim; an unmeasured mount is NoData (never Assume) and downgrades Admit.
 * With `mounts == nullptr` the behaviour is exactly the memory-only decision. */
ResourceDecision decide_resources(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                                  const PressureWindow& pressure_window,
                                  const ThermalSnapshot& thermal, uint64_t requested_bytes,
                                  ReclaimProbe probe = nullptr,
                                  void* probe_context = nullptr,
                                  const MountTable* mounts = nullptr,
                                  const MountPolicy* policy = nullptr,
                                  DiskClass write_class = DiskClass::BuildArtifacts) noexcept;

/* admit_work with a sustained pressure class folded in: Elevated can never
 * return Admit (it returns Reclaim with at least DropPageCache), Critical
 * returns Reject. NoData/Normal keep the stateless behaviour. */
AdmissionVerdict admit_work(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                            uint64_t requested_bytes, ReclaimStep* out_step,
                            PressureClass pressure_class) noexcept;

/* ------------------------------------------- hysteretic memory governor - */

/* Plan 30 §7.2.2 (folded from tess-governor).
 *
 * 3-tier Linux probe ladder, cheapest first:
 *   m1  /proc/self/status RssAnon (fallback VmRSS) - every tick, allocation-free
 *   m2  /proc/meminfo + cgroup v2 memory.max + PSI - at most once per second;
 *       between reads the last values are reused (never re-read in a tight loop)
 *   m3  /proc/self/smaps_rollup Pss - cost-gated: only while a band transition
 *       is pending, and discarded (typed refusal, never 0-as-known) when the
 *       read costs more than 250 ms
 *
 * The emergency ceiling P_emg is the smallest of a quarter of RAM, available
 * RAM minus the 2 GiB reserve, RAM minus half of swap, the cgroup limit and
 * (when the hardware was measurable) the viability envelope's RSS stop. It is
 * slew-limited asymmetrically: at most +4 % per tick upward; downward it is
 * immediate only under real memory pressure (PSI full > 0) and otherwise
 * clamped to 50 % of the previous ceiling, so one meminfo blip cannot flap the
 * band.
 *
 * Four-fold asymmetric hysteresis: demotion needs 2 consecutive ticks (the
 * safety direction is fast), promotion needs 8 ticks (16 out of EMERGENCY) and
 * is additionally blocked for an expiring 64-tick restore hold set by the last
 * demotion. The hold counts down, so the governor can never latch low for ever.
 *
 * The definitions live in src/core/resources.cpp. */

enum class MemoryBand : uint8_t {
    NORMAL    = 0, /* RSS <= 0.65 * P_emg */
    WARM      = 1, /* 0.65 < RSS <= 0.80 (evict cold tiles) */
    HOT       = 2, /* 0.80 < RSS <= 0.92 (shed speculative branches) */
    EMERGENCY = 3  /* RSS > 0.92 * P_emg or envelope unreadable (zero-alloc) */
};

enum class TransitionRefusal : uint8_t {
    None = 0,
    Dwell,
    Rate,
    Band,
    RungPrecondition,
    Warmup
};

struct GovernorProbeSnapshot {
    uint64_t rss_anon_bytes{0};      /* Tier m1 */
    uint64_t mem_total_bytes{0};     /* Tier m2 */
    uint64_t mem_available_bytes{0}; /* Tier m2 */
    uint64_t swap_total_bytes{0};    /* Tier m2 */
    uint64_t cgroup_max_bytes{0};    /* Tier m2 (0 => unlimited) */
    double   psi_full_avg10{0.0};    /* Tier m2 */
    uint64_t smaps_pss_bytes{0};     /* Tier m3 (cost-gated) */
    bool     smaps_cost_refused{false};
    uint64_t p_emg_slew_bytes{0};
    MemoryBand band{MemoryBand::NORMAL};
    uint32_t restore_hold_ticks{0};
    TransitionRefusal last_refusal{TransitionRefusal::None};
    /* Tier evidence: false means NODATA, never 0-as-known. */
    bool m1_measured{false};
    bool m2_measured{false};
    bool m3_measured{false};
};

class HystereticMemoryGovernor {
public:
    HystereticMemoryGovernor();
    explicit HystereticMemoryGovernor(double declared_ram_ceiling_gib);
    HystereticMemoryGovernor(const cyber::hardware::HardwareCaps& caps,
                             double declared_ram_ceiling_gib);

    GovernorProbeSnapshot sample_and_step(uint64_t now_ns) noexcept;

    /* The decision core: pure with respect to the inputs, stateful only through
     * the hysteresis counters. Exposed for differential tests. */
    GovernorProbeSnapshot step_from_probe(GovernorProbeSnapshot raw, uint64_t now_ns) noexcept;

    /* Lane admission against the last probe. Fails closed on NODATA, on the
     * emergency band (zero-alloc refusal) and when the requested lane would
     * cross the 92 % emergency line. Returns a typed reason, never a bare
     * false. */
    bool admit_lane(uint64_t requested_bytes, uint32_t active_lanes, uint32_t phys_cores,
                    uint32_t active_agents, std::string* refusal_reason) const;

    /* Automated disk reclamation for the cache subtrees only. `ceiling_gib` is
     * the maximum cache bytes retained; the oldest files are removed first
     * until the subtrees fit. Source trees, receipts and session logs are never
     * candidates, symlinks are never followed, and the walk is bounded. */
    uint64_t reclaim_disk_if_needed(const std::filesystem::path& repo_root,
                                    uint64_t ceiling_gib = 250);

    MemoryBand band() const noexcept;
    uint64_t p_emg_bytes() const noexcept;
    uint32_t restore_hold_ticks() const noexcept;
    uint64_t transition_count() const noexcept;
    bool probe_valid() const noexcept;
    const cyber::control::ViabilityEnvelope& viability_envelope() const noexcept;

private:
    cyber::control::ViabilityEnvelope envelope_{};
    bool envelope_measured_ = false;

    uint64_t p_emg_slew_ = 0;
    uint64_t last_rss_bytes_ = 0;
    MemoryBand band_ = MemoryBand::NORMAL;
    uint32_t demote_ticks_ = 0;
    uint32_t promote_ticks_ = 0;
    uint32_t restore_hold_ticks_ = 0;
    uint64_t transitions_ = 0;
    bool last_probe_valid_ = false;

    /* Tier m2 cache: the 1 s cadence means the host files are read once per
     * second, not once per tick. */
    bool m2_cached_ = false;
    uint64_t last_m2_ns_ = 0;
    uint64_t m2_mem_total_ = 0;
    uint64_t m2_mem_available_ = 0;
    uint64_t m2_swap_total_ = 0;
    uint64_t m2_cgroup_max_ = 0;
    double   m2_psi_full_ = 0.0;
};

/* ============================================================================
 * Plan 22 §22C - hugepage / THP matched-control experiment (REQ-A22-19)
 *
 * One allocation trace and one kernel, paired arms MADV_HUGEPAGE versus
 * MADV_NOHUGEPAGE with equal size and equal repeats. A speedup is claimed only
 * when the paired median difference's 95 % CI excludes zero, the effect meets
 * the pre-registered MDE, and the arms differ only in the advice. THP
 * unreadable or [never] is NODATA:thp-* and never fabricates numbers.
 *
 * Timing, minor-fault and AnonHugePages readings are volatile measurements:
 * `receipt_sha256` covers the stable claim record (config, probe, arm identity,
 * state/verdict/flags) and explicitly excludes those fields; the full record
 * carrying them is separately hashed in `measurement_record_sha256`.
 * ========================================================================== */

enum class ThpMode : uint8_t { NoData = 0, Always, Madvise, Never };
const char* thp_mode_name(ThpMode mode) noexcept;

struct ThpProbe {
    bool        readable = false;
    ThpMode     mode     = ThpMode::NoData;
    std::string raw;
    std::string state = "NODATA:thp-unreadable";
};

/* Reads <sysfs_root>/kernel/mm/transparent_hugepage/enabled through the
 * platform sysfs seam. Empty sysfs_root uses platform::sysfs_root(). */
ThpProbe probe_transparent_hugepage(std::string_view sysfs_root = "");

enum class HugepageAdvice : uint8_t { NoHugepage = 0, Hugepage };
const char* hugepage_advice_name(HugepageAdvice advice) noexcept;

struct HugepageArm {
    std::string    name;
    HugepageAdvice advice     = HugepageAdvice::NoHugepage;
    uint64_t       size_bytes = 64ull * 1024ull * 1024ull;
    uint32_t       repeats    = 1;
};

inline constexpr uint64_t kHugepageMinBytes  = 2ull * 1024ull * 1024ull;
inline constexpr uint64_t kHugepageMaxBytes  = 256ull * 1024ull * 1024ull;
inline constexpr uint32_t kHugepageMinPairs  = 30;
inline constexpr uint32_t kHugepageMaxPairs  = 10000;
inline constexpr uint32_t kHugepageMaxRepeats = 64;

struct HugepageExperimentConfig {
    HugepageArm baseline{
        "baseline_nohugepage", HugepageAdvice::NoHugepage,
        64ull * 1024ull * 1024ull, 1};
    HugepageArm treatment{
        "treatment_hugepage", HugepageAdvice::Hugepage,
        64ull * 1024ull * 1024ull, 1};
    uint32_t    pairs        = kHugepageMinPairs;
    uint64_t    seed         = 0x9e3779b97f4a7c15ull;
    double      mde_relative = 0.05;
    std::string sysfs_root; /* empty -> platform::sysfs_root(); not hashed */
};

enum class HugepageVerdict : uint8_t { NoData = 0, Inconclusive, Observed };
const char* hugepage_verdict_name(HugepageVerdict verdict) noexcept;

struct HugepageEffect {
    double baseline_median_ns    = 0.0;
    double treatment_median_ns   = 0.0;
    double median_diff_ns        = 0.0; /* baseline - treatment, positive = hugepage faster */
    double ci_low_ns             = 0.0;
    double ci_high_ns            = 0.0;
    double relative_improvement  = 0.0;
    double mde_relative          = 0.0;
    bool   ci_excludes_zero      = false;
    bool   mde_met               = false;
    bool   observed              = false;
    bool   speedup_claimed       = false;
};

/* Pure deterministic evaluator: paired medians, median of paired differences,
 * deterministic bootstrap 95 % CI (fixed resample count derived only from the
 * seed), MDE gate and speedup-claim gate. */
HugepageEffect evaluate_hugepage_paired_timings(const std::vector<uint64_t>& baseline_ns,
                                                const std::vector<uint64_t>& treatment_ns,
                                                double mde_relative, uint64_t seed) noexcept;

struct HugepageExperimentResult {
    std::string      state    = "NODATA:not-run";
    HugepageVerdict  verdict  = HugepageVerdict::NoData;
    bool             speedup_claimed = false;
    std::string      reason;
    ThpProbe         thp;
    HugepageExperimentConfig config;
    uint32_t         pairs_completed = 0;
    HugepageEffect   effect;

    bool     faults_measured                     = false;
    uint64_t baseline_minor_faults_median        = 0;
    uint64_t treatment_minor_faults_median       = 0;
    bool     anon_hugepages_measured             = false;
    uint64_t baseline_anon_hugepages_kib_median  = 0;
    uint64_t treatment_anon_hugepages_kib_median = 0;
    std::string anon_hugepages_state = "NODATA:anon-hugepages-unreadable";

    bool        timing_volatile = true;
    std::string config_sha256;
    std::string receipt_json;
    std::string receipt_sha256;
    std::string measurement_record_json;
    std::string measurement_record_sha256;
};

/* Rejects unequal arm sizes/repeats, identical or unpaired advice, fewer than
 * 30 pairs, an allocation outside [2 MiB, 256 MiB], an unaligned size, or an
 * invalid MDE. On failure `reason` is a short typed token. */
bool validate_hugepage_experiment(const HugepageExperimentConfig& config,
                                  std::string* reason = nullptr) noexcept;

std::string hugepage_config_sha256(const HugepageExperimentConfig& config);

/* Runs the matched control. The returned `state` is one of:
 *   OBSERVED      matched effect whose CI excludes 0 and meets the MDE
 *   INCONCLUSIVE  no claim (CI includes 0, or effect below MDE) - the honest
 *                 TARGET outcome
 *   NODATA:<why>  THP unavailable/disabled, invalid/unmatched arms, or a
 *                 failed allocation/advice probe
 */
HugepageExperimentResult run_hugepage_experiment(
    const HugepageExperimentConfig& config = HugepageExperimentConfig{});

/* ============================================================================
 * Admission / reclaim audit evidence (Plan 22 §6.3-§6.4, additive)
 *
 * Deterministic canonical records for the daemon/shadow admission path. The
 * module stays shadow-only (`actuated = false`); cyberd owns actuation.
 * ========================================================================== */

std::string memory_budget_sha256(const MemoryBudget& budget) noexcept;
std::string snapshot_charge_sha256(const MemorySnapshot& snapshot) noexcept;

struct AdmissionEvidence {
    AdmissionVerdict verdict              = AdmissionVerdict::NoData;
    ReclaimStep      step                 = ReclaimStep::None;
    bool             chargeable_measured  = false;
    bool             rss_measured         = false;
    bool             cgroup_measured      = false;
    uint64_t         rss_bytes            = 0;
    uint64_t         cgroup_current_bytes = 0;
    uint64_t         chargeable_bytes     = 0;
    uint64_t         requested_bytes      = 0;
    uint64_t         reserve_bytes        = kTargetReserveBytes;
    uint64_t         projected_bytes      = 0;
    uint64_t         admit_threshold_bytes = 0;
    uint64_t         ceiling_bytes        = 0;
    PressureClass    pressure_class       = PressureClass::NoData;
    bool             actuated             = false;
    std::string      reason;
    std::string      budget_sha256;
    std::string      evidence_sha256;
};

/* Same verdict/step as admit_work(budget, snapshot, requested, &step,
 * pressure_class), plus the measured inputs and deterministic evidence hash.
 * No timing and no defaulted data: unmeasured charge is NoData. */
AdmissionEvidence evaluate_admission(const MemoryBudget& budget, const MemorySnapshot& snapshot,
                                     uint64_t requested_bytes,
                                     PressureClass pressure_class = PressureClass::NoData) noexcept;

struct ReclaimAudit {
    ReclaimStep      step                    = ReclaimStep::None;
    bool             before_measured         = false;
    bool             after_measured          = false;
    uint64_t         before_bytes            = 0;
    uint64_t         after_bytes             = 0;
    uint64_t         observed_reclaimed_bytes = 0;
    bool             probe_measured          = false;
    uint64_t         probe_reported_bytes    = 0;
    bool             actuated                = false;
    std::string      state                   = "NODATA:charge-unmeasured";
    std::string      evidence_sha256;
};

/* Audits a shadow reclaim rung: computes the observed charge delta only when
 * both snapshots are measured, records probe outcome separately, and hashes
 * the deterministic record. Never claims actuation. */
ReclaimAudit audit_reclaim(ReclaimStep step, const MemorySnapshot& before,
                           const MemorySnapshot& after,
                           const ReclaimOutcome& probe_outcome) noexcept;

/* Typed state of the chargeable-memory probe. "NODATA:memory-unmeasurable"
 * when neither VmRSS nor cgroup memory.current was measured. */
const char* memory_snapshot_state(const MemorySnapshot& snapshot) noexcept;

/* One bounded daemon tick admission decision (Plan 22 §6.3). `admitted` is
 * true only for AdmissionVerdict::Admit; Reclaim/Reject/NoData fail closed so
 * the daemon never allocates unconditionally on missing or exhausted memory.
 * This module remains shadow-only (`actuated = false`); cyberd owns the gate. */
struct ResourceTickAdmission {
    AdmissionVerdict verdict          = AdmissionVerdict::NoData;
    ReclaimStep      step             = ReclaimStep::None;
    bool             admitted         = false;
    bool             actuated         = false;
    PressureClass    pressure_class   = PressureClass::NoData;
    uint64_t         requested_bytes  = 0;
    uint64_t         chargeable_bytes = 0;
    std::string      state            = "NODATA:memory-unmeasurable";
    std::string      reason;
    std::string      budget_sha256;
    std::string      evidence_sha256;
};

ResourceTickAdmission evaluate_resource_tick(
    const MemoryBudget& budget, const MemorySnapshot& snapshot,
    uint64_t requested_bytes,
    PressureClass pressure_class = PressureClass::NoData) noexcept;

/* Live shadow reclaim audit hop used by cyberd: re-measures the snapshot and
 * delegates to remeasure_reclaim() + audit_reclaim(). Bounded (two proc
 * reads), never actuates memory and never fabricates reclaimed bytes. */
ReclaimAudit audit_reclaim_tick(ReclaimStep step,
                                const MemorySnapshot& before) noexcept;

/* ============================================================================
 * Plan 22 §9 - resource actuation: GPU/thermal/quiet-hours -> lease quota
 *
 * The admission layer above decides whether the harness may allocate at all;
 * this layer decides how much concurrent work one lease may hold and whether
 * GPU work is permitted. It folds the measured GPU envelope (identity +
 * telemetry), the GPU admission contract, the thermal snapshot, sustained PSI
 * pressure, quiet hours and the homeostatic memory band into one bounded
 * LeaseQuota.
 *
 * Fail-closed: a missing VRAM/GTT/temperature measurement is typed NODATA and
 * never admits GPU work (an unmeasured resource is a refusal, not a zero).
 * A host without a GPU keeps CPU work at its memory-admission capacity and
 * reports GPU work as NODATA:gpu-absent - absence is never a thermal lockout.
 * ========================================================================== */

struct LeaseActuationPolicy {
    uint32_t max_wip            = 16;
    uint32_t max_parallel_slots = 8; /* per work class (CPU and GPU pools) */
    uint32_t max_prefill_batch  = 512;
    uint64_t vram_reserve_bytes = 512ull * 1024ull * 1024ull;
    uint64_t gtt_reserve_bytes  = 512ull * 1024ull * 1024ull;
    double   thermal_stepdown_c = 72.0;
    double   thermal_lockout_c  = 76.0;
    bool     enforce_quiet_hours = true;
    bool     gpu_allowed_in_quiet_hours = false;
    /* A GPU lease requires BOTH measured VRAM and a measured temperature.
     * Unmeasured is refused, never assumed cool or empty. */
    bool     require_thermal_for_gpu = true;
    bool     require_vram_for_gpu    = true;
};

enum class LeaseState : uint8_t { Admit = 0, Reduced, GpuDenied, CpuDenied, NoData };
const char* lease_state_name(LeaseState state) noexcept;

/* One quota. Slots are split so a GPU refusal never silently stops CPU work:
 * `parallel_slots == cpu_slots + gpu_slots`, `wip_cap` is the bounded total and
 * `prefill_batch` is the GPU prefill cap (halved on step-down). `vram_budget`
 * and `gtt_budget` are measured headroom after the reserve (0 when unmeasured);
 * `thermal_cap_c` is 0 when no temperature was measured.
 */
struct LeaseQuota {
    LeaseState state = LeaseState::NoData;
    bool       cpu_work_allowed = false;
    bool       gpu_work_allowed = false;

    uint32_t wip_cap        = 0;
    uint32_t parallel_slots = 0;
    uint32_t cpu_slots      = 0;
    uint32_t gpu_slots      = 0;
    uint32_t prefill_batch  = 0;

    uint64_t vram_budget_bytes = 0;
    uint64_t gtt_budget_bytes  = 0;
    double   thermal_cap_c     = 0.0;

    AdmissionVerdict memory_verdict = AdmissionVerdict::NoData;
    ReclaimStep      memory_step    = ReclaimStep::None;
    PressureClass    pressure_class = PressureClass::NoData;
    ThermalClass     thermal_class  = ThermalClass::NoData;
    MemoryBand       memory_band    = MemoryBand::NORMAL;

    bool gpu_present      = false;
    bool vram_measured    = false;
    bool gtt_measured     = false;
    bool thermal_measured = false;
    bool quiet_hours      = false;
    bool thermal_lockout  = false;
    bool thermal_stepdown = false;
    bool vram_pressure    = false;

    std::string gpu_verdict       = "nodata";
    std::string gpu_state         = "NODATA:gpu-absent";
    std::string vram_state        = "NODATA:vram-unmeasured";
    std::string gtt_state         = "NODATA:gtt-unmeasured";
    std::string thermal_state     = "NODATA:thermal-unreadable";
    std::string quiet_hours_state = "NODATA:local-hour-unresolved";
    std::string state_reason;
    std::string evidence_sha256;
};

struct LeaseActuationRequest {
    MemoryBudget    budget;
    MemorySnapshot  snapshot;
    PressureClass   pressure_class = PressureClass::NoData;
    ThermalSnapshot thermal;
    MemoryBand      memory_band    = MemoryBand::NORMAL;
    int             local_hour_24  = -1;
    uint64_t        requested_vram_bytes = 0;
    uint32_t        requested_inflight   = 1;
};

LeaseQuota actuate_lease_quota(const LeaseActuationRequest& request,
                              const cyber::hardware::GpuIdentity& identity,
                              const cyber::hardware::GpuTelemetry& telemetry,
                              const LeaseActuationPolicy& policy = LeaseActuationPolicy{}) noexcept;

/* Canonical JSON (sorted keys, no whitespace) and the deterministic decision
 * hash over it. Two identical decisions hash identically; any changed field
 * (verdict, slot, cap, budget, state) changes the hash. */
std::string lease_quota_json(const LeaseQuota& quota);
std::string lease_quota_sha256(const LeaseQuota& quota) noexcept;

/* LeaseCommitLog gate string: a short typed token derived from the quota, so a
 * commit receipt records the exact resource decision that let it through. */
std::string lease_quota_gate_token(const LeaseQuota& quota);

} // namespace cyber::resources
