#pragma once

/* ============================================================================
 * Hardware envelope probe (Plan 22 §3-§5).
 *
 * Every field is either MEASURED or explicitly NODATA. Unknown is never
 * assumed: `nodata_fields` records every field that could not be probed, and
 * `best_rung()`/`rung_attested()` fail closed for any rung that depends on a
 * NODATA field or on OS state (XCR0) that the CPUID bits alone cannot prove.
 *
 * The signed `hardware_capability` receipt is HMAC-SHA256 over a canonical
 * (sorted-key, whitespace-free) JSON document. `probe_sha256` inside the JSON
 * is SHA-256 over the same JSON without the `probe_sha256` member.
 *
 * Rung ladder (lowest -> highest):
 *
 *     SCALAR  <  SSE4.2  <  AVX2  <  AVX2+FMA  <  AVX-512
 *
 * SCALAR is always the reference oracle. A higher rung is selected only when
 * it is attested by CPUID *and* the OS has enabled the register state (XCR0)
 * *and* that kernel actually has an implementation at the rung. Otherwise the
 * next lower rung runs and the fallback reason is recorded. Capability is never
 * lost and a speedup is never claimed without a measurement.
 *
 * The compile baseline is always at least AVX2 HPC (`-mavx2 -mfma`); higher
 * rungs add target flags only when attested. `portable` emits no host-specific
 * ISA flags so a cross-platform build can still compile.
 * ========================================================================== */

#include "cyber/cognitive.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::hardware {

/* One entry per measurable field. `nodata_fields[HwField] != 0` means the
 * field was not measured (fail-closed). New fields are appended at the end of
 * their logical group; values are never reused. */
enum class HwField : uint8_t {
    Vendor = 0,
    Family,
    Model,
    Stepping,
    Sse42,
    Avx,
    Avx2,
    Fma,
    Bmi2,
    ShaNi,
    Avx512f,
    Avx512bw,
    Avx512vl,
    Xcr0,
    L1dCache,
    L1iCache,
    L2Cache,
    L3Cache,
    CacheLine,
    L1dAssoc,
    L1iAssoc,
    L2Assoc,
    L3Assoc,
    L1dSharing,
    L1iSharing,
    L2Sharing,
    L3Sharing,
    LogicalCores,
    PhysicalCores,
    Smt,
    NumaNodes,
    PageSize,
    Hugepage2m,
    Hugepage1g,
    TotalRam,
    AvailableRam,
    BaseFreqMhz,
    MaxFreqMhz,
    ThermalSensor,
    ThermalZones,
    Rapl,
    Count
};

inline constexpr size_t kHwFieldCount = static_cast<size_t>(HwField::Count);

/* Cache levels measured from CPUID leaves 4 / 0x8000001D and corrected from
 * sysfs (which also supplies line size, associativity and sharing). */
enum class CacheId : uint8_t { L1d = 0, L1i, L2, L3, Count };
inline constexpr size_t kCacheLevelCount = static_cast<size_t>(CacheId::Count);

struct CacheLevelInfo {
    uint64_t size_bytes    = 0;
    uint32_t line_size     = 0;
    uint32_t associativity = 0;
    uint32_t sharing       = 0; /* logical processors sharing this cache */
    bool     measured      = false;
};

struct HardwareCaps {
    std::string vendor{};
    uint32_t    family   = 0;
    uint32_t    model    = 0;
    uint32_t    stepping = 0;

    bool sse42    = false;
    bool avx      = false;
    bool avx2     = false;
    bool fma      = false;
    bool bmi2     = false;
    bool sha_ni   = false;
    bool avx512f  = false;
    bool avx512bw = false;
    bool avx512vl = false;

    uint64_t xcr0 = 0;

    /* Summary fields kept for source compatibility; they mirror caches[]. */
    uint64_t l1d_cache_bytes = 0;
    uint64_t l2_cache_bytes  = 0;
    uint64_t l3_cache_bytes  = 0;

    std::array<CacheLevelInfo, kCacheLevelCount> caches{};
    uint32_t cache_line_bytes = 0;

    uint32_t logical_cores   = 0;
    uint32_t physical_cores  = 0;
    uint32_t threads_per_core = 0;
    bool     smt             = false;
    uint32_t numa_nodes      = 0;

    uint32_t base_freq_mhz = 0;
    uint32_t max_freq_mhz  = 0;

    uint32_t page_size   = 0;
    bool     hugepage_2m = false;
    bool     hugepage_1g = false;

    uint64_t total_ram_bytes     = 0;
    uint64_t available_ram_bytes = 0;

    bool     thermal_sensor_present = false;
    uint32_t thermal_zone_count    = 0;
    bool     rapl_present          = false;

    std::array<char, kHwFieldCount> nodata_fields{};

    bool field_measured(HwField field) const noexcept {
        const size_t i = static_cast<size_t>(field);
        return i < nodata_fields.size() && nodata_fields[i] == 0;
    }
    bool field_nodata(HwField field) const noexcept { return !field_measured(field); }
    void mark_nodata(HwField field) noexcept {
        const size_t i = static_cast<size_t>(field);
        if (i < nodata_fields.size()) nodata_fields[i] = 1;
    }
    const CacheLevelInfo& cache(CacheId id) const noexcept {
        return caches[static_cast<size_t>(id)];
    }
};

std::string_view hw_field_name(HwField field) noexcept;

/* Dispatch ladder: highest attested rung wins (Plan 22 §5). */
enum class IsaRung : uint32_t {
    Scalar  = 0,
    Sse42   = 1,
    Avx2    = 2,
    Avx2Fma = 3,
    Avx512  = 4
};

inline constexpr size_t kRungCount = 5;

std::string_view isa_rung_name(IsaRung rung) noexcept;

/* Test/injection seam for Plan 22 cut-wires: applies a deterministic mask on
 * top of the live CPUID/XCR0 observations so hidden leaves, masked features and
 * cleared OS register state can be exercised without privilege or hardware
 * emulation. Production callers use detect_hardware(); this seam is additive
 * and never changes the production probe. */
struct CpuidMask {
    bool     hide_leaf0           = false; /* vendor */
    bool     hide_leaf1           = false; /* family/model/stepping/SSE/AVX/FMA/XCR0 */
    bool     hide_leaf7           = false; /* AVX2/BMI2/SHA-NI/AVX-512 */
    bool     hide_cache_leaves    = false; /* CPUID leaves 4 and 0x8000001D */
    bool     hide_extended_leaf   = false; /* leaf 0x80000000 */
    bool     hide_topology_leaves = false; /* leaves 0x1F/0x0B */
    bool     hide_freq_leaf       = false; /* leaf 0x16 */
    bool     clear_sse42          = false;
    bool     clear_avx            = false;
    bool     clear_avx2           = false;
    bool     clear_fma            = false;
    bool     clear_avx512         = false;
    bool     clear_osxsave        = false;
    uint64_t xcr0_and             = ~uint64_t{0};
};

HardwareCaps detect_hardware() noexcept;
HardwareCaps detect_hardware_masked(const CpuidMask& mask) noexcept;

/* Plan 22 §5 baseline truth. The shipped AVX2 baseline is MEASURED only when
 * CPUID + XCR0 attest it; a measured host without AVX2 is
 * `NODATA:unsupported-baseline` (never a silent scalar claim). */
constexpr const char* kUnsupportedBaselineState = "NODATA:unsupported-baseline";
constexpr const char* kMeasuredBaselineState    = "MEASURED:avx2-baseline";
constexpr const char* kUnmeasuredBaselineState  = "NODATA:baseline-unmeasured";
const char* baseline_state(const HardwareCaps& caps) noexcept;

IsaRung      best_rung(const HardwareCaps& caps) noexcept;
bool         rung_attested(const HardwareCaps& caps, IsaRung rung) noexcept;

/* best_rung() plus a record of the choice in the dispatch counters. */
IsaRung select_dispatch_rung(const HardwareCaps& caps) noexcept;

/* A per-kernel dispatch record. `requested` is the highest rung the kernel
 * has an implementation for; `selected` is what actually runs. When
 * selected < requested, fallback_reason is a typed explanation. */
struct KernelDispatch {
    std::string kernel;
    IsaRung     requested       = IsaRung::Scalar;
    IsaRung     selected        = IsaRung::Scalar;
    std::string fallback_reason;
    uint64_t    calls           = 0;
    /* false when the dispatch was refused before entering any kernel (for
     * example a measured non-AVX2 host: NODATA:unsupported-baseline). */
    bool        entered         = true;
    std::string state           = "MEASURED";
};

struct HardwareProfile {
    HardwareCaps                 caps;
    IsaRung                      best = IsaRung::Scalar;
    std::vector<KernelDispatch>  kernels;

    const KernelDispatch* find_kernel(std::string_view name) const noexcept;
    KernelDispatch*       find_kernel(std::string_view name) noexcept;
};

HardwareProfile make_hardware_profile(const HardwareCaps& caps);

/* Bit i set => the kernel has an implementation at IsaRung(i). SCALAR (bit 0)
 * is the reference oracle and is always considered available. */
using RungMask = uint8_t;
constexpr RungMask rung_bit(IsaRung rung) noexcept {
    return static_cast<RungMask>(1u << static_cast<uint32_t>(rung));
}

/* Highest rung that is both attested on this host and implemented by the
 * kernel. Never returns a rung above `available` and never returns a rung
 * below SCALAR. Records/updates the kernel entry and increments its counter. */
IsaRung dispatch_kernel(HardwareProfile& profile, std::string_view kernel, RungMask available);

/* Explicit nominal rung: the caller wants `requested`, and `available` says
 * which rungs the kernel actually implements. When `requested` cannot run the
 * selected rung is lower and the fallback reason is recorded. */
IsaRung dispatch_kernel(HardwareProfile& profile, std::string_view kernel,
                        IsaRung requested, RungMask available);

/* Compiler flags for the selected profile. The baseline is always at least
 * AVX2 HPC (`-mavx2 -mfma`) unless `portable`, which emits no host-specific ISA
 * flags. Higher rungs append flags only when attested, so the ladder is
 * monotone (a higher rung's flag set is a superset of a lower rung's). */
std::string compile_flags_for(const HardwareProfile& profile, bool portable);

struct CapabilityReceipt {
    std::string json;
    std::string hmac_sha256;
    bool        valid() const;
};

CapabilityReceipt make_capability_receipt(const HardwareCaps& caps, const std::string& key);
bool              verify_capability_receipt(const CapabilityReceipt& receipt, const std::string& key);

/* Persist the signed receipt into daemon_state when a database is available.
 * Returns false and sets *err_out on failure; never silently succeeds. */
bool persist_capability_receipt(const std::string& db_path,
                                const CapabilityReceipt& receipt,
                                uint64_t ts_ns,
                                std::string* err_out = nullptr);

/* Roofline accounting per cache level. Static traffic counts come from the
 * kernel definition; GB/s and ops/s are measured on this host. A point whose
 * working set exceeds a cache level is attributed to the next level. */
struct RooflinePoint {
    std::string kernel;
    IsaRung     rung           = IsaRung::Scalar;
    uint32_t    cache_level    = 0; /* 1..3 measured, 4 = memory, 0 = unknown */
    uint64_t    working_set_bytes = 0;
    uint64_t    bytes_moved    = 0;
    uint64_t    ops            = 0;
    double      seconds        = 0.0;
    double      gbps           = 0.0;
    double      ops_per_second = 0.0;
    std::string state          = "NODATA:unmeasured";
};

struct RooflineReport {
    bool                       measured = false;
    std::string                state    = "NODATA:unmeasured";
    std::vector<RooflinePoint> points;
};

RooflineReport measure_roofline(const HardwareCaps& caps);

/* Plan 22 §22A roofline receipt: a speedup is admissible only with a counter
 * source (perf_event_open or rdpmc). `None` is NODATA and can never publish a
 * claim (CW_A22_PERF_UNMEASURED / CW_A22_ROOFLINE_RECEIPT_MISSING). */
enum class RooflineCounterSource : uint8_t {
    None = 0,
    PerfEventOpen,
    Rdpmc
};
const char* roofline_counter_source_name(RooflineCounterSource source) noexcept;
RooflineCounterSource probe_roofline_counter_source() noexcept;

struct RooflineReceipt {
    std::string kernel;
    IsaRung     rung              = IsaRung::Scalar;
    RooflineCounterSource counter_source = RooflineCounterSource::None;
    uint64_t    cycles            = 0;
    uint64_t    instructions      = 0;
    uint64_t    llc_misses        = 0;
    uint64_t    flops             = 0;
    uint64_t    bytes             = 0;
    double      seconds           = 0.0;
    double      achieved_gflops   = 0.0;
    double      arithmetic_intensity = 0.0;
    double      ridge_point       = 0.0;
    std::string state             = "NODATA:perf-unmeasured";
    std::string receipt_sha256;

    bool has_counters() const noexcept {
        return counter_source != RooflineCounterSource::None && state == "MEASURED" &&
               (cycles != 0 || instructions != 0 || llc_misses != 0);
    }
};

struct RooflineVerdict {
    std::string state = "NODATA:roofline-receipt-missing";
    bool        admissible = false;
    bool        speedup_claimed = false;
    std::string reason;
};

/* Deterministic receipt digest over the stable counter/config fields. */
std::string roofline_receipt_sha256(const RooflineReceipt& receipt) noexcept;

/* Gate for any rung speedup claim. A receipt without a counter source or with
 * a non-MEASURED state fails closed to NODATA; a claim is published only when
 * counters are present. */
RooflineVerdict admit_roofline_speedup(const RooflineReceipt& receipt,
                                       double claimed_speedup) noexcept;

/* Plan 22 §5 scalar oracle verification. A same-code twin (same function
 * address or a known vector entry point) is RED:oracle-same-code; a Q16/int32
 * bit diff is RED:fixedpoint-drift (zero tolerance). */
using Int32TransformFn = void (*)(int32_t*) noexcept;

struct OracleVerification {
    bool        independent = false;
    bool        agrees      = false;
    uint64_t    bit_diffs   = 0;
    std::string state       = "NODATA:oracle-unmeasured";
    std::string reason;
};

OracleVerification verify_scalar_oracle(std::string_view kernel,
                                        Int32TransformFn scalar_oracle,
                                        Int32TransformFn vector_kernel,
                                        uint64_t seed = 0x9e3779b97f4a7c15ull) noexcept;

/* Rung-level dispatch accounting. The base scalar/AVX2 counters live in
 * cyber::cognitive; this layer records the selected rung and the rungs that
 * have no counter in the base struct yet. `hardware_dispatch_counters()`
 * overlays both views into one KernelDispatchCounters snapshot. */
void note_rung_call(IsaRung rung) noexcept;
void note_hardware_rung(IsaRung rung) noexcept;

cognitive::KernelDispatchCounters hardware_dispatch_counters() noexcept;
void                              reset_hardware_dispatch_counters() noexcept;

/* ============================================================================
 * Plan 30 §12.1 reference-workstation envelope probes
 *
 * Every probe is a measurement or an explicit `NODATA:<reason>`. An absent
 * sysfs path is never reported as a zero-sized cache, a 0.0 C temperature or
 * a 0 J energy reading. These are additive declarations: they do not change
 * the layout of HardwareCaps, so existing consumers stay source compatible.
 * ========================================================================== */

/* One logical CPU's place in the package/core topology, read from
 * /sys/devices/system/cpu/cpuN/topology. */
struct LogicalCpuTopology {
    uint32_t             cpu         = 0;
    uint32_t             package_id  = 0;
    uint32_t             core_id     = 0; /* physical core id within the package */
    uint32_t             physical_id = 0; /* dense 0-based physical core id */
    bool                 online      = false;
    bool                 primary     = false; /* lowest logical CPU of its core */
    std::vector<uint32_t> siblings;            /* thread_siblings_list */
};

struct PhysicalCoreMap {
    bool    measured = false;
    std::string state = "NODATA:cpu-topology-unreadable";
    std::vector<LogicalCpuTopology> cpus;
    uint32_t logical_count        = 0;
    uint32_t physical_count       = 0;
    uint32_t max_threads_per_core = 0;
};

PhysicalCoreMap read_physical_core_map() noexcept;

/* AVX2 lane pin set: exactly one logical CPU per physical core (the primary
 * thread), so an SMT sibling is never assigned a lane. Empty on NODATA. */
std::vector<uint32_t> avx2_pin_cpus(const PhysicalCoreMap& map) noexcept;

/* Cache geometry from a sysfs CPU root (default: the live /sys tree). */
struct SysfsCacheGeometry {
    bool     measured = false;
    std::string state = "NODATA:cache-sysfs-unreadable";
    std::array<CacheLevelInfo, kCacheLevelCount> levels{};
};

SysfsCacheGeometry read_cache_geometry(
    std::string_view cpu_sysfs_root = "/sys/devices/system/cpu") noexcept;

/* GPU edge temperature from hwmon under a DRM root. A value outside
 * [0, 110] C is `NODATA:thermal-implausible`; an absent path is
 * `NODATA:thermal-unreadable` - never a fabricated 0.0 C. */
struct ThermalReading {
    bool        available = false;
    double      celsius   = 0.0;
    std::string state     = "NODATA:thermal-unreadable";
};

ThermalReading read_gpu_temperature(
    std::string_view drm_root = "/sys/class/drm") noexcept;

/* RAPL package energy. An unreadable powercap node is
 * `NODATA:rapl-unavailable`, never a fabricated 0 J. */
struct RaplReading {
    bool        available           = false;
    uint64_t    energy_uj           = 0;
    uint64_t    max_energy_range_uj = 0;
    std::string state               = "NODATA:rapl-unavailable";
};

RaplReading read_rapl_energy(std::string_view powercap_root = "") noexcept;

/* A short monotone sample of the RAPL counter. `non_decreasing` is true when
 * every step rose or stayed equal; a counter wrap at max_energy_range_uj is
 * counted in `wraps` instead of being treated as a decrease. */
struct RaplSeries {
    bool        available      = false;
    std::string state          = "NODATA:rapl-unavailable";
    uint32_t    samples        = 0;
    uint32_t    wraps          = 0;
    uint64_t    first_uj       = 0;
    uint64_t    last_uj        = 0;
    bool        non_decreasing = false;
};

RaplSeries sample_rapl_series(uint32_t count = 1000,
                             std::string_view powercap_root = "") noexcept;

/* ============================================================================
 * U14 - thermal / energy / AVX2-throttle governor sample (Plan 31 §6 E04/E14)
 *
 * Every measurement is an optional: a failed read stays disengaged and
 * carries a typed reason in the matching state string. An unreadable sensor
 * is NEVER reported as 0.0 C or 0 J. The policy constants are the
 * reference-workstation contract:
 *
 *   proactive stepdown     when T > 72.0 C  OR dT/dt > +1.5 C/s
 *   hard thermal lockout   when T >= 76.0 C
 *   AVX2 throttle          when cpufreq dropped by more than 15 % of max
 *
 * `sample_thermal_energy()` reads an injectable sysfs tree: the `sysfs_root`
 * argument, or CYBER_SYSFS_ROOT when the argument is empty, or /sys. Tests
 * therefore exercise fixture trees and never real hardware.
 * ========================================================================== */

inline constexpr double kThermalStepDownC          = 72.0;
inline constexpr double kThermalLockoutC           = 76.0;
inline constexpr double kThermalSlopeStepDownCPerS = 1.5;
inline constexpr double kAvx2ThrottleDropRatio     = 0.15;

/* Raw inputs to the pure policy evaluator. A disengaged optional is an
 * unmeasured datum, never a zero. `seals` powers energy-per-seal accounting
 * when the caller has a seal counter; without it J/seal stays NODATA. */
struct ThermalEnergyInputs {
    std::optional<double>   gpu_temp_c;
    std::optional<double>   prev_gpu_temp_c;
    std::optional<uint64_t> energy_uj;
    std::optional<uint64_t> prev_energy_uj;
    uint64_t                max_energy_range_uj = 0;
    std::optional<uint32_t> cpu_freq_mhz;
    std::optional<uint32_t> cpu_max_mhz;
    std::optional<uint64_t> seals;
    std::optional<uint64_t> prev_seals;
    uint64_t                dt_ns = 0;
};

struct ThermalEnergySample {
    std::optional<double>   gpu_temp_c;
    std::optional<double>   gpu_dt_c_per_s;
    std::optional<uint64_t> cpu_energy_uj;
    std::optional<double>   avx2_freq_drop_frac;
    std::optional<double>   joules_per_seal;

    bool proactive_stepdown   = false; /* T > 72 C or slope > +1.5 C/s */
    bool hard_thermal_lockout = false; /* T >= 76 C */
    bool avx2_throttled       = false; /* freq drop > 15 % */

    std::string temp_state    = "NODATA:thermal-unreadable";
    std::string energy_state  = "NODATA:rapl-unavailable";
    std::string cpufreq_state = "NODATA:cpufreq-unavailable";
    std::string seal_state    = "NODATA:sensor-unavailable";
    std::string reason;

    /* GPU residency pressure from the same sample (optional: a host without a
     * DRM card leaves these disengaged).  `vram_pressure` is true at or above
     * kGpuVramStepDownFraction of measured VRAM.  Appended after `reason` so
     * every pre-existing member keeps its offset. */
    std::optional<uint32_t> gpu_busy_percent;
    std::optional<uint64_t> vram_used_bytes;
    std::optional<uint64_t> vram_total_bytes;
    bool                    vram_pressure = false;
    std::string             vram_state    = "NODATA:vram-unmeasured";
};

/* Pure policy: derives slope, frequency drop and J/seal from the inputs and
 * applies the 72/76 C contract. No sysfs access. */
ThermalEnergySample evaluate_thermal_energy(const ThermalEnergyInputs& in) noexcept;

/* One sample from the (injectable) sysfs tree. Keeps the previous sample for
 * slope and energy deltas; call reset_thermal_energy_state() to clear it. */
ThermalEnergySample sample_thermal_energy(std::string_view sysfs_root = "") noexcept;
void                reset_thermal_energy_state() noexcept;

bool thermal_lockout(const ThermalEnergySample& sample) noexcept;

/* How the governor admits local work for one thermal sample. The caps are the
 * actuator the governor applies: stepdown shrinks concurrency/batch before the
 * 76 C cliff, and the hard lockout withdraws local GPU work entirely. */
struct ThermalAdmission {
    uint32_t    local_concurrency_cap = 16;
    uint32_t    local_batch_cap       = 8;
    bool        local_gpu_allowed     = true;
    bool        stepdown             = false;
    bool        hard_lockout         = false;
    std::string reason;
};

ThermalAdmission thermal_admission(const ThermalEnergySample& sample) noexcept;

/* ============================================================================
 * GPU envelope - AMD Radeon RX 6600 / NAVI23 (RDNA2), any DRM/amdgpu device
 *
 * Every field is a measurement or an explicit NODATA, exactly like the CPU
 * envelope above.  Identity comes from the DRM/amdgpu sysfs tree (PCI ids,
 * driver, hwmon, VRAM/GTT); Vulkan identity comes from a dlopen'd loader, so
 * the harness keeps working on a host without libvulkan.so.1 and never grows a
 * hard link dependency on a GPU driver.  A missing sysfs attribute is marked
 * in `GpuFieldMask` and serialized as "NODATA", never as a zero.
 *
 * The reference device is the RX 6600 (NAVI23, PCI 1002:73ff, RDNA2/gfx1032,
 * 8 GiB VRAM, wave32).  The probes are generic over DRM cards; the RDNA2
 * profile lookup answers only for a matching device and returns nullptr
 * otherwise (typed absence, no invented profile).
 * ========================================================================== */

inline constexpr uint32_t kAmdPciVendorId          = 0x1002;
inline constexpr uint32_t kRx6600PciDeviceId       = 0x73ff; /* NAVI23 */
inline constexpr uint32_t kRx6600SubsystemVendorId = 0x1eae; /* XFX reference model */
inline constexpr uint32_t kRx6600SubsystemDeviceId = 0x6505;
inline constexpr uint64_t kRx6600NominalVramBytes  = 8ull * 1024ull * 1024ull * 1024ull;
inline constexpr uint32_t kRx6600ComputeUnits      = 28;
inline constexpr uint32_t kRdna2WaveSize           = 32;
inline constexpr const char* kNav23GfxTarget       = "gfx1032"; /* RDNA2 NAVI23 */
inline constexpr const char* kRx6600VulkanName     = "AMD Radeon RX 6600 (RADV NAVI23)";

/* VRAM reserve kept free for the desktop/compositor and the driver itself,
 * then the pressure ladder used by admit_gpu_work().  Fractions are of the
 * measured total VRAM: >= 92 % steps concurrency down, >= 98 % refuses new
 * VRAM requests.  These are policy constants, not measurements. */
inline constexpr uint64_t kGpuVramReserveBytes   = 512ull * 1024ull * 1024ull;
inline constexpr double   kGpuVramStepDownFraction = 0.92;
inline constexpr double   kGpuVramRefuseFraction   = 0.98;

enum class GpuField : uint8_t {
    PciId = 0,
    SubsystemId,
    Driver,
    CardNode,
    RenderNode,
    Hwmon,
    TempEdge,
    TempJunction,
    TempMem,
    GpuBusy,
    MemBusy,
    VramTotal,
    VramVisible,
    VramUsed,
    GttTotal,
    GttUsed,
    Power,
    PowerCap,
    Fan,
    Sclk,
    Mclk,
    PcieLink,
    Count
};

inline constexpr size_t kGpuFieldCount = static_cast<size_t>(GpuField::Count);

std::string_view gpu_field_name(GpuField field) noexcept;

/* One NODATA bit per GpuField.  A default mask starts fully NODATA (nothing is
 * measured until a probe reads it); mark_measured() clears the bit. */
struct GpuFieldMask {
    std::array<char, kGpuFieldCount> nodata{};

    GpuFieldMask() noexcept { mark_all_nodata(); }
    void mark_all_nodata() noexcept;
    void mark_nodata(GpuField field) noexcept;
    void mark_measured(GpuField field) noexcept;
    bool field_measured(GpuField field) const noexcept;
    bool field_nodata(GpuField field) const noexcept;
};

/* Static identity of one DRM card.  `present` is false when no card exists;
 * `state` is then `NODATA:gpu-absent` (or a more specific typed reason). */
struct GpuIdentity {
    bool        present = false;
    std::string state   = "NODATA:gpu-absent";
    std::string reason;

    std::string drm_root;    /* the root the identity was read from */
    std::string card_node;   /* "card1" */
    std::string render_node; /* "renderD128" */
    std::string pci_slot;    /* "0000:0c:00.0" */
    std::string driver;      /* "amdgpu" */
    std::string hwmon_node;  /* "hwmon5" (the sysfs directory) */
    std::string hwmon_name;  /* "amdgpu" (the chip name reported inside it) */

    uint32_t vendor_id           = 0;
    uint32_t device_id           = 0;
    uint32_t subsystem_vendor_id = 0;
    uint32_t subsystem_device_id = 0;

    uint64_t vram_total_bytes   = 0;
    uint64_t vram_visible_bytes = 0;
    uint64_t gtt_total_bytes    = 0;

    GpuFieldMask fields;

    bool is_amd() const noexcept { return vendor_id == kAmdPciVendorId; }
    bool is_rx6600() const noexcept {
        return vendor_id == kAmdPciVendorId && device_id == kRx6600PciDeviceId;
    }
};

/* Enumerates <drm_root>/card*, preferring the first AMD card and otherwise the
 * first card.  All paths are derived from `drm_root`, so tests point it at a
 * fixture tree. */
GpuIdentity read_gpu_identity(std::string_view drm_root = "/sys/class/drm") noexcept;

/* Momentary device state.  Every optional stays disengaged with a typed state
 * when the attribute is absent: an unreadable sensor is never 0 C / 0 W. */
struct GpuTelemetry {
    bool        present = false;
    std::string state   = "NODATA:gpu-absent";
    std::string card_node;

    std::optional<double>   temp_edge_c;
    std::optional<double>   temp_junction_c;
    std::optional<double>   temp_mem_c;
    std::optional<uint32_t> gpu_busy_percent;
    std::optional<uint32_t> mem_busy_percent;
    std::optional<uint64_t> vram_used_bytes;
    std::optional<uint64_t> gtt_used_bytes;
    std::optional<double>   power_watts;
    std::optional<uint64_t> power_cap_uw;
    std::optional<uint32_t> fan_rpm;
    std::optional<uint32_t> sclk_mhz;
    std::optional<uint32_t> mclk_mhz;
    std::optional<uint32_t> pcie_link_width;
    std::string             pcie_link_speed;

    GpuFieldMask fields;

    std::string temp_state  = "NODATA:thermal-unreadable";
    std::string vram_state  = "NODATA:vram-unmeasured";
    std::string power_state = "NODATA:power-unreadable";
};

GpuTelemetry read_gpu_telemetry(const GpuIdentity& identity) noexcept;
GpuTelemetry read_gpu_telemetry(std::string_view drm_root = "/sys/class/drm") noexcept;

/* Per-process DRM client attribution from /proc/<pid>/fdinfo/<fd>
 * (drm-total-vram / drm-total-gtt / drm-engine-gfx, filtered by PCI slot).
 * This is the finest attribution amdgpu exposes without a profiler: it is
 * per client, not per queue. Unreadable fdinfo files (other users) are
 * counted, never guessed. `proc_root` is injectable for fixture tests. */
inline constexpr size_t kMaxGpuProcesses = 64;

struct GpuProcessEntry {
    uint32_t    pid = 0;
    std::string comm;
    uint64_t    vram_kib      = 0;
    uint64_t    gtt_kib       = 0;
    uint64_t    gfx_engine_ns = 0;
};

struct GpuProcessAttribution {
    bool        measured       = false;
    std::string state          = "NODATA:proc-unreadable";
    std::string pci_slot;
    uint32_t    processes_read = 0;
    uint32_t    fdinfo_readable   = 0;
    uint32_t    fdinfo_unreadable = 0;
    uint64_t    total_vram_kib = 0;
    uint64_t    total_gtt_kib  = 0;
    /* Sorted by VRAM descending, capped at kMaxGpuProcesses; `truncated`
     * reports that more clients existed than the cap allows. */
    std::vector<GpuProcessEntry> processes;
    bool        truncated      = false;
};

GpuProcessAttribution read_gpu_process_attribution(
    std::string_view pci_slot = "", std::string_view proc_root = "/proc") noexcept;
std::string gpu_process_attribution_json(const GpuProcessAttribution& attribution);

/* Vulkan physical-device identity from a dlopen'd loader.  `available` means
 * at least one physical device was enumerated; `preferred_match` says the
 * requested vendor/device was among them.  Libvulkan is never a link
 * dependency: an absent loader is `NODATA:vulkan-loader-absent`. */
struct VulkanDeviceInfo {
    bool        available       = false;
    bool        preferred_match = false;
    std::string state           = "NODATA:vulkan-unavailable";
    std::string loader;         /* "libvulkan.so.1" when dlopen succeeded */
    uint32_t    instance_api_version = 0;
    uint32_t    device_count        = 0;
    uint32_t    device_index        = 0;

    uint32_t    api_version    = 0;
    uint32_t    driver_version = 0;
    uint32_t    vendor_id      = 0;
    uint32_t    device_id      = 0;
    uint32_t    device_type    = 0;
    uint32_t    driver_id      = 0;
    std::string device_name;
    std::string driver_name;
    std::string driver_info;
    std::string api_version_string;
    std::string driver_version_string;
    std::string conformance;

    uint32_t    heap_count          = 0;
    uint64_t    device_local_bytes  = 0;
    uint64_t    host_visible_bytes  = 0;

    bool is_radv() const noexcept { return driver_name == "radv"; }
    bool is_rx6600() const noexcept {
        return vendor_id == kAmdPciVendorId && device_id == kRx6600PciDeviceId;
    }
};

VulkanDeviceInfo probe_vulkan_device(
    uint32_t prefer_vendor = kAmdPciVendorId,
    uint32_t prefer_device = kRx6600PciDeviceId) noexcept;

/* Homogeneous JSON view used by the CLI and receipts.  Every unmeasured value
 * is the string "NODATA"; objects are canonical (sorted keys, no whitespace). */
std::string gpu_identity_json(const GpuIdentity& identity);
std::string gpu_telemetry_json(const GpuTelemetry& telemetry);
std::string vulkan_device_json(const VulkanDeviceInfo& device);
/* One canonical document: identity, telemetry, Vulkan and the autotuned RDNA2
 * profile (null when the device is not NAVI23). */
std::string gpu_envelope_json(const GpuIdentity& identity, const GpuTelemetry& telemetry,
                              const VulkanDeviceInfo& vulkan);

/* ------------------------------------------------------------ admission - */

struct GpuPolicy {
    uint64_t vram_reserve_bytes       = kGpuVramReserveBytes;
    double   stepdown_vram_fraction   = kGpuVramStepDownFraction;
    double   refuse_vram_fraction     = kGpuVramRefuseFraction;
    double   stepdown_temp_c          = kThermalStepDownC;
    double   lockout_temp_c           = kThermalLockoutC;
    uint32_t max_inflight             = 8;
    uint32_t quiet_start_hour         = 21;
    uint32_t quiet_end_hour           = 9;
    bool     enforce_quiet_hours      = true;
    bool     gpu_allowed_in_quiet_hours = false;
};

/* Half-open local window [start, end); start > end wraps midnight and
 * start == end disables it.  Pure, no clock read. */
bool gpu_quiet_hours(uint32_t local_hour_24, uint32_t start_hour,
                     uint32_t end_hour) noexcept;

enum class GpuAdmissionVerdict : uint8_t { Admit = 0, StepDown, Reject, NoData };
const char* gpu_admission_verdict_name(GpuAdmissionVerdict verdict) noexcept;

struct GpuAdmissionRequest {
    uint64_t requested_vram_bytes = 0; /* 0 = residency check only */
    uint32_t requested_inflight   = 1;
    /* Resolved local hour, -1 when the caller could not resolve the clock.
     * -1 never pretends to be a safe hour: quiet_hours_state stays a typed
     * NODATA and the existing fail-closed clock gate (cyber::pipeline) owns the
     * block. */
    int      local_hour_24        = -1;
};

struct GpuAdmission {
    GpuAdmissionVerdict verdict = GpuAdmissionVerdict::NoData;
    bool     gpu_allowed        = false;
    uint32_t inflight_cap       = 0;
    uint64_t vram_headroom_bytes = 0;

    bool thermal_lockout = false;
    bool thermal_stepdown = false;
    bool vram_pressure   = false;
    bool quiet_hours     = false;

    std::string state             = "NODATA:gpu-absent";
    std::string reason;
    std::string thermal_state     = "NODATA:thermal-unreadable";
    std::string vram_state        = "NODATA:vram-unmeasured";
    std::string quiet_hours_state = "NODATA:local-hour-unresolved";
};

/* Fail-closed admission:
 *   - no GPU / no measured VRAM when a VRAM request is made -> NoData;
 *   - a request above measured headroom, or >= 98 % VRAM used -> Reject;
 *   - edge temp >= 76 C -> Reject (thermal lockout);
 *   - edge temp >= 72 C, >= 92 % VRAM or a congested request -> StepDown;
 *   - quiet hours (when enforced) -> Reject outside the sleep-zone exception.
 * An unreadable temperature does not fabricate a lockout (same contract as
 * thermal_admission); an unreadable VRAM never admits a VRAM request. */
GpuAdmission admit_gpu_work(const GpuIdentity& identity, const GpuTelemetry& telemetry,
                            const GpuAdmissionRequest& request,
                            const GpuPolicy& policy = GpuPolicy{}) noexcept;

std::string gpu_admission_json(const GpuAdmission& admission);

/* -------------------------------------- RDNA2 profile / llama offload seam - */

/* The measured, device-specific defaults for an RDNA2 NAVI23 part.  These are
 * safe starting points for cyber-llama (a llama.cpp-derived runtime), not a
 * benchmark claim: they are MODEL policy until a matched measurement exists. */
struct Rdna2Profile {
    std::string name            = "navi23-rx6600";
    std::string gfx_target      = kNav23GfxTarget;
    std::string vulkan_backend  = "vulkan-radv";
    std::string vulkan_device_name = kRx6600VulkanName;
    uint32_t    pci_vendor_id   = kAmdPciVendorId;
    uint32_t    pci_device_id   = kRx6600PciDeviceId;
    uint32_t    compute_units   = kRx6600ComputeUnits;
    uint32_t    wave_size       = kRdna2WaveSize;
    uint64_t    nominal_vram_bytes = kRx6600NominalVramBytes;
    uint64_t    vram_reserve_bytes = kGpuVramReserveBytes;

    uint32_t    llama_gpu_layers = 999; /* all layers when they fit */
    uint32_t    llama_batch      = 512;
    uint32_t    llama_ubatch     = 128;
    uint32_t    llama_threads    = 8;
    bool        llama_flash_attn = true;
    std::string llama_kv_type    = "q8_0";

    std::string tune_state  = "MODEL:profile-default";
    std::string tune_reason = "no measured autotune inputs";
};

/* Null unless the identity is an AMD NAVI23 device (1002:73ff). */
const Rdna2Profile* rdna2_profile_for(const GpuIdentity& identity) noexcept;
Rdna2Profile        rdna2_safe_default() noexcept;

/* VRAM/thermal-aware autotune of the base profile.  The result is MODEL, never
 * a measured speedup: it only shrinks batch/threads when the measured VRAM
 * headroom or temperature says the default would be unsafe. */
Rdna2Profile rdna2_autotune(const Rdna2Profile& base, const GpuIdentity& identity,
                           const GpuTelemetry& telemetry) noexcept;

/* Linear layer-fit estimate for llama.cpp-style offload.  All byte counts are
 * caller inputs; `headroom` is MEASURED VRAM minus the reserve.  The plan is
 * MODEL: a layer-fit estimate, not a benchmark. */
struct GpuOffloadPlan {
    bool        admissible = false;
    std::string state      = "NODATA:vram-unmeasured";
    std::string reason;
    uint32_t    gpu_layers = 0;
    uint32_t    total_layers = 0;
    uint64_t    vram_total_bytes = 0;
    uint64_t    vram_used_bytes  = 0;
    uint64_t    reserve_bytes    = 0;
    uint64_t    headroom_bytes   = 0;
    uint64_t    model_bytes      = 0;
    uint64_t    kv_bytes         = 0;
    uint64_t    planned_bytes    = 0;
};

GpuOffloadPlan plan_llama_offload(const GpuIdentity& identity, const GpuTelemetry& telemetry,
                                 uint64_t model_bytes, uint64_t kv_bytes_per_layer,
                                 uint32_t layer_count,
                                 uint64_t reserve_bytes = kGpuVramReserveBytes) noexcept;

std::string rdna2_profile_json(const Rdna2Profile& profile);
std::string gpu_offload_plan_json(const GpuOffloadPlan& plan);

/* Ready-to-use llama.cpp / cyber-llama CLI flags for the profile, e.g.
 * "--n-gpu-layers 999 --batch-size 512 ... --flash-attn --cache-type-k q8_0".
 * Pure string assembly; no process is spawned. */
std::string rdna2_llama_flags(const Rdna2Profile& profile);
/* Environment for the Vulkan backend: the selected device and the RADV ICD.
 * One "KEY=VALUE" per line, empty when the device index is unknown. */
std::string rdna2_llama_env(const Rdna2Profile& profile, uint32_t vulkan_device_index);

} // namespace cyber::hardware
