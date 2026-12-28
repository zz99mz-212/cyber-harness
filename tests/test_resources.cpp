#include "cyber/hardware.hpp"
#include "cyber/resources.hpp"
#include "cyber/tiered_memory.hpp"

#include <unistd.h>

#include <chrono>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace cyber::resources {
/* Defined in src/core/resources.cpp: the same procfs "<key> <n> kB" -> bytes
 * parser the governor's m1/m2/m3 probes use. Declared here rather than in the
 * public header because it exists only to pin that unit boundary in tests. */
bool parse_proc_kib_line(std::string_view text, std::string_view key,
                         uint64_t& out_bytes) noexcept;
} // namespace cyber::resources

namespace {

using namespace cyber::resources;

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

constexpr uint64_t kMib = 1024ull * 1024ull;
constexpr uint64_t kGib = 1024ull * kMib;
constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();

/* Plan 22 §6.1 is the source of this component table. */
MemoryBudget plan22_budget() {
    MemoryBudget budget;
    const uint64_t targets[kMemoryClassCount] = {
        250 * kMib, 300 * kMib, 1024 * kMib, 512 * kMib,
        384 * kMib, 512 * kMib, 512 * kMib,  64 * kMib,
    };
    const uint64_t floors[kMemoryClassCount] = {
        250 * kMib, 256 * kMib, 512 * kMib, 256 * kMib,
        128 * kMib, 128 * kMib, 256 * kMib, 32 * kMib,
    };
    for (size_t i = 0; i < kMemoryClassCount; ++i) {
        budget.components[i].target_bytes = targets[i];
        budget.components[i].floor_bytes = floors[i];
    }
    return budget;
}

MemorySnapshot measured_rss(uint64_t bytes) {
    MemorySnapshot snapshot;
    snapshot.rss_bytes = bytes;
    snapshot.mark_measured(HwField::Rss);
    return snapshot;
}

/* ------------------------------------------------ mount fixtures */

struct StatFixture {
    std::string mount_point;
    MountStatvfs stat;
};

struct DeviceFixture {
    std::string device;
    DeviceProbe probe;
};

struct MountFixture {
    std::vector<StatFixture> stats;
    std::vector<DeviceFixture> devices;
    std::string unreadable; /* statvfs fails for this mount point */
};

bool fixture_stat(const char* mount_point, MountStatvfs& out, void* context) {
    auto* fixture = static_cast<MountFixture*>(context);
    if (fixture->unreadable == mount_point) return false;
    for (const StatFixture& stat : fixture->stats) {
        if (stat.mount_point == mount_point) {
            out = stat.stat;
            return true;
        }
    }
    return false;
}

bool fixture_device(const char* device, DeviceProbe& out, void* context) {
    auto* fixture = static_cast<MountFixture*>(context);
    for (const DeviceFixture& probe : fixture->devices) {
        if (probe.device == device) {
            out = probe.probe;
            return true;
        }
    }
    return false;
}

MountStatvfs stat_of(uint64_t total_bytes, uint64_t available_bytes,
                     uint64_t inodes_total = 0, uint64_t inodes_free = 0) {
    constexpr uint64_t kBlock = 4096;
    MountStatvfs stat;
    stat.block_size       = kBlock;
    stat.blocks           = total_bytes / kBlock;
    stat.blocks_free      = available_bytes / kBlock;
    stat.blocks_available = available_bytes / kBlock;
    stat.files            = inodes_total;
    stat.files_free       = inodes_free;
    return stat;
}

DeviceProbe device_probe(bool rotational, bool removable = false) {
    DeviceProbe probe;
    probe.rotational_known = true;
    probe.rotational       = rotational;
    probe.removable_known  = true;
    probe.removable        = removable;
    return probe;
}

std::string mountinfo_line(int id, const std::string& mount_point, const std::string& fs_type,
                           const std::string& source, const std::string& options) {
    return std::to_string(id) + " " + std::to_string(id - 1) + " 8:" + std::to_string(id) + " / " +
           mount_point + " " + options + " shared:" + std::to_string(id) + " - " + fs_type + " " +
           source + " " + options + "\n";
}

MountTable parse_fixture(const std::string& text, MountFixture& fixture,
                         MountSource source = MountSource::Mountinfo) {
    return parse_mount_table(text, source, fixture_stat, &fixture, fixture_device, &fixture);
}

void test_budget_validation() {
    MemoryBudget budget = plan22_budget();
    uint64_t headroom = 0;
    check(budget.component_total() == 3558 * kMib, "Plan 22 target table should sum to 3558 MiB");
    check(budget.validate(&headroom), "Plan 22 target table should validate");
    check(headroom == 538 * kMib, "Plan 22 target headroom should be 538 MiB");
    check(budget.ceiling_headroom() == 4096 * kMib + 538 * kMib,
          "ceiling headroom should be 8 GiB - 3558 MiB");

    uint64_t floor_sum = 0;
    for (const ComponentBudget& component : budget.components) floor_sum += component.floor_bytes;
    check(floor_sum == 1818 * kMib, "Plan 22 floor table should sum to 1818 MiB");
    check(budget.floor_bytes - floor_sum >= kFloorReserveBytes,
          "Plan 22 floor table must leave the floor reserve");

    MemoryBudget oversubscribed = budget;
    oversubscribed.components[0].target_bytes += 1024 * kMib;
    headroom = 123;
    check(!oversubscribed.validate(&headroom), "oversubscribed budget must not validate");
    check(headroom == 0, "oversubscribed budget reports zero headroom");

    MemoryBudget no_reserve = budget;
    no_reserve.components[0].target_bytes += (538 - 100) * kMib;
    check(!no_reserve.validate(), "budget without the admission reserve must not validate");

    MemoryBudget inverted = budget;
    inverted.floor_bytes = 5 * kGib;
    check(!inverted.validate(), "floor above target must not validate");

    MemoryBudget ceiling_inverted = budget;
    ceiling_inverted.ceiling_bytes = 3 * kGib;
    check(!ceiling_inverted.validate(), "target above ceiling must not validate");
}

void test_admission_boundaries() {
    const MemoryBudget budget; /* 2 GiB floor, 4 GiB target, 8 GiB ceiling */
    const MemorySnapshot snapshot = measured_rss(kGib);
    ReclaimStep step = ReclaimStep::RejectNewWork;

    uint64_t request = budget.floor_bytes - snapshot.rss_bytes - kTargetReserveBytes;
    check(admit_work(budget, snapshot, request, &step) == AdmissionVerdict::Admit,
          "request at the floor should admit");
    check(step == ReclaimStep::None, "admitted request has no reclaim step");

    request = budget.target_bytes - snapshot.rss_bytes - kTargetReserveBytes;
    check(admit_work(budget, snapshot, request, &step) == AdmissionVerdict::Admit,
          "request at the target boundary should admit");
    check(step == ReclaimStep::None, "target-boundary admit has no reclaim step");

    ++request;
    check(admit_work(budget, snapshot, request, &step) == AdmissionVerdict::Reclaim,
          "request one byte over target should reclaim");
    check(step == ReclaimStep::DropPageCache, "first reclaim rung should be drop-page-cache");

    request = budget.ceiling_bytes - snapshot.rss_bytes - kTargetReserveBytes;
    check(admit_work(budget, snapshot, request, &step) == AdmissionVerdict::Reclaim,
          "request at the ceiling should still reclaim, not reject");
    check(step == ReclaimStep::DropLlmKv, "ceiling pressure should reach the last reclaim rung");

    ++request;
    check(admit_work(budget, snapshot, request, &step) == AdmissionVerdict::Reject,
          "request beyond the ceiling should reject");
    check(step == ReclaimStep::RejectNewWork, "reject should report the fail-closed rung");

    /* cgroup current larger than RSS drives the decision (larger wins). */
    MemorySnapshot cgroup;
    cgroup.cgroup_present = true;
    cgroup.cgroup_current_bytes = 2 * kGib;
    cgroup.mark_measured(HwField::CgroupCurrent);
    request = budget.target_bytes - 2 * kGib - kTargetReserveBytes;
    check(admit_work(budget, cgroup, request, nullptr) == AdmissionVerdict::Admit,
          "cgroup current should be used when it is the larger source");
}

void test_unmeasured_is_nodata() {
    const MemoryBudget budget;
    MemorySnapshot empty;
    for (size_t i = 0; i < kMemoryFieldCount; ++i) {
        check(empty.nodata[i] != static_cast<HwField>(0),
              "default snapshot field should be NODATA");
    }
    ReclaimStep step = ReclaimStep::DropPageCache;
    check(admit_work(budget, empty, 0, &step) == AdmissionVerdict::NoData,
          "unmeasured snapshot must be NoData");
    check(step == ReclaimStep::None, "NoData must not name a reclaim step");

    MemoryBudget unlimited;
    unlimited.floor_bytes = 0;
    unlimited.target_bytes = kMax;
    unlimited.ceiling_bytes = kMax;
    check(admit_work(unlimited, empty, 0, nullptr) == AdmissionVerdict::NoData,
          "unmeasured snapshot is never Admit, even with an unlimited budget");

    MemorySnapshot available_only;
    available_only.available_bytes = 8 * kGib;
    available_only.mark_measured(HwField::Available);
    check(admit_work(unlimited, available_only, 0, nullptr) == AdmissionVerdict::NoData,
          "MemAvailable alone is not chargeable memory");
}

void test_memory_snapshot_live() {
    const MemorySnapshot snapshot = read_memory_snapshot();

    check(snapshot.field_measured(HwField::Rss), "/proc/self/status VmRSS should be readable");
    check(snapshot.field_measured(HwField::VmSize),
          "/proc/self/status VmSize should be readable");
    check(snapshot.field_measured(HwField::Available),
          "/proc/meminfo MemAvailable should be readable");

    if (snapshot.field_measured(HwField::Rss)) {
        check(snapshot.rss_bytes > 0, "a measured VmRSS is non-zero for a live process");
    }
    if (snapshot.field_measured(HwField::Available)) {
        check(snapshot.available_bytes > 0, "a measured MemAvailable is non-zero");
    }
    check(snapshot.cgroup_present == snapshot.field_measured(HwField::CgroupCurrent),
          "cgroup_present must track memory.current");
    check(snapshot.psi_present == snapshot.field_measured(HwField::PsiSome),
          "psi_present must track memory.pressure");
    if (snapshot.psi_present) {
        check(snapshot.psi_some_avg10 >= 0.0, "PSI avg10 is non-negative");
    }

    /* Chargeable memory is measured on this host, so admission has data. */
    ReclaimStep step = ReclaimStep::RejectNewWork;
    check(admit_work(MemoryBudget{}, snapshot, 0, &step) != AdmissionVerdict::NoData,
          "live snapshot should not be NoData");
}

void test_reclaim_ladder_monotone() {
    const MemoryBudget budget;
    const MemorySnapshot snapshot = measured_rss(kGib);

    int last_step = -1;
    int last_verdict = -1;
    int reclaim_seen = 0;
    int reject_seen = 0;
    for (uint64_t extra = 0; extra <= 7 * kGib; extra += 64 * kMib) {
        ReclaimStep step = ReclaimStep::None;
        const AdmissionVerdict verdict = admit_work(budget, snapshot, extra, &step);
        const int verdict_index = static_cast<int>(verdict);
        check(verdict_index >= last_verdict, "verdict must not improve as pressure grows");
        last_verdict = verdict_index;

        if (verdict == AdmissionVerdict::Reclaim) {
            ++reclaim_seen;
            const int step_index = static_cast<int>(step);
            check(step_index >= last_step, "reclaim ladder must be monotone");
            last_step = step_index;
        } else if (verdict == AdmissionVerdict::Reject) {
            ++reject_seen;
            check(step == ReclaimStep::RejectNewWork, "reject uses the terminal rung");
        } else {
            check(verdict == AdmissionVerdict::Admit, "unexpected NoData with measured RSS");
        }
    }
    check(reclaim_seen > 0, "ladder should have been traversed");
    check(reject_seen > 0, "ladder should terminate in rejection");
    check(last_step == static_cast<int>(ReclaimStep::DropLlmKv),
          "ladder should reach its deepest reclaim before rejecting");
}

void test_disk_snapshot_sparse() {
    const std::filesystem::path base =
        std::filesystem::path("/tmp/opencode") /
        ("cyber_resources_test_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    std::filesystem::create_directories(base / disk_class_name(DiskClass::BuildArtifacts), ec);
    check(!ec, "could not create the temporary class directory");

    const std::filesystem::path sparse = base / "build" / "sparse.bin";
    {
        std::ofstream file(sparse, std::ios::binary);
        file.put('\0');
    }
    std::filesystem::resize_file(sparse, kGib, ec);
    check(!ec, "could not truncate the sparse file to 1 GiB");

    const std::filesystem::path dense = base / "build" / "dense.bin";
    {
        std::ofstream file(dense, std::ios::binary);
        const std::string block(1024 * 1024, 'x');
        for (int i = 0; i < 2; ++i) file.write(block.data(), static_cast<std::streamsize>(block.size()));
        check(file.good(), "could not write the dense file");
    }

    DiskBudget budget{};
    for (size_t i = 0; i < kDiskClassCount; ++i) budget.per_class_quota[i] = kGib * 1024;
    budget.free_watermark_bytes = 0;

    const DiskSnapshot snapshot = read_disk_snapshot(base, budget);
    check(snapshot.valid, "disk snapshot of an existing root should be valid");
    check(snapshot.total_bytes > 0, "statvfs should report total bytes");
    check(snapshot.free_bytes <= snapshot.total_bytes, "statvfs free must not exceed total");

    const size_t build = static_cast<size_t>(DiskClass::BuildArtifacts);
    check(snapshot.classes[build].quota == budget.per_class_quota[build],
          "snapshot should carry the configured quota");
    /* 1 GiB apparent + 2 MiB dense, but the sparse file is barely allocated. */
    check(snapshot.classes[build].bytes < 64 * kMib,
          "sparse file was charged by apparent size, not st_blocks");
    check(snapshot.classes[build].bytes >= 1 * kMib,
          "dense allocation should still be counted");

    const DiskSnapshot again = read_disk_snapshot(base, budget);
    check(again.valid && again.classes[build].bytes == snapshot.classes[build].bytes,
          "disk accounting should be deterministic");

    const DiskSnapshot missing = read_disk_snapshot(base / "does-not-exist", budget);
    check(!missing.valid, "statvfs failure must yield an invalid snapshot");

    std::filesystem::remove_all(base, ec);
}

void test_disk_budget() {
    DiskSnapshot snapshot;
    snapshot.valid = true;
    snapshot.total_bytes = 100;
    snapshot.free_bytes = 30;

    DiskBudget budget{};
    budget.free_watermark_bytes = 20;
    for (size_t i = 0; i < kDiskClassCount; ++i) budget.per_class_quota[i] = 1000;

    check(disk_within_budget(snapshot, budget, 5), "free minus additional is above watermark");
    check(!disk_within_budget(snapshot, budget, 11), "watermark must reject the write");
    check(!disk_within_budget(snapshot, budget, 31), "additional larger than free must reject");

    DiskSnapshot over_quota = snapshot;
    over_quota.classes[0].bytes = 1001;
    check(!disk_within_budget(over_quota, budget, 0), "per-class quota must reject");

    DiskSnapshot invalid = snapshot;
    invalid.valid = false;
    check(!disk_within_budget(invalid, budget, 0), "invalid snapshot must reject");

    DiskSnapshot tiny_free = snapshot;
    tiny_free.free_bytes = 5;
    DiskBudget no_watermark{};
    check(!disk_within_budget(tiny_free, no_watermark, kMax),
          "additional above free must reject without wraparound");
}

void test_overflow_safety() {
    const MemoryBudget budget;
    ReclaimStep step = ReclaimStep::None;
    check(admit_work(budget, measured_rss(kMax - 1), kMax, &step) == AdmissionVerdict::Reject,
          "UINT64_MAX-ish request must reject, not wrap into Admit");
    check(step == ReclaimStep::RejectNewWork, "overflow path reports the terminal rung");

    MemoryBudget huge;
    huge.components[0].target_bytes = kMax;
    huge.components[1].target_bytes = kMax;
    check(huge.component_total() == kMax, "component sum must saturate");
    uint64_t headroom = 7;
    check(!huge.validate(&headroom), "saturated component sum must not validate");
    check(headroom == 0, "saturated budget reports zero headroom");

    DiskSnapshot snapshot;
    snapshot.valid = true;
    snapshot.free_bytes = 5;
    DiskBudget disk_budget{};
    check(!disk_within_budget(snapshot, disk_budget, kMax),
          "disk check must not wrap on UINT64_MAX additional bytes");
}

void test_determinism() {
    const MemoryBudget budget = plan22_budget();
    check(budget.component_total() == budget.component_total(), "component total is stable");
    check(budget.validate() == budget.validate(), "validation is stable");

    const MemorySnapshot snapshot = measured_rss(kGib);
    for (uint64_t request = 0; request < 6 * kGib; request += 256 * kMib) {
        ReclaimStep first = ReclaimStep::None;
        ReclaimStep second = ReclaimStep::None;
        const AdmissionVerdict a = admit_work(budget, snapshot, request, &first);
        const AdmissionVerdict b = admit_work(budget, snapshot, request, &second);
        check(a == b && first == second, "admission decision must be deterministic");
    }

    DiskSnapshot disk;
    disk.valid = true;
    disk.free_bytes = 100;
    DiskBudget disk_budget{};
    disk_budget.free_watermark_bytes = 10;
    check(disk_within_budget(disk, disk_budget, 1) == disk_within_budget(disk, disk_budget, 1),
          "disk decision must be deterministic");
}

/* ------------------------------------------------ pressure-aware tests */

PressureSample memory_pressure(double avg10) {
    PressureSample sample;
    sample.resources[static_cast<size_t>(PressureResource::Memory)] =
        PsiStat{avg10, avg10, avg10, true};
    return sample;
}

PressureSample resource_pressure(PressureResource resource, double avg10) {
    PressureSample sample;
    sample.resources[static_cast<size_t>(resource)] = PsiStat{avg10, avg10, avg10, true};
    return sample;
}

MemorySnapshot with_sources(uint64_t rss, uint64_t available, uint64_t cgroup_current,
                            uint64_t cgroup_max) {
    MemorySnapshot snapshot;
    snapshot.rss_bytes = rss;
    snapshot.mark_measured(HwField::Rss);
    snapshot.available_bytes = available;
    snapshot.mark_measured(HwField::Available);
    snapshot.cgroup_present = true;
    snapshot.cgroup_current_bytes = cgroup_current;
    snapshot.mark_measured(HwField::CgroupCurrent);
    snapshot.cgroup_max_bytes = cgroup_max;
    snapshot.mark_measured(HwField::CgroupMax);
    return snapshot;
}

void test_pressure_classification() {
    check(classify_pressure(PressureSample{}) == PressureClass::NoData,
          "an unmeasured sample is NoData, never Normal");
    check(classify_pressure(memory_pressure(0.0)) == PressureClass::Normal,
          "0 % memory stall is Normal");
    check(classify_pressure(memory_pressure(9.99)) == PressureClass::Normal,
          "just below the memory elevated threshold is Normal");
    check(classify_pressure(memory_pressure(10.0)) == PressureClass::Elevated,
          "10 % memory stall is Elevated");
    check(classify_pressure(memory_pressure(39.9)) == PressureClass::Elevated,
          "just below the memory critical threshold is Elevated");
    check(classify_pressure(memory_pressure(40.0)) == PressureClass::Critical,
          "40 % memory stall is Critical");

    check(classify_pressure(resource_pressure(PressureResource::Cpu, 25.0)) ==
              PressureClass::Elevated,
          "cpu uses its own elevated threshold");
    check(classify_pressure(resource_pressure(PressureResource::Io, 60.0)) ==
              PressureClass::Critical,
          "io uses its own critical threshold");

    PressureSample mixed = memory_pressure(5.0);
    mixed.resources[static_cast<size_t>(PressureResource::Io)] =
        PsiStat{30.0, 30.0, 30.0, true};
    check(classify_pressure(mixed) == PressureClass::Elevated,
          "the worst measured resource class wins");

    /* Sliding window: one instant cannot escalate the sustained class. */
    PressureWindow window;
    check(window.sustained_class() == PressureClass::NoData, "an empty window is NoData");
    window.push(memory_pressure(0.0));
    window.push(memory_pressure(0.0));
    window.push(memory_pressure(0.0));
    window.push(memory_pressure(90.0));
    check(window.latest_class() == PressureClass::Critical, "the latest sample is Critical");
    check(window.sustained_class() == PressureClass::Normal,
          "one Critical spike in four is not sustained");

    window.clear();
    for (int i = 0; i < 4; ++i) window.push(memory_pressure(0.0));
    for (int i = 0; i < 4; ++i) window.push(memory_pressure(90.0));
    check(window.sustained_class() == PressureClass::Critical,
          "half the window at Critical is sustained Critical");

    PressureWindow nodata_window;
    for (int i = 0; i < 4; ++i) nodata_window.push(PressureSample{});
    check(nodata_window.sustained_class() == PressureClass::NoData,
          "an unmeasured window is NoData");

    PressureWindow bounded;
    for (int i = 0; i < 100; ++i) bounded.push(memory_pressure(0.0));
    check(bounded.count == kPressureWindowCapacity, "the window is bounded and slides");
}

void test_envelope_selection() {
    const MemoryBudget budget; /* 4 GiB target, 8 GiB ceiling */

    const MemoryEnvelope cgroup_bound =
        effective_envelope(budget, with_sources(kGib, 5 * kGib, kGib, 3 * kGib));
    check(cgroup_bound.ceiling_bytes == 3 * kGib, "an enforced cgroup max caps the envelope");
    check(cgroup_bound.cgroup_constrained, "cgroup constraint is reported");
    check(cgroup_bound.admit_threshold_bytes == 3 * kGib,
          "the admit threshold is clamped to a 3 GiB ceiling");

    const MemoryEnvelope available_bound =
        effective_envelope(budget, with_sources(kGib, 1 * kGib, kGib, 64 * kGib));
    check(available_bound.ceiling_bytes == 1 * kGib - kTargetReserveBytes,
          "MemAvailable minus the reserve caps the envelope");
    check(available_bound.available_constrained, "available constraint is reported");
    check(!available_bound.cgroup_constrained, "a 64 GiB cgroup does not constrain");
    check(available_bound.admit_threshold_bytes == available_bound.ceiling_bytes,
          "the admit threshold never exceeds the ceiling");

    MemorySnapshot no_sources;
    no_sources.rss_bytes = kGib;
    no_sources.mark_measured(HwField::Rss);
    const MemoryEnvelope configured_only = effective_envelope(budget, no_sources);
    check(configured_only.ceiling_bytes == budget.ceiling_bytes,
          "with no cgroup or MemAvailable the configured ceiling stands");
    check(configured_only.nodata_count == 2,
          "missing cgroup max and MemAvailable are both NODATA");
}

void test_thermal_policy() {
    check(recommended_workers(8, ThermalClass::Normal) == 8, "Normal keeps every worker");
    check(recommended_workers(8, ThermalClass::Warm) == 6, "Warm uses 3/4 of the workers");
    check(recommended_workers(8, ThermalClass::Hot) == 4, "Hot uses half the workers");
    check(recommended_workers(8, ThermalClass::Critical) == 1, "Critical uses one worker");
    check(recommended_workers(1, ThermalClass::Hot) == 1, "degradation never reaches zero");
    check(recommended_workers(0, ThermalClass::Critical) == 0, "zero base stays zero");
    check(recommended_workers(8, ThermalClass::NoData) == 8,
          "unmeasured thermal keeps the base but is reported as NoData");

    const ThermalSnapshot live = read_thermal_snapshot();
    check(live.measured == (live.zone_count > 0),
          "thermal is measured exactly when a zone was read");
    if (!live.measured) {
        check(live.thermal_class == ThermalClass::NoData,
              "absent thermal zones are NoData, never Normal");
    } else {
        check(live.max_celsius >= 0.0, "a measured temperature is non-negative");
        const ThermalClass expected = live.max_celsius >= 95.0 ? ThermalClass::Critical
                                    : live.max_celsius >= 85.0 ? ThermalClass::Hot
                                    : live.max_celsius >= 70.0 ? ThermalClass::Warm
                                                              : ThermalClass::Normal;
        check(live.thermal_class == expected, "thermal class follows the documented thresholds");
    }
}

void test_decision_ladder() {
    const MemoryBudget budget;
    const MemorySnapshot snapshot = with_sources(kGib, 32 * kGib, 0, 32 * kGib);
    const PressureWindow window; /* NoData pressure */
    const ThermalSnapshot thermal;

    const ResourceDecision idle =
        decide_resources(budget, snapshot, window, thermal, 0, nullptr, nullptr);
    check(idle.verdict == AdmissionVerdict::Admit, "a small request admits");
    check(idle.step == ReclaimStep::None, "admission names no rung");
    check(idle.projected_bytes == kGib + kTargetReserveBytes,
          "projection is chargeable + request + reserve");
    check(idle.ceiling_bytes == budget.ceiling_bytes, "the configured ceiling applies");

    const ResourceDecision pressured =
        decide_resources(budget, snapshot, window, thermal, 3 * kGib, nullptr, nullptr);
    check(pressured.verdict == AdmissionVerdict::Reclaim,
          "a request over target but under ceiling reclaims");
    check(pressured.modeled_reclaim_bytes > 0, "a reclaim decision carries a MODEL estimate");

    const ResourceDecision too_big =
        decide_resources(budget, snapshot, window, thermal, 8 * kGib, nullptr, nullptr);
    check(too_big.verdict == AdmissionVerdict::Reject, "a request over the ceiling is rejected");
    check(too_big.step == ReclaimStep::RejectNewWork, "rejection uses the terminal rung");

    /* Monotone and terminating across the whole range. */
    int last_verdict = -1;
    int last_step = -1;
    int reclaims = 0;
    int rejects = 0;
    for (uint64_t request = 0; request <= 10 * kGib; request += 64 * kMib) {
        const ResourceDecision decision =
            decide_resources(budget, snapshot, window, thermal, request, nullptr, nullptr);
        const int verdict = static_cast<int>(decision.verdict);
        check(verdict >= last_verdict, "verdict never improves as the request grows");
        last_verdict = verdict;
        if (decision.verdict == AdmissionVerdict::Reclaim) {
            ++reclaims;
            check(static_cast<int>(decision.step) >= last_step,
                  "the reclaim ladder is monotone in the request");
            last_step = static_cast<int>(decision.step);
        } else if (decision.verdict == AdmissionVerdict::Reject) {
            ++rejects;
        } else {
            check(decision.verdict == AdmissionVerdict::Admit, "only Admit/Reclaim/Reject here");
        }
    }
    check(reclaims > 0, "the ladder was traversed");
    check(rejects > 0, "the ladder terminates in rejection");

    /* A probe that never frees anything still terminates after bounded rungs. */
    struct ProbeState {
        int calls = 0;
    };
    ProbeState state;
    const auto zero_probe = [](ReclaimStep, const MemorySnapshot&, void* context) {
        auto* probe_state = static_cast<ProbeState*>(context);
        ++probe_state->calls;
        return ReclaimOutcome{0, true};
    };
    const ResourceDecision exhausted = decide_resources(
        budget, snapshot, window, thermal, 7 * kGib, zero_probe, &state);
    check(exhausted.verdict == AdmissionVerdict::Reject,
          "a zero-reclaim probe exhausts the ladder and rejects");
    check(state.calls <= static_cast<int>(5), "the probe is called at most once per rung");

    /* Sustained pressure changes the verdict. */
    PressureWindow elevated;
    for (int i = 0; i < 4; ++i) elevated.push(memory_pressure(15.0));
    const ResourceDecision under_pressure =
        decide_resources(budget, snapshot, elevated, thermal, 0, nullptr, nullptr);
    check(under_pressure.verdict == AdmissionVerdict::Reclaim,
          "Elevated pressure never admits");
    check(under_pressure.step == ReclaimStep::DropPageCache,
          "Elevated pressure forces at least the first rung");

    PressureWindow critical;
    for (int i = 0; i < 4; ++i) critical.push(memory_pressure(50.0));
    const ResourceDecision starved =
        decide_resources(budget, snapshot, critical, thermal, 0, nullptr, nullptr);
    check(starved.verdict == AdmissionVerdict::Reject, "Critical pressure fails closed");
    check(starved.pressure_class == PressureClass::Critical, "the pressure class is reported");
}

void test_decision_nodata() {
    const MemoryBudget budget;
    const MemorySnapshot empty;
    const PressureWindow window;
    const ThermalSnapshot thermal;
    const ResourceDecision decision =
        decide_resources(budget, empty, window, thermal, kGib, nullptr, nullptr);
    check(decision.verdict == AdmissionVerdict::NoData,
          "an unmeasured snapshot is NoData, never Admit");
    bool saw_chargeable = false;
    for (size_t i = 0; i < decision.nodata_count; ++i) {
        if (decision.nodata[i] == "chargeable-memory") saw_chargeable = true;
    }
    check(saw_chargeable, "the missing chargeable memory is named in nodata");

    /* Critical pressure cannot manufacture a verdict from no measurement. */
    PressureWindow critical;
    for (int i = 0; i < 4; ++i) critical.push(memory_pressure(50.0));
    const ResourceDecision still_nodata =
        decide_resources(budget, empty, critical, thermal, 0, nullptr, nullptr);
    check(still_nodata.verdict == AdmissionVerdict::NoData,
          "typed absence is preserved under pressure");
}

void test_admit_work_pressure() {
    const MemoryBudget budget;
    const MemorySnapshot snapshot = measured_rss(kGib);
    const uint64_t request = budget.floor_bytes - snapshot.rss_bytes - kTargetReserveBytes;

    ReclaimStep step = ReclaimStep::RejectNewWork;
    check(admit_work(budget, snapshot, request, &step, PressureClass::Normal) ==
              AdmissionVerdict::Admit,
          "Normal pressure keeps the stateless verdict");
    check(step == ReclaimStep::None, "Normal admission has no rung");

    step = ReclaimStep::None;
    check(admit_work(budget, snapshot, request, &step, PressureClass::Elevated) ==
              AdmissionVerdict::Reclaim,
          "Elevated pressure downgrades an Admit to Reclaim");
    check(step == ReclaimStep::DropPageCache, "Elevated pressure forces the first rung");

    step = ReclaimStep::None;
    check(admit_work(budget, snapshot, request, &step, PressureClass::Critical) ==
              AdmissionVerdict::Reject,
          "Critical pressure rejects");
    check(step == ReclaimStep::RejectNewWork, "Critical pressure reports the terminal rung");

    MemorySnapshot empty;
    step = ReclaimStep::DropPageCache;
    check(admit_work(budget, empty, 0, &step, PressureClass::Critical) ==
              AdmissionVerdict::NoData,
          "Critical pressure does not fabricate a measurement");
    check(step == ReclaimStep::None, "NoData names no rung");
}

void test_decision_overflow() {
    const MemoryBudget budget;
    const MemorySnapshot snapshot = measured_rss(kMax - 1);
    const PressureWindow window;
    const ThermalSnapshot thermal;
    const ResourceDecision decision =
        decide_resources(budget, snapshot, window, thermal, kMax, nullptr, nullptr);
    check(decision.verdict == AdmissionVerdict::Reject, "overflowing projection rejects");
    check(decision.projected_bytes == kMax, "the projection saturates at UINT64_MAX");

    const ResourceDecision bounded =
        decide_resources(budget, snapshot, window, thermal, kMax - kGib, nullptr, nullptr);
    check(bounded.verdict == AdmissionVerdict::Reject,
          "a near-max request never wraps into Admit");
}

void test_pressure_sample_live() {
    const PressureSample sample = read_pressure_sample();
    if (sample.any_measured()) {
        const PressureClass klass = classify_pressure(sample);
        check(klass != PressureClass::NoData, "a measured sample classifies");
        for (const PsiStat& stat : sample.resources) {
            if (!stat.measured) continue;
            check(stat.avg10 >= 0.0 && stat.avg60 >= 0.0 && stat.avg300 >= 0.0,
                  "PSI averages are non-negative");
        }
    }
    PressureWindow window;
    window.push(sample);
    check(window.sustained_class() == window.latest_class(),
          "a one-sample window has sustained == latest");
}

void test_decision_determinism() {
    const MemoryBudget budget;
    const MemorySnapshot snapshot = with_sources(kGib, 32 * kGib, 0, 32 * kGib);
    PressureWindow window;
    for (int i = 0; i < 4; ++i) window.push(memory_pressure(15.0));
    const ThermalSnapshot thermal;
    for (uint64_t request = 0; request < 8 * kGib; request += 512 * kMib) {
        const ResourceDecision a =
            decide_resources(budget, snapshot, window, thermal, request, nullptr, nullptr);
        const ResourceDecision b =
            decide_resources(budget, snapshot, window, thermal, request, nullptr, nullptr);
        check(a.verdict == b.verdict && a.step == b.step &&
                  a.projected_bytes == b.projected_bytes &&
                  a.modeled_reclaim_bytes == b.modeled_reclaim_bytes,
              "the decision is deterministic");
    }
}

/* ------------------------------------------------ system mount tests */

void test_mount_classification() {
    MountFixture fixture;
    fixture.stats.push_back({"/", stat_of(100 * kGib, 50 * kGib)});
    fixture.stats.push_back({"/data", stat_of(100 * kGib, 5 * kGib)});
    fixture.stats.push_back({"/media/usb", stat_of(100 * kGib, 50 * kGib)});
    fixture.stats.push_back({"/ssd", stat_of(100 * kGib, 50 * kGib)});
    fixture.stats.push_back({"/run", stat_of(1 * kGib, 512 * kMib)});
    fixture.devices.push_back({"sda", device_probe(true)});
    fixture.devices.push_back({"nvme0n1", device_probe(false)});
    fixture.devices.push_back({"sdb", device_probe(true, true)});
    fixture.devices.push_back({"sdc", device_probe(false)});

    std::string text;
    text += mountinfo_line(1, "/", "ext4", "/dev/sda1", "rw,relatime");
    text += mountinfo_line(2, "/data", "xfs", "/dev/nvme0n1p2", "rw,relatime");
    text += mountinfo_line(3, "/media/usb", "vfat", "/dev/sdb1", "ro,relatime");
    text += mountinfo_line(4, "/ssd", "ext4", "/dev/sdc1", "rw,relatime");
    text += mountinfo_line(5, "/run", "tmpfs", "tmpfs", "rw,nosuid");
    text += mountinfo_line(6, "/proc", "proc", "proc", "rw,nosuid");

    const MountTable table = parse_fixture(text, fixture);
    check(table.count == 5, "five real mounts are kept");
    check(table.skipped_pseudo == 1, "proc is skipped as a pseudo filesystem");
    check(!table.truncated, "a small table is not truncated");
    check(table.measured_count() == 5, "every fixture mount was measured");

    const MountEntry* root = table.find("/");
    check(root != nullptr && root->device_class == DeviceClass::Hdd,
          "a rotational disk classifies as HDD");
    check(root != nullptr && root->state == MountState::Ok, "a roomy mount is Ok");

    const MountEntry* data = table.find("/data");
    check(data != nullptr && data->device_class == DeviceClass::Nvme,
          "an nvme block device classifies as NVMe");
    check(data != nullptr && data->state == MountState::LowSpace,
          "5 % free is low-space");

    const MountEntry* usb = table.find("/media/usb");
    check(usb != nullptr && usb->device_class == DeviceClass::Removable,
          "a removable disk classifies as removable");
    check(usb != nullptr && usb->read_only && usb->state == MountState::ReadOnly,
          "a ro mount is read-only");
    check(usb != nullptr && std::string_view(usb->smart_health) == "NODATA:unprivileged",
          "SMART health is NODATA:unprivileged without root");

    const MountEntry* ssd = table.find("/ssd");
    check(ssd != nullptr && ssd->device_class == DeviceClass::Ssd,
          "a non-rotational disk classifies as SSD");

    const MountEntry* run = table.find("/run");
    check(run != nullptr && run->memory_backed, "tmpfs is kept but marked memory-backed");
    check(run != nullptr && run->device_class == DeviceClass::NoData,
          "tmpfs has no block device: device class is NoData, never guessed");

    check(table.worst_state() == MountState::ReadOnly,
          "the worst measured state is read-only");
    const size_t hdd = static_cast<size_t>(DeviceClass::Hdd);
    check(table.class_total_bytes[hdd] == 100 * kGib, "HDD total is summarized");
    check(table.class_free_bytes[hdd] == 50 * kGib, "HDD free is summarized");
    check(table.total_bytes == 401 * kGib, "system total sums measured mounts");
}

void test_mount_states() {
    MountFixture fixture;
    fixture.stats.push_back({"/critical", stat_of(100 * kGib, 1 * kGib)});
    fixture.stats.push_back({"/inode", stat_of(100 * kGib, 50 * kGib, 1000, 10)});
    fixture.stats.push_back({"/full-inodes", stat_of(100 * kGib, 50 * kGib, 1000, 500)});

    std::string text;
    text += mountinfo_line(1, "/critical", "ext4", "/dev/sda1", "rw");
    text += mountinfo_line(2, "/inode", "ext4", "/dev/sda2", "rw");
    text += mountinfo_line(3, "/full-inodes", "ext4", "/dev/sda3", "rw");
    const MountTable table = parse_fixture(text, fixture);

    const MountEntry* critical = table.find("/critical");
    check(critical != nullptr && critical->critical(), "1 % free is critical");
    check(critical != nullptr && critical->low_space(), "critical is also low-space");
    check(critical != nullptr && std::string_view(mount_state_name(critical->state)) == "critical",
          "critical state names itself");

    const MountEntry* inode = table.find("/inode");
    check(inode != nullptr && inode->inode_low(), "1 % free inodes is inode-low");
    check(inode != nullptr && inode->state == MountState::InodeLow, "inode-low state");
    check(inode != nullptr && !inode->low_space(), "inode-low is not low-space");

    const MountEntry* healthy = table.find("/full-inodes");
    check(healthy != nullptr && healthy->state == MountState::Ok, "50 % inodes is Ok");

    MountEntry defaults;
    check(defaults.state == MountState::NoData, "a default mount entry is NoData, never Ok");
    check(std::string_view(device_class_name(DeviceClass::NoData)) == "nodata",
          "NoData device class names itself");

    MountFixture ro_fixture;
    ro_fixture.stats.push_back({"/snap", stat_of(1 * kGib, 0)});
    const MountTable ro = parse_fixture(
        mountinfo_line(1, "/snap", "squashfs", "/dev/loop0", "ro"), ro_fixture);
    const MountEntry* snap = ro.find("/snap");
    check(snap != nullptr && snap->state == MountState::ReadOnly,
          "read-only dominates a full mount: no write can land there");
}

void test_mount_nodata() {
    MountFixture fixture;
    fixture.stats.push_back({"/ok", stat_of(10 * kGib, 5 * kGib)});
    fixture.unreadable = "/unreadable";

    std::string text;
    text += mountinfo_line(1, "/ok", "ext4", "/dev/sda1", "rw");
    text += mountinfo_line(2, "/unreadable", "ext4", "/dev/sdb1", "rw");
    const MountTable table = parse_fixture(text, fixture);

    check(table.count == 2, "an unreadable mount is kept, not silently dropped");
    check(table.nodata_count == 1, "exactly one mount is NODATA");
    const MountEntry* bad = table.find("/unreadable");
    check(bad != nullptr && bad->nodata && !bad->measured, "the unreadable mount is marked NODATA");
    check(bad != nullptr && bad->state == MountState::NoData, "unreadable mount state is NoData");
    check(bad != nullptr && std::string_view(bad->nodata_reason) == "statvfs-failed",
          "the NODATA reason is explicit");
    check(bad != nullptr && bad->device_class == DeviceClass::NoData,
          "an unprobed device is NoData");

    MountFixture empty_fixture;
    const MountTable empty = parse_fixture("", empty_fixture);
    check(empty.count == 0 && empty.worst_state() == MountState::NoData,
          "an empty table is NoData, never Ok");

    const MountTable pseudo = parse_fixture(
        mountinfo_line(1, "/proc", "proc", "proc", "rw"), empty_fixture);
    check(pseudo.count == 0 && pseudo.skipped_pseudo == 1,
          "a pseudo-only table keeps nothing but counts the skip");
}

void test_mount_overflow() {
    MountFixture fixture;
    MountStatvfs huge;
    huge.block_size       = 2;
    huge.blocks           = kMax;
    huge.blocks_free      = kMax;
    huge.blocks_available = kMax;
    fixture.stats.push_back({"/huge", huge});

    const MountTable table = parse_fixture(
        mountinfo_line(1, "/huge", "ext4", "/dev/sda1", "rw"), fixture);
    const MountEntry* entry = table.find("/huge");
    check(entry != nullptr && entry->total_bytes == kMax,
          "blocks * block_size saturates instead of wrapping");
    check(entry != nullptr && entry->state != MountState::Critical,
          "a saturated but fully free mount is not critical");
    check(table.total_bytes == kMax, "the summary saturates too");

    MountStatvfs tiny;
    tiny.block_size       = 1;
    tiny.blocks           = 100;
    tiny.blocks_available = 0;
    MountFixture tiny_fixture;
    tiny_fixture.stats.push_back({"/tiny", tiny});
    const MountTable tiny_table = parse_fixture(
        mountinfo_line(1, "/tiny", "ext4", "/dev/sda1", "rw"), tiny_fixture);
    const MountEntry* tiny_entry = tiny_table.find("/tiny");
    check(tiny_entry != nullptr && tiny_entry->state == MountState::Critical,
          "zero free bytes is critical without dividing by zero");
}

void test_mount_decision() {
    const MemoryBudget budget;
    const MemorySnapshot snapshot = with_sources(kGib, 32 * kGib, 0, 32 * kGib);
    const PressureWindow window;
    const ThermalSnapshot thermal;

    MountFixture fixture;
    fixture.stats.push_back({"/", stat_of(100 * kGib, 50 * kGib)});
    fixture.stats.push_back({"/data", stat_of(100 * kGib, 1 * kGib)});
    fixture.stats.push_back({"/readonly", stat_of(100 * kGib, 50 * kGib)});
    fixture.stats.push_back({"/low", stat_of(100 * kGib, 5 * kGib)});

    std::string text;
    text += mountinfo_line(1, "/", "ext4", "/dev/sda1", "rw");
    text += mountinfo_line(2, "/data", "xfs", "/dev/nvme0n1p2", "rw");
    text += mountinfo_line(3, "/readonly", "ext4", "/dev/sdb1", "ro");
    text += mountinfo_line(4, "/low", "ext4", "/dev/sdc1", "rw");
    const MountTable table = parse_fixture(text, fixture);

    const ResourceDecision none =
        decide_resources(budget, snapshot, window, thermal, 0, nullptr, nullptr);
    check(none.verdict == AdmissionVerdict::Admit, "no mount table keeps the memory verdict");
    check(none.mount_point == nullptr, "no mount table names no mount");

    /* The worst mount is /data (critical): the decision must reclaim. */
    const ResourceDecision critical =
        decide_resources(budget, snapshot, window, thermal, 0, nullptr, nullptr, &table);
    check(critical.verdict == AdmissionVerdict::Reclaim, "a critical mount forces Reclaim");
    check(critical.step == ReclaimStep::FlushAndCheckpointWal,
          "a critical mount selects the disk reclaim rung");
    check(critical.mount_state == MountState::Critical, "the mount state is reported");
    check(critical.mount_point != nullptr && std::string_view(critical.mount_point) == "/data",
          "the critical mount is named");

    /* A policy can pin the write class to a specific mount. */
    MountPolicy policy;
    policy.class_mount[static_cast<size_t>(DiskClass::BuildArtifacts)] = "/readonly";
    const ResourceDecision read_only = decide_resources(budget, snapshot, window, thermal, 0,
                                                        nullptr, nullptr, &table, &policy,
                                                        DiskClass::BuildArtifacts);
    check(read_only.verdict == AdmissionVerdict::Reject,
          "a read-only target mount rejects");
    check(read_only.step == ReclaimStep::RejectNewWork, "read-only uses the terminal rung");
    check(read_only.mount_point != nullptr &&
              std::string_view(read_only.mount_point) == "/readonly",
          "the read-only mount is named");

    MountFixture low_fixture;
    low_fixture.stats.push_back({"/low", stat_of(100 * kGib, 5 * kGib)});
    const MountTable low = parse_fixture(
        mountinfo_line(1, "/low", "ext4", "/dev/sda1", "rw"), low_fixture);
    const ResourceDecision low_space =
        decide_resources(budget, snapshot, window, thermal, 0, nullptr, nullptr, &low);
    check(low_space.verdict == AdmissionVerdict::Reclaim, "low-space forces Reclaim");
    check(low_space.step == ReclaimStep::FlushAndCheckpointWal,
          "low-space selects the disk reclaim rung");

    /* No measured mount: never Assume an Admit. */
    MountFixture unreadable_fixture;
    unreadable_fixture.unreadable = "/gone";
    const MountTable unreadable = parse_fixture(
        mountinfo_line(1, "/gone", "ext4", "/dev/sda1", "rw"), unreadable_fixture);
    const ResourceDecision unknown =
        decide_resources(budget, snapshot, window, thermal, 0, nullptr, nullptr, &unreadable);
    check(unknown.verdict == AdmissionVerdict::NoData,
          "an entirely unmeasured mount table downgrades Admit to NoData");
    bool saw_mounts_unmeasured = false;
    for (size_t i = 0; i < unknown.nodata_count; ++i) {
        if (unknown.nodata[i] == "mounts-unmeasured") saw_mounts_unmeasured = true;
    }
    check(saw_mounts_unmeasured, "the unmeasured mounts are named");

    MountPolicy missing_policy;
    missing_policy.class_mount[static_cast<size_t>(DiskClass::BuildArtifacts)] = "/does-not-exist";
    const ResourceDecision missing = decide_resources(budget, snapshot, window, thermal, 0,
                                                      nullptr, nullptr, &table, &missing_policy,
                                                      DiskClass::BuildArtifacts);
    check(missing.verdict == AdmissionVerdict::NoData,
          "a missing target mount is NoData, never Assume");
    bool saw_not_found = false;
    for (size_t i = 0; i < missing.nodata_count; ++i) {
        if (missing.nodata[i] == "mount-not-found") saw_not_found = true;
    }
    check(saw_not_found, "the missing mount is named");
}

void test_mount_determinism() {
    MountFixture fixture;
    fixture.stats.push_back({"/", stat_of(100 * kGib, 50 * kGib)});
    fixture.devices.push_back({"sda", device_probe(true)});
    const std::string text = mountinfo_line(1, "/", "ext4", "/dev/sda1", "rw");

    const MountTable first  = parse_fixture(text, fixture);
    const MountTable second = parse_fixture(text, fixture);
    check(first.count == second.count, "mount parsing is deterministic");
    check(first.find("/") != nullptr && second.find("/") != nullptr &&
              first.find("/")->state == second.find("/")->state &&
              first.find("/")->device_class == second.find("/")->device_class,
          "mount state and class are deterministic");

    const MemoryBudget budget;
    const MemorySnapshot snapshot = with_sources(kGib, 32 * kGib, 0, 32 * kGib);
    const PressureWindow window;
    const ThermalSnapshot thermal;
    const ResourceDecision a =
        decide_resources(budget, snapshot, window, thermal, 0, nullptr, nullptr, &first);
    const ResourceDecision b =
        decide_resources(budget, snapshot, window, thermal, 0, nullptr, nullptr, &second);
    check(a.verdict == b.verdict && a.step == b.step && a.mount_state == b.mount_state,
          "the mount-aware decision is deterministic");
}

/* ---------------------------------------------- bounded measurement */

int run_measurement() {
    constexpr auto kSamplePeriod = std::chrono::milliseconds(500);
    constexpr auto kWindow = std::chrono::seconds(10);
    const auto start = std::chrono::steady_clock::now();
    PressureWindow window;
    size_t samples = 0;
    while (std::chrono::steady_clock::now() - start < kWindow) {
        window.push(read_pressure_sample());
        ++samples;
        std::this_thread::sleep_for(kSamplePeriod);
    }

    const MemorySnapshot memory = read_memory_snapshot();
    const ThermalSnapshot thermal = read_thermal_snapshot();
    const MemoryBudget budget;
    const MemoryEnvelope envelope = effective_envelope(budget, memory);
    const MountTable mounts = read_mount_table();

    std::printf("\n=== bounded measurement (%zu PSI samples over 10 s) ===\n", samples);
    std::printf("pressure window: %zu samples, sustained=%s, latest=%s\n", window.count,
                pressure_class_name(window.sustained_class()),
                pressure_class_name(window.latest_class()));
    PressureSample latest;
    if (window.count > 0) {
        latest = window.samples[(window.next + kPressureWindowCapacity - 1) % kPressureWindowCapacity];
    }
    for (size_t i = 0; i < kPressureResourceCount; ++i) {
        const auto resource = static_cast<PressureResource>(i);
        const PsiStat& stat = latest.resources[i];
        if (stat.measured) {
            std::printf("  psi %-6s avg10=%.2f avg60=%.2f avg300=%.2f\n",
                        pressure_resource_name(resource), stat.avg10, stat.avg60, stat.avg300);
        } else {
            std::printf("  psi %-6s NODATA\n", pressure_resource_name(resource));
        }
    }

    std::printf("envelope: ceiling=%llu MiB admit_threshold=%llu MiB "
                "cgroup_constrained=%d available_constrained=%d\n",
                static_cast<unsigned long long>(envelope.ceiling_bytes / kMib),
                static_cast<unsigned long long>(envelope.admit_threshold_bytes / kMib),
                envelope.cgroup_constrained ? 1 : 0, envelope.available_constrained ? 1 : 0);
    for (size_t i = 0; i < envelope.nodata_count; ++i) {
        std::printf("  envelope NODATA: %.*s\n", static_cast<int>(envelope.nodata[i].size()),
                    envelope.nodata[i].data());
    }
    std::printf("memory: rss=%llu MiB available=%llu MiB cgroup_current=%llu MiB "
                "cgroup_max=%s\n",
                static_cast<unsigned long long>(memory.rss_bytes / kMib),
                static_cast<unsigned long long>(memory.available_bytes / kMib),
                static_cast<unsigned long long>(memory.cgroup_current_bytes / kMib),
                memory.field_measured(HwField::CgroupMax) ? "measured" : "NODATA (unlimited)");
    std::printf("thermal: class=%s zones=%zu max=%.1f C\n",
                thermal_class_name(thermal.thermal_class), thermal.zone_count,
                thermal.max_celsius);

    std::printf("\nmounts: %zu kept, %zu pseudo skipped, %zu NODATA, worst=%s\n", mounts.count,
                mounts.skipped_pseudo, mounts.nodata_count,
                mount_state_name(mounts.worst_state()));
    std::printf("%-26s %-16s %-8s %-10s %-10s %-10s %-11s %s\n", "mount", "device", "class",
                "state", "total", "free", "inodes-free", "fs");
    for (size_t i = 0; i < mounts.count; ++i) {
        const MountEntry& entry = mounts.mounts[i];
        if (!entry.measured) {
            std::printf("%-26s %-16s %-8s %-10s NODATA:%s\n", entry.mount_point, entry.device,
                        device_class_name(entry.device_class), mount_state_name(entry.state),
                        entry.nodata_reason.data() != nullptr ? entry.nodata_reason.data()
                                                             : "unmeasured");
            continue;
        }
        std::printf("%-26s %-16s %-8s %-10s %-9lluG %-9lluG %-11llu %s%s\n", entry.mount_point,
                    entry.device, device_class_name(entry.device_class),
                    mount_state_name(entry.state),
                    static_cast<unsigned long long>(entry.total_bytes / kGib),
                    static_cast<unsigned long long>(entry.available_bytes / kGib),
                    static_cast<unsigned long long>(entry.inodes_free), entry.fs_type,
                    entry.read_only ? " (ro)" : "");
    }
    for (size_t i = 0; i < kDeviceClassCount; ++i) {
        const auto device_class = static_cast<DeviceClass>(i);
        if (mounts.class_total_bytes[i] == 0) continue;
        std::printf("  class %-9s total=%lluG free=%lluG\n", device_class_name(device_class),
                    static_cast<unsigned long long>(mounts.class_total_bytes[i] / kGib),
                    static_cast<unsigned long long>(mounts.class_free_bytes[i] / kGib));
    }

    const uint64_t loads[] = {256 * kMib, 1 * kGib, 8 * kGib};
    std::printf("\n%-10s %-8s %-20s %-10s %-10s %-10s %s\n", "load", "verdict", "step",
                "pressure", "ceiling", "projected", "modeled reclaim / reasons");
    for (uint64_t load : loads) {
        const ResourceDecision decision =
            decide_resources(budget, memory, window, thermal, load, nullptr, nullptr);
        std::printf("%-10llu %-8s %-20s %-10s %-10llu %-10llu %llu MiB",
                    static_cast<unsigned long long>(load / kMib),
                    decision.verdict == AdmissionVerdict::Admit ? "Admit"
                    : decision.verdict == AdmissionVerdict::Reclaim ? "Reclaim"
                    : decision.verdict == AdmissionVerdict::Reject ? "Reject"
                                                                  : "NoData",
                    reclaim_step_name(decision.step),
                    pressure_class_name(decision.pressure_class),
                    static_cast<unsigned long long>(decision.ceiling_bytes / kMib),
                    static_cast<unsigned long long>(decision.projected_bytes / kMib),
                    static_cast<unsigned long long>(decision.modeled_reclaim_bytes / kMib));
        for (size_t i = 0; i < decision.reason_count; ++i) {
            std::printf(" %.*s", static_cast<int>(decision.reasons[i].size()),
                        decision.reasons[i].data());
        }
        for (size_t i = 0; i < decision.nodata_count; ++i) {
            std::printf(" NODATA:%.*s", static_cast<int>(decision.nodata[i].size()),
                        decision.nodata[i].data());
        }
        std::printf("\n");
    }
    std::printf("\n(reclaim bytes are MODEL estimates from estimate_reclaim; "
                "pressure/ceiling/projection are measured)\n");
    return 0;
}

/* ------------------------------------ CW_30_33: disk GC + slab release */

struct DiskSimEntry {
    std::string path;
    uint64_t gib = 0;
    uint64_t age_s = 0;
};

struct DiskSim {
    uint64_t ceiling_gib = 0;
    std::vector<DiskSimEntry> entries;
};

uint64_t json_uint_after(const std::string& text, const std::string& key, std::size_t from) {
    const std::string needle = "\"" + key + "\":";
    const std::size_t at = text.find(needle, from);
    if (at == std::string::npos) return std::numeric_limits<uint64_t>::max();
    return std::strtoull(text.c_str() + at + needle.size(), nullptr, 10);
}

/* The fixture is the simulated quota: a ceiling and the cache entries that
 * would exist on disk. Sizes are apparent (sparse files stand in for them), the
 * same thing reclaim_disk_if_needed charges. */
std::optional<DiskSim> load_disk_sim(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    DiskSim sim;
    sim.ceiling_gib = json_uint_after(text, "ceiling_gib", 0);
    if (sim.ceiling_gib == std::numeric_limits<uint64_t>::max()) return std::nullopt;
    std::size_t at = 0;
    while ((at = text.find("\"path\":", at)) != std::string::npos) {
        const std::size_t q1 = text.find('"', at + 7);
        const std::size_t q2 = q1 == std::string::npos ? q1 : text.find('"', q1 + 1);
        if (q2 == std::string::npos) return std::nullopt;
        DiskSimEntry entry;
        entry.path = text.substr(q1 + 1, q2 - q1 - 1);
        entry.gib = json_uint_after(text, "gib", q2);
        entry.age_s = json_uint_after(text, "age_s", q2);
        if (entry.gib == std::numeric_limits<uint64_t>::max() ||
            entry.age_s == std::numeric_limits<uint64_t>::max()) {
            return std::nullopt;
        }
        sim.entries.push_back(entry);
        at = q2 + 1;
    }
    if (sim.entries.empty()) return std::nullopt;
    return sim;
}

/* Automated disk GC must reclaim the oldest cache entries until the simulated
 * cache fits the 250 GiB ceiling, and must never touch receipts. The mmap slab
 * leg proves MADV_DONTNEED drops resident pages instead of letting RSS grow. */
void test_mmap_slab_release() {
    using cyber::memory::MmapPageSlab;
    MmapPageSlab slab(8 * kMib);
    if (!slab.valid()) {
        std::printf("NODATA:mmap-slab:%s\n", slab.nodata_string().c_str());
        return;
    }
    const uint64_t mapped = slab.size_bytes();
    slab.touch_all();
    const MmapPageSlab::Stats hot = slab.stats();
    check(hot.resident_measured, "slab residency is measured with mincore");
    check(hot.resident_bytes >= mapped * 3 / 4, "touched pages are resident");
    check(hot.faults_measured, "slab faults are measured with getrusage");

    uint64_t last_resident = hot.resident_bytes;
    for (int cycle = 0; cycle < 3; ++cycle) {
        const uint64_t released = slab.release_all();
        check(released == mapped, "MADV_DONTNEED releases the whole mapping");
        const MmapPageSlab::Stats cold = slab.stats();
        check(cold.resident_measured, "released slab residency is still measured");
        check(cold.resident_bytes == 0, "resident bytes drop to zero after MADV_DONTNEED");
        check(cold.mapped_bytes == mapped, "the slab mapping is reused, never grown");
        check(cold.resident_bytes <= last_resident, "slab RSS is flat across touch/release");
        last_resident = cold.resident_bytes;
        slab.touch_all();
        last_resident = slab.stats().resident_bytes;
        check(last_resident <= mapped, "re-touching never exceeds the mapping");
    }
    slab.release_all();
}

int case_automated_disk_gc_and_madv_dontneed(const std::filesystem::path& fixture) {
    const std::optional<DiskSim> sim = load_disk_sim(fixture);
    if (!sim) {
        std::fprintf(stderr, "NODATA:fixture-absent-or-unparseable:%s\n",
                     fixture.string().c_str());
        return 2;
    }

    const std::filesystem::path root("/tmp/opencode/p30cwf_disk_gc");
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::filesystem::create_directories(root, ec);
    check(!ec, "the disk-GC scratch root is creatable");

    const auto now = std::filesystem::file_time_type::clock::now();
    uint64_t before = 0;
    for (const DiskSimEntry& entry : sim->entries) {
        const std::filesystem::path file = root / entry.path;
        std::filesystem::create_directories(file.parent_path(), ec);
        {
            std::ofstream out(file, std::ios::binary | std::ios::trunc);
            out.put('\0');
        }
        std::filesystem::resize_file(file, entry.gib * kGib, ec);
        check(!ec, "sparse entry is sized to the simulated " + entry.path);
        std::filesystem::last_write_time(file, now - std::chrono::seconds(entry.age_s), ec);
        check(!ec, "sparse entry mtime is set for " + entry.path);
        before += entry.gib * kGib;
    }
    /* Protected: the GC's candidate list never includes receipts. */
    const std::filesystem::path durable = root / ".cyber" / "receipts" / "durable.bin";
    std::filesystem::create_directories(durable.parent_path(), ec);
    {
        std::ofstream out(durable, std::ios::binary | std::ios::trunc);
        out.put('\0');
    }
    std::filesystem::resize_file(durable, 5 * kGib, ec);

    const uint64_t budget = sim->ceiling_gib * kGib;
    check(before > budget, "the simulated cache starts above the ceiling");

    /* Expected: oldest first until the total fits. */
    std::vector<std::size_t> order(sim->entries.size());
    for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
        return sim->entries[a].age_s > sim->entries[b].age_s;
    });
    uint64_t expected_reclaimed = 0;
    uint64_t remaining = before;
    std::vector<bool> removed(sim->entries.size(), false);
    for (const std::size_t i : order) {
        if (remaining <= budget) break;
        remaining -= sim->entries[i].gib * kGib;
        expected_reclaimed += sim->entries[i].gib * kGib;
        removed[i] = true;
    }
    check(remaining <= budget, "the fixture needs no more than the cache holds");

    HystereticMemoryGovernor governor;
    const uint64_t reclaimed = governor.reclaim_disk_if_needed(root, sim->ceiling_gib);
    check(reclaimed == expected_reclaimed, "disk GC reclaimed exactly the oldest entries");
    check(reclaimed > 0, "disk GC reclaimed something before the ceiling");
    check(reclaimed >= before - budget, "disk GC reclaimed at least the budget breach");

    uint64_t after = 0;
    for (std::size_t i = 0; i < sim->entries.size(); ++i) {
        const std::filesystem::path file = root / sim->entries[i].path;
        const bool present = std::filesystem::is_regular_file(file, ec);
        if (present) after += sim->entries[i].gib * kGib;
        check(present == !removed[i], "reclaim kept/removed " + sim->entries[i].path +
                                          (removed[i] ? " (expected removed)" : " (expected kept)"));
    }
    check(after <= budget, "the cache is under the 250 GiB ceiling after GC");
    check(std::filesystem::is_regular_file(durable, ec), "receipts are never reclaimed");
    check(governor.reclaim_disk_if_needed(root, sim->ceiling_gib) == 0,
          "a second GC pass is a no-op");

    test_mmap_slab_release();

    std::filesystem::remove_all(root, ec);
    if (g_failed != 0) {
        std::fprintf(stderr, "RED:disk:unreclaimed-budget-breach-or-mmap-rss-spike\n");
        return 1;
    }
    std::printf("PASS:automated_disk_gc_and_madv_dontneed\n");
    return 0;
}

void test_rss_bytes_unit_not_double_scaled() {
    HystereticMemoryGovernor gov(8.0);
    const GovernorProbeSnapshot snap = gov.sample_and_step(1'000'000'000ULL);
    check(snap.m1_measured, "HystereticMemoryGovernor m1_measured on Linux");

    // Independent oracle: read RssAnon / VmRSS directly from /proc/self/status (in KiB).
    std::ifstream in("/proc/self/status");
    std::string line;
    uint64_t proc_rss_bytes = 0;
    uint64_t proc_vmrss_bytes = 0;
    while (std::getline(in, line)) {
        unsigned long long kib = 0;
        if (line.rfind("RssAnon:", 0) == 0 && std::sscanf(line.c_str(), "RssAnon: %llu kB", &kib) == 1) {
            proc_rss_bytes = static_cast<uint64_t>(kib) * 1024ULL;
        } else if (line.rfind("VmRSS:", 0) == 0 && std::sscanf(line.c_str(), "VmRSS: %llu kB", &kib) == 1) {
            proc_vmrss_bytes = static_cast<uint64_t>(kib) * 1024ULL;
        }
    }
    const uint64_t expected = proc_rss_bytes > 0 ? proc_rss_bytes : proc_vmrss_bytes;
    check(expected > 0, "independent /proc/self/status RSS oracle > 0");
    // The governor's m1 and the oracle are two sequential reads, not one atomic
    // sample, so allow 10% (with a 256 KiB floor for the ifstream's own
    // allocations). A 1024x double scale is ~1000x outside this.
    const uint64_t diff = snap.rss_anon_bytes > expected ? (snap.rss_anon_bytes - expected)
                                                         : (expected - snap.rss_anon_bytes);
    const uint64_t tolerance = std::max<uint64_t>(expected / 10, 256ULL * 1024ULL);
    check(diff <= tolerance,
          "sample_and_step().rss_anon_bytes matches /proc RssAnon within 10% (not 1024x)");

    // Absolute backstop: anonymous RSS can never exceed physical RAM. Under
    // ASan the double-scaled value (~271 MiB -> ~265 GiB) violates this even
    // when the percentage check is fooled by a small oracle.
    std::ifstream meminfo("/proc/meminfo");
    uint64_t host_total_bytes = 0;
    while (std::getline(meminfo, line)) {
        unsigned long long kib = 0;
        if (line.rfind("MemTotal:", 0) == 0 &&
            std::sscanf(line.c_str(), "MemTotal: %llu kB", &kib) == 1) {
            host_total_bytes = static_cast<uint64_t>(kib) * 1024ULL;
            break;
        }
    }
    check(host_total_bytes > 0, "independent /proc/meminfo MemTotal oracle > 0");
    if (host_total_bytes > 0) {
        check(snap.rss_anon_bytes <= host_total_bytes,
              "governor RSS does not exceed the host's physical memory ceiling");
    }
}

void test_proc_kib_line_converts_once() {
    // Synthetic /proc/self/status-like text. RssAnon is 1024 KiB == 1 MiB; a
    // second *1024 at any caller would turn it into ~1 GiB.
    const std::string_view status =
        "Name:\tcyber\n"
        "VmRSS:\t 2048 kB\n"
        "RssAnon:\t 1024 kB\n"
        "RssFile:\t 512 kB\n";

    uint64_t bytes = 0;
    check(parse_proc_kib_line(status, "RssAnon:", bytes), "synthetic RssAnon line parses");
    check(bytes == 1024ULL * 1024ULL,
          "RssAnon 1024 KiB parses to 1 MiB (1048576 B), not 1 GiB");
    check(bytes != 1024ULL * 1024ULL * 1024ULL, "RssAnon is not double-scaled to 1 GiB");

    uint64_t vmrss = 0;
    check(parse_proc_kib_line(status, "VmRSS:", vmrss), "synthetic VmRSS fallback parses");
    check(vmrss == 2048ULL * 1024ULL, "VmRSS 2048 KiB parses to 2 MiB");

    uint64_t missing = 0;
    check(!parse_proc_kib_line(status, "SwapTotal:", missing),
          "absent key is a typed refusal, not a zero");
}

bool is_hex64_digest(const std::string& value) {
    if (value.size() != 64) return false;
    for (const char c : value) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

void test_admission_evidence_deterministic() {
    const MemoryBudget budget = plan22_budget();
    const MemorySnapshot rss = measured_rss(1 * kGib);

    const AdmissionEvidence admit = evaluate_admission(budget, rss, 100 * kMib);
    check(admit.verdict == AdmissionVerdict::Admit, "evidence: 1GiB+100MiB admits");
    check(admit.step == ReclaimStep::None, "evidence: admit has no reclaim step");
    check(admit.chargeable_measured && admit.rss_measured, "evidence: RSS measured");
    check(!admit.cgroup_measured, "evidence: absent cgroup is not measured");
    check(admit.chargeable_bytes == 1 * kGib, "evidence: chargeable is measured RSS");
    check(admit.requested_bytes == 100 * kMib, "evidence: requested preserved");
    check(admit.reserve_bytes == kTargetReserveBytes, "evidence: reserve preserved");
    check(admit.projected_bytes == 1 * kGib + 100 * kMib + kTargetReserveBytes,
          "evidence: projected = chargeable + request + reserve");
    check(admit.admit_threshold_bytes == budget.target_bytes,
          "evidence: admit threshold is budget target");
    check(admit.ceiling_bytes == budget.ceiling_bytes, "evidence: ceiling is budget ceiling");
    check(admit.reason == "Admit:within-target", "evidence: admit reason is typed");
    check(!admit.actuated, "evidence: resources module is shadow-only");
    check(is_hex64_digest(admit.budget_sha256), "evidence: budget digest is 64-hex");
    check(is_hex64_digest(admit.evidence_sha256), "evidence: evidence digest is 64-hex");

    const AdmissionEvidence admit_again = evaluate_admission(budget, rss, 100 * kMib);
    check(admit_again.evidence_sha256 == admit.evidence_sha256,
          "evidence: identical admission inputs yield identical digest");
    check(admit_again.budget_sha256 == admit.budget_sha256,
          "evidence: budget digest is deterministic");

    const AdmissionEvidence different_request = evaluate_admission(budget, rss, 101 * kMib);
    check(different_request.evidence_sha256 != admit.evidence_sha256,
          "evidence: digest changes with requested bytes");
    MemorySnapshot rss2 = rss;
    rss2.rss_bytes += 4096;
    const AdmissionEvidence different_snapshot = evaluate_admission(budget, rss2, 100 * kMib);
    check(different_snapshot.evidence_sha256 != admit.evidence_sha256,
          "evidence: digest changes with snapshot charge");
    MemoryBudget mutated_budget = budget;
    mutated_budget.components[0].target_bytes += 4096;
    check(memory_budget_sha256(mutated_budget) != admit.budget_sha256,
          "evidence: budget digest changes when a class budget changes");

    /* No measured charge is typed NoData, never Admit. */
    const MemorySnapshot empty;
    const AdmissionEvidence nodata = evaluate_admission(budget, empty, 0);
    check(nodata.verdict == AdmissionVerdict::NoData, "evidence: empty snapshot is NoData");
    check(!nodata.chargeable_measured, "evidence: empty snapshot not charge-measured");
    check(nodata.projected_bytes == 0, "evidence: NoData does not fabricate projection");
    check(nodata.reason == "NoData:charge-unmeasured", "evidence: NoData reason typed");
    check(nodata.evidence_sha256 == evaluate_admission(budget, empty, 0).evidence_sha256,
          "evidence: NoData digest deterministic");

    /* Pressure folds in exactly like admit_work. */
    const AdmissionEvidence critical =
        evaluate_admission(budget, rss, 0, PressureClass::Critical);
    check(critical.verdict == AdmissionVerdict::Reject, "evidence: critical pressure rejects");
    check(critical.step == ReclaimStep::RejectNewWork,
          "evidence: critical pressure names terminal rung");
    check(critical.reason == "Reject:pressure-critical",
          "evidence: critical pressure reason typed");
    check(critical.evidence_sha256 != evaluate_admission(budget, rss, 0).evidence_sha256,
          "evidence: pressure changes the evidence digest");

    const AdmissionEvidence elevated =
        evaluate_admission(budget, rss, 0, PressureClass::Elevated);
    check(elevated.verdict == AdmissionVerdict::Reclaim,
          "evidence: elevated pressure blocks admit");
    check(elevated.step == ReclaimStep::DropPageCache,
          "evidence: elevated pressure starts at drop-page-cache");
    check(elevated.reason == "Reclaim:pressure-elevated",
          "evidence: elevated pressure reason typed");

    /* Beyond ceiling rejects; between target and ceiling walks the ladder. */
    const AdmissionEvidence beyond =
        evaluate_admission(budget, measured_rss(8 * kGib), 0);
    check(beyond.verdict == AdmissionVerdict::Reject, "evidence: above ceiling rejects");
    check(beyond.step == ReclaimStep::RejectNewWork,
          "evidence: above ceiling names terminal rung");
    check(beyond.reason == "Reject:beyond-ceiling",
          "evidence: above-ceiling reason typed");

    const AdmissionEvidence ladder = evaluate_admission(budget, measured_rss(4 * kGib), 0);
    check(ladder.verdict == AdmissionVerdict::Reclaim,
          "evidence: between target and ceiling reclaims");
    check(ladder.step == ReclaimStep::DropPageCache,
          "evidence: 256MiB over target picks first rung");
    check(ladder.reason.find("Reclaim:ladder:") == 0,
          "evidence: ladder reason names the rung");
}

void test_reclaim_audit_deterministic() {
    const MemorySnapshot before = measured_rss(3 * kGib);
    const MemorySnapshot after = measured_rss(3 * kGib - 64 * kMib);
    ReclaimOutcome outcome;
    outcome.measured = true;
    outcome.reclaimed_bytes = 64 * kMib;

    const ReclaimAudit measured =
        audit_reclaim(ReclaimStep::DropPageCache, before, after, outcome);
    check(measured.before_measured && measured.after_measured,
          "reclaim audit: both snapshots measured");
    check(measured.before_bytes == 3 * kGib && measured.after_bytes == 3 * kGib - 64 * kMib,
          "reclaim audit: preserves before/after charge");
    check(measured.observed_reclaimed_bytes == 64 * kMib,
          "reclaim audit: observed delta is 64 MiB");
    check(measured.probe_measured && measured.probe_reported_bytes == 64 * kMib,
          "reclaim audit: probe outcome recorded separately");
    check(!measured.actuated, "reclaim audit: shadow-only, never claims actuation");
    check(measured.state == "MEASURED", "reclaim audit: measured state");
    check(is_hex64_digest(measured.evidence_sha256), "reclaim audit: digest is 64-hex");

    const ReclaimAudit again =
        audit_reclaim(ReclaimStep::DropPageCache, before, after, outcome);
    check(again.evidence_sha256 == measured.evidence_sha256,
          "reclaim audit: deterministic evidence digest");

    /* A growing snapshot never fabricates reclaimed bytes. */
    const ReclaimAudit grown =
        audit_reclaim(ReclaimStep::DropPageCache, before, measured_rss(3 * kGib + kMib),
                      outcome);
    check(grown.observed_reclaimed_bytes == 0,
          "reclaim audit: growth yields zero observed reclaim");
    check(grown.evidence_sha256 != measured.evidence_sha256,
          "reclaim audit: digest changes with after snapshot");

    /* Unmeasured after-snapshot is typed NODATA, not 0-as-known. */
    const MemorySnapshot empty;
    const ReclaimAudit unmeasured =
        audit_reclaim(ReclaimStep::EvictColdIndex, before, empty, outcome);
    check(unmeasured.before_measured && !unmeasured.after_measured,
          "reclaim audit: unmeasured after is flagged");
    check(unmeasured.state == "NODATA:charge-unmeasured",
          "reclaim audit: unmeasured state is typed NODATA");
    check(unmeasured.observed_reclaimed_bytes == 0,
          "reclaim audit: no observed bytes without both measurements");
    check(unmeasured.evidence_sha256 ==
              audit_reclaim(ReclaimStep::EvictColdIndex, before, empty, outcome)
                  .evidence_sha256,
          "reclaim audit: NODATA digest deterministic");

    ReclaimOutcome model;
    model.measured = false;
    model.reclaimed_bytes = 1234;
    const ReclaimAudit modeled =
        audit_reclaim(ReclaimStep::ShrinkArena, before, after, model);
    check(!modeled.probe_measured, "reclaim audit: model probe not marked measured");
    check(modeled.probe_reported_bytes == 0,
          "reclaim audit: unmeasured probe does not leak bytes as measured");
    check(modeled.observed_reclaimed_bytes == 64 * kMib,
          "reclaim audit: snapshot delta still measured independently");

    const ReclaimAudit before_unmeasured =
        audit_reclaim(ReclaimStep::ShrinkArena, empty, empty, model);
    check(!before_unmeasured.before_measured && !before_unmeasured.after_measured,
          "reclaim audit: both unmeasured flagged");
    check(before_unmeasured.state == "NODATA:charge-unmeasured",
          "reclaim audit: both unmeasured is NODATA");
}

/* ------------------------------------------- Plan 22 §9 lease actuation */

cyber::hardware::GpuIdentity lease_identity(uint64_t vram_total = 8ull * kGib,
                                            uint64_t gtt_total = 16ull * kGib) {
    using namespace cyber::hardware;
    GpuIdentity id;
    id.present = true;
    id.state = "MEASURED";
    id.driver = "amdgpu";
    id.card_node = "card0";
    id.render_node = "renderD128";
    id.vendor_id = kAmdPciVendorId;
    id.device_id = kRx6600PciDeviceId;
    id.vram_total_bytes = vram_total;
    id.gtt_total_bytes = gtt_total;
    id.fields.mark_measured(GpuField::PciId);
    id.fields.mark_measured(GpuField::Driver);
    id.fields.mark_measured(GpuField::VramTotal);
    id.fields.mark_measured(GpuField::GttTotal);
    return id;
}

cyber::hardware::GpuTelemetry lease_telemetry(uint64_t vram_used, double temp_c,
                                              bool vram_measured = true,
                                              bool thermal_measured = true,
                                              uint64_t gtt_used = 0) {
    using namespace cyber::hardware;
    GpuTelemetry t;
    t.present = true;
    t.state = "MEASURED";
    t.card_node = "card0";
    if (vram_measured) {
        t.vram_used_bytes = vram_used;
        t.vram_state = "MEASURED";
        t.fields.mark_measured(GpuField::VramUsed);
    }
    if (thermal_measured) {
        t.temp_edge_c = temp_c;
        t.temp_state = "MEASURED";
        t.fields.mark_measured(GpuField::TempEdge);
    }
    t.gtt_used_bytes = gtt_used;
    t.fields.mark_measured(GpuField::GttUsed);
    return t;
}

LeaseActuationRequest lease_request(uint64_t rss = 64 * kMib, int hour = 12) {
    LeaseActuationRequest req;
    req.budget        = plan22_budget();
    req.snapshot      = measured_rss(rss);
    req.memory_band   = MemoryBand::NORMAL;
    req.local_hour_24 = hour;
    return req;
}

/* Matched controls: each pair differs in exactly one measured input, so the
 * decision delta is attributable to that input. The cut-wires prove an
 * unmeasured resource can never be admitted. */
void test_lease_actuation() {
    using namespace cyber::hardware;

    const GpuIdentity healthy = lease_identity();
    const LeaseQuota base =
        actuate_lease_quota(lease_request(), healthy, lease_telemetry(1 * kGib, 40.0));
    check(base.state == LeaseState::Admit, "healthy lease is Admit");
    check(base.cpu_work_allowed && base.gpu_work_allowed,
          "healthy lease allows CPU and GPU work");
    check(base.cpu_slots == 8 && base.gpu_slots == 8, "healthy lease grants 8+8 slots");
    check(base.wip_cap == 16 && base.parallel_slots == 16,
          "healthy lease caps WIP at the policy total");
    check(base.prefill_batch == 512, "healthy lease keeps the full prefill batch");
    check(base.vram_budget_bytes == 8 * kGib - 1 * kGib - 512 * kMib,
          "VRAM budget is measured headroom after the reserve");
    check(base.gtt_budget_bytes == 16 * kGib - 512 * kMib,
          "GTT budget is measured headroom after the reserve");
    check(base.thermal_cap_c == 72.0, "a measured temperature yields the 72 C cap");
    check(base.vram_measured && base.gtt_measured && base.thermal_measured,
          "healthy lease records every measured resource");
    check(base.evidence_sha256.size() == 64, "lease evidence is a SHA-256 hex digest");
    check(lease_quota_sha256(base) == base.evidence_sha256,
          "lease quota hash is the evidence hash");

    /* Matched control: only VRAM used changes (98 % -> Reject). */
    const LeaseQuota refused = actuate_lease_quota(
        lease_request(), healthy, lease_telemetry(8 * kGib * 99 / 100, 40.0));
    check(!refused.gpu_work_allowed && refused.gpu_slots == 0,
          "98 % VRAM denies GPU work");
    check(refused.cpu_work_allowed && refused.cpu_slots == base.cpu_slots,
          "a GPU refusal does not stop CPU work");
    check(refused.wip_cap < base.wip_cap, "a GPU refusal lowers the WIP cap");
    check(refused.prefill_batch == 0, "a GPU refusal zeroes the prefill batch");
    check(refused.evidence_sha256 != base.evidence_sha256,
          "the refusal decision hashes differently from the control");
    check(lease_quota_gate_token(refused) != lease_quota_gate_token(base),
          "the lease gate token changes with the decision");

    /* Matched control: only VRAM used changes (93 % -> StepDown). */
    const LeaseQuota stepped = actuate_lease_quota(
        lease_request(), healthy, lease_telemetry(8 * kGib * 93 / 100, 40.0));
    check(stepped.gpu_work_allowed && stepped.gpu_slots < base.gpu_slots,
          "93 % VRAM reduces the GPU slots");
    check(stepped.gpu_slots == 2,
          "93 % VRAM applies the admission inflight cap (8/4)");
    check(stepped.prefill_batch == base.prefill_batch / 2,
          "93 % VRAM halves the prefill batch");
    check(stepped.state == LeaseState::Reduced, "93 % VRAM is a Reduced lease");

    /* Thermal tiers: 73 C steps down, 77 C locks out, and a missing sensor
     * never fabricates a lockout but never admits GPU work either. */
    const LeaseQuota warm =
        actuate_lease_quota(lease_request(), healthy, lease_telemetry(1 * kGib, 73.0));
    check(warm.gpu_work_allowed && warm.thermal_stepdown && !warm.thermal_lockout,
          "73 C steps down without a lockout");
    const LeaseQuota hot =
        actuate_lease_quota(lease_request(), healthy, lease_telemetry(1 * kGib, 77.0));
    check(!hot.gpu_work_allowed && hot.thermal_lockout,
          "77 C locks out GPU work");
    const LeaseQuota no_temp = actuate_lease_quota(
        lease_request(), healthy, lease_telemetry(1 * kGib, 0.0, true, false));
    check(!no_temp.gpu_work_allowed && no_temp.thermal_cap_c == 0.0 &&
              no_temp.thermal_state.rfind("NODATA:", 0) == 0,
          "CW_A22_THERMAL_READ_FAIL: unmeasured temperature denies GPU work");
    LeaseActuationPolicy allow_no_temp;
    allow_no_temp.require_thermal_for_gpu = false;
    const LeaseQuota temp_control = actuate_lease_quota(
        lease_request(), healthy, lease_telemetry(1 * kGib, 0.0, true, false),
        allow_no_temp);
    check(temp_control.gpu_work_allowed,
          "control: relaxing the thermal requirement is what admitted the lease");

    /* Quiet hours: the hour alone flips the decision, and the exception is a
     * policy control, not a hidden default. */
    const LeaseQuota quiet = actuate_lease_quota(
        lease_request(64 * kMib, 22), healthy, lease_telemetry(1 * kGib, 40.0));
    check(quiet.quiet_hours && !quiet.gpu_work_allowed,
          "quiet hours deny GPU work");
    LeaseActuationPolicy quiet_exception;
    quiet_exception.gpu_allowed_in_quiet_hours = true;
    const LeaseQuota quiet_ok = actuate_lease_quota(
        lease_request(64 * kMib, 22), healthy, lease_telemetry(1 * kGib, 40.0),
        quiet_exception);
    check(quiet_ok.gpu_work_allowed,
          "control: the quiet-hours exception is what admitted the lease");
    const LeaseQuota daytime = actuate_lease_quota(
        lease_request(64 * kMib, 12), healthy, lease_telemetry(1 * kGib, 40.0));
    check(!daytime.quiet_hours && daytime.gpu_work_allowed,
          "the same lease at noon is not in quiet hours");

    /* Cut-wire: unmeasured VRAM is a refusal, never a zero-as-empty GPU. */
    const LeaseQuota no_vram = actuate_lease_quota(
        lease_request(), healthy, lease_telemetry(0, 40.0, false, true));
    check(!no_vram.gpu_work_allowed && no_vram.vram_budget_bytes == 0 &&
              no_vram.vram_state.rfind("NODATA:", 0) == 0,
          "CW_A22_UNMEASURED_MEMORY: unmeasured VRAM denies GPU work");
    check(base.gpu_work_allowed,
          "control: the identical lease with measured VRAM is admitted");

    /* Cut-wire: no GPU keeps CPU work and reports typed NODATA. */
    const GpuIdentity absent;
    const LeaseQuota no_gpu = actuate_lease_quota(lease_request(), absent, GpuTelemetry{});
    check(!no_gpu.gpu_work_allowed && no_gpu.gpu_slots == 0 &&
              no_gpu.gpu_state == "NODATA:gpu-absent",
          "CW_A22_GPU_ABSENT: no GPU is typed NODATA, never a lockout");
    check(no_gpu.cpu_work_allowed && no_gpu.cpu_slots == base.cpu_slots,
          "no GPU leaves CPU work unchanged");
    check(no_gpu.state == LeaseState::GpuDenied,
          "no GPU is a GPU denial, not a CPU denial");

    /* Memory envelope: Reclaim halves and Reject zeroes both pools. */
    const LeaseQuota reclaim = actuate_lease_quota(
        lease_request(6 * kGib), healthy, lease_telemetry(1 * kGib, 40.0));
    check(reclaim.memory_verdict == AdmissionVerdict::Reclaim &&
              !reclaim.cpu_work_allowed,
          "a 6 GiB charge is Reclaim and does not admit CPU work");
    check(reclaim.gpu_slots == base.gpu_slots / 2,
          "memory Reclaim halves the GPU slots");
    const LeaseQuota reject = actuate_lease_quota(
        lease_request(9 * kGib), healthy, lease_telemetry(1 * kGib, 40.0));
    check(reject.memory_verdict == AdmissionVerdict::Reject &&
              !reject.cpu_work_allowed && !reject.gpu_work_allowed &&
              reject.wip_cap == 0 && reject.state == LeaseState::CpuDenied,
          "a 9 GiB charge rejects CPU and GPU work");

    /* Host thermal class folds into the CPU slots (matched control). */
    LeaseActuationRequest hot_host = lease_request();
    hot_host.thermal.max_celsius   = 90.0;
    hot_host.thermal.measured      = true;
    hot_host.thermal.thermal_class = ThermalClass::Hot;
    const LeaseQuota hot_cpu =
        actuate_lease_quota(hot_host, healthy, lease_telemetry(1 * kGib, 40.0));
    check(hot_cpu.cpu_slots == base.cpu_slots / 2,
          "host thermal Hot halves the CPU slots");

    /* Homeostatic band folds into both pools (matched control). */
    LeaseActuationRequest emergency = lease_request();
    emergency.memory_band = MemoryBand::EMERGENCY;
    const LeaseQuota emergency_q =
        actuate_lease_quota(emergency, healthy, lease_telemetry(1 * kGib, 40.0));
    check(emergency_q.cpu_slots == 1 && emergency_q.gpu_slots == 1,
          "EMERGENCY band pins both pools to one slot");

    /* Determinism + tamper: identical inputs hash identically, a one-field
     * change changes the hash. */
    const LeaseQuota repeat =
        actuate_lease_quota(lease_request(), healthy, lease_telemetry(1 * kGib, 40.0));
    check(repeat.evidence_sha256 == base.evidence_sha256,
          "identical lease inputs are byte-deterministic");
    const LeaseQuota tampered =
        actuate_lease_quota(lease_request(), healthy, lease_telemetry(1 * kGib, 41.0));
    check(tampered.evidence_sha256 != base.evidence_sha256,
          "a 1 C change is detected by the evidence hash");
    const std::string json = lease_quota_json(base);
    check(json.find("\"state\":\"admit\"") != std::string::npos &&
              json.find("\"evidence_sha256\":\"" + base.evidence_sha256 + "\"") !=
                  std::string::npos,
          "lease JSON carries the typed state and evidence hash");
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    std::filesystem::path fixture("tests/fixtures/disk_quota_250gib_sim.json");
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--measure") return run_measurement();
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else if (arg == "--fixture" && i + 1 < argc) {
            fixture = argv[++i];
        } else {
            std::fprintf(stderr, "usage: %s [--measure] [--case <name> [--fixture <path>]]\n",
                         argv[0]);
            return 2;
        }
    }
    if (!case_name.empty()) {
        if (case_name != "automated_disk_gc_and_madv_dontneed") {
            std::fprintf(stderr, "[FAIL] unknown --case %s\n", case_name.c_str());
            return 2;
        }
        return case_automated_disk_gc_and_madv_dontneed(fixture);
    }

    test_budget_validation();
    test_admission_boundaries();
    test_unmeasured_is_nodata();
    test_memory_snapshot_live();
    test_reclaim_ladder_monotone();
    test_disk_snapshot_sparse();
    test_disk_budget();
    test_overflow_safety();
    test_determinism();
    test_pressure_classification();
    test_envelope_selection();
    test_thermal_policy();
    test_decision_ladder();
    test_decision_nodata();
    test_admit_work_pressure();
    test_decision_overflow();
    test_pressure_sample_live();
    test_decision_determinism();
    test_mount_classification();
    test_mount_states();
    test_mount_nodata();
    test_mount_overflow();
    test_mount_decision();
    test_mount_determinism();
    test_rss_bytes_unit_not_double_scaled();
    test_proc_kib_line_converts_once();
    test_admission_evidence_deterministic();
    test_reclaim_audit_deterministic();
    test_lease_actuation();

    std::printf("\n=== test_resources summary: %d passed, %d failed ===\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
