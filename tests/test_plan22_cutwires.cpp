/* Plan 22 named cut-wire probes (CW_A22_*).
 *
 * Every probe is a deterministic synthetic/mock seam or a real live
 * measurement; nothing is fabricated as GREEN. Missing data fails closed to a
 * typed NODATA and each cut-wire prints its own PASS/FAIL line.
 */

#include "cyber/cognitive.hpp"
#include "cyber/hardware.hpp"
#include "cyber/resources.hpp"
#include "cyber/storage.hpp"
#include "cyber/substrate12d.hpp"

#include "scratch_root.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <utility>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

struct WireResult {
    explicit WireResult(std::string wire_id) : id(std::move(wire_id)) {}
    std::string id;
    bool        ok = true;
    std::string failure;
};

void require(WireResult& wire, bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        wire.ok = false;
        if (wire.failure.empty()) wire.failure = message;
        ++g_failed;
    }
}

void finish(const WireResult& wire) {
    std::printf("CUTWIRE %s %s", wire.id.c_str(), wire.ok ? "PASS" : "FAIL");
    if (!wire.ok) std::printf(" (%s)", wire.failure.c_str());
    std::printf("\n");
}

cyber::hardware::HardwareCaps synthetic_full_caps() {
    using namespace cyber::hardware;
    HardwareCaps caps{};
    caps.vendor   = "TestVendor";
    caps.family   = 6;
    caps.model    = 1;
    caps.stepping = 1;
    caps.sse42 = caps.avx = caps.avx2 = caps.fma = true;
    caps.bmi2 = caps.sha_ni = true;
    caps.avx512f = caps.avx512bw = caps.avx512vl = true;
    caps.xcr0 = 0xE6;
    caps.caches[static_cast<size_t>(CacheId::L1d)] = {32768, 64, 8, 2, true};
    caps.caches[static_cast<size_t>(CacheId::L1i)] = {32768, 64, 8, 2, true};
    caps.caches[static_cast<size_t>(CacheId::L2)]  = {262144, 64, 8, 2, true};
    caps.caches[static_cast<size_t>(CacheId::L3)]  = {8388608, 64, 16, 8, true};
    caps.l1d_cache_bytes = 32768;
    caps.l2_cache_bytes  = 262144;
    caps.l3_cache_bytes  = 8388608;
    caps.cache_line_bytes = 64;
    caps.logical_cores = 8;
    caps.physical_cores = 4;
    caps.threads_per_core = 2;
    caps.smt = true;
    caps.numa_nodes = 1;
    caps.page_size = 4096;
    caps.hugepage_2m = true;
    caps.total_ram_bytes = 8ull << 30;
    caps.available_ram_bytes = 4ull << 30;
    caps.base_freq_mhz = 3000;
    caps.max_freq_mhz  = 4000;
    caps.thermal_sensor_present = true;
    caps.thermal_zone_count = 2;
    return caps;
}

void test_hardware_assumed() {
    using namespace cyber::hardware;
    WireResult wire{"CW_A22_HARDWARE_ASSUMED"};

    CpuidMask hide7;
    hide7.hide_leaf7 = true;
    const HardwareCaps masked7 = detect_hardware_masked(hide7);
    require(wire, masked7.field_nodata(HwField::Avx2),
            "hidden leaf 7 must leave Avx2 NODATA");
    require(wire, masked7.field_nodata(HwField::Bmi2),
            "hidden leaf 7 must leave Bmi2 NODATA");
    require(wire, masked7.field_nodata(HwField::Avx512f),
            "hidden leaf 7 must leave Avx512f NODATA");
    require(wire, !masked7.avx2, "hidden leaf 7 must not guess AVX2");

    CpuidMask hide1;
    hide1.hide_leaf1 = true;
    const HardwareCaps masked1 = detect_hardware_masked(hide1);
    require(wire, masked1.field_nodata(HwField::Family),
            "hidden leaf 1 must leave Family NODATA");
    require(wire, masked1.field_nodata(HwField::Xcr0),
            "hidden leaf 1 must leave Xcr0 NODATA");

    CpuidMask hide0;
    hide0.hide_leaf0 = true;
    const HardwareCaps masked0 = detect_hardware_masked(hide0);
    require(wire, masked0.field_nodata(HwField::Vendor),
            "hidden leaf 0 must leave Vendor NODATA");

    const SysfsCacheGeometry absent_cache =
        read_cache_geometry("/nonexistent/cyber-harness/cpu-sysfs");
    require(wire, !absent_cache.measured &&
                      absent_cache.state.rfind("NODATA:", 0) == 0,
            "hidden sysfs cache tree must be typed NODATA");
    finish(wire);
}

void test_unattested_dispatch() {
    using namespace cyber::hardware;
    WireResult wire{"CW_A22_UNATTESTED_DISPATCH"};

    HardwareCaps no_os = synthetic_full_caps();
    no_os.xcr0 = 0;
    HardwareProfile profile = make_hardware_profile(no_os);
    const RungMask avx2_bits =
        static_cast<RungMask>(rung_bit(IsaRung::Scalar) | rung_bit(IsaRung::Avx2));
    const IsaRung selected =
        dispatch_kernel(profile, "cw_kernel", IsaRung::Avx2, avx2_bits);
    require(wire, selected == IsaRung::Scalar,
            "masked XCR0 must not enter the AVX2 rung");
    const KernelDispatch* entry = profile.find_kernel("cw_kernel");
    require(wire, entry != nullptr &&
                      entry->fallback_reason.find("rung-not-attested") !=
                          std::string::npos,
            "unattested rung must record rung-not-attested");
    finish(wire);
}

void test_mavx2_assumed() {
    using namespace cyber::hardware;
    WireResult wire{"CW_A22_MAVX2_ASSUMED"};

    CpuidMask no_avx2;
    no_avx2.clear_avx2 = true;
    no_avx2.clear_fma = true;
    const HardwareCaps masked = detect_hardware_masked(no_avx2);
    require(wire, !masked.avx2, "masked CPUID still claims AVX2");
    require(wire,
            std::string_view(baseline_state(masked)) == kUnsupportedBaselineState,
            "masked non-AVX2 host must report NODATA:unsupported-baseline");
    require(wire, !rung_attested(masked, IsaRung::Avx2),
            "masked non-AVX2 host must not attest AVX2");

    HardwareProfile profile = make_hardware_profile(masked);
    const RungMask all =
        static_cast<RungMask>(rung_bit(IsaRung::Scalar) | rung_bit(IsaRung::Avx2) |
                              rung_bit(IsaRung::Avx2Fma) | rung_bit(IsaRung::Avx512));
    const IsaRung selected =
        dispatch_kernel(profile, "baseline.kernel", IsaRung::Avx2, all);
    require(wire, selected == IsaRung::Scalar,
            "unsupported baseline must not return a higher rung");
    const KernelDispatch* entry = profile.find_kernel("baseline.kernel");
    require(wire, entry != nullptr && !entry->entered &&
                      entry->state == kUnsupportedBaselineState &&
                      entry->fallback_reason == kUnsupportedBaselineState,
            "unsupported baseline must refuse entry with typed NODATA");
    finish(wire);
}

void test_avx512_assumed() {
    using namespace cyber::hardware;
    WireResult wire{"CW_A22_AVX512_ASSUMED"};

    HardwareCaps no_evex = synthetic_full_caps();
    no_evex.xcr0 = 0x7; /* SSE + YMM set; bits 5-7 (opmask/ZMM) clear */
    require(wire, !rung_attested(no_evex, IsaRung::Avx512),
            "AVX-512 attested without XCR0 bits 5-7");
    require(wire, best_rung(no_evex) != IsaRung::Avx512,
            "best_rung selected AVX-512 with XCR0 bits 5-7 clear");
    HardwareProfile profile = make_hardware_profile(no_evex);
    const IsaRung selected = dispatch_kernel(
        profile, "avx512.kernel", IsaRung::Avx512,
        static_cast<RungMask>(rung_bit(IsaRung::Scalar) |
                               rung_bit(IsaRung::Avx2Fma) |
                               rung_bit(IsaRung::Avx512)));
    require(wire, selected == IsaRung::Avx2Fma,
            "dispatch did not fall back below AVX-512");
    const KernelDispatch* entry = profile.find_kernel("avx512.kernel");
    require(wire, entry != nullptr &&
                      entry->fallback_reason.find("rung-not-attested") !=
                          std::string::npos,
            "XCR0-gated AVX-512 refusal must be typed");
    finish(wire);
}

void test_receipt_forged() {
    using namespace cyber::hardware;
    WireResult wire{"CW_A22_RECEIPT_FORGED"};

    const HardwareCaps caps = synthetic_full_caps();
    const std::string key = "cw-a22-receipt-key";
    const CapabilityReceipt receipt = make_capability_receipt(caps, key);
    require(wire, verify_capability_receipt(receipt, key),
            "synthetic receipt did not verify");
    const size_t isa_pos = receipt.json.find("\"avx2\":true");
    require(wire, isa_pos != std::string::npos,
            "canonical receipt is missing avx2 field");
    CapabilityReceipt forged = receipt;
    if (isa_pos != std::string::npos) {
        forged.json.replace(isa_pos, std::strlen("\"avx2\":true"), "\"avx2\":false");
    }
    require(wire, !verify_capability_receipt(forged, key),
            "tampered isa field still verified");
    require(wire, !verify_capability_receipt(receipt, "wrong-key"),
            "wrong HMAC key still verified");
    finish(wire);
}

void buggy_fwht_scalar(int32_t* data) noexcept {
    cyber::substrate::fwht4096_scalar(data);
    data[17] = static_cast<int32_t>(static_cast<uint32_t>(data[17]) + 1u);
}

void test_oracle_same_code() {
    using namespace cyber::hardware;
    using namespace cyber::substrate;
    WireResult wire{"CW_A22_ORACLE_SAME_CODE"};

    const OracleVerification same =
        verify_scalar_oracle("fwht4096", &fwht4096_avx2, &fwht4096_avx2);
    require(wire, same.state == "RED:oracle-same-code" && !same.independent,
            "same-code oracle injection must be RED:oracle-same-code");

    const OracleVerification distinct =
        verify_scalar_oracle("mutant", &buggy_fwht_scalar, &fwht4096_scalar);
    require(wire, distinct.independent && distinct.state == "RED:fixedpoint-drift",
            "distinct oracle/variant must be accepted as independent (and detect drift)");
    finish(wire);
}

void test_fixedpoint_drift() {
    using namespace cyber::hardware;
    using namespace cyber::substrate;
    WireResult wire{"CW_A22_FIXEDPOINT_DRIFT"};

    const bool avx2 = cyber::cognitive::avx2_attested();
    if (avx2) {
        const OracleVerification fwht =
            verify_scalar_oracle("fwht4096", &fwht4096_scalar, &fwht4096_avx2, 12345);
        require(wire, fwht.state == "MEASURED" && fwht.bit_diffs == 0,
                "Q16/int32 FWHT AVX2 vs scalar had bit diffs");
        const OracleVerification mobius =
            verify_scalar_oracle("mobius4096", &mobius4096_scalar, &mobius4096_avx2, 67890);
        require(wire, mobius.state == "MEASURED" && mobius.bit_diffs == 0,
                "Moebius AVX2 vs scalar had bit diffs");
    } else {
        std::printf("  CW_A22_FIXEDPOINT_DRIFT vector arm NODATA:unsupported-baseline\n");
    }
    const OracleVerification injected =
        verify_scalar_oracle("mutant", &buggy_fwht_scalar, &fwht4096_scalar);
    require(wire, injected.state == "RED:fixedpoint-drift" && injected.bit_diffs > 0,
            "injected fixed-point drift was not detected");
    finish(wire);
}

void test_roofline_cutwires() {
    using namespace cyber::hardware;
    WireResult wire{"CW_A22_PERF_UNMEASURED/CW_A22_ROOFLINE_RECEIPT_MISSING"};

    const RooflineCounterSource source = probe_roofline_counter_source();
    require(wire, source == RooflineCounterSource::None ||
                      source == RooflineCounterSource::PerfEventOpen ||
                      source == RooflineCounterSource::Rdpmc,
            "counter source probe returned an invalid value");

    RooflineReceipt no_counter;
    no_counter.kernel = "fwht4096";
    no_counter.state = "MEASURED";
    no_counter.cycles = 1000;
    no_counter.instructions = 2000;
    const RooflineVerdict refused = admit_roofline_speedup(no_counter, 1.5);
    require(wire, !refused.admissible && !refused.speedup_claimed &&
                      refused.state.rfind("NODATA:", 0) == 0,
            "speedup without a counter source must be refused NODATA");

    RooflineReceipt no_data_state;
    no_data_state.counter_source = RooflineCounterSource::PerfEventOpen;
    no_data_state.state = "NODATA:perf-unmeasured";
    no_data_state.cycles = 1000;
    require(wire, !admit_roofline_speedup(no_data_state, 1.5).admissible,
            "NODATA receipt with no measured state must stay refused");

    RooflineReceipt valid;
    valid.kernel = "fwht4096";
    valid.rung = IsaRung::Avx2;
    valid.counter_source = RooflineCounterSource::PerfEventOpen;
    valid.cycles = 1000;
    valid.instructions = 2000;
    valid.llc_misses = 10;
    valid.flops = 5000;
    valid.bytes = 4096;
    valid.seconds = 0.001;
    valid.achieved_gflops = 5.0;
    valid.arithmetic_intensity = 1.220703125;
    valid.ridge_point = 10.0;
    valid.state = "MEASURED";
    valid.receipt_sha256 = roofline_receipt_sha256(valid);
    const RooflineVerdict admitted = admit_roofline_speedup(valid, 1.5);
    require(wire, admitted.admissible && admitted.speedup_claimed &&
                      admitted.state == "MEASURED" && valid.receipt_sha256.size() == 64,
            "counter-backed roofline receipt must admit the claim");
    RooflineReceipt changed = valid;
    changed.cycles += 1;
    require(wire, roofline_receipt_sha256(changed) != valid.receipt_sha256,
            "roofline receipt digest must bind the counter values");
    finish(wire);
}

void test_thermal_cutwires() {
    using namespace cyber::hardware;
    using namespace cyber::resources;
    WireResult wire{"CW_A22_THERMAL_READ_FAIL/CW_A22_THERMAL_FABRICATED"};

    const ThermalReading absent =
        read_gpu_temperature("/nonexistent/cyber-harness/drm");
    require(wire, !absent.available && absent.state == "NODATA:thermal-unreadable",
            "absent thermal tree must be NODATA:thermal-unreadable");
    require(wire, absent.celsius != 25.0, "absent thermal reading fabricated 25 C");

    ThermalSnapshot fresh;
    require(wire, !fresh.measured && fresh.thermal_class == ThermalClass::NoData,
            "default thermal snapshot must be NoData");
    require(wire, recommended_workers(8, ThermalClass::NoData) == 8,
            "NoData thermal must keep base workers without fabrication");
    finish(wire);
}

void test_memory_budget() {
    using namespace cyber::resources;
    constexpr uint64_t kMib = 1024ull * 1024ull;
    WireResult wire{"CW_A22_MEMORY_BUDGET_OVERSUBSCRIBE"};

    const MemoryBudget budget = plan22_default_budget();
    require(wire, budget.floor_bytes == 2ull * 1024 * kMib &&
                      budget.target_bytes == 4ull * 1024 * kMib,
            "Plan 22 2/4 GiB window constants changed");
    require(wire, budget.component_total() == 3558 * kMib,
            "Plan 22 target component table must sum to 3558 MiB");
    uint64_t headroom = 0;
    require(wire, budget.validate(&headroom) && headroom == 538 * kMib,
            "Plan 22 target table must validate with 538 MiB headroom");
    uint64_t floor_sum = 0;
    for (const ComponentBudget& component : budget.components) {
        floor_sum += component.floor_bytes;
    }
    require(wire, floor_sum == 1818 * kMib &&
                      budget.floor_bytes - floor_sum >= kFloorReserveBytes,
            "Plan 22 floor table must sum to 1818 MiB with reserve");

    MemoryBudget oversubscribed = budget;
    oversubscribed.components[0].target_bytes = 4ull * 1024 * kMib;
    require(wire, !oversubscribed.validate(),
            "oversubscribed component table must be RED/rejected");
    finish(wire);
}

void test_unmeasured_memory() {
    using namespace cyber::resources;
    constexpr uint64_t kMib = 1024ull * 1024ull;
    constexpr uint64_t kGib = 1024ull * kMib;
    WireResult wire{"CW_A22_UNMEASURED_MEMORY"};

    const MemorySnapshot empty;
    require(wire,
            std::string_view(memory_snapshot_state(empty)) ==
                "NODATA:memory-unmeasurable",
            "default snapshot state must be NODATA:memory-unmeasurable");
    ReclaimStep step = ReclaimStep::DropPageCache;
    require(wire, admit_work(plan22_default_budget(), empty, 0, &step) ==
                      AdmissionVerdict::NoData &&
                      step == ReclaimStep::None,
            "unmeasured snapshot must never Admit");
    const ResourceTickAdmission tick =
        evaluate_resource_tick(plan22_default_budget(), empty, 0);
    require(wire, tick.verdict == AdmissionVerdict::NoData && !tick.admitted &&
                      tick.state == "NODATA:memory-unmeasurable",
            "resource tick must fail closed with NODATA:memory-unmeasurable");

    MemoryBudget unlimited;
    unlimited.target_bytes = ~uint64_t{0};
    unlimited.ceiling_bytes = ~uint64_t{0};
    require(wire, admit_work(unlimited, empty, 0, &step) == AdmissionVerdict::NoData,
            "unlimited budget must not turn NODATA into Admit");

    MemorySnapshot rss_only;
    rss_only.rss_bytes = 512 * kMib;
    rss_only.mark_measured(HwField::Rss);
    (void)kGib;
    finish(wire);
}

void test_admission_reclaim() {
    using namespace cyber::resources;
    constexpr uint64_t kMib = 1024ull * 1024ull;
    constexpr uint64_t kGib = 1024ull * kMib;
    const MemoryBudget budget = plan22_default_budget();
    const MemorySnapshot snapshot = [&]() {
        MemorySnapshot s;
        s.rss_bytes = 1 * kGib;
        s.mark_measured(HwField::Rss);
        return s;
    }();

    {
        WireResult wire{"CW_A22_OOM_KILL"};
        ReclaimStep step = ReclaimStep::RejectNewWork;
        const uint64_t to_target =
            budget.target_bytes - snapshot.rss_bytes - kTargetReserveBytes;
        require(wire, admit_work(budget, snapshot, to_target, &step) ==
                          AdmissionVerdict::Admit,
                "request equal to 4 GiB target boundary must admit");
        require(wire, admit_work(budget, snapshot, to_target + 1, &step) ==
                          AdmissionVerdict::Reclaim &&
                          step == ReclaimStep::DropPageCache,
                "request over target must enter the reclaim ladder");
        const uint64_t to_ceiling =
            budget.ceiling_bytes - snapshot.rss_bytes - kTargetReserveBytes;
        require(wire, admit_work(budget, snapshot, to_ceiling + 1, &step) ==
                          AdmissionVerdict::Reject &&
                          step == ReclaimStep::RejectNewWork,
                "request beyond the 8 GiB ceiling must reject");
        /* 1.5x the 4 GiB target is never admitted unconditionally: it either
         * reclaims or rejects; no OOM allocation path is taken. */
        const ResourceTickAdmission one_half =
            evaluate_resource_tick(budget, snapshot, (budget.target_bytes * 3) / 2);
        require(wire, !one_half.admitted &&
                          (one_half.verdict == AdmissionVerdict::Reclaim ||
                           one_half.verdict == AdmissionVerdict::Reject),
                "1.5x target must not be admitted without reclaim/reject");
        const uint64_t one_half_ceiling = (budget.ceiling_bytes * 3) / 2;
        require(wire, admit_work(budget, snapshot, one_half_ceiling, &step) ==
                          AdmissionVerdict::Reject,
                "1.5x ceiling request must reject before any OOM");
        finish(wire);
    }

    {
        WireResult wire{"CW_A22_RECLAIM_NOOP"};
        ReclaimStep step = ReclaimStep::None;
        const uint64_t over =
            budget.target_bytes - snapshot.rss_bytes - kTargetReserveBytes + 1;
        const AdmissionVerdict verdict = admit_work(budget, snapshot, over, &step);
        require(wire, verdict == AdmissionVerdict::Reclaim &&
                          step != ReclaimStep::None,
                "pressure above target must name a reclaim ladder rung");
        ReclaimOutcome noop;
        noop.measured = true;
        noop.reclaimed_bytes = 0;
        const ReclaimAudit audit =
            audit_reclaim(step, snapshot, snapshot, noop);
        require(wire, audit.state == "MEASURED" &&
                          audit.observed_reclaimed_bytes == 0 &&
                          audit.probe_reported_bytes == 0 && !audit.actuated,
                "no-op reclaim must report honest zero, never stall/fabricate");
        require(wire, audit.evidence_sha256.size() == 64,
                "reclaim audit must emit a deterministic digest");
        finish(wire);
    }
}

std::string find_cyberd_binary() {
    if (const char* env = std::getenv("CYBERD_BIN"); env != nullptr && *env != '\0') {
        return env;
    }
    if (const char* env = std::getenv("CYBER_DAEMON_BIN"); env != nullptr && *env != '\0') {
        return env;
    }
    char buffer[4096];
    const ssize_t n = ::readlink("/proc/self/exe", buffer, sizeof(buffer) - 1);
    if (n <= 0) return {};
    buffer[n] = '\0';
    const std::filesystem::path self(buffer);
    const std::filesystem::path sibling = self.parent_path() / "cyberd";
    std::error_code ec;
    if (std::filesystem::is_regular_file(sibling, ec)) return sibling.string();
    return {};
}

void test_daemon_admission_path(test_support::ScratchRoot& scratch) {
    WireResult wire{"CW_A22_RESOURCE_GOVERNOR_WIRING"};
    const std::string cyberd = find_cyberd_binary();
    if (cyberd.empty()) {
        require(wire, false, "cyberd binary not resolvable for daemon admission test");
        finish(wire);
        return;
    }
    const std::string root = (scratch / "daemon_once").string();
    std::error_code ec;
    std::filesystem::create_directories(root, ec);
    const std::string db = root + "/cyberd.db";
    const std::string shm = root + "/cyberd.shm";
    const std::string out = root + "/once.out";
    const std::string cmd =
        "cd '" + root + "' && HOME='" + root + "' XDG_CONFIG_HOME='" + root +
        "/config' XDG_DATA_HOME='" + root + "/data' timeout 90 '" + cyberd +
        "' --once --db '" + db + "' --shm '" + shm +
        "' --no-research-phase > '" + out + "' 2>&1";
    const int rc = std::system(cmd.c_str());
    require(wire, rc >= 0 && WIFEXITED(static_cast<int>(rc)) &&
                      WEXITSTATUS(static_cast<int>(rc)) == 0,
            "cyberd --once failed rc=" + std::to_string(rc));

    std::string text;
    {
        std::ifstream in(out, std::ios::binary);
        text.assign((std::istreambuf_iterator<char>(in)),
                    std::istreambuf_iterator<char>());
    }
    const size_t line = text.find("resource_admission site=once");
    require(wire, line != std::string::npos,
            "cyberd --once did not print the production resource_admission tick");
    if (line != std::string::npos) {
        const size_t end = text.find('\n', line);
        const std::string row = text.substr(line, end - line);
        require(wire, row.find("verdict=") != std::string::npos &&
                          row.find("state=") != std::string::npos &&
                          row.find("evidence=") != std::string::npos,
                "resource_admission row missing typed fields");
    }
    /* Plan 22 §9 lease actuation runs in the same production tick and its
     * decision is durable. The lease line must carry a typed verdict and the
     * evidence hash, never a bare "ok". */
    const size_t act_line = text.find("resource_actuation site=once");
    require(wire, act_line != std::string::npos,
            "cyberd --once did not print the production resource_actuation tick");
    if (act_line != std::string::npos) {
        const size_t end = text.find('\n', act_line);
        const std::string row = text.substr(act_line, end - act_line);
        require(wire, row.find("lease=") != std::string::npos &&
                          row.find("gpu_allowed=") != std::string::npos &&
                          row.find("gpu_verdict=") != std::string::npos &&
                          row.find("wip_cap=") != std::string::npos &&
                          row.find("evidence=") != std::string::npos,
                "resource_actuation row missing typed fields");
    }
    require(wire, text.find("cycle_ok") != std::string::npos,
            "adding resource admission broke the cyberd --once boot cycle");

    /* Persisted production state is observable in daemon_state. */
    try {
        cyber::storage::ReadOnlyConnection reader(db);
        std::string state;
        const int q = reader.query_string(
            "SELECT value FROM daemon_state WHERE key='resource_admission_state';",
            state);
        require(wire, q == SQLITE_OK && state.rfind("NODATA:", 0) != 0,
                "resource_admission_state missing/NODATA in daemon_state");
        std::string verdict;
        const int qv = reader.query_string(
            "SELECT value FROM daemon_state WHERE key='resource_admission_verdict';",
            verdict);
        require(wire, qv == SQLITE_OK && !verdict.empty(),
                "resource_admission_verdict missing in daemon_state");
        std::string lease_state;
        const int ql = reader.query_string(
            "SELECT value FROM daemon_state WHERE key='resource_lease_state';",
            lease_state);
        require(wire, ql == SQLITE_OK && !lease_state.empty(),
                "resource_lease_state missing in daemon_state");
        std::string lease_gate;
        const int qg = reader.query_string(
            "SELECT value FROM daemon_state WHERE key='resource_lease_gate';",
            lease_gate);
        require(wire, qg == SQLITE_OK &&
                          lease_gate.rfind("plan22-lease:", 0) == 0,
                "resource_lease_gate is not a typed lease token");
        std::string lease_evidence;
        const int qe = reader.query_string(
            "SELECT value FROM daemon_state WHERE key='resource_lease_evidence_sha256';",
            lease_evidence);
        require(wire, qe == SQLITE_OK && lease_evidence.size() == 64,
                "resource_lease_evidence_sha256 is not a SHA-256 hex digest");
        std::string gpu_allowed;
        const int qa = reader.query_string(
            "SELECT value FROM daemon_state WHERE key='resource_lease_gpu_allowed';",
            gpu_allowed);
        require(wire, qa == SQLITE_OK && (gpu_allowed == "0" || gpu_allowed == "1"),
                "resource_lease_gpu_allowed is not a typed 0/1");
    } catch (const std::exception& e) {
        require(wire, false, std::string("daemon_state read failed: ") + e.what());
    }
    finish(wire);
}

void write_thp_fixture(const test_support::ScratchRoot& scratch,
                       const std::string& name, const std::string& content) {
    const std::filesystem::path dir =
        scratch.path() / name / "kernel" / "mm" / "transparent_hugepage";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    std::ofstream out(dir / "enabled");
    out << content;
}

void test_hugepage_cutwires(test_support::ScratchRoot& scratch) {
    using namespace cyber::resources;
    WireResult wire{"CW_A22_HUGEPAGE_ASSUMED/CW_A22_HUGEPAGE_UNCONTROLLED"};

    write_thp_fixture(scratch, "thp_never_cw", "always [never] madvise\n");

    HugepageExperimentConfig never_cfg;
    never_cfg.baseline.size_bytes = kHugepageMinBytes;
    never_cfg.treatment.size_bytes = kHugepageMinBytes;
    never_cfg.pairs = kHugepageMinPairs;
    never_cfg.sysfs_root = (scratch / "thp_never_cw").string();
    const HugepageExperimentResult never = run_hugepage_experiment(never_cfg);
    require(wire, never.thp.mode == ThpMode::Never &&
                      never.state == "NODATA:thp-disabled" &&
                      never.verdict == HugepageVerdict::NoData &&
                      !never.speedup_claimed && never.pairs_completed == 0,
            "THP [never] must yield NODATA:thp-disabled, no hugepage claim");

    HugepageExperimentConfig missing_cfg = never_cfg;
    missing_cfg.sysfs_root = (scratch / "missing_thp_root").string();
    const HugepageExperimentResult missing = run_hugepage_experiment(missing_cfg);
    require(wire, missing.state == "NODATA:thp-unreadable" &&
                      !missing.speedup_claimed,
            "unreadable THP must yield NODATA:thp-unreadable");

    HugepageExperimentConfig unequal = never_cfg;
    unequal.sysfs_root = (scratch / "thp_madvise_cw").string();
    write_thp_fixture(scratch, "thp_madvise_cw", "always [madvise] never\n");
    unequal.treatment.size_bytes = unequal.baseline.size_bytes + 4096;
    std::string reason;
    require(wire, !validate_hugepage_experiment(unequal, &reason) &&
                      reason == "unmatched-arm-sizes",
            "unequal hugepage arms must be rejected");
    const HugepageExperimentResult rejected = run_hugepage_experiment(unequal);
    require(wire, rejected.state == "NODATA:unmatched-arm-sizes" &&
                      !rejected.speedup_claimed && rejected.pairs_completed == 0,
            "unequal hugepage arms must yield NODATA and no speedup");

    HugepageExperimentConfig identical = never_cfg;
    identical.sysfs_root = (scratch / "thp_madvise_cw").string();
    identical.treatment.advice = HugepageAdvice::NoHugepage;
    require(wire, !validate_hugepage_experiment(identical, &reason) &&
                      reason == "identical-arm-advice",
            "identical hugepage advice must be rejected");

    const std::vector<uint64_t> same(30, 1000);
    const HugepageEffect effect =
        evaluate_hugepage_paired_timings(same, same, 0.05, 42);
    require(wire, !effect.observed && !effect.speedup_claimed &&
                      effect.median_diff_ns == 0.0,
            "identical paired arms must never claim a speedup");
    finish(wire);
}

} // namespace

int main() {
    test_support::ScratchRoot scratch;
    test_hardware_assumed();
    test_unattested_dispatch();
    test_mavx2_assumed();
    test_avx512_assumed();
    test_receipt_forged();
    test_oracle_same_code();
    test_fixedpoint_drift();
    test_roofline_cutwires();
    test_thermal_cutwires();
    test_memory_budget();
    test_unmeasured_memory();
    test_admission_reclaim();
    test_hugepage_cutwires(scratch);
    test_daemon_admission_path(scratch);

    std::printf("\n=== test_plan22_cutwires summary: %d passed, %d failed ===\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
