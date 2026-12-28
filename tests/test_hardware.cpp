#include "cyber/cognitive.hpp"
#include "cyber/hardware.hpp"
#include "cyber/storage.hpp"

#include "scratch_root.hpp"

#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

test_support::ScratchRoot g_scratch;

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

void test_detection() {
    using namespace cyber::hardware;

    const HardwareCaps caps = detect_hardware();
    const IsaRung rung = best_rung(caps);

    check(static_cast<uint32_t>(rung) <= static_cast<uint32_t>(IsaRung::Avx512),
          "detection returned an out-of-range rung");

    /* Every claimed ISA bit must be backed by the OS state (XCR0). */
    if (caps.avx2) {
        check((caps.xcr0 & 0x6ULL) == 0x6ULL, "AVX2 claimed without XCR0 YMM bits");
    }
    if (caps.fma) {
        check((caps.xcr0 & 0x6ULL) == 0x6ULL, "FMA claimed without XCR0 YMM bits");
    }
    if (caps.avx512f || caps.avx512bw || caps.avx512vl) {
        check((caps.xcr0 & 0xE6ULL) == 0xE6ULL, "AVX-512 claimed without XCR0 bits 5-7");
    }

    if (rung == IsaRung::Avx512) {
        check(caps.avx512f && caps.avx512bw && caps.avx512vl,
              "AVX-512 rung selected without F/BW/VL");
    } else if (rung == IsaRung::Avx2Fma) {
        check(caps.avx2 && caps.fma, "AVX2+FMA rung selected without AVX2+FMA");
    } else if (rung == IsaRung::Avx2) {
        check(caps.avx2, "AVX2 rung selected without AVX2");
    }

    /* Clearing the OS state can never raise the selected rung. */
    HardwareCaps no_os = caps;
    no_os.xcr0 = 0;
    check(static_cast<uint32_t>(best_rung(no_os)) <= static_cast<uint32_t>(rung),
          "clearing XCR0 raised the selected rung");

    std::printf("  vendor=%s family=%u model=%u stepping=%u\n",
                caps.vendor.c_str(), caps.family, caps.model, caps.stepping);
    std::printf("  xcr0=0x%llx avx2=%d fma=%d bmi2=%d sha_ni=%d avx512f=%d avx512bw=%d avx512vl=%d\n",
                static_cast<unsigned long long>(caps.xcr0), caps.avx2 ? 1 : 0, caps.fma ? 1 : 0,
                caps.bmi2 ? 1 : 0, caps.sha_ni ? 1 : 0, caps.avx512f ? 1 : 0,
                caps.avx512bw ? 1 : 0, caps.avx512vl ? 1 : 0);
    std::printf("  cache l1d=%llu KiB l1i=%llu KiB l2=%llu KiB l3=%llu KiB line=%u\n",
                static_cast<unsigned long long>(caps.l1d_cache_bytes / 1024),
                static_cast<unsigned long long>(caps.cache(CacheId::L1i).size_bytes / 1024),
                static_cast<unsigned long long>(caps.l2_cache_bytes / 1024),
                static_cast<unsigned long long>(caps.l3_cache_bytes / 1024),
                caps.cache_line_bytes);
    std::printf("  cache assoc l1d=%u l1i=%u l2=%u l3=%u  sharing l1d=%u l1i=%u l2=%u l3=%u\n",
                caps.cache(CacheId::L1d).associativity, caps.cache(CacheId::L1i).associativity,
                caps.cache(CacheId::L2).associativity, caps.cache(CacheId::L3).associativity,
                caps.cache(CacheId::L1d).sharing, caps.cache(CacheId::L1i).sharing,
                caps.cache(CacheId::L2).sharing, caps.cache(CacheId::L3).sharing);
    std::printf("  topology logical=%u physical=%u threads/core=%u smt=%d numa=%u page=%u\n",
                caps.logical_cores, caps.physical_cores, caps.threads_per_core, caps.smt ? 1 : 0,
                caps.numa_nodes, caps.page_size);
    std::printf("  frequency base=%u MHz max=%u MHz (%s/%s)\n", caps.base_freq_mhz,
                caps.max_freq_mhz,
                caps.field_measured(HwField::BaseFreqMhz) ? "MEASURED" : "NODATA",
                caps.field_measured(HwField::MaxFreqMhz) ? "MEASURED" : "NODATA");
    std::printf("  memory total=%llu MiB available=%llu MiB hugepage_2m=%d hugepage_1g=%d\n",
                static_cast<unsigned long long>(caps.total_ram_bytes / (1024 * 1024)),
                static_cast<unsigned long long>(caps.available_ram_bytes / (1024 * 1024)),
                caps.hugepage_2m ? 1 : 0, caps.hugepage_1g ? 1 : 0);
    std::printf("  thermal zones=%u present=%d  rapl=%d (%s)\n", caps.thermal_zone_count,
                caps.thermal_sensor_present ? 1 : 0, caps.rapl_present ? 1 : 0,
                caps.field_measured(HwField::Rapl) ? "MEASURED" : "NODATA:rapl-unreadable");
    std::printf("  rung=%s compile_flags=\"%s\"\n",
                std::string(isa_rung_name(rung)).c_str(),
                compile_flags_for(make_hardware_profile(caps), false).c_str());
}

void test_unknown_caps() {
    using namespace cyber::hardware;

    const HardwareCaps caps = detect_hardware();
    const IsaRung before = best_rung(caps);

    HardwareCaps forced = caps;
    const HwField fields[] = {
        HwField::Sse42,   HwField::Avx2,    HwField::Fma,
        HwField::Avx512f, HwField::Avx512bw, HwField::Avx512vl,
        HwField::Xcr0,
    };
    for (const HwField field : fields) forced.mark_nodata(field);

    /* Forged claims must stay refused while the field is NODATA. */
    forced.sse42   = false;
    forced.avx2    = true;
    forced.fma     = true;
    forced.avx512f = true;
    forced.avx512bw = true;
    forced.avx512vl = true;
    forced.xcr0    = 0;

    const IsaRung after = best_rung(forced);
    check(after <= before, "forced-unknown caps raised the rung");
    check(after == IsaRung::Scalar, "fully-unknown ISA state did not fail closed to SCALAR");
    for (const HwField field : fields) {
        check(forced.field_nodata(field),
              std::string("missing NODATA marker for ") + std::string(hw_field_name(field)));
    }

    HardwareCaps empty{};
    for (size_t i = 0; i < kHwFieldCount; ++i) empty.nodata_fields[i] = 1;
    check(best_rung(empty) == IsaRung::Scalar, "all-NODATA caps did not select SCALAR");
}

void test_receipt() {
    using namespace cyber::hardware;

    const HardwareCaps caps = detect_hardware();
    const std::string key = "capability-receipt-test-key";
    const CapabilityReceipt receipt = make_capability_receipt(caps, key);

    check(receipt.valid(), "receipt is structurally invalid");
    check(verify_capability_receipt(receipt, key), "receipt did not verify with the right key");
    check(!verify_capability_receipt(receipt, "wrong-key"), "receipt verified with a wrong key");

    CapabilityReceipt tampered = receipt;
    tampered.json.push_back(' ');
    check(!verify_capability_receipt(tampered, key), "tampered receipt verified");
    check(!CapabilityReceipt{}.valid(), "empty receipt reported valid");

    const CapabilityReceipt again = make_capability_receipt(caps, key);
    check(receipt.json == again.json, "canonical JSON is not stable across runs");
    check(receipt.hmac_sha256 == again.hmac_sha256, "receipt MAC is not stable across runs");
    check(receipt.json.find("\"probe_sha256\":\"") != std::string::npos,
          "probe_sha256 missing from canonical JSON");
}

void test_dispatch_counters() {
    using namespace cyber::cognitive;
    using namespace cyber::hardware;

    reset_dispatch_counters();
    reset_hardware_dispatch_counters();

    std::array<int32_t, kFwhtLanes> signal{};
    for (uint32_t i = 0; i < kFwhtLanes; ++i) {
        signal[i] = static_cast<int32_t>(i * 7u) - 500;
    }
    const std::array<int32_t, 8> taps = {65536, 32768, 16384, 8192, 4096, 2048, 1024, 512};
    (void)FWHTDebyeFieldMPNN::run_avx2(signal, taps);

    const KernelDispatchCounters base = dispatch_counters();
    check(base.scalar_calls + base.avx2_calls + base.avx2_fallback_calls > 0,
          "base counters did not move on a real kernel call");

    note_rung_call(IsaRung::Avx2Fma);
    note_rung_call(IsaRung::Avx2Fma);
    note_rung_call(IsaRung::Avx512);
    const KernelDispatchCounters rung = hardware_dispatch_counters();
    check(rung.avx2_fma_calls == 2, "AVX2+FMA rung counter did not increment twice");
    check(rung.avx512_calls == 1, "AVX-512 rung counter did not increment");
    check(rung.rung_selected == static_cast<uint32_t>(IsaRung::Avx512),
          "rung_selected was not recorded");

    const HardwareCaps caps = detect_hardware();
    const IsaRung selected = select_dispatch_rung(caps);
    const KernelDispatchCounters hw = hardware_dispatch_counters();
    check(selected == best_rung(caps), "select_dispatch_rung disagrees with best_rung");
    check(hw.hardware_rung_selected == static_cast<uint32_t>(selected),
          "hardware_rung_selected was not recorded");

    reset_hardware_dispatch_counters();
    const KernelDispatchCounters cleared = hardware_dispatch_counters();
    check(cleared.sse42_calls == 0 && cleared.avx2_fma_calls == 0 && cleared.avx512_calls == 0,
          "rung counters did not reset");
    check(cleared.rung_selected == 0 && cleared.hardware_rung_selected == 0,
          "rung selection did not reset");

    reset_dispatch_counters();
    const KernelDispatchCounters base_cleared = dispatch_counters();
    check(base_cleared.scalar_calls == 0 && base_cleared.avx2_calls == 0 &&
              base_cleared.avx2_fallback_calls == 0,
          "base counters did not reset");
}

/* A fully-populated synthetic host: every field measured, every rung attested.
 * Used only to exercise the ladder logic deterministically. */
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

std::vector<std::string> flag_tokens(const std::string& flags) {
    std::istringstream is(flags);
    std::vector<std::string> out;
    std::string token;
    while (is >> token) out.push_back(token);
    return out;
}

bool is_subset(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    for (const std::string& value : a) {
        bool found = false;
        for (const std::string& candidate : b) {
            if (candidate == value) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

void test_flags_ladder() {
    using namespace cyber::hardware;

    const HardwareCaps caps = synthetic_full_caps();
    std::vector<std::string> previous;
    for (uint32_t i = 0; i < kRungCount; ++i) {
        HardwareProfile profile;
        profile.caps = caps;
        profile.best = static_cast<IsaRung>(i);
        const std::string flags = compile_flags_for(profile, false);
        check(flags.find("-mavx2") != std::string::npos,
              "native flags lost the AVX2 HPC baseline");
        check(flags.find("-mfma") != std::string::npos,
              "native flags lost the FMA baseline");
        const std::vector<std::string> tokens = flag_tokens(flags);
        if (i != 0) {
            check(is_subset(previous, tokens),
                  "compile-flag ladder is not monotone at rung " +
                      std::string(isa_rung_name(static_cast<IsaRung>(i))));
        }
        previous = tokens;
    }

    HardwareProfile top;
    top.caps = caps;
    top.best = IsaRung::Avx512;
    const std::string portable = compile_flags_for(top, true);
    check(portable.find("-mavx") == std::string::npos,
          "portable flags emitted a host-specific AVX flag");
    check(portable.find("-mfma") == std::string::npos,
          "portable flags emitted a host-specific FMA flag");

    /* A forged profile cannot promote flags above what the caps attest. */
    HardwareCaps no_os = caps;
    no_os.xcr0 = 0;
    HardwareProfile forged;
    forged.caps = no_os;
    forged.best = IsaRung::Avx512;
    const std::string clamped = compile_flags_for(forged, false);
    check(clamped.find("-mavx512f") == std::string::npos,
          "flags claimed AVX-512 without OS attestation");
}

void test_dispatch_ladder() {
    using namespace cyber::hardware;

    reset_hardware_dispatch_counters();
    const HardwareCaps caps = synthetic_full_caps();
    HardwareProfile profile = make_hardware_profile(caps);
    check(profile.best == IsaRung::Avx512, "synthetic caps did not select AVX-512");

    const RungMask avx512_twin =
        static_cast<RungMask>(rung_bit(IsaRung::Scalar) | rung_bit(IsaRung::Avx2) |
                              rung_bit(IsaRung::Avx512));
    const IsaRung selected = dispatch_kernel(profile, "kernel.with.avx512", avx512_twin);
    check(selected == IsaRung::Avx512, "attested AVX-512 twin was not selected");
    const KernelDispatch* entry = profile.find_kernel("kernel.with.avx512");
    check(entry != nullptr && entry->calls == 1, "dispatch call counter did not increment");
    check(entry != nullptr && entry->fallback_reason.empty(),
          "native dispatch recorded a fallback reason");

    /* A kernel with no AVX2 twin must run the scalar oracle and say why. */
    const IsaRung fallback =
        dispatch_kernel(profile, "kernel.scalar.only", IsaRung::Avx2, rung_bit(IsaRung::Scalar));
    check(fallback == IsaRung::Scalar, "kernel without an AVX2 twin did not fall back to SCALAR");
    entry = profile.find_kernel("kernel.scalar.only");
    check(entry != nullptr && entry->requested == IsaRung::Avx2 && entry->selected == IsaRung::Scalar,
          "fallback entry did not record requested/selected rungs");
    check(entry != nullptr && entry->fallback_reason.find("kernel-missing-at-rung") !=
                                  std::string::npos,
          "fallback entry did not record the missing-kernel reason");

    /* Without OS state even an implemented AVX2 kernel may only run SCALAR. */
    HardwareCaps no_os = caps;
    no_os.xcr0 = 0;
    HardwareProfile no_os_profile = make_hardware_profile(no_os);
    const IsaRung forced = dispatch_kernel(no_os_profile, "kernel.avx2",
                                           IsaRung::Avx2,
                                           static_cast<RungMask>(rung_bit(IsaRung::Scalar) |
                                                                 rung_bit(IsaRung::Avx2)));
    check(forced == IsaRung::Scalar, "unattested AVX2 rung was selected");
    entry = no_os_profile.find_kernel("kernel.avx2");
    check(entry != nullptr && entry->fallback_reason.find("rung-not-attested") !=
                                  std::string::npos,
          "unattested rung did not record the attestation reason");

    const cyber::cognitive::KernelDispatchCounters counters = hardware_dispatch_counters();
    check(counters.rung_selected == static_cast<uint32_t>(IsaRung::Scalar),
          "rung_selected did not track the last dispatch");

    /* Determinism: the same input yields the same choice. */
    HardwareProfile again = make_hardware_profile(caps);
    const IsaRung repeated = dispatch_kernel(again, "kernel.with.avx512", avx512_twin);
    check(repeated == selected, "dispatch choice is not deterministic");

    reset_hardware_dispatch_counters();
    check(hardware_dispatch_counters().rung_selected == 0, "dispatch counters did not reset");
}

void test_persistence() {
    using namespace cyber::hardware;

    const std::string db = (g_scratch / "test_hardware_state.db").string();
    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());

    const HardwareCaps caps = detect_hardware();
    const CapabilityReceipt receipt = make_capability_receipt(caps, "persist-key");
    std::string error;
    check(persist_capability_receipt(db, receipt, 123456789ull, &error),
          "receipt persistence failed: " + error);

    cyber::storage::ReadOnlyConnection reader(db);
    std::string value;
    const int rc = reader.query_string(
        "SELECT value FROM daemon_state WHERE key='hardware_capability';", value);
    check(rc == SQLITE_OK && value == receipt.json,
          "persisted hardware_capability JSON does not match the receipt");
    std::string mac;
    const int rc_mac = reader.query_string(
        "SELECT value FROM daemon_state WHERE key='hardware_capability_hmac';", mac);
    check(rc_mac == SQLITE_OK && mac == receipt.hmac_sha256,
          "persisted hardware_capability HMAC does not match the receipt");

    CapabilityReceipt broken = receipt;
    broken.hmac_sha256.clear();
    check(!persist_capability_receipt(db, broken, 1ull, &error),
          "invalid receipt was persisted");

    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());
}

void test_roofline() {
    using namespace cyber::hardware;

    const HardwareCaps caps = detect_hardware();
    const RooflineReport report = measure_roofline(caps);
    check(!report.points.empty(), "roofline report has no points");

    bool saw_fwht = false, saw_mobius = false, saw_dot = false;
    std::printf("\n  roofline (measured on this host):\n");
    std::printf("  %-18s %6s %8s %14s %12s %14s\n", "kernel", "level", "bytes", "ops",
                "GB/s", "ops/s");
    for (const RooflinePoint& point : report.points) {
        if (point.kernel == "fwht4096") saw_fwht = true;
        if (point.kernel == "mobius4096") saw_mobius = true;
        if (point.kernel == "dot_f64") saw_dot = true;
        std::printf("  %-18s %6u %8llu %14llu %12.3f %14.3e  %s\n",
                    point.kernel.c_str(), point.cache_level,
                    static_cast<unsigned long long>(point.bytes_moved),
                    static_cast<unsigned long long>(point.ops), point.gbps,
                    point.ops_per_second, point.state.c_str());
        if (point.state == "MEASURED") {
            check(point.seconds > 0.0 && point.gbps >= 0.0 && point.ops_per_second >= 0.0,
                  "measured roofline point has invalid throughput");
        }
    }
    check(saw_fwht, "roofline did not cover the FWHT kernel");
    check(saw_mobius, "roofline did not cover the Moebius kernel");
    check(saw_dot, "roofline did not cover the dot kernel");
}

/* ============================================================================
 * Plan 30 §12.1 / REQ-30-29, REQ-30-38 probes
 * ========================================================================== */

struct CpuFlags {
    bool avx2 = false;
    bool fma  = false;
};

CpuFlags cpuinfo_flags() {
    CpuFlags flags;
    std::ifstream in("/proc/cpuinfo");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("flags", 0) != 0) continue;
        std::istringstream tokens(line);
        std::string token;
        while (tokens >> token) {
            if (token == "avx2") flags.avx2 = true;
            if (token == "fma") flags.fma = true;
        }
        break;
    }
    return flags;
}

struct IsaProbe {
    int                attested = -1;
    unsigned long long scalar   = 0;
    unsigned long long avx2     = 0;
    unsigned long long fallback = 0;
    unsigned long long checksum = 0;
};

/* Runs one real HDC kernel in this process and reports what actually ran. */
int isa_probe_child() {
    using namespace cyber::hdc;
    Hv a{};
    Hv b{};
    for (size_t i = 0; i < Hv::kWords; ++i) {
        a.words[i] = 0x9E3779B97F4A7C15ull * (i + 1);
        b.words[i] = 0xD1B54A32D192ED03ull * (i + 3);
    }
    reset_hdc_dispatch_counters();
    const Hv out = bind(a, b);
    const HdcDispatchCounters counters = hdc_dispatch_counters();
    unsigned long long checksum = 1469598103934665603ull;
    for (const uint64_t word : out.words) {
        checksum = (checksum ^ word) * 1099511628211ull;
    }
    std::printf("attested=%d scalar=%llu avx2=%llu fallback=%llu checksum=%llu\n",
                cyber::cognitive::avx2_attested() ? 1 : 0,
                static_cast<unsigned long long>(counters.scalar_calls),
                static_cast<unsigned long long>(counters.avx2_calls),
                static_cast<unsigned long long>(counters.avx2_fallback_calls), checksum);
    return 0;
}

/* Re-executes this binary so the once-per-process rung cache starts fresh. */
bool run_isa_probe(const char* rung, IsaProbe& out) {
    int fds[2];
    if (pipe(fds) != 0) return false;
    const pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return false;
    }
    if (pid == 0) {
        close(fds[0]);
        if (rung != nullptr) {
            setenv("CYBER_ISA_RUNG", rung, 1);
        } else {
            unsetenv("CYBER_ISA_RUNG");
        }
        if (dup2(fds[1], STDOUT_FILENO) < 0) _exit(126);
        close(fds[1]);
        char arg0[] = "/proc/self/exe";
        char arg1[] = "--isa-probe";
        char* argv[] = {arg0, arg1, nullptr};
        execv("/proc/self/exe", argv);
        _exit(127);
    }
    close(fds[1]);
    std::string text;
    char buffer[256];
    ssize_t n = 0;
    while ((n = read(fds[0], buffer, sizeof buffer)) > 0) {
        text.append(buffer, static_cast<size_t>(n));
    }
    close(fds[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return false;
    return std::sscanf(text.c_str(),
                       "attested=%d scalar=%llu avx2=%llu fallback=%llu checksum=%llu",
                       &out.attested, &out.scalar, &out.avx2, &out.fallback,
                       &out.checksum) == 5;
}

void test_isa_dispatch_truth() {
    using namespace cyber::hardware;

    const CpuFlags flags = cpuinfo_flags();
    const HardwareCaps caps = detect_hardware();
    check(caps.avx2 == flags.avx2, "CPUID AVX2 disagrees with /proc/cpuinfo");
    check(caps.fma == flags.fma, "CPUID FMA disagrees with /proc/cpuinfo");

    const char* forced = std::getenv("CYBER_ISA_RUNG");
    const bool forced_scalar = forced != nullptr && std::strcmp(forced, "scalar") == 0;
    const bool attested = cyber::cognitive::avx2_attested();
    if (forced_scalar) {
        check(!attested, "forced scalar rung still attested AVX2");
    } else {
        /* avx2_attested() proves AVX2 *and* the OS YMM state; CPUID alone does
         * not. On this host /proc/cpuinfo lists avx2 (+ fma). */
        check(attested == flags.avx2, "avx2_attested() disagrees with /proc/cpuinfo avx2");
    }
    std::printf("  cpuinfo avx2=%d fma=%d  avx2_attested=%d\n", flags.avx2 ? 1 : 0,
                flags.fma ? 1 : 0, attested ? 1 : 0);

    IsaProbe scalar_probe{};
    IsaProbe avx2_probe{};
    const bool scalar_ok = run_isa_probe("scalar", scalar_probe);
    const bool avx2_ok   = run_isa_probe(nullptr, avx2_probe);
    check(scalar_ok, "forced-scalar ISA probe child did not run");
    check(avx2_ok, "AVX2 ISA probe child did not run");
    if (!scalar_ok || !avx2_ok) return;

    std::printf("  forced scalar: attested=%d scalar=%llu avx2=%llu fallback=%llu\n",
                scalar_probe.attested, scalar_probe.scalar, scalar_probe.avx2,
                scalar_probe.fallback);
    std::printf("  attested rung: attested=%d scalar=%llu avx2=%llu fallback=%llu\n",
                avx2_probe.attested, avx2_probe.scalar, avx2_probe.avx2,
                avx2_probe.fallback);

    check(scalar_probe.attested == 0, "forced scalar rung still claimed AVX2 attestation");
    check(scalar_probe.avx2 == 0, "forced scalar rung incremented the AVX2 counter");
    check(scalar_probe.scalar > 0, "forced scalar rung did not increment the scalar counter");
    check(scalar_probe.fallback > 0, "forced scalar rung was not recorded as a fallback");

    if (flags.avx2) {
        check(avx2_probe.attested == 1, "AVX2 rung was not attested on an AVX2 host");
        check(avx2_probe.avx2 > 0, "AVX2 rung did not increment the AVX2 counter");
        check(avx2_probe.fallback == 0, "AVX2 rung was recorded as a fallback");
        check(scalar_probe.checksum == avx2_probe.checksum,
              "scalar and AVX2 bind produced different results");
    } else {
        std::printf("  NODATA:host-without-avx2 (AVX2 counter not provable here)\n");
    }
}

void test_physical_core_mask() {
    using namespace cyber::hardware;

    const PhysicalCoreMap map = read_physical_core_map();
    if (!map.measured) {
        std::printf("  physical core map: %s\n", map.state.c_str());
        return; /* typed NODATA, never a guessed topology */
    }
    std::printf("  topology: logical=%u physical=%u max_threads/core=%u\n",
                map.logical_count, map.physical_count, map.max_threads_per_core);

    check(map.max_threads_per_core >= 1, "physical core map has no threads per core");
    std::map<uint32_t, std::vector<uint32_t>> per_physical;
    for (const LogicalCpuTopology& cpu : map.cpus) {
        per_physical[cpu.physical_id].push_back(cpu.cpu);
    }
    check(per_physical.size() == map.physical_count,
          "physical core count disagrees with the enumerated map");
    for (const auto& [physical, cpus] : per_physical) {
        check(cpus.size() == map.max_threads_per_core,
              "physical core " + std::to_string(physical) +
                  " does not have exactly max_threads_per_core logical CPUs");
    }

    const std::vector<uint32_t> pins = avx2_pin_cpus(map);
    const std::set<uint32_t> pin_set(pins.begin(), pins.end());
    check(pins.size() == map.physical_count,
          "AVX2 pin set does not have one CPU per physical core");
    check(pin_set.size() == pins.size(), "AVX2 pin set contains duplicates");

    std::set<uint32_t> primary;
    for (const LogicalCpuTopology& cpu : map.cpus) {
        if (cpu.primary && cpu.online) primary.insert(cpu.cpu);
    }
    check(pin_set == primary,
          "AVX2 pin set is not exactly the primary thread of each physical core");

    for (const uint32_t cpu : pins) {
        const LogicalCpuTopology* topology = nullptr;
        for (const LogicalCpuTopology& candidate : map.cpus) {
            if (candidate.cpu == cpu) topology = &candidate;
        }
        check(topology != nullptr, "pinned CPU is missing from the topology map");
        if (topology == nullptr) continue;
        uint32_t pinned_siblings = 0;
        for (const uint32_t sibling : topology->siblings) {
            if (pin_set.count(sibling) != 0) ++pinned_siblings;
        }
        check(pinned_siblings == 1,
              "AVX2 pin set assigned an SMT sibling of a pinned CPU");
    }

    /* This host is the Plan 30 reference 8C/16T Zen+: ids 0..7 are physical,
     * 8..15 are their SMT siblings and must never be pinned. */
    if (map.logical_count == 16 && map.max_threads_per_core == 2) {
        check(map.physical_count == 8, "8C/16T host did not enumerate 8 physical cores");
        check(map.physical_count * map.max_threads_per_core == map.logical_count,
              "8C/16T host: physical x threads/core does not equal logical CPUs");
        check(pin_set == std::set<uint32_t>({0, 1, 2, 3, 4, 5, 6, 7}),
              "8C/16T host: AVX2 pin set is not the physical half 0..7");
        for (uint32_t sibling = 8; sibling < 16; ++sibling) {
            check(pin_set.count(sibling) == 0,
                  "SMT sibling " + std::to_string(sibling) + " was assigned to an AVX2 lane");
        }
    }
}

void test_cache_geometry_probe() {
    using namespace cyber::hardware;

    const SysfsCacheGeometry geometry = read_cache_geometry();
    const HardwareCaps caps = detect_hardware();
    check(geometry.measured, "cache geometry is " + geometry.state);
    if (geometry.measured) {
        const CacheId ids[] = {CacheId::L1d, CacheId::L1i, CacheId::L2, CacheId::L3};
        const HwField fields[] = {HwField::L1dCache, HwField::L1iCache, HwField::L2Cache,
                                  HwField::L3Cache};
        for (size_t i = 0; i < 4; ++i) {
            const CacheLevelInfo& sysfs = geometry.levels[static_cast<size_t>(ids[i])];
            check(sysfs.measured,
                  std::string("sysfs cache level missing for ") +
                      std::string(hw_field_name(fields[i])));
            check(sysfs.size_bytes == caps.cache(ids[i]).size_bytes,
                  std::string("sysfs cache size disagrees with detect_hardware for ") +
                      std::string(hw_field_name(fields[i])));
            check(caps.field_measured(fields[i]),
                  std::string("detect_hardware did not measure ") +
                      std::string(hw_field_name(fields[i])));
            std::printf("  %-9s sysfs=%llu KiB detect=%llu KiB line=%u ways=%u sharing=%u\n",
                        std::string(hw_field_name(fields[i])).c_str(),
                        static_cast<unsigned long long>(sysfs.size_bytes / 1024),
                        static_cast<unsigned long long>(caps.cache(ids[i]).size_bytes / 1024),
                        sysfs.line_size, sysfs.associativity, sysfs.sharing);
        }
        check(geometry.levels[static_cast<size_t>(CacheId::L1d)].line_size ==
                  caps.cache_line_bytes,
              "sysfs cache line size disagrees with detect_hardware");
    }

    const SysfsCacheGeometry absent = read_cache_geometry("/nonexistent/cyber-harness/cpu-sysfs");
    check(!absent.measured, "an absent cache path was reported as measured");
    check(absent.state.rfind("NODATA:", 0) == 0, "an absent cache path was not typed NODATA");
    for (const CacheLevelInfo& level : absent.levels) {
        check(!level.measured && level.size_bytes == 0,
              "an absent cache path invented a cache size");
    }
    std::printf("  absent cache path: %s\n", absent.state.c_str());
}

void test_thermal_energy_probe() {
    using namespace cyber::hardware;

    const ThermalReading gpu = read_gpu_temperature();
    if (gpu.available) {
        check(gpu.celsius >= 0.0 && gpu.celsius <= 110.0,
              "GPU temperature outside the plausible 0..110 C range");
        std::printf("  gpu temp: %.1f C\n", gpu.celsius);
    } else {
        check(gpu.state.rfind("NODATA:", 0) == 0,
              "unreadable GPU temperature was not typed NODATA");
        std::printf("  gpu temp: %s\n", gpu.state.c_str());
    }

    const ThermalReading absent = read_gpu_temperature("/nonexistent/cyber-harness/drm");
    check(!absent.available, "an absent thermal path reported a measurement");
    check(absent.state == "NODATA:thermal-unreadable",
          "an absent thermal path was not NODATA:thermal-unreadable");
    std::printf("  absent thermal path: %s\n", absent.state.c_str());

    const RaplSeries series = sample_rapl_series(1000);
    if (series.available) {
        check(series.samples == 1000, "RAPL series did not take 1000 samples");
        check(series.non_decreasing, "RAPL energy decreased across 1000 samples");
        std::printf("  rapl: 1000 samples first=%llu last=%llu wraps=%u (%s)\n",
                    static_cast<unsigned long long>(series.first_uj),
                    static_cast<unsigned long long>(series.last_uj), series.wraps,
                    series.state.c_str());
    } else {
        check(series.state == "NODATA:rapl-unavailable",
              "unreadable RAPL was not NODATA:rapl-unavailable");
        std::printf("  rapl: %s\n", series.state.c_str());
    }

    /* The monotone checker is proved independently of the host sensor. */
    const std::string root = (g_scratch / "rapl_probe").string();
    std::error_code ec;
    std::filesystem::create_directories(root + "/intel-rapl/intel-rapl:0", ec);
    {
        std::ofstream out(root + "/intel-rapl/intel-rapl:0/energy_uj");
        out << "12345\n";
    }
    const RaplSeries synthetic = sample_rapl_series(5, root);
    check(synthetic.available, "synthetic RAPL series was not readable");
    check(synthetic.samples == 5 && synthetic.non_decreasing,
          "synthetic RAPL series was not monotone");
    check(synthetic.first_uj == 12345 && synthetic.last_uj == 12345,
          "synthetic RAPL series did not preserve the reading");

    const RaplSeries no_rapl = sample_rapl_series(3, "/nonexistent/cyber-harness/powercap");
    check(!no_rapl.available, "an absent RAPL path reported a measurement");
    check(no_rapl.state == "NODATA:rapl-unavailable",
          "an absent RAPL path was not NODATA:rapl-unavailable");
}

/* ============================================================================
 * U14 - thermal / energy / AVX2-throttle governor sample
 * ========================================================================== */

void write_sysfs_file(const std::string& path, const std::string& text) {
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
    std::ofstream out(path);
    out << text;
}

void test_u14_thermal_energy_governor() {
    using namespace cyber::hardware;

    const std::string base = (g_scratch / "u14_sysfs").string();
    std::error_code ec;
    std::filesystem::remove_all(base, ec);

    const std::string root62 = base + "/t62";
    write_sysfs_file(root62 + "/class/drm/card0/device/hwmon/hwmon0/temp1_input", "62000\n");
    write_sysfs_file(root62 + "/class/powercap/intel-rapl/intel-rapl:0/energy_uj", "123456\n");
    write_sysfs_file(root62 + "/class/powercap/intel-rapl/intel-rapl:0/max_energy_range_uj",
                     "262143328850\n");
    write_sysfs_file(root62 + "/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", "3000000\n");
    write_sysfs_file(root62 + "/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "3000000\n");

    const std::string root74 = base + "/t74";
    write_sysfs_file(root74 + "/class/drm/card0/device/hwmon/hwmon0/temp1_input", "74000\n");

    const std::string root76 = base + "/t76";
    write_sysfs_file(root76 + "/class/drm/card0/device/hwmon/hwmon0/temp1_input", "76000\n");

    const std::string root_missing = base + "/missing";
    std::filesystem::create_directories(
        root_missing + "/class/drm/card0/device/hwmon/hwmon0", ec);

    /* 62 C: cool, no action, full local concurrency. */
    reset_thermal_energy_state();
    const ThermalEnergySample s62 = sample_thermal_energy(root62);
    check(s62.gpu_temp_c.has_value() && *s62.gpu_temp_c == 62.0,
          "62 C fixture reads exactly 62.0 C");
    check(!s62.proactive_stepdown && !s62.hard_thermal_lockout,
          "62 C takes no thermal action");
    check(s62.cpu_energy_uj.has_value() && *s62.cpu_energy_uj == 123456,
          "62 C fixture reads RAPL energy_uj");
    check(s62.avx2_freq_drop_frac.has_value() && *s62.avx2_freq_drop_frac == 0.0,
          "62 C fixture has no AVX2 frequency drop");
    const ThermalAdmission a62 = thermal_admission(s62);
    check(a62.local_concurrency_cap == 16 && a62.local_batch_cap == 8 && a62.local_gpu_allowed,
          "62 C keeps full local concurrency and the GPU");
    std::printf("  62 C: temp=%.1f proactive=%d lockout=%d cap=%u\n", *s62.gpu_temp_c,
                s62.proactive_stepdown ? 1 : 0, s62.hard_thermal_lockout ? 1 : 0,
                a62.local_concurrency_cap);

    /* 74 C with a deterministic +1.8 C/s slope (10 s from 56.0 -> 74.0 would be
     * 1.8 as well; one second from 72.2 is the shortest exact case). */
    reset_thermal_energy_state();
    const ThermalReading t74 = read_gpu_temperature(root74 + "/class/drm");
    check(t74.available && t74.celsius == 74.0, "74 C fixture reads exactly 74.0 C");
    ThermalEnergyInputs slope_in;
    slope_in.gpu_temp_c      = t74.celsius;
    slope_in.prev_gpu_temp_c = 72.2;
    slope_in.dt_ns          = 1'000'000'000ull;
    const ThermalEnergySample s74 = evaluate_thermal_energy(slope_in);
    check(s74.gpu_dt_c_per_s.has_value() && std::fabs(*s74.gpu_dt_c_per_s - 1.8) < 1e-6,
          "74 C fixture slope evaluates to +1.8 C/s");
    check(s74.proactive_stepdown && !s74.hard_thermal_lockout,
          "74 C at +1.8 C/s is proactive stepdown, not lockout");
    const ThermalAdmission a74 = thermal_admission(s74);
    check(a74.local_concurrency_cap == 4 && a74.local_batch_cap == 2,
          "74 C stepdown halves concurrency to 4 and batch to 2");
    std::printf("  74 C: temp=%.1f slope=%.3f proactive=%d lockout=%d cap=%u\n",
                *s74.gpu_temp_c, *s74.gpu_dt_c_per_s, s74.proactive_stepdown ? 1 : 0,
                s74.hard_thermal_lockout ? 1 : 0, a74.local_concurrency_cap);

    reset_thermal_energy_state();
    const ThermalEnergySample s74_live = sample_thermal_energy(root74);
    check(s74_live.gpu_temp_c.has_value() && *s74_live.gpu_temp_c == 74.0 &&
              s74_live.proactive_stepdown,
          "74 C > 72 C steps down from the live fixture alone");

    /* 76 C: the hard cliff. */
    reset_thermal_energy_state();
    const ThermalEnergySample s76 = sample_thermal_energy(root76);
    check(s76.gpu_temp_c.has_value() && *s76.gpu_temp_c == 76.0,
          "76 C fixture reads exactly 76.0 C");
    check(s76.hard_thermal_lockout, "76 C is a hard thermal lockout");
    const ThermalAdmission a76 = thermal_admission(s76);
    check(a76.local_concurrency_cap == 1 && a76.local_batch_cap == 1 &&
              !a76.local_gpu_allowed,
          "76 C lockout pins concurrency/batch to 1 and blocks the local GPU");
    std::printf("  76 C: temp=%.1f proactive=%d lockout=%d cap=%u gpu=%d\n", *s76.gpu_temp_c,
                s76.proactive_stepdown ? 1 : 0, s76.hard_thermal_lockout ? 1 : 0,
                a76.local_concurrency_cap, a76.local_gpu_allowed ? 1 : 0);

    /* Missing temp file: typed NODATA, never a fabricated 0.0 C. */
    reset_thermal_energy_state();
    const ThermalEnergySample missing = sample_thermal_energy(root_missing);
    check(!missing.gpu_temp_c.has_value(),
          "missing temp1_input is std::nullopt, never 0.0 C");
    check(missing.temp_state == "NODATA:thermal-unreadable",
          "missing temp1_input is NODATA:thermal-unreadable");
    check(!missing.proactive_stepdown && !missing.hard_thermal_lockout,
          "missing temp1_input fabricates no thermal action");
    const ThermalAdmission a_missing = thermal_admission(missing);
    check(a_missing.local_gpu_allowed && a_missing.local_concurrency_cap == 16,
          "NODATA thermal does not fabricate a heat lockout");
    std::printf("  missing: temp=%s proactive=%d lockout=%d\n", missing.temp_state.c_str(),
                missing.proactive_stepdown ? 1 : 0, missing.hard_thermal_lockout ? 1 : 0);

    /* AVX2 throttle and joules-per-seal are pure policy, no hardware needed. */
    ThermalEnergyInputs perf;
    perf.cpu_freq_mhz    = 2'000'000;
    perf.cpu_max_mhz     = 4'000'000;
    perf.energy_uj       = 2'000'000;
    perf.prev_energy_uj  = 1'000'000;
    perf.seals           = 20;
    perf.prev_seals      = 10;
    const ThermalEnergySample sp = evaluate_thermal_energy(perf);
    check(sp.avx2_freq_drop_frac.has_value() && std::fabs(*sp.avx2_freq_drop_frac - 0.5) < 1e-12,
          "half frequency evaluates to a 0.5 drop fraction");
    check(sp.avx2_throttled, "a 50 % frequency drop is an AVX2 throttle");
    check(sp.joules_per_seal.has_value() && std::fabs(*sp.joules_per_seal - 0.1) < 1e-12,
          "1 J over 10 seals is 0.1 J/seal");
    check(thermal_admission(sp).local_concurrency_cap == 4,
          "AVX2 throttle also steps concurrency down");

    const ThermalEnergySample no_energy = evaluate_thermal_energy(ThermalEnergyInputs{});
    check(!no_energy.joules_per_seal.has_value() &&
              no_energy.seal_state == "NODATA:sensor-unavailable",
          "no energy sensor leaves J/seal as NODATA:sensor-unavailable");
}

/* ============================================================================
 * GPU envelope - RX 6600 / NAVI23 sysfs + Vulkan identity, admission, RDNA2
 * ========================================================================== */

void test_gpu_envelope() {
    using namespace cyber::hardware;

    const std::string root = (g_scratch / "gpu_sysfs").string();
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    const std::string card = root + "/class/drm/card0/device";
    write_sysfs_file(card + "/vendor", "0x1002\n");
    write_sysfs_file(card + "/device", "0x73ff\n");
    write_sysfs_file(card + "/subsystem_vendor", "0x1eae\n");
    write_sysfs_file(card + "/subsystem_device", "0x6505\n");
    write_sysfs_file(card + "/uevent", "DRIVER=amdgpu\nPCI_SLOT_NAME=0000:0c:00.0\n");
    write_sysfs_file(root + "/class/drm/renderD128/device/uevent",
                     "DRIVER=amdgpu\nPCI_SLOT_NAME=0000:0c:00.0\n");
    write_sysfs_file(card + "/hwmon/hwmon5/name", "amdgpu\n");
    write_sysfs_file(card + "/hwmon/hwmon5/temp1_label", "edge\n");
    write_sysfs_file(card + "/hwmon/hwmon5/temp1_input", "38000\n");
    write_sysfs_file(card + "/hwmon/hwmon5/temp2_label", "junction\n");
    write_sysfs_file(card + "/hwmon/hwmon5/temp2_input", "39000\n");
    write_sysfs_file(card + "/hwmon/hwmon5/temp3_label", "mem\n");
    write_sysfs_file(card + "/hwmon/hwmon5/temp3_input", "40000\n");
    write_sysfs_file(card + "/hwmon/hwmon5/power1_average", "3000000\n");
    write_sysfs_file(card + "/hwmon/hwmon5/power1_cap", "100000000\n");
    write_sysfs_file(card + "/hwmon/hwmon5/fan1_input", "2750\n");
    write_sysfs_file(card + "/hwmon/hwmon5/freq1_label", "sclk\n");
    write_sysfs_file(card + "/hwmon/hwmon5/freq1_input", "2750000000\n");
    write_sysfs_file(card + "/hwmon/hwmon5/freq2_label", "mclk\n");
    write_sysfs_file(card + "/hwmon/hwmon5/freq2_input", "875000000\n");
    write_sysfs_file(card + "/mem_info_vram_total", "8573157376\n");
    write_sysfs_file(card + "/mem_info_vis_vram_total", "8573157376\n");
    write_sysfs_file(card + "/mem_info_gtt_total", "33655590912\n");
    write_sysfs_file(card + "/mem_info_vram_used", "605900800\n");
    write_sysfs_file(card + "/mem_info_gtt_used", "100691968\n");
    write_sysfs_file(card + "/gpu_busy_percent", "17\n");
    write_sysfs_file(card + "/mem_busy_percent", "3\n");
    write_sysfs_file(card + "/current_link_speed", "16.0 GT/s PCIe\n");
    write_sysfs_file(card + "/current_link_width", "16\n");

    const GpuIdentity identity = read_gpu_identity(root + "/class/drm");
    check(identity.present, "fixture GPU is present");
    check(identity.vendor_id == 0x1002 && identity.device_id == 0x73ff,
          "fixture GPU parses PCI 1002:73ff");
    check(identity.is_rx6600(), "fixture GPU is recognized as an RX 6600");
    check(identity.driver == "amdgpu", "fixture GPU parses the amdgpu driver");
    check(identity.card_node == "card0", "fixture GPU parses card0");
    check(identity.render_node == "renderD128",
          "fixture GPU pairs renderD128 by PCI slot");
    check(identity.hwmon_node == "hwmon5" && identity.hwmon_name == "amdgpu",
          "fixture GPU parses the hwmon node and chip name");
    check(identity.vram_total_bytes == 8573157376ull, "fixture GPU parses VRAM total");
    check(identity.gtt_total_bytes == 33655590912ull, "fixture GPU parses GTT total");
    check(identity.fields.field_measured(GpuField::PciId) &&
              identity.fields.field_measured(GpuField::VramTotal),
          "fixture GPU marks parsed fields measured");

    const GpuTelemetry telemetry = read_gpu_telemetry(identity);
    check(telemetry.present, "fixture GPU telemetry is present");
    check(telemetry.temp_edge_c.has_value() && *telemetry.temp_edge_c == 38.0,
          "fixture GPU edge temperature is exactly 38.0 C");
    check(telemetry.temp_junction_c.has_value() && *telemetry.temp_junction_c == 39.0,
          "fixture GPU junction temperature is exactly 39.0 C");
    check(telemetry.temp_mem_c.has_value() && *telemetry.temp_mem_c == 40.0,
          "fixture GPU memory temperature is exactly 40.0 C");
    check(telemetry.gpu_busy_percent.has_value() && *telemetry.gpu_busy_percent == 17,
          "fixture GPU busy is exactly 17 %");
    check(telemetry.vram_used_bytes.has_value() && *telemetry.vram_used_bytes == 605900800ull,
          "fixture GPU VRAM used is exactly 605900800");
    check(telemetry.power_watts.has_value() && std::fabs(*telemetry.power_watts - 3.0) < 1e-9,
          "fixture GPU power is exactly 3.0 W");
    check(telemetry.fan_rpm.has_value() && *telemetry.fan_rpm == 2750,
          "fixture GPU fan is exactly 2750 rpm");
    check(telemetry.sclk_mhz.has_value() && *telemetry.sclk_mhz == 2750,
          "fixture GPU sclk is exactly 2750 MHz");
    check(telemetry.mclk_mhz.has_value() && *telemetry.mclk_mhz == 875,
          "fixture GPU mclk is exactly 875 MHz");
    check(telemetry.pcie_link_width.has_value() && *telemetry.pcie_link_width == 16,
          "fixture GPU PCIe width is exactly 16");
    check(telemetry.pcie_link_speed == "16.0 GT/s PCIe",
          "fixture GPU PCIe speed is preserved");

    /* Absent tree: typed NODATA, never an invented zero. */
    const GpuIdentity absent = read_gpu_identity("/nonexistent/cyber-harness/drm");
    check(!absent.present && absent.state == "NODATA:gpu-absent",
          "an absent DRM tree is NODATA:gpu-absent");
    check(absent.fields.field_nodata(GpuField::VramTotal),
          "an absent GPU leaves VRAM NODATA");
    const GpuTelemetry absent_tel = read_gpu_telemetry("/nonexistent/cyber-harness/drm");
    check(!absent_tel.present && !absent_tel.temp_edge_c.has_value() &&
              absent_tel.state == "NODATA:gpu-absent",
          "an absent DRM tree yields no fabricated telemetry");

    /* A card node without vendor/device: present but identity-unreadable. */
    const std::string root2 = (g_scratch / "gpu_sysfs_unreadable").string();
    write_sysfs_file(root2 + "/class/drm/card0/device/uevent", "DRIVER=amdgpu\n");
    const GpuIdentity unreadable = read_gpu_identity(root2 + "/class/drm");
    check(unreadable.present && unreadable.state == "NODATA:gpu-identity-unreadable",
          "a card without vendor/device is NODATA:gpu-identity-unreadable");
    check(!unreadable.is_amd() && !unreadable.is_rx6600(),
          "an unreadable identity is never claimed as AMD/RX 6600");

    /* VRAM pressure reaches the production thermal admission path. */
    const std::string hot_root = (g_scratch / "gpu_vram_pressure").string();
    const std::string hot_card = hot_root + "/class/drm/card0/device";
    write_sysfs_file(hot_card + "/vendor", "0x1002\n");
    write_sysfs_file(hot_card + "/device", "0x73ff\n");
    write_sysfs_file(hot_card + "/uevent", "DRIVER=amdgpu\nPCI_SLOT_NAME=0000:0c:00.0\n");
    write_sysfs_file(hot_card + "/hwmon/hwmon0/temp1_input", "50000\n");
    write_sysfs_file(hot_card + "/mem_info_vram_total", "8589934592\n");
    write_sysfs_file(hot_card + "/mem_info_vram_used", "8480000000\n");
    reset_thermal_energy_state();
    const ThermalEnergySample pressured = sample_thermal_energy(hot_root);
    check(pressured.vram_pressure, "93 % VRAM used is flagged as VRAM pressure");
    check(!pressured.hard_thermal_lockout,
          "VRAM pressure never fabricates a thermal lockout");
    const ThermalAdmission pressured_admission = thermal_admission(pressured);
    check(pressured_admission.stepdown && pressured_admission.local_gpu_allowed,
          "VRAM pressure steps down but keeps the resident GPU");
    check(pressured_admission.local_concurrency_cap == 4 &&
              pressured_admission.local_batch_cap == 2,
          "VRAM pressure applies the 4/2 concurrency actuator");

    /* Live probe on this host: a measurement or a typed NODATA. */
    const GpuIdentity live = read_gpu_identity();
    if (live.present) {
        check(live.state == "MEASURED" || live.state.rfind("NODATA:", 0) == 0,
              "live GPU state is MEASURED or typed NODATA");
        std::printf("  live gpu: %04x:%04x %s driver=%s vram=%llu\n", live.vendor_id,
                    live.device_id, live.card_node.c_str(), live.driver.c_str(),
                    static_cast<unsigned long long>(live.vram_total_bytes));
        if (live.is_rx6600()) {
            check(live.vram_total_bytes > 0, "live RX 6600 reports a positive VRAM total");
            check(live.fields.field_measured(GpuField::Hwmon),
                  "live RX 6600 exposes an amdgpu hwmon node");
        }
        const GpuTelemetry live_tel = read_gpu_telemetry(live);
        if (live_tel.temp_edge_c.has_value()) {
            check(*live_tel.temp_edge_c >= 0.0 && *live_tel.temp_edge_c <= 110.0,
                  "live GPU edge temperature is plausible");
        }
        if (live_tel.vram_used_bytes.has_value() &&
            live.fields.field_measured(GpuField::VramTotal)) {
            check(*live_tel.vram_used_bytes <= live.vram_total_bytes,
                  "live VRAM used does not exceed VRAM total");
        }
    } else {
        check(live.state.rfind("NODATA:", 0) == 0,
              "a host without a GPU reports typed NODATA");
    }

#if defined(__SANITIZE_ADDRESS__)
    /* The live Vulkan probe dlopens the host Mesa/RADV ICD.  That external
     * driver starts a thread whose pthread_once/TLS allocation is retained at
     * process exit (measured ASan LSan 2 x 256 bytes, stack frames only in
     * libvulkan_radeon/LLVM; dlclose then makes LSan misattribute the PCs to
     * the harness image).  It is not harness memory, and the harness cannot
     * free it; report the sanitizer-only incompatibility as typed NODATA and
     * keep exercising the JSON/consumer paths with the absent-device shape.
     * Native keeps the real live Vulkan measurement. */
    VulkanDeviceInfo vulkan;
    vulkan.state = "NODATA:vulkan-external-driver-leak-incompatible-with-asan";
    std::printf("  [NODATA] live Vulkan probe skipped under ASan: %s\n", vulkan.state.c_str());
#else
    const VulkanDeviceInfo vulkan = probe_vulkan_device();
#endif
    if (vulkan.available) {
        check(!vulkan.device_name.empty(), "live Vulkan device has a name");
        if (vulkan.preferred_match) {
            check(vulkan.device_local_bytes > 0,
                  "the preferred Vulkan device reports device-local memory");
        }
        if (live.present && vulkan.preferred_match) {
            check(vulkan.vendor_id == live.vendor_id && vulkan.device_id == live.device_id,
                  "Vulkan identity agrees with the DRM sysfs identity");
        }
        if (vulkan.is_rx6600()) {
            check(vulkan.device_name.find("RX 6600") != std::string::npos,
                  "the RX 6600 is named by the Vulkan driver");
            check(!vulkan.driver_name.empty() && !vulkan.driver_info.empty(),
                  "the RX 6600 reports driver name and Mesa info");
        }
        std::printf("  live vulkan: %s driver=%s %s api=%s mem=%llu\n",
                    vulkan.device_name.c_str(), vulkan.driver_name.c_str(),
                    vulkan.driver_info.c_str(), vulkan.api_version_string.c_str(),
                    static_cast<unsigned long long>(vulkan.device_local_bytes));
    } else {
        check(vulkan.state.rfind("NODATA:", 0) == 0,
              "an absent Vulkan device is typed NODATA");
        std::printf("  live vulkan: %s\n", vulkan.state.c_str());
    }

    /* JSON is canonical and keeps NODATA as a typed string. */
    const std::string identity_json = gpu_identity_json(identity);
    check(identity_json.find("\"is_rx6600\":true") != std::string::npos,
          "identity JSON records is_rx6600");
    check(identity_json.find("\"pci_id\":\"1002:73ff\"") != std::string::npos,
          "identity JSON carries the exact PCI id");
    const std::string absent_json = gpu_identity_json(absent);
    check(absent_json.find("\"vram_total_bytes\":\"NODATA\"") != std::string::npos,
          "absent identity JSON serializes VRAM as NODATA");
    check(gpu_telemetry_json(telemetry).find("\"temp_edge_c\":38.0") != std::string::npos,
          "telemetry JSON carries the measured edge temperature");
    if (vulkan.available) {
        check(vulkan_device_json(vulkan).find("\"available\":true") != std::string::npos,
              "Vulkan JSON records availability");
    } else {
        check(vulkan_device_json(vulkan).find("\"available\":false") != std::string::npos,
              "Vulkan JSON records typed absence");
    }
    const std::string envelope_json = gpu_envelope_json(identity, telemetry, vulkan);
    check(envelope_json.find("\"identity\":{") != std::string::npos &&
              envelope_json.find("\"vulkan\":{") != std::string::npos,
          "envelope JSON composes identity and Vulkan");
    check(envelope_json.find("\"rdna2_profile\":{") != std::string::npos,
          "envelope JSON carries the RDNA2 profile for NAVI23");

    /* Per-process DRM attribution from an injected /proc tree. */
    const std::string proc_root = (g_scratch / "gpu_proc").string();
    write_sysfs_file(proc_root + "/100/comm", "gpu-client\n");
    write_sysfs_file(proc_root + "/100/fdinfo/3",
                     "drm-driver:\tamdgpu\ndrm-pdev:\t0000:0c:00.0\n"
                     "drm-total-vram:\t1024 KiB\ndrm-total-gtt:\t64 KiB\n"
                     "drm-engine-gfx:\t500 ns\n");
    write_sysfs_file(proc_root + "/100/fdinfo/4",
                     "drm-driver:\tamdgpu\ndrm-pdev:\t0000:0c:00.0\n"
                     "drm-total-vram:\t24 KiB\n");
    write_sysfs_file(proc_root + "/200/comm", "other-client\n");
    write_sysfs_file(proc_root + "/200/fdinfo/5",
                     "drm-driver:\tamdgpu\ndrm-pdev:\t0000:0d:00.0\n"
                     "drm-total-vram:\t4096 KiB\n");
    write_sysfs_file(proc_root + "/200/fdinfo/6", "not a drm client\n");

    const GpuProcessAttribution attribution =
        read_gpu_process_attribution("0000:0c:00.0", proc_root);
    check(attribution.measured && attribution.processes_read == 1,
          "only the DRM clients on the requested PCI slot are attributed");
    check(attribution.processes.size() == 1 && attribution.processes[0].pid == 100 &&
              attribution.processes[0].vram_kib == 1048 &&
              attribution.processes[0].gtt_kib == 64 &&
              attribution.processes[0].gfx_engine_ns == 500,
          "per-process VRAM/GTT/engine counters aggregate over the client's fds");
    check(attribution.processes[0].comm == "gpu-client",
          "per-process attribution carries the process name");
    check(attribution.total_vram_kib == 1048 && attribution.fdinfo_readable == 2,
          "attribution totals count only matching DRM fds");
    const GpuProcessAttribution none =
        read_gpu_process_attribution("0000:99:00.0", proc_root);
    check(!none.measured && none.state == "NODATA:no-drm-client-fdinfo",
          "no client on the requested slot is typed NODATA");
    const GpuProcessAttribution no_proc =
        read_gpu_process_attribution("", "/nonexistent/cyber-harness/proc");
    check(!no_proc.measured && no_proc.state == "NODATA:proc-unreadable",
          "an absent /proc root is typed NODATA:proc-unreadable");
    check(gpu_process_attribution_json(attribution).find(
              "\"vram_kib\":1048") != std::string::npos,
          "attribution JSON carries the aggregated VRAM");
}

void test_gpu_admission() {
    using namespace cyber::hardware;

    GpuIdentity identity;
    identity.present          = true;
    identity.state            = "MEASURED";
    identity.vendor_id        = 0x1002;
    identity.device_id        = 0x73ff;
    identity.vram_total_bytes = 8ull * 1024 * 1024 * 1024;
    identity.fields.mark_measured(GpuField::PciId);
    identity.fields.mark_measured(GpuField::VramTotal);

    GpuTelemetry telemetry;
    telemetry.present         = true;
    telemetry.temp_edge_c     = 45.0;
    telemetry.vram_used_bytes = 512ull * 1024 * 1024;

    GpuAdmissionRequest request;
    request.local_hour_24        = 12;
    request.requested_vram_bytes = 256ull * 1024 * 1024;
    request.requested_inflight  = 2;

    const GpuAdmission admit = admit_gpu_work(identity, telemetry, request);
    check(admit.verdict == GpuAdmissionVerdict::Admit && admit.gpu_allowed,
          "cool GPU with headroom admits work");
    check(admit.inflight_cap == 8, "admitted GPU keeps the full in-flight cap");
    check(admit.vram_headroom_bytes ==
              8ull * 1024 * 1024 * 1024 - 512ull * 1024 * 1024 - 512ull * 1024 * 1024,
          "admitted GPU reports measured VRAM headroom");

    GpuTelemetry unmeasured;
    unmeasured.present = true;
    const GpuAdmission nodata = admit_gpu_work(identity, unmeasured, request);
    check(nodata.verdict == GpuAdmissionVerdict::NoData && !nodata.gpu_allowed,
          "a VRAM request without measured VRAM is NoData, never Admit");
    check(nodata.state == "NODATA:vram-unmeasured",
          "unmeasured VRAM carries the typed reason");

    GpuAdmissionRequest huge = request;
    huge.requested_vram_bytes = 8ull * 1024 * 1024 * 1024;
    const GpuAdmission rejected = admit_gpu_work(identity, telemetry, huge);
    check(rejected.verdict == GpuAdmissionVerdict::Reject && !rejected.gpu_allowed,
          "a VRAM request above headroom is rejected");

    GpuTelemetry hot = telemetry;
    hot.temp_edge_c = 76.0;
    GpuAdmissionRequest residency;
    residency.local_hour_24 = 12;
    const GpuAdmission lockout = admit_gpu_work(identity, hot, residency);
    check(lockout.thermal_lockout && lockout.verdict == GpuAdmissionVerdict::Reject &&
              !lockout.gpu_allowed,
          "76 C is a hard GPU lockout");

    hot.temp_edge_c = 73.0;
    const GpuAdmission warm = admit_gpu_work(identity, hot, residency);
    check(warm.thermal_stepdown && warm.verdict == GpuAdmissionVerdict::StepDown &&
              warm.gpu_allowed,
          "73 C steps down but keeps the GPU");
    check(warm.inflight_cap == 2, "stepdown quarters the in-flight cap");

    GpuTelemetry full = telemetry;
    full.vram_used_bytes = 8480000000ull; /* ~98.8 % of 8 GiB */
    const GpuAdmission pressure = admit_gpu_work(identity, full, residency);
    check(pressure.vram_pressure && pressure.verdict == GpuAdmissionVerdict::StepDown,
          "VRAM pressure steps down a residency check");

    GpuAdmissionRequest night = residency;
    night.local_hour_24 = 22;
    const GpuAdmission quiet = admit_gpu_work(identity, telemetry, night);
    check(quiet.quiet_hours && quiet.verdict == GpuAdmissionVerdict::Reject &&
              !quiet.gpu_allowed,
          "quiet hours reject local GPU work by default");

    GpuPolicy exception;
    exception.gpu_allowed_in_quiet_hours = true;
    const GpuAdmission quiet_ok = admit_gpu_work(identity, telemetry, night, exception);
    check(quiet_ok.gpu_allowed, "an explicit quiet-hours exception admits the GPU");

    GpuAdmissionRequest unresolved = residency;
    unresolved.local_hour_24 = -1;
    const GpuAdmission clockless = admit_gpu_work(identity, telemetry, unresolved);
    check(clockless.quiet_hours_state == "NODATA:local-hour-unresolved",
          "an unresolved clock is a typed NODATA, not a safe hour");

    check(gpu_quiet_hours(22, 21, 9) && gpu_quiet_hours(3, 21, 9) &&
              !gpu_quiet_hours(12, 21, 9),
          "quiet hours wrap midnight");
    check(gpu_quiet_hours(12, 9, 17) && !gpu_quiet_hours(18, 9, 17),
          "quiet hours honour a daytime window");
    check(!gpu_quiet_hours(1, 5, 5), "start == end disables quiet hours");
}

void test_rdna2_profile() {
    using namespace cyber::hardware;

    GpuIdentity identity;
    identity.present   = true;
    identity.vendor_id = 0x1002;
    identity.device_id = 0x73ff;
    identity.fields.mark_measured(GpuField::PciId);

    const Rdna2Profile* profile = rdna2_profile_for(identity);
    check(profile != nullptr, "NAVI23 resolves an RDNA2 profile");
    if (profile != nullptr) {
        check(profile->gfx_target == "gfx1032", "RX 6600 maps to gfx1032");
        check(profile->wave_size == 32, "RDNA2 profile uses wave32");
        check(profile->pci_device_id == 0x73ff, "RDNA2 profile binds PCI 73ff");
    }
    GpuIdentity other;
    other.present   = true;
    other.vendor_id = 0x10de;
    other.device_id = 0x2684;
    check(rdna2_profile_for(other) == nullptr,
          "a non-NAVI23 device has no invented RDNA2 profile");

    Rdna2Profile base = rdna2_safe_default();
    check(base.llama_gpu_layers == 999 && base.llama_flash_attn,
          "the safe default offloads all layers with flash attention");
    check(base.llama_kv_type == "q8_0", "the safe default uses q8_0 KV cache");

    identity.vram_total_bytes = 8ull * 1024 * 1024 * 1024;
    identity.fields.mark_measured(GpuField::VramTotal);
    GpuTelemetry telemetry;
    telemetry.present         = true;
    telemetry.temp_edge_c     = 50.0;
    telemetry.vram_used_bytes = 7ull * 1024 * 1024 * 1024;
    const Rdna2Profile tight = rdna2_autotune(base, identity, telemetry);
    check(tight.llama_batch == 128 && tight.llama_ubatch == 32 &&
              tight.llama_threads == 4,
          "under 1 GiB headroom shrinks batch/ubatch/threads");
    check(tight.tune_state == "MODEL:autotuned-from-measured-vram",
          "autotune is labeled MODEL, not a measurement");

    telemetry.vram_used_bytes = 1ull * 1024 * 1024 * 1024;
    telemetry.temp_edge_c     = 75.0;
    const Rdna2Profile hot = rdna2_autotune(base, identity, telemetry);
    check(hot.llama_threads <= 4 && hot.llama_batch <= 256,
          "a hot GPU shrinks threads and batch");
    check(hot.tune_state == "MODEL:autotuned-thermal",
          "thermal autotune is labeled MODEL");

    telemetry.temp_edge_c = 50.0;
    const GpuOffloadPlan full =
        plan_llama_offload(identity, telemetry, 1ull * 1024 * 1024 * 1024,
                           16ull * 1024 * 1024, 32);
    check(full.admissible && full.gpu_layers == 32,
          "a small model offloads every layer");
    check(full.state == "MODEL:full-offload-fits",
          "the full offload plan is labeled MODEL");

    telemetry.vram_used_bytes = 7900ull * 1024 * 1024;
    const GpuOffloadPlan none =
        plan_llama_offload(identity, telemetry, 1ull * 1024 * 1024 * 1024,
                           16ull * 1024 * 1024, 32);
    check(!none.admissible && none.gpu_layers == 0,
          "with no headroom no layer is claimed to fit");

    GpuTelemetry unmeasured;
    unmeasured.present = true;
    const GpuOffloadPlan nodata =
        plan_llama_offload(identity, unmeasured, 1ull * 1024 * 1024 * 1024, 0, 32);
    check(!nodata.admissible && nodata.state == "NODATA:vram-unmeasured",
          "an unmeasured VRAM plan is typed NODATA");

    const std::string flags = rdna2_llama_flags(base);
    check(flags.find("--n-gpu-layers 999") != std::string::npos &&
              flags.find("--flash-attn") != std::string::npos &&
              flags.find("--cache-type-k q8_0") != std::string::npos,
          "llama flags carry layers, flash attention and KV type");
    check(rdna2_llama_env(base, 0).find("GGML_VK_VISIBLE_DEVICES=0") != std::string::npos,
          "llama env selects the Vulkan device");
    check(rdna2_llama_env(base, 0xFFFFFFFFu).find("GGML_VK_VISIBLE_DEVICES") ==
              std::string::npos,
          "an unknown Vulkan index emits no device selection");
    check(rdna2_profile_json(base).find("\"gfx_target\":\"gfx1032\"") !=
              std::string::npos,
          "profile JSON carries the gfx target");
}

} // namespace

int main(int argc, char** argv) {
    if (argc > 1 && std::strcmp(argv[1], "--isa-probe") == 0) return isa_probe_child();

    test_detection();
    test_unknown_caps();
    test_receipt();
    test_dispatch_counters();
    test_flags_ladder();
    test_dispatch_ladder();
    test_persistence();
    test_isa_dispatch_truth();
    test_physical_core_mask();
    test_cache_geometry_probe();
    test_thermal_energy_probe();
    test_u14_thermal_energy_governor();
    test_gpu_envelope();
    test_gpu_admission();
    test_rdna2_profile();
    test_roofline();

    std::printf("\n=== test_hardware summary: %d passed, %d failed ===\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
