// W2-AST lane tests for the HPC memory/IO + struct-layout planes
// (Plan 30 REQ-30-09/28, P1/P6).
//
// Proven here from real calls:
//   (c) Struct layout plane:
//       - cyber/hpc_kg.hpp parser: a hot atomic field sharing a 64B line with a
//         sibling is flagged; fields separated onto their own lines are not;
//         padding and cache-line straddle are reported as typed findings.
//       - cyber/community_drift.hpp FS plane: the exact WriteHot/ReadMostly
//         domain pair on one line is flagged and the same pair on separate
//         lines is not; straddling fields are counted.
//   (d) PMU absence: a permission-blocked perf_event_open (real seccomp filter
//       denying the syscall with EPERM) reports NODATA:pmu-paranoid with every
//       counter left at zero - never a fabricated 0 that reads as measured.
//       With synthetic counters/traffic injected, the roofline arithmetic is
//       exact against a hand-computed reference.
//
// NODATA notes: on a host without perf permission the live read is the typed
// absence; on this host perf_event_paranoid may allow it, in which case the
// real read is asserted to be either OK or a typed NODATA (never a silent 0).

#include "cyber/community_drift.hpp"
#include "cyber/hpc_kg.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#if defined(__linux__)
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

using cyber::hpc::AntiPatternKind;
using cyber::hpc::DeepSymbolGraph;
using cyber::hpc::DeepSymbolGraphIngestor;
using cyber::hpc::KernelMemIoCount;
using cyber::hpc::MachineBalance;
using cyber::hpc::MemIoRawSample;
using cyber::hpc::MemIoSnapshot;
using cyber::hpc::MemIoStallClass;
using cyber::hpc::MemIoPolicyAction;
using cyber::hpc::PmuCounters;
using cyber::hpc::make_mem_io_snapshot;
using cyber::hpc::read_pmu_counters;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

bool starts_with_nodata(const std::string& s) {
    return s.rfind("NODATA:", 0) == 0;
}

bool pmu_all_zero(const PmuCounters& p) {
    return p.cycles == 0 && p.instructions == 0 && p.cache_references == 0 &&
           p.cache_misses == 0 && p.stalled_cycles_mem == 0;
}

// ===========================================================================
// (c) Struct layout plane - hpc parser
// ===========================================================================

const char* kLayoutFixture = R"CPP(
#pragma once
#include <atomic>
#include <cstdint>
#include <mutex>

namespace layout {

struct HotPair {
    std::atomic<uint64_t> write_hot;
    uint64_t              read_mostly;
};

struct Separated {
    alignas(64) std::atomic<uint64_t> write_hot;
    alignas(64) uint64_t              read_mostly;
};

struct Padded {
    uint8_t  a;
    uint64_t b;
    uint8_t  c;
};

struct Straddle {
    uint8_t  pad_head[60];
    uint32_t wide[2];
};

} // namespace layout
)CPP";

void test_hpc_struct_layout_plane() {
    std::printf("--- Test 1: HPC struct layout (false sharing / padding / straddle) ---\n");
    DeepSymbolGraph g;
    DeepSymbolGraphIngestor ing;
    ing.ingest_source(g, "layout_fixture.hpp", kLayoutFixture);

    // Two hot fields on the same 64B line are flagged.
    auto hot = g.find_by_qname("layout::HotPair");
    check(hot.has_value(), "parsed layout::HotPair");
    if (hot.has_value()) {
        const auto& lay = g.nodes[*hot].layout;
        check(lay.fields.size() == 2, "HotPair has two fields");
        if (lay.fields.size() == 2) {
            const auto& a = lay.fields[0];
            const auto& b = lay.fields[1];
            check(a.name == "write_hot" && a.is_atomic_or_mutex,
                  "write_hot is typed as an atomic/mutex (mutable) field");
            check(b.name == "read_mostly" && !b.is_atomic_or_mutex,
                  "read_mostly is a plain read-mostly field");
            check(a.byte_offset / 64u == b.byte_offset / 64u,
                  "write_hot and read_mostly sit on the same 64B line");
        }
        check(lay.has_false_sharing_risk, "HotPair flagged for false sharing");
    }
    bool hot_ap = false;
    for (const auto& ap : g.antipatterns) {
        if (ap.kind == AntiPatternKind::FalseSharingRisk &&
            ap.symbol_qname == "layout::HotPair") {
            hot_ap = true;
        }
    }
    check(hot_ap, "typed FalseSharingRisk antipattern emitted for HotPair");

    // Fields on separate lines are not flagged.
    auto sep = g.find_by_qname("layout::Separated");
    check(sep.has_value(), "parsed layout::Separated");
    if (sep.has_value()) {
        const auto& lay = g.nodes[*sep].layout;
        check(lay.fields.size() == 2, "Separated has two fields");
        if (lay.fields.size() == 2) {
            check(lay.fields[0].byte_offset / 64u != lay.fields[1].byte_offset / 64u,
                  "alignas(64) puts the two fields on different 64B lines");
        }
        check(!lay.has_false_sharing_risk,
              "Separated is not flagged (no shared line)");
    }
    bool sep_ap = false;
    for (const auto& ap : g.antipatterns) {
        if (ap.kind == AntiPatternKind::FalseSharingRisk &&
            ap.symbol_qname == "layout::Separated") {
            sep_ap = true;
        }
    }
    check(!sep_ap, "no FalseSharingRisk antipattern for Separated");

    // Padding is typed and exact: a@0, b@8 (7B internal pad), c@16, tail 7.
    auto pad = g.find_by_qname("layout::Padded");
    check(pad.has_value(), "parsed layout::Padded");
    if (pad.has_value()) {
        const auto& lay = g.nodes[*pad].layout;
        check(lay.fields.size() == 3, "Padded has three fields");
        check(lay.internal_padding_bytes == 7, "Padded internal padding is 7 bytes");
        check(lay.tail_padding_bytes == 7, "Padded tail padding is 7 bytes");
        check(lay.total_size_bytes == 24, "Padded total size is 24 bytes");
        check(lay.max_align_bytes == 8, "Padded max alignment is 8 bytes");
        if (lay.fields.size() == 3) {
            check(lay.fields[1].padding_before == 7 && lay.fields[1].byte_offset == 8,
                  "field b is typed with 7B padding before it at offset 8");
            check(lay.fields[2].byte_offset == 16, "field c is at offset 16");
        }
    }

    // Straddle is a typed finding, not a bare count.
    auto str = g.find_by_qname("layout::Straddle");
    check(str.has_value(), "parsed layout::Straddle");
    if (str.has_value()) {
        const auto& lay = g.nodes[*str].layout;
        check(lay.straddle_field_count == 1, "Straddle counts exactly one straddling field");
        check(lay.cache_line_span == 2, "Straddle spans two 64B lines");
        bool field_typed = false;
        for (const auto& f : lay.fields) {
            if (f.name == "wide" && f.straddles_cache_line) field_typed = true;
        }
        check(field_typed, "the straddling field itself carries straddles_cache_line");
    }
    bool straddle_ap = false;
    for (const auto& ap : g.antipatterns) {
        if (ap.kind == AntiPatternKind::CacheLineStraddle &&
            ap.symbol_qname.find("layout::Straddle") == 0) {
            straddle_ap = true;
        }
    }
    check(straddle_ap, "typed CacheLineStraddle antipattern emitted for Straddle");
    check(std::string(cyber::hpc::antipattern_kind_name(AntiPatternKind::CacheLineStraddle)) ==
              "cache_line_straddle",
          "straddle finding has a canonical type name");
    check(std::string(cyber::hpc::antipattern_kind_name(AntiPatternKind::FalseSharingRisk)) ==
              "false_sharing_risk",
          "false-sharing finding has a canonical type name");

    std::printf("    HotPair fields=%zu fs=%d | Separated fs=%d | Padded size=%u pad=%u/%u | Straddle span=%u\n",
                hot.has_value() ? g.nodes[*hot].layout.fields.size() : 0u,
                hot.has_value() ? static_cast<int>(g.nodes[*hot].layout.has_false_sharing_risk) : -1,
                sep.has_value() ? static_cast<int>(g.nodes[*sep].layout.has_false_sharing_risk) : -1,
                pad.has_value() ? g.nodes[*pad].layout.total_size_bytes : 0u,
                pad.has_value() ? g.nodes[*pad].layout.internal_padding_bytes : 0u,
                pad.has_value() ? g.nodes[*pad].layout.tail_padding_bytes : 0u,
                str.has_value() ? g.nodes[*str].layout.cache_line_span : 0u);
}

// ===========================================================================
// (c) Struct layout plane - FS domain detector (WriteHot / ReadMostly)
// ===========================================================================

void test_fs_domain_plane() {
    std::printf("--- Test 2: FS plane (WriteHot + ReadMostly domains) ---\n");
    using cyber::uscwm::analyze_false_sharing;
    using cyber::uscwm::FieldDomain;
    using cyber::uscwm::StructFieldLayout;

    const std::vector<StructFieldLayout> packed = {
        {"hot", 0, 8, FieldDomain::WriteHot},
        {"cold", 8, 8, FieldDomain::ReadMostly}};
    auto r = analyze_false_sharing(packed);
    check(r.conflict_lines == 1, "one conflicting 64B line for packed pair");
    check(r.conflict_pairs == 1, "one conflicting pair for packed pair");
    check(!r.conflicts.empty() && r.conflicts[0].field_a == 0 && r.conflicts[0].field_b == 1,
          "the pair names the two fields");
    check(!r.conflicts.empty() && r.conflicts[0].domain_a == FieldDomain::WriteHot &&
              r.conflicts[0].domain_b == FieldDomain::ReadMostly,
          "the pair names the WriteHot/ReadMostly domains");

    const std::vector<StructFieldLayout> separated = {
        {"hot", 0, 8, FieldDomain::WriteHot},
        {"cold", 64, 8, FieldDomain::ReadMostly}};
    auto rs = analyze_false_sharing(separated);
    check(rs.conflict_lines == 0 && rs.conflict_pairs == 0,
          "WriteHot/ReadMostly on separate lines is not flagged");

    const std::vector<StructFieldLayout> readonly = {
        {"x", 0, 8, FieldDomain::ReadMostly},
        {"y", 8, 8, FieldDomain::ReadMostly}};
    auto rr = analyze_false_sharing(readonly);
    check(rr.conflict_lines == 0 && rr.conflict_pairs == 0,
          "ReadMostly/ReadMostly on one line is not flagged");

    const std::vector<StructFieldLayout> straddle = {
        {"wide", 60, 8, FieldDomain::ReadMostly}};
    auto rst = analyze_false_sharing(straddle);
    check(rst.straddling_fields == 1, "a field crossing a line boundary is counted as straddling");

    std::printf("    packed conflicts=%u pairs=%u | separated=%u | read-only=%u | straddling=%u\n",
                r.conflict_lines, r.conflict_pairs, rs.conflict_lines, rr.conflict_lines,
                rst.straddling_fields);
}

// ===========================================================================
// (d) PMU absence - real seccomp denial of perf_event_open
// ===========================================================================

struct PmuProbe {
    char     status[64];
    uint64_t cycles;
    uint64_t instructions;
    uint64_t cache_references;
    uint64_t cache_misses;
    uint64_t stalled;
    uint8_t  ok;
};

PmuProbe probe_pmu_under_seccomp() {
    PmuProbe probe{};
    std::memset(&probe, 0, sizeof(probe));
#if defined(__linux__) && defined(SYS_perf_event_open)
    int fds[2];
    if (::pipe(fds) != 0) {
        std::snprintf(probe.status, sizeof(probe.status), "%s", "SETUP:pipe-failed");
        return probe;
    }
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::close(fds[0]);
        PmuProbe child{};
        std::memset(&child, 0, sizeof(child));
        struct sock_filter filter[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                     static_cast<uint32_t>(offsetof(struct seccomp_data, nr))),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                     static_cast<uint32_t>(SYS_perf_event_open), 0, 1),
            BPF_STMT(BPF_RET | BPF_K,
                     SECCOMP_RET_ERRNO | (static_cast<uint32_t>(EPERM) & SECCOMP_RET_DATA)),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog {
            static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0])), filter
        };
        const bool armed =
            ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
            ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
        if (!armed) {
            std::snprintf(child.status, sizeof(child.status), "%s", "SETUP:seccomp-unavailable");
            (void)!::write(fds[1], &child, sizeof(child));
            ::close(fds[1]);
            ::_exit(2);
        }
        const PmuCounters pc = read_pmu_counters();
        std::snprintf(child.status, sizeof(child.status), "%s", pc.status.c_str());
        child.cycles = pc.cycles;
        child.instructions = pc.instructions;
        child.cache_references = pc.cache_references;
        child.cache_misses = pc.cache_misses;
        child.stalled = pc.stalled_cycles_mem;
        child.ok = pc.ok ? 1 : 0;
        (void)!::write(fds[1], &child, sizeof(child));
        ::close(fds[1]);
        ::_exit(0);
    }
    ::close(fds[1]);
    size_t got = 0;
    while (got < sizeof(probe)) {
        const ssize_t n = ::read(fds[0], reinterpret_cast<char*>(&probe) + got,
                                 sizeof(probe) - got);
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    ::close(fds[0]);
    int wstatus = 0;
    (void)::waitpid(pid, &wstatus, 0);
    if (got != sizeof(probe)) {
        std::snprintf(probe.status, sizeof(probe.status), "%s", "SETUP:no-child-report");
    }
#endif
    return probe;
}

void test_pmu_absence() {
    std::printf("--- Test 3: PMU absence is typed, never a fabricated 0 ---\n");

    // Live read on this host: either real counters, or a typed NODATA.
    const PmuCounters live = read_pmu_counters();
    check(live.ok || starts_with_nodata(live.status),
          "live PMU read is either OK or NODATA:<reason>");
    if (!live.ok) {
        check(pmu_all_zero(live), "unavailable PMU leaves every counter at zero");
    } else {
        check(live.status == "OK", "permitted PMU read reports OK");
    }
    std::printf("    live PMU: ok=%d status=%s cycles=%llu misses=%llu\n",
                live.ok ? 1 : 0, live.status.c_str(),
                static_cast<unsigned long long>(live.cycles),
                static_cast<unsigned long long>(live.cache_misses));

    // Blocked path: a real seccomp filter denies perf_event_open with EPERM.
    const PmuProbe blocked = probe_pmu_under_seccomp();
    if (std::strncmp(blocked.status, "SETUP:", 6) == 0) {
        std::printf("    NODATA: seccomp probe not armed on this host (%s)\n", blocked.status);
        check(false, "seccomp probe must arm on Linux to prove the blocked PMU path");
    } else {
        check(std::string(blocked.status) == "NODATA:pmu-paranoid",
              "permission-blocked PMU reports exactly NODATA:pmu-paranoid");
        check(blocked.ok == 0, "blocked PMU is not marked OK");
        check(blocked.cycles == 0 && blocked.instructions == 0 &&
                  blocked.cache_references == 0 && blocked.cache_misses == 0 &&
                  blocked.stalled == 0,
              "blocked PMU counters are all zero (typed absence, never a fake measurement)");
        std::printf("    blocked PMU: status=%s misses=%llu (ok=0)\n",
                    blocked.status, static_cast<unsigned long long>(blocked.cache_misses));
    }
}

// ===========================================================================
// (d) Roofline arithmetic against a hand-computed reference
// ===========================================================================

void test_roofline_exactness() {
    std::printf("--- Test 4: roofline arithmetic vs hand-computed reference ---\n");
    cyber::hardware::HardwareCaps caps{};
    caps.avx2 = true;
    caps.fma = true;
    caps.physical_cores = 8;
    caps.max_freq_mhz = 1000;
    caps.total_ram_bytes = 16ull << 30;
    caps.caches[static_cast<size_t>(cyber::hardware::CacheId::L1d)] = {32768, 64, 8, 1, true};
    caps.caches[static_cast<size_t>(cyber::hardware::CacheId::L2)]  = {1u << 20, 64, 8, 1, true};
    caps.caches[static_cast<size_t>(cyber::hardware::CacheId::L3)]  = {32u << 20, 64, 16, 1, true};

    MemIoRawSample prev{};
    MemIoRawSample cur{};
    prev.ts_ns = 1'000'000;
    cur.ts_ns = prev.ts_ns + 250'000'000; // exactly 0.25 s
    prev.io_ok = true;
    cur.io_ok = true;
    prev.rchar = 100;
    cur.rchar = 500;
    cur.wchar = 200;
    cur.read_bytes = 300;
    cur.write_bytes = 50;
    cur.syscr = 7;
    cur.syscw = 3;

    // PMU is absent: zero misses, typed reason.
    cur.pmu_ok = false;
    cur.pmu_status = "NODATA:pmu-paranoid";
    cur.pmu_cache_misses = 0;

    const std::vector<KernelMemIoCount> kernels = {
        {"k_touch", 500'000'000ull, 125'000'000ull, true, 1024ull},
        {"k_big",   1'000'000'000ull, 2'000'000'000ull, true, 2ull << 20},
    };
    const MemIoSnapshot snap = make_mem_io_snapshot(prev, cur, kernels, caps, 64.0);

    // Hand-computed: peak = 8 cores * 1000 MHz * 16 flop/cycle / 1e9 = 128 GFLOP/s.
    check(snap.delta.valid, "delta window is valid");
    check(snap.delta.window_seconds == 0.25, "window is exactly 0.25 s");
    check(snap.balance.peak_gflops == 128.0, "peak GFLOP/s is exactly 128 (MODEL)");
    check(snap.balance.peak_gbps == 64.0, "peak GB/s is the measured 64");
    check(snap.balance.balance_flops_per_byte == 2.0, "machine balance is exactly 2.0 flop/byte");
    check(snap.balance.state == "OK", "machine balance state is OK");
    check(snap.balance.flops_basis == "MODEL:cores*max_freq*lanes",
          "FLOP/s basis is labelled MODEL");
    check(snap.balance.bandwidth_basis == "MEASURED:roofline-probe",
          "bandwidth basis is labelled MEASURED");

    check(snap.kernels.size() == 2, "two roofline points");
    if (snap.kernels.size() == 2) {
        const auto& k0 = snap.kernels[0];
        // 500e6 B / 0.25 s / 1e9 = 2.0 GB/s; 125e6 ops / 0.25 s / 1e9 = 0.5 Gop/s;
        // 125e6 / 500e6 = 0.25 op/B.
        check(k0.gbps == 2.0 && k0.gops == 0.5 && k0.arithmetic_intensity == 0.25,
              "k_touch gbps/gops/intensity match the hand computation exactly");
        check(k0.cache_level == 1, "1 KiB working set is typed L1d");
        check(k0.state == "MEASURED", "k_touch is MEASURED");

        const auto& k1 = snap.kernels[1];
        // 1e9 B / 0.25 s / 1e9 = 4.0 GB/s; 2e9 ops / 0.25 s / 1e9 = 8.0 Gop/s;
        // 2e9 / 1e9 = 2.0 op/B.
        check(k1.gbps == 4.0 && k1.gops == 8.0 && k1.arithmetic_intensity == 2.0,
              "k_big gbps/gops/intensity match the hand computation exactly");
        check(k1.cache_level == 3, "2 MiB working set is typed L3 (above measured L2)");
    }

    // Aggregate: (125e6 + 2e9) ops / (500e6 + 1e9) B = 1.41666.. < 2.0 balance.
    const double ref_ai = 2125000000.0 / 1500000000.0;
    check(snap.classification.intensity_measured, "aggregate intensity is measured");
    check(snap.classification.arithmetic_intensity == ref_ai,
          "aggregate arithmetic intensity is exact");
    check(snap.classification.machine_balance == 2.0,
          "classification uses the exact machine balance");
    check(snap.classification.cls == MemIoStallClass::MemoryBound,
          "intensity below balance classifies memory-bound");
    check(snap.classification.label == "memory-bound", "classification label is memory-bound");
    check(snap.recommendation.action == MemIoPolicyAction::ReduceWorkers &&
              snap.recommendation.action_name == "reduce_workers",
          "memory-bound recommends reduce_workers");
    check(snap.recommendation.advisory_only, "recommendation is advisory only");

    // PMU absence is carried, not laundered into a measurement.
    check(!snap.sample.pmu_ok && snap.sample.pmu_status == "NODATA:pmu-paranoid",
          "snapshot keeps the typed PMU absence");
    check(snap.sample.pmu_cache_misses == 0,
          "absent PMU misses stay zero and are not claimed as measured");
    check(snap.payload.find("pmu=NODATA:pmu-paranoid,0,0,0,0") != std::string::npos,
          "payload records the typed PMU absence");
    check(snap.sha256.size() == 64, "snapshot SHA-256 is 64 hex chars");

    // Injected synthetic PMU counters flow through verbatim.
    MemIoRawSample cur_pmu = cur;
    cur_pmu.pmu_ok = true;
    cur_pmu.pmu_status = "OK";
    cur_pmu.pmu_cycles = 1000;
    cur_pmu.pmu_instructions = 500;
    cur_pmu.pmu_cache_references = 40;
    cur_pmu.pmu_cache_misses = 7;
    cur_pmu.pmu_stalled_cycles_mem = 3;
    const MemIoSnapshot snap_pmu = make_mem_io_snapshot(prev, cur_pmu, kernels, caps, 64.0);
    check(snap_pmu.sample.pmu_ok && snap_pmu.sample.pmu_cycles == 1000 &&
              snap_pmu.sample.pmu_instructions == 500 &&
              snap_pmu.sample.pmu_cache_misses == 7 &&
              snap_pmu.sample.pmu_stalled_cycles_mem == 3,
          "injected PMU counters are preserved exactly");
    check(snap_pmu.payload.find("pmu=OK,1000,500,7,3") != std::string::npos,
          "payload records the injected counters");

    // Determinism: identical inputs -> identical digest.
    const MemIoSnapshot again = make_mem_io_snapshot(prev, cur, kernels, caps, 64.0);
    check(again.sha256 == snap.sha256, "identical inputs produce the identical SHA-256");

    std::printf("    balance: %.1f GFLOP/s (MODEL) / %.1f GB/s (MEASURED) = %.3f flop/byte\n",
                snap.balance.peak_gflops, snap.balance.peak_gbps,
                snap.balance.balance_flops_per_byte);
    std::printf("    k_touch: %.3f GB/s %.3f Gop/s AI %.3f | k_big: %.3f GB/s %.3f Gop/s AI %.3f\n",
                snap.kernels[0].gbps, snap.kernels[0].gops,
                snap.kernels[0].arithmetic_intensity, snap.kernels[1].gbps,
                snap.kernels[1].gops, snap.kernels[1].arithmetic_intensity);
    std::printf("    aggregate AI %.6f vs balance %.3f -> %s\n",
                snap.classification.arithmetic_intensity,
                snap.classification.machine_balance, snap.classification.label.c_str());
    (void)MachineBalance{};
}

} // namespace

int main() {
    test_hpc_struct_layout_plane();
    test_fs_domain_plane();
    test_pmu_absence();
    test_roofline_exactness();
    std::printf("\n=== test_hpc_mem_io summary: %d passed, %d failed ===\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
