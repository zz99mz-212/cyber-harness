// U30 PMU feedback cut-wire (Plan 31 Wave 8, REQ-31-50, CW_31_08).
//
// This translation unit installs a counting global allocator (counter storage
// in include/cyber/alloc_guard.hpp) and verifies:
//   1. the PMU opens (or is typed NODATA, never a fake zero);
//   2. the ipc() contract: 0.0 only for absent/zero-cycle measurements;
//   3. TMA-L1 classification is typed absence when counters are unavailable;
//   4. CW_31_08: random pointer-chase LLC misses > 5x sequential stride-1 when
//      the PMU is permitted, else nullopt + "NODATA:pmu-paranoid";
//   5. PmuScope::read()/ipc()/classify_tma_l1() perform 0 heap allocations,
//      with a live negative control (a silent std::string MUST be counted);
//   6. two repeated scope pairs expose the same counter set and LLC ordering
//      (magnitudes may differ);
//   7. a seccomp filter that denies perf_event_open with EPERM produces the
//      paranoid branch for real (last test: the filter is irreversible).
//
// Build (private dir; this lane does not edit the Makefile):
//   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off
//       -Wall -Wextra -Werror -Iinclude
//       tests/test_pmu_feedback.cpp src/hw/pmu_feedback.cpp
//       -o /tmp/opencode/p31l85_build/test_pmu_feedback

#include "cyber/alloc_guard.hpp"
#include "cyber/pmu_feedback.hpp"
#include "cyber/pmu_synth.hpp"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <string>
#include <vector>

#if defined(__linux__)
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

/* ============================================================================
 * Counting global allocator (test binary only).
 * ========================================================================== */
void* operator new(std::size_t sz) {
    ++cyber::test::g_tl_alloc_count;
    cyber::test::g_tl_alloc_bytes += sz;
    void* p = std::malloc(sz == 0 ? 1 : sz);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}

void* operator new[](std::size_t sz) { return ::operator new(sz); }

void* operator new(std::size_t sz, std::align_val_t al) {
    ++cyber::test::g_tl_alloc_count;
    cyber::test::g_tl_alloc_bytes += sz;
    const std::size_t alignment = static_cast<std::size_t>(al);
    const std::size_t rounded   = ((sz == 0 ? 1 : sz) + alignment - 1) / alignment * alignment;
    void* p                     = std::aligned_alloc(alignment, rounded);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}

void* operator new[](std::size_t sz, std::align_val_t al) { return ::operator new(sz, al); }

void* operator new(std::size_t sz, const std::nothrow_t&) noexcept {
    try {
        return ::operator new(sz);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t sz, const std::nothrow_t& tag) noexcept {
    return ::operator new(sz, tag);
}
void* operator new(std::size_t sz, std::align_val_t al, const std::nothrow_t&) noexcept {
    try {
        return ::operator new(sz, al);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t sz, std::align_val_t al, const std::nothrow_t& tag) noexcept {
    return ::operator new(sz, al, tag);
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
void operator delete(void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete[](void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete(void* p, std::size_t, std::align_val_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t, std::align_val_t) noexcept { std::free(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete(void* p, std::align_val_t, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, std::align_val_t, const std::nothrow_t&) noexcept { std::free(p); }

namespace {

int g_passed = 0;
int g_failed = 0;
int g_nodata = 0;

void check(bool condition, const char* what) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", what);
    }
}

void nodata(const char* what, std::string_view reason) {
    ++g_nodata;
    std::printf("[NODATA] %s (%s)\n", what, std::string(reason).c_str());
}

unsigned long long u64(std::uint64_t v) { return static_cast<unsigned long long>(v); }

/* ============================================================================
 * Workloads: sequential stride-1 vs random dependent pointer chase.
 *
 * 128 MiB chase array (> any plausible LLC), 8 Mi accesses each so both
 * workloads issue the same number of loads. The chase table is an LCG
 * permutation (a == 1 mod 4, c odd -> one full cycle over 2^k), so the chase is
 * a true load-to-next-address dependency, not an independent-address scan.
 * ========================================================================== */
constexpr std::size_t kChaseElems = std::size_t{1} << 24; // 16 Mi * 8 B = 128 MiB
constexpr std::size_t kAccesses   = std::size_t{1} << 23; // 8 Mi loads

std::vector<std::uint64_t> g_chase;
volatile std::uint64_t     g_sink = 0;

void build_chase() {
    g_chase.resize(kChaseElems);
    const std::uint64_t mask = static_cast<std::uint64_t>(kChaseElems - 1);
    std::uint64_t x         = 0;
    for (std::size_t i = 0; i < kChaseElems; ++i) {
        x          = x * 6364136223846793005ull + 1442695040888963407ull;
        g_chase[i] = x & mask;
    }
}

void run_sequential() {
    std::uint64_t sum = 0;
    for (std::size_t i = 0; i < kAccesses; ++i) sum += g_chase[i];
    g_sink = sum;
}

void run_random() {
    std::size_t   idx = 0;
    std::uint64_t acc = 0;
    for (std::size_t i = 0; i < kAccesses; ++i) {
        idx = static_cast<std::size_t>(g_chase[idx]);
        acc += static_cast<std::uint64_t>(idx);
    }
    g_sink = acc;
}

void warm_up() {
    run_sequential();
    std::size_t idx = 0;
    for (std::size_t i = 0; i < (std::size_t{1} << 17); ++i) idx = static_cast<std::size_t>(g_chase[idx]);
    g_sink = idx;
}

struct Measurement {
    cyber::hw::PmuCounterSnapshot snap;
    unsigned                      presence_mask = 0;
};

unsigned presence_mask(const cyber::hw::PmuCounterSnapshot& s) {
    return (s.cycles ? 1u : 0u) | (s.instructions ? 2u : 0u) | (s.l1d_misses ? 4u : 0u) |
           (s.llc_misses ? 8u : 0u) | (s.branch_misses ? 16u : 0u);
}

Measurement measure(void (*work)()) {
    cyber::hw::PmuScope scope;
    work();
    Measurement m;
    m.snap          = scope.read();
    m.presence_mask = presence_mask(m.snap);
    return m;
}

void print_snapshot(const char* label, const cyber::hw::PmuCounterSnapshot& s) {
    std::printf("  %-8s cycles=%s instructions=%s ipc=%.3f l1d=%s llc=%s branch=%s reason=%.*s\n",
                label,
                s.cycles ? std::to_string(*s.cycles).c_str() : "NODATA",
                s.instructions ? std::to_string(*s.instructions).c_str() : "NODATA", s.ipc(),
                s.l1d_misses ? std::to_string(*s.l1d_misses).c_str() : "NODATA",
                s.llc_misses ? std::to_string(*s.llc_misses).c_str() : "NODATA",
                s.branch_misses ? std::to_string(*s.branch_misses).c_str() : "NODATA",
                static_cast<int>(s.nodata_reason.size()), s.nodata_reason.data());
}

/* ============================================================================
 * 1. PMU availability - permitted or typed NODATA, never a fake zero.
 * ========================================================================== */
bool test_availability() {
    cyber::hw::PmuScope scope;
    const auto snap = scope.read();
    print_snapshot("pmu", snap);
    std::printf("  open_status=%.*s pmu_open=%d\n",
                static_cast<int>(scope.open_status().size()), scope.open_status().data(),
                scope.pmu_open() ? 1 : 0);

    if (snap.measured_any()) {
        check(scope.pmu_open(), "counters present implies at least one fd was opened");
        check(snap.cycles.has_value(), "cycles is the primary counter and must be present");
        return true;
    }

    /* Blocked: every field must be the TYPE nullopt, never 0. */
    check(!snap.cycles && !snap.instructions && !snap.l1d_misses && !snap.llc_misses &&
              !snap.branch_misses,
          "blocked PMU: every counter is nullopt (never 0)");
#if defined(__linux__)
    check(snap.nodata_reason == cyber::hw::kPmuNoDataParanoid,
          "blocked PMU: nodata_reason == NODATA:pmu-paranoid");
#else
    check(snap.nodata_reason == cyber::hw::kPmuNoDataNonLinux,
          "non-Linux PMU: nodata_reason == NODATA:non-linux");
#endif
    return false;
}

/* ============================================================================
 * 2. ipc() contract.
 * ========================================================================== */
void test_ipc_contract() {
    using cyber::hw::PmuCounterSnapshot;

    PmuCounterSnapshot absent{};
    check(absent.ipc() == 0.0, "ipc() == 0 when every counter is absent");

    PmuCounterSnapshot no_instr{};
    no_instr.cycles = 100;
    check(no_instr.ipc() == 0.0, "ipc() == 0 when instructions is absent");

    PmuCounterSnapshot zero_cycles{};
    zero_cycles.cycles       = 0;
    zero_cycles.instructions = 10;
    check(zero_cycles.ipc() == 0.0, "ipc() == 0 for a measured zero cycle count");

    PmuCounterSnapshot zero_instr{};
    zero_instr.cycles       = 100;
    zero_instr.instructions = 0;
    check(zero_instr.ipc() == 0.0, "ipc() == 0 for a measured zero instruction count");

    PmuCounterSnapshot real{};
    real.cycles       = 100;
    real.instructions = 250;
    check(real.ipc() == 2.5, "ipc() == instructions / cycles for a real measurement");
    check(std::isfinite(real.ipc()) && real.ipc() > 0.0, "ipc() is finite and positive when measured");

    PmuCounterSnapshot unit{};
    unit.cycles       = 1;
    unit.instructions = 1;
    check(unit.ipc() == 1.0, "ipc() == 1.0 for one instruction per cycle");
}

/* ============================================================================
 * 3. TMA-L1 typed absence.
 * ========================================================================== */
void test_tma_typed_absence() {
    using cyber::hw::PmuCounterSnapshot;

    PmuCounterSnapshot blocked{};
    blocked.nodata_reason = cyber::hw::kPmuNoDataParanoid;
    const auto t = cyber::hw::classify_tma_l1(blocked);
    check(!t.retiring && !t.frontend_bound && !t.bad_speculation && !t.backend_bound,
          "TMA-L1 on a blocked snapshot is typed absence, never 0.0 fractions");
    check(t.nodata_reason == cyber::hw::kPmuNoDataParanoid,
          "TMA-L1 keeps the NODATA:pmu-paranoid reason");
    check(!t.complete(), "TMA-L1 is not complete without counters");

    PmuCounterSnapshot cycles_only{};
    cycles_only.cycles = 1000;
    const auto no_instr = cyber::hw::classify_tma_l1(cycles_only);
    check(!no_instr.retiring.has_value(),
          "TMA-L1 retiring stays absent when instructions is unavailable");
    check(!no_instr.complete(), "TMA-L1 is not complete from cycles alone");

    PmuCounterSnapshot cycles_instr{};
    cycles_instr.cycles       = 1000;
    cycles_instr.instructions = 1200;
    const auto partial       = cyber::hw::classify_tma_l1(cycles_instr);
    check(partial.retiring.has_value(),
          "TMA-L1 retiring is derived when cycles+instructions exist");
    check(!partial.frontend_bound.has_value(),
          "TMA-L1 frontend_bound stays absent when branch/LLC counters are unavailable");
    check(!partial.bad_speculation.has_value() && !partial.backend_bound.has_value(),
          "TMA-L1 never fabricates 0.0 for absent branch/LLC counters");
    if (partial.retiring) {
        check(*partial.retiring >= 0.0 && *partial.retiring <= 1.0,
              "TMA-L1 retiring fraction is bounded");
    }

    PmuCounterSnapshot full{};
    full.cycles        = 1000;
    full.instructions  = 1200;
    full.branch_misses = 10;
    full.llc_misses    = 5;
    const auto classified = cyber::hw::classify_tma_l1(full);
    check(classified.complete(), "TMA-L1 is complete when every source counter is present");
    if (classified.complete()) {
        const double sum = *classified.retiring + *classified.frontend_bound +
                           *classified.bad_speculation + *classified.backend_bound;
        check(std::abs(sum - 1.0) < 1e-9, "TMA-L1 fractions partition the slot budget exactly");
        check(*classified.frontend_bound >= 0.0, "TMA-L1 frontend remainder is non-negative");
    }
}

/* ============================================================================
 * 4. CW_31_08: sequential stride-1 vs random pointer chase.
 * ========================================================================== */
void test_stride_vs_random(bool permitted) {
    if (!permitted) {
        /* The blocked branch is the cut-wire's else arm: both fields must be
         * the TYPE nullopt with NODATA:pmu-paranoid (already asserted in
         * test_availability, repeated here against the workload snapshots). */
        cyber::hw::PmuScope scope;
        run_sequential();
        const auto seq = scope.read();
        check(!seq.llc_misses.has_value(), "blocked PMU: sequential llc_misses is nullopt");
        check(seq.nodata_reason == cyber::hw::kPmuNoDataParanoid,
              "blocked PMU: sequential nodata_reason is NODATA:pmu-paranoid");
        return;
    }

    const Measurement seq = measure(run_sequential);
    const Measurement rnd = measure(run_random);
    print_snapshot("seq", seq.snap);
    print_snapshot("random", rnd.snap);

    if (seq.snap.llc_misses && rnd.snap.llc_misses) {
        const std::uint64_t s = *seq.snap.llc_misses;
        const std::uint64_t r = *rnd.snap.llc_misses;
        const double ratio    = s == 0 ? (r == 0 ? 0.0 : HUGE_VAL)
                                      : static_cast<double>(r) / static_cast<double>(s);
        std::printf("  llc seq=%llu random=%llu ratio=%.2f\n", u64(s), u64(r), ratio);
        const bool ok = s == 0 ? r > 0 : r > 5 * s;
        check(ok, "CW_31_08: random pointer-chase LLC misses > 5x sequential stride-1");
    } else {
        nodata("CW_31_08 LLC ratio", seq.snap.nodata_reason.empty()
                                        ? cyber::hw::kPmuNoDataPartial
                                        : seq.snap.nodata_reason);
        check(!seq.snap.llc_misses.has_value() && !rnd.snap.llc_misses.has_value(),
              "CW_31_08: LLC counter is either measured on both workloads or absent on both");
    }
}

/* ============================================================================
 * 5. Zero allocations after construction + live negative control.
 * ========================================================================== */
void test_zero_alloc() {
    cyber::hw::PmuScope scope;
    const auto warm = scope.read(); // page in any lazy state before counting
    (void)warm;

    std::uint64_t allocs = 0;
    std::uint64_t bytes  = 0;
    bool          ok     = false;
    std::uint64_t acc    = 0;
    {
        cyber::test::ZeroAllocScope guard;
        for (int i = 0; i < 256; ++i) {
            const auto s = scope.read();
            acc += s.cycles.value_or(0) + s.instructions.value_or(0) + s.llc_misses.value_or(0);
            acc += static_cast<std::uint64_t>(s.ipc() * 1000.0);
            const auto t = cyber::hw::classify_tma_l1(s);
            acc += t.retiring.has_value() ? 1u : 0u;
            acc += t.frontend_bound.has_value() ? 1u : 0u;
        }
        allocs = guard.allocations_since_start();
        bytes  = guard.bytes_since_start();
        ok     = guard.ok();
    }
    g_sink = acc;
    std::printf("  zero-alloc: allocs=%llu bytes=%llu\n", u64(allocs), u64(bytes));
    check(ok, "PmuScope::read/ipc/classify_tma_l1 performed 0 heap allocations");
}

void test_negative_control() {
    std::uint64_t allocs  = 0;
    bool          nonempty = false;
    {
        cyber::test::ZeroAllocScope guard;
        std::string forced(128, 'x');
        nonempty = forced.size() == 128;
        allocs   = guard.allocations_since_start();
    }
    std::printf("  negative-control: allocs=%llu\n", u64(allocs));
    check(nonempty && allocs >= 1,
          "allocation counter is live: a silent std::string heap allocation is counted");
}

/* ============================================================================
 * 6. Determinism: repeated scope pairs expose the same counter set and the
 *    same LLC ordering; magnitudes may differ.
 * ========================================================================== */
void test_determinism(bool permitted) {
    if (!permitted) {
        nodata("determinism", cyber::hw::kPmuNoDataParanoid);
        return;
    }
    const Measurement a_seq = measure(run_sequential);
    const Measurement a_rnd = measure(run_random);
    const Measurement b_seq = measure(run_sequential);
    const Measurement b_rnd = measure(run_random);

    check(a_seq.presence_mask == b_seq.presence_mask,
          "repeated sequential scopes expose the same counter set");
    check(a_rnd.presence_mask == b_rnd.presence_mask,
          "repeated random scopes expose the same counter set");

    if (a_seq.snap.llc_misses && a_rnd.snap.llc_misses && b_seq.snap.llc_misses &&
        b_rnd.snap.llc_misses) {
        const bool a_order = *a_rnd.snap.llc_misses >= *a_seq.snap.llc_misses;
        const bool b_order = *b_rnd.snap.llc_misses >= *b_seq.snap.llc_misses;
        std::printf("  determinism: llc round1 seq=%llu random=%llu round2 seq=%llu random=%llu\n",
                    u64(*a_seq.snap.llc_misses), u64(*a_rnd.snap.llc_misses),
                    u64(*b_seq.snap.llc_misses), u64(*b_rnd.snap.llc_misses));
        check(a_order == b_order, "LLC ordering (random vs sequential) is stable across repeats");
    } else {
        nodata("determinism LLC ordering", cyber::hw::kPmuNoDataPartial);
    }
}

/* ============================================================================
 * 7. A measured PMU snapshot is a real classifier input (U30 -> W21).
 *
 * Deterministic synthetic counter fixtures: a branch-heavy profile must
 * classify BranchMispredictBound, a pointer-chase profile LlcMemoryBound, and
 * a blocked PMU must be NoData/NODATA:pmu-unavailable - never a guessed class.
 * ========================================================================== */
void test_snapshot_classifier() {
    using cyber::hw::MicroArchBottleneck;
    using cyber::hw::PmuCounterSnapshot;

    /* Branch-heavy: 0.10 branch misses / instruction. */
    PmuCounterSnapshot branchy;
    branchy.cycles        = 1'000'000;
    branchy.instructions  = 1'000'000;
    branchy.branch_misses = 100'000;
    check(cyber::hw::classify_bottleneck(branchy) ==
              MicroArchBottleneck::BranchMispredictBound,
          "snapshot classifier: branch-heavy fixture -> BranchMispredictBound");
    check(cyber::hw::bottleneck_nodata_reason(branchy).empty(),
          "snapshot classifier: a real class carries no NODATA reason");
    check(cyber::hw::ipc(branchy).has_value() && *cyber::hw::ipc(branchy) == 1.0,
          "snapshot classifier: IPC is wired from cycles/instructions");

    /* Pointer chase: 0.05 LLC misses / instruction (branch below its line). */
    PmuCounterSnapshot chase;
    chase.cycles        = 1'000'000;
    chase.instructions  = 1'000'000;
    chase.llc_misses    = 50'000;
    chase.branch_misses = 1'000;
    check(cyber::hw::classify_bottleneck(chase) == MicroArchBottleneck::LlcMemoryBound,
          "snapshot classifier: pointer-chase fixture -> LlcMemoryBound");

    /* A measured zero is a measurement, not absence: it fails its threshold
     * and yields an inconclusive classification, not a branch-bound guess. */
    PmuCounterSnapshot zero_branch;
    zero_branch.cycles        = 1'000'000;
    zero_branch.instructions  = 1'000'000;
    zero_branch.branch_misses = 0;
    check(zero_branch.branch_misses.has_value(),
          "snapshot classifier: measured zero branch misses is present");
    check(cyber::hw::classify_bottleneck(zero_branch) == MicroArchBottleneck::NoData,
          "snapshot classifier: measured zero is not a bottleneck claim");
    check(cyber::hw::bottleneck_nodata_reason(zero_branch) ==
              cyber::hw::kPmuSynthNoDataInconclusive,
          "snapshot classifier: counters without a signal -> inconclusive NODATA");

    /* Blocked PMU: every counter typed absent, never a guessed class. */
    PmuCounterSnapshot blocked;
    blocked.nodata_reason = cyber::hw::kPmuNoDataParanoid;
    check(!cyber::hw::counters_from_snapshot(blocked).measured_any(),
          "snapshot classifier: blocked snapshot carries no counter");
    check(cyber::hw::classify_bottleneck(blocked) == MicroArchBottleneck::NoData,
          "snapshot classifier: blocked PMU -> NoData");
    check(cyber::hw::bottleneck_nodata_reason(blocked) ==
              cyber::hw::kPmuSynthNoDataUnavailable,
          "snapshot classifier: blocked PMU -> NODATA:pmu-unavailable");
    check(!cyber::hw::ipc(blocked).has_value(),
          "snapshot classifier: blocked PMU IPC is typed absence, never 0.0");

    /* Partial: cycles only cannot form a rate. */
    PmuCounterSnapshot partial;
    partial.cycles = 1000;
    check(cyber::hw::classify_bottleneck(partial) == MicroArchBottleneck::NoData,
          "snapshot classifier: cycles-only snapshot -> NoData");
    check(cyber::hw::bottleneck_nodata_reason(partial) ==
              cyber::hw::kPmuSynthNoDataInconclusive,
          "snapshot classifier: cycles-only snapshot is typed NODATA");

    /* Live wiring: the scope's real snapshot takes exactly the same path. */
    cyber::hw::PmuScope scope;
    const PmuCounterSnapshot live = scope.read();
    check(cyber::hw::classify_bottleneck(live) ==
              cyber::hw::classify_bottleneck(cyber::hw::counters_from_snapshot(live)),
          "snapshot classifier: live snapshot routes through the same classifier");
    if (!live.measured_any()) {
        nodata("live PMU classification",
               live.nodata_reason.empty() ? cyber::hw::kPmuNoDataParanoid
                                          : live.nodata_reason);
        check(cyber::hw::classify_bottleneck(live) == MicroArchBottleneck::NoData,
              "snapshot classifier: blocked live PMU never guesses a class");
        check(cyber::hw::bottleneck_nodata_reason(live) ==
                  cyber::hw::kPmuSynthNoDataUnavailable,
              "snapshot classifier: blocked live PMU is NODATA:pmu-unavailable");
    } else {
        check(live.cycles.has_value(),
              "snapshot classifier: a measured live snapshot has cycles");
    }
}

/* ============================================================================
 * 8. Graveyard filter: a known-banned pattern is rejected with the exact
 *    RED token, through both the ledger lookup and the gate.
 * ========================================================================== */
void test_graveyard_filter() {
    using cyber::hw::CandidateKernel;
    using cyber::hw::KernelSynthReceipt;
    using cyber::hw::KernelSynthRequest;
    using cyber::hw::MicroArchBottleneck;

    check(cyber::hw::default_graveyard_reject("parallel-kahn-toposort"),
          "graveyard rejects parallel Kahn");
    check(cyber::hw::default_graveyard_reject("avx2-gather-csr"),
          "graveyard rejects AVX2 CSR gather");
    check(!cyber::hw::default_graveyard_reject("w21_honest_soa"),
          "graveyard admits a non-retired id");

    KernelSynthRequest request;
    request.kernel_symbol        = "graveyard_cutwire";
    request.baseline.cycles      = 1'000'000;
    request.baseline.instructions = 1'000'000;
    request.baseline.branch_misses = 100'000; // -> BranchMispredictBound

    CandidateKernel candidate;
    candidate.name                = "parallel-kahn-toposort";
    candidate.aims_at             = MicroArchBottleneck::BranchMispredictBound;
    candidate.scalar_bit_parity_ok = true;
    candidate.non_lto_ymm_audit_ok = true;
    candidate.heap_allocs         = 0;
    const KernelSynthReceipt kahn = cyber::hw::gate_candidate(request, candidate);
    check(kahn.verdict == "GRAVEYARDED", "banned Kahn pattern -> GRAVEYARDED");
    check(kahn.rejection_reason == "RED:graveyard-pattern-banned",
          "banned Kahn pattern -> RED:graveyard-pattern-banned");

    /* The memory-bound fixture drives the second banned id. */
    request.baseline              = {};
    request.baseline.cycles       = 1'000'000;
    request.baseline.instructions = 1'000'000;
    request.baseline.llc_misses   = 50'000; // -> LlcMemoryBound
    candidate.name                = "avx2-gather-csr";
    candidate.aims_at             = MicroArchBottleneck::LlcMemoryBound;
    const KernelSynthReceipt gather = cyber::hw::gate_candidate(request, candidate);
    check(gather.verdict == "GRAVEYARDED", "banned AVX2 gather pattern -> GRAVEYARDED");
    check(gather.rejection_reason == "RED:graveyard-pattern-banned",
          "banned AVX2 gather pattern -> RED:graveyard-pattern-banned");
}

#if defined(__linux__)
/* ============================================================================
 * 9. Real EPERM: seccomp denies perf_event_open. Irreversible - run last.
 * ========================================================================== */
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
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
}
#endif

void test_seccomp_blocked() {
#if defined(__linux__)
    if (!install_perf_deny_seccomp()) {
        nodata("seccomp-blocked perf_event_open", cyber::hw::kPmuNoDataUnsupported);
        return;
    }
    cyber::hw::PmuScope scope;
    const auto snap = scope.read();
    std::printf("  seccomp-blocked: reason=%.*s\n",
                static_cast<int>(snap.nodata_reason.size()), snap.nodata_reason.data());
    check(!snap.cycles && !snap.instructions && !snap.l1d_misses && !snap.llc_misses &&
              !snap.branch_misses,
          "seccomp-blocked perf: every counter is nullopt (never 0)");
    check(snap.nodata_reason == cyber::hw::kPmuNoDataParanoid,
          "seccomp-blocked perf: nodata_reason == NODATA:pmu-paranoid");
    check(snap.ipc() == 0.0, "seccomp-blocked perf: ipc() == 0 by the documented contract");
    const auto t = cyber::hw::classify_tma_l1(snap);
    check(!t.retiring && !t.frontend_bound && !t.bad_speculation && !t.backend_bound,
          "seccomp-blocked perf: TMA-L1 is typed absence, not 0.0 fractions");
#else
    nodata("seccomp-blocked perf_event_open", cyber::hw::kPmuNoDataNonLinux);
#endif
}

} // namespace

int main(int argc, char** argv) {
    /* No --case dispatcher: the whole binary is the probe.  An unknown
     * argument is a hard error, never silently ignored. */
    if (argc > 1) {
        std::fprintf(stderr, "test_pmu_feedback: unknown argument '%s' (this binary takes no arguments)\n",
                     argv[1]);
        return 1;
    }

    std::printf("U30 PMU feedback (CW_31_08)\n"); // warm stdio before any zero-alloc scope

    build_chase();
    warm_up();

    std::printf("\n[1] PMU availability\n");
    const bool permitted = test_availability();

    std::printf("\n[2] ipc() contract\n");
    test_ipc_contract();

    std::printf("\n[3] TMA-L1 typed absence\n");
    test_tma_typed_absence();

    std::printf("\n[4] stride-1 vs random pointer chase\n");
    test_stride_vs_random(permitted);

    std::printf("\n[5] zero-allocation hot path\n");
    test_negative_control();
    test_zero_alloc();

    std::printf("\n[6] determinism\n");
    test_determinism(permitted);

    std::printf("\n[7] measured snapshot -> bottleneck classifier\n");
    test_snapshot_classifier();

    std::printf("\n[8] graveyard filter\n");
    test_graveyard_filter();

    std::printf("\n[9] seccomp-blocked perf (irreversible; last)\n");
    test_seccomp_blocked();

    std::printf("\nSUMMARY passed=%d failed=%d nodata=%d\n", g_passed, g_failed, g_nodata);
    return g_failed == 0 ? 0 : 1;
}
