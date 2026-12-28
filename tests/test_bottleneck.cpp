#include "cyber/bottleneck.hpp"
#include "cyber/hardware.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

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

const char* short_class(cyber::diag::BottleneckClass cls) {
    return cyber::diag::bottleneck_class_name(cls);
}

void print_report(const char* label, const cyber::diag::BottleneckReport& r) {
    std::printf(
        "  %-12s %-16s conf=%.2f ops/s=%-11.3e GB/s=%-7.3f AI=%-8.3f ridge=%-7.3f L%u\n",
        label, short_class(r.cls), r.confidence, r.ops_per_second, r.gbps,
        r.arithmetic_intensity, r.machine_balance, r.cache_level);
}

/* ------------------------------------------------------------------------- */
/* Fixtures                                                                  */
/* ------------------------------------------------------------------------- */

struct MemoryFixture {
    std::vector<uint64_t> buf;
    uint64_t              sink = 0;

    explicit MemoryFixture(size_t bytes) : buf(std::max<size_t>(bytes, 4096) / sizeof(uint64_t)) {
        for (size_t i = 0; i < buf.size(); ++i) buf[i] = i * 2654435761ull;
    }

    cyber::diag::WorkloadSpec spec(const std::string& name) {
        cyber::diag::WorkloadSpec s;
        s.name = name;
        s.source_file = __FILE__;
        s.symbol = "memory_fixture";
        s.working_set_bytes = buf.size() * sizeof(uint64_t);
        s.expected_ops = static_cast<uint64_t>(buf.size()) * 2; // two streaming passes
        s.run = [this] {
            uint64_t acc = 0;
            for (int pass = 0; pass < 2; ++pass) {
                for (uint64_t v : buf) acc += v;
            }
            sink = acc;
        };
        return s;
    }
};

__attribute__((noinline)) uint64_t compute_kernel(uint64_t iters) {
    uint64_t x = 0x9e3779b97f4a7c15ull;
    for (uint64_t i = 0; i < iters; ++i) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x += i;
    }
    return x;
}

struct ComputeFixture {
    uint64_t            iters = 10'000'000;
    volatile uint64_t   sink = 0;

    cyber::diag::WorkloadSpec spec(const std::string& name) {
        cyber::diag::WorkloadSpec s;
        s.name = name;
        s.source_file = __FILE__;
        s.symbol = "compute_kernel";
        s.working_set_bytes = 64;
        s.expected_ops = iters;
        s.run = [this] { sink = compute_kernel(iters); };
        return s;
    }
};

struct CacheFixture {
    std::vector<uint64_t> buf;   // one L2 working set
    uint64_t              sink = 0;

    explicit CacheFixture(size_t bytes) : buf(std::max<size_t>(bytes, 64 * 1024) / sizeof(uint64_t)) {
        for (size_t i = 0; i < buf.size(); ++i) buf[i] = i + 1;
    }

    cyber::diag::WorkloadSpec spec(const std::string& name) {
        cyber::diag::WorkloadSpec s;
        s.name = name;
        s.source_file = __FILE__;
        s.symbol = "cache_fixture";
        s.working_set_bytes = buf.size() * sizeof(uint64_t);
        const size_t stride = 8; // one uint64 per 64-byte line
        const size_t lines = buf.size() / stride;
        s.expected_ops = static_cast<uint64_t>(lines) * 8; // eight passes over the set
        s.run = [this, stride, lines] {
            uint64_t acc = 0;
            for (int pass = 0; pass < 8; ++pass) {
                for (size_t i = 0; i < lines; ++i) acc += buf[i * stride];
            }
            sink = acc;
        };
        return s;
    }
};

struct AllocationFixture {
    uint64_t sink = 0;

    cyber::diag::WorkloadSpec spec(const std::string& name) {
        cyber::diag::WorkloadSpec s;
        s.name = name;
        s.source_file = __FILE__;
        s.symbol = "allocation_fixture";
        constexpr size_t kBlocks = 4096;
        constexpr size_t kBlockBytes = 64;
        s.working_set_bytes = kBlocks * kBlockBytes;
        s.expected_ops = kBlocks;
        s.allocation_count = kBlocks;
        s.run = [this] {
            void* blocks[kBlocks];
            for (size_t i = 0; i < kBlocks; ++i) blocks[i] = std::malloc(kBlockBytes);
            uint64_t acc = 0;
            for (size_t i = 0; i < kBlocks; ++i) {
                auto* p = static_cast<unsigned char*>(blocks[i]);
                if (p != nullptr) {
                    p[0] = static_cast<unsigned char>(i);
                    acc += p[0];
                }
                std::free(blocks[i]);
            }
            sink = acc;
        };
        return s;
    }
};

/* Hand-chosen synthetic counter fixtures: each trips exactly one documented
 * threshold so the classifier's precedence is not doing the work. */
void test_pmu_classifier() {
    using namespace cyber::diag;
    using C = BottleneckClass;

    PmuCounters memory;
    memory.cycles        = 1'000'000;
    memory.instructions  = 500'000;   // ipc 0.5
    memory.cache_references = 100'000;
    memory.cache_misses     = 50'000; // LLC miss rate 0.50

    PmuCounters compute;
    compute.cycles              = 1'000'000;
    compute.instructions        = 3'000'000; // ipc 3.0
    compute.cache_references    = 100'000;
    compute.cache_misses        = 1'000;     // 0.01
    compute.branch_instructions = 200'000;
    compute.branch_misses       = 2'000;     // 0.01
    compute.frontend_stalls     = 100'000;   // 0.10

    PmuCounters branch;
    branch.cycles              = 1'000'000;
    branch.instructions        = 1'000'000; // ipc 1.0
    branch.cache_references    = 100'000;
    branch.cache_misses        = 1'000;     // 0.01
    branch.branch_instructions = 200'000;
    branch.branch_misses       = 40'000;    // 0.20

    PmuCounters frontend;
    frontend.cycles              = 1'000'000;
    frontend.instructions        = 400'000; // ipc 0.4
    frontend.cache_references    = 100'000;
    frontend.cache_misses        = 1'000;     // 0.01
    frontend.branch_instructions = 100'000;
    frontend.branch_misses       = 1'000;     // 0.01
    frontend.frontend_stalls     = 500'000;   // 0.50

    const BottleneckReport r_mem  = classify_pmu(memory, "synth-memory");
    const BottleneckReport r_cmp  = classify_pmu(compute, "synth-compute");
    const BottleneckReport r_br   = classify_pmu(branch, "synth-branch");
    const BottleneckReport r_fe   = classify_pmu(frontend, "synth-frontend");
    const BottleneckReport r_none = classify_pmu(PmuCounters{}, "synth-none");

    print_report("synth-memory", r_mem);
    print_report("synth-compute", r_cmp);
    print_report("synth-branch", r_br);
    print_report("synth-frontend", r_fe);
    print_report("synth-none", r_none);

    check(r_mem.cls == C::MemoryBound, "high LLC miss rate was not memory-bound");
    check(r_cmp.cls == C::ComputeBound, "high IPC / low misses was not compute-bound");
    check(r_br.cls == C::BranchBound, "high branch mispredict rate was not branch-bound");
    check(r_fe.cls == C::FrontendBound, "low IPC + high frontend stalls was not frontend-bound");

    /* Absent counters: typed NODATA, never a guessed class. */
    check(r_none.cls == C::NoData, "absent counters produced a class");
    check(r_none.nodata == "NODATA:pmu-unavailable", "absent counters not typed as pmu-unavailable");
    PmuCounters branch_only;
    branch_only.branch_instructions = 10;
    branch_only.branch_misses       = 5;
    const BottleneckReport r_partial = classify_pmu(branch_only, "synth-partial");
    check(r_partial.cls == C::NoData, "counters without IPC produced a class");
    check(r_partial.nodata == "NODATA:pmu-unavailable", "missing IPC counters not typed");

    /* Wall-clock only is explicitly refused. */
    const BottleneckReport r_wall = classify_pmu(WallClockOnly{0.25}, "synth-wall");
    check(r_wall.cls == C::NoData, "wall-clock alone produced a class");
    check(r_wall.nodata.find("wall-clock-only") != std::string::npos,
          "wall-clock-only input was not refused");
    check(r_wall.wall_seconds == 0.25, "the measured wall time was not carried");

    /* Determinism: the sha binds the diagnosis, not noisy numbers. */
    check(classify_pmu(memory, "synth-memory").sha256 == r_mem.sha256,
          "PMU classifier sha256 is not deterministic");
    check(r_mem.sha256.size() == 64, "PMU classifier sha256 is not 64 hex chars");
}

bool has_kind_prefix(const std::string& experiment) {
    static const char* kKinds[] = {"repair", "narrow", "new-oracle", "new-axis",
                                   "simulation", "audit"};
    for (const char* kind : kKinds) {
        const std::string prefix = std::string(kind) + ": ";
        if (experiment.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

} // namespace

int main() {
    using namespace cyber::diag;
    using cyber::hardware::CacheId;

    const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
    const uint64_t l2 = caps.cache(CacheId::L2).size_bytes != 0
                            ? caps.cache(CacheId::L2).size_bytes
                            : 512 * 1024;
    const uint64_t l3 = caps.cache(CacheId::L3).size_bytes;
    const size_t memory_bytes = l3 != 0
                                    ? static_cast<size_t>(std::min<uint64_t>(l3 + (64ull << 20), 512ull << 20))
                                    : static_cast<size_t>(64ull << 20);

    MemoryFixture     mem(memory_bytes);
    ComputeFixture    cmp;
    CacheFixture      cac(l2);
    AllocationFixture alloc;

    const BottleneckReport r_mem = diagnose(mem.spec("stream-array"), 5);
    const BottleneckReport r_cmp = diagnose(cmp.spec("int-loop"), 5);
    const BottleneckReport r_cac = diagnose(cac.spec("strided-l2"), 5);
    const BottleneckReport r_all = diagnose(alloc.spec("small-malloc"), 5);

    std::printf("classification table (this host):\n");
    print_report("stream-array", r_mem);
    print_report("int-loop", r_cmp);
    print_report("strided-l2", r_cac);
    print_report("small-malloc", r_all);

    check(r_mem.cls == BottleneckClass::MemoryBound, "streaming a large array was not memory-bound");
    check(r_cmp.cls == BottleneckClass::ComputeBound, "tight integer loop was not compute-bound");
    check(r_cac.cls == BottleneckClass::CacheBound, "strided L2 access was not cache-bound");
    check(r_all.cls == BottleneckClass::AllocationBound, "many small allocations was not allocation-bound");

    for (const auto* r : {&r_mem, &r_cmp, &r_cac, &r_all}) {
        check(!r->next_experiments.empty(), "a classified bottleneck has no next experiments");
        bool mapped = true;
        for (const std::string& e : r->next_experiments) mapped = mapped && has_kind_prefix(e);
        check(mapped, "a next experiment is not mapped to an experiment kind");
        check(!r->sha256.empty() && r->sha256.size() == 64, "report sha256 is not 64 hex chars");
    }

    /* Repeats inject noise; the class must not move. */
    const BottleneckReport r_mem3 = diagnose(mem.spec("stream-array"), 3);
    print_report("stream-array3", r_mem3);
    check(r_mem3.cls == r_mem.cls, "memory-bound class moved when the repeat count changed");

    /* Determinism of the report sha (it binds the diagnosis, not the timings). */
    const BottleneckReport r_cac_a = diagnose(cac.spec("strided-l2"), 5);
    const BottleneckReport r_cac_b = diagnose(cac.spec("strided-l2"), 5);
    check(r_cac_a.sha256 == r_cac_b.sha256, "report sha256 is not deterministic for a stable workload");

    /* Too few repeats can never promote a class. */
    const BottleneckReport r_short = diagnose(cac.spec("strided-l2"), 1);
    check(r_short.cls == BottleneckClass::Unknown, "one repeat was allowed to claim a class");
    check(r_short.nodata.find("insufficient-repeats") != std::string::npos,
          "one repeat did not carry a typed insufficient-repeats reason");

    /* PMU absence is typed, never a fabricated counter. */
    setenv("CYBER_DIAG_DISABLE_PMU", "1", 1);
    const BottleneckReport r_nopmu = diagnose(cac.spec("strided-l2"), 5);
    unsetenv("CYBER_DIAG_DISABLE_PMU");
    check(r_nopmu.nodata.find("NODATA:pmu") != std::string::npos,
          "PMU absence was not typed in nodata");
    bool claimed_pmu = false;
    for (const std::string& e : r_nopmu.evidence) {
        if (e.find("pmu=MEASURED") != std::string::npos) claimed_pmu = true;
    }
    check(!claimed_pmu, "a PMU counter was claimed while the PMU was disabled");

    test_pmu_classifier();

    /* Keep the fixture accumulators observable (no dead-code elimination). */
    std::printf("  sinks: mem=%llu cmp=%llu cache=%llu alloc=%llu\n",
                static_cast<unsigned long long>(mem.sink),
                static_cast<unsigned long long>(cmp.sink),
                static_cast<unsigned long long>(cac.sink),
                static_cast<unsigned long long>(alloc.sink));

    std::printf("\n=== test_bottleneck summary: %d passed, %d failed ===\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
