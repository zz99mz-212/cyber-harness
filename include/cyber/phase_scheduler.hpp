#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cyber::sched {

/* ============================================================================
 * Phase DAG scheduler
 *
 * The 7-phase pipeline (P0..P6) is today sequenced serially inside
 * AutonomousPipeline::run_cycle. This scheduler turns the same phases into
 * explicit DAG nodes: every node names its work item, its phase, and the
 * phases it depends on. Nodes of DIFFERENT work items run in parallel under a
 * bounded worker pool and a WIP cap; nodes of the SAME work item are leased so
 * they never overlap (each item is serial).
 *
 * Concurrency model (TSAN-clean by construction):
 *   - All scheduler state (node states, counters, receipts) is guarded by one
 *     mutex; workers block on one condition_variable.
 *   - A node's user `run` callback executes OUTSIDE the lock, on a copy of the
 *     node, so callbacks may take their own locks or sleep freely.
 *   - Receipts are collected under the lock and sorted deterministically by
 *     (work_id, PhaseId) after the pool drains; hashes never include wall time.
 *
 * Honest limits: this is an in-process scheduler with a per-run thread pool.
 * It does not persist leases across processes; the "lease" is the per-work-item
 * exclusivity flag held for the duration of one node. It does not preempt a
 * running node on deadline: a node admitted before the deadline runs to
 * completion.
 * ========================================================================== */

enum class PhaseId : uint8_t { P0 = 0, P1, P2, P3, P4, P5, P6, Count };

const char* phase_name(PhaseId id) noexcept;

struct PhaseNode {
    PhaseId                 id = PhaseId::P0;
    std::string             work_id;
    std::vector<PhaseId>    depends_on;
    std::function<int()>    run; /* 0 = success, nonzero = failure; may throw */
};

struct SchedulerLimits {
    uint32_t max_workers         = 4;
    uint32_t max_in_flight_items = 2; /* distinct work_ids with a node running */
    uint32_t max_nodes           = 4096;
};

struct NodeReceipt {
    std::string work_id;
    PhaseId     phase = PhaseId::P0;
    uint64_t    started_ns  = 0;
    uint64_t    finished_ns = 0;
    int         rc          = 0;
    std::string verdict; /* "OK" | "RED:<rc>" | "NODATA:<reason>" */
    std::string sha256;  /* SHA-256 of the canonical receipt (no timestamps) */
};

/* ============================================================================
 * Critical-path / slack analysis (Plan 30 §2.3)
 *
 * A declarative CPM over an explicit weighted DAG plus the contiguous-u32
 * `slack_zero` scan the HPC ledger measures. Both are pure functions: the same
 * input yields the same output regardless of worker count or thread timing.
 *
 * Terminology: es[i] is the earliest start of node i, ls[i] the latest start
 * that still keeps critical_len, and slack[i] = ls[i] - es[i] (total slack).
 * zero_slack lists the indices with slack == 0 in ascending index order, and
 * critical_len is the duration-weighted longest path.
 *
 * Precondition: every duration and every path sum fits in uint32_t, and n
 * fits in uint32_t (indices are u32). An edge whose endpoint is out of range
 * is ignored - the same rule run_all() applies to a dangling dependency. A
 * cyclic graph is typed absence: acyclic == false, critical_len == 0 and the
 * es/ls/slack/zero_slack vectors are empty, never a zero-filled guess. The
 * cycle is witnessed, not asserted: scc_witness lists one genuine strongly
 * connected component (ascending node indices) where every node lies on a
 * cycle.
 * ========================================================================== */

struct SlackEdge {
    uint32_t from = 0; /* predecessor */
    uint32_t to   = 0; /* successor */
};

struct SlackAnalysis {
    std::vector<uint32_t> es;
    std::vector<uint32_t> ls;
    std::vector<uint32_t> slack;
    uint32_t              critical_len = 0;
    std::vector<uint32_t> zero_slack;
    bool                  acyclic = true;
    /* Only when acyclic == false: the ascending nodes of one strongly
     * connected component of the cyclic graph (size > 1, or a self-loop).
     * Every listed node lies on a cycle; empty for an acyclic graph. */
    std::vector<uint32_t> scc_witness;

    bool empty() const noexcept { return es.empty(); }
};

SlackAnalysis cpm_analysis(const std::vector<uint32_t>& duration,
                           const std::vector<SlackEdge>& edges);

/* Contiguous u32 scan of a slack vector: writes the ascending indices whose
 * slack is zero into `out` (may be null; otherwise it must hold n entries) and
 * returns their count. slack_zero_scan() dispatches to AVX2 only on an
 * attested host (CPUID + XCR0) and always falls back to the scalar oracle;
 * slack_zero_scan_avx2() must only be called on an attested host. */
size_t slack_zero_scan_scalar(const uint32_t* slack, size_t n, uint32_t* out) noexcept;
size_t slack_zero_scan_avx2(const uint32_t* slack, size_t n, uint32_t* out) noexcept;
size_t slack_zero_scan(const uint32_t* slack, size_t n, uint32_t* out) noexcept;

/* What actually ran, never what was nominally requested. */
struct SlackScanCounters {
    uint64_t scalar_calls        = 0;
    uint64_t avx2_calls          = 0;
    uint64_t avx2_fallback_calls = 0;
};
SlackScanCounters slack_scan_counters() noexcept;
void               reset_slack_scan_counters() noexcept;

class PhaseScheduler {
public:
    explicit PhaseScheduler(SchedulerLimits limits) noexcept;

    /* Validates and appends a node. Rejects (false) on a duplicate
     * (work_id, phase), a self/transitive dependency cycle, a missing run,
     * an invalid phase, or when max_nodes is reached. The typed reason is
     * available from last_error() ("RED:<reason>" / "NODATA:<reason>"). */
    bool submit(PhaseNode node);

    /* Runs the DAG. deadline_ns is an absolute nanosecond timestamp on the
     * std::chrono::steady_clock timeline (0 = no deadline). After the deadline
     * no new node is admitted: running nodes finish, pending nodes receive a
     * NODATA:deadline receipt. Returns false on deadlock or deadline expiry
     * (err is set to "NODATA:deadlock" / "NODATA:deadline"); node failures are
     * reported in their receipts, not as a run_all failure. */
    bool run_all(uint64_t deadline_ns, std::string* err);

    const std::vector<NodeReceipt>& receipts() const noexcept { return receipts_; }

    /* Deterministic replay view: the same receipts sorted by (work_id, phase)
     * with wall timestamps zeroed and SHA-256 recomputed from the canonical
     * (timestamp-free) receipt. Two runs of the same DAG yield byte-identical
     * replay output even though receipts() wall times differ. */
    std::vector<NodeReceipt> replay() const;

    /* CPM over the submitted nodes: one unit-duration vertex per node and one
     * edge per depends_on (dangling dependencies are ignored). Node indices are
     * submission order, so the result is independent of worker count. */
    SlackAnalysis slack_analysis() const;

    const std::string& last_error() const noexcept { return last_error_; }

private:
    struct NodeSlot {
        PhaseNode node;
        enum class State : uint8_t { Pending, Running, Done } state = State::Pending;
        NodeReceipt receipt;
    };

    static std::string canonical_receipt(const NodeReceipt& r);
    static void         seal_receipt(NodeReceipt& r);

    SchedulerLimits         limits_;
    std::vector<NodeSlot>   nodes_;
    std::vector<NodeReceipt> receipts_;
    std::string             last_error_;
};

} // namespace cyber::sched
