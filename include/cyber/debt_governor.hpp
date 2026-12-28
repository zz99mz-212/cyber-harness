#pragma once

/* ============================================================================
 * Plan 31 §8 U36 · Preventive Technical-Debt & Complexity-Collapse Governor
 * Lane P31-L13.2 · cut-wire CW_31_14 (`RED:hotspot-missed`)
 *
 * The governor is a pure ranking + planning pass over a *graph view* of the
 * macro architecture: one node per translation unit / symbol carrying its
 * cyclomatic complexity, header fan-in, compile time and cellular-sheaf edge
 * residual. It never edits code: it emits bounded, behavior-preserving W2/W18
 * refactor plans that name the master plane and owning plan of the hotspot so
 * the control plane can schedule them in low-SLA / Rung-3 windows.
 *
 * Complexity: O(V log V) for the ranking sort (the scan itself is O(V)).
 * Nothing here claims a measurement it did not receive: missing metrics are
 * zero-cost terms of the score, and the score is documented as a heuristic
 * priority, never a receipt.
 * ========================================================================== */

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace cyber::arch {

/* Hard bounds: a scan returns at most this many ranked hotspots and one
 * planning window enqueues at most this many refactors. Bounded output keeps
 * the governor O(1) in what it hands back to the control plane. */
inline constexpr uint32_t kDebtMaxHotspots = 64;
inline constexpr uint32_t kDebtMaxTasksPerScan = 2;

/* A hotspot is eligible for a refactor plan when it is genuinely complex or
 * its composite score clears the floor. Clean TUs stay in the ranking but are
 * never turned into work. */
inline constexpr uint32_t kDebtComplexityFloor = 20;
inline constexpr double kDebtScoreFloor = 60.0;

/* One vertex of the debt graph view. `master_plane` / `owning_plan` are the
 * MAG node's plane and plan ids; they are copied onto every emitted plan. */
struct DebtGraphNode {
    std::string file_path;
    std::string symbol_uid;
    std::string master_plane;
    std::string owning_plan;
    uint32_t cyclomatic_complexity{0};
    uint32_t header_fan_in{0};
    double compile_time_ms{0.0};
    double sheaf_edge_energy{0.0};
};

/* A simple graph view: the governor consumes nodes, not the full MAG, so it is
 * testable in isolation and O(V) over exactly the metrics it ranks. */
struct DebtGraphView {
    std::vector<DebtGraphNode> nodes;
};

/* A ranked hotspot. Identical in shape to the plan's U36 interface, extended
 * with the plane/plan attribution needed by enqueue_preventive_refactors(). */
struct DebtHotspot {
    std::string file_path;
    std::string symbol_uid;
    uint32_t cyclomatic_complexity{0};
    uint32_t header_fan_in{0};
    double compile_time_ms{0.0};
    double sheaf_edge_energy{0.0};
    double debt_score{0.0};
    std::string master_plane;
    std::string owning_plan;
};

/* A bounded, behavior-preserving refactor plan. `behavioral_equivalence` is
 * always the W2 + W15 + accounting zero-orphan obligation: a refactor is only
 * admissible when the rewritten TU is behaviorally equivalent and leaves no
 * orphan work in the accounting. */
struct PreventiveRefactorPlan {
    std::string task_id;
    std::string kind; /* extract-function | split-header | split-template-instantiation | sheaf-decouple */
    std::string file_path;
    std::string symbol_uid;
    std::string master_plane;
    std::string owning_plan;
    std::string behavioral_equivalence;
    double debt_score{0.0};
    std::string plan_sha256;
};

/* Deterministic one-line rendering; includes master_plane and owning_plan so a
 * plan can never be scheduled plane-less. */
std::string preventive_refactor_text(const PreventiveRefactorPlan& plan);

/* Composite priority:
 *     cc + 2*log2(1+fan_in) + compile_ms/50 + 10*sheaf_energy
 * Cyclomatic complexity is the dominant term; the others break ties between
 * equally complex TUs without letting a merely slow TU outrank a monolithic
 * one. Non-finite / negative inputs contribute 0 (they are not measurements).
 */
double compute_debt_score(const DebtGraphNode& node) noexcept;

class PreventiveDebtGovernor {
public:
    /* Ranks the graph view by debt_score descending (ties: file_path, then
     * symbol_uid ascending) and returns at most kDebtMaxHotspots of them.
     * Deterministic for identical input. */
    std::vector<DebtHotspot> scan_hotspots(const DebtGraphView& graph) const;

    /* Consumes ranked hotspots and emits at most min(max_tasks,
     * kDebtMaxTasksPerScan) W2/W18 behavior-preserving plans for eligible
     * hotspots, best first. Each plan names master_plane and owning_plan. */
    std::vector<PreventiveRefactorPlan> enqueue_preventive_refactors(
        std::span<const DebtHotspot> hotspots, uint32_t max_tasks = 2) const;
};

} // namespace cyber::arch
