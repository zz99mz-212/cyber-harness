#pragma once

// Architecture planning inside the Macro-Architecture Graph (MAG).
//
// The Conductor never edits the architecture directly. It *proposes* a set of
// typed graph patches; a separate reviewer (not this class) decides whether to
// apply them. This is the separation of powers from plans/recon/R20 §4-6:
//
//   ArchitecturePlanner::propose  -> PlanProposal   (producer)
//   ArchitecturePlanner::validate -> admit/reject   (structural judge)
//   ArchitecturePlanner::apply    -> atomic commit  (applier, driven elsewhere)
//
// There is deliberately NO approve() method: proposing and approving are
// different roles and must not live in one object.
//
// Whole-graph reasoning
// ---------------------
// `analyze` walks every node and edge once (iterative, no recursion), buckets
// nodes by scale (macro = Plane/Plan/Goal, meso = Component/SourceUnit/
// Capability/Test/Receipt, micro = Symbol/Requirement/Invariant/WorkItem), and
// emits typed findings: coverage gaps, contradictions, evidence conflicts,
// unwired capabilities, orphan requirements, dependency cycles, fan-in
// bottlenecks, dead nodes, NoData clusters and requirements without tests.
//
// `propose` turns the findings into a *portfolio*, not a list: each target has
// a multi-signal base score, then greedy MMR selection penalises targets that
// share a cluster or a signal profile with already-selected work. Every patch
// carries a rationale and evidence naming the signal and the node ids, and
// `PlanProposal::score_breakdown` records the deterministic per-target maths.
//
// Every proposed WorkItem is anchored inside the graph. `propose` emits a
// `DerivedFrom` edge from the WorkItem to the target that justified it, and,
// when the target is not itself a Requirement / Invariant / Capability, an
// additional `AddCapabilityEdge` to an existing (or newly proposed) requirement
// so `admissible_work_item` holds. Nothing is fabricated: targets without a
// master plane or owning plan are not plannable and are excluded from the
// ranking; a target with no anchor is skipped but stays visible in
// `ranked_targets`.
//
// Determinism: ranking is (base score desc, node id asc); patch order is stable.
// Two equal inputs yield byte-identical proposals regardless of insertion order.

#include <cstddef>
#include <string>
#include <vector>

#include "cyber/macro_graph.hpp"

namespace cyber::arch {

/* ============================================================================
 * 1. Patch vocabulary
 * ========================================================================== */

enum class PatchOp {
    AddWorkItem = 0,   // create a WorkItem node and its DerivedFrom edge
    AddRequirement,    // create a Requirement node
    AddCapabilityEdge, // add an edge attaching work to a capability/requirement
    SupersedePlan,     // add a Supersedes edge between two existing Plan nodes
    RetirePlan         // remove a Plan node and its incident edges
};

// One declarative change. Which fields are used depends on `op`:
//   AddWorkItem      node (the WorkItem), edge (WorkItem -> target, DerivedFrom)
//   AddRequirement   node (the Requirement)
//   AddCapabilityEdge edge
//   SupersedePlan    edge (from -> to, Supersedes)
//   RetirePlan       node (id of an existing Plan)
// `rationale` is mandatory for every patch. `evidence` is free-form provenance
// (a receipt id, projection, or NODATA:<reason>); it never substitutes for a
// rationale.
struct PlanPatch {
    PatchOp op = PatchOp::AddWorkItem;
    Node node;
    Edge edge;
    std::string rationale;
    std::string evidence;
};

/* ============================================================================
 * 2. Whole-graph analysis
 * ========================================================================== */

enum class Scale { Macro = 0, Meso, Micro };

enum class FindingKind {
    CoverageGap = 0,    // Requirement without Implements/Evidences
    Contradiction,      // a Contradicts edge
    EvidenceConflict,   // Observed node whose reason is NODATA:<reason>
    UnwiredCapability,  // Capability with no Evidences/WiredTo
    OrphanRequirement,  // Requirement with no incident edge at all
    DependencyCycle,    // SCC of size > 1 or a self-loop
    Bottleneck,         // high fan-in node
    DeadNode,           // no incoming edge and not a Plane/Goal root
    NoDataCluster,      // >= 2 NoData nodes sharing a plane/plan/kind
    MissingTest         // Requirement with no Test edge
};

const char* to_string(Scale s) noexcept;
const char* to_string(FindingKind k) noexcept;
const char* to_string(PatchOp op) noexcept;

struct Finding {
    FindingKind kind = FindingKind::CoverageGap;
    std::string subject;              // node id, "from->to", or cluster key
    std::string detail;               // typed detail, never free prose
    std::vector<std::string> related;  // node ids, sorted
    bool operator==(const Finding& other) const = default;
};

struct GraphAnalysis {
    std::vector<Finding> findings;          // sorted by (kind, subject, related)
    std::vector<std::string> traversal_order; // iterative BFS visit order
    std::vector<std::string> macro_nodes;    // in traversal order
    std::vector<std::string> meso_nodes;
    std::vector<std::string> micro_nodes;
    std::size_t node_count = 0;
    std::size_t edge_count = 0;
    // True when every node was visited exactly once (the graph is fully covered
    // even if it has several components or isolated nodes).
    bool complete = false;
};

// A reviewer-facing bundle. `ranked_targets` is the complete deterministic
// base-score ranking of need-bearing, plannable MAG nodes (before the
// max_items cut and before MMR reordering), so a reviewer can see what was not
// proposed yet. `score_breakdown` is one line per ranked target.
struct PlanProposal {
    std::string goal_id;
    std::vector<PlanPatch> patches;
    std::string rationale;
    std::vector<std::string> ranked_targets;
    GraphAnalysis analysis;
    std::string score_breakdown;
};

/* ============================================================================
 * 3. Planner
 * ========================================================================== */

class ArchitecturePlanner {
public:
    // Whole-graph multi-scale traversal plus every analysis pass. O(V+E),
    // iterative (an explicit stack/queue, never call-stack recursion), so a
    // 50k-node MAG is just a larger vector, not a deeper stack.
    GraphAnalysis analyze(const MacroArchGraph& mag) const;

    // Rank need-bearing nodes, then select a diverse portfolio with MMR
    // (lambda = 60 permille). Emits at most `max_items` WorkItem patches.
    // Exactly one AddRequirement is emitted when the goal statement has no
    // matching Requirement node (and the statement is non-empty).
    // Conservative SupersedePlan/RetirePlan patches may be appended for an
    // orphan Plan that has no receipts, no work items and no contradiction;
    // they always carry a NODATA evidence reason.
    PlanProposal propose(const MacroArchGraph& mag, const std::string& goal_id,
                         const std::string& goal_statement,
                         std::size_t max_items = 8) const;

    // Structural admission. Rejects (with a typed reason):
    //   - an empty goal_id                       -> "goal-id-empty"
    //   - a patch with an empty rationale        -> "patch:<i>:empty-rationale"
    //   - a node id that already exists or repeats -> "patch:<i>:duplicate-node-id:<id>"
    //   - an edge whose endpoint is absent after the whole proposal
    //                                            -> "patch:<i>:dangling-edge:<endpoint>"
    //   - a duplicate / self-loop edge           -> "patch:<i>:duplicate-edge" / "self-loop"
    //   - a WorkItem failing admissible_work_item -> "patch:<i>:inadmissible:<reason>"
    //   - a RetirePlan naming a missing/non-Plan node
    bool validate(const MacroArchGraph& mag, const PlanProposal& p,
                  std::string* reason) const;

    // Independent L5 verification oracle (Plan 30 REQ-30-11, R20 §5.2,
    // CW_R20_NO_ORPHAN_WORK). Every proposed WorkItem must name a master plane
    // in the plan set (strictly L0..L10 - there is no 12th plane), an owning
    // plan, and a MAG edge binding to a Requirement, Invariant or Capability
    // that exists after the proposal. Each field is proven independently and
    // the first failure is reported with its own typed reason:
    //   CW_R20_NO_ORPHAN_WORK:patch:<i>:missing-master-plane
    //   CW_R20_NO_ORPHAN_WORK:patch:<i>:plane-outside-L0-L10:<plane>
    //   CW_R20_NO_ORPHAN_WORK:patch:<i>:missing-owning-plan
    //   CW_R20_NO_ORPHAN_WORK:patch:<i>:no-mag-edge-binding
    // These checks run before the structural `validate`, so an orphan is
    // always refused as an orphan. A fully-bound proposal still has to pass
    // `validate`; when it does not, that structural reason is returned.
    bool validate_proposal(const MacroArchGraph& mag, const PlanProposal& p,
                           std::string* reason) const;

    // All-or-nothing. Validates the entire proposal first, applies to a private
    // copy, and only swaps it into `mag` on full success. On failure `mag` is
    // untouched and *err receives the reason.
    bool apply(MacroArchGraph& mag, const PlanProposal& p, std::string* err) const;
};

} // namespace cyber::arch
