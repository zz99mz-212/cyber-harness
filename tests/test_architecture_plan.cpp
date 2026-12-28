#include "cyber/architecture_plan.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <string>
#include <vector>

using namespace cyber::arch;

namespace {

int g_checks = 0;
int g_failed = 0;

void check(bool cond, const char* msg) {
    ++g_checks;
    if (!cond) {
        ++g_failed;
        std::fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

void add_node(MacroArchGraph& g, const std::string& id, NodeKind kind,
              const std::string& plane = {}, const std::string& plan = {},
              EvidenceState ev = EvidenceState::Observed,
              const std::string& reason = {}) {
    Node n;
    n.id = id;
    n.name = id;
    n.kind = kind;
    n.master_plane = plane;
    n.owning_plan = plan;
    n.evidence = ev;
    n.evidence_reason = reason;
    std::string err;
    check(g.add_node(std::move(n), &err), ("add_node:" + id + ":" + err).c_str());
}

void add_edge(MacroArchGraph& g, const std::string& from, const std::string& to,
              EdgeKind kind) {
    Edge e;
    e.from = from;
    e.to = to;
    e.kind = kind;
    std::string err;
    check(g.add_edge(std::move(e), &err), ("add_edge:" + from + "->" + to + ":" + err).c_str());
}

MacroArchGraph sample_graph() {
    MacroArchGraph g;
    add_node(g, "plane-L5", NodeKind::Plane, "L5", "plan-1");
    add_node(g, "goal-1", NodeKind::Goal, "L5", "plan-1");
    add_node(g, "comp-nodata", NodeKind::Component, "L5", "plan-1",
             EvidenceState::NoData, "NODATA:no-receipt");
    add_node(g, "cap-unwired", NodeKind::Capability, "L5", "plan-1",
             EvidenceState::Reachable);
    add_node(g, "cap-contra-a", NodeKind::Capability, "L5", "plan-1");
    add_node(g, "cap-contra-b", NodeKind::Capability, "L5", "plan-2");
    add_node(g, "req-orphan", NodeKind::Requirement, "L5", "plan-2");
    add_edge(g, "cap-contra-a", "cap-contra-b", EdgeKind::Contradicts);
    add_edge(g, "cap-contra-a", "req-orphan", EdgeKind::WiredTo);
    add_edge(g, "cap-contra-b", "plane-L5", EdgeKind::WiredTo);
    return g;
}

std::size_t count_kind(const GraphAnalysis& a, FindingKind kind) {
    std::size_t n = 0;
    for (const Finding& f : a.findings) {
        if (f.kind == kind) ++n;
    }
    return n;
}

bool has_finding(const GraphAnalysis& a, FindingKind kind, const std::string& subject) {
    for (const Finding& f : a.findings) {
        if (f.kind == kind && f.subject == subject) return true;
    }
    return false;
}

std::string render_analysis(const GraphAnalysis& a) {
    std::string out = "complete:";
    out += a.complete ? "1" : "0";
    out += "|nodes:" + std::to_string(a.node_count);
    out += "|edges:" + std::to_string(a.edge_count);
    out += "|order:";
    for (const std::string& id : a.traversal_order) {
        out += id;
        out.push_back(',');
    }
    out += "|macro:";
    for (const std::string& id : a.macro_nodes) {
        out += id;
        out.push_back(',');
    }
    out += "|meso:";
    for (const std::string& id : a.meso_nodes) {
        out += id;
        out.push_back(',');
    }
    out += "|micro:";
    for (const std::string& id : a.micro_nodes) {
        out += id;
        out.push_back(',');
    }
    out += "|findings:";
    for (const Finding& f : a.findings) {
        out += to_string(f.kind);
        out += ":";
        out += f.subject;
        out += ":";
        out += f.detail;
        out += "[";
        for (const std::string& id : f.related) {
            out += id;
            out.push_back(',');
        }
        out += "];";
    }
    return out;
}

std::string render_proposal(const PlanProposal& p) {
    std::string out = p.goal_id + "|" + p.rationale + "|" + p.score_breakdown + "|ranked:";
    for (const std::string& id : p.ranked_targets) {
        out += id;
        out.push_back(',');
    }
    out += "|patches:";
    for (const PlanPatch& patch : p.patches) {
        out += to_string(patch.op);
        out += ":";
        out += patch.node.id;
        out += ":";
        out += patch.edge.from;
        out += ">";
        out += patch.edge.to;
        out += ":";
        out += to_string(patch.edge.kind);
        out += ":";
        out += patch.rationale;
        out += ":";
        out += patch.evidence;
        out.push_back(';');
    }
    return out;
}

std::vector<std::string> work_targets(const PlanProposal& p) {
    std::vector<std::string> out;
    for (const PlanPatch& patch : p.patches) {
        if (patch.op == PatchOp::AddWorkItem) out.push_back(patch.edge.to);
    }
    return out;
}

bool has_op(const PlanProposal& p, PatchOp op) {
    for (const PlanPatch& patch : p.patches) {
        if (patch.op == op) return true;
    }
    return false;
}

// One bound WorkItem patch: plane + owning plan + a DerivedFrom edge to an
// existing Requirement. Each test below removes exactly one binding.
PlanProposal bound_proposal(const std::string& plane = "L5",
                            const std::string& plan = "plan-1",
                            const std::string& anchor = "req-orphan") {
    PlanProposal p;
    p.goal_id = "goal-1";
    PlanPatch w;
    w.op = PatchOp::AddWorkItem;
    w.node.id = "wi-bound";
    w.node.name = "wi-bound";
    w.node.kind = NodeKind::WorkItem;
    w.node.master_plane = plane;
    w.node.owning_plan = plan;
    w.edge.from = "wi-bound";
    w.edge.to = anchor;
    w.edge.kind = EdgeKind::DerivedFrom;
    w.rationale = "bind work to an existing requirement";
    p.patches.push_back(w);
    return p;
}

/* --- tests --------------------------------------------------------------- */

void test_propose_ordering_and_admissibility() {
    const MacroArchGraph g = sample_graph();
    const ArchitecturePlanner planner;
    const PlanProposal p = planner.propose(g, "goal-1", "Close the wiring gap", 8);

    const std::vector<std::string> expected = {
        "comp-nodata", "cap-contra-a", "cap-contra-b", "cap-unwired", "req-orphan"};
    check(p.ranked_targets == expected, "ranked_targets deterministic multi-signal order");
    check(!p.score_breakdown.empty(), "score breakdown present");
    check(has_op(p, PatchOp::AddRequirement), "goal without requirement proposes one");
    check(has_op(p, PatchOp::AddWorkItem), "need-bearing graph proposes work");

    // Determinism: same input twice, byte-identical rendering.
    check(render_proposal(planner.propose(g, "goal-1", "Close the wiring gap", 8)) ==
              render_proposal(p),
          "propose is deterministic");

    std::string reason;
    check(planner.validate(g, p, &reason), ("proposal validates: " + reason).c_str());

    MacroArchGraph applied = g;
    std::string err;
    check(planner.apply(applied, p, &err), ("proposal applies: " + err).c_str());
    for (const PlanPatch& patch : p.patches) {
        if (patch.op != PatchOp::AddWorkItem) continue;
        std::string why;
        check(admissible_work_item(applied, patch.node, &why),
              ("applied work item admissible: " + why).c_str());
    }
}

void test_validate_rejections() {
    const MacroArchGraph g = sample_graph();
    const ArchitecturePlanner planner;
    std::string reason;

    PlanProposal orphan;
    orphan.goal_id = "goal-1";
    PlanPatch w;
    w.op = PatchOp::AddWorkItem;
    w.node.id = "wi-orphan";
    w.node.kind = NodeKind::WorkItem;
    w.node.master_plane = "L5";
    w.node.owning_plan = "plan-1";
    w.edge.from = "wi-orphan";
    w.edge.to = "comp-nodata";
    w.edge.kind = EdgeKind::DerivedFrom;
    w.rationale = "intentionally orphan";
    orphan.patches.push_back(w);
    check(!planner.validate(g, orphan, &reason), "orphan work item rejected");
    check(reason.find("inadmissible") != std::string::npos, "orphan reason is typed");

    PlanProposal duplicate;
    duplicate.goal_id = "goal-1";
    PlanPatch d1 = w;
    d1.edge.to = "req-orphan";
    PlanPatch d2 = d1;
    duplicate.patches = {d1, d2};
    check(!planner.validate(g, duplicate, &reason), "duplicate node id rejected");
    check(reason.find("duplicate-node-id") != std::string::npos, "duplicate reason typed");

    PlanProposal dangling;
    dangling.goal_id = "goal-1";
    PlanPatch e;
    e.op = PatchOp::AddCapabilityEdge;
    e.edge.from = "req-orphan";
    e.edge.to = "does-not-exist";
    e.edge.kind = EdgeKind::WiredTo;
    e.rationale = "intentional dangling edge";
    dangling.patches.push_back(e);
    check(!planner.validate(g, dangling, &reason), "dangling edge rejected");
    check(reason.find("dangling-edge") != std::string::npos, "dangling reason typed");

    PlanProposal empty_goal;
    empty_goal.goal_id = "";
    check(!planner.validate(g, empty_goal, &reason), "empty goal rejected");
    check(reason == "goal-id-empty", "empty goal reason typed");
}

// REQ-30-11 / R20 §5.2 / CW_R20_NO_ORPHAN_WORK: every WorkItem names a
// master plane, an owning plan and a MAG edge binding. Each missing field is
// proven independently, and there is no 12th plane.
void test_validate_proposal_no_orphan_work() {
    const MacroArchGraph g = sample_graph();
    const ArchitecturePlanner planner;
    std::string reason;

    // Fully bound: accepted.
    check(planner.validate_proposal(g, bound_proposal(), &reason),
          ("fully-bound proposal accepted: " + reason).c_str());

    // Boundary planes L0 and L10 are in the plan set; L11 is not.
    check(planner.validate_proposal(g, bound_proposal("L0"), &reason),
          ("L0 is a valid plane: " + reason).c_str());
    check(planner.validate_proposal(g, bound_proposal("L10"), &reason),
          ("L10 is a valid plane: " + reason).c_str());
    check(!planner.validate_proposal(g, bound_proposal("L11"), &reason),
          "L11 is refused: there is no 12th plane");
    check(reason == "CW_R20_NO_ORPHAN_WORK:patch:0:plane-outside-L0-L10:L11",
          ("L11 reason is typed: " + reason).c_str());

    // Missing master plane, with the other two bindings intact.
    check(!planner.validate_proposal(g, bound_proposal(""), &reason),
          "work item without a master plane is refused");
    check(reason == "CW_R20_NO_ORPHAN_WORK:patch:0:missing-master-plane",
          ("missing plane reason is typed: " + reason).c_str());

    // Missing owning plan, with the other two bindings intact.
    check(!planner.validate_proposal(g, bound_proposal("L5", ""), &reason),
          "work item without an owning plan is refused");
    check(reason == "CW_R20_NO_ORPHAN_WORK:patch:0:missing-owning-plan",
          ("missing owner reason is typed: " + reason).c_str());

    // No MAG edge binding: the DerivedFrom edge lands on a Component, which is
    // not a Requirement/Invariant/Capability anchor.
    check(!planner.validate_proposal(g, bound_proposal("L5", "plan-1", "comp-nodata"),
                                     &reason),
          "work item without a MAG anchor edge is refused");
    check(reason == "CW_R20_NO_ORPHAN_WORK:patch:0:no-mag-edge-binding",
          ("orphan edge reason is typed: " + reason).c_str());

    // A structurally invalid proposal is still refused after the bindings
    // pass: the capability edge binds the item, the DerivedFrom edge dangles.
    PlanProposal dangling = bound_proposal("L5", "plan-1", "does-not-exist");
    PlanPatch cap;
    cap.op = PatchOp::AddCapabilityEdge;
    cap.edge.from = "wi-bound";
    cap.edge.to = "cap-unwired";
    cap.edge.kind = EdgeKind::WiredTo;
    cap.rationale = "bind to an existing capability";
    dangling.patches.push_back(cap);
    check(!planner.validate_proposal(g, dangling, &reason),
          "bound-but-dangling proposal is refused");
    check(reason.find("dangling-edge") != std::string::npos,
          ("dangling reason is typed: " + reason).c_str());
}

void test_apply_atomic() {
    const MacroArchGraph g = sample_graph();
    const std::string before = g.to_json();
    const ArchitecturePlanner planner;

    PlanProposal bad;
    bad.goal_id = "goal-1";
    PlanPatch e;
    e.op = PatchOp::AddCapabilityEdge;
    e.edge.from = "req-orphan";
    e.edge.to = "missing";
    e.edge.kind = EdgeKind::WiredTo;
    e.rationale = "invalid by construction";
    bad.patches.push_back(e);

    MacroArchGraph applied = g;
    std::string err;
    check(!planner.apply(applied, bad, &err), "invalid proposal does not apply");
    check(applied.to_json() == before, "failed apply leaves graph byte-identical");
}

void test_fully_observed_graph_has_no_fabricated_work() {
    MacroArchGraph g;
    add_node(g, "goal-1", NodeKind::Goal, "L0", "plan-1");
    add_node(g, "plan-1", NodeKind::Plan, "L0", "plan-1");
    add_node(g, "plane-1", NodeKind::Plane, "L0", "plan-1");
    add_node(g, "comp-1", NodeKind::Component, "L0", "plan-1");
    add_node(g, "comp-2", NodeKind::Component, "L0", "plan-1");
    add_node(g, "req-1", NodeKind::Requirement, "L0", "plan-1");
    add_node(g, "cap-1", NodeKind::Capability, "L0", "plan-1");
    add_node(g, "test-1", NodeKind::Test, "L0", "plan-1");
    // Name the requirement after the goal so no AddRequirement is needed.
    MacroArchGraph named;
    for (const Node* n : g.nodes()) {
        Node copy = *n;
        if (copy.id == "req-1") copy.name = "Close the gap";
        std::string err;
        check(named.add_node(std::move(copy), &err), "fully-observed node");
    }
    for (const Edge* e : g.edges()) {
        std::string err;
        check(named.add_edge(*e, &err), "fully-observed edge copy");
    }
    add_edge(named, "goal-1", "plane-1", EdgeKind::Owns);
    add_edge(named, "goal-1", "plan-1", EdgeKind::Owns);
    add_edge(named, "plan-1", "plane-1", EdgeKind::Owns);
    add_edge(named, "plane-1", "comp-1", EdgeKind::Owns);
    add_edge(named, "comp-1", "req-1", EdgeKind::DependsOn);
    add_edge(named, "req-1", "comp-2", EdgeKind::Implements);
    add_edge(named, "comp-2", "cap-1", EdgeKind::WiredTo);
    add_edge(named, "comp-1", "test-1", EdgeKind::Tests);
    add_edge(named, "test-1", "req-1", EdgeKind::Tests);

    const ArchitecturePlanner planner;
    const PlanProposal p = planner.propose(named, "goal-1", "Close the gap", 8);
    check(!has_op(p, PatchOp::AddWorkItem), "fully observed graph fabricates no work");
    check(p.patches.empty(), "fully observed graph yields an empty proposal");
    check(p.ranked_targets.empty(), "fully observed graph has no ranked targets");
}

MacroArchGraph build_multisignal() {
    MacroArchGraph g;
    add_node(g, "plane-A", NodeKind::Plane, "L3", "plan-A");
    add_node(g, "comp-a", NodeKind::Component, "L3", "plan-A");
    add_node(g, "cap-unwired", NodeKind::Capability, "L3", "plan-A");
    add_node(g, "req-gap", NodeKind::Requirement, "L3", "plan-A");
    add_node(g, "req-orphan", NodeKind::Requirement, "L3", "plan-A");
    add_node(g, "nodata-1", NodeKind::Component, "L3", "plan-A",
             EvidenceState::NoData, "NODATA:a");
    add_node(g, "nodata-2", NodeKind::Component, "L3", "plan-A",
             EvidenceState::NoData, "NODATA:b");
    add_node(g, "conflict", NodeKind::Component, "L3", "plan-A",
             EvidenceState::Observed, "NODATA:conflicting-channel");
    add_node(g, "cycle-a", NodeKind::Component, "L3", "plan-A");
    add_node(g, "cycle-b", NodeKind::Component, "L3", "plan-A");
    add_node(g, "hub", NodeKind::Component, "L3", "plan-A");
    add_node(g, "contra-a", NodeKind::Component, "L3", "plan-A");
    add_node(g, "contra-b", NodeKind::Component, "L3", "plan-A");
    for (int i = 0; i < 8; ++i) {
        add_node(g, "hub-in-" + std::to_string(i), NodeKind::Component, "L3", "plan-A");
        add_edge(g, "hub-in-" + std::to_string(i), "hub", EdgeKind::DependsOn);
    }
    add_edge(g, "cycle-a", "cycle-b", EdgeKind::DependsOn);
    add_edge(g, "cycle-b", "cycle-a", EdgeKind::DependsOn);
    add_edge(g, "contra-a", "contra-b", EdgeKind::Contradicts);
    return g;
}

void test_analysis_passes_fire() {
    const ArchitecturePlanner planner;
    const GraphAnalysis a = planner.analyze(build_multisignal());
    check(a.complete, "multi-signal traversal complete");
    check(a.traversal_order.size() == a.node_count, "every node visited once");
    check(!a.macro_nodes.empty(), "macro scale populated");
    check(!a.meso_nodes.empty(), "meso scale populated");
    check(!a.micro_nodes.empty(), "micro scale populated");
    check(a.macro_nodes.size() + a.meso_nodes.size() + a.micro_nodes.size() ==
              a.node_count,
          "scale buckets partition the graph");
    check(count_kind(a, FindingKind::CoverageGap) > 0, "coverage gap pass fires");
    check(count_kind(a, FindingKind::Contradiction) > 0, "contradiction pass fires");
    check(count_kind(a, FindingKind::EvidenceConflict) > 0, "evidence conflict pass fires");
    check(count_kind(a, FindingKind::UnwiredCapability) > 0, "unwired capability pass fires");
    check(count_kind(a, FindingKind::OrphanRequirement) > 0, "orphan requirement pass fires");
    check(count_kind(a, FindingKind::DependencyCycle) > 0, "dependency cycle pass fires");
    check(count_kind(a, FindingKind::Bottleneck) > 0, "bottleneck pass fires");
    check(count_kind(a, FindingKind::DeadNode) > 0, "dead node pass fires");
    check(count_kind(a, FindingKind::NoDataCluster) > 0, "NoData cluster pass fires");
    check(count_kind(a, FindingKind::MissingTest) > 0, "missing test pass fires");
    check(has_finding(a, FindingKind::Bottleneck, "hub"), "hub is the bottleneck");
}

void test_portfolio_diversity() {
    MacroArchGraph g;
    for (int i = 0; i < 6; ++i) {
        add_node(g, "a-" + std::to_string(i), NodeKind::Component, "L7", "plan-7",
                 EvidenceState::NoData, "NODATA:no-receipt");
    }
    add_node(g, "b-0", NodeKind::Component, "L8", "plan-7",
             EvidenceState::NoData, "NODATA:no-receipt");
    const ArchitecturePlanner planner;
    const PlanProposal p = planner.propose(g, "goal-7", "Diversify work", 2);
    const std::vector<std::string> targets = work_targets(p);
    check(targets.size() == 2, "two diverse work items selected");
    if (targets.size() == 2) {
        check(targets[0].rfind("a-", 0) == 0, "highest-scoring cluster goes first");
        check(targets[1].rfind("b-", 0) == 0,
              "MMR penalty steers the second item to a different cluster");
    }
    std::string reason;
    check(planner.validate(g, p, &reason), ("diverse proposal validates: " + reason).c_str());
}

void test_plan_lifecycle_proposals() {
    const ArchitecturePlanner planner;
    {
        MacroArchGraph g;
        add_node(g, "goal-1", NodeKind::Goal, "L1", "plan-goal");
        add_node(g, "plan-goal", NodeKind::Plan, "L1", "plan-goal");
        add_node(g, "plan-orphan", NodeKind::Plan, "L1", "plan-orphan");
        const PlanProposal p = planner.propose(g, "goal-1", "Lifecycle goal", 8);
        check(has_op(p, PatchOp::SupersedePlan), "orphan plan is superseded, not hidden");
        std::string reason;
        check(planner.validate(g, p, &reason), ("supersede proposal validates: " + reason).c_str());
        MacroArchGraph applied = g;
        std::string err;
        check(planner.apply(applied, p, &err), ("supersede applies: " + err).c_str());
        bool found = false;
        for (const Edge* e : applied.edges_of("plan-goal", true)) {
            if (e->to == "plan-orphan" && e->kind == EdgeKind::Supersedes) found = true;
        }
        check(found, "supersedes edge present after apply");
    }
    {
        MacroArchGraph g;
        add_node(g, "plan-orphan", NodeKind::Plan, "L1", "plan-orphan");
        const PlanProposal p = planner.propose(g, "goal-x", "", 8);
        check(has_op(p, PatchOp::RetirePlan), "orphan plan with no goal plan is retired");
        std::string reason;
        check(planner.validate(g, p, &reason), ("retire proposal validates: " + reason).c_str());
        MacroArchGraph applied = g;
        std::string err;
        check(planner.apply(applied, p, &err), ("retire applies: " + err).c_str());
        check(applied.node("plan-orphan") == nullptr, "retired plan removed");
    }
}

void test_apply_then_revalidate_has_no_duplicate_ids() {
    const MacroArchGraph g = sample_graph();
    const ArchitecturePlanner planner;
    const PlanProposal p = planner.propose(g, "goal-1", "Close the wiring gap", 8);
    MacroArchGraph applied = g;
    std::string err;
    check(planner.apply(applied, p, &err), ("revalidate setup applies: " + err).c_str());

    std::string reason;
    check(!planner.validate(applied, p, &reason),
          "replaying the same proposal is rejected");
    check(reason.find("duplicate-node-id") != std::string::npos,
          "replay reason is duplicate-node-id");

    const PlanProposal again = planner.propose(applied, "goal-1", "Close the wiring gap", 8);
    for (const PlanPatch& patch : again.patches) {
        if (patch.op != PatchOp::AddWorkItem &&
            patch.op != PatchOp::AddRequirement) {
            continue;
        }
        check(applied.node(patch.node.id) == nullptr,
              "re-proposal does not recreate an existing node id");
    }
    check(planner.validate(applied, again, &reason),
          ("re-proposal validates against the new graph: " + reason).c_str());
}

void test_large_graph_and_insertion_order() {
    constexpr std::size_t kNodes = 50000;
    MacroArchGraph g;
    const NodeKind kinds[] = {NodeKind::Component, NodeKind::SourceUnit,
                              NodeKind::Symbol,    NodeKind::Requirement,
                              NodeKind::Capability, NodeKind::Test};
    const EvidenceState evidence[] = {EvidenceState::Observed, EvidenceState::Reachable,
                                      EvidenceState::NoData, EvidenceState::Target};
    for (std::size_t i = 0; i < kNodes; ++i) {
        add_node(g, "n" + std::to_string(i), kinds[i % 6],
                 "L" + std::to_string(i % 7), "plan-" + std::to_string(i % 11),
                 evidence[i % 4],
                 evidence[i % 4] == EvidenceState::NoData ? "NODATA:generated" : "");
    }
    for (std::size_t i = 1; i < 1000; ++i) {
        add_edge(g, "n" + std::to_string(i - 1), "n" + std::to_string(i),
                 EdgeKind::DependsOn);
    }

    const ArchitecturePlanner planner;
    const auto start = std::chrono::steady_clock::now();
    const GraphAnalysis a = planner.analyze(g);
    const PlanProposal p = planner.propose(g, "goal-large", "Scale the planner", 4);
    const auto stop = std::chrono::steady_clock::now();
    const double seconds =
        std::chrono::duration<double>(stop - start).count();

    check(a.node_count == kNodes, "large graph node count");
    check(a.complete, "large graph fully traversed");
    check(a.traversal_order.size() == kNodes, "large graph visits every node once");
    check(a.macro_nodes.size() + a.meso_nodes.size() + a.micro_nodes.size() == kNodes,
          "large graph scale buckets partition");
    check(seconds < 30.0, "large graph analysis stays within a generous time bound");
    std::size_t work = 0;
    for (const PlanPatch& patch : p.patches) {
        if (patch.op == PatchOp::AddWorkItem) ++work;
    }
    check(work <= 4, "large graph portfolio respects max_items");
    std::string reason;
    check(planner.validate(g, p, &reason),
          ("large graph proposal validates: " + reason).c_str());

    // Insertion order must not matter: rebuild the sample graph backwards.
    MacroArchGraph forward = sample_graph();
    MacroArchGraph backward;
    const std::vector<const Node*> nodes = forward.nodes();
    for (auto it = nodes.rbegin(); it != nodes.rend(); ++it) {
        std::string err;
        check(backward.add_node(**it, &err), "reverse node insertion");
    }
    const std::vector<const Edge*> edges = forward.edges();
    for (auto it = edges.rbegin(); it != edges.rend(); ++it) {
        std::string err;
        check(backward.add_edge(**it, &err), "reverse edge insertion");
    }
    check(render_analysis(planner.analyze(forward)) ==
              render_analysis(planner.analyze(backward)),
          "analysis independent of insertion order");
    check(render_proposal(planner.propose(forward, "goal-1", "Close the wiring gap", 8)) ==
              render_proposal(planner.propose(backward, "goal-1", "Close the wiring gap", 8)),
          "proposal independent of insertion order");
}

} // namespace

int main() {
    test_propose_ordering_and_admissibility();
    test_validate_rejections();
    test_validate_proposal_no_orphan_work();
    test_apply_atomic();
    test_fully_observed_graph_has_no_fabricated_work();
    test_analysis_passes_fire();
    test_portfolio_diversity();
    test_plan_lifecycle_proposals();
    test_apply_then_revalidate_has_no_duplicate_ids();
    test_large_graph_and_insertion_order();

    std::fprintf(stderr, "%d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
