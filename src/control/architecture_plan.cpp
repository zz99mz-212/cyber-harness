#include "cyber/architecture_plan.hpp"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace cyber::arch {

/* ============================================================================
 * Vocabulary
 * ========================================================================== */

const char* to_string(Scale s) noexcept {
    switch (s) {
        case Scale::Macro: return "Macro";
        case Scale::Meso:  return "Meso";
        case Scale::Micro: return "Micro";
    }
    return "Unknown";
}

const char* to_string(FindingKind k) noexcept {
    switch (k) {
        case FindingKind::CoverageGap:       return "CoverageGap";
        case FindingKind::Contradiction:     return "Contradiction";
        case FindingKind::EvidenceConflict:  return "EvidenceConflict";
        case FindingKind::UnwiredCapability: return "UnwiredCapability";
        case FindingKind::OrphanRequirement: return "OrphanRequirement";
        case FindingKind::DependencyCycle:   return "DependencyCycle";
        case FindingKind::Bottleneck:        return "Bottleneck";
        case FindingKind::DeadNode:          return "DeadNode";
        case FindingKind::NoDataCluster:     return "NoDataCluster";
        case FindingKind::MissingTest:       return "MissingTest";
    }
    return "Unknown";
}

const char* to_string(PatchOp op) noexcept {
    switch (op) {
        case PatchOp::AddWorkItem:      return "AddWorkItem";
        case PatchOp::AddRequirement:   return "AddRequirement";
        case PatchOp::AddCapabilityEdge:return "AddCapabilityEdge";
        case PatchOp::SupersedePlan:    return "SupersedePlan";
        case PatchOp::RetirePlan:       return "RetirePlan";
    }
    return "Unknown";
}

namespace {

/* ============================================================================
 * Graph facts - one linear pass, shared by analysis and planning
 * ========================================================================== */

struct Link {
    std::string other;
    EdgeKind kind = EdgeKind::DependsOn;
};

struct GraphFacts {
    std::vector<const Node*> nodes;  // sorted by id (MacroArchGraph::nodes)
    std::vector<const Edge*> edges;  // sorted (MacroArchGraph::edges)
    std::unordered_map<std::string, const Node*> by_id;
    std::unordered_map<std::string, std::vector<Link>> out_links;
    std::unordered_map<std::string, std::vector<Link>> in_links;
    std::unordered_map<std::string, std::size_t> indegree;
    std::unordered_map<std::string, std::size_t> outdegree;
};

void dedupe_links(std::vector<Link>& links) {
    links.erase(std::unique(links.begin(), links.end(),
                            [](const Link& a, const Link& b) {
                                return a.other == b.other && a.kind == b.kind;
                            }),
                links.end());
}

GraphFacts compute_facts(const MacroArchGraph& mag) {
    GraphFacts f;
    f.nodes = mag.nodes();
    f.edges = mag.edges();
    f.by_id.reserve(f.nodes.size());
    f.out_links.reserve(f.nodes.size());
    f.in_links.reserve(f.nodes.size());
    f.indegree.reserve(f.nodes.size());
    f.outdegree.reserve(f.nodes.size());
    for (const Node* n : f.nodes) {
        f.by_id.emplace(n->id, n);
        f.out_links[n->id];
        f.in_links[n->id];
        f.indegree[n->id] = 0;
        f.outdegree[n->id] = 0;
    }
    for (const Edge* e : f.edges) {
        f.out_links[e->from].push_back(Link{e->to, e->kind});
        f.in_links[e->to].push_back(Link{e->from, e->kind});
        ++f.indegree[e->to];
        ++f.outdegree[e->from];
    }
    // Edges arrive sorted by (from, to, kind), so each adjacency list is already
    // ordered and only consecutive duplicates need removing.
    for (auto& [id, links] : f.out_links) {
        (void)id;
        dedupe_links(links);
    }
    for (auto& [id, links] : f.in_links) {
        (void)id;
        dedupe_links(links);
    }
    return f;
}

bool has_link(const GraphFacts& f, const std::string& id, EdgeKind kind) {
    for (const Link& l : f.out_links.at(id)) {
        if (l.kind == kind) return true;
    }
    for (const Link& l : f.in_links.at(id)) {
        if (l.kind == kind) return true;
    }
    return false;
}

std::size_t incident(const GraphFacts& f, const std::string& id) {
    return f.indegree.at(id) + f.outdegree.at(id);
}

Scale scale_of(NodeKind k) noexcept {
    switch (k) {
        case NodeKind::Plane:
        case NodeKind::Plan:
        case NodeKind::Goal:
            return Scale::Macro;
        case NodeKind::Component:
        case NodeKind::SourceUnit:
        case NodeKind::Capability:
        case NodeKind::Test:
        case NodeKind::Receipt:
            return Scale::Meso;
        case NodeKind::Symbol:
        case NodeKind::Requirement:
        case NodeKind::Invariant:
        case NodeKind::WorkItem:
        case NodeKind::Class:
        case NodeKind::Function:
        case NodeKind::Field:
        case NodeKind::Namespace:
        case NodeKind::Module:
        case NodeKind::Macro:
        case NodeKind::Enum:
        case NodeKind::Struct:
        case NodeKind::Trait:
        case NodeKind::Table:
        case NodeKind::Route:
        case NodeKind::ConfigKey:
            return Scale::Micro;
        case NodeKind::Section:
            return Scale::Meso;
    }
    return Scale::Micro;
}

std::string cluster_key(const Node& n) {
    if (!n.master_plane.empty()) return "plane:" + n.master_plane;
    if (!n.owning_plan.empty()) return "plan:" + n.owning_plan;
    return std::string("kind:") + to_string(n.kind);
}

bool attachable_kind(NodeKind k) noexcept {
    return k == NodeKind::Requirement || k == NodeKind::Invariant ||
           k == NodeKind::Capability;
}

// The plan set is strictly L0..L10; there is no 12th plane. Accepts exactly
// "L" followed by a decimal 0..10 (no sign, no padding requirement, no
// surrounding space).
bool plane_in_plan_set(std::string_view plane) noexcept {
    if (plane.size() < 2 || plane[0] != 'L') return false;
    if (plane.size() > 2 && plane[1] == '0') return false; // no zero padding
    unsigned value = 0;
    for (std::size_t i = 1; i < plane.size(); ++i) {
        const char c = plane[i];
        if (c < '0' || c > '9') return false;
        value = value * 10 + static_cast<unsigned>(c - '0');
        if (value > 10) return false;
    }
    return true;
}

/* ============================================================================
 * Whole-graph traversal (iterative) + analysis passes
 * ========================================================================== */

void traverse(const GraphFacts& f, GraphAnalysis& a) {
    std::unordered_map<std::string, bool> seen;
    seen.reserve(f.nodes.size());
    for (const Node* root : f.nodes) {
        if (seen[root->id]) continue;
        // BFS with an index head instead of pop_front: O(V+E), no recursion.
        std::vector<std::string> queue;
        queue.push_back(root->id);
        seen[root->id] = true;
        for (std::size_t head = 0; head < queue.size(); ++head) {
            const std::string& u = queue[head];
            a.traversal_order.push_back(u);
            const Node* n = f.by_id.at(u);
            switch (scale_of(n->kind)) {
                case Scale::Macro: a.macro_nodes.push_back(u); break;
                case Scale::Meso:  a.meso_nodes.push_back(u);  break;
                case Scale::Micro: a.micro_nodes.push_back(u); break;
            }
            for (const Link& l : f.out_links.at(u)) {
                if (!seen[l.other]) {
                    seen[l.other] = true;
                    queue.push_back(l.other);
                }
            }
        }
    }
    a.complete = a.traversal_order.size() == f.nodes.size();
}

GraphAnalysis build_analysis(const MacroArchGraph& mag, const GraphFacts& f) {
    GraphAnalysis a;
    a.node_count = f.nodes.size();
    a.edge_count = f.edges.size();
    traverse(f, a);

    std::vector<Finding> out;
    const auto add = [&out](FindingKind kind, std::string subject, std::string detail,
                            std::vector<std::string> related = {}) {
        std::sort(related.begin(), related.end());
        related.erase(std::unique(related.begin(), related.end()), related.end());
        out.push_back(Finding{kind, std::move(subject), std::move(detail),
                              std::move(related)});
    };

    // Contradicts edges.
    for (const Edge* e : f.edges) {
        if (e->kind == EdgeKind::Contradicts) {
            add(FindingKind::Contradiction, e->from + "->" + e->to, "contradicts-edge",
                {e->from, e->to});
        }
    }

    // Per-node passes.
    std::map<std::string, std::vector<std::string>> nodata_clusters;
    for (const Node* n : f.nodes) {
        if (n->evidence == EvidenceState::Observed &&
            n->evidence_reason.rfind("NODATA:", 0) == 0) {
            add(FindingKind::EvidenceConflict, n->id, n->evidence_reason);
        }
        if (n->evidence == EvidenceState::NoData) {
            nodata_clusters[cluster_key(*n)].push_back(n->id);
        }
        if (n->kind == NodeKind::Capability) {
            const bool wired = has_link(f, n->id, EdgeKind::Evidences) ||
                               has_link(f, n->id, EdgeKind::WiredTo);
            if (!wired) {
                add(FindingKind::UnwiredCapability, n->id,
                    "capability-without-evidences-or-wired_to");
            }
        }
        if (n->kind == NodeKind::Requirement) {
            const bool implemented = has_link(f, n->id, EdgeKind::Implements) ||
                                     has_link(f, n->id, EdgeKind::Evidences);
            if (!implemented) {
                add(FindingKind::CoverageGap, n->id,
                    "requirement-without-implements-or-evidences");
            }
            if (!has_link(f, n->id, EdgeKind::Tests)) {
                add(FindingKind::MissingTest, n->id, "requirement-without-test-edge");
            }
            if (incident(f, n->id) == 0) {
                add(FindingKind::OrphanRequirement, n->id,
                    "requirement-with-no-incident-edge");
            }
        }
        if (f.indegree.at(n->id) >= 8) {
            add(FindingKind::Bottleneck, n->id,
                "fan-in:" + std::to_string(f.indegree.at(n->id)));
        }
        if (f.indegree.at(n->id) == 0 && n->kind != NodeKind::Plane &&
            n->kind != NodeKind::Goal) {
            add(FindingKind::DeadNode, n->id, "no-incoming-edge");
        }
    }

    // Dependency cycles come from the MAG's own iterative SCC pass.
    for (const std::vector<std::string>& cycle : mag.find_cycles()) {
        std::string subject = "cycle";
        for (const std::string& id : cycle) {
            subject += ":";
            subject += id;
        }
        add(FindingKind::DependencyCycle, std::move(subject),
            "strongly-connected-component", cycle);
    }

    // NoData clusters: sharing a plane/plan/kind is a local evidence drought.
    for (const auto& [key, ids] : nodata_clusters) {
        if (ids.size() < 2) continue;
        add(FindingKind::NoDataCluster, key,
            "nodata-cluster-size:" + std::to_string(ids.size()), ids);
    }

    std::sort(out.begin(), out.end(), [](const Finding& x, const Finding& y) {
        if (x.kind != y.kind) return static_cast<int>(x.kind) < static_cast<int>(y.kind);
        if (x.subject != y.subject) return x.subject < y.subject;
        if (x.detail != y.detail) return x.detail < y.detail;
        return x.related < y.related;
    });
    a.findings = std::move(out);
    return a;
}

/* ============================================================================
 * Multi-signal scoring
 * ========================================================================== */

using Signals = unsigned;

constexpr Signals kSigTarget = 1u << 0;
constexpr Signals kSigNoData = 1u << 1;
constexpr Signals kSigUnwired = 1u << 2;
constexpr Signals kSigContradiction = 1u << 3;
constexpr Signals kSigEvidenceConflict = 1u << 4;
constexpr Signals kSigCoverageGap = 1u << 5;
constexpr Signals kSigOrphanRequirement = 1u << 6;
constexpr Signals kSigCycle = 1u << 7;
constexpr Signals kSigBottleneck = 1u << 8;
constexpr Signals kSigDead = 1u << 9;
constexpr Signals kSigNoDataCluster = 1u << 10;
constexpr Signals kSigMissingTest = 1u << 11;

Signals signal_for(FindingKind k) {
    switch (k) {
        case FindingKind::CoverageGap:       return kSigCoverageGap;
        case FindingKind::Contradiction:     return kSigContradiction;
        case FindingKind::EvidenceConflict:  return kSigEvidenceConflict;
        case FindingKind::UnwiredCapability: return kSigUnwired;
        case FindingKind::OrphanRequirement: return kSigOrphanRequirement;
        case FindingKind::DependencyCycle:   return kSigCycle;
        case FindingKind::Bottleneck:        return kSigBottleneck;
        case FindingKind::DeadNode:          return kSigDead;
        case FindingKind::NoDataCluster:     return kSigNoDataCluster;
        case FindingKind::MissingTest:       return kSigMissingTest;
    }
    return 0;
}

int base_score(Signals s, std::size_t indegree) {
    int total = 0;
    if (s & kSigNoData) total += 100;
    if (s & kSigContradiction) total += 80;
    if (s & kSigEvidenceConflict) total += 80;
    if (s & kSigCycle) total += 70;
    if (s & kSigUnwired) total += 60;
    if (s & kSigCoverageGap) total += 50;
    if (s & kSigOrphanRequirement) total += 40;
    if (s & kSigMissingTest) total += 30;
    if (s & kSigBottleneck) total += 30 + static_cast<int>(std::min<std::size_t>(indegree, 20));
    if (s & kSigDead) total += 20;
    if (s & kSigNoDataCluster) total += 15;
    if (s & kSigTarget) total += 10;
    return total;
}

std::string signal_names(Signals s) {
    struct Named {
        Signals bit;
        const char* name;
    };
    static constexpr Named kNamed[] = {
        {kSigNoData, "nodata"},          {kSigContradiction, "contradiction"},
        {kSigEvidenceConflict, "evidence-conflict"},
        {kSigCycle, "dependency-cycle"}, {kSigUnwired, "unwired-capability"},
        {kSigCoverageGap, "coverage-gap"},
        {kSigOrphanRequirement, "orphan-requirement"},
        {kSigMissingTest, "missing-test"}, {kSigBottleneck, "bottleneck"},
        {kSigDead, "dead-node"},          {kSigNoDataCluster, "nodata-cluster"},
        {kSigTarget, "target"},
    };
    std::string out;
    for (const Named& n : kNamed) {
        if ((s & n.bit) == 0) continue;
        if (!out.empty()) out.push_back(',');
        out += n.name;
    }
    return out;
}

struct Candidate {
    const Node* node = nullptr;
    Signals signals = 0;
    int base = 0;
    std::string cluster;
};

int similarity_permille(const Candidate& a, const Candidate& b) {
    const int cluster_part = a.cluster == b.cluster ? 500 : 0;
    const Signals inter = a.signals & b.signals;
    const Signals uni = a.signals | b.signals;
    const int jaccard = uni == 0
                            ? 0
                            : static_cast<int>(std::popcount(inter)) * 1000 /
                                  static_cast<int>(std::popcount(uni));
    return cluster_part + jaccard / 2;
}

constexpr int kMmrLambda = 60;

/* ============================================================================
 * Small helpers
 * ========================================================================== */

bool requirement_matches(const Node& n, const std::string& goal_id,
                         const std::string& goal_statement) {
    if (n.kind != NodeKind::Requirement) return false;
    if (!goal_id.empty() && n.id == goal_id) return true;
    const auto it = n.attrs.find("goal");
    if (it != n.attrs.end() && it->second == goal_id) return true;
    return !goal_statement.empty() && n.name == goal_statement;
}

std::string unique_id(const MacroArchGraph& mag, const std::set<std::string>& used,
                      const std::string& base) {
    if (mag.node(base) == nullptr && !used.contains(base)) return base;
    for (std::size_t i = 1;; ++i) {
        std::string candidate = base + "-" + std::to_string(i);
        if (mag.node(candidate) == nullptr && !used.contains(candidate)) {
            return candidate;
        }
    }
}

bool rebuild_without(MacroArchGraph& g, const std::string& id) {
    MacroArchGraph next;
    for (const Node* n : g.nodes()) {
        if (n->id == id) continue;
        if (!next.add_node(*n)) return false;
    }
    for (const Edge* e : g.edges()) {
        if (e->from == id || e->to == id) continue;
        if (!next.add_edge(*e)) return false;
    }
    g = std::move(next);
    return true;
}

} // namespace

/* ============================================================================
 * ArchitecturePlanner
 * ========================================================================== */

GraphAnalysis ArchitecturePlanner::analyze(const MacroArchGraph& mag) const {
    return build_analysis(mag, compute_facts(mag));
}

PlanProposal ArchitecturePlanner::propose(const MacroArchGraph& mag,
                                          const std::string& goal_id,
                                          const std::string& goal_statement,
                                          std::size_t max_items) const {
    PlanProposal p;
    p.goal_id = goal_id;

    const GraphFacts f = compute_facts(mag);
    p.analysis = build_analysis(mag, f);

    // Collapse findings into per-node signal bits.
    std::unordered_map<std::string, Signals> signals;
    signals.reserve(f.nodes.size());
    for (const Node* n : f.nodes) {
        if (n->evidence == EvidenceState::NoData) signals[n->id] |= kSigNoData;
        if (n->evidence == EvidenceState::Target) signals[n->id] |= kSigTarget;
    }
    for (const Finding& finding : p.analysis.findings) {
        const Signals bit = signal_for(finding.kind);
        if (f.by_id.contains(finding.subject)) signals[finding.subject] |= bit;
        for (const std::string& id : finding.related) signals[id] |= bit;
    }

    // Goal requirement: existing match, else one proposed Requirement.
    std::string req_id;
    for (const Node* n : f.nodes) {
        if (requirement_matches(*n, goal_id, goal_statement)) {
            req_id = n->id;
            break;
        }
    }
    std::set<std::string> created;
    for (const Node* n : f.nodes) created.insert(n->id);

    const Node* goal_node = mag.node(goal_id);
    bool add_requirement = false;
    if (req_id.empty() && !goal_statement.empty()) {
        const std::string base =
            "req-" + (goal_id.empty() ? std::string("unidentified") : goal_id);
        req_id = unique_id(mag, created, base);
        created.insert(req_id);
        add_requirement = true;
    }
    if (add_requirement) {
        PlanPatch patch;
        patch.op = PatchOp::AddRequirement;
        patch.node.id = req_id;
        patch.node.name = goal_statement;
        patch.node.kind = NodeKind::Requirement;
        patch.node.evidence = EvidenceState::NoData;
        patch.node.evidence_reason = "NODATA:goal-requirement-unmapped";
        if (goal_node != nullptr) {
            patch.node.master_plane = goal_node->master_plane;
            patch.node.owning_plan = goal_node->owning_plan;
        }
        patch.rationale = "goal-statement-has-no-matching-requirement";
        patch.evidence = "goal:" + goal_id;
        p.patches.push_back(std::move(patch));
    }

    // Plannable candidates: need-bearing nodes attached to a plane and plan.
    std::vector<Candidate> candidates;
    for (const Node* n : f.nodes) {
        if (n->kind == NodeKind::Plane || n->kind == NodeKind::Goal ||
            n->kind == NodeKind::Plan || n->kind == NodeKind::WorkItem) {
            continue;
        }
        if (n->master_plane.empty() || n->owning_plan.empty()) continue;
        const Signals s = signals[n->id];
        if (s == 0) continue;
        candidates.push_back(Candidate{n, s, base_score(s, f.indegree.at(n->id)),
                                       cluster_key(*n)});
    }
    std::sort(candidates.begin(), candidates.end(),
              [](const Candidate& a, const Candidate& b) {
                  if (a.base != b.base) return a.base > b.base;
                  return a.node->id < b.node->id;
              });
    for (const Candidate& c : candidates) p.ranked_targets.push_back(c.node->id);

    // MMR portfolio selection.
    const std::size_t limit = std::min(max_items, candidates.size());
    std::vector<std::size_t> selected;
    std::vector<bool> used(candidates.size(), false);
    std::vector<int> penalty(candidates.size(), 0);
    std::vector<int> effective(candidates.size(), 0);
    for (std::size_t step = 0; step < limit; ++step) {
        std::size_t best = candidates.size();
        int best_eff = std::numeric_limits<int>::min();
        for (std::size_t i = 0; i < candidates.size(); ++i) {
            if (used[i]) continue;
            int max_sim = 0;
            for (std::size_t j : selected) {
                max_sim = std::max(max_sim,
                                   similarity_permille(candidates[i], candidates[j]));
            }
            const int pen = kMmrLambda * max_sim / 1000;
            const int eff = candidates[i].base - pen;
            if (best == candidates.size() || eff > best_eff ||
                (eff == best_eff && candidates[i].node->id < candidates[best].node->id)) {
                best = i;
                best_eff = eff;
            }
        }
        if (best == candidates.size()) break;
        int max_sim = 0;
        for (std::size_t j : selected) {
            max_sim = std::max(max_sim, similarity_permille(candidates[best], candidates[j]));
        }
        penalty[best] = kMmrLambda * max_sim / 1000;
        effective[best] = best_eff;
        used[best] = true;
        selected.push_back(best);
    }
    for (std::size_t i = 0; i < candidates.size(); ++i) {
        if (used[i]) continue;
        int max_sim = 0;
        for (std::size_t j : selected) {
            max_sim = std::max(max_sim, similarity_permille(candidates[i], candidates[j]));
        }
        penalty[i] = kMmrLambda * max_sim / 1000;
        effective[i] = candidates[i].base - penalty[i];
    }

    // Deterministic per-target score breakdown.
    for (std::size_t i = 0; i < candidates.size(); ++i) {
        if (i != 0) p.score_breakdown.push_back('\n');
        std::size_t step = 0;
        for (std::size_t k = 0; k < selected.size(); ++k) {
            if (selected[k] == i) step = k + 1;
        }
        p.score_breakdown += candidates[i].node->id;
        p.score_breakdown += "|base=";
        p.score_breakdown += std::to_string(candidates[i].base);
        p.score_breakdown += "|cluster=";
        p.score_breakdown += candidates[i].cluster;
        p.score_breakdown += "|signals=";
        p.score_breakdown += signal_names(candidates[i].signals);
        p.score_breakdown += "|mmr_penalty=";
        p.score_breakdown += std::to_string(penalty[i]);
        p.score_breakdown += "|effective=";
        p.score_breakdown += std::to_string(effective[i]);
        p.score_breakdown += "|selected=";
        p.score_breakdown += std::to_string(step);
    }

    // First attachable anchor per plane and globally (O(V) once).
    std::map<std::string, std::pair<std::string, NodeKind>> plane_anchor;
    std::pair<std::string, NodeKind> global_anchor;
    for (const Node* n : f.nodes) {
        if (!attachable_kind(n->kind)) continue;
        if (global_anchor.first.empty()) global_anchor = {n->id, n->kind};
        if (!n->master_plane.empty() && !plane_anchor.contains(n->master_plane)) {
            plane_anchor.emplace(n->master_plane, std::make_pair(n->id, n->kind));
        }
    }

    std::set<std::string> selected_ids;
    for (std::size_t i : selected) selected_ids.insert(candidates[i].node->id);

    for (std::size_t i : selected) {
        const Node& target = *candidates[i].node;
        const std::string wi = "wi-" + goal_id + "-" + target.id;
        if (mag.node(wi) != nullptr || created.contains(wi)) continue;

        std::string anchor_id;
        NodeKind anchor_kind = NodeKind::Requirement;
        if (!attachable_kind(target.kind)) {
            if (!req_id.empty()) {
                anchor_id = req_id;
                const Node* ar = mag.node(req_id);
                anchor_kind = ar != nullptr ? ar->kind : NodeKind::Requirement;
            } else {
                const auto it = plane_anchor.find(target.master_plane);
                if (it != plane_anchor.end()) {
                    anchor_id = it->second.first;
                    anchor_kind = it->second.second;
                } else if (!global_anchor.first.empty()) {
                    anchor_id = global_anchor.first;
                    anchor_kind = global_anchor.second;
                }
            }
            // No anchor means the WorkItem would be inadmissible: do not
            // fabricate it. It stays visible in ranked_targets.
            if (anchor_id.empty()) continue;
        }

        created.insert(wi);
        PlanPatch work;
        work.op = PatchOp::AddWorkItem;
        work.node.id = wi;
        work.node.name = "work-for:" + target.id;
        work.node.kind = NodeKind::WorkItem;
        work.node.evidence = EvidenceState::Target;
        work.node.evidence_reason = "planned:target=" + target.id;
        work.node.master_plane = target.master_plane;
        work.node.owning_plan = target.owning_plan;
        work.edge.from = wi;
        work.edge.to = target.id;
        work.edge.kind = EdgeKind::DerivedFrom;
        work.rationale = "signal:" + signal_names(candidates[i].signals) +
                         ":target=" + target.id;
        work.evidence = "rank:" + std::to_string(i + 1) +
                        ";base=" + std::to_string(candidates[i].base);
        p.patches.push_back(std::move(work));

        if (!anchor_id.empty()) {
            PlanPatch anchor;
            anchor.op = PatchOp::AddCapabilityEdge;
            anchor.edge.from = wi;
            anchor.edge.to = anchor_id;
            anchor.edge.kind = anchor_kind == NodeKind::Capability ? EdgeKind::Evidences
                                                                   : EdgeKind::Implements;
            anchor.rationale = "anchor:" + wi + "->" + anchor_id;
            anchor.evidence = "keeps-work-item-admissible";
            p.patches.push_back(std::move(anchor));
        }
    }

    // Conservative plan lifecycle. Only an orphan Plan (no edges, no receipts,
    // no work items, not a contradiction) is touched, and only with a stated
    // NODATA reason. Contradictions are never hidden by a Supersedes edge.
    std::set<std::string> contradicted;
    for (const Edge* e : f.edges) {
        if (e->kind == EdgeKind::Contradicts) {
            contradicted.insert(e->from);
            contradicted.insert(e->to);
        }
    }
    std::string goal_plan;
    const auto note_plan = [&goal_plan, &mag](const std::string& id) {
        if (!id.empty() && mag.node(id) != nullptr &&
            mag.node(id)->kind == NodeKind::Plan) {
            goal_plan = id;
        }
    };
    if (goal_node != nullptr) note_plan(goal_node->owning_plan);
    if (goal_plan.empty() && !req_id.empty()) {
        const Node* r = mag.node(req_id);
        if (r != nullptr) note_plan(r->owning_plan);
    }
    std::string orphan_plan;
    for (const Node* n : f.nodes) {
        if (n->kind != NodeKind::Plan) continue;
        if (n->id == goal_plan) continue;
        if (selected_ids.contains(n->id)) continue;
        if (contradicted.contains(n->id)) continue;
        if (incident(f, n->id) != 0) continue;
        orphan_plan = n->id;
        break;
    }
    if (!orphan_plan.empty()) {
        PlanPatch patch;
        if (!goal_plan.empty()) {
            patch.op = PatchOp::SupersedePlan;
            patch.edge.from = goal_plan;
            patch.edge.to = orphan_plan;
            patch.edge.kind = EdgeKind::Supersedes;
            patch.rationale = "orphan-plan-has-no-work-or-receipts:superseded-by:" + goal_plan;
        } else {
            patch.op = PatchOp::RetirePlan;
            patch.node.id = orphan_plan;
            patch.rationale = "orphan-plan-has-no-work-or-receipts:retire:" + orphan_plan;
        }
        patch.evidence = "NODATA:plan-orphan-no-work-no-receipts";
        p.patches.push_back(std::move(patch));
    }

    p.rationale = "portfolio:goal=" + goal_id +
                  ";nodes=" + std::to_string(p.analysis.node_count) +
                  ";edges=" + std::to_string(p.analysis.edge_count) +
                  ";findings=" + std::to_string(p.analysis.findings.size()) +
                  ";candidates=" + std::to_string(candidates.size()) +
                  ";selected=" + std::to_string(selected.size()) +
                  ";mmr_lambda=" + std::to_string(kMmrLambda);
    return p;
}

bool ArchitecturePlanner::validate(const MacroArchGraph& mag, const PlanProposal& p,
                                   std::string* reason) const {
    const auto fail = [reason](std::string r) {
        if (reason != nullptr) *reason = std::move(r);
        return false;
    };
    if (p.goal_id.empty()) return fail("goal-id-empty");

    // Pass 1: rationale and retirements.
    std::set<std::string> retired;
    for (std::size_t i = 0; i < p.patches.size(); ++i) {
        const PlanPatch& patch = p.patches[i];
        const std::string pre = "patch:" + std::to_string(i) + ":";
        if (patch.rationale.empty()) return fail(pre + "empty-rationale");
        if (patch.op == PatchOp::RetirePlan) {
            const Node* n = mag.node(patch.node.id);
            if (n == nullptr) return fail(pre + "retire-missing-node:" + patch.node.id);
            if (n->kind != NodeKind::Plan) {
                return fail(pre + "retire-not-a-plan:" + patch.node.id);
            }
            retired.insert(n->id);
        }
    }

    // Pass 2: created node ids, checked against the graph and each other.
    std::set<std::string> created;
    for (std::size_t i = 0; i < p.patches.size(); ++i) {
        const PlanPatch& patch = p.patches[i];
        if (patch.op != PatchOp::AddWorkItem &&
            patch.op != PatchOp::AddRequirement) {
            continue;
        }
        const std::string pre = "patch:" + std::to_string(i) + ":";
        if (patch.node.id.empty()) return fail(pre + "empty-node-id");
        if (mag.node(patch.node.id) != nullptr && !retired.contains(patch.node.id)) {
            return fail(pre + "duplicate-node-id:" + patch.node.id);
        }
        if (created.contains(patch.node.id)) {
            return fail(pre + "duplicate-node-id:" + patch.node.id);
        }
        created.insert(patch.node.id);
    }

    // Nodes present after the whole proposal.
    std::set<std::string> final_nodes;
    for (const Node* n : mag.nodes()) final_nodes.insert(n->id);
    for (const std::string& id : retired) final_nodes.erase(id);
    for (const std::string& id : created) final_nodes.insert(id);

    // Edges present after the whole proposal, as (from, to, kind).
    std::set<std::tuple<std::string, std::string, int>> edge_keys;
    for (const Edge* e : mag.edges()) {
        if (retired.contains(e->from) || retired.contains(e->to)) continue;
        edge_keys.emplace(e->from, e->to, static_cast<int>(e->kind));
    }

    // Pass 3: per-patch structure and edge admission.
    for (std::size_t i = 0; i < p.patches.size(); ++i) {
        const PlanPatch& patch = p.patches[i];
        const std::string pre = "patch:" + std::to_string(i) + ":";
        bool has_edge = false;
        switch (patch.op) {
            case PatchOp::AddWorkItem:
                if (patch.edge.from != patch.node.id) {
                    return fail(pre + "work-item-edge-from-mismatch");
                }
                if (patch.edge.kind != EdgeKind::DerivedFrom) {
                    return fail(pre + "work-item-edge-not-derived-from");
                }
                has_edge = true;
                break;
            case PatchOp::AddRequirement:
                if (patch.node.kind != NodeKind::Requirement) {
                    return fail(pre + "add-requirement-not-a-requirement");
                }
                break;
            case PatchOp::AddCapabilityEdge:
                has_edge = true;
                break;
            case PatchOp::SupersedePlan:
                if (patch.edge.kind != EdgeKind::Supersedes) {
                    return fail(pre + "supersede-edge-not-supersedes");
                }
                has_edge = true;
                break;
            case PatchOp::RetirePlan:
                break;
        }
        if (!has_edge) continue;
        if (!final_nodes.contains(patch.edge.from)) {
            return fail(pre + "dangling-edge:" + patch.edge.from);
        }
        if (!final_nodes.contains(patch.edge.to)) {
            return fail(pre + "dangling-edge:" + patch.edge.to);
        }
        if (patch.edge.from == patch.edge.to && patch.edge.kind != EdgeKind::Contradicts) {
            return fail(pre + "self-loop:" + patch.edge.from);
        }
        const auto key = std::make_tuple(patch.edge.from, patch.edge.to,
                                         static_cast<int>(patch.edge.kind));
        if (edge_keys.contains(key)) {
            return fail(pre + "duplicate-edge:" + patch.edge.from + "->" +
                        patch.edge.to);
        }
        edge_keys.insert(key);
    }

    // Materialise the post-proposal graph and run the real admissibility check.
    MacroArchGraph working = mag;
    for (const std::string& id : retired) {
        if (!rebuild_without(working, id)) return fail("retire-rebuild-failed:" + id);
    }
    for (const PlanPatch& patch : p.patches) {
        if (patch.op != PatchOp::AddWorkItem &&
            patch.op != PatchOp::AddRequirement) {
            continue;
        }
        std::string err;
        if (!working.add_node(patch.node, &err)) {
            return fail("node-rejected:" + err);
        }
    }
    for (const PlanPatch& patch : p.patches) {
        if (patch.op != PatchOp::AddWorkItem &&
            patch.op != PatchOp::AddCapabilityEdge &&
            patch.op != PatchOp::SupersedePlan) {
            continue;
        }
        std::string err;
        if (!working.add_edge(patch.edge, &err)) {
            return fail("edge-rejected:" + err);
        }
    }
    for (std::size_t i = 0; i < p.patches.size(); ++i) {
        const PlanPatch& patch = p.patches[i];
        if (patch.op != PatchOp::AddWorkItem) continue;
        std::string why;
        if (!admissible_work_item(working, patch.node, &why)) {
            return fail("patch:" + std::to_string(i) + ":inadmissible:" + why);
        }
    }

    if (reason != nullptr) reason->clear();
    return true;
}

bool ArchitecturePlanner::validate_proposal(const MacroArchGraph& mag,
                                            const PlanProposal& p,
                                            std::string* reason) const {
    const auto fail = [reason](std::string r) {
        if (reason != nullptr) *reason = std::move(r);
        return false;
    };

    // Node id -> kind after the whole proposal (retirements removed, additions
    // added), so an edge binding is proven against a real anchor node kind and
    // not just a string.
    std::map<std::string, NodeKind, std::less<>> final_kind;
    for (const Node* n : mag.nodes()) final_kind.emplace(n->id, n->kind);
    for (const PlanPatch& patch : p.patches) {
        if (patch.op == PatchOp::RetirePlan) final_kind.erase(patch.node.id);
    }
    for (const PlanPatch& patch : p.patches) {
        if (patch.op == PatchOp::AddWorkItem ||
            patch.op == PatchOp::AddRequirement) {
            final_kind[patch.node.id] = patch.node.kind;
        }
    }
    const auto anchored = [&final_kind](const std::string& id) {
        const auto it = final_kind.find(id);
        return it != final_kind.end() && attachable_kind(it->second);
    };

    for (std::size_t i = 0; i < p.patches.size(); ++i) {
        const PlanPatch& patch = p.patches[i];
        if (patch.op != PatchOp::AddWorkItem) continue;
        const std::string pre =
            "CW_R20_NO_ORPHAN_WORK:patch:" + std::to_string(i) + ":";

        // Each field is proven independently, in a fixed order.
        if (patch.node.master_plane.empty()) {
            return fail(pre + "missing-master-plane");
        }
        if (!plane_in_plan_set(patch.node.master_plane)) {
            return fail(pre + "plane-outside-L0-L10:" + patch.node.master_plane);
        }
        if (patch.node.owning_plan.empty()) {
            return fail(pre + "missing-owning-plan");
        }

        // MAG edge binding: the work item must be attached to an existing (or
        // proposed) Requirement, Invariant or Capability by some edge of this
        // proposal or by an edge already in the graph.
        bool bound = false;
        for (const PlanPatch& other : p.patches) {
            if (other.op != PatchOp::AddWorkItem &&
                other.op != PatchOp::AddCapabilityEdge &&
                other.op != PatchOp::SupersedePlan) {
                continue;
            }
            if (other.edge.from == patch.node.id && anchored(other.edge.to)) {
                bound = true;
                break;
            }
            if (other.edge.to == patch.node.id && anchored(other.edge.from)) {
                bound = true;
                break;
            }
        }
        if (!bound) {
            for (const Edge* e : mag.edges_of(patch.node.id, true)) {
                if (anchored(e->to)) {
                    bound = true;
                    break;
                }
            }
        }
        if (!bound) {
            for (const Edge* e : mag.edges_of(patch.node.id, false)) {
                if (anchored(e->from)) {
                    bound = true;
                    break;
                }
            }
        }
        if (!bound) return fail(pre + "no-mag-edge-binding");
    }

    // A fully-bound proposal is still structurally admitted, never applied
    // just because every work item has its three fields.
    std::string structural;
    if (!validate(mag, p, &structural)) return fail(std::move(structural));
    if (reason != nullptr) reason->clear();
    return true;
}

bool ArchitecturePlanner::apply(MacroArchGraph& mag, const PlanProposal& p,
                                std::string* err) const {
    std::string reason;
    if (!validate(mag, p, &reason)) {
        if (err != nullptr) *err = std::move(reason);
        return false;
    }
    MacroArchGraph next = mag;
    for (const PlanPatch& patch : p.patches) {
        if (patch.op != PatchOp::RetirePlan) continue;
        if (!rebuild_without(next, patch.node.id)) {
            if (err != nullptr) *err = "apply:retire-failed:" + patch.node.id;
            return false;
        }
    }
    for (const PlanPatch& patch : p.patches) {
        if (patch.op != PatchOp::AddWorkItem &&
            patch.op != PatchOp::AddRequirement) {
            continue;
        }
        std::string e;
        if (!next.add_node(patch.node, &e)) {
            if (err != nullptr) *err = "apply:" + e;
            return false;
        }
    }
    for (const PlanPatch& patch : p.patches) {
        if (patch.op != PatchOp::AddWorkItem &&
            patch.op != PatchOp::AddCapabilityEdge &&
            patch.op != PatchOp::SupersedePlan) {
            continue;
        }
        std::string e;
        if (!next.add_edge(patch.edge, &e)) {
            if (err != nullptr) *err = "apply:" + e;
            return false;
        }
    }
    mag = std::move(next);
    if (err != nullptr) err->clear();
    return true;
}

} // namespace cyber::arch
