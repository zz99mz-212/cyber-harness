#pragma once

// Macro-Architecture Graph (MAG) - the typed model of the whole system that
// the Conductor plans inside (plans/recon/R20 section 5).
//
// Everything here is deterministic: containers are ordered, serialization is
// sorted, and no timestamp or address ever reaches the output. Two equal
// graphs serialize to byte-identical JSON in the same process and across
// processes.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::arch {

/* ============================================================================
 * 1. Typed vocabulary
 * ========================================================================== */

enum class NodeKind {
    Plane = 0,
    Component,
    SourceUnit,
    Symbol,
    Requirement,
    Capability,
    Plan,
    Receipt,
    Test,
    Invariant,
    Goal,
    WorkItem,
    /* Appended granular kinds (extension). Values above are never renumbered. */
    Class,
    Function,
    Field,
    Namespace,
    Module,
    Macro,
    Enum,
    Struct,
    Trait,
    Table,
    Route,
    ConfigKey,
    Section
};

enum class EdgeKind {
    Owns = 0,
    Implements,
    WiredTo,
    DependsOn,
    Tests,
    Evidences,
    Contradicts,
    DerivedFrom,
    Supersedes,
    /* Appended (extension). Values above are never renumbered. */
    Mentions,
    HasRequirement,
    HasInvariant,
    HasSection,
    Contains,
    Resolves
};

enum class EvidenceState { Observed = 0, Reachable, NoData, Target };

const char* to_string(NodeKind k) noexcept;
const char* to_string(EdgeKind k) noexcept;
const char* to_string(EvidenceState s) noexcept;

/* Complete ordered enumerator lists for round-trip and coverage checks. A new
 * kind is registered by appending it here and to the enum above. The
 * `node_kind_name`/`edge_kind_name` tables below are header-only so a caller
 * that only includes the header can still name every kind; `to_string` in
 * macro_graph.cpp is the serialization authority and is extended separately. */
inline constexpr NodeKind kAllNodeKinds[] = {
    NodeKind::Plane,      NodeKind::Component, NodeKind::SourceUnit,
    NodeKind::Symbol,     NodeKind::Requirement, NodeKind::Capability,
    NodeKind::Plan,       NodeKind::Receipt,   NodeKind::Test,
    NodeKind::Invariant,  NodeKind::Goal,      NodeKind::WorkItem,
    NodeKind::Class,      NodeKind::Function,  NodeKind::Field,
    NodeKind::Namespace,  NodeKind::Module,    NodeKind::Macro,
    NodeKind::Enum,       NodeKind::Struct,    NodeKind::Trait,
    NodeKind::Table,      NodeKind::Route,     NodeKind::ConfigKey,
    NodeKind::Section};

inline constexpr EdgeKind kAllEdgeKinds[] = {
    EdgeKind::Owns,        EdgeKind::Implements, EdgeKind::WiredTo,
    EdgeKind::DependsOn,   EdgeKind::Tests,      EdgeKind::Evidences,
    EdgeKind::Contradicts, EdgeKind::DerivedFrom, EdgeKind::Supersedes,
    EdgeKind::Mentions,    EdgeKind::HasRequirement, EdgeKind::HasInvariant,
    EdgeKind::HasSection,  EdgeKind::Contains,   EdgeKind::Resolves};

constexpr const char* node_kind_name(NodeKind k) noexcept {
    switch (k) {
        case NodeKind::Plane:       return "Plane";
        case NodeKind::Component:   return "Component";
        case NodeKind::SourceUnit:  return "SourceUnit";
        case NodeKind::Symbol:      return "Symbol";
        case NodeKind::Requirement: return "Requirement";
        case NodeKind::Capability:  return "Capability";
        case NodeKind::Plan:        return "Plan";
        case NodeKind::Receipt:     return "Receipt";
        case NodeKind::Test:        return "Test";
        case NodeKind::Invariant:   return "Invariant";
        case NodeKind::Goal:        return "Goal";
        case NodeKind::WorkItem:    return "WorkItem";
        case NodeKind::Class:       return "Class";
        case NodeKind::Function:    return "Function";
        case NodeKind::Field:       return "Field";
        case NodeKind::Namespace:   return "Namespace";
        case NodeKind::Module:      return "Module";
        case NodeKind::Macro:       return "Macro";
        case NodeKind::Enum:        return "Enum";
        case NodeKind::Struct:      return "Struct";
        case NodeKind::Trait:       return "Trait";
        case NodeKind::Table:       return "Table";
        case NodeKind::Route:       return "Route";
        case NodeKind::ConfigKey:   return "ConfigKey";
        case NodeKind::Section:     return "Section";
    }
    return "Unknown";
}

constexpr const char* edge_kind_name(EdgeKind k) noexcept {
    switch (k) {
        case EdgeKind::Owns:         return "owns";
        case EdgeKind::Implements:   return "implements";
        case EdgeKind::WiredTo:      return "wired_to";
        case EdgeKind::DependsOn:    return "depends_on";
        case EdgeKind::Tests:        return "tests";
        case EdgeKind::Evidences:    return "evidences";
        case EdgeKind::Contradicts:  return "contradicts";
        case EdgeKind::DerivedFrom:  return "derived_from";
        case EdgeKind::Supersedes:   return "supersedes";
        case EdgeKind::Mentions:     return "mentions";
        case EdgeKind::HasRequirement: return "has_requirement";
        case EdgeKind::HasInvariant: return "has_invariant";
        case EdgeKind::HasSection:   return "has_section";
        case EdgeKind::Contains:     return "contains";
        case EdgeKind::Resolves:     return "resolves";
    }
    return "unknown";
}

/* ============================================================================
 * 2. Graph elements
 * ========================================================================== */

struct Node {
    std::string id;
    std::string name;
    NodeKind kind = NodeKind::Component;
    EvidenceState evidence = EvidenceState::NoData;
    std::string master_plane;
    std::string owning_plan;
    std::string evidence_reason;
    std::map<std::string, std::string, std::less<>> attrs;

    bool operator==(const Node& other) const = default;
};

struct Edge {
    std::string from;
    std::string to;
    EdgeKind kind = EdgeKind::DependsOn;
    std::map<std::string, std::string, std::less<>> attrs;

    bool operator==(const Edge& other) const = default;
};

/* ============================================================================
 * 3. MacroArchGraph
 * ========================================================================== */

class MacroArchGraph {
public:
    // Rejects empty ids and duplicate ids.
    bool add_node(Node n, std::string* err = nullptr);
    // Both endpoints must exist. Self-loops are rejected except Contradicts.
    // A second edge with the same (from, to, kind) is rejected.
    bool add_edge(Edge e, std::string* err = nullptr);

    const Node* node(std::string_view id) const;
    std::vector<const Edge*> edges_of(std::string_view id, bool outgoing) const;
    std::vector<std::string> nodes_of_plane(std::string_view plane) const;

    // Nodes sorted by id and edges sorted by (from, to, kind).
    std::vector<const Node*> nodes() const;
    std::vector<const Edge*> edges() const;

    // Strongly connected components of size > 1, plus self-loops. Sorted.
    std::vector<std::vector<std::string>> find_cycles() const;
    // Nodes with no incident edges, excluding Plane and Goal roots.
    std::vector<std::string> orphans() const;
    // Contradicts edges, plus nodes claiming Observed with a NODATA reason.
    std::vector<std::string> contradictions() const;
    // Capability nodes with no Evidences and no WiredTo edge.
    std::vector<std::string> unwired_capabilities() const;

    std::string to_json() const;
    static MacroArchGraph from_json(std::string_view json, std::string* err = nullptr);

    // SHA-256 over the canonical to_json() bytes. Equal graphs hash equal and
    // any field change hashes differently; stable across processes. Used by the
    // self-index parity check (incremental build vs full rebuild).
    std::string canonical_sha256() const;

    std::size_t node_count() const noexcept { return nodes_.size(); }
    std::size_t edge_count() const noexcept { return edges_.size(); }
    bool empty() const noexcept { return nodes_.empty() && edges_.empty(); }

    bool operator==(const MacroArchGraph& other) const;

private:
    std::map<std::string, Node, std::less<>> nodes_;
    std::vector<Edge> edges_;
};

/* ============================================================================
 * 4. Projection engines - a graph is not visible to a model; a layout is.
 * ========================================================================== */

enum class Projection { Outline, Focus, Diff, Topology, Crosswalk, Mass };

struct ProjectionOptions {
    std::size_t max_lines = 200;
    std::size_t focus_hops = 2;
    std::string focus_node;
};

class GraphProjector {
public:
    // Diff renders as the delta from the empty graph to g; use render_diff for
    // a real before/after pair.
    std::string render(const MacroArchGraph& g, Projection p,
                       const ProjectionOptions& opts = {}) const;
    std::string render_diff(const MacroArchGraph& before, const MacroArchGraph& after,
                            const ProjectionOptions& opts = {}) const;
};

/* ============================================================================
 * 5. No isolated work (CW_R20_NO_ORPHAN_WORK)
 * ========================================================================== */

// A WorkItem is admissible only if it is a WorkItem, carries a master_plane and
// an owning_plan, and has at least one edge to a Requirement, Invariant or
// Capability node. On failure *reason receives a typed reason.
bool admissible_work_item(const MacroArchGraph& g, const Node& work, std::string* reason);

/* ============================================================================
 * 6. Completeness accounting (MagCoverage)
 * ========================================================================== */

// One source class (plan files, plan sections, REQ ids, DB symbols of a kind,
// DB edges, ...) counted in the source and in the MAG.
struct CoverageClass {
    std::string name;          // stable class label, e.g. "plan.section"
    std::uint64_t source = 0;   // rows/ids present in the source
    std::uint64_t mag = 0;      // rows/ids represented in the graph
    std::uint64_t missing = 0;  // source - mag when mag < source, else 0
    std::string nodata_reason; // typed reason when the class cannot be measured
};

struct MagCoverage {
    std::vector<CoverageClass> classes;
    std::string nodata_reason; // graph-wide typed reason when nothing could be read

    std::uint64_t total_missing() const noexcept;
    // Complete iff every class has missing == 0 or a typed NODATA reason.
    bool complete() const noexcept;
    // Deterministic one-line-per-class text table (sorted by class name).
    std::string to_text() const;
};

// Count the plan corpus under `plans_dir` and the workspace index at
// `workspace_db` against what `g` already contains. A missing/unreadable
// source yields a typed NODATA class, never a zero that reads as "covered".
MagCoverage measure_coverage(const MacroArchGraph& g, const std::string& plans_dir,
                             const std::string& workspace_db);

} // namespace cyber::arch
