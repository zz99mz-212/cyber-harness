#include "cyber/macro_graph.hpp"

#include "cyber/mag_builder.hpp"
#include "cyber/workspace_index.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "harness_root.hpp"
#include "scratch_root.hpp"

using namespace cyber::arch;

namespace fs = std::filesystem;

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

std::size_t count_lines(const std::string& s) {
    if (s.empty()) return 0;
    std::size_t n = 1;
    for (char c : s) {
        if (c == '\n') ++n;
    }
    return n;
}

std::string last_line(const std::string& s) {
    const std::size_t p = s.rfind('\n');
    return p == std::string::npos ? s : s.substr(p + 1);
}

std::size_t count_substr(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return 0;
    std::size_t n = 0;
    std::size_t pos = 0;
    while ((pos = hay.find(needle, pos)) != std::string::npos) {
        ++n;
        pos += needle.size();
    }
    return n;
}

std::string line_starting_with(const std::string& text, const std::string& prefix) {
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const std::size_t end = text.find('\n', pos);
        const std::string line =
            text.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
        if (line.rfind(prefix, 0) == 0) return line;
        if (end == std::string::npos) break;
        pos = end + 1;
    }
    return {};
}

std::string rtrim(std::string s) {
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
    return s;
}

std::string nid(int i) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "n%02d", i);
    return std::string(buf);
}

bool add_node(MacroArchGraph& g, const std::string& id, NodeKind kind,
              const std::string& plane = {}, const std::string& plan = {},
              EvidenceState ev = EvidenceState::NoData, const std::string& reason = {}) {
    Node n;
    n.id = id;
    n.name = id;
    n.kind = kind;
    n.master_plane = plane;
    n.owning_plan = plan;
    n.evidence = ev;
    n.evidence_reason = reason;
    std::string err;
    const bool ok = g.add_node(std::move(n), &err);
    if (!ok) std::fprintf(stderr, "[setup] add_node(%s): %s\n", id.c_str(), err.c_str());
    return ok;
}

bool add_edge(MacroArchGraph& g, const std::string& from, const std::string& to, EdgeKind kind) {
    Edge e;
    e.from = from;
    e.to = to;
    e.kind = kind;
    std::string err;
    const bool ok = g.add_edge(std::move(e), &err);
    if (!ok) {
        std::fprintf(stderr, "[setup] add_edge(%s->%s): %s\n", from.c_str(), to.c_str(),
                     err.c_str());
    }
    return ok;
}

/* ------------------------------------------------------------------------- */

void test_vocabulary() {
    std::printf("--- vocabulary ---\n");
    check(std::string(to_string(NodeKind::WorkItem)) == "WorkItem", "NodeKind::WorkItem name");
    check(std::string(to_string(EdgeKind::WiredTo)) == "wired_to", "EdgeKind::WiredTo name");
    check(std::string(to_string(EvidenceState::NoData)) == "NoData", "EvidenceState::NoData name");
    check(std::string(to_string(EvidenceState::Observed)) == "Observed", "EvidenceState::Observed name");
}

void test_node_validation() {
    std::printf("--- node validation ---\n");
    MacroArchGraph g;
    std::string err = "sentinel";
    Node a;
    a.id = "a";
    a.kind = NodeKind::Component;
    check(g.add_node(a, &err), "first node accepted");
    check(err.empty(), "error cleared on success");
    check(!g.add_node(a, &err), "duplicate node rejected");
    check(err.find("duplicate") != std::string::npos, "duplicate reason is typed");
    Node empty;
    check(!g.add_node(empty, &err), "empty node id rejected");
    check(err.find("empty") != std::string::npos, "empty reason is typed");
    check(g.node_count() == 1, "node count unchanged by rejections");
}

void test_edge_validation() {
    std::printf("--- edge validation ---\n");
    MacroArchGraph g;
    add_node(g, "a", NodeKind::Component);
    add_node(g, "b", NodeKind::Component);
    std::string err;

    Edge e;
    e.from = "a";
    e.to = "missing";
    e.kind = EdgeKind::DependsOn;
    check(!g.add_edge(e, &err), "dangling edge rejected");
    check(err.find("dangling") != std::string::npos, "dangling reason is typed");

    e.to = "a";
    check(!g.add_edge(e, &err), "non-contradicts self-loop rejected");
    check(err.find("self-loop") != std::string::npos, "self-loop reason is typed");

    e.kind = EdgeKind::Contradicts;
    check(g.add_edge(e, &err), "contradicts self-loop accepted");

    e.to = "b";
    e.kind = EdgeKind::Implements;
    check(g.add_edge(e, &err), "valid edge accepted");
    check(!g.add_edge(e, &err), "duplicate edge rejected");
    check(err.find("duplicate") != std::string::npos, "duplicate-edge reason is typed");
    check(g.edge_count() == 2, "edge count is exact");
}

void test_json_roundtrip() {
    std::printf("--- JSON round-trip ---\n");
    MacroArchGraph g;
    std::string err;

    Node p;
    p.id = "L0";
    p.name = "Control";
    p.kind = NodeKind::Plane;
    p.evidence = EvidenceState::Observed;
    p.master_plane = "L0";
    p.owning_plan = "P02";
    p.attrs["note"] = "quote\" slash/ back\\ newline\n tab\t end";
    check(g.add_node(std::move(p), &err), "roundtrip: plane node added");

    Node c;
    c.id = "comp.a";
    c.name = "Scheduler";
    c.kind = NodeKind::Component;
    c.evidence = EvidenceState::NoData;
    c.master_plane = "L0";
    c.owning_plan = "P02";
    c.evidence_reason = "NODATA:no-receipt";
    check(g.add_node(std::move(c), &err), "roundtrip: component node added");

    Node s;
    s.id = "src.a";
    s.name = "scheduler.cpp";
    s.kind = NodeKind::SourceUnit;
    s.evidence = EvidenceState::Reachable;
    s.master_plane = "L0";
    s.owning_plan = "P02";
    check(g.add_node(std::move(s), &err), "roundtrip: source unit added");

    add_edge(g, "L0", "comp.a", EdgeKind::Owns);
    add_edge(g, "comp.a", "src.a", EdgeKind::Implements);

    const std::string j1 = g.to_json();
    check(j1.find("\\n") != std::string::npos, "control characters are escaped");
    MacroArchGraph h = MacroArchGraph::from_json(j1, &err);
    check(err.empty(), "roundtrip parse succeeds");
    check(h == g, "roundtrip graph equality");
    check(h.to_json() == j1, "roundtrip byte equality");
    check(h.node("comp.a") != nullptr && h.node("comp.a")->evidence_reason == "NODATA:no-receipt",
          "roundtrip preserves evidence reason");

    check(MacroArchGraph::from_json("", &err).empty() && !err.empty(), "empty input rejected");
    check(MacroArchGraph::from_json("{\"nodes\":[", &err).empty() && !err.empty(),
          "truncated input rejected");
    check(MacroArchGraph::from_json("{\"nodes\":[],\"edges\":[]} trailing", &err).empty() &&
              !err.empty(),
          "trailing data rejected");
    check(MacroArchGraph::from_json(
              "{\"nodes\":[],\"edges\":[{\"from\":\"a\",\"to\":\"b\",\"kind\":\"owns\"}]}", &err)
                  .empty() &&
              err.find("dangling") != std::string::npos,
          "dangling edge JSON rejected");
    check(MacroArchGraph::from_json(
              "{\"nodes\":[{\"id\":\"x\",\"kind\":\"Nope\"}],\"edges\":[]}", &err)
                  .empty() &&
              err.find("unknown-node-kind") != std::string::npos,
          "unknown node kind rejected");
    check(MacroArchGraph::from_json("{\"schema\":\"other\",\"nodes\":[],\"edges\":[]}", &err).empty() &&
              err.find("unsupported-schema") != std::string::npos,
          "unsupported schema rejected");
}

void test_deterministic_serialization() {
    std::printf("--- deterministic serialization ---\n");
    MacroArchGraph a;
    MacroArchGraph b;
    add_node(a, "zeta", NodeKind::Component, "L1", "P2");
    add_node(a, "alpha", NodeKind::Component, "L0", "P1");
    add_node(a, "mid", NodeKind::Requirement, "L0", "P1");
    add_node(b, "mid", NodeKind::Requirement, "L0", "P1");
    add_node(b, "alpha", NodeKind::Component, "L0", "P1");
    add_node(b, "zeta", NodeKind::Component, "L1", "P2");
    add_edge(a, "alpha", "zeta", EdgeKind::Owns);
    add_edge(a, "mid", "alpha", EdgeKind::DependsOn);
    add_edge(b, "mid", "alpha", EdgeKind::DependsOn);
    add_edge(b, "alpha", "zeta", EdgeKind::Owns);

    check(a == b, "equal graphs compare equal");
    const std::string ja = a.to_json();
    check(ja == b.to_json(), "equal graphs serialize byte-identically");
    check(ja == a.to_json(), "serialization is stable within a process");

    const auto ns = a.nodes();
    check(std::is_sorted(ns.begin(), ns.end(),
                         [](const Node* x, const Node* y) { return x->id < y->id; }),
          "nodes are sorted by id");
    const auto es = a.edges();
    check(std::is_sorted(es.begin(), es.end(),
                         [](const Edge* x, const Edge* y) {
                             return std::tie(x->from, x->to, x->kind) <
                                    std::tie(y->from, y->to, y->kind);
                         }),
          "edges are sorted by (from,to,kind)");
    check(ja.find("\"id\":\"alpha\"") < ja.find("\"id\":\"mid\"") &&
              ja.find("\"id\":\"mid\"") < ja.find("\"id\":\"zeta\""),
          "JSON node order is sorted");
    check(ja.find("\"from\":\"alpha\"") < ja.find("\"from\":\"mid\""),
          "JSON edge order is sorted");
}

void test_cycles() {
    std::printf("--- cycle detection ---\n");
    MacroArchGraph g;
    for (const char* id : {"a", "b", "c", "d"}) add_node(g, id, NodeKind::Component);
    add_edge(g, "a", "b", EdgeKind::DependsOn);
    add_edge(g, "b", "c", EdgeKind::DependsOn);
    add_edge(g, "c", "a", EdgeKind::DependsOn);
    add_edge(g, "d", "a", EdgeKind::DependsOn);

    const auto cycles = g.find_cycles();
    check(cycles.size() == 1, "exactly one cyclic SCC");
    check(!cycles.empty() && cycles[0] == std::vector<std::string>({"a", "b", "c"}),
          "cycle members sorted and exact");

    MacroArchGraph dag;
    add_node(dag, "x", NodeKind::Component);
    add_node(dag, "y", NodeKind::Component);
    add_node(dag, "z", NodeKind::Component);
    add_edge(dag, "x", "y", EdgeKind::DependsOn);
    add_edge(dag, "y", "z", EdgeKind::DependsOn);
    check(dag.find_cycles().empty(), "DAG has no cycles");

    MacroArchGraph loop;
    add_node(loop, "s", NodeKind::Component);
    add_edge(loop, "s", "s", EdgeKind::Contradicts);
    const auto self = loop.find_cycles();
    check(self.size() == 1 && self[0] == std::vector<std::string>({"s"}),
          "contradicts self-loop is a cycle");
}

void test_orphans_and_queries() {
    std::printf("--- orphans and queries ---\n");
    MacroArchGraph g;
    add_node(g, "L0", NodeKind::Plane, "L0");
    add_node(g, "goal", NodeKind::Goal, "L0");
    add_node(g, "lonely", NodeKind::Component, "L0");
    add_node(g, "wired", NodeKind::Component, "L0");
    add_node(g, "peer", NodeKind::Component, "L1");
    add_edge(g, "wired", "peer", EdgeKind::Owns);

    const auto o = g.orphans();
    check(o == std::vector<std::string>({"lonely"}), "orphans excludes Plane/Goal roots");
    check(g.nodes_of_plane("L0") == std::vector<std::string>({"L0", "goal", "lonely", "wired"}),
          "nodes_of_plane is sorted and exact");
    check(g.edges_of("wired", true).size() == 1, "outgoing edges_of");
    check(g.edges_of("peer", false).size() == 1, "incoming edges_of");
    check(g.edges_of("peer", true).empty(), "no outgoing edges for peer");
    check(g.node("missing") == nullptr, "missing node is null");
}

void test_unwired_capabilities() {
    std::printf("--- unwired capabilities ---\n");
    MacroArchGraph g;
    add_node(g, "cap-wired", NodeKind::Capability, "L0");
    add_node(g, "cap-evidenced", NodeKind::Capability, "L0");
    add_node(g, "cap-lonely", NodeKind::Capability, "L0");
    add_node(g, "src", NodeKind::Component, "L0");
    add_node(g, "ev", NodeKind::Receipt, "L0");
    add_edge(g, "cap-wired", "src", EdgeKind::WiredTo);
    add_edge(g, "ev", "cap-evidenced", EdgeKind::Evidences);

    const auto u = g.unwired_capabilities();
    check(u == std::vector<std::string>({"cap-lonely"}), "only fully unwired capability reported");
}

void test_focus_bounded() {
    std::printf("--- focus projection ---\n");
    MacroArchGraph g;
    constexpr int kNodes = 20;
    for (int i = 0; i < kNodes; ++i) add_node(g, nid(i), NodeKind::Component, "L0", "P1");
    for (int i = 0; i + 1 < kNodes; ++i) add_edge(g, nid(i), nid(i + 1), EdgeKind::DependsOn);

    GraphProjector proj;
    ProjectionOptions opts;
    opts.focus_node = nid(0);
    opts.focus_hops = 100;
    opts.max_lines = 5;
    const std::string out = proj.render(g, Projection::Focus, opts);
    const std::string tail = last_line(out);
    check(count_lines(out) == opts.max_lines, "focus fills exactly max_lines when truncated");
    check(count_lines(out) <= opts.max_lines, "focus never exceeds max_lines");
    check(tail.rfind("...(truncated ", 0) == 0, "truncation marker is the last line");
    check(!tail.empty() && tail.back() == ')' && tail.find(" lines)") != std::string::npos,
          "truncation marker format is exact");

    opts.max_lines = 1000;
    const std::string full = proj.render(g, Projection::Focus, opts);
    check(full.find("truncated") == std::string::npos, "no marker when the projection fits");
    check(count_lines(full) > 5, "untruncated focus is larger than the bounded one");
    check(full.find("edge n00 -depends_on-> n01") != std::string::npos, "typed edge is rendered");
    check(full.find("[NoData]") != std::string::npos, "evidence tag is rendered");
    check(full.find("nodes=20") != std::string::npos, "k-hop neighborhood reaches all nodes");

    ProjectionOptions no_focus;
    check(proj.render(g, Projection::Focus, no_focus).find("focus-node-required") !=
              std::string::npos,
          "missing focus node is a typed error");
    no_focus.focus_node = "nope";
    check(proj.render(g, Projection::Focus, no_focus).find("focus-node-not-found:nope") !=
              std::string::npos,
          "unknown focus node is a typed error");
}

void test_topology() {
    std::printf("--- topology projection ---\n");
    MacroArchGraph g;
    add_node(g, "x", NodeKind::Component, "L0");
    add_node(g, "y", NodeKind::Component, "L0");
    add_edge(g, "x", "y", EdgeKind::DependsOn);
    add_edge(g, "y", "x", EdgeKind::DependsOn);
    add_node(g, "p", NodeKind::Component, "L0");
    add_node(g, "q", NodeKind::Component, "L1");
    add_edge(g, "p", "q", EdgeKind::Contradicts);
    add_node(g, "lonely", NodeKind::Component, "L1");
    add_node(g, "cap", NodeKind::Capability, "L0");

    GraphProjector proj;
    const std::string topo = proj.render(g, Projection::Topology, {});
    check(topo.find("cycles") != std::string::npos, "topology has cycles section");
    check(topo.find("orphans") != std::string::npos, "topology has orphans section");
    check(topo.find("contradictions") != std::string::npos, "topology has contradictions section");
    check(topo.find("unwired-capabilities") != std::string::npos,
          "topology has unwired-capabilities section");
    check(topo.find("x -> y") != std::string::npos, "topology lists the cycle");
    check(topo.find("lonely") != std::string::npos, "topology lists the orphan");
    check(topo.find("contradicts:p->q") != std::string::npos, "topology lists the contradiction");
    check(topo.find("    cap") != std::string::npos, "topology lists the unwired capability");
    check(count_substr(topo, "none") == 0, "populated topology has no none sections");

    MacroArchGraph empty;
    check(count_substr(proj.render(empty, Projection::Topology, {}), "none") == 4,
          "empty topology prints none for every section");
}

void test_crosswalk() {
    std::printf("--- crosswalk projection ---\n");
    MacroArchGraph g;
    add_node(g, "a", NodeKind::Component, "L0", "P1");
    add_node(g, "b", NodeKind::Component, "L0", "P1");
    add_node(g, "c", NodeKind::Component, "L0", "P2");
    add_node(g, "d", NodeKind::Component, "L1", "P1");
    add_node(g, "u", NodeKind::Component, "", "");

    GraphProjector proj;
    const std::string cw = proj.render(g, Projection::Crosswalk, {});
    check(cw.rfind("crosswalk plane x owning_plan", 0) == 0, "crosswalk header");
    check(cw.find("P1") != std::string::npos && cw.find("P2") != std::string::npos,
          "crosswalk has plan columns");
    check(cw.find("(unassigned)") != std::string::npos, "crosswalk has unassigned column");

    const std::string l0 = rtrim(line_starting_with(cw, "L0"));
    const std::string l1 = rtrim(line_starting_with(cw, "L1"));
    const std::string total = rtrim(line_starting_with(cw, "total"));
    check(!l0.empty() && l0.back() == '3', "L0 row total is 3");
    check(!l1.empty() && l1.back() == '1', "L1 row total is 1");
    check(!total.empty() && total.back() == '5', "grand total is 5");
}

void test_mass() {
    std::printf("--- mass projection ---\n");
    MacroArchGraph m;
    std::string err;
    Node a;
    a.id = "a";
    a.name = "a";
    a.kind = NodeKind::SourceUnit;
    a.master_plane = "L0";
    a.attrs["token_mass"] = "10";
    Node b;
    b.id = "b";
    b.name = "b";
    b.kind = NodeKind::SourceUnit;
    b.master_plane = "L0";
    b.attrs["tokens"] = "5";
    Node c;
    c.id = "c";
    c.name = "c";
    c.kind = NodeKind::SourceUnit;
    c.master_plane = "L1";
    c.attrs["tokens"] = "not-a-number";
    check(m.add_node(std::move(a), &err), "mass: node a added");
    check(m.add_node(std::move(b), &err), "mass: node b added");
    check(m.add_node(std::move(c), &err), "mass: node c added");

    GraphProjector proj;
    const std::string out = proj.render(m, Projection::Mass, {});
    check(out.find("L0 nodes=2 token_mass=15") != std::string::npos, "token mass is summed");
    check(out.find("L1 nodes=1 token_mass=n/a") != std::string::npos,
          "non-numeric mass is n/a, not zero");
    check(out.find("(total) nodes=3 token_mass=n/a") != std::string::npos,
          "total is n/a when any plane is invalid");
}

void test_admissible_work() {
    std::printf("--- admissible work item ---\n");
    MacroArchGraph g;
    add_node(g, "REQ-1", NodeKind::Requirement, "L0", "P1");
    add_node(g, "INV-1", NodeKind::Invariant, "L0", "P1");
    add_node(g, "CAP-1", NodeKind::Capability, "L0", "P1");
    add_node(g, "W-OK", NodeKind::WorkItem, "L0", "P1");
    add_edge(g, "W-OK", "REQ-1", EdgeKind::DerivedFrom);
    add_node(g, "W-ORPHAN", NodeKind::WorkItem, "L0", "P1");
    add_node(g, "W-NOPLAN", NodeKind::WorkItem, "L0", "");
    add_node(g, "W-CAP", NodeKind::WorkItem, "L0", "P1");
    add_edge(g, "CAP-1", "W-CAP", EdgeKind::Evidences);

    std::string reason;
    check(admissible_work_item(g, *g.node("W-OK"), &reason), "attached work item is admissible");
    check(reason.empty(), "reason cleared when admissible");

    check(!admissible_work_item(g, *g.node("W-ORPHAN"), &reason), "unattached work item rejected");
    check(reason == "no-requirement-invariant-or-capability-edge", "typed orphan reason");

    check(!admissible_work_item(g, *g.node("W-NOPLAN"), &reason), "work item without plan rejected");
    check(reason == "missing-owning-plan", "typed missing-plan reason");

    check(!admissible_work_item(g, *g.node("REQ-1"), &reason), "non-work item rejected");
    check(reason.rfind("not-a-work-item:", 0) == 0, "typed kind reason");

    check(admissible_work_item(g, *g.node("W-CAP"), &reason),
          "reverse-direction capability attachment is admissible");
}

/* ------------------------------------------------------------------------- */
/* Self-index parity (Plan 26 §3.1, REQ-A26-03). */

void write_text(const fs::path& p, const std::string& text) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::string read_text(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/* Lexical tripwire for CW_A26_SELF_INDEX_SPECIAL_CASE: an indexing decision
 * keyed on "this root is the harness itself".  It is a cut-wire witness, not a
 * proof: a self-path branch that avoids these shapes still needs a review. */
std::vector<std::string> self_path_hits(std::string_view source) {
    static const char* kNeedles[] = {
        "root==self",   "self==root",   "path==self",    "self==path",
        "==self_root",  "self_root==",  "==harness_root", "harness_root==",
        "is_self",      "==self_path",  "self_path==",   "root==harness",
        "harness==root"};
    std::vector<std::string> hits;
    std::size_t line_no = 0;
    std::size_t pos = 0;
    while (pos <= source.size()) {
        const std::size_t nl = source.find('\n', pos);
        const std::string_view line =
            source.substr(pos, (nl == std::string_view::npos ? source.size() : nl) - pos);
        ++line_no;
        std::string compact;
        for (char c : line) {
            if (std::isspace(static_cast<unsigned char>(c)) != 0) continue;
            compact.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        if (compact.find("==") != std::string::npos ||
            compact.find("!=") != std::string::npos) {
            for (const char* needle : kNeedles) {
                if (compact.find(needle) != std::string::npos) {
                    hits.push_back(std::to_string(line_no) + ":" + std::string(line));
                    break;
                }
            }
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return hits;
}

void test_self_path_scan_two_sided() {
    std::printf("--- self-path special-case scan ---\n");
    check(self_path_hits("if (root == self_root) return;").size() == 1,
          "an injected root == self branch is caught");
    check(self_path_hits("if (path == self.path) continue;").size() == 1,
          "an injected path == self branch is caught");
    check(self_path_hits("bool is_self = root == repo_root;").size() == 1,
          "an injected is_self flag is caught");
    check(self_path_hits("if (path == root) return true;").empty(),
          "ordinary path containment is not a self branch");
    check(self_path_hits("if (repo.root == other.root) merge();").empty(),
          "ordinary root equality is not a self branch");
    check(self_path_hits("").empty(), "empty input is clean");

    const fs::path repo = test_support::harness_root();
    for (const char* rel : {"src/adapter/workspace_index.cpp", "src/kg/mag_builder.cpp",
                            "src/kg/macro_graph.cpp", "src/kg/plan_ingestor.cpp"}) {
        const fs::path path = repo / rel;
        std::error_code ec;
        if (!fs::is_regular_file(path, ec) || ec) {
            const std::string why = std::string("NODATA:source-missing:") + rel;
            check(false, why.c_str());
            continue;
        }
        const std::vector<std::string> hits = self_path_hits(read_text(path));
        if (!hits.empty()) {
            for (const std::string& h : hits) std::printf("  self-path hit %s:%s\n", rel, h.c_str());
        }
        const std::string why = std::string("no self-path branch in ") + rel;
        check(hits.empty(), why.c_str());
    }
}

void test_self_index_parity() {
    std::printf("--- self-index parity ---\n");
    test_support::ScratchRoot scratch;
    const fs::path repo = scratch / "self_fixture";
    write_text(repo / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");
    write_text(repo / "include" / "a.hpp", "#pragma once\nint a();\n");
    write_text(repo / "src" / "a.cpp", "#include \"a.hpp\"\nint a() { return 1; }\n");
    write_text(repo / "src" / "b.cpp", "int b() { return 2; }\n");

    const fs::path inc_db = scratch / "incremental.db";
    const fs::path full_db = scratch / "full.db";

    std::string inc_digest;
    {
        cyber::workspace::WorkspaceIndexer idx(inc_db);
        idx.index(repo, cyber::workspace::IndexLimits{});
        // Mutate the tree, then take the incremental path on the live ledger.
        write_text(repo / "src" / "a.cpp", "#include \"a.hpp\"\nint a() { return 11; }\n");
        write_text(repo / "src" / "c.cpp", "int c() { return 3; }\n");
        idx.index(repo, cyber::workspace::IndexLimits{});
        inc_digest = idx.digest();
    }
    std::string full_digest;
    {
        cyber::workspace::WorkspaceIndexer idx(full_db);
        idx.index(repo, cyber::workspace::IndexLimits{});
        full_digest = idx.digest();
    }
    check(!inc_digest.empty(), "workspace digest is not empty");
    check(inc_digest == full_digest, "incremental workspace ledger equals a full rebuild");

    const MagParity parity = check_mag_parity(inc_db.string(), full_db.string(), 0, repo.string());
    check(parity.checked, "MAG parity was checked");
    check(parity.equal, "incremental MAG canonical hash equals the full rebuild");
    check(!parity.incremental_sha256.empty() &&
              parity.incremental_sha256 == parity.full_sha256,
          "both sides carry one canonical hash");
    check(parity.incremental_nodes == parity.full_nodes &&
              parity.incremental_edges == parity.full_edges,
          "both sides carry the same node/edge counts");
    check(parity.nodata_reason.empty(), "no NODATA on a readable pair");
    check(parity.only_incremental.empty() && parity.only_full.empty(),
          "no one-sided node or edge");

    const MagParity again = check_mag_parity(inc_db.string(), full_db.string(), 0, repo.string());
    check(again.to_json() == parity.to_json(), "the parity report is deterministic");

    const MagParity missing =
        check_mag_parity((scratch / "absent.db").string(), full_db.string());
    check(!missing.checked && !missing.equal, "an unreadable side is never parity");
    check(missing.nodata_reason.rfind("NODATA:incremental:", 0) == 0,
          "an unreadable side carries a typed NODATA reason");

    // Negative control: a genuinely different tree must not claim parity.
    write_text(repo / "src" / "d.cpp", "int d() { return 4; }\n");
    const fs::path other_db = scratch / "other.db";
    {
        cyber::workspace::WorkspaceIndexer idx(other_db);
        idx.index(repo, cyber::workspace::IndexLimits{});
    }
    const MagParity mismatch =
        check_mag_parity(inc_db.string(), other_db.string(), 0, repo.string());
    check(mismatch.checked && !mismatch.equal, "a different ledger is not parity");
    check(mismatch.incremental_sha256 != mismatch.full_sha256,
          "mismatching sides carry different canonical hashes");
    check(!mismatch.only_incremental.empty() || !mismatch.only_full.empty(),
          "a mismatch reports one-sided nodes or edges");

    // The canonical hash is a real content hash, not a constant.
    MacroArchGraph g1;
    MacroArchGraph g2;
    add_node(g1, "x", NodeKind::Component, "L0", "26");
    add_node(g2, "x", NodeKind::Component, "L0", "26");
    check(g1.canonical_sha256() == g2.canonical_sha256(), "equal graphs hash equal");
    add_node(g2, "y", NodeKind::Component, "L0", "26");
    check(g1.canonical_sha256() != g2.canonical_sha256(), "a changed graph hashes differently");
    check(g1.canonical_sha256() == g1.canonical_sha256(), "the hash is stable");
}

void test_empty_graph_and_truncation() {
    std::printf("--- empty graph and truncation ---\n");
    MacroArchGraph empty;
    GraphProjector proj;
    for (Projection p : {Projection::Outline, Projection::Focus, Projection::Diff,
                         Projection::Topology, Projection::Crosswalk, Projection::Mass}) {
        check(!proj.render(empty, p, {}).empty(), "empty graph projection does not crash");
    }
    check(proj.render(empty, Projection::Outline, {}) == "none", "empty outline is none");
    check(proj.render(empty, Projection::Mass, {}) == "mass\n  none", "empty mass is none");
    check(proj.render(empty, Projection::Crosswalk, {}) == "crosswalk plane x owning_plan\n  none",
          "empty crosswalk is none");
    check(proj.render(empty, Projection::Diff, {}) == "diff\n  none", "empty diff is none");

    ProjectionOptions zero;
    zero.max_lines = 0;
    check(proj.render(empty, Projection::Outline, zero).empty(), "max_lines=0 yields empty output");

    ProjectionOptions one;
    one.max_lines = 1;
    const std::string t = proj.render(empty, Projection::Topology, one);
    check(count_lines(t) == 1 && t.rfind("...(truncated ", 0) == 0,
          "max_lines=1 keeps only the truncation marker");
}

} // namespace

int main() {
    test_vocabulary();
    test_node_validation();
    test_edge_validation();
    test_json_roundtrip();
    test_deterministic_serialization();
    test_cycles();
    test_orphans_and_queries();
    test_unwired_capabilities();
    test_focus_bounded();
    test_topology();
    test_crosswalk();
    test_mass();
    test_admissible_work();
    test_self_path_scan_two_sided();
    test_self_index_parity();
    test_empty_graph_and_truncation();

    if (g_failed != 0) {
        std::printf("%d/%d checks failed\n", g_failed, g_checks);
        return 1;
    }
    std::printf("all %d checks passed\n", g_checks);
    return 0;
}
