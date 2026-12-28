#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/macro_graph.hpp"
#include "cyber/plan_ingestor.hpp"

#include "scratch_root.hpp"
#include "harness_root.hpp"

namespace fs = std::filesystem;

namespace {

test_support::ScratchRoot g_scratch;

int failures = 0;

void check(bool ok, const char* what) {
    if (ok) {
        std::printf("ok   %s\n", what);
    } else {
        std::printf("FAIL %s\n", what);
        ++failures;
    }
}

void write_file(const fs::path& path, std::string_view text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::size_t count_kind(const cyber::arch::MacroArchGraph& g, cyber::arch::NodeKind kind) {
    std::size_t n = 0;
    for (const cyber::arch::Node* node : g.nodes()) {
        if (node->kind == kind) ++n;
    }
    return n;
}

bool has_edge(const cyber::arch::MacroArchGraph& g, std::string_view from, std::string_view to,
              cyber::arch::EdgeKind kind) {
    for (const cyber::arch::Edge* e : g.edges()) {
        if (e->from == from && e->to == to && e->kind == kind) return true;
    }
    return false;
}

fs::path make_fixture() {
    const fs::path root = g_scratch / "plan_ingestor_fixture";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "plans", ec);

    write_file(root / "MASTER-ARCHITECTURE.md",
               "# Master Architecture Fixture\n"
               "\n"
               "This document is the root of the plan set.\n"
               "\n"
               "| Plan (exact filename) | Plane | Owns |\n"
               "|---|---|---|\n"
               "| `07-METROLOGY-X.md` | L5 | metrology |\n"
               "| `08-SEARCH-X.md` | L8 (judged by L5) | search |\n"
               "| `09-ODD.md` | Layer Nine | odd |\n");

    write_file(root / "plans" / "07-METROLOGY-X.md",
               "# Plan 07 - Metrology Fixture\n"
               "\n"
               "## Requirements\n"
               "\n"
               "- `REQ-D07-01`: the eye grid must be dynamic; cut-wire `CW_A07_DYNAMIC_GRID`.\n"
               "- `REQ-D07-02`: TOST is two one-sided tests.\n"
               "- `REQ-D07-01`: a duplicate mention of the same id.\n"
               "\n"
               "| Requirement | Statement | Cut-wire |\n"
               "|---|---|---|\n"
               "| **REQ-D07-03** | calibration must be non-vacuous | `CW_A07_CALIBRATION` |\n"
               "\n"
               "## Kill gates\n"
               "\n"
               "- `KG-A07-1`: a missing receipt stops the run.\n");

    write_file(root / "plans" / "08-SEARCH-X.md",
               "# Plan 08 - Search Fixture\n"
               "\n"
               "## Rails\n"
               "\n"
               "- `REQ-A08-01`: the rails must be bounded. `CW_A08_BOUNDED_RAILS`.\n");

    write_file(root / "plans" / "09-ODD.md",
               "# Plan 09 - Odd Plane\n"
               "\n"
               "## Code identifiers\n"
               "\n"
               "- `sha256_hex` and `MacroArchGraph` and `cyber::arch` and `harness_status()`.\n"
               "- `SUBQ_API_KEY` and `src/kg/plan_ingestor.cpp` and `--allow-unsealed`.\n");

    write_file(root / "capability_registry.json",
               "{\n"
               "  \"eye-grid\": \"Observed\",\n"
               "  \"tost-tuner\": \"NoData:not-calibrated\",\n"
               "  \"plan:07:metrology\": \"Reachable\"\n"
               "}\n");
    return root;
}

void test_enum_round_trip() {
    static_assert(static_cast<int>(cyber::arch::NodeKind::Section) + 1 ==
                      static_cast<int>(sizeof(cyber::arch::kAllNodeKinds) /
                                       sizeof(cyber::arch::kAllNodeKinds[0])),
                  "kAllNodeKinds covers every NodeKind");
    static_assert(static_cast<int>(cyber::arch::EdgeKind::Resolves) + 1 ==
                      static_cast<int>(sizeof(cyber::arch::kAllEdgeKinds) /
                                       sizeof(cyber::arch::kAllEdgeKinds[0])),
                  "kAllEdgeKinds covers every EdgeKind");
    // Every enumerator is named (never "Unknown") and the names are unique, so
    // a kind can be round-tripped through its name. `to_string` in
    // macro_graph.cpp is the serialization authority and is owned elsewhere;
    // this checks the header's complete table.
    bool node_named = true;
    bool node_unique = true;
    std::set<std::string> node_names;
    for (cyber::arch::NodeKind k : cyber::arch::kAllNodeKinds) {
        const std::string name = cyber::arch::node_kind_name(k);
        if (name == "Unknown") node_named = false;
        if (!node_names.insert(name).second) node_unique = false;
    }
    check(node_named, "every NodeKind has a name");
    check(node_unique, "NodeKind names are unique");
    check(node_names.size() == sizeof(cyber::arch::kAllNodeKinds) /
                                    sizeof(cyber::arch::kAllNodeKinds[0]),
          "kAllNodeKinds covers each NodeKind once");

    bool edge_named = true;
    bool edge_unique = true;
    std::set<std::string> edge_names;
    for (cyber::arch::EdgeKind k : cyber::arch::kAllEdgeKinds) {
        const std::string name = cyber::arch::edge_kind_name(k);
        if (name == "unknown") edge_named = false;
        if (!edge_names.insert(name).second) edge_unique = false;
    }
    check(edge_named, "every EdgeKind has a name");
    check(edge_unique, "EdgeKind names are unique");

    // Values are append-only: the legacy numbering is unchanged.
    check(static_cast<int>(cyber::arch::NodeKind::Plane) == 0 &&
              static_cast<int>(cyber::arch::NodeKind::WorkItem) == 11 &&
              static_cast<int>(cyber::arch::NodeKind::Class) == 12 &&
              static_cast<int>(cyber::arch::NodeKind::Section) == 24,
          "NodeKind values are append-only");
    check(static_cast<int>(cyber::arch::EdgeKind::Owns) == 0 &&
              static_cast<int>(cyber::arch::EdgeKind::Supersedes) == 8 &&
              static_cast<int>(cyber::arch::EdgeKind::Mentions) == 9,
          "EdgeKind values are append-only");
}

void test_missing_directory() {
    cyber::arch::MacroArchGraph g;
    cyber::arch::Node sentinel;
    sentinel.id = "symbol:sentinel";
    sentinel.name = "sentinel";
    sentinel.kind = cyber::arch::NodeKind::Symbol;
    sentinel.evidence = cyber::arch::EvidenceState::Observed;
    check(g.add_node(sentinel), "sentinel node added");

    const std::string before = g.to_json();
    cyber::arch::PlanIngestStats stats;
    std::string err;
    const bool ok = cyber::arch::ingest_plans_into_mag(
        (g_scratch / "plan_ingestor_absent_dir").string(), g, &stats, &err);
    check(!ok, "missing plans dir returns false");
    check(stats.nodata_reason == "NODATA:plans-unavailable",
          "missing plans dir reports typed NODATA");
    check(g.to_json() == before, "missing plans dir leaves graph unchanged");
}

void test_real_corpus() {
    // Resolve the repository root without trusting __FILE__: the Makefile may
    // compile this test by a relative path from an unrelated cwd, in which case
    // a __FILE__-derived root silently points at the cwd.
    const fs::path repo = test_support::harness_root();
    const fs::path plans = repo / "plans";
    std::error_code ec;
    if (!fs::is_directory(plans, ec)) {
        // A missing corpus is a real failure, never a silent skip: the checks
        // below would otherwise never run and the binary would still exit 0.
        std::printf("NODATA:plans-unavailable real-corpus: %s is not a directory (root=%s)\n",
                    plans.string().c_str(), repo.string().c_str());
        check(false, "real plans corpus is available");
        return;
    }
    cyber::arch::MacroArchGraph g;
    cyber::arch::PlanIngestStats stats;
    std::string err;
    const bool ok = cyber::arch::ingest_plans_into_mag(plans.string(), g, &stats, &err);
    check(ok, "real plans corpus ingests");
    check(stats.nodata_reason.empty(), "real plans corpus reports no NODATA");
    // The newest id families from the upgraded plans are actually seen.
    check(g.node("req:01:REQ-A01-24") != nullptr, "plan 01 newest REQ is ingested");
    check(g.node("req:02:REQ-A02-26") != nullptr, "plan 02 newest REQ is ingested");
    check(g.node("req:04:REQ-A04-14") != nullptr, "plan 04 newest REQ is ingested");
    check(g.node("req:18:REQ-A18-24") != nullptr, "plan 18 newest REQ is ingested");
    check(g.node("inv:02:KG-A02-15") != nullptr, "plan 02 newest KG kill-gate is ingested");
    check(g.node("inv:02:CW_A02_UNWIRED_LOOP") != nullptr, "plan 02 cut-wire is ingested");
    check(g.node("inv:04:KG-A04-04") != nullptr, "plan 04 renamed local gate is ingested");
    // Plan 30 is the largest document (289 headings); its last section id
    // proves the whole file was ingested, not truncated.
    check(g.node("plan:30") != nullptr, "plan 30 is ingested");
    check(g.node("sec:30:289") != nullptr, "plan 30's last section is ingested");
    // Two documents share the "29" prefix: the collision must resolve into
    // distinct namespaces instead of dropping one document's nodes.
    check(g.node("plan:29") != nullptr, "plan 29 (inventive self-architecture) is ingested");
    check(g.node("plan:29-discovery-loop-and-autonomous-rnd") != nullptr,
          "collision-resolved plan 29 discovery-loop key is ingested");
    std::printf(
        "real corpus: plans=%zu requirements=%zu invariants=%zu edges=%zu "
        "skipped=%zu nodes=%zu graph_edges=%zu nodata=%s\n",
        stats.plans, stats.requirements, stats.invariants, stats.edges, stats.skipped,
        g.node_count(), g.edge_count(),
        stats.nodata_reason.empty() ? "(none)" : stats.nodata_reason.c_str());

    // Coverage of the plan side only; the DB side is NODATA in this test.
    const cyber::arch::MagCoverage cov =
        cyber::arch::measure_coverage(g, plans.string(), (g_scratch / "absent.db").string());
    std::printf("%s", cov.to_text().c_str());
    bool plan_complete = true;
    for (const cyber::arch::CoverageClass& c : cov.classes) {
        if (c.name.rfind("plan.", 0) == 0 && c.missing != 0) plan_complete = false;
        if (c.name.rfind("db.", 0) == 0 && c.nodata_reason.empty()) plan_complete = false;
    }
    check(plan_complete, "real plan classes fully covered, db classes typed NODATA");
}

// Plan clauses (R20: no isolated work): a clause with a master plane, an
// owning plan and a target becomes a WorkItem node plus edges; a clause
// missing a field is refused by name; malformed clauses are typed NODATA;
// re-ingesting the same clauses is idempotent.
void test_plan_clauses() {
    using namespace cyber::arch;
    MacroArchGraph g;
    Node plan;
    plan.id = "plan:30";
    plan.name = "Plan 30";
    plan.kind = NodeKind::Plan;
    plan.master_plane = "L5";
    plan.owning_plan = "30";
    check(g.add_node(plan), "plan:30 added");
    Node req;
    req.id = "req:30:REQ-30-10";
    req.name = "REQ-30-10";
    req.kind = NodeKind::Requirement;
    req.master_plane = "L5";
    req.owning_plan = "30";
    check(g.add_node(req), "requirement target added");

    std::vector<PlanClause> clauses;
    clauses.push_back({"L5", "30", "req:30:REQ-30-10", "clause-1", "wire the actuator"});
    clauses.push_back({"", "30", "req:30:REQ-30-10", "", "no plane"});
    clauses.push_back({"L5", "", "req:30:REQ-30-10", "", "no plan"});
    clauses.push_back({"L5", "30", "", "", "no target"});
    clauses.push_back({"Layer Nine", "30", "req:30:REQ-30-10", "", "bad plane"});

    PlanClauseStats st;
    std::string err;
    check(ingest_plan_clauses(clauses, g, &st, &err), "clause ingest runs");
    check(st.ingested == 1, "one admissible clause becomes one WorkItem");
    check(st.refused == 3, "three clauses are refused for a missing field");
    check(st.refusals.size() == 3, "one typed refusal per refused clause");
    if (st.refusals.size() == 3) {
        check(st.refusals[0] == "CW_R20_NO_ORPHAN_WORK:master_plane", "missing plane is refused");
        check(st.refusals[1] == "CW_R20_NO_ORPHAN_WORK:owning_plan", "missing plan is refused");
        check(st.refusals[2] == "CW_R20_NO_ORPHAN_WORK:target", "missing target is refused");
    }
    check(st.nodata_reason == "NODATA:clause-malformed:master_plane:Layer Nine",
          "a malformed clause is typed NODATA");
    check(err == st.nodata_reason, "err carries the first typed problem");

    const Node* work = g.node("work:30:clause-1");
    check(work != nullptr, "clause maps to a WorkItem node");
    if (work != nullptr) {
        check(work->kind == NodeKind::WorkItem, "clause node is a WorkItem");
        check(work->master_plane == "L5", "clause node carries its master plane");
        check(work->owning_plan == "30", "clause node carries its owning plan");
        check(work->evidence == EvidenceState::NoData &&
                  work->evidence_reason == "NODATA:no-receipt",
              "clause node is typed no-receipt");
        check(work->attrs.count("clause_id") != 0 &&
                  work->attrs.at("clause_id") == "clause-1",
              "clause node records its clause id");
        std::string reason;
        check(admissible_work_item(g, *work, &reason),
              ("work item is admissible under R20: " + reason).c_str());
    }
    check(has_edge(g, "plan:30", "work:30:clause-1", EdgeKind::Owns),
          "owning plan owns the work item");
    check(has_edge(g, "work:30:clause-1", "req:30:REQ-30-10", EdgeKind::DependsOn),
          "work item depends on its target");

    // Idempotent re-ingest: same clauses, no duplicate node or edge.
    const std::size_t nodes = g.node_count();
    const std::size_t edges = g.edge_count();
    PlanClauseStats st2;
    std::string err2;
    check(ingest_plan_clauses(clauses, g, &st2, &err2), "second clause ingest runs");
    check(g.node_count() == nodes, "re-ingest adds no node");
    check(g.edge_count() == edges, "re-ingest adds no edge");
    check(st2.ingested == 0 && st2.skipped == 1, "re-ingest is a skip, not a new node");

    // A present-but-unresolvable target is typed NODATA: never fabricated.
    MacroArchGraph g2;
    const std::vector<PlanClause> dangling{{"L5", "30", "req:30:absent", "", "dangling"}};
    PlanClauseStats st3;
    std::string err3;
    check(ingest_plan_clauses(dangling, g2, &st3, &err3), "dangling clause ingest runs");
    check(st3.ingested == 0 && g2.node_count() == 0,
          "no node is fabricated for a dangling target");
    check(st3.nodata_reason == "NODATA:target-unresolved:req:30:absent",
          "dangling target is typed NODATA");

    // A derived clause id (none supplied) is stable across ingests.
    MacroArchGraph g3;
    g3.add_node(req);
    const std::vector<PlanClause> derived{{"L5", "30", "req:30:REQ-30-10", "", "derived id"}};
    PlanClauseStats st4;
    check(ingest_plan_clauses(derived, g3, &st4, nullptr), "derived-id ingest runs");
    check(st4.ingested == 1, "derived id creates one WorkItem");
    PlanClauseStats st5;
    check(ingest_plan_clauses(derived, g3, &st5, nullptr), "derived-id re-ingest runs");
    check(st5.skipped == 1 && g3.node_count() == 2, "derived id is stable across ingests");
}

} // namespace

int main() {
    const fs::path root = make_fixture();
    const std::string plans_dir = root.string();

    test_enum_round_trip();

    cyber::arch::MacroArchGraph g;
    cyber::arch::PlanIngestStats stats;
    std::string err;
    const bool ok = cyber::arch::ingest_plans_into_mag(plans_dir, g, &stats, &err);
    check(ok, "fixture plans ingest");
    check(err.empty(), "fixture plans ingest clears err");

    // Ingesting the same corpus twice into the same graph is idempotent.
    {
        const std::string snapshot = g.to_json();
        const std::size_t nodes = g.node_count();
        const std::size_t edges = g.edge_count();
        cyber::arch::PlanIngestStats again;
        std::string again_err;
        check(cyber::arch::ingest_plans_into_mag(plans_dir, g, &again, &again_err),
              "second corpus ingest runs");
        check(g.node_count() == nodes && g.edge_count() == edges,
              "second corpus ingest adds no node or edge");
        check(g.to_json() == snapshot, "second corpus ingest leaves the MAG byte-identical");
    }

    check(count_kind(g, cyber::arch::NodeKind::Plan) == 4,
          "four plan nodes (07, 08, 09, master)");
    check(count_kind(g, cyber::arch::NodeKind::Requirement) == 4, "four unique requirement nodes");
    check(count_kind(g, cyber::arch::NodeKind::Invariant) == 4,
          "four invariant nodes (2 CW + 1 KG in 07, 1 CW in 08)");
    check(count_kind(g, cyber::arch::NodeKind::Section) == 8, "eight section nodes");
    check(stats.requirements == 4, "stats.requirements counts unique ids");
    check(stats.invariants == 4, "stats.invariants counts unique CW + KG ids");
    check(stats.skipped >= 1, "stats.skipped counts the repeated requirement id");

    const cyber::arch::Node* plan07 = g.node("plan:07");
    check(plan07 != nullptr, "plan:07 exists");
    if (plan07 != nullptr) {
        check(plan07->master_plane == "L5", "plan:07 inherits L5 from crosswalk");
        check(plan07->owning_plan == "07", "plan:07 owning_plan is 07");
        check(plan07->evidence == cyber::arch::EvidenceState::NoData, "plan:07 is NoData");
        check(plan07->evidence_reason == "NODATA:no-receipt", "plan:07 has typed no-receipt");
        check(plan07->attrs.count("source_rel") != 0 &&
                  plan07->attrs.at("source_rel") == "plans/07-METROLOGY-X.md",
              "plan:07 records its source path");
    }

    // Provenance and typed absence for every plan-derived node: a node names
    // its source file (basename + relative path) and carries no-receipt, never
    // an implied pass.
    {
        std::size_t missing_provenance = 0;
        std::size_t wrong_evidence = 0;
        for (const cyber::arch::Node* n : g.nodes()) {
            if (n->kind != cyber::arch::NodeKind::Plan &&
                n->kind != cyber::arch::NodeKind::Requirement &&
                n->kind != cyber::arch::NodeKind::Invariant &&
                n->kind != cyber::arch::NodeKind::Section) {
                continue;
            }
            if (n->attrs.count("source") == 0 || n->attrs.count("source_rel") == 0) {
                ++missing_provenance;
            }
            if (n->evidence != cyber::arch::EvidenceState::NoData ||
                n->evidence_reason != "NODATA:no-receipt") {
                ++wrong_evidence;
            }
        }
        check(missing_provenance == 0, "every plan-derived node records its source");
        check(wrong_evidence == 0, "every plan-derived node is typed NODATA:no-receipt");
    }
    {
        const cyber::arch::Node* req01 = g.node("req:07:REQ-D07-01");
        check(req01 != nullptr && req01->attrs.count("line") != 0,
              "requirement records its first line");
        const cyber::arch::Node* inv = g.node("inv:07:CW_A07_DYNAMIC_GRID");
        check(inv != nullptr && inv->attrs.count("line") != 0,
              "invariant records its first line");
        const cyber::arch::Node* sec = g.node("sec:07:2");
        check(sec != nullptr && sec->attrs.count("line") != 0, "section records its line");
    }
    const cyber::arch::Node* plan08 = g.node("plan:08");
    check(plan08 != nullptr && plan08->master_plane == "L8",
          "plan:08 normalizes 'L8 (judged by L5)' to L8");
    const cyber::arch::Node* plan09 = g.node("plan:09");
    check(plan09 != nullptr && plan09->master_plane == "NODATA:plane-unknown",
          "unknown crosswalk plane is typed NODATA");
    const cyber::arch::Node* master = g.node("plan:master");
    check(master != nullptr && master->master_plane == "NODATA:plane-unknown",
          "master not in crosswalk has typed NODATA plane");
    check(master != nullptr && master->attrs.count("root") != 0 &&
              master->attrs.at("root") == "true",
          "master root declaration is recorded");

    const cyber::arch::Node* req = g.node("req:07:REQ-D07-01");
    check(req != nullptr, "req:07:REQ-D07-01 exists");
    if (req != nullptr) {
        check(req->master_plane == "L5", "requirement inherits plane from plan");
        check(req->owning_plan == "07", "requirement inherits owning_plan from plan");
        check(req->evidence_reason == "NODATA:no-receipt", "requirement has typed no-receipt");
    }
    check(g.node("req:08:REQ-A08-01") != nullptr, "plan 08 requirement namespaced by plan");
    check(g.node("inv:07:CW_A07_DYNAMIC_GRID") != nullptr, "cut-wire invariant node exists");
    const cyber::arch::Node* kg = g.node("inv:07:KG-A07-1");
    check(kg != nullptr && kg->kind == cyber::arch::NodeKind::Invariant &&
              kg->attrs.at("family") == "kill-gate",
          "KG id becomes a kill-gate Invariant");
    check(has_edge(g, "plan:07", "req:07:REQ-D07-01", cyber::arch::EdgeKind::Owns),
          "plan owns requirement");
    check(has_edge(g, "plan:07", "inv:07:CW_A07_DYNAMIC_GRID", cyber::arch::EdgeKind::Owns),
          "plan owns invariant");
    check(has_edge(g, "req:07:REQ-D07-01", "inv:07:CW_A07_DYNAMIC_GRID",
                   cyber::arch::EdgeKind::DependsOn),
          "requirement depends on co-located invariant");
    check(has_edge(g, "req:07:REQ-D07-03", "inv:07:CW_A07_CALIBRATION",
                   cyber::arch::EdgeKind::DependsOn),
          "table-row requirement depends on its cut-wire");
    check(!has_edge(g, "req:07:REQ-D07-02", "inv:07:CW_A07_DYNAMIC_GRID",
                    cyber::arch::EdgeKind::DependsOn),
          "no fabricated dependency across lines");

    // Sections: owned by the plan, nested by Contains, and linked to ids.
    check(has_edge(g, "plan:07", "sec:07:1", cyber::arch::EdgeKind::Owns),
          "plan owns its first section");
    check(has_edge(g, "sec:07:1", "sec:07:2", cyber::arch::EdgeKind::Contains),
          "nested section is contained by its parent");
    check(has_edge(g, "sec:07:2", "req:07:REQ-D07-01", cyber::arch::EdgeKind::HasRequirement),
          "section has its requirement");
    check(has_edge(g, "sec:07:2", "inv:07:CW_A07_DYNAMIC_GRID",
                   cyber::arch::EdgeKind::HasInvariant),
          "section has its invariant");
    check(has_edge(g, "sec:07:3", "inv:07:KG-A07-1", cyber::arch::EdgeKind::HasInvariant),
          "kill-gate section has its KG invariant");

    // Granular code identifiers.
    const cyber::arch::Node* fn = g.node("code:function:sha256_hex");
    check(fn != nullptr && fn->kind == cyber::arch::NodeKind::Function,
          "snake_case code id becomes a Function node");
    const cyber::arch::Node* cls = g.node("code:class:MacroArchGraph");
    check(cls != nullptr && cls->kind == cyber::arch::NodeKind::Class,
          "PascalCase code id becomes a Class node");
    const cyber::arch::Node* ns = g.node("code:namespace:cyber::arch");
    check(ns != nullptr && ns->kind == cyber::arch::NodeKind::Namespace,
          "lowercase qualified name becomes a Namespace node");
    const cyber::arch::Node* macro = g.node("code:macro:SUBQ_API_KEY");
    check(macro != nullptr && macro->kind == cyber::arch::NodeKind::Macro,
          "ALL_CAPS code id becomes a Macro node");
    const cyber::arch::Node* mod = g.node("code:module:src/kg/plan_ingestor.cpp");
    check(mod != nullptr && mod->kind == cyber::arch::NodeKind::Module,
          "file path becomes a Module node");
    const cyber::arch::Node* cfg = g.node("code:config-key:--allow-unsealed");
    check(cfg != nullptr && cfg->kind == cyber::arch::NodeKind::ConfigKey,
          "CLI flag becomes a ConfigKey node");
    check(has_edge(g, "sec:09:2", "code:function:sha256_hex", cyber::arch::EdgeKind::Mentions),
          "section mentions the code id it names");

    // Determinism: two independent runs serialize byte-identically.
    cyber::arch::MacroArchGraph g2;
    cyber::arch::PlanIngestStats stats2;
    std::string err2;
    check(cyber::arch::ingest_plans_into_mag(plans_dir, g2, &stats2, &err2), "second run ingests");
    check(g.to_json() == g2.to_json(), "two runs serialize byte-identically");

    // Capability registry: Observed / typed NoData / Reachable.
    cyber::arch::PlanIngestStats cap_stats;
    std::string cap_err;
    const bool cap_ok = cyber::arch::ingest_capability_registry(
        (root / "capability_registry.json").string(), g, &cap_stats, &cap_err);
    check(cap_ok, "capability registry ingests");
    check(cap_stats.capabilities == 3, "three capability nodes");
    const cyber::arch::Node* eye = g.node("cap:eye-grid");
    check(eye != nullptr && eye->evidence == cyber::arch::EvidenceState::Observed,
          "Observed capability state");
    const cyber::arch::Node* tost = g.node("cap:tost-tuner");
    check(tost != nullptr && tost->evidence == cyber::arch::EvidenceState::NoData &&
              tost->evidence_reason == "NODATA:not-calibrated",
          "NoData:<reason> capability state is typed");
    const cyber::arch::Node* wired = g.node("cap:plan:07:metrology");
    check(wired != nullptr && wired->evidence == cyber::arch::EvidenceState::Reachable,
          "Reachable capability state");
    check(has_edge(g, "plan:07", "cap:plan:07:metrology", cyber::arch::EdgeKind::Owns),
          "capability naming a plan is owned by it");

    // Registry failures are typed and leave the graph unchanged.
    const std::string before = g.to_json();
    cyber::arch::PlanIngestStats missing_stats;
    std::string missing_err;
    check(!cyber::arch::ingest_capability_registry(
              (root / "absent_registry.json").string(), g, &missing_stats, &missing_err),
          "missing registry returns false");
    check(missing_stats.nodata_reason == "NODATA:capability-registry-unavailable",
          "missing registry reports typed NODATA");
    check(g.to_json() == before, "missing registry leaves graph unchanged");

    // Coverage with both sources absent is typed, never a silent zero.
    const cyber::arch::MagCoverage absent = cyber::arch::measure_coverage(
        cyber::arch::MacroArchGraph{}, (g_scratch / "plan_ingestor_absent_dir").string(),
        (g_scratch / "plan_ingestor_absent.db").string());
    bool all_typed = true;
    for (const cyber::arch::CoverageClass& c : absent.classes) {
        if (c.nodata_reason.empty()) all_typed = false;
    }
    check(all_typed && !absent.complete(), "absent sources yield typed NODATA coverage");

    test_plan_clauses();
    test_missing_directory();
    test_real_corpus();

    if (failures == 0) {
        std::printf("all plan-ingestor checks passed\n");
        return 0;
    }
    std::printf("%d plan-ingestor check(s) failed\n", failures);
    return 1;
}
