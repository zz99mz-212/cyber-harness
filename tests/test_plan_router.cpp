#include <algorithm>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>

#include "cyber/plan_gaps.hpp"
#include "cyber/plan_router.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "harness_root.hpp"

using cyber::plan::PlanDecision;
using cyber::plan::PlanLevel;
using cyber::plan::PlanRequest;
using cyber::plan::RouterConfig;

namespace fs = std::filesystem;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++failures;
}

RouterConfig config() {
    RouterConfig cfg;
    cfg.repo_root = test_support::harness_root();
    return cfg;
}

PlanRequest request(std::string goal, std::vector<std::string> paths = {},
                    std::vector<std::string> existing = {}) {
    PlanRequest req;
    req.goal = std::move(goal);
    req.target_paths = std::move(paths);
    req.existing_plan_ids = std::move(existing);
    req.seed = "fixture";
    return req;
}

bool has_reason(const PlanDecision& d, const std::string& prefix) {
    for (const std::string& reason : d.reasons) {
        if (reason.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

bool has_nodata(const PlanDecision& d, const std::string& prefix) {
    for (const std::string& entry : d.nodata) {
        if (entry.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

std::set<std::string> child_titles(const PlanDecision& d) {
    std::set<std::string> titles;
    for (const auto& child : d.children) titles.insert(child.title);
    return titles;
}

bool all_children_grounded(const PlanDecision& d) {
    for (const auto& child : d.children) {
        if (child.acceptance.empty() || child.proof_bar.empty()) return false;
    }
    return true;
}

// Creates <tmp>/sys/d00..d09 and returns the root to route against.
fs::path make_ten_concern_fixture() {
    const fs::path root = fs::temp_directory_path() / "cyber_plan_router_fixture";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "sys", ec);
    for (int i = 0; i < 10; ++i) {
        char name[16];
        std::snprintf(name, sizeof(name), "d%02d", i);
        fs::create_directories(root / "sys" / name, ec);
    }
    return root;
}

bool write_text(const fs::path& path, const std::string& text) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
    return static_cast<bool>(out);
}

bool create_workspace_db(const fs::path& db_path, const fs::path& repo_base) {
    try {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3* db = nullptr;
        const int flags = SQLITE_OPEN_READWRITE |
                          SQLITE_OPEN_CREATE;
        if (api.open_v2(db_path.string().c_str(), &db, flags, nullptr) !=
            SQLITE_OK) {
            return false;
        }
        const std::string sql =
            "CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL);"
            "CREATE TABLE files(repo_uid TEXT, rel_path TEXT, language TEXT);"
            "CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY, repo_uid TEXT, kind TEXT);"
            "INSERT INTO repos VALUES('r1','" +
            (repo_base / "alpha-gui").string() +
            "');"
            "INSERT INTO repos VALUES('r2','" +
            (repo_base / "beta-memory").string() +
            "');"
            "INSERT INTO repos VALUES('r3','" +
            (repo_base / "gamma-verification").string() +
            "');"
            "INSERT INTO files VALUES('r1','gui/render.cpp','cpp');"
            "INSERT INTO files VALUES('r2','memory/arena.cpp','cpp');"
            "INSERT INTO files VALUES('r3','verification/proof.cpp','cpp');"
            "INSERT INTO symbols VALUES('s1','r1','function');"
            "INSERT INTO symbols VALUES('s2','r2','class');"
            "INSERT INTO symbols VALUES('s3','r3','function');";
        char* err = nullptr;
        const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &err);
        if (err != nullptr) api.free(err);
        api.close_v2(db);
        return rc == SQLITE_OK;
    } catch (const std::exception&) {
        return false;
    }
}

struct EvidenceFixture {
    fs::path root;
    fs::path workspace_db;
    fs::path transcript;
    fs::path source_tree;
};

EvidenceFixture make_evidence_fixture() {
    EvidenceFixture fixture;
    fixture.root = fs::temp_directory_path() / "cyber_plan_router_evidence";
    std::error_code ec;
    fs::remove_all(fixture.root, ec);
    fs::create_directories(fixture.root / "ws" / "alpha-gui", ec);
    fs::create_directories(fixture.root / "ws" / "beta-memory", ec);
    fs::create_directories(fixture.root / "ws" / "gamma-verification", ec);
    fixture.workspace_db = fixture.root / "workspace.db";
    fixture.transcript = fixture.root / "memory" / "transcript.md";
    fixture.source_tree = fixture.root / "project";
    write_text(fixture.transcript,
               "layout cockpit golden render\n"
               "memory arena replay\n"
               "verification oracle mutation\n"
               "physics kernel invariant\n");
    write_text(fixture.source_tree / "src" / "gui" / "render.cpp",
               "namespace demo { struct Renderer { void draw(); }; }\n");
    write_text(fixture.source_tree / "src" / "memory" / "arena.cpp",
               "namespace demo { class Arena { public: void* alloc(); }; }\n");
    write_text(fixture.source_tree / "src" / "verification" / "proof.cpp",
               "namespace demo { bool verify(int); }\n");
    write_text(fixture.source_tree / "src" / "physics" / "kernel.cpp",
               "namespace demo { double energy(double); }\n");
    create_workspace_db(fixture.workspace_db, fixture.root / "ws");
    return fixture;
}

} // namespace

int main() {
    const RouterConfig cfg = config();

    // 1. "upgrade the GUI" is a Subsystem/Macro plan with many children,
    //    including the four catalogued concerns.
    {
        const PlanDecision d =
            cyber::plan::route(request("upgrade the GUI", {"gui/cyberui", "gui/avalonia"}), cfg);
        check(d.level == PlanLevel::Subsystem || d.level == PlanLevel::Macro,
              "gui upgrade routes to Subsystem or Macro");
        check(d.needs_subplan, "gui upgrade needs subplans");
        check(d.children.size() > 1, "gui upgrade expands into many concerns, not one");
        const std::set<std::string> titles = child_titles(d);
        check(titles.count("design system") == 1, "gui upgrade covers the design system");
        check(titles.count("layout/cockpit") == 1, "gui upgrade covers layout/cockpit");
        check(titles.count("backend bridge") == 1, "gui upgrade covers the backend bridge");
        check(titles.count("qa") == 1, "gui upgrade covers QA");
        check(all_children_grounded(d), "every gui child has acceptance and a proof bar");
        check(has_reason(d, "subsystem-surface:"), "gui upgrade names its subsystem surface");
    }

    // 2. A one-file typo is a Task with no subplan.
    {
        const PlanDecision d =
            cyber::plan::route(request("fix a typo in one file", {"src/control/plan_gaps.cpp"}), cfg);
        check(d.level == PlanLevel::Task, "one-file typo routes to Task");
        check(!d.needs_subplan, "one-file typo needs no subplan");
        check(d.children.empty(), "one-file typo has no children");
        check(has_reason(d, "single-file:"), "one-file typo names the single file");
    }

    // 3. A brand-new subsystem is a Macro with at least three Subsystem
    //    children, each grounded.
    {
        const PlanDecision d = cyber::plan::route(
            request("build a new subsystem from scratch", {"src/hologram"}), cfg);
        check(d.level == PlanLevel::Macro, "new subsystem routes to Macro");
        check(d.needs_subplan, "new subsystem needs subplans");
        check(d.children.size() >= 3, "new subsystem has >= 3 children");
        bool all_subsystem = true;
        for (const auto& child : d.children) {
            if (child.level != PlanLevel::Subsystem) all_subsystem = false;
        }
        check(all_subsystem, "new subsystem children are Subsystem plans");
        check(all_children_grounded(d), "new subsystem children are grounded");
        check(has_reason(d, "new-subsystem:src/hologram"), "new subsystem names the new path");
    }

    // 4. A goal crossing three planes is Macro, one Subsystem per plane.
    {
        const PlanDecision d = cyber::plan::route(
            request("unify graph, storage and metrology invariants",
                    {"src/kg/macro_graph.cpp", "src/storage/wal_engine.cpp",
                     "src/metrology/verifier.cpp"}),
            cfg);
        check(d.level == PlanLevel::Macro, "cross-plane goal routes to Macro");
        check(has_reason(d, "cross-plane:3>"), "cross-plane reason counts three planes");
        check(d.children.size() >= 3, "cross-plane Macro has at least one child per plane");
        const std::set<std::string> titles = child_titles(d);
        check(titles.count("kg subsystem") == 1 && titles.count("storage subsystem") == 1 &&
                  titles.count("metrology subsystem") == 1,
              "cross-plane Macro names every plane");
    }

    // 5. Overlap with an existing plan id prefers extending it.
    {
        const PlanDecision d = cyber::plan::route(
            request("upgrade the GUI cockpit", {"gui/cyberui"}, {"17-gui-cockpit"}), cfg);
        check(has_reason(d, "overlap:17-gui-cockpit:"), "overlap names the existing plan id");
        check(has_reason(d, "extend:17-gui-cockpit"), "overlap marks extend-not-create");
    }
    {
        const PlanDecision d =
            cyber::plan::route(request("upgrade the GUI", {"gui/cyberui"}), cfg);
        check(!has_reason(d, "extend:"), "no extend marker without an overlapping plan");
    }

    // 6. Depth cap is respected and auditable in the reasons.
    {
        const PlanRequest req = request("upgrade the GUI", {"gui/cyberui", "gui/avalonia"});
        const std::vector<PlanDecision> zero = cyber::plan::expand_with(req, cfg, 0);
        check(zero.size() == 1, "max_depth 0 returns only the root");
        const std::vector<PlanDecision> one = cyber::plan::expand_with(req, cfg, 1);
        check(one.size() > 1, "max_depth 1 expands the root children");
        bool capped = true;
        bool saw_depth_one = false;
        for (const PlanDecision& d : one) {
            for (const std::string& reason : d.reasons) {
                if (reason.rfind("depth:", 0) != 0) continue;
                const int depth = std::stoi(reason.substr(6));
                if (depth > 1) capped = false;
                if (depth == 1) saw_depth_one = true;
            }
        }
        check(capped, "no decision deeper than max_depth");
        check(saw_depth_one, "depth annotation records the expanded level");
        const std::vector<PlanDecision> two = cyber::plan::expand_with(req, cfg, 2);
        check(two.size() >= one.size(), "a larger cap never shrinks the expansion");
        bool routed_subsystem = false;
        for (const PlanDecision& d : two) {
            if (d.level == PlanLevel::Subsystem && !d.children.empty() &&
                has_reason(d, "depth:1")) {
                routed_subsystem = true;
            }
        }
        check(routed_subsystem, "a subsystem concern is itself routed into a subplan");
    }

    // 7. Missing acceptance is typed, never silently planned.
    {
        RouterConfig cutwire = cfg;
        cutwire.emit_ungrounded_for_cutwire = true;
        const PlanRequest req =
            request("build a new hologram subsystem for volumetric rendering", {"src/hologram"});
        const std::vector<PlanDecision> decisions = cyber::plan::expand_with(req, cutwire, 3);
        bool typed = false;
        for (const PlanDecision& d : decisions) {
            if (has_nodata(d, "NODATA:missing-acceptance:")) typed = true;
        }
        check(typed, "ungrounded child is typed NODATA:missing-acceptance");
    }
    {
        // Default policy: an ungrounded concern is never emitted as a plan.
        const PlanDecision d = cyber::plan::route(
            request("build a new hologram subsystem", {"src/hologram"}), cfg);
        check(all_children_grounded(d), "default policy emits only grounded children");
    }

    // 8. A directory with ten concerns yields ten children, not one, and
    //    truncation is typed.
    {
        const fs::path root = make_ten_concern_fixture();
        RouterConfig fixture;
        fixture.repo_root = root.string();
        const PlanDecision d =
            cyber::plan::route(request("harden the sys subsystem", {"sys"}), fixture);
        check(d.level == PlanLevel::Subsystem, "ten-concern directory routes to Subsystem");
        check(d.children.size() == 10, "ten-concern directory yields ten children");
        check(all_children_grounded(d), "ten-concern children are grounded");

        RouterConfig capped = fixture;
        capped.max_children = 3;
        const PlanDecision t =
            cyber::plan::route(request("harden the sys subsystem", {"sys"}), capped);
        check(t.children.size() == 3, "max_children caps the children");
        check(has_nodata(t, "NODATA:children-truncated:7@max:3"),
              "truncation is reported as typed NODATA");

        const PlanDecision again =
            cyber::plan::route(request("harden the sys subsystem", {"sys"}), fixture);
        check(d.sha256 == again.sha256, "fixture routing is deterministic");

        std::error_code ec;
        fs::remove_all(root, ec);
    }

    // 9. Unification: every valid macro child is wired and the section is
    //    non-empty; a child without an integration path is rejected.
    {
        const PlanDecision d = cyber::plan::route(
            request("build a new subsystem from scratch", {"src/hologram"}), cfg);
        check(!d.children.empty(), "macro plan has children for unification");
        bool all_wired = true;
        for (const auto& child : d.children) {
            if (child.integration_paths.empty()) all_wired = false;
        }
        check(all_wired, "every macro child declares integration paths");
        check(!d.unification.links.empty(), "valid macro plan has unification links");
        check(!d.unification.summary.empty(), "valid macro plan has a unification summary");
        check(!d.unification.harness_modules.empty(),
              "valid macro plan names harness modules");
    }
    {
        RouterConfig orphan = cfg;
        orphan.omit_integration_for_cutwire = true;
        const PlanDecision d = cyber::plan::route(
            request("build a new subsystem from scratch", {"src/hologram"}), orphan);
        check(has_nodata(d, "NODATA:orphan-subsystem:"),
              "a child with no integration path is rejected");
        check(d.children.empty(), "the orphan child is not emitted");
    }

    // 10. Evidence-backed Macro planning: a workspace DB with three repos, a
    //     project-memory transcript and a source tree produce >= 4 subsystems.
    {
        EvidenceFixture fixture = make_evidence_fixture();
        RouterConfig evidence;
        evidence.repo_root = test_support::harness_root();
        evidence.workspace_db = fixture.workspace_db.string();
        evidence.project_memory_path = fixture.transcript.string();
        evidence.source_roots = {fixture.source_tree.string()};

        const PlanRequest req =
            request("plan the whole architecture of this subsystem", {"src/hologram"});
        const PlanDecision d = cyber::plan::route(req, evidence);
        check(d.level == PlanLevel::Macro, "evidence request routes to Macro");
        std::size_t backed = 0;
        for (const auto& child : d.children) {
            if (child.derived_from.find("workspace-db:") != std::string::npos ||
                child.derived_from.find("accounting:") != std::string::npos ||
                child.derived_from.find("project-memory:") != std::string::npos) {
                ++backed;
            }
            if (child.derived_from.empty() || child.acceptance.empty() ||
                child.proof_bar.empty() || child.integration_paths.empty()) {
                backed = 0;
                break;
            }
        }
        check(backed >= 4, "evidence yields >= 4 grounded subsystem children");

        RouterConfig truncated = evidence;
        truncated.max_repos = 1;
        const PlanDecision t = cyber::plan::route(req, truncated);
        check(has_nodata(t, "NODATA:workspace-db:truncated:repos@1"),
              "workspace truncation is reported");

        RouterConfig missing = cfg;
        missing.workspace_db = "/nonexistent/workspace.db";
        missing.project_memory_path = "/nonexistent/transcript";
        missing.session_bus_db = "/nonexistent/bus.db";
        missing.universal_memory_db = "/nonexistent/memory.db";
        const PlanDecision m = cyber::plan::route(
            request("build a new subsystem from scratch", {"src/hologram"}), missing);
        check(has_nodata(m, "NODATA:workspace-db:path-missing:"),
              "missing workspace DB is typed NODATA");
        check(has_nodata(m, "NODATA:project-memory:path-missing:"),
              "missing project memory is typed NODATA");
        check(has_nodata(m, "NODATA:session-bus:path-missing:"),
              "missing session bus is typed NODATA");
        check(has_nodata(m, "NODATA:universal-memory:path-missing:"),
              "missing universal memory is typed NODATA");
        check(m.level == PlanLevel::Macro && !m.children.empty(),
              "a missing source does not zero the plan");

        const PlanDecision again = cyber::plan::route(req, evidence);
        check(d.sha256 == again.sha256, "evidence routing is deterministic");

        std::error_code ec;
        fs::remove_all(fixture.root, ec);
    }

    // 11. Self-replanning: a missing capability is upgraded first, then the
    //     replan is deeper. A prerequisite without acceptance is typed.
    {
        RouterConfig base = cfg;
        base.probe_filesystem = false; // no evidence noise for this comparison
        base.available_capabilities = {"cyberui", "conductor", "memory-store", "verifier",
                                       "provider", "workspace-index", "rights-gate",
                                       "math-kernel"};
        const PlanRequest req =
            request("build a new research workflow subsystem", {"src/research"});

        const PlanDecision before = cyber::plan::route(req, base);
        check(before.replan_after, "missing capability sets replan_after");
        check(!before.prerequisite_upgrades.empty() &&
                  before.prerequisite_upgrades.front().capability == "research-workflow",
              "missing capability emits a prerequisite upgrade");
        check(!before.prerequisite_upgrades.front().acceptance.empty(),
              "prerequisite carries acceptance criteria");

        RouterConfig upgraded = base;
        upgraded.available_capabilities.push_back("research-workflow");
        const PlanDecision after = cyber::plan::route(req, upgraded);
        check(after.prerequisite_upgrades.empty() && !after.replan_after,
              "present capability needs no prerequisite");
        check(after.children.size() > before.children.size(),
              "replan with the capability present is deeper");
        check(before.sha256 != after.sha256, "gated and replanned digests differ");

        RouterConfig cut = base;
        cut.omit_prerequisite_acceptance_for_cutwire = true;
        const PlanDecision typed = cyber::plan::route(req, cut);
        check(has_nodata(typed, "NODATA:prerequisite-missing-acceptance:research-workflow"),
              "a prerequisite without acceptance is typed NODATA");

        const PlanDecision repeat = cyber::plan::route(req, base);
        check(before.sha256 == repeat.sha256, "prerequisite routing is deterministic");
    }

    // 12. Determinism: same input, and path order independence.
    {
        const PlanRequest a =
            request("upgrade the GUI", {"gui/cyberui", "gui/avalonia"}, {"17-gui-cockpit"});
        PlanRequest b = a;
        std::reverse(b.target_paths.begin(), b.target_paths.end());
        const PlanDecision da = cyber::plan::route(a, cfg);
        const PlanDecision db = cyber::plan::route(a, cfg);
        const PlanDecision dc = cyber::plan::route(b, cfg);
        check(da.sha256 == db.sha256, "same request yields the same sha256");
        check(da.sha256 == dc.sha256, "path order does not change the sha256");
        check(da.sha256 == cyber::plan::canonical_sha(da),
              "the recorded sha equals the canonical digest");
        check(da.sha256.size() == 64, "sha256 is 64 hex characters");
        const std::string markdown = cyber::plan::to_markdown(da);
        check(markdown.find("Plan decision") != std::string::npos,
              "to_markdown renders the decision");
        check(markdown.find(da.sha256) != std::string::npos,
              "to_markdown records the digest");
    }

    // 13. PlanRouter: work items map to their owning plan; unknown plans and
    //     duplicate plan ids are refused, never defaulted.
    {
        using cyber::plan::PlanDecl;
        using cyber::plan::PlanRouter;
        using cyber::plan::RoutedWork;
        using cyber::plan::WorkItemRef;

        const std::vector<PlanDecl> plans = {{"plan-2", "L4"}, {"plan-1", "L2"}};
        const PlanRouter router(plans);
        check(router.ok(), "unique plan set is usable");
        check(router.plans().size() == 2 && router.plans()[0].id == "plan-1",
              "plan set is normalized by id");

        const std::vector<WorkItemRef> items = {{"wi-a", "plan-1"},
                                                {"wi-b", "plan-2"}};
        const PlanRouter::Report report = router.route_all(items);
        check(report.routed.size() == 2 && report.refused.empty(),
              "every work item routes to its owning plan");
        check(report.routed[0].work_id == "wi-a" &&
                  report.routed[0].owning_plan == "plan-1" &&
                  report.routed[0].master_plane == "L2",
              "work item inherits its owning plan's plane");
        check(report.routed[1].owning_plan == "plan-2" &&
                  report.routed[1].master_plane == "L4",
              "second work item routes to the second plan");

        RoutedWork out;
        std::string err;
        check(!router.route({"wi-x", "plan-404"}, &out, &err),
              "work item for a non-existent plan is refused");
        check(err == "NODATA:no-owning-plan:wi-x:plan-404",
              "unknown plan reason is typed");
        check(out.owning_plan.empty(), "refused item is never routed to a default");

        const PlanRouter duplicate({{"plan-1", "L2"}, {"plan-1", "L5"}});
        check(!duplicate.ok(), "duplicate plan ids make the set unusable");
        check(duplicate.error() == "NODATA:duplicate-plan:plan-1",
              "duplicate plan reason is typed");
        const PlanRouter::Report dup = duplicate.route_all(items);
        check(dup.routed.empty() && dup.refused.size() == items.size(),
              "nothing routes against a duplicate plan set");

        const PlanRouter no_plane({{"plan-1", ""}});
        check(!no_plane.ok() &&
                  no_plane.error() == "NODATA:plan-without-plane:plan-1",
              "a plan without a master plane is refused");
    }

    // 14. PlanGaps: deterministic extraction; an unknown kind is typed
    //     NODATA; every gap is accounted for.
    {
        using cyber::gaps::ExtractedGap;
        using cyber::gaps::PlanGaps;

        const std::vector<ExtractedGap> input = {
            {"g-b", "02", "TARGET"},
            {"g-a", "01", "PARTIAL"},
            {"g-c", "01", "BOGUS"},
            {"g-d", "02", "TARGET"},
        };
        const std::vector<std::string> kinds = {"TARGET", "PARTIAL", "IMPLEMENTED"};
        const PlanGaps first = cyber::gaps::extract_gaps(input, kinds);
        check(first.total == input.size(), "no gap is dropped");
        std::size_t sum = 0;
        for (const auto& [kind, count] : first.by_kind) sum += count;
        check(sum == first.total, "total equals the sum of per-kind counts");
        check(first.nodata == 1, "one unknown kind is typed NODATA");
        bool typed = false;
        for (const ExtractedGap& gap : first.gaps) {
            if (gap.kind == "NODATA:unknown-gap-kind:BOGUS") typed = true;
        }
        check(typed, "unknown kind becomes NODATA:unknown-gap-kind:<kind>");
        check(first.gaps[0].id == "g-a" && first.gaps[1].id == "g-c",
              "gaps are ordered by plan then id");

        const std::vector<ExtractedGap> reversed(input.rbegin(), input.rend());
        const PlanGaps second = cyber::gaps::extract_gaps(reversed, kinds);
        bool identical = first.gaps.size() == second.gaps.size();
        for (std::size_t i = 0; identical && i < first.gaps.size(); ++i) {
            identical = first.gaps[i].id == second.gaps[i].id &&
                        first.gaps[i].plan == second.gaps[i].plan &&
                        first.gaps[i].kind == second.gaps[i].kind;
        }
        check(identical, "same gaps in any input order yield identical output");
    }

    if (failures != 0) {
        std::printf("\n%d failure(s)\n", failures);
        return 1;
    }
    std::printf("\nall plan-router checks passed\n");
    return 0;
}
