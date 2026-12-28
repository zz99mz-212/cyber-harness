/*
 * CW_30_10: the architecture ledger is never a dead end.
 *
 * Fixture: tests/fixtures/arch_ledger_proposed_plan.sqlite - one
 * architecture_plan row in status='proposed' with a harness-scoped target.
 *
 * The shipped bridge runs inside MetaOrchestrator::run_once when context
 * sources are configured: a proposed row is structurally validated against the
 * live MAG, promoted into the WorldState (which GoalStore persists) and every
 * lifecycle step is written to plan_transitions. This probe observes the
 * production call path, not a re-implementation:
 *
 *   - the row ends status='dispatched' with goal_id='g:arch:<plan_id>';
 *   - plan_transitions holds proposed->promoted and promoted->dispatched,
 *     written by actor_plane L2_BRIDGE with a reason;
 *   - the goal is in the WorldState and durable across GoalStore save/load;
 *   - the orchestrator's ledger line reports the bridge counts.
 *
 * Non-vacuity controls on the same fixture:
 *   - without a MAG the row stays proposed and no transition is written;
 *   - an out-of-scope target is refused as baseline_refused, not promoted.
 */

#include "cyber/macro_graph.hpp"
#include "cyber/meta_orchestrator.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "harness_root.hpp"

#include <cstdio>
#include <filesystem>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::sqlite::Api;
using namespace cyber::meta;

namespace {

int g_checks = 0;
int g_failed = 0;

void check(bool cond, const std::string& msg) {
    ++g_checks;
    if (!cond) {
        ++g_failed;
        std::fprintf(stderr, "[FAIL] %s\n", msg.c_str());
    }
}

struct Db {
    sqlite3* h = nullptr;
    ~Db() {
        if (h != nullptr) Api::get().close_v2(h);
    }
    Db() = default;
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
};

bool open_db(Db& db, const std::string& path, int flags) {
    return Api::get().open_v2(path.c_str(), &db.h, flags, nullptr) == SQLITE_OK &&
           db.h != nullptr;
}

long long query_int(sqlite3* db, const std::string& sql) {
    const auto& api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        return -1;
    }
    long long out = -1;
    if (api.step(raw) == SQLITE_ROW) out = api.column_int64(raw, 0);
    api.finalize(raw);
    return out;
}

std::string query_text(sqlite3* db, const std::string& sql) {
    const auto& api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        return {};
    }
    std::string out;
    if (api.step(raw) == SQLITE_ROW) {
        const unsigned char* t = api.column_text(raw, 0);
        if (t != nullptr) {
            out.assign(reinterpret_cast<const char*>(t),
                       static_cast<std::size_t>(api.column_bytes(raw, 0)));
        }
    }
    api.finalize(raw);
    return out;
}

bool exec(sqlite3* db, const std::string& sql) {
    return Api::get().exec(db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
}

constexpr const char* kPlanId = "plan-fixture-1";
constexpr const char* kGoalId = "g:arch:plan-fixture-1";

/* One Requirement anchor: enough for the bridge's structural validation. */
cyber::arch::MacroArchGraph mag_fixture() {
    using namespace cyber::arch;
    MacroArchGraph g;
    Node n;
    n.id = "req:bridge-anchor";
    n.name = "bridge anchor";
    n.kind = NodeKind::Requirement;
    n.evidence = EvidenceState::Reachable;
    n.master_plane = "L2";
    n.owning_plan = "Plan 30";
    std::string err;
    g.add_node(std::move(n), &err);
    return g;
}

fs::path sandbox(const std::string& tag, const std::string& fixture) {
    const fs::path root =
        fs::path("/tmp/opencode") / ("p30cwc_archbridge_" + tag + "_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / ".cyber", ec);
    if (ec) return {};
    fs::copy_file(fixture, root / ".cyber" / "architecture_ledger.db",
                  fs::copy_options::overwrite_existing, ec);
    if (ec) return {};
    return root;
}

MetaCycleOutcome noop_runner(const WorkItem&) { return MetaCycleOutcome{}; }

const Goal* find_goal(const WorldState& state, const std::string& id) {
    for (const Goal& g : state.goals) {
        if (g.id == id) return &g;
    }
    return nullptr;
}

/* The shipped path: proposed row -> validated -> GoalStore goal -> dispatched. */
void expect_promoted(const std::string& fixture) {
    const fs::path root = sandbox("promote", fixture);
    check(!root.empty(), "promote sandbox is prepared from the fixture");
    if (root.empty()) return;

    WorldState state;
    auto mag = mag_fixture();
    MetaOrchestrator orchestrator;
    ContextSourceConfig cfg;
    cfg.project_memory_dir = (root / ".cyber").string();
    orchestrator.set_context_sources(cfg);
    (void)orchestrator.run_once(state, noop_runner, {}, &mag, 800);

    Db db;
    const std::string ledger = (root / ".cyber" / "architecture_ledger.db").string();
    check(open_db(db, ledger, SQLITE_OPEN_READWRITE), "architecture ledger opens after the run");
    if (db.h != nullptr) {
        check(query_text(db.h,
                         std::string("SELECT status FROM architecture_plan WHERE plan_id='") +
                             kPlanId + "'") == "dispatched",
              "the proposed row ends dispatched (the ledger is not a dead end)");
        check(query_text(db.h,
                         std::string("SELECT goal_id FROM architecture_plan WHERE plan_id='") +
                             kPlanId + "'") == kGoalId,
              "the row records the GoalStore goal id it was promoted as");
        check(query_int(db.h,
                        std::string("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='") +
                            kPlanId + "' AND from_status='proposed' AND to_status='promoted'") ==
                  1,
              "the proposed->promoted transition is persisted exactly once");
        check(query_int(db.h,
                        std::string("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='") +
                            kPlanId + "' AND from_status='promoted' AND to_status='dispatched'") ==
                  1,
              "the promoted->dispatched transition is persisted exactly once");
        check(query_int(db.h,
                        std::string("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='") +
                            kPlanId + "' AND actor_plane='L2_BRIDGE' AND reason<>''") >= 2,
              "every transition is attributed to L2_BRIDGE with a reason");
        check(query_int(db.h,
                        std::string("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='") +
                            kPlanId + "' AND to_status='baseline_refused'") == 0,
              "the harness-scoped plan is not refused");
    }

    const Goal* goal = find_goal(state, kGoalId);
    check(goal != nullptr, "the bridge promotes a goal into the WorldState");
    if (goal != nullptr) {
        check(goal->source == "architecture_ledger:plan-fixture-1",
              "the promoted goal records its ledger source");
        check(goal->target_file == "src/control/meta_orchestrator.cpp",
              "the promoted goal carries the plan target file");
    }
    bool queued = false;
    for (const WorkItem& w : state.queue) {
        if (w.goal_id == kGoalId) queued = true;
    }
    check(queued, "the promoted work is queued");

    bool bridge_line = false;
    for (const std::string& line : orchestrator.ledger()) {
        if (line.find("\"architecture_bridge\"") != std::string::npos &&
            line.find("promoted=1") != std::string::npos &&
            line.find("dispatched=1") != std::string::npos) {
            bridge_line = true;
        }
    }
    check(bridge_line, "the orchestrator ledger reports the bridge promotion counts");

    /* Durable GoalStore: the promotion is not just an in-memory WorldState. */
    GoalStore store((root / ".cyber" / "goals.db").string());
    std::string err;
    check(store.open(&err), "GoalStore opens: " + err);
    check(store.save(state, &err), "GoalStore persists the promoted goal: " + err);
    WorldState reloaded;
    check(store.load(reloaded, &err), "GoalStore reloads: " + err);
    const Goal* persisted = find_goal(reloaded, kGoalId);
    check(persisted != nullptr, "the promoted goal is durable in the GoalStore");
    if (persisted != nullptr) {
        check(persisted->source == "architecture_ledger:plan-fixture-1",
              "the durable goal keeps its ledger source");
        check(persisted->target_file == "src/control/meta_orchestrator.cpp",
              "the durable goal keeps the plan target file");
    }
    bool requeued = false;
    for (const WorkItem& w : reloaded.queue) {
        if (w.goal_id == kGoalId) requeued = true;
    }
    check(requeued, "GoalStore load reconstructs the queue for the promoted goal");

    /* Re-promotion is idempotent: draining the same now-dispatched row again
     * adds no ledger row, no duplicate transition, no second goal and no
     * second queued work item. */
    (void)orchestrator.run_once(state, noop_runner, {}, &mag, 800);
    {
        Db again;
        check(open_db(again, ledger, SQLITE_OPEN_READWRITE),
              "architecture ledger reopens after the second drain");
        if (again.h != nullptr) {
            check(query_int(again.h,
                            std::string(
                                "SELECT COUNT(*) FROM architecture_plan WHERE plan_id='") +
                                kPlanId + "'") == 1,
                  "re-promotion creates no duplicate architecture_plan row");
            check(query_int(again.h,
                            std::string("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='") +
                                kPlanId +
                                "' AND from_status='proposed' AND to_status='promoted'") == 1,
                  "re-promotion writes no duplicate proposed->promoted transition");
            check(query_int(again.h,
                            std::string("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='") +
                                kPlanId +
                                "' AND from_status='promoted' AND to_status='dispatched'") == 1,
                  "re-promotion writes no duplicate promoted->dispatched transition");
        }
    }
    int goal_copies = 0;
    for (const Goal& g : state.goals) {
        if (g.id == kGoalId) ++goal_copies;
    }
    check(goal_copies == 1, "re-promotion keeps exactly one goal for the plan");
    int queued_copies = 0;
    for (const WorkItem& w : state.queue) {
        if (w.goal_id == kGoalId) ++queued_copies;
    }
    check(queued_copies == 1, "re-promotion keeps exactly one queued work item for the plan");
}

/* Control 1: no structural judge -> the row stays proposed, nothing moves. */
void expect_no_mag_control(const std::string& fixture) {
    const fs::path root = sandbox("nomag", fixture);
    check(!root.empty(), "no-MAG sandbox is prepared from the fixture");
    if (root.empty()) return;

    WorldState state;
    MetaOrchestrator orchestrator;
    ContextSourceConfig cfg;
    cfg.project_memory_dir = (root / ".cyber").string();
    orchestrator.set_context_sources(cfg);
    (void)orchestrator.run_once(state, noop_runner, {}, nullptr, 800);

    Db db;
    const std::string ledger = (root / ".cyber" / "architecture_ledger.db").string();
    check(open_db(db, ledger, SQLITE_OPEN_READWRITE), "no-MAG ledger opens");
    if (db.h != nullptr) {
        check(query_text(db.h,
                         std::string("SELECT status FROM architecture_plan WHERE plan_id='") +
                             kPlanId + "'") == "proposed",
              "without a MAG the row stays proposed (no reviewer is not a refusal)");
        check(query_int(db.h, "SELECT COUNT(*) FROM plan_transitions") == 0,
              "without a MAG no lifecycle transition is written");
    }
    check(state.goals.empty(), "without a MAG no goal is promoted");
}

/* Control 2: an out-of-scope target is refused, never promoted. */
void expect_out_of_scope_control(const std::string& fixture) {
    const fs::path root = sandbox("outofscope", fixture);
    check(!root.empty(), "out-of-scope sandbox is prepared from the fixture");
    if (root.empty()) return;
    {
        Db db;
        const std::string ledger = (root / ".cyber" / "architecture_ledger.db").string();
        check(open_db(db, ledger, SQLITE_OPEN_READWRITE), "out-of-scope ledger opens");
        if (db.h == nullptr) return;
        check(exec(db.h,
                   std::string("UPDATE architecture_plan SET target_file='/etc/passwd'"
                               " WHERE plan_id='") + kPlanId + "'"),
              "the fixture target is moved outside the harness");
    }

    WorldState state;
    auto mag = mag_fixture();
    MetaOrchestrator orchestrator;
    ContextSourceConfig cfg;
    cfg.project_memory_dir = (root / ".cyber").string();
    orchestrator.set_context_sources(cfg);
    (void)orchestrator.run_once(state, noop_runner, {}, &mag, 800);

    Db db;
    const std::string ledger = (root / ".cyber" / "architecture_ledger.db").string();
    check(open_db(db, ledger, SQLITE_OPEN_READWRITE), "out-of-scope ledger reopens after the run");
    if (db.h != nullptr) {
        check(query_text(db.h,
                         std::string("SELECT status FROM architecture_plan WHERE plan_id='") +
                             kPlanId + "'") == "baseline_refused",
              "an out-of-scope target is refused, not promoted");
        check(query_int(db.h,
                        std::string("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='") +
                            kPlanId + "' AND from_status='proposed' AND to_status='baseline_refused'") ==
                  1,
              "the refusal is a persisted lifecycle transition");
        check(query_int(db.h,
                        std::string("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='") +
                            kPlanId + "' AND to_status='promoted'") == 0,
              "the refused row was never promoted");
    }
    check(find_goal(state, kGoalId) == nullptr,
          "the refused row creates no GoalStore goal");
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    std::string fixture;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else if (arg == "--fixture" && i + 1 < argc) {
            fixture = argv[++i];
        }
    }
    /* `make test` runs every test binary with no arguments: an empty case name
     * selects the only case. An explicitly unknown case is still a RED. */
    if (case_name.empty()) case_name = "promote_and_transition";
    if (case_name != "promote_and_transition") {
        std::fprintf(stderr,
                     "RED:ledger:architecture-plan-never-promoted: unknown case '%s'\n",
                     case_name.c_str());
        return 2;
    }
    if (fixture.empty()) {
        fixture = test_support::harness_root() +
                  "/tests/fixtures/arch_ledger_proposed_plan.sqlite";
    }
    std::error_code ec;
    check(fs::is_regular_file(fixture, ec) && !ec, "fixture exists: " + fixture);
    if (!(fs::is_regular_file(fixture, ec) && !ec)) {
        std::fprintf(stderr,
                     "RED:ledger:architecture-plan-never-promoted: fixture missing: %s\n",
                     fixture.c_str());
        return 1;
    }

    expect_promoted(fixture);
    expect_no_mag_control(fixture);
    expect_out_of_scope_control(fixture);

    if (g_failed != 0) {
        std::fprintf(stderr,
                     "RED:ledger:architecture-plan-never-promoted: %d/%d checks failed\n",
                     g_failed, g_checks);
        return 1;
    }
    std::printf("PASS promote_and_transition (%s, %d checks)\n", fixture.c_str(), g_checks);
    return 0;
}
