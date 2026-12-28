// tests/test_multi_project_portfolio.cpp - Plan 30 W10 portfolio (CW_30_36).
//
// Four independent proofs over the durable .cyber/portfolio.db store:
//   1. two projects (proj_a with a 1h SLA, proj_b background) are registered
//      with a V1-first depends_on_id edge; the edge gates EDF selection, and
//      after an rc=42 restart (a fresh ProjectRegistry reloads the same rows)
//      cycles_used and sla_deadline_ns are byte-identical (no reset) and the
//      dependency edge is preserved;
//   2. when proj_a's slack drops below threshold it preempts proj_b at a DAG
//      node boundary, proj_a then makes 0 writes inside proj_b's root (or
//      ledger) - CW_M_PROJECT_STATE_BLEED == 0 - and the PREEMPTED state
//      survives the restart;
//   3. burn-rate checkpoints: a >30% elapsed / <10% milestones record carries
//      burn_alert=1 in portfolio_burn_checkpoints (§7.1.4), and the newest row
//      is the transition state the daemon reloads after an rc=42 restart, so
//      repeated ticks never duplicate an alert;
//   4. negative controls: deleting the persisted row makes the reload check
//      fail, and the bleed detector trips on an injected cross-root write.
//
// Every fixture lives under /tmp/opencode/p30cwg_portfolio_<pid> and is
// removed on destruction; nothing is written into the source tree.

#include "cyber/project_context.hpp"

#include "cyber/json_lite.hpp"
#include "harness_root.hpp"

#include <sqlite3.h>
#include <unistd.h>

#include <climits>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
using cyber::project::BurnCheckpoint;
using cyber::project::ProjectContext;
using cyber::project::ProjectRegistry;

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

std::string read_all(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

// True when any file in a snapshot holds `needle`.  Used to scan a whole
// project tree for another project's writes.
bool any_file_contains(const std::map<std::string, std::string>& files,
                       const std::string& needle) {
    for (const auto& entry : files) {
        if (contains(entry.second, needle)) return true;
    }
    return false;
}

uint64_t count_lines(const fs::path& p) {
    std::ifstream in(p);
    uint64_t lines = 0;
    std::string line;
    while (std::getline(in, line)) ++lines;
    return lines;
}

// path -> exact bytes for every regular file below `dir`.
std::map<std::string, std::string> snapshot_files(const fs::path& dir) {
    std::map<std::string, std::string> out;
    std::error_code ec;
    if (!fs::exists(dir, ec)) return out;
    for (const auto& entry : fs::recursive_directory_iterator(dir, ec)) {
        if (ec) break;
        if (entry.is_regular_file(ec)) out[entry.path().string()] = read_all(entry.path());
    }
    return out;
}

// Paths added, removed or changed between two snapshots.  This is the
// CW_M_PROJECT_STATE_BLEED witness: empty means "no cross-project mutation".
std::vector<std::string> snapshot_diff(const std::map<std::string, std::string>& before,
                                      const std::map<std::string, std::string>& after) {
    std::vector<std::string> changed;
    for (const auto& entry : after) {
        const auto it = before.find(entry.first);
        if (it == before.end() || it->second != entry.second) changed.push_back(entry.first);
    }
    for (const auto& entry : before) {
        if (after.find(entry.first) == after.end()) changed.push_back(entry.first);
    }
    return changed;
}

// Direct SQLite access for the tests that must tamper with (or inspect) the
// durable rows themselves.  Only ever used once the ProjectRegistry view of
// the same file has been destroyed.
struct SqliteHandle {
    sqlite3* db = nullptr;

    SqliteHandle() = default;
    ~SqliteHandle() {
        if (db != nullptr) sqlite3_close(db);
    }
    SqliteHandle(const SqliteHandle&) = delete;
    SqliteHandle& operator=(const SqliteHandle&) = delete;

    bool open(const fs::path& path) {
        const std::string p = path.string();
        if (sqlite3_open_v2(p.c_str(), &db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
            if (db != nullptr) {
                sqlite3_close(db);
                db = nullptr;
            }
            return false;
        }
        sqlite3_busy_timeout(db, 5000);
        return true;
    }

    bool exec(const std::string& sql) {
        if (db == nullptr) return false;
        char* msg = nullptr;
        const int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &msg);
        sqlite3_free(msg);
        return rc == SQLITE_OK;
    }

    bool scalar_i64(const std::string& sql, int64_t* out) {
        if (db == nullptr || out == nullptr) return false;
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return false;
        bool ok = false;
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            *out = sqlite3_column_int64(stmt, 0);
            ok = true;
        }
        sqlite3_finalize(stmt);
        return ok;
    }

    bool scalar_f64(const std::string& sql, double* out) {
        if (db == nullptr || out == nullptr) return false;
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return false;
        bool ok = false;
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            *out = sqlite3_column_double(stmt, 0);
            ok = true;
        }
        sqlite3_finalize(stmt);
        return ok;
    }

    bool scalar_text(const std::string& sql, std::string* out) {
        if (db == nullptr || out == nullptr) return false;
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return false;
        bool ok = false;
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char* text = sqlite3_column_text(stmt, 0);
            *out = text == nullptr ? std::string()
                                   : std::string(reinterpret_cast<const char*>(text));
            ok = true;
        }
        sqlite3_finalize(stmt);
        return ok;
    }
};

struct Fixture {
    fs::path base;

    Fixture() {
        base = fs::path("/tmp/opencode") /
               ("p30cwg_portfolio_" + std::to_string(::getpid()));
        std::error_code ec;
        fs::remove_all(base, ec);
        fs::create_directories(base / "ledger", ec);
        fs::create_directories(base / "root_a", ec);
        fs::create_directories(base / "root_b", ec);
    }
    ~Fixture() {
        std::error_code ec;
        fs::remove_all(base, ec);
    }

    ProjectContext make(const std::string& id, const std::string& root) const {
        ProjectContext ctx;
        ctx.id         = id;
        ctx.root       = (base / root).string();
        ctx.ledger_dir = (base / "ledger").string();
        ctx.rights     = "owned";
        return ctx;
    }

    fs::path portfolio() const { return base / "portfolio.db"; }
    fs::path root(const std::string& name) const { return base / name; }
    fs::path ledger_of(const std::string& id) const {
        return base / "ledger" / id / "meta_ledger.jsonl";
    }
};

constexpr uint64_t kSecond = 1000000000ull;

// CW_30_36 fixture: tests/fixtures/two_project_isolation_rc42.json is the SSOT
// for the two project ids/roots, their SLA windows, the rc=42 restart code and
// the durable counters the restart must reload unchanged.
struct ProjectSpec {
    std::string id;
    std::string root;
    uint64_t    started_ns = 0;
    uint64_t    sla_duration_s = 0;
    uint64_t    expected_cycles = 0;
    std::string state_after;
};

struct IsolationFixture {
    uint64_t    restart_rc = 0;
    std::string v1_id;
    std::string child_id;
    ProjectSpec v1;
    ProjectSpec child;
};

bool read_u64(const cyber::json::Value& v, const char* key, uint64_t* out) {
    std::size_t tmp = 0;
    if (!cyber::json::read_size(v, key, &tmp)) return false;
    *out = static_cast<uint64_t>(tmp);
    return true;
}

bool load_isolation_fixture(IsolationFixture* out) {
    if (out == nullptr) return false;
    const fs::path path = fs::path(test_support::harness_root()) /
                          "tests/fixtures/two_project_isolation_rc42.json";
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    const cyber::json::ParseResult parsed = cyber::json::parse(ss.str());
    if (!parsed.ok) return false;
    const cyber::json::Value& root = parsed.value;
    std::string schema;
    if (!cyber::json::read_string(root, "schema", &schema) ||
        schema != "cyber.portfolio.isolation.v1") {
        return false;
    }
    if (!read_u64(root, "restart_rc", &out->restart_rc)) return false;
    const cyber::json::Value* dep = root.find("dependency");
    if (dep == nullptr || dep->kind != cyber::json::Value::Kind::Object ||
        !cyber::json::read_string(*dep, "v1", &out->v1_id) ||
        !cyber::json::read_string(*dep, "child", &out->child_id)) {
        return false;
    }
    const cyber::json::Value* projects = root.find("projects");
    if (projects == nullptr || projects->kind != cyber::json::Value::Kind::Array ||
        projects->items.size() != 2) {
        return false;
    }
    const auto read_project = [](const cyber::json::Value& v, ProjectSpec* p) {
        return cyber::json::read_string(v, "id", &p->id) &&
               cyber::json::read_string(v, "root", &p->root) &&
               read_u64(v, "started_ns", &p->started_ns) &&
               read_u64(v, "sla_duration_s", &p->sla_duration_s) &&
               read_u64(v, "expected_cycles", &p->expected_cycles) &&
               cyber::json::read_string(v, "state_after", &p->state_after);
    };
    if (!read_project(projects->items[0], &out->v1) ||
        !read_project(projects->items[1], &out->child)) {
        return false;
    }
    return out->v1.id == out->v1_id && out->child.id == out->child_id;
}

// 1. V1-first dependency ordering + durability across rc=42 + zero bleed.
void zero_bleed_and_persisted_sla(Fixture& fx) {
    IsolationFixture spec;
    check(load_isolation_fixture(&spec),
          "CW_30_36 fixture loads: tests/fixtures/two_project_isolation_rc42.json");
    check(spec.restart_rc == 42, "fixture declares the rc=42 restart contract");

    const uint64_t a_started = spec.v1.started_ns;
    const uint64_t b_started = spec.child.started_ns;
    uint64_t a_cycles = 0, b_cycles = 0, a_deadline = 0, b_deadline = 0;

    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "attach portfolio: " + err);
        ProjectContext a_ctx = fx.make(spec.v1.id, spec.v1.root);
        a_ctx.priority_rank = 3; // must survive the restart
        check(reg.open(a_ctx, &err), "open " + spec.v1.id + ": " + err);
        ProjectContext b_ctx = fx.make(spec.child.id, spec.child.root);
        b_ctx.depends_on_id = spec.v1.id; // V1-first: the child waits for its V1
        b_ctx.priority_rank = 7;          // must survive the restart
        check(reg.open(b_ctx, &err), "open " + spec.child.id + ": " + err);

        check(reg.set_sla(spec.v1.id, a_started, spec.v1.sla_duration_s, &err),
              "set " + spec.v1.id + " SLA: " + err);
        check(reg.set_sla(spec.child.id, b_started, spec.child.sla_duration_s, &err),
              "set " + spec.child.id + " SLA: " + err);

        // The dependency edge gates EDF selection: the child is not admissible
        // while its V1 is still ACTIVE.
        check(reg.select_next_edf_evi(&err) == spec.v1.id,
              "EDF picks the V1 while the child depends on it");

        check(reg.record_cycle(spec.v1.id, R"({"op":"a1"})", &err), "cycle a1: " + err);
        check(reg.record_cycle(spec.v1.id, R"({"op":"a2"})", &err), "cycle a2: " + err);

        // Isolation: more V1 work may not touch the child's ledger, root or
        // in-memory counter.
        const auto b_ledger_before = snapshot_files(fx.base / "ledger" / spec.child.id);
        const auto b_root_before = snapshot_files(fx.root(spec.child.root));
        const uint64_t b_cycles_before = reg.get(spec.child.id)->cycles_used;

        check(reg.record_cycle(spec.v1.id, R"({"op":"a3"})", &err), "cycle a3: " + err);

        check(reg.get(spec.child.id)->cycles_used == b_cycles_before,
              spec.child.id + " cycle counter unchanged by V1 work");
        check(snapshot_diff(b_ledger_before,
                            snapshot_files(fx.base / "ledger" / spec.child.id))
                  .empty(),
              "CW_M_PROJECT_STATE_BLEED: child ledger bytes unchanged by V1 work");
        check(snapshot_diff(b_root_before, snapshot_files(fx.root(spec.child.root))).empty(),
              "CW_M_PROJECT_STATE_BLEED: child root untouched by V1 work");

        // Explicit whole-tree scan (both trees, not just the snapshot diff):
        // the V1's write token appears in the V1 ledger and in neither the
        // child's root nor the child's ledger.
        const std::string v1_token = R"({"op":"a3"})";
        check(any_file_contains(snapshot_files(fx.ledger_of(spec.v1.id).parent_path()),
                                v1_token),
              "non-vacuity: the V1 write token is in the V1 ledger tree");
        check(!any_file_contains(snapshot_files(fx.root(spec.child.root)), v1_token),
              "CW_M_PROJECT_STATE_BLEED: V1 token absent from child root tree");
        check(!any_file_contains(snapshot_files(fx.base / "ledger" / spec.child.id),
                                 v1_token),
              "CW_M_PROJECT_STATE_BLEED: V1 token absent from child ledger tree");

        // Seal the V1, then the child becomes admissible and runs one cycle.
        check(reg.set_state(spec.v1.id, "COMPLETED", &err), "complete V1: " + err);
        check(reg.select_next_edf_evi(&err) == spec.child.id,
              "EDF releases the child once the V1 is COMPLETED");
        check(reg.record_cycle(spec.child.id, R"({"op":"b1"})", &err), "cycle b1: " + err);

        check(reg.checkpoint(&err), "checkpoint: " + err);

        a_cycles   = reg.get(spec.v1.id)->cycles_used;
        b_cycles   = reg.get(spec.child.id)->cycles_used;
        a_deadline = reg.get(spec.v1.id)->sla_deadline_ns;
        b_deadline = reg.get(spec.child.id)->sla_deadline_ns;
        check(a_cycles == spec.v1.expected_cycles,
              spec.v1.id + " expected cycle count: got=" + std::to_string(a_cycles));
        check(b_cycles == spec.child.expected_cycles,
              spec.child.id + " expected cycle count: got=" + std::to_string(b_cycles));
        check(a_deadline == a_started + spec.v1.sla_duration_s * kSecond,
              spec.v1.id + " SLA deadline derived once");
        check(b_deadline == b_started + spec.child.sla_duration_s * kSecond,
              spec.child.id + " SLA deadline derived once");

        // The durable bytes are exactly the in-memory values, read straight
        // back from portfolio.db (not through the reload path that the
        // restart check below exercises).
        SqliteHandle db;
        check(db.open(fx.portfolio()), "read raw persisted rows");
        int64_t raw_a_deadline = 0, raw_a_cycles = 0;
        int64_t raw_b_deadline = 0, raw_b_cycles = 0;
        check(db.scalar_i64("SELECT sla_deadline_ns FROM portfolio_projects"
                            " WHERE project_id='" + spec.v1.id + "';",
                            &raw_a_deadline) &&
                  static_cast<uint64_t>(raw_a_deadline) == a_deadline,
              spec.v1.id + " persisted sla_deadline_ns bytes match memory");
        check(db.scalar_i64("SELECT cycles_used FROM portfolio_projects"
                            " WHERE project_id='" + spec.v1.id + "';",
                            &raw_a_cycles) &&
                  static_cast<uint64_t>(raw_a_cycles) == a_cycles,
              spec.v1.id + " persisted cycles_used bytes match memory");
        check(db.scalar_i64("SELECT sla_deadline_ns FROM portfolio_projects"
                            " WHERE project_id='" + spec.child.id + "';",
                            &raw_b_deadline) &&
                  static_cast<uint64_t>(raw_b_deadline) == b_deadline,
              spec.child.id + " persisted sla_deadline_ns bytes match memory");
        check(db.scalar_i64("SELECT cycles_used FROM portfolio_projects"
                            " WHERE project_id='" + spec.child.id + "';",
                            &raw_b_cycles) &&
                  static_cast<uint64_t>(raw_b_cycles) == b_cycles,
              spec.child.id + " persisted cycles_used bytes match memory");
    }

    // rc=42 restart: the in-memory registry is gone; a brand-new one reloads
    // the durable rows from portfolio.db. rc=42 is the daemon restart contract
    // (HARNESS_RESTART_RC), never an in-memory reset.
    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "reattach portfolio: " + err);
        check(reg.open(fx.make(spec.v1.id, spec.v1.root), &err), "reopen V1: " + err);
        check(reg.open(fx.make(spec.child.id, spec.child.root), &err), "reopen child: " + err);

        check(reg.get(spec.v1.id)->cycles_used == a_cycles,
              spec.v1.id + " cycles_used identical after rc=42 (no reset)");
        check(reg.get(spec.child.id)->cycles_used == b_cycles,
              spec.child.id + " cycles_used identical after rc=42 (no reset)");
        check(reg.get(spec.v1.id)->sla_deadline_ns == a_deadline,
              spec.v1.id + " sla_deadline_ns identical after rc=42");
        check(reg.get(spec.child.id)->sla_deadline_ns == b_deadline,
              spec.child.id + " sla_deadline_ns identical after rc=42");
        check(reg.get(spec.v1.id)->sla_duration_s == spec.v1.sla_duration_s,
              spec.v1.id + " SLA duration survives rc=42");
        check(reg.get(spec.child.id)->depends_on_id == spec.v1.id,
              "V1-first dependency edge survives rc=42");
        check(reg.get(spec.v1.id)->depends_on_id.empty(),
              spec.v1.id + " has no dependency edge");
        check(reg.get(spec.v1.id)->state == spec.v1.state_after,
              spec.v1.id + " durable state survives rc=42");
        check(reg.get(spec.child.id)->state == spec.child.state_after,
              spec.child.id + " durable state survives rc=42");
        check(reg.get(spec.v1.id)->priority_rank == 3,
              spec.v1.id + " priority_rank survives rc=42");
        check(reg.get(spec.child.id)->priority_rank == 7,
              spec.child.id + " priority_rank survives rc=42");
        check(reg.select_next_edf_evi(&err) == spec.child.id,
              "restored DAG still releases the child");
        std::cout << "RC42_RESTART:rc=" << spec.restart_rc << ":reloaded=2:no-reset\n";
    }

    // Ledger ownership: a project's records mention only itself.
    const std::string a_ledger = read_all(fx.ledger_of(spec.v1.id));
    const std::string b_ledger = read_all(fx.ledger_of(spec.child.id));
    check(contains(a_ledger, "\"project\":\"" + spec.v1.id + "\""),
          "V1 ledger holds V1 records");
    check(!contains(a_ledger, spec.child.id), "V1 ledger never mentions the child");
    check(contains(b_ledger, "\"project\":\"" + spec.child.id + "\""),
          "child ledger holds child records");
    check(!contains(b_ledger, spec.v1.id), "child ledger never mentions the V1");

    // Non-vacuity: the persisted-row reload check must FAIL when the row is
    // gone. A copy of portfolio.db is used so the positive fixture stays intact.
    {
        const fs::path copy = fx.base / "portfolio_negative.db";
        std::error_code ec;
        fs::copy_file(fx.portfolio(), copy, fs::copy_options::overwrite_existing, ec);
        check(!ec, "negative control: copy portfolio.db: " + ec.message());
        {
            SqliteHandle db;
            check(db.open(copy), "negative control: open portfolio copy");
            check(db.exec("DELETE FROM portfolio_projects WHERE project_id='" +
                          spec.v1.id + "';"),
                  "negative control: delete the persisted V1 row");
        }
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(copy.string(), &err),
              "negative control: attach copy: " + err);
        check(reg.open(fx.make(spec.v1.id, spec.v1.root), &err),
              "negative control: reopen V1: " + err);
        check(reg.get(spec.v1.id)->sla_deadline_ns != a_deadline,
              "negative control: reload no longer matches the persisted deadline");
        check(reg.get(spec.v1.id)->cycles_used != a_cycles,
              "negative control: reload no longer matches the persisted cycles");
    }
}

// 2. EDF preemption of the background project by the SLA project, with the
//    cross-project-write cutwire asserted over proj_b's whole root and ledger.
void sla_preemption(Fixture& fx) {
    const uint64_t started = 5000000000000ull;
    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "attach portfolio: " + err);
        check(reg.open(fx.make("proj_a", "root_a"), &err), "open proj_a: " + err);
        check(reg.open(fx.make("proj_b", "root_b"), &err), "open proj_b: " + err);

        check(reg.set_sla("proj_a", started, 3600, &err), "proj_a 1h SLA: " + err);
        check(reg.set_sla("proj_b", started, 86400, &err),
              "proj_b background 24h SLA: " + err);
        check(reg.select_next_edf_evi(&err) == "proj_a",
              "EDF selects proj_a (earlier deadline)");

        // proj_b completes one DAG node before the boundary.
        check(reg.record_cycle("proj_b", R"({"op":"b_node0"})", &err), "proj_b node: " + err);

        // Negative control: ample slack preempts nobody.
        const auto none = reg.preempt_for_deadline(started, 1, &err);
        check(none.empty(), "no preemption while slack is ample");
        check(reg.get("proj_b")->state == "ACTIVE", "proj_b stays ACTIVE with ample slack");

        // Snapshot proj_b at the DAG node boundary.
        const auto b_root_before = snapshot_files(fx.root("root_b"));
        const auto b_ledger_before = snapshot_files(fx.base / "ledger" / "proj_b");
        const uint64_t b_cycles_before = reg.get("proj_b")->cycles_used;
        const uint64_t b_lines_before = count_lines(fx.ledger_of("proj_b"));

        // proj_a has 5s of slack, below the 10s threshold -> proj_b is preempted.
        const uint64_t now = reg.get("proj_a")->sla_deadline_ns - 5 * kSecond;
        const auto preempted = reg.preempt_for_deadline(now, 10 * kSecond, &err);
        check(preempted.size() == 1 && preempted.front() == "proj_b",
              "proj_a preempts proj_b exactly");
        check(reg.get("proj_a")->state == "ACTIVE", "proj_a keeps running");
        check(reg.get("proj_b")->state == "PREEMPTED",
              "proj_b is PREEMPTED at the node boundary");

        // proj_a runs afterwards; it must make 0 writes inside proj_b's root.
        check(reg.record_cycle("proj_a", R"({"op":"a_after_preempt1"})", &err),
              "proj_a cycle after preemption: " + err);
        check(reg.record_cycle("proj_a", R"({"op":"a_after_preempt2"})", &err),
              "proj_a cycle after preemption: " + err);

        check(snapshot_diff(b_root_before, snapshot_files(fx.root("root_b"))).empty(),
              "CW_M_PROJECT_STATE_BLEED: proj_a makes 0 writes inside proj_b root");
        check(snapshot_diff(b_ledger_before,
                            snapshot_files(fx.base / "ledger" / "proj_b"))
                  .empty(),
              "CW_M_PROJECT_STATE_BLEED: proj_b ledger frozen after preemption");
        // Whole-tree token scan: neither tree of proj_b holds proj_a's writes.
        check(!any_file_contains(snapshot_files(fx.root("root_b")), "a_after_preempt"),
              "CW_M_PROJECT_STATE_BLEED: proj_a token absent from proj_b root tree");
        check(!any_file_contains(snapshot_files(fx.base / "ledger" / "proj_b"),
                                 "a_after_preempt"),
              "CW_M_PROJECT_STATE_BLEED: proj_a token absent from proj_b ledger tree");
        check(any_file_contains(snapshot_files(fx.base / "ledger" / "proj_a"),
                                "a_after_preempt"),
              "non-vacuity: proj_a token is in proj_a ledger");
        check(reg.get("proj_b")->cycles_used == b_cycles_before,
              "proj_b cycle counter frozen after preemption");
        check(count_lines(fx.ledger_of("proj_b")) == b_lines_before,
              "no partial node write lands in proj_b's ledger");

        check(reg.checkpoint(&err), "checkpoint: " + err);
    }

    // The preemption decision is durable, not just in-memory.
    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "reattach portfolio: " + err);
        check(reg.open(fx.make("proj_a", "root_a"), &err), "reopen proj_a: " + err);
        check(reg.open(fx.make("proj_b", "root_b"), &err), "reopen proj_b: " + err);
        check(reg.get("proj_a")->state == "ACTIVE", "proj_a ACTIVE survives restart");
        check(reg.get("proj_b")->state == "PREEMPTED", "proj_b PREEMPTED survives restart");
    }
}

// 3. Burn-rate watchdog (Plan 30 §5.10), now a production ProjectRegistry
//    decision persisted to portfolio_burn_checkpoints (§7.1.4).
void burn_rate_alert(Fixture& fx) {
    const uint64_t started = 1000000000000ull;
    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "attach portfolio: " + err);
        ProjectContext ctx = fx.make("proj_a", "root_a");
        for (int i = 0; i < 20; ++i) ctx.goals.push_back("m" + std::to_string(i));
        check(reg.open(ctx, &err), "open proj_a: " + err);
        check(reg.set_sla("proj_a", started, 3600, &err), "proj_a 1h SLA: " + err);
        check(reg.seal_milestone("proj_a", &err), "seal 1/20: " + err);

        BurnCheckpoint cp;
        // 35% of the hour elapsed with 5% sealed -> ALERT.
        check(reg.evaluate_burn("proj_a", started + 1260 * kSecond, &cp, &err),
              "evaluate at 35%: " + err);
        check(cp.alert, "burn alert at 35% elapsed / 5% sealed");
        check(cp.elapsed_frac > 0.30 && cp.elapsed_frac < 0.40,
              "elapsed fraction is ~0.35");
        check(cp.milestones_done == 1 && cp.milestones_total == 20,
              "checkpoint carries 1/20 milestones");

        // 25% elapsed -> not behind yet.
        check(reg.evaluate_burn("proj_a", started + 900 * kSecond, &cp, &err),
              "evaluate at 25%: " + err);
        check(!cp.alert, "no burn alert at 25% elapsed");

        // 35% elapsed but 25% sealed -> on pace, no alert.
        for (int i = 0; i < 4; ++i) {
            check(reg.seal_milestone("proj_a", &err), "seal more: " + err);
        }
        check(reg.evaluate_burn("proj_a", started + 1260 * kSecond, &cp, &err),
              "evaluate on pace: " + err);
        check(!cp.alert, "no burn alert when on pace (35% elapsed / 25% sealed)");
        check(cp.milestones_done == 5, "5 milestones sealed");

        // Typed absences, never a silent pass.
        check(reg.open(fx.make("proj_b", "root_b"), &err), "open proj_b: " + err);
        check(!reg.evaluate_burn("proj_b", started, &cp, &err),
              "a project without an SLA cannot be judged");
        check(err == "NODATA:no-sla", "missing SLA is typed");
        check(!reg.evaluate_burn("ghost", started, &cp, &err),
              "an unknown project cannot be judged");
        check(err == "NODATA:unknown-project", "unknown project is typed");

        check(reg.checkpoint(&err), "checkpoint: " + err);
    }

    {
        SqliteHandle db;
        check(db.open(fx.portfolio()), "burn: open portfolio.db directly");

        int64_t tables = 0;
        check(db.scalar_i64(
                  "SELECT count(*) FROM sqlite_master WHERE type='table'"
                  " AND name='portfolio_burn_checkpoints';",
                  &tables) &&
                  tables == 1,
              "portfolio_burn_checkpoints table exists (§7.1.4)");

        std::string journal_mode;
        check(db.scalar_text("PRAGMA journal_mode;", &journal_mode) &&
                  journal_mode == "wal",
              "portfolio.db journal_mode is WAL (got " + journal_mode + ")");

        int64_t rows = 0, alerts = 0, b_rows = 0;
        check(db.scalar_i64("SELECT count(*) FROM portfolio_burn_checkpoints"
                            " WHERE project_id='proj_a';",
                            &rows) &&
                  rows == 3,
              "three proj_a checkpoints were recorded by the watchdog");
        check(db.scalar_i64("SELECT count(*) FROM portfolio_burn_checkpoints"
                            " WHERE burn_alert=1;",
                            &alerts) &&
                  alerts == 1,
              "exactly the over-budget checkpoint alerts");
        check(db.scalar_i64("SELECT count(*) FROM portfolio_burn_checkpoints"
                            " WHERE project_id='proj_b';",
                            &b_rows) &&
                  b_rows == 0,
              "proj_b has no burn rows: per-project isolation");

        double elapsed = 0.0;
        check(db.scalar_f64(
                  "SELECT elapsed_frac FROM portfolio_burn_checkpoints"
                  " WHERE burn_alert=1;",
                  &elapsed) &&
                  elapsed > 0.30,
              "alerting checkpoint records >30% elapsed");

        int64_t done = 0, total = 0;
        check(db.scalar_i64(
                  "SELECT milestones_done FROM portfolio_burn_checkpoints"
                  " WHERE burn_alert=1;",
                  &done),
              "alerting checkpoint records milestones_done");
        check(db.scalar_i64(
                  "SELECT milestones_total FROM portfolio_burn_checkpoints"
                  " WHERE burn_alert=1;",
                  &total) &&
                  total == 20,
              "alerting checkpoint records milestones_total");
        check(done * 10 < total, "alerting checkpoint records <10% milestones done");
    }

    // cycles_sealed is durable: the watchdog's numerator survives the restart.
    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "reattach portfolio: " + err);
        ProjectContext ctx = fx.make("proj_a", "root_a");
        for (int i = 0; i < 20; ++i) ctx.goals.push_back("m" + std::to_string(i));
        check(reg.open(ctx, &err), "reopen proj_a: " + err);
        check(reg.get("proj_a")->cycles_sealed == 5,
              "cycles_sealed survives rc=42");
    }
}

// 3b. Burn transition state: the newest persisted checkpoint is the alert
//     transition state the daemon reloads after an rc=42 restart. This drives
//     the documented cyberd policy at unit level: while a project is in alert
//     and still below the recovery threshold it is not re-judged, so repeated
//     ticks (and a restarted registry) never duplicate the alert row.
void burn_transition_state(Fixture& fx) {
    const uint64_t started = 3000000000000ull;

    // Reads the newest checkpoint's alert bit plus row counts for one project.
    const auto read_state = [&fx](const std::string& id, bool* alert, int64_t* rows,
                                  int64_t* alert_rows) {
        SqliteHandle db;
        if (!db.open(fx.portfolio())) return false;
        const std::string where = " WHERE project_id='" + id + "'";
        int64_t n = 0;
        int64_t an = 0;
        if (!db.scalar_i64("SELECT count(*) FROM portfolio_burn_checkpoints" + where + ";",
                           &n)) {
            return false;
        }
        if (!db.scalar_i64(
                "SELECT count(*) FROM portfolio_burn_checkpoints WHERE burn_alert=1"
                " AND project_id='" + id + "';", &an)) {
            return false;
        }
        bool latest_alert = false;
        if (n > 0) {
            int64_t a = 0;
            if (!db.scalar_i64(
                    "SELECT burn_alert FROM portfolio_burn_checkpoints" + where +
                    " ORDER BY id DESC LIMIT 1;", &a)) {
                return false;
            }
            latest_alert = a != 0;
        }
        if (rows != nullptr) *rows = n;
        if (alert_rows != nullptr) *alert_rows = an;
        *alert = latest_alert;
        return true;
    };

    // One portfolio tick for proj_a, mirroring cyberd's documented policy.
    const auto tick = [&](ProjectRegistry& reg, uint64_t now, bool* evaluated) {
        bool was_alert = false;
        check(read_state("proj_a", &was_alert, nullptr, nullptr),
              "read persisted transition state");
        const ProjectContext* pc = reg.get("proj_a");
        check(pc != nullptr, "proj_a is open");
        if (pc == nullptr) return;
        const uint64_t total =
            pc->milestones_total != 0 ? pc->milestones_total
                                      : static_cast<uint64_t>(pc->goals.size());
        if (was_alert && total != 0 &&
            static_cast<double>(pc->cycles_sealed) / static_cast<double>(total) <
                cyber::project::kBurnMilestoneThreshold) {
            *evaluated = false;  // suppressed: the alert row already exists
            return;
        }
        BurnCheckpoint cp;
        std::string err;
        check(reg.evaluate_burn("proj_a", now, &cp, &err), "evaluate_burn: " + err);
        *evaluated = true;
    };

    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "attach portfolio: " + err);
        ProjectContext ctx = fx.make("proj_a", "root_a");
        for (int i = 0; i < 20; ++i) ctx.goals.push_back("m" + std::to_string(i));
        check(reg.open(ctx, &err), "open proj_a: " + err);
        check(reg.set_sla("proj_a", started, 3600, &err), "proj_a 1h SLA: " + err);
        check(reg.seal_milestone("proj_a", &err), "seal 1/20: " + err);

        // (a) 35% elapsed / 5% sealed: one alert row.
        bool evaluated = false;
        tick(reg, started + 1260 * kSecond, &evaluated);
        check(evaluated, "first behind tick is judged");
        bool alert = false;
        int64_t rows = 0, alert_rows = 0;
        check(read_state("proj_a", &alert, &rows, &alert_rows), "read after first tick");
        check(alert, "35% elapsed / 5% sealed is in alert");
        check(rows == 1 && alert_rows == 1, "exactly one checkpoint, one alert row");

        // (c) repeated ticks: suppressed, no duplicate row.
        for (int i = 0; i < 3; ++i) {
            tick(reg, started + (1260 + i) * kSecond, &evaluated);
            check(!evaluated, "an alerting tick is suppressed");
        }
        check(read_state("proj_a", &alert, &rows, &alert_rows), "read after repeats");
        check(rows == 1 && alert_rows == 1, "repeated ticks do not duplicate the alert");
        check(reg.checkpoint(&err), "checkpoint: " + err);
    }

    // (e) rc=42-style restart: destroy and reopen the registry. The transition
    //     state is reloaded from the persisted row, so no duplicate alert.
    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "reattach portfolio: " + err);
        ProjectContext ctx = fx.make("proj_a", "root_a");
        for (int i = 0; i < 20; ++i) ctx.goals.push_back("m" + std::to_string(i));
        check(reg.open(ctx, &err), "reopen proj_a: " + err);
        check(reg.get("proj_a")->cycles_sealed == 1, "cycles_sealed survives rc=42");

        bool alert = false;
        int64_t rows = 0, alert_rows = 0;
        check(read_state("proj_a", &alert, &rows, &alert_rows), "read after restart");
        check(alert, "restart reloads the alert transition state");

        bool evaluated = false;
        tick(reg, started + 1300 * kSecond, &evaluated);
        check(!evaluated, "post-restart tick is suppressed");
        check(read_state("proj_a", &alert, &rows, &alert_rows), "read after restart tick");
        check(rows == 1 && alert_rows == 1, "restart does not duplicate the alert");

        // Sealing to 10% reaches the recovery threshold: the next tick writes
        // one alert=0 row and clears the state; the alert row count stays 1.
        check(reg.seal_milestone("proj_a", &err), "seal to 2/20: " + err);
        tick(reg, started + 1301 * kSecond, &evaluated);
        check(evaluated, "a recovering project is judged again");
        check(read_state("proj_a", &alert, &rows, &alert_rows), "read after recovery");
        check(!alert, "10% sealed clears the alert");
        check(alert_rows == 1, "recovery never adds a second alert row");
    }

    // (b) on pace: 35% elapsed / 25% sealed writes no alert row.
    // (d) no SLA: the project is never judged and never written.
    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "attach portfolio: " + err);
        ProjectContext pace = fx.make("proj_b", "root_b");
        for (int i = 0; i < 20; ++i) pace.goals.push_back("m" + std::to_string(i));
        check(reg.open(pace, &err), "open proj_b: " + err);
        check(reg.set_sla("proj_b", started, 3600, &err), "proj_b 1h SLA: " + err);
        for (int i = 0; i < 5; ++i) {
            check(reg.seal_milestone("proj_b", &err), "proj_b seal: " + err);
        }
        BurnCheckpoint cp;
        check(reg.evaluate_burn("proj_b", started + 1260 * kSecond, &cp, &err),
              "evaluate on-pace proj_b: " + err);
        check(!cp.alert, "35% elapsed / 25% sealed is on pace");

        ProjectContext nosla = fx.make("proj_c", "root_c");
        std::error_code cec;
        fs::create_directories(fx.root("root_c"), cec);
        nosla.goals.push_back("m0");
        check(reg.open(nosla, &err), "open proj_c: " + err);
        check(!reg.evaluate_burn("proj_c", started, &cp, &err),
              "an SLA-less project is not judged");
        check(err == "NODATA:no-sla", "the SLA-less refusal is typed");
        check(reg.checkpoint(&err), "checkpoint: " + err);

        SqliteHandle db;
        check(db.open(fx.portfolio()), "open portfolio.db directly");
        int64_t b_alerts = -1, c_rows = -1;
        check(db.scalar_i64("SELECT count(*) FROM portfolio_burn_checkpoints"
                            " WHERE project_id='proj_b' AND burn_alert=1;",
                            &b_alerts) &&
                  b_alerts == 0,
              "on-pace proj_b has zero alert rows");
        check(db.scalar_i64("SELECT count(*) FROM portfolio_burn_checkpoints"
                            " WHERE project_id='proj_c';",
                            &c_rows) &&
                  c_rows == 0,
              "SLA-less proj_c is untouched (zero rows)");
    }
}

// 2b. EDF+EVI ordering: equal deadlines are ordered by EVI, then
//     priority_rank, then id; the order is deterministic and independent of
//     the project insertion order.
void edf_evi_ordering(Fixture& fx) {
    const uint64_t started = 9000000000000ull;
    ProjectRegistry reg;
    std::string err;
    check(reg.attach_portfolio(fx.portfolio().string(), &err),
          "attach portfolio: " + err);
    check(reg.open(fx.make("proj_a", "root_a"), &err), "open proj_a: " + err);
    check(reg.open(fx.make("proj_b", "root_b"), &err), "open proj_b: " + err);
    check(reg.set_sla("proj_a", started, 3600, &err), "proj_a SLA: " + err);
    check(reg.set_sla("proj_b", started, 3600, &err), "proj_b SLA: " + err);

    reg.get("proj_a")->evi_score = 0.20; reg.get("proj_a")->evi_calibrated = true;
    reg.get("proj_b")->evi_score = 0.90; reg.get("proj_b")->evi_calibrated = true;
    check(reg.select_next_edf_evi(&err) == "proj_b",
          "equal deadlines: higher EVI wins");
    check(err.empty(), "calibrated EVI tie-break reports no NODATA");
    bool stable = true;
    for (int i = 0; i < 8; ++i) {
        stable = stable && reg.select_next_edf_evi(&err) == "proj_b";
    }
    check(stable, "EDF+EVI selection is deterministic across calls");

    reg.get("proj_a")->evi_score = 0.90;
    reg.get("proj_b")->evi_score = 0.20;
    check(reg.select_next_edf_evi(&err) == "proj_a", "flipping EVI flips the winner");

    reg.get("proj_a")->evi_score = 0.50;
    reg.get("proj_b")->evi_score = 0.50;
    reg.get("proj_a")->priority_rank = 2;
    reg.get("proj_b")->priority_rank = 1;
    check(reg.select_next_edf_evi(&err) == "proj_b",
          "equal deadline+EVI: lower priority_rank wins");
    reg.get("proj_a")->priority_rank = 0;
    reg.get("proj_b")->priority_rank = 0;
    check(reg.select_next_edf_evi(&err) == "proj_a",
          "equal deadline+EVI+priority: id breaks the tie");

    // No U05 belief: an equal-deadline tie falls back to priority_rank and the
    // missing EVI is reported truthfully instead of being a silent 0.0.
    reg.get("proj_a")->evi_calibrated = false;
    reg.get("proj_b")->evi_calibrated = false;
    reg.get("proj_a")->evi_score = 0.0;
    reg.get("proj_b")->evi_score = 0.0;
    reg.get("proj_a")->priority_rank = 2;
    reg.get("proj_b")->priority_rank = 1;
    check(reg.select_next_edf_evi(&err) == "proj_b",
          "uncalibrated tie falls back to priority_rank");
    check(err == "NODATA:evi-uncalibrated",
          "uncalibrated EVI is typed, not a silent zero: " + err);
    reg.get("proj_a")->evi_calibrated = true;
    reg.get("proj_b")->evi_calibrated = true;

    // A nearer deadline outranks a higher EVI.
    reg.get("proj_a")->evi_score = 0.0;
    reg.get("proj_b")->evi_score = 1.0;
    check(reg.set_sla("proj_a", started, 60, &err), "proj_a 1m SLA: " + err);
    check(reg.select_next_edf_evi(&err) == "proj_a",
          "earlier deadline beats higher EVI");

    // Equal deadlines: the EVI winner preempts the other at a node boundary.
    check(reg.set_sla("proj_a", started, 3600, &err), "proj_a SLA again: " + err);
    reg.get("proj_a")->evi_score = 0.10;
    reg.get("proj_b")->evi_score = 0.90;
    const auto preempted =
        reg.preempt_for_deadline(started + 3595 * kSecond, 10 * kSecond, &err);
    check(preempted.size() == 1 && preempted.front() == "proj_a",
          "equal deadlines: the EVI winner (proj_b) preempts proj_a");
    check(reg.get("proj_b")->state == "ACTIVE", "EVI winner keeps running");
    check(reg.get("proj_a")->state == "PREEMPTED", "EVI loser is PREEMPTED");

    // Insertion order is irrelevant: the same tie-break in a second registry
    // opened in the opposite order.
    {
        ProjectRegistry reg2;
        check(reg2.attach_portfolio((fx.base / "order.db").string(), &err),
              "attach order portfolio: " + err);
        check(reg2.open(fx.make("proj_b", "root_b"), &err), "open proj_b first: " + err);
        check(reg2.open(fx.make("proj_a", "root_a"), &err), "open proj_a second: " + err);
        check(reg2.set_sla("proj_b", started, 3600, &err), "proj_b SLA: " + err);
        check(reg2.set_sla("proj_a", started, 3600, &err), "proj_a SLA: " + err);
        reg2.get("proj_a")->evi_score = 0.20; reg2.get("proj_a")->evi_calibrated = true;
        reg2.get("proj_b")->evi_score = 0.90; reg2.get("proj_b")->evi_calibrated = true;
        check(reg2.select_next_edf_evi(&err) == "proj_b",
              "EVI order is independent of the open order");
    }
}

// 2c. Collisions are refused: one id is one project, and one root is one id.
void id_collision_refused(Fixture& fx) {
    ProjectRegistry reg;
    std::string err;
    check(reg.attach_portfolio(fx.portfolio().string(), &err),
          "attach portfolio: " + err);
    check(reg.open(fx.make("proj_a", "root_a"), &err), "open proj_a: " + err);
    check(!reg.open(fx.make("proj_a", "root_b"), &err), "duplicate id refused");
    check(err == "NODATA:duplicate-id", "duplicate id is typed");

    // A second registry on the same durable store cannot re-point proj_a at
    // another root (the id is bound to its root).
    ProjectRegistry other;
    check(other.attach_portfolio(fx.portfolio().string(), &err),
          "second attach: " + err);
    check(!other.open(fx.make("proj_a", "root_b"), &err),
          "id collision across registries refused");
    check(err == "NODATA:portfolio-root-mismatch", "root mismatch is typed");

    // A different id may not claim a root already bound to proj_a.
    check(!other.open(fx.make("proj_c", "root_a"), &err), "root collision refused");
    check(err.rfind("NODATA:portfolio-write", 0) == 0,
          "root collision is a typed portfolio refusal: " + err);
}

// 2d. CW_M_PROJECT_STATE_BLEED: an explicit write attempt by proj_a into
//     proj_b's root (or ledger) is refused with a typed reason and writes
//     nothing; a write inside proj_a's own root succeeds.
void cross_root_write_refused(Fixture& fx) {
    ProjectRegistry reg;
    std::string err;
    check(reg.attach_portfolio(fx.portfolio().string(), &err),
          "attach portfolio: " + err);
    check(reg.open(fx.make("proj_a", "root_a"), &err), "open proj_a: " + err);
    check(reg.open(fx.make("proj_b", "root_b"), &err), "open proj_b: " + err);

    // Relative escape: root_a/../root_b/evil.txt normalizes into proj_b.
    check(!reg.write_project_file("proj_a", "../root_b/evil.txt", "bleed", &err),
          "cross-root write refused");
    check(err == "NODATA:project-state-bleed:proj_b",
          "cross-root refusal is typed: " + err);
    check(!fs::exists(fx.root("root_b") / "evil.txt"),
          "nothing is written into proj_b root");

    // Absolute path into proj_b's provenance ledger.
    check(!reg.write_project_file("proj_a", fx.ledger_of("proj_b").string(), "bleed",
                                  &err),
          "cross-ledger write refused");
    check(err == "NODATA:project-state-bleed:proj_b",
          "cross-ledger refusal is typed: " + err);
    check(!fs::exists(fx.ledger_of("proj_b")) ||
              read_all(fx.ledger_of("proj_b")) != "bleed",
          "nothing is written into proj_b ledger");

    // Outside every project is not silently allowed either.
    check(!reg.write_project_file("proj_a", (fx.base / "outside.txt").string(), "x",
                                  &err),
          "write outside every project root refused");
    check(err == "NODATA:outside-project-root", "outside-root refusal is typed: " + err);

    // Positive control: a write inside the project's own root succeeds.
    check(reg.write_project_file("proj_a", "notes/ok.txt", "ok", &err),
          "own-root write allowed: " + err);
    check(fs::exists(fx.root("root_a") / "notes" / "ok.txt"),
          "own-root file exists");
    check(read_all(fx.root("root_a") / "notes" / "ok.txt") == "ok",
          "own-root file holds the written bytes");
}

// 2e. Negative control for EDF ordering: a selector that ignores deadlines
//     picks the wrong project, so the ordering assertion is falsifiable.
void deadline_negative_control(Fixture& fx) {
    const uint64_t started = 6000000000000ull;
    ProjectRegistry reg;
    std::string err;
    check(reg.attach_portfolio(fx.portfolio().string(), &err),
          "attach portfolio: " + err);
    check(reg.open(fx.make("proj_a", "root_a"), &err), "open proj_a: " + err);
    check(reg.open(fx.make("proj_b", "root_b"), &err), "open proj_b: " + err);
    check(reg.set_sla("proj_a", started, 3600, &err), "proj_a 1h SLA: " + err);
    check(reg.set_sla("proj_b", started, 86400, &err), "proj_b background SLA: " + err);
    // A priority-ignoring-deadline selector would prefer proj_b.
    reg.get("proj_a")->priority_rank = 9;
    reg.get("proj_b")->priority_rank = 0;

    const auto buggy_selector = [&reg]() {
        std::string best;
        int best_rank = INT_MAX;
        for (const auto& id : reg.list()) {
            const ProjectContext* c = reg.get(id);
            if (c->state != "ACTIVE") continue;
            if (c->priority_rank < best_rank) {
                best_rank = c->priority_rank;
                best = id;
            }
        }
        return best;
    };

    check(reg.select_next_edf_evi(&err) == "proj_a",
          "real selector obeys EDF over priority_rank");
    check(buggy_selector() == "proj_b",
          "negative control: a deadline-ignoring selector picks proj_b");
    check(buggy_selector() != reg.select_next_edf_evi(&err),
          "negative control: the ordering test distinguishes the two selectors");
}

// 4. Negative controls: the positive assertions above must be falsifiable.
void negative_controls(Fixture& fx) {
    const uint64_t started = 7000000000000ull;
    uint64_t persisted_deadline = 0;
    uint64_t persisted_cycles = 0;
    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "attach portfolio: " + err);
        check(reg.open(fx.make("proj_a", "root_a"), &err), "open proj_a: " + err);
        check(reg.set_sla("proj_a", started, 3600, &err), "proj_a 1h SLA: " + err);
        check(reg.record_cycle("proj_a", R"({"op":"n1"})", &err), "cycle n1: " + err);
        check(reg.record_cycle("proj_a", R"({"op":"n2"})", &err), "cycle n2: " + err);
        check(reg.checkpoint(&err), "checkpoint: " + err);
        persisted_deadline = reg.get("proj_a")->sla_deadline_ns;
        persisted_cycles = reg.get("proj_a")->cycles_used;
    }
    check(persisted_deadline == started + 3600 * kSecond && persisted_cycles == 2,
          "precondition: deadline and cycles were persisted");

    {
        SqliteHandle db;
        check(db.open(fx.portfolio()), "negative control: open portfolio.db");
        check(db.exec("DELETE FROM portfolio_projects WHERE project_id='proj_a';"),
              "negative control: delete the persisted proj_a row");
    }

    {
        ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err),
              "reattach portfolio: " + err);
        check(reg.open(fx.make("proj_a", "root_a"), &err), "reopen proj_a: " + err);
        // Without the row the durable state is gone, so the restart checks in
        // zero_bleed_and_persisted_sla would fail: they are not vacuous.
        check(reg.get("proj_a")->sla_deadline_ns == 0,
              "negative control: a deleted deadline row is NOT restored");
        check(reg.get("proj_a")->sla_deadline_ns != persisted_deadline,
              "negative control: reload no longer matches the persisted deadline");
        check(reg.get("proj_a")->cycles_used == 0,
              "negative control: a deleted row resets cycles_used to 0");
    }

    // (b) The bleed detector itself must trip on a real cross-root write.
    {
        const auto before = snapshot_files(fx.root("root_b"));
        {
            std::ofstream inject(fx.root("root_b") / "injected_by_negative_control.txt");
            inject << "cross-project write\n";
        }
        const auto after = snapshot_files(fx.root("root_b"));
        check(!snapshot_diff(before, after).empty(),
              "negative control: bleed detector trips on a write into the other project root");
    }
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--case") case_name = argv[i + 1];
    }

    // Exact --case dispatch: one named cut-wire per invocation. With no
    // --case the full suite still runs as a superset.
    if (!case_name.empty()) {
        if (case_name == "zero_bleed_and_persisted_sla") {
            Fixture fx;
            zero_bleed_and_persisted_sla(fx);
        } else if (case_name == "sla_preemption") {
            Fixture fx;
            sla_preemption(fx);
        } else if (case_name == "edf_evi_ordering") {
            Fixture fx;
            edf_evi_ordering(fx);
        } else if (case_name == "id_collision_refused") {
            Fixture fx;
            id_collision_refused(fx);
        } else if (case_name == "cross_root_write_refused") {
            Fixture fx;
            cross_root_write_refused(fx);
        } else if (case_name == "deadline_negative_control") {
            Fixture fx;
            deadline_negative_control(fx);
        } else if (case_name == "burn_rate_alert") {
            Fixture fx;
            burn_rate_alert(fx);
        } else if (case_name == "burn_transition_state") {
            Fixture fx;
            burn_transition_state(fx);
        } else if (case_name == "negative_controls") {
            Fixture fx;
            negative_controls(fx);
        } else {
            std::cerr << "[FAIL] unknown --case " << case_name << "\n";
            return 2;
        }
        std::cout << "multi_project_portfolio: " << g_passed << " passed, " << g_failed
                  << " failed\n";
        if (g_failed != 0) {
            std::cerr << "RED:portfolio:cross-project-bleed-or-sla-reset-on-rc42\n";
            return 1;
        }
        std::cout << "PASS:" << case_name << "\n";
        return 0;
    }

    { Fixture fx; zero_bleed_and_persisted_sla(fx); }
    { Fixture fx; sla_preemption(fx); }
    { Fixture fx; edf_evi_ordering(fx); }
    { Fixture fx; id_collision_refused(fx); }
    { Fixture fx; cross_root_write_refused(fx); }
    { Fixture fx; deadline_negative_control(fx); }
    { Fixture fx; burn_rate_alert(fx); }
    { Fixture fx; burn_transition_state(fx); }
    { Fixture fx; negative_controls(fx); }

    std::cout << "multi_project_portfolio: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
