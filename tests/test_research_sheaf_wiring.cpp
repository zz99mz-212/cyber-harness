/*
 * R5_SheafAudit -> R9 reconciliation wiring (Plan 30 §5.1, §9.3.1).
 *
 * The research phase builds the MAG from a temp workspace index and runs the
 * interned cellular sheaf over plane/ABI/schema restriction maps. This test
 * plants one cross-plane contradiction and checks the production path:
 *
 *   - a planted contradiction yields >= 1 architecture_plan row with
 *     origin='sheaf_h1', scope_level='subsystem', a stable title_slug and the
 *     witness (plane_a/plane_b/node) in the rationale;
 *   - the same run twice does not duplicate rows (the UNIQUE dedupe key) and
 *     revises them instead;
 *   - a consistent graph yields 0 sheaf rows and a typed
 *     NODATA:sheaf-no-obstruction note on the research run.
 *
 * HOME is pointed at the temp root for the duration of the runs so agent-store
 * discovery stays hermetic.
 */

#include "cyber/research_phase.hpp"
#include "cyber/sqlite_dyn.hpp"

#include "scratch_root.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <system_error>
#include <unistd.h>

namespace fs = std::filesystem;
using cyber::sqlite::Api;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << message << '\n';
    }
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

struct Db {
    sqlite3* h = nullptr;
    ~Db() { if (h != nullptr) Api::get().close_v2(h); }
    Db() = default;
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
};

bool open_db(Db& db, const std::string& path, int flags) {
    return Api::get().open_v2(path.c_str(), &db.h, flags, nullptr) == SQLITE_OK &&
           db.h != nullptr;
}

bool exec(sqlite3* db, const std::string& sql) {
    char* msg = nullptr;
    const bool ok = Api::get().exec(db, sql.c_str(), nullptr, nullptr, &msg) == SQLITE_OK;
    if (!ok && msg != nullptr) std::cerr << "[sqlite] " << msg << '\n';
    if (msg != nullptr) Api::get().free(msg);
    return ok;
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

const char* kWorkspaceSchema = R"SQL(
CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL);
CREATE TABLE files(repo_uid TEXT NOT NULL, rel_path TEXT NOT NULL,
                   language TEXT, parse_state TEXT);
CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY, repo_uid TEXT NOT NULL,
                     file TEXT NOT NULL, qname TEXT, kind TEXT, language TEXT);
CREATE TABLE edges(from_uid TEXT NOT NULL, to_uid TEXT NOT NULL,
                   relation TEXT, confidence TEXT, evidence TEXT);
)SQL";

/* One repo with two files/symbols joined by a DependsOn edge. `planted` makes
 * the two endpoints disagree on plane (src/control=L2 vs src/kg=L3) and ABI
 * (cpp vs csharp); otherwise both sides agree. */
bool create_workspace_db(const std::string& path, const std::string& root, bool planted) {
    Db db;
    if (!open_db(db, path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)) return false;
    if (!exec(db.h, kWorkspaceSchema)) return false;
    const std::string file_b = planted ? "src/kg/b.cpp" : "src/control/b.cpp";
    const std::string lang_b = planted ? "csharp" : "cpp";
    return exec(db.h,
                "INSERT INTO repos(repo_uid,root_path) VALUES('repo-sheaf','" + root + "');"
                "INSERT INTO files(repo_uid,rel_path,language,parse_state)"
                " VALUES('repo-sheaf','src/control/a.cpp','cpp','ok');"
                "INSERT INTO files(repo_uid,rel_path,language,parse_state)"
                " VALUES('repo-sheaf','" + file_b + "','" + lang_b + "','ok');"
                "INSERT INTO symbols(symbol_uid,repo_uid,file,qname,kind,language)"
                " VALUES('sym-a','repo-sheaf','src/control/a.cpp','control::a','function','cpp');"
                "INSERT INTO symbols(symbol_uid,repo_uid,file,qname,kind,language)"
                " VALUES('sym-b','repo-sheaf','" + file_b + "','other::b','function','" +
                    lang_b + "');"
                    "INSERT INTO edges(from_uid,to_uid,relation,confidence,evidence)"
                    " VALUES('sym-a','sym-b','calls','high','e1');");
}

struct CaseResult {
    cyber::research::PhaseResult first;
    cyber::research::PhaseResult second;
    std::string                 root;
};

CaseResult run_case(bool planted, const std::string& tag) {
    CaseResult out;
    std::error_code ec;
    static test_support::ScratchRoot root;
    out.root = (root.path() / ("research_sheaf_" + tag)).string();
    fs::remove_all(out.root, ec);
    fs::create_directories(fs::path(out.root) / ".cyber", ec);
    check(!ec, "temp root is created under the scratch root: " + out.root);

    const std::string ws_db = (fs::path(out.root) / "workspace.db").string();
    check(create_workspace_db(ws_db, out.root, planted),
          "temp workspace index is created (" + tag + ")");

    const std::string plans_dir = (fs::path(out.root) / "plans").string();
    fs::create_directories(plans_dir, ec);
    {
        std::ofstream master(fs::path(plans_dir) / "00-master.md");
        master << "# Master architecture\n## L0 control plane\n## L5 inference\n";
        check(static_cast<bool>(master), "temp plan corpus is written (" + tag + ")");
    }

    const char* home_env = std::getenv("HOME");
    const std::string saved_home = home_env != nullptr ? home_env : "";
    (void)::setenv("HOME", out.root.c_str(), 1);

    cyber::research::Options opts;
    opts.harness_root = out.root;
    opts.workspace_db = ws_db;
    opts.extra_agent_paths = {(fs::path(out.root) / "no-such-agent-store.db").string()};

    std::string err;
    out.first = cyber::research::run(opts, &err);
    check(out.first.ok, "first run succeeds (" + tag + "): " + err);
    out.second = cyber::research::run(opts, &err);
    check(out.second.ok, "second run succeeds (" + tag + "): " + err);

    if (!saved_home.empty()) {
        (void)::setenv("HOME", saved_home.c_str(), 1);
    } else {
        (void)::unsetenv("HOME");
    }
    return out;
}

void check_planted(const CaseResult& c) {
    check(c.first.sheaf_h1 >= 1,
          "planted contradiction gives H^1 >= 1: " + std::to_string(c.first.sheaf_h1));
    check(c.first.sheaf_plans >= 1,
          "planted contradiction writes >= 1 origin='sheaf_h1' plan in the first run");
    check(c.second.sheaf_plans >= 1,
          "the second run still reconciles the same witnesses");

    Db ledger;
    const std::string ledger_db = (fs::path(c.root) / ".cyber" / "architecture_ledger.db").string();
    check(open_db(ledger, ledger_db, SQLITE_OPEN_READWRITE),
          "architecture ledger opens after the planted run");
    if (ledger.h == nullptr) return;

    const long long rows = query_int(
        ledger.h, "SELECT COUNT(*) FROM architecture_plan WHERE origin='sheaf_h1'");
    check(rows >= 1, "ledger holds >= 1 sheaf_h1 plan row");
    check(rows == static_cast<long long>(c.second.sheaf_plans),
          "the same run twice does not duplicate sheaf plan rows (UNIQUE dedupe key)");
    check(query_int(ledger.h,
                    "SELECT COUNT(*) FROM architecture_plan"
                    " WHERE origin='sheaf_h1' AND scope_level='subsystem'") == rows,
          "every sheaf plan is scope_level='subsystem'");
    check(query_int(ledger.h,
                    "SELECT COUNT(*) FROM architecture_plan"
                    " WHERE origin='sheaf_h1' AND title_slug=''") == 0,
          "every sheaf plan carries a stable title_slug");
    check(query_int(ledger.h,
                    "SELECT COUNT(*) FROM architecture_plan"
                    " WHERE origin='sheaf_h1' AND rationale LIKE '%plane_a=%'"
                    " AND rationale LIKE '%plane_b=%' AND rationale LIKE '%node_a=%'") == rows,
          "the witness (plane_a, plane_b, node) is in every rationale");
    check(query_int(ledger.h,
                    "SELECT MIN(revision) FROM architecture_plan WHERE origin='sheaf_h1'") >= 2,
          "the second run revises the sheaf rows instead of inserting new ones");
    check(query_int(ledger.h,
                    "SELECT COUNT(*) FROM architecture_plan"
                    " WHERE origin='sheaf_h1' AND status='proposed'") == rows,
          "sheaf reconciliation rows stay proposed");
    const std::string run_nodata =
        query_text(ledger.h, "SELECT nodata FROM research_run ORDER BY ts_ns DESC LIMIT 1");
    check(!contains(run_nodata, "NODATA:sheaf-clamped"),
          "a solved audit is not reported as clamped: " + run_nodata);
}

void check_consistent(const CaseResult& c) {
    check(c.first.sheaf_h1 == 0,
          "a consistent graph gives H^1 == 0: " + std::to_string(c.first.sheaf_h1));
    check(c.first.sheaf_plans == 0, "a consistent graph writes no sheaf plan");
    check(contains(c.first.nodata, "NODATA:sheaf-no-obstruction"),
          "a consistent graph records the typed no-obstruction note: " + c.first.nodata);

    Db ledger;
    const std::string ledger_db = (fs::path(c.root) / ".cyber" / "architecture_ledger.db").string();
    check(open_db(ledger, ledger_db, SQLITE_OPEN_READWRITE),
          "architecture ledger opens after the consistent run");
    if (ledger.h == nullptr) return;
    check(query_int(ledger.h,
                    "SELECT COUNT(*) FROM architecture_plan WHERE origin='sheaf_h1'") == 0,
          "no sheaf_h1 row exists for a consistent graph");
    const std::string run_nodata =
        query_text(ledger.h, "SELECT nodata FROM research_run ORDER BY ts_ns DESC LIMIT 1");
    check(contains(run_nodata, "NODATA:sheaf-no-obstruction"),
          "the research_run row carries the no-obstruction note: " + run_nodata);
}

} // namespace

int main() {
    check_planted(run_case(true, "planted"));
    check_consistent(run_case(false, "consistent"));
    std::cout << "research_sheaf_wiring: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
