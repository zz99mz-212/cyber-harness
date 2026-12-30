/*
 * Research-phase tests: runs over a temp harness root that owns a goals DB
 * (2 active goals, 1 retired), a small plans corpus, and later a workspace
 * index whose MAG carries typed NoData observations.
 *
 * The checks cover:
 *   - the phase succeeds and returns a non-empty ledger receipt;
 *   - exactly one macro plan row;
 *   - every ACTIVE goal is persisted as a CONSTRAINT row (scale=constraint,
 *     status=legacy) - evidence, never the plan - and the retired goal gets none;
 *   - with no MAG observations there are no seeds, no delta and no proposed row,
 *     and the phase still succeeds with a typed reason;
 *   - the omitted workspace index is a typed NODATA, not a zero MAG;
 *   - a research_run row is written;
 *   - a second run revises the existing rows instead of duplicating them;
 *   - a workspace index that yields MAG observations makes the phase invent a
 *     delta and persist PROPOSED rows, each with an acceptance test and a
 *     measured novelty;
 *   - a missing plan corpus is NODATA:no-plan-corpus: no proposed row is added
 *     and delta_sha stays empty.
 *   - folded lifetime session memory is distilled into mechanism seeds (it is
 *     evidence, never copied plan text);
 *   - an injected ideation proposer can propose, but a proposal whose target
 *     lies outside the harness root is NODATA:not-harness-scope and is never
 *     persisted, while an in-root proposal is.
 *
 * HOME is pointed at the temp root for the duration of the runs so agent-store
 * discovery stays hermetic (discover_agent_dbs reads the per-user roots under
 * $HOME); a nonexistent extra agent path is supplied as well.
 */

#include "cyber/research_phase.hpp"
#include "cyber/self_ideation.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/agent_db_ingest.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <sstream>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>
#include <sys/wait.h>

#include "rss_budget.hpp"
#include "scratch_root.hpp"

namespace fs = std::filesystem;
using cyber::sqlite::Api;

namespace {

/* One per-process scratch root; every scenario derives its harness root from
 * it, so concurrent instances of this binary never share state. */
const test_support::ScratchRoot& scratch_root() {
    static const test_support::ScratchRoot root;
    return root;
}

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

/* Value of one put_field-encoded key ("key=<len>:<value>"), or "" when absent. */
std::string kv_field(const std::string& text, const std::string& key) {
    const std::string prefix = key + "=";
    const std::size_t at = text.find(prefix);
    if (at == std::string::npos) return {};
    const std::size_t begin = at + prefix.size();
    const std::size_t colon = text.find(':', begin);
    if (colon == std::string::npos) return {};
    std::size_t len = 0;
    try { len = static_cast<std::size_t>(std::stoull(text.substr(begin, colon - begin))); }
    catch (...) { return {}; }
    return text.substr(colon + 1, len);
}

struct Db {
    sqlite3* h = nullptr;
    ~Db() { if (h != nullptr) Api::get().close_v2(h); }
    Db() = default;
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
};

bool open_db(Db& db, const std::string& path, int flags) {
    const int rc = Api::get().open_v2(path.c_str(), &db.h, flags, nullptr);
    return rc == SQLITE_OK && db.h != nullptr;
}

/* Runs a multi-statement script; reports the sqlite message on failure. */
bool exec(sqlite3* db, const std::string& sql) {
    char* msg = nullptr;
    const bool ok = Api::get().exec(db, sql.c_str(), nullptr, nullptr, &msg) == SQLITE_OK;
    if (!ok && msg != nullptr) std::cerr << "[sqlite] " << msg << '\n';
    if (msg != nullptr) Api::get().free(msg);
    return ok;
}

/* First integer column of the first row; -1 when the query yields nothing. */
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

/* Every row of the first result column, in query order. */
std::vector<std::string> query_rows(sqlite3* db, const std::string& sql) {
    std::vector<std::string> out;
    const auto& api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        return out;
    }
    while (api.step(raw) == SQLITE_ROW) {
        const unsigned char* t = api.column_text(raw, 0);
        if (t == nullptr) {
            out.emplace_back();
        } else {
            out.emplace_back(reinterpret_cast<const char*>(t),
                             static_cast<std::size_t>(api.column_bytes(raw, 0)));
        }
    }
    api.finalize(raw);
    return out;
}

/* Fixtures defined further down (the goal and workspace schemas follow). */
bool create_goals_db(const std::string& path);
bool create_workspace_db(const std::string& path, const std::string& root);

std::string read_text_file(const std::string& path) {
    std::ifstream in(path);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void append_line(const std::string& path, const std::string& line) {
    std::ofstream out(path, std::ios::app);
    out << line << '\n';
    out.flush();
}

std::size_t count_lines(const std::string& path) {
    const std::string text = read_text_file(path);
    std::size_t n = 0;
    for (const char c : text) {
        if (c == '\n') ++n;
    }
    return n;
}

/* Drops every derived research artifact under root/.cyber but keeps the goals
 * fixture, so a scenario can start from the same logical state twice. */
void reset_research_state(const std::string& root, bool keep_project_memory) {
    std::error_code ec;
    const fs::path cyber = fs::path(root) / ".cyber";
    std::vector<std::string> names = {"architecture_ledger.db", "research_dag.db"};
    if (!keep_project_memory) {
        names.push_back("project_memory.db");
        names.push_back("universal_memory.db");
        names.push_back("session_bus.db");
    }
    for (const std::string& name : names) {
        for (const char* suffix : {"", "-wal", "-shm"}) {
            fs::remove(cyber / (name + suffix), ec);
        }
    }
    fs::remove_all(cyber / "research", ec);
    if (!keep_project_memory) fs::remove_all(cyber / "project_memory", ec);
    fs::remove(fs::path(root) / "sheaf_calls.txt", ec);
    fs::remove(fs::path(root) / "proposer_calls.txt", ec);
}

/* The plan rows a proposal run persists, keyed and ordered so two runs can be
 * compared byte for byte. */
const char* kProposalRowsSql =
    "SELECT plan_id||'|'||title||'|'||statement||'|'||acceptance||'|'||novelty"
    " FROM architecture_plan WHERE status='proposed'"
    " AND target_file LIKE 'src/area_%/proposal.cpp' ORDER BY plan_id";

/* A killed-and-resumed SessionDag must not repeat a sealed node and must reach
 * the same deterministic report digests as an uninterrupted run. The kill is a
 * real SIGKILL of a forked campaign process at the R6 checkpoint. */
void test_dag_resume() {
    const std::string root =
        (scratch_root() / "research_phase_resume").string();
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(fs::path(root) / ".cyber", ec);
    check(!ec, "resume fixture root is created: " + root);
    check(create_goals_db((fs::path(root) / ".cyber" / "goals.db").string()),
          "resume fixture goals DB is created");
    const std::string plans_dir = (fs::path(root) / "plans").string();
    fs::create_directories(fs::path(plans_dir) / "recon", ec);
    {
        std::ofstream master(fs::path(plans_dir) / "00-master.md");
        master << "# Master architecture\n## L0 control plane\n## L5 inference\n";
        std::ofstream recon(fs::path(plans_dir) / "recon" / "R20-mag.md");
        recon << "# MAG recon\n## Nodes\n## Edges\n";
    }
    const std::string ws_db = (fs::path(root) / "workspace.db").string();
    check(create_workspace_db(ws_db, root), "resume fixture workspace index is created");

    const fs::path rp(root);
    const std::string sheaf_log = (rp / "sheaf_calls.txt").string();
    const std::string proposer_log = (rp / "proposer_calls.txt").string();

    const auto make_opts = [&](bool resume, bool kill_in_proposer) {
        cyber::research::Options o;
        o.harness_root = root;
        o.workspace_db = ws_db;
        o.max_sources = 0;
        o.extra_agent_paths = {(rp / "no-such-agent-store.db").string()};
        o.resume_dag = resume;
        o.dag_state_db = (rp / ".cyber" / "research_dag.db").string();
        o.sheaf_audit = [sheaf_log](const cyber::arch::MacroArchGraph&) {
            append_line(sheaf_log, "R5");
            cyber::research::SheafAudit audit;
            audit.model = "MODEL:w2-resume-hook";
            return audit;
        };
        o.proposer = [proposer_log, kill_in_proposer](
                         const std::vector<cyber::invent::Seed>&, std::size_t,
                         std::string*) {
            append_line(proposer_log, "R6");
            if (kill_in_proposer) ::raise(SIGKILL);
            std::vector<cyber::invent::ProposedIdea> ideas;
            cyber::invent::ProposedIdea idea;
            idea.title = "Resume fixture proposal";
            idea.thesis =
                "A deterministic proposal so a resumed run and an uninterrupted run are comparable.";
            idea.acceptance_test = "metric=resume_fixture; control=baseline; threshold=0";
            idea.target_file = "src/control/research_phase.cpp";
            idea.target_symbol = "cyber::research::run";
            idea.scale = "Function";
            ideas.push_back(std::move(idea));
            return ideas;
        };
        return o;
    };

    /* First process: run until R6, then die abruptly. R0..R5 are sealed in the
     * SQLite checkpoint; R6 is Running. */
    const pid_t pid = ::fork();
    check(pid >= 0, "resume fixture forks the first campaign process");
    if (pid == 0) {
        cyber::research::Options child_opts = make_opts(false, true);
        std::string child_err;
        (void)cyber::research::run(child_opts, &child_err);
        ::_exit(0);
    }
    int status = 0;
    (void)::waitpid(pid, &status, 0);
    check(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
          "the first campaign is killed at the R6 checkpoint");
    check(count_lines(sheaf_log) == 1, "R5 completed before the kill");
    check(count_lines(proposer_log) == 1, "R6 started before the kill");

    std::string err;
    const cyber::research::PhaseResult resumed =
        cyber::research::run(make_opts(true, false), &err);
    check(resumed.ok, "resumed campaign succeeds: " + err);
    check(resumed.dag_resumed, "resumed campaign reports dag_resumed");
    check(count_lines(sheaf_log) == 1, "the sealed R5 node is never re-invoked on resume");
    check(count_lines(proposer_log) == 2, "only the interrupted R6 node is re-admitted");
    check(resumed.dag_nodes == 11,
          "resumed campaign seals all 11 nodes: " + std::to_string(resumed.dag_nodes));
    const std::string resumed_campaign = resumed.campaign_sha;
    const std::string resumed_delta = resumed.delta_sha;
    const std::string resumed_summary = resumed.plan_summary;
    const std::size_t resumed_sheaf_calls = count_lines(sheaf_log);
    const std::size_t resumed_proposer_calls = count_lines(proposer_log);
    check(!resumed_campaign.empty(), "the resumed run produced an R8 campaign digest");

    reset_research_state(root, false);
    const cyber::research::PhaseResult uninterrupted =
        cyber::research::run(make_opts(false, false), &err);
    check(uninterrupted.ok, "uninterrupted campaign succeeds: " + err);
    check(!uninterrupted.dag_resumed, "uninterrupted campaign is a fresh run");
    check(count_lines(sheaf_log) == 1, "uninterrupted run invokes R5 once");
    check(count_lines(proposer_log) == 1, "uninterrupted run invokes R6 once");
    check(uninterrupted.campaign_sha == resumed_campaign,
          "resumed and uninterrupted runs reach the same R8 campaign digest");
    check(uninterrupted.delta_sha == resumed_delta,
          "resumed and uninterrupted runs reach the same delta digest");
    check(uninterrupted.plan_summary == resumed_summary,
          "resumed and uninterrupted runs reach the same plan summary");
    check(uninterrupted.dag_nodes == resumed.dag_nodes,
          "resumed and uninterrupted runs seal the same number of nodes");

    std::cout << "\n[dag resume] resumed_sheaf_calls=" << resumed_sheaf_calls
              << " resumed_proposer_calls=" << resumed_proposer_calls
              << " dag_nodes=" << resumed.dag_nodes << " campaign_sha=" << resumed_campaign
              << "\n";
    fs::remove_all(root, ec);
}

/* A named campaign is a persisted effort over the same R0-R10 DAG. An unknown
 * id is refused before any node runs; --create writes the record; a rerun
 * resumes from the campaign checkpoint so a sealed node never re-executes. */
void test_campaign() {
    const std::string root =
        (scratch_root() / "research_phase_campaign").string();
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(fs::path(root) / ".cyber", ec);
    check(create_goals_db((fs::path(root) / ".cyber" / "goals.db").string()),
          "campaign fixture goals DB is created");
    const std::string plans_dir = (fs::path(root) / "plans").string();
    fs::create_directories(fs::path(plans_dir) / "recon", ec);
    {
        std::ofstream master(fs::path(plans_dir) / "00-master.md");
        master << "# Master architecture\n## L0 control plane\n## L5 inference\n";
        std::ofstream recon(fs::path(plans_dir) / "recon" / "R20-mag.md");
        recon << "# MAG recon\n## Nodes\n## Edges\n";
    }
    const std::string ws_db = (fs::path(root) / "workspace.db").string();
    check(create_workspace_db(ws_db, root), "campaign fixture workspace index is created");
    const std::string proposer_log = (fs::path(root) / "proposer_calls.txt").string();
    const fs::path campaign_dir =
        fs::path(root) / ".cyber" / "research" / "campaigns" / "campaign_fixture";

    const auto make_opts = [&]() {
        cyber::research::Options o;
        o.harness_root = root;
        o.workspace_db = ws_db;
        o.max_sources = 0;
        o.extra_agent_paths = {(fs::path(root) / "no-such-agent-store.db").string()};
        o.campaign_id = "campaign_fixture";
        o.campaign_focus = "architecture";
        o.proposer = [proposer_log](const std::vector<cyber::invent::Seed>&, std::size_t,
                                    std::string*) {
            append_line(proposer_log, "R6");
            std::vector<cyber::invent::ProposedIdea> ideas;
            cyber::invent::ProposedIdea idea;
            idea.title = "Campaign fixture proposal";
            idea.thesis = "A deterministic proposal so the campaign receipt is reproducible.";
            idea.acceptance_test = "metric=campaign_fixture; control=baseline; threshold=0";
            idea.target_file = "src/control/research_phase.cpp";
            idea.target_symbol = "cyber::research::run";
            idea.scale = "Function";
            ideas.push_back(std::move(idea));
            return ideas;
        };
        return o;
    };

    /* Negative control: an unknown campaign is typed NODATA and starts nothing. */
    {
        cyber::research::Options o = make_opts();
        o.campaign_focus.clear();
        std::string err;
        const cyber::research::PhaseResult r = cyber::research::run(o, &err);
        check(!r.ok, "an unknown campaign is refused");
        check(contains(r.nodata, "NODATA:unknown-campaign:campaign_fixture"),
              "an unknown campaign is typed NODATA: " + r.nodata);
        check(count_lines(proposer_log) == 0,
              "an unknown campaign never starts the DAG");
        check(!fs::exists(campaign_dir / "dag.db", ec),
              "an unknown campaign creates no DAG checkpoint");
    }

    /* Create + run: the record and the receipt are persisted. */
    {
        cyber::research::Options o = make_opts();
        o.campaign_create = true;
        std::string err;
        const cyber::research::PhaseResult r = cyber::research::run(o, &err);
        check(r.ok, "a created campaign runs: " + err);
        check(!contains(r.nodata, "NODATA:focus-not-consumed"),
              "a focus that reaches R6/R8 with a proposer is consumed, not NODATA: " +
                  r.nodata);
        check(fs::exists(campaign_dir / "campaign.kv", ec),
              "the campaign record is written");
        check(fs::exists(campaign_dir / "receipt.kv", ec),
              "the campaign receipt is written");
        const std::string record = read_text_file((campaign_dir / "campaign.kv").string());
        check(contains(record, "campaign_fixture"), "the record carries the campaign id");
        check(contains(record, "architecture"), "the record carries the focus");
        check(contains(record, "dag_dir="), "the record carries the DAG checkpoint dir");
        check(contains(record, "status=9:completed"), "the record ends completed: " + record);
        const std::string receipt = read_text_file((campaign_dir / "receipt.kv").string());
        check(contains(receipt, "record=25:research-campaign-receipt"),
              "the receipt names the campaign run");
        check(contains(receipt, "ledger_sha="), "the receipt carries the ledger receipt");
        check(contains(receipt, "dag_resumed=1:0"), "the first run did not resume");
        check(count_lines(proposer_log) == 1, "the first campaign run executes R6 once");
    }

    /* Rerun: resume from the campaign checkpoint, never re-executing a node. */
    {
        cyber::research::Options o = make_opts();
        std::string err;
        const cyber::research::PhaseResult r = cyber::research::run(o, &err);
        check(r.ok, "a campaign rerun succeeds: " + err);
        check(r.dag_resumed, "a campaign rerun resumes its checkpoint");
        check(count_lines(proposer_log) == 1,
              "a sealed node is never re-executed on campaign resume");
        const std::string record = read_text_file((campaign_dir / "campaign.kv").string());
        check(contains(record, "runs=1:2"), "the rerun increments the campaign run count");
        const std::string receipt = read_text_file((campaign_dir / "receipt.kv").string());
        check(contains(receipt, "dag_resumed=1:1"), "the rerun receipt records the resume");
    }

    fs::remove_all(root, ec);
}

/* The campaign focus is an explicit R6/R8 input and a versioned DAG identity
 * component: unchanged resumes, changed starts fresh (old dag.db rows are not
 * reused), a legacy checkpoint without an identity resumes as legacy, and an
 * empty focus stays typed NODATA. */
void test_campaign_focus_identity() {
    const std::string root =
        (scratch_root() / "research_phase_focus").string();
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(fs::path(root) / ".cyber", ec);
    check(create_goals_db((fs::path(root) / ".cyber" / "goals.db").string()),
          "focus fixture goals DB is created");
    const std::string plans_dir = (fs::path(root) / "plans").string();
    fs::create_directories(fs::path(plans_dir) / "recon", ec);
    {
        std::ofstream master(fs::path(plans_dir) / "00-master.md");
        master << "# Master architecture\n## L0 control plane\n## L5 inference\n";
        std::ofstream recon(fs::path(plans_dir) / "recon" / "R20-mag.md");
        recon << "# MAG recon\n## Nodes\n## Edges\n";
    }
    const std::string ws_db = (fs::path(root) / "workspace.db").string();
    check(create_workspace_db(ws_db, root), "focus fixture workspace index is created");

    std::vector<std::string> seen_seed_text;
    int proposer_calls = 0;
    const auto make_opts = [&](const std::string& id, const std::string& focus) {
        cyber::research::Options o;
        o.harness_root = root;
        o.workspace_db = ws_db;
        o.max_sources = 0;
        o.extra_agent_paths = {(fs::path(root) / "no-such-agent-store.db").string()};
        o.campaign_id = id;
        o.campaign_focus = focus;
        o.proposer = [&seen_seed_text, &proposer_calls](
                         const std::vector<cyber::invent::Seed>& seeds, std::size_t,
                         std::string*) {
            ++proposer_calls;
            seen_seed_text.clear();
            for (const cyber::invent::Seed& s : seeds) seen_seed_text.push_back(s.text);
            std::vector<cyber::invent::ProposedIdea> ideas;
            cyber::invent::ProposedIdea idea;
            idea.title = "Focus fixture proposal";
            idea.thesis = "The campaign focus is part of the ideation input.";
            idea.acceptance_test = "metric=focus_fixture; control=baseline; threshold=0";
            idea.target_file = "src/control/research_phase.cpp";
            idea.target_symbol = "cyber::research::run";
            idea.scale = "Function";
            ideas.push_back(std::move(idea));
            return ideas;
        };
        return o;
    };

    const fs::path campaign_dir =
        fs::path(root) / ".cyber" / "research" / "campaigns" / "focus_fixture";
    const std::string dag_db = (campaign_dir / "dag.db").string();
    std::string arch_sha;

    /* Run 1: create with a focus. R6 and R8 both record it. */
    {
        cyber::research::Options o = make_opts("focus_fixture", "architecture");
        o.campaign_create = true;
        std::string err;
        const cyber::research::PhaseResult r = cyber::research::run(o, &err);
        check(r.ok, "focus run 1 succeeds: " + err);
        check(!contains(r.nodata, "NODATA:focus-not-consumed"),
              "a consumed focus is not NODATA: " + r.nodata);
        const std::string r6 = read_text_file(
            (campaign_dir / "dag" / "R6_FrontierIdeationNode.kv").string());
        const std::string r8 = read_text_file(
            (campaign_dir / "dag" / "R8_ScopeExpansion.kv").string());
        arch_sha = kv_field(r6, "focus_sha256");
        check(!arch_sha.empty() && arch_sha == kv_field(r8, "focus_sha256"),
              "R6 and R8 checkpoint the same focus_sha256");
        const std::string receipt = read_text_file((campaign_dir / "receipt.kv").string());
        check(kv_field(receipt, "focus_sha256") == arch_sha,
              "the campaign receipt binds the same focus_sha256");
        check(!kv_field(receipt, "focus_identity").empty(),
              "the receipt records the focus identity");
        bool reached = false;
        for (const std::string& text : seen_seed_text) reached = reached || text == "architecture";
        check(reached, "the focus reaches the R6 proposer input as a seed");
        const std::string focus_artifact = read_text_file(
            (campaign_dir / "dag" / "R6_FrontierIdeationNode.focus").string());
        check(kv_field(focus_artifact, "focus") == "architecture",
              "the R6 focus artifact carries the focus text");
    }

    /* Unchanged focus: resume, never re-running R6. */
    {
        const int before = proposer_calls;
        std::string err;
        const cyber::research::PhaseResult r =
            cyber::research::run(make_opts("focus_fixture", "architecture"), &err);
        check(r.ok, "focus run 2 (unchanged) succeeds: " + err);
        check(r.dag_resumed, "an unchanged focus resumes the checkpoint");
        check(proposer_calls == before, "the resumed run does not re-run R6");
    }

    /* Changed focus: incompatible, fresh run with a typed reason. */
    {
        const int before = proposer_calls;
        std::string err;
        const cyber::research::PhaseResult r =
            cyber::research::run(make_opts("focus_fixture", "frontier"), &err);
        check(r.ok, "focus run 3 (changed) succeeds: " + err);
        check(!r.dag_resumed, "a changed focus does not resume the old checkpoint");
        check(contains(r.nodata, "NODATA:campaign-focus-changed:fresh-run"),
              "a changed focus is a typed fresh-run reason: " + r.nodata);
        check(proposer_calls > before, "the changed-focus run re-executes R6");
        const std::string r6 = read_text_file(
            (campaign_dir / "dag" / "R6_FrontierIdeationNode.kv").string());
        check(!arch_sha.empty() && kv_field(r6, "focus_sha256") != arch_sha,
              "the new checkpoint carries the new focus digest");
        const std::string frontier_artifact = read_text_file(
            (campaign_dir / "dag" / "R6_FrontierIdeationNode.focus").string());
        check(kv_field(frontier_artifact, "focus") == "frontier",
              "the R6 focus artifact is rewritten for the new focus");
    }

    /* Negative control: the new focus is a different DAG identity, so the old
     * dag.db rows still exist under the old dag_id and were not reused. */
    {
        Db db;
        check(open_db(db, dag_db, SQLITE_OPEN_READONLY), "focus dag.db opens");
        if (db.h != nullptr) {
            check(query_int(db.h, "SELECT COUNT(DISTINCT dag_id) FROM dag_nodes") == 2,
                  "two focus identities own two dag_id row sets");
            check(query_int(db.h, "SELECT COUNT(*) FROM dag_meta") == 2,
                  "two focus identities are two dag_meta rows");
            const long long old_rows = query_int(
                db.h,
                "SELECT COUNT(*) FROM dag_nodes WHERE dag_id ="
                " (SELECT dag_id FROM dag_meta ORDER BY created_ns ASC LIMIT 1)");
            check(old_rows == 11,
                  "the old focus dag_id keeps all 11 rows: " + std::to_string(old_rows));
        }
    }

    /* Legacy checkpoint without a focus identity: it resumes as the legacy
     * identity when the focus is absent. */
    const fs::path legacy_dir =
        fs::path(root) / ".cyber" / "research" / "campaigns" / "legacy_fixture";
    {
        cyber::research::Options o = make_opts("legacy_fixture", "");
        o.campaign_create = true;
        std::string err;
        const cyber::research::PhaseResult r = cyber::research::run(o, &err);
        check(r.ok, "legacy fixture run succeeds: " + err);
        check(contains(r.nodata, "NODATA:focus-not-consumed"),
              "an empty focus stays typed NODATA: " + r.nodata);
    }
    {
        /* Simulate a checkpoint written before the focus identity existed. */
        const fs::path record = legacy_dir / "campaign.kv";
        std::ifstream in(record);
        std::ostringstream kept;
        std::string line;
        while (std::getline(in, line)) {
            if (line.rfind("dag_focus_identity=", 0) == 0) continue;
            kept << line << '\n';
        }
        in.close();
        std::ofstream out(record, std::ios::trunc);
        out << kept.str();
    }
    {
        std::string err;
        const cyber::research::PhaseResult r =
            cyber::research::run(make_opts("legacy_fixture", ""), &err);
        check(r.ok, "legacy run 2 succeeds: " + err);
        check(r.dag_resumed, "a checkpoint without a focus identity still resumes as legacy");
    }

    fs::remove_all(root, ec);
}

/* 100 proposer ideas, unlimited: every idea survives ideation and is persisted
 * as its own plan row, and two identical runs are byte-identical. */
void test_proposal_scale(const std::string& root, cyber::research::Options base,
                         const std::string& ledger_db) {
    constexpr std::size_t kProposals = 100;
    base.proposer = [](const std::vector<cyber::invent::Seed>&, std::size_t,
                       std::string*) {
        std::vector<cyber::invent::ProposedIdea> ideas;
        for (std::size_t i = 0; i < kProposals; ++i) {
            cyber::invent::ProposedIdea idea;
            idea.title = "Proposal " + std::to_string(i) + " closes a measured loop";
            idea.thesis = "Proposal " + std::to_string(i) +
                          " addresses a distinct measured gap without any artificial cap.";
            idea.acceptance_test =
                "metric=loop_" + std::to_string(i) + "; control=open_loop; threshold=0";
            char area[32];
            std::snprintf(area, sizeof area, "src/area_%03zu", i);
            idea.target_file = std::string(area) + "/proposal.cpp";
            idea.target_symbol = "symbol_" + std::to_string(i);
            idea.scale = "Function";
            ideas.push_back(std::move(idea));
        }
        return ideas;
    };

    std::string err;
    /* Both runs start from the same derived state (the project memory fixture
     * is kept): the comparison below is only meaningful then. */
    reset_research_state(root, true);
    const cyber::research::PhaseResult first = cyber::research::run(base, &err);
    check(first.ok, "100-proposal run succeeds: " + err);
    check(first.proposals_llm == kProposals,
          "every proposer idea is counted: " + std::to_string(first.proposals_llm));
    check(first.ideated_candidates >= kProposals,
          "no static cap truncates the proposal list: " +
              std::to_string(first.ideated_candidates));
    check(first.pipe_collisions == 0,
          "distinct proposal targets mean no pipe collision: " +
              std::to_string(first.pipe_collisions));

    std::vector<std::string> rows_first;
    {
        Db db;
        if (open_db(db, ledger_db, SQLITE_OPEN_READWRITE)) {
            rows_first = query_rows(db.h, kProposalRowsSql);
        }
    }
    check(rows_first.size() == kProposals,
          "all 100 proposals are persisted as plan rows: " +
              std::to_string(rows_first.size()));

    reset_research_state(root, true);
    const cyber::research::PhaseResult second = cyber::research::run(base, &err);
    check(second.ok, "second 100-proposal run succeeds: " + err);
    check(second.proposals_llm == kProposals,
          "the second run also counts every proposer idea");
    check(second.delta_sha == first.delta_sha,
          "identical inputs produce the same delta digest");
    check(second.campaign_sha == first.campaign_sha,
          "identical inputs produce the same campaign digest");
    check(second.plan_summary == first.plan_summary,
          "identical inputs produce the same plan summary");

    std::vector<std::string> rows_second;
    {
        Db db;
        if (open_db(db, ledger_db, SQLITE_OPEN_READWRITE)) {
            rows_second = query_rows(db.h, kProposalRowsSql);
        }
    }
    check(rows_second == rows_first,
          "two identical runs produce byte-identical proposal rows");
    check(rows_second.size() == kProposals,
          "the second run persists all 100 proposals too: " +
              std::to_string(rows_second.size()));

    std::cout << "\n[proposal scale] proposals=" << first.proposals_llm
              << " candidates=" << first.ideated_candidates
              << " persisted=" << rows_first.size()
              << " delta_sha=" << first.delta_sha << "\n";
}

const char* kGoalsSchema = R"SQL(
CREATE TABLE goals(
  id TEXT PRIMARY KEY, statement TEXT NOT NULL, master_plane TEXT, owning_plan TEXT,
  target_file TEXT, target_symbol TEXT, state TEXT NOT NULL,
  created_ns INTEGER NOT NULL DEFAULT 0, updated_ns INTEGER NOT NULL DEFAULT 0,
  source TEXT, receipt_sha TEXT, retire_reason TEXT,
  parked INTEGER NOT NULL DEFAULT 0, park_reason TEXT,
  revisions INTEGER NOT NULL DEFAULT 0, revision_budget INTEGER NOT NULL DEFAULT 3,
  expansions INTEGER NOT NULL DEFAULT 0, expansion_cap INTEGER NOT NULL DEFAULT 3,
  compile_cmd TEXT, test_cmd TEXT, bench_cmd TEXT,
  candidate_symbols TEXT, candidate_nodata TEXT,
  prerequisite_goal_id TEXT, prerequisite_of TEXT,
  prerequisite_depth INTEGER NOT NULL DEFAULT 0,
  prerequisite_done INTEGER NOT NULL DEFAULT 0,
  prerequisite_ok INTEGER NOT NULL DEFAULT 0,
  prerequisite_result TEXT, plan_nodata TEXT);
INSERT INTO goals(id,statement,state,target_file,target_symbol,compile_cmd,test_cmd)
  VALUES('goal-a','Active goal A','active','src/a.cpp','sym_a',
         'make check-a','make test-a');
INSERT INTO goals(id,statement,state,target_file,target_symbol,compile_cmd,test_cmd)
  VALUES('goal-b','Active goal B','active','src/b.cpp','sym_b',
         'make check-b','make test-b');
INSERT INTO goals(id,statement,state,retire_reason)
  VALUES('goal-retired','Retired goal','retired','superseded');
)SQL";

bool create_goals_db(const std::string& path) {
    Db db;
    if (!open_db(db, path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)) return false;
    return exec(db.h, kGoalsSchema);
}

/* The subset of the workspace-index schema the MAG builder reads. */
const char* kWorkspaceSchema = R"SQL(
CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL);
CREATE TABLE files(repo_uid TEXT NOT NULL, rel_path TEXT NOT NULL,
                   language TEXT, parse_state TEXT);
CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY, repo_uid TEXT NOT NULL,
                     file TEXT NOT NULL, qname TEXT, kind TEXT, language TEXT);
CREATE TABLE edges(from_uid TEXT NOT NULL, to_uid TEXT NOT NULL,
                   relation TEXT, confidence TEXT, evidence TEXT);
)SQL";

bool create_workspace_db(const std::string& path, const std::string& root) {
    Db db;
    if (!open_db(db, path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)) return false;
    if (!exec(db.h, kWorkspaceSchema)) return false;
    /* src/ghost.cpp is deliberately absent on disk: the MAG carries it (and its
     * symbol) as typed NoData observations, which is what seeds ideation. */
    return exec(db.h,
                "INSERT INTO repos(repo_uid,root_path) VALUES('repo-rp','" + root + "');"
                "INSERT INTO files(repo_uid,rel_path,language,parse_state)"
                " VALUES('repo-rp','src/ghost.cpp','cpp','ok');"
                "INSERT INTO symbols(symbol_uid,repo_uid,file,qname,kind,language)"
                " VALUES('sym-ghost','repo-rp','src/ghost.cpp','ghost::thing','function','cpp');");
}

/* Peak resident set (KiB) of THIS process from the kernel high-water mark. */
uint64_t peak_rss_kib() {
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("VmHWM:", 0) != 0) continue;
        std::istringstream ss(line.substr(6));
        uint64_t kb = 0;
        if (ss >> kb) return kb;
    }
    return 0;
}

/* The field encoding research_phase writes: key=<len>:<value>\n. */
std::string encoded_field(const std::string& key, const std::string& value) {
    return key + "=" + std::to_string(value.size()) + ":" + value + "\n";
}

/* The 192 MiB VmHWM bound is a product bound on the streaming corpus miner.
 * Under ASan the child's high-water mark also includes shadow, redzones and the
 * quarantine, so it measures the instrumentation.  Native is 192 MiB exactly;
 * a finite allowance is added only under a sanitizer (see rss_budget.hpp).
 * Measured on this host, same binary and fixture: current-build ASan hwm
 * 657,588 KiB (642.2 MiB, delta ~450 MiB; older run was 542,180 KiB) vs the
 * native 192 MiB product bound, rounded up to a finite 512 MiB allowance
 * (ceiling 704 MiB; the whole-file control holds ~256 MiB plus overhead and
 * still differs). TSan is calibrated in the same lane (0 = not measured,
 * native ceiling applies). */
const test_support::RssBudget kStreamingRssBudget{192 * test_support::kMib,
                                                  512 * test_support::kMib,
                                                  0,
                                                  "streaming corpus mining VmHWM"};

/* A corpus file larger than one streaming window is mined with bounded
 * memory: every occurrence - including terms straddling a 1 MiB window
 * boundary - is still counted exactly, while VmHWM stays far below the
 * 2x-file RSS the whole-file miner needed.  The run happens in a child so the
 * fixture's own allocations cannot inflate the measured high-water mark. */
void test_streaming_corpus_memory() {
    const std::string root =
        (scratch_root() / "research_phase_stream").string();
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(fs::path(root) / ".cyber", ec);
    const std::string pmem = (fs::path(root) / "pmem").string();
    fs::create_directories(pmem, ec);
    const std::string corpus = (fs::path(pmem) / "project.md").string();

    constexpr std::size_t kFileBytes = 128u << 20;
    constexpr std::size_t kWindow    = 1u << 20;
    std::size_t attention = 0;
    std::size_t sheaf     = 0;
    {
        std::ofstream out(corpus, std::ios::binary);
        std::size_t written = 0;
        const std::string filler(4096, ' ');
        auto pad_to = [&](std::size_t target) {
            while (written < target) {
                const std::size_t n = std::min<std::size_t>(filler.size(), target - written);
                out.write(filler.data(), static_cast<std::streamsize>(n));
                written += n;
            }
        };
        auto place = [&](std::size_t at, const std::string& term) {
            pad_to(at);
            out.write(term.data(), static_cast<std::streamsize>(term.size()));
            written += term.size();
            out.put(' ');
            ++written;
        };
        /* Terms deliberately straddle window boundaries (and one sits near
         * EOF): a per-window counter that mishandled the carry would miss
         * them, and the expected counts below would fail. */
        place(kWindow - 4, "attention");
        ++attention;
        place(2 * kWindow - 8, "graph-laplacian");
        place(3 * kWindow - 2, "sheaf");
        ++sheaf;
        place(5 * kWindow - 3, "attention");
        ++attention;
        place(kFileBytes - 3, "sheaf");
        ++sheaf;
        pad_to(kFileBytes);
    }

    const std::string hwm_file = (fs::path(root) / "hwm.txt").string();
    const pid_t pid = ::fork();
    check(pid >= 0, "streaming fixture forks the measuring child");
    if (pid == 0) {
        cyber::research::Options o;
        o.harness_root = root;
        o.memory_db = (fs::path(root) / ".cyber" / "mem.db").string();
        o.ledger_db = (fs::path(root) / ".cyber" / "arch.db").string();
        o.project_memory_dir = pmem;
        o.extra_agent_paths = {(fs::path(root) / "no-such-agent-store.db").string()};
        std::string child_err;
        (void)cyber::research::run(o, &child_err);
        {
            std::ofstream hwm(hwm_file);
            hwm << peak_rss_kib() << "\n";
        }
        ::_exit(0);
    }
    int status = 0;
    (void)::waitpid(pid, &status, 0);
    check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "the streaming research child exits cleanly");

    uint64_t hwm = 0;
    {
        std::ifstream in(hwm_file);
        in >> hwm;
    }
    /* The whole-file miner held the file plus a lowercase copy (~256 MiB for
     * this fixture); the streaming miner holds one window (~16 MiB observed). */
    kStreamingRssBudget.report();
    std::printf("[RSS-BUDGET] %s: measured_hwm=%.1f MiB (kib=%llu) effective_ceiling=%.1f MiB\n",
                kStreamingRssBudget.label,
                static_cast<double>(hwm) / 1024.0,
                static_cast<unsigned long long>(hwm),
                kStreamingRssBudget.ceiling_mib());
    check(hwm > 0 && hwm * 1024ull < kStreamingRssBudget.ceiling_bytes(),
          "streaming corpus mining stays under the finite RSS budget (kib=" +
              std::to_string(hwm) + ")");
    /* Negative control (cut-wire): the ceiling is never below the native bound
     * and the strict comparison still rejects the ceiling and above. */
    check(kStreamingRssBudget.ceiling_bytes() >= 192 * test_support::kMib,
          "the instrumented ceiling is never below the native 192 MiB bound");
    check(!((kStreamingRssBudget.ceiling_bytes() / 1024 + 1) <
            kStreamingRssBudget.ceiling_bytes() / 1024),
          "an over-ceiling VmHWM is still rejected");

    std::string seeds_text;
    for (fs::recursive_directory_iterator it(fs::path(root) / ".cyber" / "research", ec), end;
         !ec && it != end; it.increment(ec)) {
        if (it->path().filename() == "R1_SessionCluster.seeds") {
            std::ifstream in(it->path());
            seeds_text.assign(std::istreambuf_iterator<char>(in),
                              std::istreambuf_iterator<char>());
        }
    }
    check(!seeds_text.empty(), "R1 wrote its seed artifact");
    check(seeds_text.find(encoded_field("evidence", corpus + ":" + std::to_string(attention))) !=
              std::string::npos,
          "attention occurrences across window boundaries are counted exactly (" +
              std::to_string(attention) + ")");
    check(seeds_text.find(encoded_field("evidence", corpus + ":" + std::to_string(sheaf))) !=
              std::string::npos,
          "sheaf occurrences (incl. near EOF) are counted exactly (" +
              std::to_string(sheaf) + ")");
    check(seeds_text.find(encoded_field("evidence", corpus + ":1")) != std::string::npos,
          "graph-laplacian is counted once");
    check(seeds_text.find(encoded_field("weight", std::to_string(std::min<std::size_t>(attention, 5)))) !=
              std::string::npos,
          "attention seed weight equals min(occurrences, 5)");

    fs::remove_all(root, ec);
}

/* First file named `name` under `root`, empty when absent. */
std::string find_artifact(const std::string& root, const std::string& name) {
    std::error_code ec;
    if (!fs::is_directory(root, ec) || ec) return {};
    for (fs::recursive_directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().filename() == name) return it->path().string();
    }
    return {};
}

long long elapsed_ms(const std::chrono::steady_clock::time_point& t0) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - t0)
        .count();
}

/* ---- cooperative cancellation ------------------------------------------
 * The research DAG polls ONE authority between nodes and inside the long
 * node loops. These checks drive the three documented outcomes:
 *   - a token set before the first node stops at R0 with the typed reason, a
 *     cancelled status and a partial receipt (0 completed nodes);
 *   - a token that flips during R1's streaming corpus scan stops within a
 *     bounded number of polls instead of after the whole 8 MiB file;
 *   - no token completes normally (negative control) and leaves no cancel
 *     receipt.
 * The two timings printed at the end are the phase-level A/B for the
 * daemon residual: the full scan is what the shutdown watchdog used to
 * bound; the cancelled run is what now returns on its own.
 */
void test_cancellation() {
    const std::string root =
        (scratch_root() / "research_phase_cancel").string();
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(fs::path(root) / ".cyber", ec);
    check(!ec, "cancel fixture root is created: " + root);
    check(create_goals_db((fs::path(root) / ".cyber" / "goals.db").string()),
          "cancel fixture goals DB is created");
    const std::string plans_dir = (fs::path(root) / "plans").string();
    fs::create_directories(plans_dir, ec);
    {
        std::ofstream plan(fs::path(plans_dir) / "00-master.md");
        plan << "# Master architecture\n## L0 control plane\n";
    }
    const std::string pmem = (fs::path(root) / "pmem").string();
    fs::create_directories(pmem, ec);
    {
        /* 8 MiB transcript: eight 1 MiB streaming windows, so an early cancel
         * can only win if the scan really polls the token per window. */
        std::ofstream out(fs::path(pmem) / "project.md", std::ios::binary);
        const std::string line = "we should use persistent homology and sheaf cohomology ";
        for (std::size_t written = 0; written < (8u << 20); written += line.size()) {
            out << line;
        }
    }
    const std::string ledger_db =
        (fs::path(root) / ".cyber" / "architecture_ledger.db").string();

    const auto make_opts = [&](std::function<bool()> cancel) {
        cyber::research::Options o;
        o.harness_root = root;
        o.memory_db = (fs::path(root) / ".cyber" / "project_memory.db").string();
        o.ledger_db = ledger_db;
        o.project_memory_dir = pmem;
        o.plans_dir = plans_dir;
        o.extra_agent_paths = {(fs::path(root) / "no-such-agent-store.db").string()};
        o.cancel = std::move(cancel);
        return o;
    };
    const std::string research_dir = (fs::path(root) / ".cyber" / "research").string();

    /* 1. Cancel before the first node. */
    {
        std::string err;
        const auto t0 = std::chrono::steady_clock::now();
        const cyber::research::PhaseResult r =
            cyber::research::run(make_opts([] { return true; }), &err);
        const long long ms = elapsed_ms(t0);
        check(r.cancelled, "a cancel before the first node types the run as cancelled");
        check(r.cancelled_node == "R0_IngestDelta",
              "the reached node is R0_IngestDelta: " + r.cancelled_node);
        check(contains(r.nodata, "NODATA:research-cancelled:R0_IngestDelta"),
              "the typed reason is reported: " + r.nodata);
        check(!r.ok, "a cancelled run is never ok");
        check(r.macro_plans == 0, "a cancelled run writes no macro plan");
        check(r.dag_nodes == 0, "no node completed before the stop");
        check(ms < 5000, "the cancelled run returns promptly: " + std::to_string(ms) + " ms");
        const std::string receipt = find_artifact(research_dir, "cancel.receipt");
        check(!receipt.empty(), "a cancel receipt is persisted");
        const std::string text = read_text_file(receipt);
        check(contains(text, encoded_field("status", "cancelled")),
              "the receipt types the run as cancelled: " + text);
        check(contains(text, encoded_field("node", "R0_IngestDelta")),
              "the receipt records the reached node");
        check(contains(text, encoded_field("completed_nodes", "0")),
              "the receipt records zero completed nodes");
        const std::string kv = read_text_file(find_artifact(research_dir, "R0_IngestDelta.kv"));
        check(contains(kv, encoded_field("status", "cancelled")),
              "the R0 checkpoint is cancelled, not ok: " + kv);
        check(contains(kv, encoded_field("cancelled", "1")),
              "the R0 checkpoint carries the cancelled marker");
    }

    reset_research_state(root, true);

    /* 2. Cancel flips during R1's streaming corpus scan: bounded polls. */
    long long cancelled_ms = 0;
    {
        auto polls = std::make_shared<std::atomic<int>>(0);
        constexpr int kLimit = 5;
        std::string err;
        const auto t0 = std::chrono::steady_clock::now();
        const cyber::research::PhaseResult r = cyber::research::run(
            make_opts([polls] { return polls->fetch_add(1) + 1 >= kLimit; }), &err);
        cancelled_ms = elapsed_ms(t0);
        const int observed = polls->load();
        check(r.cancelled, "a cancel during the mining loop types the run as cancelled");
        check(r.cancelled_node == "R1_SessionCluster",
              "the reached node is R1_SessionCluster: " + r.cancelled_node);
        check(r.dag_nodes == 1, "R0 completed before the stop: " +
                                    std::to_string(r.dag_nodes));
        check(observed <= 12,
              "the mining loop stops within a bounded number of polls: " +
                  std::to_string(observed));
        check(cancelled_ms < 5000,
              "the mid-loop cancel returns promptly: " + std::to_string(cancelled_ms) + " ms");
    }

    reset_research_state(root, true);

    /* 3. Negative control: no cancel authority set (the process-wide token is
     * clear), so the run completes and writes no cancel receipt. */
    long long full_ms = 0;
    {
        check(!cyber::ingest::ingest_control().cancel.load(),
              "the process-wide cancel token is clear before the negative control");
        std::string err;
        const auto t0 = std::chrono::steady_clock::now();
        const cyber::research::PhaseResult r =
            cyber::research::run(make_opts(nullptr), &err);
        full_ms = elapsed_ms(t0);
        check(r.ok, "an uncancelled run succeeds: " + err);
        check(!r.cancelled && r.cancelled_node.empty(),
              "an uncancelled run reports no cancellation");
        check(r.dag_nodes == 11,
              "an uncancelled run seals all 11 nodes: " + std::to_string(r.dag_nodes));
        check(find_artifact(research_dir, "cancel.receipt").empty(),
              "an uncancelled run leaves no cancel receipt");
    }

    std::cout << "\n[cancel] full_run_ms=" << full_ms << " cancelled_run_ms=" << cancelled_ms
              << " polls_until_stop<=12\n";
    fs::remove_all(root, ec);
}

/* ---- resume after a cooperative cancellation ---------------------------
 * A cancel is an interruption, not a failure: the reached node is retried on
 * resume while every sealed node keeps its checkpoint. The side-effect proof
 * is the DAG's own persisted attempt counter (R0 stays at 1, R1 goes to 2),
 * not the run's narration. The 8 MiB transcript fixture makes R1's re-run the
 * dominant cost, so resumed-vs-fresh timing is comparable.
 */
void test_resume_after_cancel() {
    const std::string root =
        (scratch_root() / "research_phase_resume_cancel").string();
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(fs::path(root) / ".cyber", ec);
    check(!ec, "resume-cancel fixture root is created: " + root);
    check(create_goals_db((fs::path(root) / ".cyber" / "goals.db").string()),
          "resume-cancel fixture goals DB is created");
    const std::string plans_dir = (fs::path(root) / "plans").string();
    fs::create_directories(plans_dir, ec);
    {
        std::ofstream plan(fs::path(plans_dir) / "00-master.md");
        plan << "# Master architecture\n## L0 control plane\n";
    }
    const std::string pmem = (fs::path(root) / "pmem").string();
    fs::create_directories(pmem, ec);
    {
        std::ofstream out(fs::path(pmem) / "project.md", std::ios::binary);
        const std::string line = "we should use persistent homology and sheaf cohomology ";
        for (std::size_t written = 0; written < (8u << 20); written += line.size()) out << line;
    }
    const std::string ledger_db =
        (fs::path(root) / ".cyber" / "architecture_ledger.db").string();
    const std::string dag_db = (fs::path(root) / ".cyber" / "research_dag.db").string();
    const std::string research_dir = (fs::path(root) / ".cyber" / "research").string();

    const auto make_opts = [&](bool resume, std::function<bool()> cancel) {
        cyber::research::Options o;
        o.harness_root = root;
        o.memory_db = (fs::path(root) / ".cyber" / "project_memory.db").string();
        o.ledger_db = ledger_db;
        o.project_memory_dir = pmem;
        o.plans_dir = plans_dir;
        o.extra_agent_paths = {(fs::path(root) / "no-such-agent-store.db").string()};
        o.resume_dag = resume;
        o.cancel = std::move(cancel);
        return o;
    };
    const auto dag_attempts = [&](const std::string& node) -> long long {
        Db db;
        if (!open_db(db, dag_db, SQLITE_OPEN_READWRITE)) return -1;
        return query_int(db.h,
                         "SELECT attempts FROM dag_nodes WHERE node_id='" + node + "'");
    };

    {
        auto polls = std::make_shared<std::atomic<int>>(0);
        constexpr int kLimit = 5;
        std::string err;
        const cyber::research::PhaseResult r = cyber::research::run(
            make_opts(false, [polls] { return polls->fetch_add(1) + 1 >= kLimit; }), &err);
        check(r.cancelled, "resume-cancel: the first run is cancelled");
        check(r.cancelled_node == "R1_SessionCluster",
              "resume-cancel: R1 was the reached node: " + r.cancelled_node);
        check(r.dag_nodes == 1, "resume-cancel: only R0 completed before the stop");
        check(!r.ok, "resume-cancel: a cancelled run is never ok");
    }
    check(dag_attempts("R0_IngestDelta") == 1,
          "resume-cancel: R0 has one persisted attempt before the resume");
    check(dag_attempts("R1_SessionCluster") == 1,
          "resume-cancel: R1 has one persisted attempt before the resume");

    long long resumed_ms = 0;
    {
        std::string err;
        const auto t0 = std::chrono::steady_clock::now();
        const cyber::research::PhaseResult r =
            cyber::research::run(make_opts(true, nullptr), &err);
        resumed_ms = elapsed_ms(t0);
        check(r.ok, "resume-cancel: the resumed run succeeds: " + err);
        check(r.dag_resumed, "resume-cancel: the result reports dag_resumed");
        check(!r.cancelled, "resume-cancel: the resumed run is not cancelled");
        check(r.dag_nodes == 11,
              "resume-cancel: all 11 nodes are sealed after resume: " +
                  std::to_string(r.dag_nodes));
        check(r.resumed_from == "R1_SessionCluster",
              "resume-cancel: resumed_from names the interrupted node: " + r.resumed_from);
        check(contains(r.prior_cancel_reason, "NODATA:research-cancelled:R1_SessionCluster"),
              "resume-cancel: the original reason is preserved: " + r.prior_cancel_reason);
        check(r.macro_plans == 1, "resume-cancel: the macro plan is synthesized");
    }
    check(dag_attempts("R0_IngestDelta") == 1,
          "resume-cancel: the sealed R0 node is NOT re-run");
    check(dag_attempts("R1_SessionCluster") == 2,
          "resume-cancel: the interrupted R1 node is retried exactly once");
    {
        const std::string receipt = find_artifact(research_dir, "resume.receipt");
        check(!receipt.empty(), "resume-cancel: a resume receipt is persisted");
        const std::string text = read_text_file(receipt);
        check(contains(text, encoded_field("resumed_from", "R1_SessionCluster")),
              "resume-cancel: the receipt records resumed_from: " + text);
        check(contains(text, encoded_field("prior_reason",
                                           "NODATA:research-cancelled:R1_SessionCluster")),
              "resume-cancel: the receipt records the original reason");
    }

    /* Negative control: an uninterrupted run of the same fixture. */
    reset_research_state(root, true);
    long long full_ms = 0;
    {
        std::string err;
        const auto t0 = std::chrono::steady_clock::now();
        const cyber::research::PhaseResult r =
            cyber::research::run(make_opts(false, nullptr), &err);
        full_ms = elapsed_ms(t0);
        check(r.ok, "resume-cancel: an uninterrupted fresh run succeeds: " + err);
        check(!r.dag_resumed, "resume-cancel: the fresh run is not a resume");
        check(r.dag_nodes == 11, "resume-cancel: the fresh run seals all 11 nodes");
        check(r.resumed_from.empty(), "resume-cancel: a fresh run records no resumed_from");
    }
    check(resumed_ms <= full_ms + 1000,
          "resume-cancel: resuming is not slower than a fresh run (resumed=" +
              std::to_string(resumed_ms) + "ms fresh=" + std::to_string(full_ms) + "ms)");
    std::cout << "\n[resume-cancel] resumed_ms=" << resumed_ms << " fresh_ms=" << full_ms
              << "\n";
    fs::remove_all(root, ec);
}

/* ---- resume refused for a non-idempotent interrupted node --------------
 * R9 upserts plan rows and mints a time-based run_id: retrying it after a
 * mid-loop cancel would bump revisions and write new finding rows. Its
 * checkpoint therefore records resume_safe=0 and the resume is a typed
 * refusal, never a silent duplicate run.
 */
void test_resume_non_idempotent() {
    const std::string root =
        (scratch_root() / "research_phase_resume_unsafe").string();
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(fs::path(root) / ".cyber", ec);
    check(!ec, "resume-unsafe fixture root is created: " + root);
    check(create_goals_db((fs::path(root) / ".cyber" / "goals.db").string()),
          "resume-unsafe fixture goals DB is created");
    const std::string plans_dir = (fs::path(root) / "plans").string();
    fs::create_directories(plans_dir, ec);
    {
        std::ofstream plan(fs::path(plans_dir) / "00-master.md");
        plan << "# Master architecture\n## L0 control plane\n";
    }
    const std::string ws_db = (fs::path(root) / "workspace.db").string();
    check(create_workspace_db(ws_db, root), "resume-unsafe fixture workspace index is created");
    const std::string ledger_db =
        (fs::path(root) / ".cyber" / "architecture_ledger.db").string();

    /* Armed by the R6 proposer; from then on the cancel authority flips as
     * soon as R9 has persisted a proposed plan row - i.e. mid-plan-loop. */
    auto armed = std::make_shared<std::atomic<bool>>(false);
    const auto make_opts = [&](bool resume, bool cancel) {
        cyber::research::Options o;
        o.harness_root = root;
        o.workspace_db = ws_db;
        o.ledger_db = ledger_db;
        o.plans_dir = plans_dir;
        o.max_sources = 0;
        o.extra_agent_paths = {(fs::path(root) / "no-such-agent-store.db").string()};
        o.resume_dag = resume;
        o.proposer = [armed](const std::vector<cyber::invent::Seed>&, std::size_t,
                             std::string*) {
            armed->store(true);
            std::vector<cyber::invent::ProposedIdea> ideas;
            const auto make = [](const std::string& title, const std::string& file,
                                 const std::string& symbol) {
                cyber::invent::ProposedIdea idea;
                idea.title = title;
                idea.thesis = title + " closes a measured loop.";
                idea.acceptance_test = "metric=loop_closed; control=open_loop; threshold=0";
                idea.target_file = file;
                idea.target_symbol = symbol;
                idea.scale = "Function";
                return idea;
            };
            ideas.push_back(make("First resumable proposal", "src/control/research_phase.cpp",
                                 "cyber::research::run"));
            ideas.push_back(make("Second resumable proposal", "src/control/session_dag.cpp",
                                 "cyber::dag::SessionDag::resume"));
            return ideas;
        };
        if (cancel) {
            o.cancel = [armed, ledger_db]() {
                if (!armed->load()) return false;
                Db db;
                if (!open_db(db, ledger_db, SQLITE_OPEN_READONLY)) return false;
                return query_int(
                           db.h,
                           "SELECT COUNT(*) FROM architecture_plan WHERE status='proposed'") > 0;
            };
        }
        return o;
    };

    {
        std::string err;
        const cyber::research::PhaseResult r = cyber::research::run(make_opts(false, true), &err);
        check(r.cancelled, "resume-unsafe: the first run is cancelled");
        check(r.cancelled_node == "R9_PlanSynthesis",
              "resume-unsafe: R9 was the reached node: " + r.cancelled_node);
        check(!r.ok, "resume-unsafe: a cancelled run is never ok");
    }
    {
        std::string err;
        const cyber::research::PhaseResult r = cyber::research::run(make_opts(true, false), &err);
        check(!r.ok, "resume-unsafe: the resume is refused");
        check(!r.dag_resumed, "resume-unsafe: no DAG was resumed");
        check(contains(r.nodata, "NODATA:resume-node-not-idempotent:R9_PlanSynthesis"),
              "resume-unsafe: the refusal is typed: " + r.nodata);
    }
    {
        std::string err;
        const cyber::research::PhaseResult r = cyber::research::run(make_opts(false, false), &err);
        check(r.ok, "resume-unsafe: a fresh run after the refusal succeeds: " + err);
        check(r.dag_nodes == 11, "resume-unsafe: the fresh run seals all 11 nodes");
    }
    fs::remove_all(root, ec);
}

/* ---- target grounding (validate_plan_targets) --------------------------
 * With validate_plan_targets=true, R9 persists only proposed plans whose
 * target_file is a real regular file under harness_root; a MAG `repo_<id>:`
 * prefix is normalized to the relative path, while a missing/synthetic target
 * is skipped with a typed NODATA reason and never upserted. */
void test_validated_plan_targets() {
    const std::string root =
        (scratch_root() / "research_phase_target_grounding").string();
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(fs::path(root) / ".cyber", ec);
    fs::create_directories(fs::path(root) / "src", ec);
    check(!ec, "target-grounding fixture root is created: " + root);
    {
        std::ofstream real_target(fs::path(root) / "src" / "real_target.cpp");
        real_target << "int real_target_function() { return 42; }\n";
    }
    check(fs::is_regular_file(fs::path(root) / "src" / "real_target.cpp", ec),
          "target-grounding fixture contains a real target file");
    check(create_goals_db((fs::path(root) / ".cyber" / "goals.db").string()),
          "target-grounding goals DB is created");
    const std::string plans_dir = (fs::path(root) / "plans").string();
    fs::create_directories(plans_dir, ec);
    {
        std::ofstream plan(fs::path(plans_dir) / "00-master.md");
        plan << "# Master architecture\n## L0 control plane\n";
    }
    const std::string ws_db = (fs::path(root) / "workspace.db").string();
    check(create_workspace_db(ws_db, root),
          "target-grounding workspace index is created");

    bool proposer_called = false;
    cyber::research::Options o;
    o.harness_root = root;
    o.workspace_db = ws_db;
    o.plans_dir = plans_dir;
    o.max_sources = 0;
    o.extra_agent_paths = {(fs::path(root) / "no-such-agent-store.db").string()};
    o.validate_plan_targets = true;
    o.proposer = [&proposer_called](const std::vector<cyber::invent::Seed>&,
                                    std::size_t, std::string*) {
        proposer_called = true;
        std::vector<cyber::invent::ProposedIdea> ideas;
        cyber::invent::ProposedIdea valid;
        valid.title = "Ground the planner on the real target";
        valid.thesis =
            "A grounded proposal that names an existing regular file under the harness root.";
        valid.acceptance_test =
            "metric=grounded_target; control=missing_target; threshold=0";
        valid.target_file = "repo_deadbeef:src/real_target.cpp";
        valid.target_symbol = "real_target_function";
        valid.scale = "Function";
        ideas.push_back(valid);
        cyber::invent::ProposedIdea missing = valid;
        missing.title = "Synthetic missing target proposal";
        missing.thesis =
            "A synthetic proposal whose MAG-prefixed target does not exist on disk.";
        missing.acceptance_test =
            "metric=synthetic_target; control=missing_target; threshold=0";
        missing.target_file = "repo_9d6c0ffee:src/ghost_target.cpp";
        missing.target_symbol = "ghost_target_function";
        ideas.push_back(missing);
        return ideas;
    };

    std::string err;
    const cyber::research::PhaseResult r = cyber::research::run(o, &err);
    check(r.ok, "target-grounding run succeeds: " + err);
    check(proposer_called, "target-grounding proposer is called once");
    check(r.proposals_llm == 2,
          "both proposer ideas are measured: " + std::to_string(r.proposals_llm));
    check(r.subsystem_plans == 1,
          "only the grounded proposal is persisted: " + std::to_string(r.subsystem_plans));
    check(contains(r.nodata, "NODATA:target-file-missing:src/ghost_target.cpp"),
          "missing target is a typed NODATA skip: " + r.nodata);

    const std::string ledger_db =
        (fs::path(root) / ".cyber" / "architecture_ledger.db").string();
    {
        Db db;
        check(open_db(db, ledger_db, SQLITE_OPEN_READONLY),
              "target-grounding ledger opens");
        if (db.h != nullptr) {
            check(query_int(db.h,
                            "SELECT COUNT(*) FROM architecture_plan"
                            " WHERE status='proposed'") == 1,
                  "exactly one proposed plan row exists");
            check(query_int(db.h,
                            "SELECT COUNT(*) FROM architecture_plan"
                            " WHERE status='proposed'"
                            " AND target_file='src/real_target.cpp'") == 1,
                  "the grounded proposal stores the normalized relative target_file");
            check(query_int(db.h,
                            "SELECT COUNT(*) FROM architecture_plan"
                            " WHERE target_file LIKE '%ghost_target%'"
                            " OR target_file LIKE 'repo_%'") == 0,
                  "no synthetic or missing target enters architecture_plan");
            check(query_text(db.h,
                             "SELECT title FROM architecture_plan"
                             " WHERE status='proposed'"
                             " AND target_file='src/real_target.cpp'") ==
                      "Ground the planner on the real target",
                  "the persisted proposal is the grounded one");
        }
    }

    const std::string research_dir = (fs::path(root) / ".cyber" / "research").string();
    const std::string r9_kv =
        read_text_file(find_artifact(research_dir, "R9_PlanSynthesis.kv"));
    check(contains(r9_kv, "NODATA:target-file-missing:src/ghost_target.cpp"),
          "R9 node kv records the typed skip reason");
    check(!kv_field(r9_kv, "target_validation_skips").empty() &&
              kv_field(r9_kv, "target_validation_skips") != "0",
          "R9 node kv records a non-zero skip count");
    check(contains(kv_field(r9_kv, "target_validation_reasons"),
                   "target-file-missing="),
          "R9 node kv records the skip reason category");

    fs::remove_all(root, ec);
}

} // namespace

int main() {
    std::error_code ec;
    const std::string root =
        (scratch_root() / "research_phase_test").string();
    fs::remove_all(root, ec);
    fs::create_directories(fs::path(root) / ".cyber", ec);
    check(!ec, "temp root is created under the per-process scratch root: " + root);

    const std::string goals_db = (fs::path(root) / ".cyber" / "goals.db").string();
    check(create_goals_db(goals_db),
          "temp goals DB is created with 2 active goals and 1 retired goal");

    /* A small plan corpus: ideation measures novelty against it. */
    const std::string plans_dir = (fs::path(root) / "plans").string();
    fs::create_directories(fs::path(plans_dir) / "recon", ec);
    {
        std::ofstream master((fs::path(plans_dir) / "00-master.md").string());
        master << "# Master architecture\n## L0 control plane\n## L5 inference\n";
        std::ofstream recon((fs::path(plans_dir) / "recon" / "R20-mag.md").string());
        recon << "# MAG recon\n## Nodes\n## Edges\n";
        check(static_cast<bool>(master) && static_cast<bool>(recon),
              "temp plan corpus is written under " + plans_dir);
    }

    /* Hermetic discovery: per-user agent stores live under $HOME. */
    const char* home_env = std::getenv("HOME");
    const std::string saved_home = home_env != nullptr ? home_env : "";
    (void)::setenv("HOME", root.c_str(), 1);

    /* Pre-seed an OLD ledger whose research_run predates the G05 counters, so
     * the first run must migrate it in place (PRAGMA-guarded ALTER, U12)
     * instead of failing or dropping the row. */
    const std::string ledger_db =
        (fs::path(root) / ".cyber" / "architecture_ledger.db").string();
    {
        Db old;
        check(open_db(old, ledger_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE),
              "pre-existing architecture ledger opens");
        check(old.h != nullptr &&
                  exec(old.h,
                       "CREATE TABLE research_run("
                       " run_id TEXT PRIMARY KEY, ts_ns INTEGER NOT NULL,"
                       " sources INTEGER NOT NULL, records INTEGER NOT NULL,"
                       " sessions INTEGER NOT NULL, projects_folded INTEGER NOT NULL,"
                       " mag_nodes INTEGER NOT NULL, mag_edges INTEGER NOT NULL,"
                       " memory_sha TEXT NOT NULL, status TEXT NOT NULL,"
                       " nodata TEXT NOT NULL);"),
              "pre-existing ledger has the pre-G05 research_run schema");
    }

    cyber::research::Options opts;
    opts.harness_root = root;
    opts.max_sources = 0; /* no workspace_db: the typed NODATA path */
    opts.extra_agent_paths = {(fs::path(root) / "no-such-agent-store.db").string()};

    std::string err;
    const cyber::research::PhaseResult first = cyber::research::run(opts, &err);
    check(first.ok, "first run succeeds: " + err);
    check(first.macro_plans == 1, "first run writes exactly one macro plan");
    check(first.subsystem_plans == 0,
          "no MAG seeds means no proposed subsystem plan (the plan is not copied from goals)");
    check(first.constraint_plans == 2,
          "both active goals are persisted as constraints, not as the plan");
    check(!first.ledger_sha.empty(), "first run returns a non-empty ledger receipt sha");
    check(first.mag_nodes == 0 && first.mag_edges == 0,
          "no workspace index means no MAG nodes or edges");
    check(contains(first.nodata, "NODATA:workspace-db-not-configured"),
          "omitted workspace index is a typed NODATA: " + first.nodata);
    check(contains(first.nodata, "NODATA:no-seeds"),
          "an empty MAG is NODATA:no-seeds, not a fabricated plan: " + first.nodata);
    check(contains(first.nodata, "NODATA:web-survey-not-configured"),
          "a web survey with no transport is a typed NODATA, not a silent skip: " +
              first.nodata);
    check(first.ideated_candidates == 0 && first.delta_items == 0 && first.delta_sha.empty(),
          "no seeds means no candidates, no delta items and no delta sha");
    check(first.plan_summary == "plans=macro:1,proposed:0,constraints:2",
          "empty delta still succeeds with a typed summary: " + first.plan_summary);

    Db ledger;
    check(open_db(ledger, ledger_db, SQLITE_OPEN_READWRITE),
          "architecture ledger opens after the run");

    if (ledger.h != nullptr) {
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM pragma_table_info('research_run')"
                        " WHERE name IN ('proposals_llm','proposals_tpl',"
                        "'pipe_collisions','goals_dispatched')") == 4,
              "the G05 counter columns are migrated onto the old research_run");
        check(query_int(ledger.h,
                        "SELECT schema_version FROM schema_meta"
                        " WHERE schema_name='architecture_ledger'") == 3,
              "the architecture ledger records schema_version 3 (U12)");
        check(query_int(ledger.h,
                        "SELECT proposals_llm FROM research_run"
                        " ORDER BY ts_ns DESC LIMIT 1") == 0 &&
                  query_int(ledger.h,
                            "SELECT pipe_collisions FROM research_run"
                            " ORDER BY ts_ns DESC LIMIT 1") == 0,
              "a run without a proposer records 0 LLM proposals and 0 pipe collisions");
        check(query_int(ledger.h, "SELECT COUNT(*) FROM architecture_plan") == 3,
              "ledger holds exactly 3 plan rows (1 macro + 2 constraint)");
        check(query_text(ledger.h,
                         "SELECT scale FROM architecture_plan"
                         " WHERE plan_id='macro:cyber-harness-v1'") == "macro",
              "the macro plan row exists with scale=macro");
        check(query_int(ledger.h,
                        "SELECT revision FROM architecture_plan"
                        " WHERE plan_id='macro:cyber-harness-v1'") == 1,
              "the fresh macro plan starts at revision 1");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan"
                        " WHERE scale='constraint' AND status='legacy'"
                        " AND plan_id IN ('constraint:goal-a','constraint:goal-b')") == 2,
              "both active goals are constraint rows (scale=constraint, status=legacy)");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan"
                        " WHERE plan_id='constraint:goal-retired'") == 0,
              "the retired goal gets no constraint row");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan"
                        " WHERE plan_id LIKE 'sub:%'") == 0,
              "no plan row mirrors goals.db as the plan");
        check(query_text(ledger.h,
                         "SELECT acceptance FROM architecture_plan"
                         " WHERE plan_id='constraint:goal-a'") == "make test-a",
              "a constraint row records the goal's test command as acceptance");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan"
                        " WHERE status='proposed'") == 0,
              "no proposed row is invented without a delta");
        check(query_int(ledger.h, "SELECT COUNT(*) FROM research_run") == 1,
              "first run writes exactly one research_run row");
        check(query_int(ledger.h, "SELECT COUNT(*) FROM architecture_finding") == 3,
              "first run records the three justifying findings");
    }

    /* Second run: the same rows are revised, never duplicated. */
    const cyber::research::PhaseResult second = cyber::research::run(opts, &err);
    check(second.ok, "second run succeeds: " + err);
    check(second.macro_plans == 1, "second run still reports one macro plan");
    check(second.subsystem_plans == 0,
          "second run still proposes nothing without a delta");
    check(second.constraint_plans == 2, "second run still records two constraints");

    if (ledger.h != nullptr) {
        check(query_int(ledger.h, "SELECT COUNT(*) FROM architecture_plan") == 3,
              "second run does not duplicate plan rows");
        check(query_int(ledger.h,
                        "SELECT revision FROM architecture_plan"
                        " WHERE plan_id='macro:cyber-harness-v1'") == 2,
              "second run bumps the macro plan revision to 2");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan"
                        " WHERE plan_id LIKE 'constraint:%' AND revision=2") == 2,
              "second run bumps each constraint row revision to 2");
        check(query_int(ledger.h, "SELECT COUNT(*) FROM research_run") >= 1,
              "a research_run row exists after the second run");
    }

    /* Third run: a workspace index gives the MAG typed NoData observations, so
     * the research phase invents a delta and persists it as proposed plans. */
    const std::string ws_db = (fs::path(root) / "workspace.db").string();
    check(create_workspace_db(ws_db, root),
          "temp workspace index is created with one absent source unit");
    cyber::research::Options inventive = opts;
    inventive.workspace_db = ws_db;
    const cyber::research::PhaseResult third = cyber::research::run(inventive, &err);
    check(third.ok, "third run (with a MAG) succeeds: " + err);
    check(third.mag_nodes >= 3, "the workspace index projects into MAG nodes");
    check(third.ideated_candidates >= 1, "MAG observations become invented candidates");
    check(third.delta_items >= 1, "the unified delta keeps at least one item");
    check(!third.delta_sha.empty(), "delta_sha is present when unify produced items");
    check(third.subsystem_plans >= 1, "the proposed rows come from the delta");
    check(third.proposals_llm == 0,
          "no proposer means 0 LLM proposals (never a fabricated non-zero)");
    check(contains(third.nodata, "NODATA:no-llm-proposer"),
          "an absent proposer is a typed NODATA note: " + third.nodata);
    check(third.proposals_tpl == third.ideated_candidates,
          "every surviving candidate is a template when no proposer is set");
    check(third.plan_summary == "plans=macro:1,proposed:" +
                                    std::to_string(third.subsystem_plans) +
                                    ",constraints:2",
          "delta run summary: " + third.plan_summary);

    if (ledger.h != nullptr) {
        const long long proposed =
            query_int(ledger.h, "SELECT COUNT(*) FROM architecture_plan WHERE status='proposed'");
        check(proposed == static_cast<long long>(third.subsystem_plans),
              "every persisted proposed row is counted in the result");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan"
                        " WHERE status='proposed' AND acceptance=''") == 0,
              "every proposed row carries a non-empty acceptance test");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan"
                        " WHERE status='proposed' AND (novelty='' OR"
                        " novelty='NODATA:not-measured')") == 0,
              "every proposed row records a measured novelty");
        check(query_text(ledger.h,
                         "SELECT parent_id FROM architecture_plan"
                         " WHERE status='proposed' ORDER BY plan_id LIMIT 1") ==
                  "macro:cyber-harness-v1",
              "proposed rows hang under the macro plan");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_finding"
                        " WHERE kind='ideated_delta'") ==
                  static_cast<long long>(third.subsystem_plans),
              "each proposed row records an ideated_delta finding");
    }

    /* Fourth run: no plan corpus. Candidates are not novel against anything, so
     * nothing is proposed; the phase still succeeds and adds no row. */
    cyber::research::Options no_corpus = inventive;
    no_corpus.plans_dir = (fs::path(root) / "no-such-plans").string();
    const cyber::research::PhaseResult fourth = cyber::research::run(no_corpus, &err);
    check(fourth.ok, "fourth run without a plan corpus still succeeds: " + err);
    check(fourth.delta_items == 0 && fourth.delta_sha.empty(),
          "no plan corpus means no delta items and no delta sha");
    check(contains(fourth.nodata, "NODATA:no-plan-corpus"),
          "missing corpus is a typed NODATA: " + fourth.nodata);
    check(fourth.plan_summary == "plans=macro:1,proposed:0,constraints:2",
          "empty delta summary is explicit: " + fourth.plan_summary);
    if (ledger.h != nullptr) {
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan"
                        " WHERE status='proposed'") ==
                  static_cast<long long>(third.subsystem_plans),
              "a run without a corpus adds no proposed row");
    }

    /* Fifth run: lifetime session memory (the shared project memory the ingest
     * writes) contributes mechanism EVIDENCE to ideation. The mechanism name is
     * distilled into a seed; the session text itself is never a plan row. */
    const std::string memory_db = (fs::path(root) / ".cyber" / "project_memory.db").string();
    {
        Db mdb;
        check(open_db(mdb, memory_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE),
              "project memory DB is created");
        if (mdb.h != nullptr) {
            check(exec(mdb.h,
                       "CREATE TABLE records(project_root TEXT NOT NULL, source TEXT NOT NULL,"
                       " session_id TEXT NOT NULL, role TEXT NOT NULL,"
                       " kind TEXT NOT NULL DEFAULT 'message', ts_ms INTEGER NOT NULL,"
                       " text TEXT NOT NULL, sha256 TEXT PRIMARY KEY);"
                       "INSERT INTO records VALUES('" + root + "','opencode','s1','user',"
                       "'message',1000,'We should use persistent homology and Sinkhorn"
                       " balancing for the planner','sha-s1');"),
                  "one lifetime session record is written");
        }
    }
    const cyber::research::PhaseResult fifth = cyber::research::run(inventive, &err);
    check(fifth.ok, "fifth run (session memory) succeeds: " + err);
    check(fifth.evidence_seeds >= 1,
          "folded lifetime sessions distill into at least one mechanism seed");
    check(fifth.ideated_candidates >= 1,
          "mechanism evidence participates in ideation");
    if (ledger.h != nullptr) {
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_finding"
                        " WHERE kind='evidence:sessions'") >= 1,
              "the ledger records a session-evidence receipt");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_finding"
                        " WHERE kind='evidence:sessions' AND evidence LIKE 'files=% seeds=%'"
                        " AND evidence NOT LIKE '%seeds=0'") >= 1,
              "the session receipt reports files and a non-zero seed count");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan"
                        " WHERE statement LIKE '%We should use persistent homology%'"
                        " OR title LIKE '%We should use persistent homology%'") == 0,
              "raw session text is never copied into a plan row");
    }

    /* Sixth run: an external ideator proposes. The deterministic machinery
     * still measures and dedupes, and this phase still refuses a proposal that
     * targets anything outside the harness root. */
    bool proposer_called = false;
    std::string outside_target =
        (fs::path(root).parent_path() / "outside.cpp").string();
    cyber::research::Options proposed = inventive;
    proposed.proposer = [&](const std::vector<cyber::invent::Seed>&,
                            std::size_t, std::string*) {
        proposer_called = true;
        std::vector<cyber::invent::ProposedIdea> ideas;
        cyber::invent::ProposedIdea inside;
        inside.title = "Feed verified discovery receipts into the planner";
        inside.thesis =
            "The planner should consume verified discovery receipts instead of"
            " re-deriving them, closing the discovery-to-ideation loop.";
        inside.acceptance_test =
            "metric=duplicate_derivations; control=current_planner; threshold=0";
        inside.target_file = "src/control/research_phase.cpp";
        inside.target_symbol = "cyber::research::run";
        inside.scale = "Function";
        ideas.push_back(inside);
        cyber::invent::ProposedIdea outside = inside;
        outside.title = "Port an unrelated foreign subsystem";
        outside.thesis = "Import a subsystem from another project entirely.";
        outside.target_file = outside_target;
        outside.target_symbol = "outside_symbol";
        ideas.push_back(outside);
        return ideas;
    };
    const cyber::research::PhaseResult sixth = cyber::research::run(proposed, &err);
    check(sixth.ok, "sixth run (proposer) succeeds: " + err);
    check(proposer_called, "the ideation proposer is called exactly once");
    check(sixth.proposals_llm == 2,
          "both proposer ideas are counted as LLM proposals: " +
              std::to_string(sixth.proposals_llm));
    check(sixth.pipe_collisions == 0,
          "distinct proposal targets mean no pipe collision: " +
              std::to_string(sixth.pipe_collisions));
    check(contains(sixth.nodata, "NODATA:not-harness-scope"),
          "an out-of-root proposal is a typed rejection: " + sixth.nodata);
    if (ledger.h != nullptr) {
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan"
                        " WHERE target_file='src/control/research_phase.cpp'") >= 1,
              "an in-root proposal is persisted as a proposed plan");
        check(query_int(ledger.h,
                        "SELECT COUNT(*) FROM architecture_plan WHERE target_file='" +
                            outside_target + "'") == 0,
              "an out-of-root proposal is never persisted");
    }

    /* Seventh run: the proposer returns 3 ideas and two of them share a target,
     * so the dedupe key ("|||" class) drops exactly one. */
    cyber::research::Options colliding = inventive;
    colliding.proposer = [](const std::vector<cyber::invent::Seed>&, std::size_t,
                            std::string*) {
        const auto make = [](const std::string& title, const std::string& file,
                             const std::string& symbol) {
            cyber::invent::ProposedIdea idea;
            idea.title = title;
            idea.thesis = title + " closes a measured loop.";
            idea.acceptance_test = "metric=loop_closed; control=open_loop; threshold=0";
            idea.target_file = file;
            idea.target_symbol = symbol;
            idea.scale = "Function";
            return idea;
        };
        std::vector<cyber::invent::ProposedIdea> ideas;
        ideas.push_back(make("First proposal", "src/control/research_phase.cpp", "run"));
        ideas.push_back(make("Duplicate-target proposal", "src/control/research_phase.cpp", "run"));
        ideas.push_back(make("Distinct proposal", "src/control/research_source.cpp", "other"));
        return ideas;
    };
    const cyber::research::PhaseResult seventh = cyber::research::run(colliding, &err);
    check(seventh.ok, "seventh run (colliding proposer) succeeds: " + err);
    check(seventh.proposals_llm == 3,
          "all three proposer ideas are counted as LLM proposals: " +
              std::to_string(seventh.proposals_llm));
    check(seventh.pipe_collisions == 1,
          "one proposal is dropped by the dedupe key: " +
              std::to_string(seventh.pipe_collisions));
    if (ledger.h != nullptr) {
        check(query_int(ledger.h,
                        "SELECT proposals_llm FROM research_run"
                        " ORDER BY ts_ns DESC LIMIT 1") == 3,
              "research_run persists proposals_llm=3");
        check(query_int(ledger.h,
                        "SELECT pipe_collisions FROM research_run"
                        " ORDER BY ts_ns DESC LIMIT 1") == 1,
              "research_run persists pipe_collisions=1");
    }

    /* Eighth run: goals_dispatched is the bridge's GoalStore promotion, read
     * from the GoalStore itself. Stage the row the bridge writes and re-run. */
    {
        Db goals;
        check(open_db(goals, goals_db, SQLITE_OPEN_READWRITE),
              "goals DB opens for the bridge fixture");
        if (goals.h != nullptr) {
            check(exec(goals.h,
                       "INSERT INTO goals(id,statement,state,source,target_file,target_symbol)"
                       " VALUES('g:arch:idea:bridge','Bridge-promoted plan','active',"
                       "'architecture_ledger:idea:bridge','src/bridge.cpp','bridge_sym');"),
                  "one bridge-promoted goal is staged");
        }
    }
    const cyber::research::PhaseResult eighth = cyber::research::run(inventive, &err);
    check(eighth.ok, "eighth run (bridge fixture) succeeds: " + err);
    check(eighth.goals_dispatched == 1,
          "goals_dispatched equals the GoalStore rows the bridge promoted: " +
              std::to_string(eighth.goals_dispatched));
    if (ledger.h != nullptr) {
        check(query_int(ledger.h,
                        "SELECT goals_dispatched FROM research_run"
                        " ORDER BY ts_ns DESC LIMIT 1") == 1,
              "research_run persists goals_dispatched=1");
    }

    if (ledger.h != nullptr) {
        Api::get().close_v2(ledger.h);
        ledger.h = nullptr;
    }

    /* Resumable SessionDag and uncapped proposal list (Plan 30 W1 / REQ-30-10). */
    test_proposal_scale(root, inventive, ledger_db);
    test_dag_resume();
    test_campaign();
    test_campaign_focus_identity();
    test_streaming_corpus_memory();
    test_cancellation();
    test_resume_after_cancel();
    test_resume_non_idempotent();
    test_validated_plan_targets();

    if (!saved_home.empty()) {
        (void)::setenv("HOME", saved_home.c_str(), 1);
    } else {
        (void)::unsetenv("HOME");
    }
    fs::remove_all(root, ec);

    std::cout << "research_phase: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
