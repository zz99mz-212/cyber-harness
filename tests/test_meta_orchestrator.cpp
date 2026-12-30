#include "cyber/bottleneck.hpp"
#include "cyber/cellular_sheaf.hpp"
#include "cyber/corpus_seeds.hpp"
#include "cyber/core.hpp"
#include "cyber/freedom.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/macro_graph.hpp"
#include "cyber/meta_orchestrator.hpp"
#include "cyber/self_ideation.hpp"
#include "cyber/session_bus.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/taste.hpp"
#include "cyber/tournament.hpp"
#include "cyber/universal_memory.hpp"
#include "cyber/upgrade.hpp"
#include "cyber/workflow_engine.hpp"
#include "cyber/workspace_index.hpp"
#include "harness_root.hpp"
#include "scratch_root.hpp"

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <new>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

using namespace cyber::meta;

/* Defined in src/control/meta_orchestrator.cpp: the shared seed-budget policy.
 * Declared here because meta_orchestrator.hpp is not owned by this lane. */
namespace cyber::meta {
std::size_t ideation_seed_budget(std::uint64_t context_token_budget) noexcept;
std::string cap_ideation_seeds(std::vector<cyber::invent::Seed>* seeds,
                               std::size_t budget);
std::vector<std::string> filter_definable_candidates(
    const std::string& source, const std::vector<std::string>& symbols,
    std::vector<std::string>* dropped);
} // namespace cyber::meta

namespace {

/* One per-process root shared by every case in this binary; each case owns a
 * uniquely named subdirectory below it. */
const std::filesystem::path& scratch_root() {
    static const test_support::ScratchRoot root;
    return root.path();
}

std::filesystem::path scratch(const std::string& name) {
    return scratch_root() / name;
}

int g_failures = 0;

void check(bool cond, const char* what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

std::string read_file(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

WorkItem item(std::string id, std::string goal, WorkState st = WorkState::Pending) {    WorkItem w;
    w.id = std::move(id);
    w.goal_id = std::move(goal);
    w.state = st;
    return w;
}

Goal goal(std::string id) {
    Goal g;
    g.id = std::move(id);
    g.statement = "do " + g.id;
    /* Test fixture models a fully tooled goal. The Conductor now parks a goal
     * with no compile/test/bench command as NODATA:no-tooling, so tests that
     * exercise dispatch must supply tooling; tests for the parking rule build
     * a tooling-less goal explicitly. */
    g.compile_cmd = "make";
    g.test_cmd = "make test";
    g.bench_cmd = "make bench";
    return g;
}

/* Mirrors the production handoff: copy only evidenced fields into the
 * candidate, call the real 4-leg gate, then refine its refusal with the first
 * defaulted field. It never upgrades a refusal to an approval. */
UpgradeHandoff gate_handoff(cyber::upgrade::SelfUpgradeController& controller,
                            std::string* gate_code = nullptr) {
    return [&controller, gate_code](const UpgradeEvidence& ev) {
        cyber::upgrade::StagedCandidate cand;
        cand.patch_sha         = ev.patch_sha;
        cand.staging_dir       = ev.staging_dir;
        cand.build_werror_ok   = ev.build_ok;
        cand.abi_exports_match = ev.abi_ok;
        if (ev.replay_measured) {
            cand.replay_fn = [](const std::vector<cyber::upgrade::LamportCycleRecord>&) {
                cyber::upgrade::ReplayResult r;
                r.ok = true;
                return r;
            };
        }
        cand.honeypots_passed       = ev.honeypots_passed;
        cand.honeypot_fp            = ev.honeypot_fp;
        cand.mutation_kill_rate     = ev.mutation_kill_rate;
        cand.rss_delta_mib          = ev.rss_delta_mib;
        cand.csr_latency_delta_ms   = ev.csr_latency_delta_ms;
        cand.seal_overhead_delta_ms = ev.seal_overhead_delta_ms;
        /* The new gate treats a defaulted delta as NO evidence. The handoff
         * only forwards a delta as measured when the caller supplied TOST
         * evidence; otherwise the leg stays NODATA. */
        cand.tost_measured                = ev.tost_measured;
        cand.rss_delta_measured           = ev.tost_measured;
        cand.latency_delta_measured       = ev.tost_measured;
        cand.seal_overhead_delta_measured = ev.tost_measured;
        if (ev.tost_measured) cand.canary_binary = "/bin/true";

        const cyber::upgrade::UpgradeGateReport rep = controller.evaluate_and_stage(cand);
        if (gate_code) *gate_code = rep.refusal_code;

        UpgradeHandoffResult out;
        out.refusal_code = refine_upgrade_refusal(rep.refusal_code, ev);
        out.approved     = rep.swap_approved && out.refusal_code == "OK";
        out.detail       = rep.leg1_build_abi.detail;
        return out;
    };
}

/* Small MAG: a NoData root with a NoData and an Observed child of equal shape,
 * plus a Requirement neighbour. */
cyber::arch::MacroArchGraph mag_fixture() {
    using namespace cyber::arch;
    MacroArchGraph g;
    const auto node = [&g](const char* id, NodeKind kind, EvidenceState ev) {
        Node n;
        n.id = id;
        n.name = id;
        n.kind = kind;
        n.evidence = ev;
        n.master_plane = "L4";
        n.owning_plan = "07";
        std::string err;
        g.add_node(std::move(n), &err);
    };
    const auto edge = [&g](const char* from, const char* to, EdgeKind kind) {
        Edge e;
        e.from = from;
        e.to = to;
        e.kind = kind;
        std::string err;
        g.add_edge(std::move(e), &err);
    };
    node("sym:sha256", NodeKind::Symbol, EvidenceState::NoData);
    node("sym:aaaa", NodeKind::Symbol, EvidenceState::NoData);
    node("sym:bbbb", NodeKind::Symbol, EvidenceState::Observed);
    node("req:sha256-correctness", NodeKind::Requirement, EvidenceState::Reachable);
    edge("sym:sha256", "sym:aaaa", EdgeKind::DependsOn);
    edge("sym:sha256", "sym:bbbb", EdgeKind::DependsOn);
    edge("sym:sha256", "req:sha256-correctness", EdgeKind::Implements);
    return g;
}

/* Wide MAG used only to prove the Focus projection is line-bounded. */
cyber::arch::MacroArchGraph mag_wide(std::size_t fanout) {
    using namespace cyber::arch;
    MacroArchGraph g;
    Node root;
    root.id = "sym:root";
    root.name = "root";
    root.kind = NodeKind::Symbol;
    root.evidence = EvidenceState::NoData;
    root.master_plane = "L4";
    root.owning_plan = "07";
    std::string err;
    g.add_node(std::move(root), &err);
    for (std::size_t i = 0; i < fanout; ++i) {
        Node n;
        n.id = "sym:leaf" + std::to_string(i);
        n.name = n.id;
        n.kind = NodeKind::Symbol;
        n.evidence = EvidenceState::Observed;
        n.master_plane = "L4";
        n.owning_plan = "07";
        g.add_node(std::move(n), &err);
        Edge e;
        e.from = "sym:root";
        e.to = "sym:leaf" + std::to_string(i);
        e.kind = EdgeKind::DependsOn;
        g.add_edge(std::move(e), &err);
    }
    return g;
}

/* MAG helpers for the revision / failure-family tests. */
void add_mag_node(cyber::arch::MacroArchGraph& g, const char* id,
                  cyber::arch::NodeKind kind, cyber::arch::EvidenceState ev,
                  const char* file, const char* symbol, const char* plane = "L4") {
    using namespace cyber::arch;
    Node n;
    n.id = id;
    n.name = id;
    n.kind = kind;
    n.evidence = ev;
    n.master_plane = plane;
    n.owning_plan = "07";
    if (file != nullptr) n.attrs["rel_path"] = file;
    if (symbol != nullptr) n.attrs["qname"] = symbol;
    std::string err;
    g.add_node(std::move(n), &err);
}

void add_mag_edge(cyber::arch::MacroArchGraph& g, const char* from, const char* to,
                  cyber::arch::EdgeKind kind) {
    using namespace cyber::arch;
    Edge e;
    e.from = from;
    e.to = to;
    e.kind = kind;
    std::string err;
    g.add_edge(std::move(e), &err);
}

std::size_t count_lines(const std::string& text) {
    if (text.empty()) return 0;
    std::size_t lines = 1;
    for (char c : text) {
        if (c == '\n') ++lines;
    }
    return lines;
}

UpgradeEvidence full_evidence() {
    UpgradeEvidence ev;
    ev.build_ok           = true;
    ev.abi_ok             = true;
    ev.replay_measured    = true;
    ev.honeypots_passed   = 60;
    ev.honeypot_fp        = 0;
    ev.mutation_kill_rate = 0.9;
    ev.tost_measured      = true;
    return ev;
}

/* ------------------------------------------------------------------------- */
/* CW_30_15 cut-wire: free multi-file Act changeset and a preserved 2-hop MAG. */

bool contains(const std::vector<std::string>& v, const std::string& s) {
    return std::find(v.begin(), v.end(), s) != v.end();
}

std::string fixture_path(const char* name) {
    if (const char* env = std::getenv("CYBER_P30CWD_FIXTURE"); env != nullptr && *env != '\0') {
        return std::string(env);
    }
    return (std::filesystem::path(test_support::harness_root()) / "tests" / "fixtures" / name)
        .string();
}

/* The oracle compiles generated drivers that `#include "cyber/verifier.hpp"`,
 * so the harness include root must ride the compile flags. OracleOptions
 * defaults to "-Iinclude" (relative to the repo cwd); this test may run from
 * any cwd, so it spells the include dir absolutely. Dropping it turns every
 * sub-oracle compile into "cyber/verifier.hpp: No such file or directory". */
std::string oracle_compile_flags() {
    return "-std=c++23 -O2 -mavx2 -mfma -I" +
           (std::filesystem::path(test_support::harness_root()) / "include").string();
}

bool case_free_act_and_2hop_mag_preserved() {
    namespace fs = std::filesystem;
    const int before = g_failures;
    const std::string fixture = fixture_path("conductor_multifile_act_plan.json");
    std::ifstream in(fixture, std::ios::binary);
    if (!in) {
        std::fprintf(stderr, "NODATA:fixture-unreadable:%s\n", fixture.c_str());
        return false;
    }
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        std::fprintf(stderr, "NODATA:fixture-parse:%s@%zu\n",
                     cyber::json::parse_error_name(parsed.error), parsed.offset);
        return false;
    }
    const cyber::json::Value& doc = parsed.value;

    const fs::path root = scratch("p30cwd_meta");
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    /* 1. A multi-file Act changeset plan executes through the conductor DAG. */
    std::string worktree;
    cyber::json::read_string(doc, "worktree", &worktree);
    const fs::path act_root = root / (worktree.empty() ? "conductor_act" : worktree);
    fs::create_directories(act_root, ec);
    cyber::free::Policy policy;
    policy.readable_roots = {act_root.string()};
    policy.writable_roots = {act_root.string()};
    policy.allow_shell = false;
    policy.confine_shell = false;
    cyber::free::FreedomEnvelope envelope(policy);
    MetaOrchestrator orch;
    orch.set_actuator(&envelope);

    std::vector<ConductorNodeSpec> nodes;
    std::vector<std::pair<std::string, std::string>> planned_files;
    if (const cyber::json::Value* steps = doc.find("act_steps");
        steps != nullptr && steps->kind == cyber::json::Value::Kind::Array) {
        for (const cyber::json::Value& row : steps->items) {
            std::string id;
            std::string kind;
            std::string target;
            std::string payload;
            std::vector<std::string> deps;
            cyber::json::read_string(row, "id", &id);
            cyber::json::read_string(row, "action_kind", &kind);
            cyber::json::read_string(row, "target", &target);
            cyber::json::read_string(row, "payload", &payload);
            cyber::json::read_strings(row, "depends_on", &deps);
            ConductorNodeSpec n;
            n.id = id;
            n.kind = ConductorNodeKind::Act;
            n.action_kind = kind;
            n.action_target = (act_root / target).string();
            n.action_payload = payload;
            n.depends_on = deps;
            n.max_attempts = 1;
            nodes.push_back(n);
            planned_files.emplace_back(target, payload);
        }
    }
    check(nodes.size() >= 2, "fixture declares a multi-file act plan");
    ConductorDagLimits limits;
    limits.max_nodes = nodes.size();
    limits.max_parallel = 2;
    const ConductorDagResult dag = orch.run_conductor_actions(nodes, limits);
    check(dag.ran, "the act changeset DAG ran");
    check(!dag.receipt.empty(), "the act changeset produced a receipt");
    for (const auto& [target, payload] : planned_files) {
        const fs::path p = act_root / target;
        check(fs::exists(p), ("act wrote " + target).c_str());
        if (!fs::exists(p)) continue;
        const std::string got = read_file(p);
        if (payload.find("{DEPS}") != std::string::npos) {
            check(got.find("consumed:wrote") != std::string::npos,
                  "dependency data flowed into the dependent act step");
        } else {
            check(got == payload, ("act content matches for " + target).c_str());
        }
    }
    for (const ConductorNodeRecord& rec : dag.nodes) {
        check(rec.state == "Succeeded", ("conductor node succeeded: " + rec.id).c_str());
    }

    /* 2. A 2-hop MAG: the deliberator sees the full working set + Focus
     * projection, sized by the caller's budget (never a 512-token trap). */
    cyber::arch::MacroArchGraph mag;
    std::string mag_file;
    std::string mag_symbol;
    if (const cyber::json::Value* m = doc.find("mag"); m != nullptr) {
        cyber::json::read_string(*m, "target_file", &mag_file);
        cyber::json::read_string(*m, "target_symbol", &mag_symbol);
        if (const cyber::json::Value* ns = m->find("nodes");
            ns != nullptr && ns->kind == cyber::json::Value::Kind::Array) {
            for (const cyber::json::Value& row : ns->items) {
                std::string id;
                std::string name;
                std::string kind;
                std::string ev;
                std::string file;
                std::string symbol;
                cyber::json::read_string(row, "id", &id);
                cyber::json::read_string(row, "name", &name);
                cyber::json::read_string(row, "kind", &kind);
                cyber::json::read_string(row, "evidence", &ev);
                cyber::arch::Node n;
                n.id = id;
                n.name = name;
                n.kind = kind == "Symbol"        ? cyber::arch::NodeKind::Symbol
                         : kind == "Requirement" ? cyber::arch::NodeKind::Requirement
                         : kind == "Test"        ? cyber::arch::NodeKind::Test
                                                 : cyber::arch::NodeKind::Component;
                n.evidence = ev == "Observed"    ? cyber::arch::EvidenceState::Observed
                             : ev == "Reachable" ? cyber::arch::EvidenceState::Reachable
                             : ev == "Target"    ? cyber::arch::EvidenceState::Target
                                                 : cyber::arch::EvidenceState::NoData;
                n.master_plane = "L4";
                n.owning_plan = "07";
                if (cyber::json::read_string(row, "file", &file)) n.attrs["file"] = file;
                if (cyber::json::read_string(row, "symbol", &symbol)) n.attrs["symbol"] = symbol;
                std::string err;
                mag.add_node(std::move(n), &err);
                check(err.empty(), "MAG node accepted");
            }
        }
        if (const cyber::json::Value* es = m->find("edges");
            es != nullptr && es->kind == cyber::json::Value::Kind::Array) {
            for (const cyber::json::Value& row : es->items) {
                std::string from;
                std::string to;
                std::string kind;
                cyber::json::read_string(row, "from", &from);
                cyber::json::read_string(row, "to", &to);
                cyber::json::read_string(row, "kind", &kind);
                cyber::arch::Edge e;
                e.from = from;
                e.to = to;
                e.kind = kind == "Implements" ? cyber::arch::EdgeKind::Implements
                                              : cyber::arch::EdgeKind::DependsOn;
                std::string err;
                mag.add_edge(std::move(e), &err);
                check(err.empty(), "MAG edge accepted");
            }
        }
    }
    check(mag.node_count() >= 4, "fixture MAG has a 2-hop neighbourhood");

    WorldState ws;
    ws.goals = {goal("g1")};
    WorkItem wi = item("w1", "g1");
    wi.target_file = mag_file;
    wi.target_symbol = mag_symbol;
    ws.queue = {wi};
    MetaOrchestrator mo;
    std::vector<std::string> seen_ids;
    std::string seen_projection;
    uint64_t seen_budget = 0;
    mo.set_deliberator([&](const WorldState&, const cyber::arch::MacroArchGraph*,
                          const MetaDecision& policy) {
        seen_ids = policy.context_ids;
        seen_projection = policy.mag_projection;
        seen_budget = policy.context_token_budget;
        return MetaDecision{};
    });
    std::size_t budget = 0;
    cyber::json::read_size(doc, "context_token_budget", &budget);
    const MetaDecision decision = mo.step(ws, &mag, budget);
    check(decision.action == MetaAction::Dispatch, "policy still dispatches");
    check(budget > 512, "fixture budget is above the old 512 cap");
    check(seen_budget == budget,
          "the deliberator sees the caller's budget (not a trapped 512)");
    check(contains(seen_ids, "sym:grandchild"), "the 2-hop symbol reaches the deliberator");
    check(seen_projection.find("sym:grandchild") != std::string::npos,
          "the Focus projection carries the 2-hop node");
    check(seen_projection.find("edge sym:root -depends_on-> sym:child") !=
              std::string::npos,
          "the projection carries hop-1 edges");
    check(seen_projection.find("edge sym:child -depends_on-> sym:grandchild") !=
              std::string::npos,
          "the projection carries hop-2 edges");
    check(!decision.graph_self.graph_node_ids.empty(),
          "the self-model records the consulted nodes");

    /* 3. The full EngineeringContext (symbols AND edges), not only its digest,
     * reaches the synthesizer body. */
    cyber::control::EngineeringPool pool(2);
    pool.set_code_graph([&mag](const cyber::control::EngineeringTask& task) {
        cyber::control::EngineeringContext ctx;
        ctx.target_file = task.target_file;
        ctx.target_symbol = task.target_symbol;
        std::vector<std::string> seen;
        std::vector<std::pair<std::string, int>> frontier;
        for (const cyber::arch::Node* n : mag.nodes()) {
            if ((!task.target_symbol.empty() && n->name == task.target_symbol) ||
                (!task.target_file.empty() && n->name == task.target_file)) {
                if (contains(seen, n->id)) continue;
                seen.push_back(n->id);
                ctx.symbols.push_back(n->id);
                frontier.emplace_back(n->id, 0);
            }
        }
        for (std::size_t head = 0; head < frontier.size() && ctx.symbols.size() < 64;
             ++head) {
            const std::string id = frontier[head].first;
            const int depth = frontier[head].second;
            if (depth >= 2) continue;
            for (const bool outgoing : {true, false}) {
                for (const cyber::arch::Edge* e : mag.edges_of(id, outgoing)) {
                    if (ctx.edges.size() < 128) {
                        ctx.edges.push_back(e->from + " -" +
                                            cyber::arch::to_string(e->kind) + "-> " + e->to);
                    }
                    const std::string& other = e->from == id ? e->to : e->from;
                    if (contains(seen, other)) continue;
                    if (ctx.symbols.size() >= 64) continue;
                    seen.push_back(other);
                    ctx.symbols.push_back(other);
                    frontier.emplace_back(other, depth + 1);
                }
            }
        }
        std::string canon;
        for (const std::string& s : ctx.symbols) canon += s + "\n";
        canon += "--\n";
        for (const std::string& e : ctx.edges) canon += e + "\n";
        ctx.digest = canon.empty() ? std::string("NODATA:no-graph-match")
                                   : cyber::core::sha256_hex(canon);
        return ctx;
    });
    std::vector<std::string> synth_symbols;
    std::vector<std::string> synth_edges;
    std::string synth_digest;
    cyber::control::EngineeringTask synth;
    synth.id = "synthesize";
    synth.kind = "act";
    synth.target_file = mag_file;
    synth.target_symbol = mag_symbol;
    synth.run = [&](const cyber::control::EngineeringContext& ctx) {
        synth_symbols = ctx.symbols;
        synth_edges = ctx.edges;
        synth_digest = ctx.digest;
        return ctx.digest.empty() ? 1 : 0;
    };
    const std::string tid = pool.submit(std::move(synth));
    check(tid == "synthesize", "synthesizer task submitted");
    cyber::control::EngineeringOutcome outcome;
    check(pool.wait(tid, &outcome), "synthesizer task completed");
    check(outcome.state == "Succeeded", "synthesizer task succeeded");
    check(contains(synth_symbols, "sym:grandchild"),
          "the 2-hop symbol reaches the synthesizer body");
    check(synth_edges.size() >= 2, "edges reach the synthesizer body, not just the digest");
    check(!synth_digest.empty(), "the context digest is present");
    check(outcome.context_digest == synth_digest,
          "the recorded digest matches the delivered context");

    /* 4. The orchestrator's own pool path (run_once -> conductor DAG ->
     * EngineeringPool) compiles the whole EngineeringContext into conductor
     * artifacts, and a downstream Act node consumes the hop-2 symbols and
     * edges. The old bug kept only ctx.digest. */
    mo.set_engineering_pool(&pool);
    mo.set_actuator(&envelope);
    const std::string conductor_db = scratch("p30cwd_ctx_conductor.db").string();
    std::remove(conductor_db.c_str());
    ConductorDagLimits graph_limits;
    graph_limits.max_nodes = 8;
    graph_limits.max_nodes_cap = 16;
    graph_limits.max_parallel = 1;
    mo.set_conductor_dag(true, conductor_db, graph_limits);
    ConductorNodeSpec produce;
    produce.id = "graph-produce";
    produce.kind = ConductorNodeKind::Act;
    produce.action_kind = "write";
    produce.action_target = (act_root / "graph_seed.txt").string();
    produce.action_payload = "seed";
    produce.target_file = mag_file;
    produce.target_symbol = mag_symbol;
    produce.max_attempts = 1;
    ConductorNodeSpec consume;
    consume.id = "graph-consume";
    consume.kind = ConductorNodeKind::Act;
    consume.action_kind = "write";
    consume.action_target = (act_root / "graph_consumed.txt").string();
    consume.action_payload = "{DEPS}";
    consume.depends_on = {"graph-produce"};
    consume.max_attempts = 1;
    mo.enqueue_conductor_node(produce);
    mo.enqueue_conductor_node(consume);
    WorldState pool_state;
    Goal pool_goal = goal("g-pool");
    pool_state.goals = {pool_goal};
    pool_state.queue = {item("w-pool", "g-pool")};
    (void)mo.run_once(
        pool_state, [](const WorkItem&) { return MetaCycleOutcome{}; }, {}, &mag, 800);
    const std::string consumed = read_file(act_root / "graph_consumed.txt");
    /* {DEPS} strips the artifact tag: the downstream payload carries the
     * compiled context body ("symbol:...", "edge:..."). */
    check(consumed.find("symbol:sym:grandchild") != std::string::npos,
          "the hop-2 symbol is compiled into the downstream context");
    check(consumed.find("edge:sym:child -depends_on-> sym:grandchild") !=
              std::string::npos,
          "the hop-2 edge is compiled into the downstream context");
    pool.stop();

    fs::remove_all(root, ec);
    return g_failures == before;
}

/* ArchitectureLedgerBridge (REQ-30-11): one bridge tick over a temp ledger.
 *   - a validated row is promoted into the GoalStore goal set and dispatched,
 *     with proposed->promoted->dispatched recorded in plan_transitions;
 *   - a row that names neither master_plane nor owning_plan (and whose MAG
 *     anchor names neither) is refused as baseline_refused with a typed reason;
 *   - two macro proposals with empty target_file/symbol stay two goals and two
 *     work items (an empty signature never dedupes unrelated work). */
bool case_architecture_ledger_bridge() {
    namespace fs = std::filesystem;
    const int before = g_failures;
    const auto& api = cyber::sqlite::Api::get();
    const fs::path root = scratch("p30w2orc_ledger");
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / ".cyber", ec);
    const std::string ledger = (root / ".cyber" / "architecture_ledger.db").string();

    sqlite3* db = nullptr;
    if (api.open_v2(ledger.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                    nullptr) != SQLITE_OK ||
        db == nullptr) {
        std::fprintf(stderr, "NODATA:ledger-open\n");
        return false;
    }
    const auto exec = [&](const std::string& sql) {
        char* msg = nullptr;
        const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &msg);
        if (msg != nullptr) api.free(msg);
        return rc == SQLITE_OK;
    };
    const auto query_text = [&](const std::string& sql) {
        sqlite3_stmt* raw = nullptr;
        std::string out;
        if (api.prepare_v2(db, sql.c_str(), -1, &raw, nullptr) == SQLITE_OK && raw != nullptr) {
            if (api.step(raw) == SQLITE_ROW) {
                const unsigned char* t = api.column_text(raw, 0);
                if (t != nullptr) out.assign(reinterpret_cast<const char*>(t));
            }
            api.finalize(raw);
        }
        return out;
    };
    const auto query_int = [&](const std::string& sql) {
        sqlite3_stmt* raw = nullptr;
        long long out = -1;
        if (api.prepare_v2(db, sql.c_str(), -1, &raw, nullptr) == SQLITE_OK && raw != nullptr) {
            if (api.step(raw) == SQLITE_ROW) out = api.column_int64(raw, 0);
            api.finalize(raw);
        }
        return out;
    };

    check(exec("CREATE TABLE architecture_plan("
               " plan_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, scale TEXT NOT NULL,"
               " parent_id TEXT NOT NULL, title TEXT NOT NULL, statement TEXT NOT NULL,"
               " target_file TEXT NOT NULL, target_symbol TEXT NOT NULL,"
               " acceptance TEXT NOT NULL, status TEXT NOT NULL,"
               " master_plane TEXT NOT NULL DEFAULT '', owning_plan TEXT NOT NULL DEFAULT '',"
               " sha256 TEXT NOT NULL, updated_ns INTEGER NOT NULL);"),
          "temp architecture_plan schema created");
    const auto seed = [&](int rev, const char* id, const char* title, const char* statement,
                          const char* file, const char* sym, const char* plane,
                          const char* plan, int64_t ts) {
        const std::string sql =
            "INSERT INTO architecture_plan(plan_id,revision,scale,parent_id,title,statement,"
            " target_file,target_symbol,acceptance,status,master_plane,owning_plan,"
            " sha256,updated_ns) VALUES('" +
            std::string(id) + "'," + std::to_string(rev) + ",'subsystem','','" + title +
            "','" + statement + "','" + file + "','" + sym + "','cyber self-check','proposed','" +
            plane + "','" + plan + "','sha-" + id + "'," + std::to_string(ts) + ");";
        return exec(sql);
    };
    check(seed(1, "p-ok", "bridge-ok", "promote the validated row",
               "src/control/meta_orchestrator.cpp", "", "L2", "Plan 30", 1),
          "valid proposed row seeded");
    check(seed(1, "p-bad", "bridge-bad", "row with no authority", "src/control/bare.cpp", "",
               "", "", 2),
          "invalid proposed row seeded");
    check(seed(1, "p-macro-a", "macro-a", "macro proposal a", "", "", "L2", "Plan 30", 3),
          "macro proposal A seeded (empty target)");
    check(seed(1, "p-macro-b", "macro-b", "macro proposal b", "", "", "L2", "Plan 30", 4),
          "macro proposal B seeded (empty target)");

    /* MAG: one anchor that names its plane/plan, one that names neither. */
    cyber::arch::MacroArchGraph mag;
    const auto add = [&mag](const char* id, const char* file, const char* plane,
                            const char* plan) {
        using namespace cyber::arch;
        Node n;
        n.id = id;
        n.name = id;
        n.kind = NodeKind::Requirement;
        n.evidence = EvidenceState::Reachable;
        n.master_plane = plane;
        n.owning_plan = plan;
        if (file != nullptr && *file != '\0') n.attrs["rel_path"] = file;
        std::string err;
        mag.add_node(std::move(n), &err);
    };
    add("req:good", "src/control/meta_orchestrator.cpp", "L2", "Plan 30");
    /* Sorted after req:good: the empty-target macro rows anchor on the first
     * Requirement by id, and that anchor must be a valid one. */
    add("req:z-bare", "src/control/bare.cpp", "", "");

    WorldState state;
    MetaOrchestrator orchestrator;
    ContextSourceConfig cfg;
    cfg.project_memory_dir = (root / ".cyber").string();
    orchestrator.set_context_sources(cfg);
    (void)orchestrator.run_once(
        state, [](const WorkItem&) { return MetaCycleOutcome{}; }, {}, &mag, 800);

    /* 1. The validated row is promoted and dispatched with both transitions. */
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-ok'") ==
              "dispatched",
          "validated row ends dispatched");
    check(query_text("SELECT goal_id FROM architecture_plan WHERE plan_id='p-ok'") ==
              "g:arch:p-ok",
          "validated row records its GoalStore id");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-ok'"
                    " AND from_status='proposed' AND to_status='promoted'") == 1,
          "proposed->promoted recorded exactly once");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-ok'"
                    " AND from_status='promoted' AND to_status='dispatched'") == 1,
          "promoted->dispatched recorded exactly once");
    const Goal* ok = nullptr;
    for (const Goal& g : state.goals) {
        if (g.id == "g:arch:p-ok") ok = &g;
    }
    check(ok != nullptr, "validated row became a WorldState goal");
    if (ok != nullptr) {
        check(ok->master_plane == "L2" && ok->owning_plan == "Plan 30",
              "promoted goal carries the row authority");
    }

    /* 2. The row with no master_plane/owning_plan is refused, typed, not
     *    promoted under an invented default. */
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-bad'") ==
              "baseline_refused",
          "authority-less row is baseline_refused");
    const std::string refusal_reason =
        query_text("SELECT reason FROM plan_transitions WHERE plan_id='p-bad'"
                   " AND to_status='baseline_refused'");
    check(refusal_reason.rfind("NODATA:", 0) == 0,
          "the refusal carries a typed NODATA reason");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-bad'"
                    " AND to_status='promoted'") == 0,
          "the refused row was never promoted");
    bool bad_goal = false;
    for (const Goal& g : state.goals) {
        if (g.id == "g:arch:p-bad") bad_goal = true;
    }
    check(!bad_goal, "the refused row created no goal");

    /* 3. Two empty-target macro proposals are NOT deduplicated. */
    bool macro_a = false, macro_b = false;
    std::size_t macro_work_a = 0, macro_work_b = 0;
    for (const Goal& g : state.goals) {
        if (g.id == "g:arch:p-macro-a") macro_a = true;
        if (g.id == "g:arch:p-macro-b") macro_b = true;
    }
    for (const WorkItem& w : state.queue) {
        if (w.goal_id == "g:arch:p-macro-a") ++macro_work_a;
        if (w.goal_id == "g:arch:p-macro-b") ++macro_work_b;
    }
    check(macro_a && macro_b, "both empty-target macro proposals became goals");
    check(macro_work_a >= 1 && macro_work_b >= 1,
          "each empty-target macro proposal queued its own work (not deduped)");

    /* 4. The promotion is durable through the GoalStore. */
    GoalStore store((root / ".cyber" / "goals.db").string());
    std::string err;
    check(store.open(&err), "GoalStore opens");
    check(store.save(state, &err), "GoalStore saves the promoted goals");
    WorldState reloaded;
    check(store.load(reloaded, &err), "GoalStore reloads");
    bool durable = false;
    for (const Goal& g : reloaded.goals) {
        if (g.id == "g:arch:p-ok") durable = true;
    }
    check(durable, "the promoted goal is durable in the GoalStore");

    /* 4b. A nested runtime source below .cyber (the real deployment supplies
     * .cyber/evolution/prompt_memory) still resolves the repository's .cyber
     * root, so the architecture ledger bridge is actually reached. */
    {
        MetaOrchestrator nested;
        ContextSourceConfig ncfg;
        ncfg.project_memory_dir = (root / ".cyber" / "evolution" / "prompt_memory").string();
        nested.set_context_sources(ncfg);
        WorldState ns;
        (void)nested.run_once(
            ns, [](const WorkItem&) { return MetaCycleOutcome{}; }, {}, &mag, 800);
        bool bridged = false;
        for (const std::string& line : nested.ledger()) {
            if (line.find("architecture_bridge") != std::string::npos) bridged = true;
        }
        check(bridged, "nested .cyber context reaches the architecture ledger bridge");
    }

    /* 5. The release planner keeps two unsigned items from two goals distinct. */
    WorldState ws;
    Goal ga = goal("g:a");
    Goal gb = goal("g:b");
    ga.target_file.clear();
    ga.target_symbol.clear();
    gb.target_file.clear();
    gb.target_symbol.clear();
    ws.goals = {ga, gb};
    WorkItem wa = item("w:a", "g:a");
    WorkItem wb = item("w:b", "g:b");
    ws.queue = {wa, wb};
    const ReleasePlan plan = compile_release_plan(ws, nullptr, 0);
    check(plan.items.size() == 2,
          "two empty-signature plan items are not collapsed into one");

    api.close_v2(db);
    fs::remove_all(root, ec);
    return g_failures == before;
}

/* ArchitectureLedgerBridge write-back leg (Plan 30 REQ-30-11 / W2).
 *
 * The lifecycle is a strict, append-only, auditable machine:
 *   proposed -> promoted -> dispatched -> sealed | baseline_refused
 * The forward leg is covered by architecture_ledger_bridge; this case proves
 * the completion leg against a real goal outcome, on a temp
 * architecture_ledger.db + goals.db fixture:
 *   (a) a P6-sealed goal writes dispatched -> sealed with the receipt SHA and
 *       one plan_transitions row by L2_BRIDGE;
 *   (b) a refuted goal writes dispatched -> baseline_refused with the baseline
 *       record id and the recorded reason, and is never re-proposed;
 *   (c) a direct proposed -> sealed jump is refused with a typed error;
 *   (d) writing the same outcome twice yields exactly one transition row and
 *       the same final state;
 *   (e) a plan whose goal vanished stays dispatched (nothing is guessed). */
bool case_architecture_ledger_lifecycle() {
    namespace fs = std::filesystem;
    const int before = g_failures;
    const auto& api = cyber::sqlite::Api::get();
    const fs::path root = scratch("p30w2orc_lifecycle");
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / ".cyber", ec);
    const std::string ledger = (root / ".cyber" / "architecture_ledger.db").string();

    sqlite3* db = nullptr;
    if (api.open_v2(ledger.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                    nullptr) != SQLITE_OK ||
        db == nullptr) {
        std::fprintf(stderr, "NODATA:ledger-open\n");
        return false;
    }
    const auto exec = [&](const std::string& sql) {
        char* msg = nullptr;
        const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &msg);
        if (msg != nullptr) api.free(msg);
        return rc == SQLITE_OK;
    };
    const auto query_text = [&](const std::string& sql) {
        sqlite3_stmt* raw = nullptr;
        std::string out;
        if (api.prepare_v2(db, sql.c_str(), -1, &raw, nullptr) == SQLITE_OK && raw != nullptr) {
            if (api.step(raw) == SQLITE_ROW) {
                const unsigned char* t = api.column_text(raw, 0);
                if (t != nullptr) out.assign(reinterpret_cast<const char*>(t));
            }
            api.finalize(raw);
        }
        return out;
    };
    const auto query_int = [&](const std::string& sql) {
        sqlite3_stmt* raw = nullptr;
        long long out = -1;
        if (api.prepare_v2(db, sql.c_str(), -1, &raw, nullptr) == SQLITE_OK && raw != nullptr) {
            if (api.step(raw) == SQLITE_ROW) out = api.column_int64(raw, 0);
            api.finalize(raw);
        }
        return out;
    };

    check(exec("CREATE TABLE architecture_plan("
               " plan_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, scale TEXT NOT NULL,"
               " parent_id TEXT NOT NULL, title TEXT NOT NULL, statement TEXT NOT NULL,"
               " target_file TEXT NOT NULL, target_symbol TEXT NOT NULL,"
               " acceptance TEXT NOT NULL, status TEXT NOT NULL,"
               " master_plane TEXT NOT NULL DEFAULT '', owning_plan TEXT NOT NULL DEFAULT '',"
               " sha256 TEXT NOT NULL, updated_ns INTEGER NOT NULL);"),
          "temp architecture_plan schema created");
    const auto seed = [&](const char* id, const char* status, int64_t ts) {
        const std::string sql =
            "INSERT INTO architecture_plan(plan_id,revision,scale,parent_id,title,statement,"
            " target_file,target_symbol,acceptance,status,master_plane,owning_plan,"
            " sha256,updated_ns) VALUES('" +
            std::string(id) + "',1,'subsystem','','" + id + "','drive " + id +
            "','src/control/meta_orchestrator.cpp','','cyber self-check','" + status +
            "','L2','Plan 30','sha-" + id + "'," + std::to_string(ts) + ");";
        return exec(sql);
    };
    check(seed("p-seal", "dispatched", 1), "sealed scenario seeded");
    check(seed("p-refuse", "dispatched", 2), "refused scenario seeded");
    check(seed("p-vanish", "dispatched", 3), "vanished-goal scenario seeded");
    check(seed("p-illegal", "proposed", 4), "illegal-jump scenario seeded");
    check(seed("p-inflight", "dispatched", 5), "in-flight scenario seeded");
    check(seed("p-noreceipt", "dispatched", 6), "seal-claim-without-receipt seeded");
    check(seed("p-repropose", "proposed", 7), "already-refuted scenario seeded");

    WorldState state;
    const auto add_goal = [&state](const std::string& id, GoalState gs,
                                   const std::string& receipt, const std::string& retire) {
        Goal g = goal(id);
        g.state = gs;
        g.receipt_sha = receipt;
        g.retire_reason = retire;
        if (gs == GoalState::Retired) {
            g.parked = true;
            g.park_reason = retire.empty() ? std::string("retired") : retire;
        }
        state.goals.push_back(std::move(g));
    };
    add_goal("g:arch:p-seal", GoalState::Retired, "sha-seal-1", "sealed receipt=sha-seal-1");
    add_goal("g:arch:p-refuse", GoalState::Retired, "", "RED:baseline-mismatch");
    /* no goal for p-vanish: it vanished */
    add_goal("g:arch:p-illegal", GoalState::Retired, "sha-illegal",
             "sealed receipt=sha-illegal");
    add_goal("g:arch:p-inflight", GoalState::Active, "", "");
    add_goal("g:arch:p-noreceipt", GoalState::Retired, "", "sealed receipt=");
    add_goal("g:arch:p-repropose", GoalState::Retired, "", "RED:no-oracle");

    WorkItem refused = item("w:g:arch:p-refuse", "g:arch:p-refuse", WorkState::Escalated);
    refused.last_reason = "NODATA:no-oracle:sym";
    WorkItem live = item("w:g:arch:p-inflight", "g:arch:p-inflight");
    state.queue = {refused, live};

    MetaOrchestrator orchestrator;
    ContextSourceConfig cfg;
    cfg.project_memory_dir = (root / ".cyber").string();
    orchestrator.set_context_sources(cfg);
    const auto runner = [](const WorkItem&) { return MetaCycleOutcome{}; };

    (void)orchestrator.run_once(state, runner, {}, nullptr, 800);

    /* (a) dispatched -> sealed with the P6 receipt. */
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-seal'") ==
              "sealed",
          "(a) a P6-sealed goal seals the plan");
    check(query_text("SELECT receipt_sha256 FROM architecture_plan WHERE plan_id='p-seal'") ==
              "sha-seal-1",
          "(a) the seal carries the receipt SHA");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-seal'"
                    " AND from_status='dispatched' AND to_status='sealed'"
                    " AND actor_plane='L2_BRIDGE' AND receipt_sha256='sha-seal-1'") == 1,
          "(a) exactly one dispatched->sealed row, actor L2_BRIDGE");

    /* (b) dispatched -> baseline_refused with the baseline id/reason. */
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-refuse'") ==
              "baseline_refused",
          "(b) a refuted goal refuses the baseline");
    check(query_text("SELECT reason FROM plan_transitions WHERE plan_id='p-refuse'"
                     " AND to_status='baseline_refused'") == "NODATA:no-oracle:sym",
          "(b) the refusal carries the recorded reason");
    check(query_text("SELECT receipt_sha256 FROM plan_transitions WHERE plan_id='p-refuse'"
                     " AND to_status='baseline_refused'")
                  .rfind("baseline:g:arch:p-refuse:", 0) == 0,
          "(b) the refusal links the baseline record id");

    /* (b) an already-refuted plan is not re-proposed. */
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-repropose'") ==
              "baseline_refused",
          "(b) an already-refuted plan is refused, not re-proposed");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-repropose'"
                    " AND to_status IN ('promoted','dispatched')") == 0,
          "(b) a refuted plan is never promoted/dispatched again");

    /* (c) a direct proposed -> sealed jump is refused with a typed error. */
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-illegal'") ==
              "baseline_refused",
          "(c) the illegal jump is refused");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-illegal'"
                    " AND to_status='sealed'") == 0,
          "(c) no proposed->sealed transition row exists");
    check(query_text("SELECT reason FROM plan_transitions WHERE plan_id='p-illegal'"
                     " AND to_status='baseline_refused'")
                  .rfind("NODATA:illegal-transition:proposed->sealed", 0) == 0,
          "(c) the refusal is a typed error naming the jump");

    /* (e) a vanished goal stays dispatched; nothing is guessed. */
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-vanish'") ==
              "dispatched",
          "(e) a vanished goal leaves the plan dispatched");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-vanish'") == 0,
          "(e) no seal/refusal is invented for a vanished goal");

    /* In-flight work and a seal claim without a receipt never advance. */
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-inflight'") ==
              "dispatched",
          "in-flight work stays dispatched");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-inflight'") == 0,
          "in-flight work writes no transition");
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-noreceipt'") ==
              "dispatched",
          "a seal claim without a receipt is not a seal");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-noreceipt'") == 0,
          "no receipt, no transition");

    /* (d) Idempotence: drain the same outcomes a second time. */
    (void)orchestrator.run_once(state, runner, {}, nullptr, 800);
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-seal'") ==
              "sealed",
          "(d) the second write keeps the final state");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-seal'") == 1,
          "(d) the second seal write adds no transition row");
    check(query_int("SELECT COUNT(*) FROM plan_transitions WHERE plan_id='p-refuse'") == 1,
          "(d) the second refusal write adds no transition row");
    check(query_text("SELECT status FROM architecture_plan WHERE plan_id='p-refuse'") ==
              "baseline_refused",
          "(d) the second refusal keeps the state");

    /* The lifecycle is durable through the GoalStore (goals.db). */
    GoalStore store((root / ".cyber" / "goals.db").string());
    std::string err;
    check(store.open(&err), "GoalStore opens");
    check(store.save(state, &err), "GoalStore saves the lifecycle goals");
    WorldState reloaded;
    check(store.load(reloaded, &err), "GoalStore reloads");
    bool sealed_durable = false;
    for (const Goal& g : reloaded.goals) {
        if (g.id == "g:arch:p-seal" && g.receipt_sha == "sha-seal-1") sealed_durable = true;
    }
    check(sealed_durable, "the sealed goal's receipt is durable in the GoalStore");

    std::printf("architecture_lifecycle transitions=%lld sealed=%lld refused=%lld\n",
                query_int("SELECT COUNT(*) FROM plan_transitions"),
                query_int("SELECT COUNT(*) FROM plan_transitions WHERE to_status='sealed'"),
                query_int("SELECT COUNT(*) FROM plan_transitions WHERE to_status='baseline_refused'"));

    api.close_v2(db);
    fs::remove_all(root, ec);
    return g_failures == before;
}

/* Ideation seed budget (Plan 30 / REQ-30-10 P45): the harvest and the
 * Conductor's invent() call are bounded only by the model-window-derived
 * budget, and a finite budget that drops work leaves a receipt. */
bool case_ideation_seed_budget_dynamic() {
    const int before = g_failures;

    /* 0 = unbounded; a positive window always admits at least one seed and
     * the allowance grows with the window. */
    check(ideation_seed_budget(0) == 0, "zero context budget means unbounded");
    check(ideation_seed_budget(1) >= 1, "a tiny window still admits one seed");
    check(ideation_seed_budget(4096) >= ideation_seed_budget(1024),
          "the seed budget grows with the model window");

    /* 100 prompt themes -> 100 seeds. */
    std::vector<cyber::invent::PromptTheme> themes;
    for (int i = 0; i < 100; ++i) {
        cyber::invent::PromptTheme t;
        t.title = "theme-" + std::to_string(i);
        t.domain = "control";
        t.evidence = "history:" + std::to_string(i);
        themes.push_back(std::move(t));
    }
    std::vector<cyber::invent::Seed> theme_seeds =
        cyber::invent::collect_prompt_theme_seeds(themes);
    check(theme_seeds.size() == 100, "100 themes yield 100 seeds before the budget");
    check(cap_ideation_seeds(&theme_seeds, 0).empty(),
          "an unbounded budget drops no theme seed");
    check(theme_seeds.size() == 100, "all 100 theme seeds reach downstream");

    /* 200 mechanism hits -> 200 seeds. */
    std::vector<cyber::corpus::MechanismHit> hits;
    for (int i = 0; i < 200; ++i) {
        cyber::corpus::MechanismHit h;
        h.id = "mech:c" + std::to_string(i) + ":control";
        h.discipline = "control";
        h.source = "src/control/fixture.cpp";
        h.concept_name = "concept-" + std::to_string(i);
        h.math_core = "core";
        h.maturity = "research";
        h.occurrences = 1;
        hits.push_back(std::move(h));
    }
    std::vector<cyber::invent::Seed> hit_seeds =
        cyber::corpus::to_invention_seeds(hits, 0);
    check(hit_seeds.size() == 200, "200 mechanism hits yield 200 seeds before the budget");
    check(cap_ideation_seeds(&hit_seeds, 0).empty(),
          "an unbounded budget drops no mechanism seed");
    check(hit_seeds.size() == 200, "all 200 mechanism seeds reach downstream");

    /* A tight configured budget keeps exactly that many and names the rest. */
    std::vector<cyber::invent::Seed> tight_themes =
        cyber::invent::collect_prompt_theme_seeds(themes);
    const std::string theme_receipt = cap_ideation_seeds(&tight_themes, 10);
    check(tight_themes.size() == 10, "a budget of 10 keeps exactly 10 theme seeds");
    check(theme_receipt.find("NODATA:seed-budget-dropped:90") != std::string::npos,
          "the theme overflow receipt names the 90 dropped seeds");
    check(theme_receipt.find("@max:10") != std::string::npos,
          "the theme overflow receipt names the cap");

    std::vector<cyber::invent::Seed> tight_hits =
        cyber::corpus::to_invention_seeds(hits, 0);
    const std::string hit_receipt = cap_ideation_seeds(&tight_hits, 10);
    check(tight_hits.size() == 10, "a budget of 10 keeps exactly 10 mechanism seeds");
    check(hit_receipt.find("NODATA:seed-budget-dropped:190") != std::string::npos,
          "the mechanism overflow receipt names the 190 dropped seeds");

    /* The Conductor applies the same budget at its invent() call. One token
     * resolves to the minimum allowance of one seed, so 199 of 200 are named. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1", WorkState::Abandoned)};
        auto mag = mag_fixture();
        MetaOrchestrator o;
        std::vector<cyber::invent::Seed> seeds =
            cyber::corpus::to_invention_seeds(hits, 0);
        std::vector<std::string> sigs;
        const auto d = o.run_once(s, {}, {}, &mag, 1, &seeds, &sigs);
        check(d.reason.find("NODATA:seed-budget-dropped:199@max:1") !=
                  std::string::npos,
              "run_once records the invent overflow receipt");
    }

    std::printf("ideation_budget themes=100->%zu hits=200->%zu tight=%zu/%zu\n",
                theme_seeds.size(), hit_seeds.size(), tight_themes.size(),
                tight_hits.size());
    return g_failures == before;
}

} // namespace

/* ============================================================================
 * Homeostatic adaptation wired through run_once
 * ========================================================================== */
bool case_homeostasis_wiring() {
    const int before_checks = g_failures;
    using cyber::control::HomeostasisConfig;
    using cyber::control::HomeostasisParams;

    const auto params_equal = [](const HomeostasisParams& a, const HomeostasisParams& b) {
        return a.exploration == b.exploration && a.width == b.width && a.depth == b.depth &&
               a.temperature == b.temperature;
    };
    const auto knobs_equal = [&](const HomeostasisKnobs& a, const HomeostasisKnobs& b) {
        return a.exploration == b.exploration && a.width == b.width && a.depth == b.depth &&
               a.temperature == b.temperature;
    };
    const auto counts = [](const std::string& text, const std::string& needle) {
        std::size_t n = 0;
        for (std::size_t at = text.find(needle); at != std::string::npos;
             at = text.find(needle, at + needle.size())) {
            ++n;
        }
        return n;
    };

    const auto failing_runner = [](const WorkItem&) {
        MetaCycleOutcome out;
        out.reason = "NODATA:probe";
        return out;
    };
    const auto sealing_runner = [](const WorkItem&) {
        MetaCycleOutcome out;
        out.sealed = true;
        out.receipt_sha = "r-homeostasis";
        out.reason = "P7_SEALED";
        return out;
    };

    const auto two_item_world = [](WorldState& s) {
        Goal ga = goal("g-a");
        ga.target_file = "src/control/alpha.cpp";
        Goal gb = goal("g-b");
        gb.target_file = "src/control/beta.cpp";
        s.goals = {ga, gb};
        WorkItem wa = item("w-a", "g-a");
        wa.target_file = ga.target_file;
        WorkItem wb = item("w-b", "g-b");
        wb.target_file = gb.target_file;
        /* A sealed sibling on the same file lifts w-a's selection score by 4,
         * so the candidate spread is a real, non-zero measurement. */
        WorkItem sealed = item("w-sealed", "g-a", WorkState::Sealed);
        sealed.target_file = ga.target_file;
        sealed.target_symbol = "other";
        s.queue = {wa, wb, sealed};
    };

    /* 1. A cycle applies a receipted step and persists it. */
    {
        WorldState s;
        two_item_world(s);
        s.bandit.arms["module:src/control"] = BanditArm{2, 1.0};
        s.bandit.arms["module:src/kg"] = BanditArm{1, 0.0};
        s.bandit.total_pulls = 3;

        const std::string path = scratch("meta_homeostasis_apply.jsonl").string();
        std::remove(path.c_str());
        std::remove((path + ".homeostasis.jsonl").c_str());

        MetaOrchestrator o(path);
        o.set_head_sha("0123456789abcdef0123456789abcdef01234567");
        BanditConfig cfg;
        cfg.exploration = 0.0;
        o.set_bandit_config(cfg);
        const HomeostasisKnobs before = o.homeostasis_knobs();

        (void)o.run_once(s, failing_runner);

        const auto& r = o.last_homeostasis();
        check(r.has_value(), "a cycle produces a homeostasis record");
        if (!r) return g_failures == before_checks;

        check(r->signals.failure_rate == 1.0, "failure rate is this cycle's failed/attempted");
        check(r->signals.archive_occupancy ==
                  2.0 / static_cast<double>(kBanditArmCap),
              "archive occupancy is the bandit ledger fraction");
        /* After the failed attempt the head keeps the sealed-sibling bonus (+4)
         * but pays the self-failure penalty (-2); the other candidate is 0. */
        check(r->signals.score_spread == 2.0, "score spread is max-min candidate score");
        check(r->signal_nodata.find("NODATA:obstruction:no-mag") != std::string::npos,
              "absent MAG is a typed obstruction NODATA");
        check(r->signals.obstruction_energy == 0.0,
              "absent MAG is never an invented obstruction");
        check(r->head_sha == "0123456789abcdef0123456789abcdef01234567",
              "the supplied head sha is recorded verbatim");
        check(r->receipt_sha256.size() == 64, "the receipt carries a 64-hex digest");
        check(r->guard_verdict == "ACCEPT", "a first cycle accepts its step");
        check(!knobs_equal(before, o.homeostasis_knobs()),
              "an accepted step moves the pipeline knobs");
        check(o.bandit_config().exploration == o.homeostasis_knobs().exploration,
              "the bandit UCB coefficient mirrors the applied exploration");

        const std::string ledger = read_file(path + ".homeostasis.jsonl");
        check(counts(ledger, "\"cycle_id\":") == 1, "one durable receipt line is written");
        check(counts(ledger, r->receipt_sha256) == 1, "the persisted line carries the receipt");
        check(ledger.find("\"head_sha\":\"0123456789abcdef") != std::string::npos,
              "the persisted line carries the head sha");
        check(o.homeostasis_receipts() == 1, "the receipt counter matches the ledger");
    }

    /* 2. Negative control: a frozen controller leaves every knob bit-identical. */
    {
        WorldState s;
        two_item_world(s);
        HomeostasisConfig frozen;
        frozen.enabled = false;
        frozen.base = HomeostasisParams{0.5, 64.0, 8.0, 0.2};
        MetaOrchestrator o(scratch("meta_homeostasis_frozen.jsonl").string());
        o.set_homeostasis_config(frozen);
        BanditConfig cfg;
        cfg.exploration = 0.5;
        o.set_bandit_config(cfg);
        const HomeostasisKnobs before = o.homeostasis_knobs();

        (void)o.run_once(s, failing_runner);
        const auto& r = o.last_homeostasis();
        check(r.has_value() && r->reason == "FROZEN:cutwire", "the cut-wire is recorded");
        check(r.has_value() && params_equal(r->new_params, r->old_params),
              "a frozen step returns bit-identical params");
        check(knobs_equal(before, o.homeostasis_knobs()), "a frozen step moves no knob");
        check(o.homeostasis_knobs().width == frozen.base.width &&
                  o.homeostasis_knobs().depth == frozen.base.depth &&
                  o.homeostasis_knobs().temperature == frozen.base.temperature,
              "a frozen controller restores the configured defaults exactly");
        check(o.bandit_config().exploration == before.exploration,
              "a frozen step leaves the bandit coefficient untouched");
    }

    /* 3. A Lyapunov-refused step changes nothing and is recorded. */
    {
        HomeostasisConfig cfg;
        cfg.target_failure_rate = 1.0; /* a failing cycle is "at target" */
        MetaOrchestrator o(scratch("meta_homeostasis_lyapunov.jsonl").string());
        o.set_homeostasis_config(cfg);

        /* Calm cycle establishes a low V reference. */
        WorldState calm;
        two_item_world(calm);
        (void)o.run_once(calm, sealing_runner);

        /* Storm cycle: failure + empty archive + wide candidate spread. V rises
         * and the temperature excitation is predicted to raise it further. */
        WorldState storm;
        two_item_world(storm);
        const HomeostasisKnobs before = o.homeostasis_knobs();
        (void)o.run_once(storm, failing_runner);

        const auto& r = o.last_homeostasis();
        check(r.has_value() && r->guard_verdict == "REFUSE:lyapunov-rise",
              "a predicted V rise is refused");
        check(r.has_value() && knobs_equal(r->applied, before),
              "a refused step applies no knob");
        check(r.has_value() && params_equal(r->new_params, r->old_params),
              "a refused step returns bit-identical params");
        check(knobs_equal(before, o.homeostasis_knobs()), "a refused step moves no knob");
    }

    /* 4. Obstruction is derived from the sheaf when reachable, never invented. */
    {
        WorldState s;
        two_item_world(s);
        auto mag = mag_fixture();
        const cyber::kg::SheafCohomologyReport expected =
            cyber::kg::compute_mag_cohomology(mag);

        MetaOrchestrator o(scratch("meta_homeostasis_sheaf.jsonl").string());
        (void)o.run_once(s, failing_runner, {}, &mag, 800);
        const auto& r = o.last_homeostasis();
        check(r.has_value(), "the sheaf cycle records a receipt");
        if (r) {
            if (expected.nodata_reason.empty() && !expected.h1_clamped) {
                check(r->signals.obstruction_energy ==
                          static_cast<double>(expected.dim_h1),
                      "obstruction energy equals the solved sheaf H1");
            } else {
                check(r->signals.obstruction_energy == 0.0,
                      "an unsolved sheaf is zero energy");
                check(!r->signal_nodata.empty(), "an unsolved sheaf keeps a typed reason");
            }
        }
    }

    /* 5. Bounds hold: a tight floor/ceiling clamps every applied knob. */
    {
        WorldState s;
        two_item_world(s);
        HomeostasisConfig cfg;
        cfg.base = HomeostasisParams{0.15, 11.0, 2.5, 0.055};
        cfg.floor = HomeostasisParams{0.10, 10.0, 2.0, 0.05};
        cfg.ceiling = HomeostasisParams{0.20, 12.0, 3.0, 0.06};
        cfg.max_step = HomeostasisParams{1.0, 100.0, 100.0, 1.0};
        MetaOrchestrator o(scratch("meta_homeostasis_bounds.jsonl").string());
        o.set_homeostasis_config(cfg);
        (void)o.run_once(s, failing_runner);
        const HomeostasisKnobs knobs = o.homeostasis_knobs();
        check(knobs.exploration >= cfg.floor.exploration &&
                  knobs.exploration <= cfg.ceiling.exploration,
              "every applied exploration stays inside [floor, ceiling]");
        check(knobs.width >= cfg.floor.width && knobs.width <= cfg.ceiling.width,
              "every applied width stays inside [floor, ceiling]");
        check(knobs.depth >= cfg.floor.depth && knobs.depth <= cfg.ceiling.depth,
              "every applied depth stays inside [floor, ceiling]");
        check(knobs.temperature >= cfg.floor.temperature &&
                  knobs.temperature <= cfg.ceiling.temperature,
              "every applied temperature stays inside [floor, ceiling]");
    }

    /* 6. A fixed-temperature provider is typed on the receipt, not ignored. */
    {
        WorldState s;
        two_item_world(s);
        const std::string path = scratch("meta_homeostasis_fixed_temp.jsonl").string();
        std::remove(path.c_str());
        std::remove((path + ".homeostasis.jsonl").c_str());
        MetaOrchestrator o(path);
        o.set_homeostasis_temperature_applicable(false);
        (void)o.run_once(s, failing_runner);
        const auto& r = o.last_homeostasis();
        check(r.has_value() &&
                  r->consumer_nodata ==
                      "NODATA:not-applicable:temperature-fixed-at-1",
              "a fixed-temperature provider is typed N/A on the receipt");
        const std::string ledger = read_file(path + ".homeostasis.jsonl");
        check(ledger.find("NODATA:not-applicable:temperature-fixed-at-1") !=
                  std::string::npos,
              "the typed N/A is persisted in the cycle receipt");
    }

    /* 7. A WAL-backed run is the single authority (REQ-35-20). The legacy
     * sidecar is imported exactly once, never appended to, and a later edit of
     * it cannot override the WAL. */
    {
        WorldState s;
        two_item_world(s);
        const std::string path = scratch("meta_homeostasis_wal.jsonl").string();
        const std::string sidecar = path + ".homeostasis.jsonl";
        std::remove(path.c_str());
        std::remove(sidecar.c_str());
        {
            std::ofstream legacy(sidecar, std::ios::app);
            legacy << "{\"cycle_id\":\"legacy-1\",\"reason\":\"IMPORTED\"}\n";
        }
        const std::string legacy_before = read_file(sidecar);

        cyber::storage::FrontierWalStore wal;
        std::string werr;
        const std::string wal_path = scratch("meta_homeostasis_wal.db").string();
        std::remove(wal_path.c_str());
        std::remove((wal_path + "-wal").c_str());
        std::remove((wal_path + "-shm").c_str());
        check(wal.open(wal_path, false, &werr),
              ("frontier WAL opens: " + werr).c_str());

        MetaOrchestrator o(path);
        o.set_frontier_wal(&wal);
        check(o.ledger().empty(),
              "the legacy sidecar is not replayed as the meta-decision ledger");
        (void)o.run_once(s, failing_runner);
        const auto& r = o.last_homeostasis();
        check(r.has_value() && r->authority == "wal:homeostasis_ticks",
              "a WAL-backed cycle names the WAL authority");
        check(r.has_value() && r->legacy_import == "imported:1",
              "the legacy sidecar is imported exactly once");
        check(read_file(sidecar) == legacy_before,
              "a WAL-backed run appends nothing to the legacy sidecar");
        bool imported_row = false;
        for (const auto& row : wal.read_receipts("homeostasis_ticks", 100)) {
            if (row.payload_json.find("legacy-1") != std::string::npos) imported_row = true;
        }
        check(imported_row, "the legacy row is present in homeostasis_ticks");
        const int64_t rows_after_first = wal.row_count("homeostasis_ticks");
        const auto marker_first = wal.get_kv("preset_bandit_state", "homeostasis_legacy_import");
        check(marker_first.has_value(), "the migration marker is persisted");

        /* Forge a line: the marker must prevent a second import. */
        {
            std::ofstream legacy(sidecar, std::ios::app);
            legacy << "{\"cycle_id\":\"forged\",\"reason\":\"FORGED\"}\n";
        }
        (void)o.run_once(s, failing_runner);
        const auto& r2 = o.last_homeostasis();
        check(r2.has_value() && r2->legacy_import == "skipped:already-imported",
              "a second WAL cycle does not re-import the sidecar");
        check(wal.row_count("homeostasis_ticks") == rows_after_first + 1,
              "only the new tick is written, never the forged sidecar line");
        check(read_file(sidecar) == legacy_before +
                                        "{\"cycle_id\":\"forged\",\"reason\":\"FORGED\"}\n",
              "the WAL-backed run still appends nothing to the sidecar");
        const auto marker_second = wal.get_kv("preset_bandit_state", "homeostasis_legacy_import");
        check(marker_second.has_value() && marker_first.has_value() &&
                  marker_second->value_json == marker_first->value_json,
              "the forged sidecar cannot change the import marker");
        check(marker_second.has_value() &&
                  marker_second->value_json.find(cyber::core::sha256_hex(legacy_before)) !=
                      std::string::npos,
              "the marker pins the original sidecar digest, not the forged one");
        wal.close();
    }

    return g_failures == before_checks;
}

/* The daemon's opt-in workflow tick dispatches through this same typed entry
 * point: an empty request is a receipted NODATA, never a fabricated OK. */
bool case_workflow_tick_dispatch() {
    const int before = g_failures;
    cyber::workflow::WorkflowRequest req;
    req.id = cyber::workflow::WorkflowId::W01_EpistemicSynthesis;
    const cyber::workflow::WorkflowReceipt r = cyber::workflow::dispatch_workflow(req);
    check(!r.ok, "an evidence-free workflow is not OK");
    check(r.verdict == "NODATA:epistemic-no-evidence",
          "an evidence-free workflow carries a typed verdict");
    check(r.receipt_sha256.size() == 64, "the workflow receipt is sealed");
    check(cyber::workflow::verify_workflow_receipt(r),
          "the workflow receipt verifies independently");
    return g_failures == before;
}

bool case_bor_tool_shortlist() {
    const int before = g_failures;
    using cyber::context::BorShortlist;
    using cyber::context::BorShortlistOptions;
    using cyber::context::ToolCandidate;

    const auto tool = [](std::string id, std::string summary,
                         std::vector<std::string> tags, uint64_t cost,
                         bool available = true) {
        ToolCandidate t;
        t.id = std::move(id);
        t.summary = std::move(summary);
        t.tags = std::move(tags);
        t.token_cost = cost;
        t.available = available;
        if (!available) t.nodata_reason = "NODATA:tool-disabled";
        return t;
    };

    std::vector<ToolCandidate> catalog;
    catalog.push_back(tool("read_file", "read a file from disk", {"fs", "read"}, 20));
    catalog.push_back(tool("write_file", "write a file to disk", {"fs", "write"}, 20));
    catalog.push_back(tool("git_diff", "show the git diff", {"git"}, 15));
    for (int i = 0; i < 121; ++i) {
        catalog.push_back(tool("noise_" + std::to_string(i),
                               "unrelated operation " + std::to_string(i),
                               {"topic" + std::to_string(i)}, 10));
    }
    catalog.push_back(tool("disabled_tool", "read a file", {"fs"}, 5, false));

    BorShortlistOptions opt;
    opt.max_tools = 8;
    const BorShortlist a =
        cyber::context::bor_shortlist_tools("read the file from disk", catalog, opt);
    check(a.tools_offered.size() == 8,
          "the tool menu is hard-bounded on a 125-tool fixture");
    check(!a.tools_offered.empty() && a.tools_offered[0] == "read_file",
          "the task-matching tool ranks first");
    check(a.shortlist_sha256.size() == 64, "the shortlist carries a 64-hex digest");
    const BorShortlist b =
        cyber::context::bor_shortlist_tools("read the file from disk", catalog, opt);
    check(a.shortlist_sha256 == b.shortlist_sha256,
          "the same task and catalog yield the same shortlist");
    bool disabled_offered = false;
    bool disabled_typed = false;
    for (const std::string& id : a.tools_offered) {
        if (id == "disabled_tool") disabled_offered = true;
    }
    for (const auto& c : a.ranked) {
        if (c.id == "disabled_tool") disabled_typed = c.reason == "NODATA:tool-disabled";
    }
    check(!disabled_offered, "an unavailable tool is never offered");
    check(disabled_typed, "an unavailable tool keeps its typed reason");

    /* Redundancy: read_file is selected first on a tie (id order), so the
     * second fs tool must pay the shared-tag overlap penalty. */
    const std::vector<ToolCandidate> pair = {
        tool("read_file", "read a file", {"fs", "read"}, 20),
        tool("write_file", "write a file", {"fs", "write"}, 20),
    };
    const BorShortlist c = cyber::context::bor_shortlist_tools("file", pair, opt);
    double read_penalty = -1.0;
    double write_penalty = -1.0;
    for (const auto& ch : c.ranked) {
        if (ch.id == "read_file") read_penalty = ch.overlap_penalty;
        if (ch.id == "write_file") write_penalty = ch.overlap_penalty;
    }
    check(read_penalty == 0.0, "the first fs tool pays no overlap penalty");
    check(write_penalty > read_penalty,
          "a redundant tool pays for the shared tag");
    check(c.overlap_penalty_max >= write_penalty,
          "the receipt tracks the maximum overlap penalty");

    /* Negative control: a full-catalog dump is impossible even with defaults. */
    const BorShortlist d = cyber::context::bor_shortlist_tools("read", catalog);
    check(d.tools_offered.size() < catalog.size(),
          "the default cap can never dump the full catalog");

    const BorShortlist empty = cyber::context::bor_shortlist_tools("x", {});
    check(empty.nodata == "NODATA:bor-no-tools",
          "an empty catalog is a typed absence, not an empty success");
    return g_failures == before;
}

/* Campaign-mode conductor: target validation root, difficulty-aware waves,
 * self-generation (ideation + MAG mining), and the experiment journal. */
bool case_campaign_conductor() {
    namespace fs = std::filesystem;
    using namespace cyber::arch;
    const int before = g_failures;
    const fs::path base = scratch("meta_campaign_conductor");
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base / "src", ec);
    const auto write_file = [](const fs::path& p, const std::string& text) {
        std::error_code wec;
        std::filesystem::create_directories(p.parent_path(), wec);
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        out << text;
    };
    const auto tooling = [](Goal& g) {
        g.compile_cmd = "g++ -std=c++23 -fsyntax-only {SRC}";
    };
    const auto synced_item = [](const std::string& id, const Goal& g) {
        WorkItem w = item(id, g.id);
        w.target_file = g.target_file;
        w.target_symbol = g.target_symbol;
        w.statement = g.statement;
        w.owning_plan = g.owning_plan;
        w.master_plane = g.master_plane;
        w.compile_cmd = g.compile_cmd;
        w.test_cmd = g.test_cmd;
        w.bench_cmd = g.bench_cmd;
        return w;
    };
    const auto has_ledger = [](const MetaOrchestrator& o, const std::string& needle,
                               const std::string& also = {}) {
        for (const std::string& line : o.ledger()) {
            if (line.find(needle) == std::string::npos) continue;
            if (also.empty() || line.find(also) != std::string::npos) return true;
        }
        return false;
    };

    /* A. Target validation root retires a missing-target goal, excludes its
     * plan item with a typed reason, never runs it, and still runs the valid
     * target. */
    {
        const fs::path root = base / "validation";
        write_file(root / "src" / "real.cpp", "int real_fn(int x) { return x + 1; }\n");
        WorldState s;
        Goal good = goal("g-real");
        good.target_file = "src/real.cpp";
        good.target_symbol = "real_fn";
        tooling(good);
        Goal bad = goal("g-missing");
        bad.target_file = "src/missing.cpp";
        bad.target_symbol = "missing_fn";
        tooling(bad);
        s.goals = {good, bad};
        s.queue = {synced_item("w-real", good), synced_item("w-missing", bad)};

        MetaOrchestrator o;
        o.set_target_validation_root(root.string());
        ConductorDagLimits limits;
        limits.max_nodes = 8;
        limits.max_parallel = 1;
        o.set_conductor_dag(true, (root / "validation.db").string(), limits);
        std::vector<std::string> ran;
        const MetaDecision d = o.run_once(s, [&](const WorkItem& w) {
            ran.push_back(w.id);
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "validation-receipt-" + w.id;
            return out;
        });
        check(d.reason.rfind("conductor-dag", 0) == 0,
              "validation run reports the conductor DAG");
        check(contains(ran, "w-real"), "a valid target still executes");
        check(!contains(ran, "w-missing"),
              "a missing target never reaches the runner");
        bool bad_retired = false;
        bool typed_retire = false;
        for (const Goal& g : s.goals) {
            if (g.id == "g-missing") {
                bad_retired = g.state == GoalState::Retired;
                typed_retire =
                    g.retire_reason == "NODATA:target-file-missing:src/missing.cpp";
            }
        }
        check(bad_retired, "the missing-target goal is retired by amendment");
        check(typed_retire, "the retirement carries the typed missing-target reason");
        bool typed_exclusion = false;
        if (d.release.has_value()) {
            check(d.plan_ready, "the plan stays valid after target exclusion");
            for (const std::string& ex : d.release->exclusions) {
                if (ex.rfind("excluded:NODATA:target-file-missing:", 0) == 0 &&
                    ex.find("w-missing") != std::string::npos) {
                    typed_exclusion = true;
                }
            }
        }
        check(typed_exclusion, "the missing target is excluded with a typed receipt");
    }

    /* B. Difficulty-aware portfolio: wave cap, easy-item inclusion, module
     * diversity across duplicated modules. */
    {
        const fs::path root = base / "portfolio";
        for (const char* file : {"src/easy/e.cpp", "src/dup/a.cpp", "src/dup/b.cpp",
                                 "src/other/o.cpp"}) {
            write_file(root / file, "int fn() { return 1; }\n");
        }
        WorldState s;
        Goal easy = goal("g-easy");
        easy.target_file = "src/easy/e.cpp";
        easy.target_symbol = "easy_fn";
        tooling(easy);
        easy.test_cmd = "make test";
        Goal dup1 = goal("g-dup1");
        dup1.target_file = "src/dup/a.cpp";
        dup1.target_symbol = "dup_a";
        tooling(dup1);
        dup1.test_cmd.clear();
        Goal dup2 = goal("g-dup2");
        dup2.target_file = "src/dup/b.cpp";
        dup2.target_symbol = "dup_b";
        tooling(dup2);
        dup2.test_cmd.clear();
        Goal other = goal("g-other");
        other.target_file = "src/other/o.cpp";
        other.target_symbol = "other_fn";
        tooling(other);
        other.test_cmd.clear();
        s.goals = {easy, dup1, dup2, other};
        s.queue = {synced_item("w-easy", easy), synced_item("w-dup1", dup1),
                   synced_item("w-dup2", dup2), synced_item("w-other", other)};

        MetaOrchestrator o;
        o.set_target_validation_root(root.string());
        ConductorDagLimits limits;
        limits.max_nodes = 8;
        limits.max_parallel = 1;
        limits.wave_nodes = 3;
        o.set_conductor_dag(true, (root / "portfolio.db").string(), limits);
        std::vector<std::string> ran;
        const MetaDecision d = o.run_once(s, [&](const WorkItem& w) {
            ran.push_back(w.id);
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "portfolio-" + w.id;
            return out;
        });
        check(d.reason.find("wave=") != std::string::npos,
              "the portfolio wave records its bound");
        check(ran.size() <= 3, "the wave honors wave_nodes");
        check(contains(ran, "w-easy"), "an easy/high-probability item is included");
        check(!(contains(ran, "w-dup1") && contains(ran, "w-dup2")),
              "duplicate-module items are not both picked while an alternative exists");
    }

    /* C. Blocked items are excluded even from dependencies; a dependent runs
     * only after its dependency is settled. */
    {
        const fs::path root = base / "waves";
        for (const char* file : {"src/dep/a.cpp", "src/dep/b.cpp", "src/dep/d.cpp",
                                 "src/dep/e.cpp"}) {
            write_file(root / file, "int fn() { return 1; }\n");
        }
        WorldState s;
        Goal ga = goal("g-a");
        ga.target_file = "src/dep/a.cpp";
        ga.target_symbol = "a_fn";
        tooling(ga);
        Goal gb = goal("g-b");
        gb.target_file = "src/dep/b.cpp";
        gb.target_symbol = "b_fn";
        tooling(gb);
        Goal gd = goal("g-d");
        gd.target_file = "src/dep/d.cpp";
        gd.target_symbol = "d_fn";
        tooling(gd);
        Goal ge = goal("g-e");
        ge.target_file = "src/dep/e.cpp";
        ge.target_symbol = "e_fn";
        tooling(ge);
        s.goals = {ga, gb, gd, ge};
        s.queue = {synced_item("w-a", ga), synced_item("w-b", gb),
                   synced_item("w-d", gd), synced_item("w-e", ge)};

        ReleasePlan plan;
        plan.release_id = "release:vtest";
        plan.version = 1;
        plan.validated = true;
        plan.plan_sha256 = "manual-plan-sha";
        const auto plan_item = [](const std::string& id, const Goal& g) {
            PlanItem it;
            it.id = id;
            it.goal_id = g.id;
            it.target_file = g.target_file;
            it.target_symbol = g.target_symbol;
            it.compile_cmd = g.compile_cmd;
            it.test_cmd = g.test_cmd;
            it.bench_cmd = g.bench_cmd;
            it.expected_gate = "P7_SEAL+compile";
            return it;
        };
        PlanItem a = plan_item("pi:a", ga);
        PlanItem b = plan_item("pi:b", gb);
        b.state = "blocked";
        PlanItem d_item = plan_item("pi:d", gd);
        d_item.depends_on = {"pi:a"};
        PlanItem e_item = plan_item("pi:e", ge);
        plan.items = {a, b, d_item, e_item};
        s.release_plan = plan;

        const fs::path db = root / "waves.db";
        ConductorDagLimits limits;
        limits.max_nodes = 8;
        limits.max_parallel = 1;
        limits.wave_nodes = 2;
        MetaOrchestrator o1;
        o1.set_target_validation_root(root.string());
        o1.set_conductor_dag(true, db.string(), limits);
        std::vector<std::string> ran1;
        (void)o1.run_once(s, [&](const WorkItem& w) {
            ran1.push_back(w.id);
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "wave1-" + w.id;
            return out;
        });
        check(contains(ran1, "w-a") && contains(ran1, "w-e"),
              "wave one runs the ready items");
        check(!contains(ran1, "w-b"), "a blocked plan item is not re-run");
        check(!contains(ran1, "w-d"),
              "a dependent item waits for its unsettled dependency");

        MetaOrchestrator o2;
        o2.set_target_validation_root(root.string());
        o2.set_conductor_dag(true, (root / "waves2.db").string(), limits);
        std::vector<std::string> ran2;
        (void)o2.run_once(s, [&](const WorkItem& w) {
            ran2.push_back(w.id);
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "wave2-" + w.id;
            return out;
        });
        check(contains(ran2, "w-d"),
              "the dependent runs once its dependency is settled");
        check(!contains(ran2, "w-b"), "the blocked item stays excluded");
    }

    /* D. Exploration arm preference: an untried module arm beats a repeatedly
     * failed arm deterministically. */
    {
        const auto fixture = [&](const fs::path& root) {
            write_file(root / "src" / "arm_a" / "a.cpp", "int a() { return 1; }\n");
            write_file(root / "src" / "arm_b" / "b.cpp", "int b() { return 1; }\n");
            WorldState s;
            Goal ga = goal("g-arm-a");
            ga.target_file = "src/arm_a/a.cpp";
            ga.target_symbol = "arm_a";
            tooling(ga);
            ga.test_cmd.clear();
            Goal gb = goal("g-arm-b");
            gb.target_file = "src/arm_b/b.cpp";
            gb.target_symbol = "arm_b";
            tooling(gb);
            gb.test_cmd.clear();
            s.goals = {ga, gb};
            s.queue = {synced_item("w-arm-a", ga), synced_item("w-arm-b", gb)};
            s.bandit.arms["module:src/arm_a"] = BanditArm{5, 0.0};
            s.bandit.total_pulls = 5;
            return s;
        };
        const fs::path root = base / "explore";
        const auto run = [&]() {
            WorldState s = fixture(root);
            MetaOrchestrator o;
            o.set_target_validation_root(root.string());
            BanditConfig cfg;
            cfg.exploration = 2.0;
            cfg.seed = 7;
            o.set_bandit_config(cfg);
            ConductorDagLimits limits;
            limits.max_nodes = 8;
            limits.max_parallel = 1;
            limits.wave_nodes = 1;
            o.set_conductor_dag(true, (root / "explore.db").string(), limits);
            std::vector<std::string> ran;
            (void)o.run_once(s, [&](const WorkItem& w) {
                ran.push_back(w.id);
                MetaCycleOutcome out;
                out.sealed = true;
                out.receipt_sha = "explore-" + w.id;
                return out;
            });
            return ran;
        };
        const std::vector<std::string> first = run();
        const std::vector<std::string> second = run();
        check(!first.empty() && first.front() == "w-arm-b",
              "the untried module arm is preferred over the failed arm");
        check(first == second, "the exploration wave choice is deterministic");
    }

    /* E. Conductor self-generation: MAG gap mining creates bounded goals/work
     * for existing targets only and records a ledger line. */
    {
        const fs::path root = base / "mining";
        write_file(root / "src" / "base.cpp", "int base_fn() { return 1; }\n");
        for (const char* file : {"src/mag0.cpp", "src/mag1.cpp", "src/mag2.cpp"}) {
            write_file(root / file, "int mag_fn() { return 1; }\n");
        }
        MacroArchGraph mag;
        add_mag_node(mag, "req:missing", NodeKind::Requirement, EvidenceState::Reachable,
                     "src/missing_mag.cpp", "sym_missing");
        add_mag_node(mag, "req:real0", NodeKind::Requirement, EvidenceState::Reachable,
                     "src/mag0.cpp", "sym0");
        add_mag_node(mag, "req:real1", NodeKind::Requirement, EvidenceState::Reachable,
                     "src/mag1.cpp", "sym1");
        add_mag_node(mag, "req:real2", NodeKind::Requirement, EvidenceState::Reachable,
                     "src/mag2.cpp", "sym2");
        WorldState s;
        Goal base_goal = goal("g-base");
        base_goal.target_file = "src/base.cpp";
        base_goal.target_symbol = "base_fn";
        base_goal.owning_plan = "07";
        base_goal.master_plane = "L4";
        tooling(base_goal);
        base_goal.test_cmd.clear();
        base_goal.bench_cmd.clear();
        s.goals = {base_goal};
        s.queue = {synced_item("w-base", base_goal)};

        MetaOrchestrator o;
        o.set_target_validation_root(root.string());
        ConductorDagLimits limits;
        limits.max_nodes = 8;
        limits.max_parallel = 1;
        o.set_conductor_dag(true, (root / "mining.db").string(), limits);
        int runner_calls = 0;
        (void)o.run_once(
            s, [&](const WorkItem&) {
                ++runner_calls;
                MetaCycleOutcome out;
                out.sealed = true;
                out.receipt_sha = "mining-receipt";
                return out;
            },
            {}, &mag, 800);
        std::size_t mined_goals = 0;
        bool missing_goal = false;
        for (const Goal& g : s.goals) {
            if (g.id == "goal:mag:req:missing") missing_goal = true;
            if (g.id == "goal:mag:req:real0" || g.id == "goal:mag:req:real1" ||
                g.id == "goal:mag:req:real2") {
                ++mined_goals;
                check(fs::is_regular_file(root / g.target_file),
                      "a mined goal target exists under the validation root");
            }
        }
        check(mined_goals >= 1 && mined_goals <= 2,
              "conductor MAG mining creates a bounded number of goals");
        check(!missing_goal, "no goal is minted for a missing MAG target file");
        bool mined_work = false;
        for (const WorkItem& w : s.queue) {
            if (w.id == "w:goal:mag:req:real0") mined_work = true;
        }
        check(mined_work, "a mined goal carries a work item");
        check(has_ledger(o, "\"mag_goal_mining\"", "goal:mag:req:real0"),
              "mag_goal_mining ledger line names created goals");
        check(has_ledger(o, "\"mag_goal_mining\"", "target-file-missing"),
              "mag_goal_mining records the skipped missing target");
        check(runner_calls >= 1, "the conductor still executes after mining");
    }

    /* F. Campaign ideation in conductor mode applies valid targets, rejects
     * missing ones, and records a bounded campaign_ideation line. */
    {
        const fs::path root = base / "ideation";
        write_file(root / "src" / "base.cpp", "int base_fn() { return 1; }\n");
        write_file(root / "src" / "idea.cpp", "int idea_fn() { return 1; }\n");
        WorldState s;
        Goal base_goal = goal("g-base");
        base_goal.target_file = "src/base.cpp";
        base_goal.target_symbol = "base_fn";
        base_goal.owning_plan = "07";
        base_goal.master_plane = "L4";
        tooling(base_goal);
        base_goal.test_cmd.clear();
        base_goal.bench_cmd.clear();
        s.goals = {base_goal};
        s.queue = {synced_item("w-base", base_goal)};

        std::vector<cyber::invent::Seed> seeds;
        cyber::invent::Seed good_seed;
        good_seed.id = "seed:idea-existing";
        good_seed.kind = "gap";
        good_seed.text = "close the conductor gap on an existing file";
        good_seed.target_file = "src/idea.cpp";
        good_seed.target_symbol = "idea_fn";
        good_seed.scale = cyber::invent::Scale::Symbol;
        good_seed.plane = "L4";
        good_seed.plan = "07";
        good_seed.weight = 3;
        seeds.push_back(good_seed);
        cyber::invent::Seed bad_seed = good_seed;
        bad_seed.id = "seed:idea-missing";
        bad_seed.text = "close the conductor gap on a missing file";
        bad_seed.target_file = "src/missing_idea.cpp";
        bad_seed.target_symbol = "missing_idea_fn";
        seeds.push_back(bad_seed);
        std::vector<std::string> sigs{"07|section|the conductor stays pure"};

        MetaOrchestrator o;
        o.set_target_validation_root(root.string());
        ConductorDagLimits limits;
        limits.max_nodes = 8;
        limits.max_parallel = 1;
        o.set_conductor_dag(true, (root / "ideation.db").string(), limits);
        (void)o.run_once(
            s, [](const WorkItem&) { return MetaCycleOutcome{}; }, {},
            nullptr, 800, &seeds, &sigs);
        bool valid_added = false;
        bool missing_added = false;
        for (const Goal& g : s.goals) {
            if (g.target_file == "src/idea.cpp") valid_added = true;
            if (g.target_file == "src/missing_idea.cpp") missing_added = true;
        }
        check(valid_added, "conductor campaign ideation adds a valid new goal");
        check(!missing_added,
              "campaign ideation cannot add a goal with a missing target");
        check(has_ledger(o, "\"campaign_ideation\""),
              "campaign ideation appends a bounded ledger line");
    }

    /* G. Experiment journal: one bounded line per conductor pipeline attempt. */
    {
        const fs::path root = base / "journal";
        write_file(root / "src" / "exp.cpp", "int exp_fn() { return 1; }\n");
        WorldState s;
        Goal g = goal("g-exp");
        g.target_file = "src/exp.cpp";
        g.target_symbol = "exp_fn";
        tooling(g);
        g.test_cmd.clear();
        g.bench_cmd.clear();
        s.goals = {g};
        s.queue = {synced_item("w-exp", g)};
        MetaOrchestrator o;
        o.set_target_validation_root(root.string());
        ConductorDagLimits limits;
        limits.max_nodes = 8;
        limits.max_parallel = 1;
        o.set_conductor_dag(true, (root / "journal.db").string(), limits);
        const std::string long_reason =
            "NODATA:compile-failed [diag=x]\nline two " + std::string(400, 'x');
        (void)o.run_once(s, [&](const WorkItem&) {
            MetaCycleOutcome out;
            out.sealed = false;
            out.reason = long_reason;
            return out;
        });
        bool found = false;
        for (const std::string& line : o.ledger()) {
            if (line.find("\"experiment\"") == std::string::npos) continue;
            found = true;
            check(line.find("\"work_id\":\"w-exp\"") != std::string::npos,
                  "experiment line names the work item");
            check(line.find("\"goal_id\":\"g-exp\"") != std::string::npos,
                  "experiment line names the goal");
            check(line.find("\"target_file\":\"src/exp.cpp\"") != std::string::npos,
                  "experiment line records target_file");
            check(line.find("\"target_symbol\":\"exp_fn\"") != std::string::npos,
                  "experiment line records target_symbol");
            check(line.find("\"sealed\":0") != std::string::npos,
                  "experiment line records the sealed flag");
            check(line.find("\"failure_class\":\"") != std::string::npos,
                  "experiment line records the failure class");
            check(line.find("\"reason\":\"") != std::string::npos,
                  "experiment line records a bounded reason");
            check(line.find('\n') == std::string::npos,
                  "experiment line strips newlines");
            check(line.size() < 1200, "experiment line stays bounded");
        }
        check(found, "a conductor pipeline outcome appends an experiment line");
    }

    fs::remove_all(base, ec);
    return g_failures == before;
}

int main(int argc, char** argv) {
    const std::filesystem::path exe_dir =
        std::filesystem::path(argv[0]).parent_path();
    std::string case_name;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else {
            std::fprintf(stderr, "usage: %s [--case <name>]\n", argv[0]);
            return 2;
        }
    }
    if (!case_name.empty()) {
        if (case_name == "free_act_and_2hop_mag_preserved") {
            if (case_free_act_and_2hop_mag_preserved()) {
                std::printf("PASS:%s\n", case_name.c_str());
                return 0;
            }
            std::fprintf(stderr, "RED:conductor:trapped-512-tok-or-discarded-2hop-mag\n");
            return 1;
        }
        if (case_name == "architecture_ledger_bridge") {
            if (case_architecture_ledger_bridge()) {
                std::printf("PASS:%s\n", case_name.c_str());
                return 0;
            }
            std::fprintf(stderr, "RED:ledger:architecture-plan-never-promoted\n");
            return 1;
        }
        if (case_name == "architecture_ledger_lifecycle") {
            if (case_architecture_ledger_lifecycle()) {
                std::printf("PASS:%s\n", case_name.c_str());
                return 0;
            }
            std::fprintf(stderr, "RED:ledger:lifecycle-writeback-not-closed\n");
            return 1;
        }
        if (case_name == "ideation_seed_budget_dynamic") {
            if (case_ideation_seed_budget_dynamic()) {
                std::printf("PASS:%s\n", case_name.c_str());
                return 0;
            }
            std::fprintf(stderr, "RED:ideation:static-seed-cap\n");
            return 1;
        }
        if (case_name == "homeostasis_wiring") {
            if (case_homeostasis_wiring()) {
                std::printf("PASS:%s\n", case_name.c_str());
                return 0;
            }
            std::fprintf(stderr, "RED:homeostasis:unwired-or-unreceipted\n");
            return 1;
        }
        if (case_name == "bor_tool_shortlist") {
            if (case_bor_tool_shortlist()) {
                std::printf("PASS:%s\n", case_name.c_str());
                return 0;
            }
            std::fprintf(stderr, "RED:bor:unbounded-or-nondeterministic-menu\n");
            return 1;
        }
        if (case_name == "workflow_tick_dispatch") {
            if (case_workflow_tick_dispatch()) {
                std::printf("PASS:%s\n", case_name.c_str());
                return 0;
            }
            std::fprintf(stderr, "RED:workflow:unsealed-or-fake-ok\n");
            return 1;
        }
        std::fprintf(stderr, "NODATA:unknown-case:%s\n", case_name.c_str());
        return 2;
    }
    /* 1. Dispatch follows queue priority. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1"), item("w2", "g1")};
        MetaOrchestrator o;
        const auto d = o.step(s);
        check(d.action == MetaAction::Dispatch && d.work_id == "w1", "dispatch priority head");
    }

    /* 1b. A gate rejection becomes a concrete steering directive. */
    {
        const std::string v10 = repair_directive_for_reason("FORTRESS_SABOTAGE_V10");
        check(v10.find("ABI") != std::string::npos,
              "a V10 rejection steers to ABI preservation");
        const std::string mut = repair_directive_for_reason("RED:MUTATION_BELOW_85PCT");
        check(mut.find("assertions") != std::string::npos,
              "a mutation rejection steers to stronger tests");
        const std::string orc = repair_directive_for_reason("NODATA:no-oracle:foo");
        check(orc.find("drivable") != std::string::npos,
              "an oracle rejection steers to a drivable target");
        check(repair_directive_for_reason("NODATA:something-else").empty(),
              "an unclassified reason yields no directive");
        const std::string gate = repair_directive_for_reason("RED:CONTROL_GATE_HELD");
        check(gate.find("transient") != std::string::npos && gate.find("no attempt") != std::string::npos,
              "a transient control gate steers to non-consuming retry");
        const std::string rights = repair_directive_for_reason("red:rights_violation");
        check(rights.find("hard stop") != std::string::npos,
              "a case-folded rights violation is a hard stop with steering");
        check(repair_directive_for_reason("RED:receipt-mismatch").find("hard stop") !=
                  std::string::npos,
              "an integrity failure is a hard stop with steering");
        const std::string nodiff = repair_directive_for_reason("NODATA:no-diff patch");
        check(nodiff.find("narrow the diff") != std::string::npos,
              "a no-diff refusal steers to a narrower exercised diff");
        const std::string rss = repair_directive_for_reason("NODATA:rss-unmeasurable");
        check(rss.find("measurable") != std::string::npos,
              "an unmeasurable axis steers to making the axis measurable");
    }

    /* 2. A retryable splice failure retries the same item. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 1;
        w.last_reason = "T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.step(s);
        check(d.action == MetaAction::Retry && d.work_id == "w1", "retry on splice failure");
    }

    /* 3. Three repeats of the same reason escalate, even when the diagnostic
     * tail differs between attempts. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 3;
        w.last_reason = "RED:MUTATION_BELOW_85PCT";
        s.queue = {w};
        s.failure_counts["RED:MUTATION_BELOW_85PCT"] = 3;
        MetaOrchestrator o;
        const auto d = o.step(s);
        check(d.action == MetaAction::Escalate && d.work_id == "w1", "escalate on 3 repeats");
    }

    /* 3b. A varying diagnostic tail does not hide a repeat. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 3;
        w.last_reason = "T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE [hole=1 ttc=0 parity=1]";
        s.queue = {w};
        s.failure_counts["T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE"] = 3;
        MetaOrchestrator o;
        check(o.step(s).action == MetaAction::Escalate, "escalate despite varying diagnostic tail");
        check(MetaOrchestrator::failure_class(w.last_reason) ==
                  "T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE",
              "failure_class strips the diagnostic tail");
        check(MetaOrchestrator::failure_class(
                  "RED:MUTATION_BELOW_85PCT:rate=0.420000:n=12") ==
                  "RED:MUTATION_BELOW_85PCT",
              "failure_class strips volatile key=value diagnostics");
        WorldState r;
        r.goals = {goal("g1")};
        WorkItem rw = item("w1", "g1", WorkState::FailedNodata);
        rw.attempts = 3;
        rw.last_reason = "RED:MUTATION_BELOW_85PCT:rate=0.420000:n=12";
        r.queue = {rw};
        r.failure_counts["RED:MUTATION_BELOW_85PCT"] = 3;
        MetaOrchestrator o2;
        check(o2.step(r).action == MetaAction::Escalate,
              "varying rate/count does not hide a repeated mutation refusal");
    }

    /* 4. A rights denial is never retried. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 1;
        w.last_reason = "RIGHTS_DENIED:unknown-license";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.step(s);
        check(d.action == MetaAction::Abandon, "abandon non-retryable rights denial");
    }

    /* 5. Attempts are capped. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 5;
        w.last_reason = "T4_CLAIM_SYNTH_REJECTED";
        s.queue = {w};
        MetaOrchestrator o;
        check(o.step(s).action == MetaAction::Abandon, "abandon after 5 attempts");
    }

    /* 6. Budget and operator stop win over everything. */
    {
        WorldState s;
        s.queue = {item("w1", "g1")};
        s.budget_cycles = 2;
        s.cycles_used = 2;
        MetaOrchestrator o;
        check(o.step(s).action == MetaAction::Stop, "stop on budget");
        s.budget_cycles = 0;
        s.operator_stop = true;
        check(o.step(s).action == MetaAction::Stop, "stop on operator");
    }

    /* 7. Replan while a goal is open, propose upgrade only when all are sealed. */
    {
        WorldState s;
        s.goals = {goal("g1"), goal("g2")};
        s.queue = {item("w1", "g1", WorkState::Sealed)};
        MetaOrchestrator o;
        check(o.step(s).action == MetaAction::Replan, "replan with open goal");
        s.queue.push_back(item("w2", "g2", WorkState::Sealed));
        const auto d = o.step(s);
        check(d.action == MetaAction::ProposeUpgrade && !d.proposal_json.empty(),
              "propose upgrade when all goals sealed");
    }

    /* 8. Empty world is NoData, never a fake dispatch. */
    {
        WorldState s;
        MetaOrchestrator o;
        check(o.step(s).action == MetaAction::NoData, "empty world is NoData");
    }

    /* 9. No self-judging: a runner cannot seal without a receipt. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        auto runner = [](const WorkItem&) {
            MetaCycleOutcome out;
            out.sealed = true;      /* claims a seal ... */
            out.receipt_sha = "";   /* ... with no receipt */
            out.reason = "trust-me";
            return out;
        };
        (void)o.run_once(s, runner);
        check(s.queue[0].state == WorkState::FailedNodata, "unsealed claim is not Sealed");
        check(s.queue[0].last_reason == "RED:sealed-without-receipt", "typed no-receipt reason");
        check(s.queue[0].attempts == 1, "attempt counted");
    }

    /* 10. A receipted seal is accepted and upgrades the goal. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        auto runner = [](const WorkItem&) {
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "abc123";
            out.reason = "P7_SEALED";
            return out;
        };
        (void)o.run_once(s, runner);
        check(s.queue[0].state == WorkState::Sealed, "receipted seal accepted");
        check(o.step(s).action == MetaAction::ProposeUpgrade, "sealed goal proposes upgrade");
    }

    /* 11. Ledger append and deterministic replay. */
    {
        MetaOrchestrator a;
        MetaOrchestrator b;
        for (int i = 0; i < 3; ++i) {
            MetaDecision d;
            d.action = MetaAction::Dispatch;
            d.work_id = "w" + std::to_string(i);
            d.reason = "pending-priority-head";
            a.record(d, "");
            b.record(d, "");
        }
        check(a.ledger().size() == 3, "ledger appended");
        check(a.ledger() == b.ledger(), "ledger replay is deterministic");
        std::vector<std::string> lines;
        check(a.replay(&lines) && lines.size() == 3, "replay validates sequence");
    }

    /* 12. A tampered ledger fails replay. */
    {
        const std::string path = scratch("meta_ledger_tamper.jsonl").string();
        {
            std::FILE* f = std::fopen(path.c_str(), "w");
            check(f != nullptr, "tamper fixture opens");
            if (f) {
                std::fputs("{\"seq\":1,\"goal_id\":\"g\",\"work_id\":\"w1\",\"action\":\"Dispatch\",\"reason\":\"r\",\"receipt_sha\":\"\"}\n", f);
                std::fputs("{\"seq\":3,\"goal_id\":\"g\",\"work_id\":\"w3\",\"action\":\"Dispatch\",\"reason\":\"r\",\"receipt_sha\":\"\"}\n", f);
                std::fclose(f);
            }
        }
        MetaOrchestrator o(path);
        check(!o.replay(), "non-contiguous ledger fails replay");
        std::remove(path.c_str());
    }

    /* 13. The upgrade handoff is not consulted for Dispatch or Retry. */
    {
        int calls = 0;
        auto count_handoff = [&calls](const UpgradeEvidence&) {
            ++calls;
            return UpgradeHandoffResult{};
        };
        auto runner = [](const WorkItem&) {
            MetaCycleOutcome out;
            out.reason = "ran";
            return out;
        };

        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        o.set_upgrade_handoff(count_handoff);
        check(o.run_once(s, runner).action == MetaAction::Dispatch, "dispatch still dispatches");
        check(calls == 0, "handoff not called on Dispatch");

        WorldState r;
        r.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 1;
        w.last_reason = "T4_CLAIM_SYNTH_REJECTED";
        r.queue = {w};
        MetaOrchestrator o2;
        o2.set_upgrade_handoff(count_handoff);
        check(o2.run_once(r, runner).action == MetaAction::Retry, "retry still retries");
        check(calls == 0, "handoff not called on Retry");
    }

    /* 14. The handoff is consulted on ProposeUpgrade and its verdict lands in
     * proposal_json. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1", WorkState::Sealed)};

        int calls = 0;
        UpgradeEvidence seen;
        MetaOrchestrator o;
        o.set_upgrade_handoff([&calls, &seen](const UpgradeEvidence& ev) {
            ++calls;
            seen = ev;
            UpgradeHandoffResult r;
            r.approved     = false;
            r.refusal_code = "LEG1_BUILD_NODATA";
            r.detail       = "no staged build";
            return r;
        });

        UpgradeEvidence ev;
        ev.mutation_kill_rate = 0.5;
        const MetaDecision d = o.run_once(s, {}, ev);

        check(d.action == MetaAction::ProposeUpgrade, "propose upgrade decision");
        check(calls == 1, "handoff called exactly once on ProposeUpgrade");
        check(seen.mutation_kill_rate == 0.5, "handoff receives the evidence envelope");
        check(d.proposal_json.find("\"action\":\"propose_upgrade\"") != std::string::npos,
              "proposal_json names the action");
        check(d.proposal_json.find("\"approved\":false") != std::string::npos,
              "proposal_json carries the handoff verdict");
        check(d.proposal_json.find("LEG1_BUILD_NODATA") != std::string::npos,
              "proposal_json carries the refusal code");
    }

    /* 15. No evidence at all: the gate refuses at the first leg. */
    {
        cyber::upgrade::SelfUpgradeController c({"/proc/self/exe", "lkg", 0});
        const auto h = gate_handoff(c);
        const auto r = h(UpgradeEvidence{});
        check(!r.approved, "empty evidence is refused");
        check(r.refusal_code == "NODATA:build_ok-unmeasured", "empty evidence names leg 1 build NODATA");
    }

    /* 16. A candidate with a failing leg is refused and never approved. */
    {
        cyber::upgrade::SelfUpgradeController c({"/proc/self/exe", "lkg", 0});
        const auto h = gate_handoff(c);
        UpgradeEvidence ev = full_evidence();
        ev.honeypots_passed = 0; /* leg 3 has no honeypot evidence */
        const auto r = h(ev);
        check(!r.approved, "failing leg is refused");
        check(r.refusal_code == "NODATA:honeypots-unmeasured",
              "refusal names the missing honeypot evidence");
    }

    /* 17. Only a fully evidenced candidate is approved by the real gate. */
    {
        cyber::upgrade::SelfUpgradeController c({"/proc/self/exe", "lkg", 0});
        const auto h = gate_handoff(c);
        const auto r = h(full_evidence());
        check(r.approved, "fully evidenced candidate is approved");
        check(r.refusal_code == "OK", "approved candidate has OK refusal code");
    }

    /* 18. Each missing leg is named in the refined refusal. */
    {
        cyber::upgrade::SelfUpgradeController c({"/proc/self/exe", "lkg", 0});
        const auto h = gate_handoff(c);

        UpgradeEvidence abi = full_evidence();
        abi.abi_ok = false;
        check(h(abi).refusal_code == "NODATA:abi_ok-unmeasured", "missing ABI parity is named");

        UpgradeEvidence replay = full_evidence();
        replay.replay_measured = false;
        check(h(replay).refusal_code == "NODATA:replay_measured-unmeasured", "missing replay is named");
    }

    /* 19. The old hole (leg 4 passing on defaulted zero deltas) is closed:
     * without measured deltas the TOST leg is NODATA, not a pass. */
    {
        cyber::upgrade::SelfUpgradeController c({"/proc/self/exe", "lkg", 0});
        std::string gate;
        const auto h = gate_handoff(c, &gate);
        UpgradeEvidence ev = full_evidence();
        ev.tost_measured = false;
        const auto r = h(ev);
        check(gate == "NODATA:tost_measured-unmeasured",
              "controller leg 4 is NODATA without measured deltas");
        check(!r.approved, "no approval without TOST evidence");
        check(r.refusal_code == "NODATA:tost_measured-unmeasured", "missing TOST evidence is named");
    }

    /* 20. Without a MAG the decision is unchanged: no context, no projection. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1");
        w.target_symbol = "sym:sha256";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.step(s);
        check(d.action == MetaAction::Dispatch, "no-MAG dispatch unchanged");
        check(d.context_ids.empty(), "no-MAG context_ids empty");
        check(d.mag_projection.empty(), "no-MAG projection empty");
    }

    /* 21. A MAG feeds FCE: bounded context, and NoData outranks Observed at
     * equal hop/tokens. A tight budget fits the root plus only one child. */
    {
        const auto mag = mag_fixture();
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1");
        w.target_symbol = "sym:sha256";
        s.queue = {w};
        MetaOrchestrator o;

        const auto tight = o.step(s, &mag, 17);
        check(tight.action == MetaAction::Dispatch, "MAG dispatch");
        check(tight.context_ids.size() == 2, "tight budget selects exactly two items");
        check(!tight.context_ids.empty() && tight.context_ids.front() == "sym:sha256",
              "root is selected first");
        bool has_nodata = false;
        bool has_observed = false;
        for (const auto& id : tight.context_ids) {
            if (id == "sym:aaaa") has_nodata = true;
            if (id == "sym:bbbb") has_observed = true;
        }
        check(has_nodata, "NoData child wins the remaining budget");
        check(!has_observed, "Observed child is dropped under the same budget");
        check(!tight.mag_projection.empty(), "Dispatch carries a Focus projection");

        const auto full = o.step(s, &mag, 800);
        std::size_t nodata_at = full.context_ids.size();
        std::size_t observed_at = full.context_ids.size();
        for (std::size_t i = 0; i < full.context_ids.size(); ++i) {
            if (full.context_ids[i] == "sym:aaaa") nodata_at = i;
            if (full.context_ids[i] == "sym:bbbb") observed_at = i;
        }
        check(nodata_at < observed_at, "NoData ranks ahead of Observed at equal hop");
    }

    /* 22. The Focus projection is bounded by max_lines. */
    {
        const auto mag = mag_wide(30);
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1");
        w.target_symbol = "sym:root";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.step(s, &mag, 800);
        check(count_lines(d.mag_projection) <= 40, "Focus projection bounded by max_lines");
        check(d.mag_projection.find("truncated") != std::string::npos,
              "wide Focus projection is truncated");
    }

    /* 23. A null MAG never crashes, including the zero-budget path. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1");
        w.target_symbol = "sym:sha256";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.step(s, nullptr, 0);
        check(d.action == MetaAction::Dispatch, "null MAG keeps the decision");
        check(d.context_ids.empty(), "null MAG has no context");
        auto runner = [](const WorkItem&) { return MetaCycleOutcome{}; };
        (void)o.run_once(s, runner, {}, nullptr, 0);
        check(s.queue[0].attempts == 1, "null MAG run_once still runs");
    }

    /* 24. Replan consults the architecture planner but never applies it. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1");
        w.state = WorkState::Abandoned;
        s.queue = {w};
        auto mag = mag_fixture();
        const std::string before = mag.to_json();
        MetaOrchestrator o;
        const auto d = o.step(s, &mag);
        check(d.action == MetaAction::Replan, "replan with no actionable work");
        check(d.proposal_json.find("\"patches\":") != std::string::npos,
              "replan carries planner output");
        check(d.proposal_json.find("\"valid\":1") != std::string::npos,
              "planner proposal validates against the MAG");
        check(mag.to_json() == before, "planner never mutates the architecture graph");
    }

    /* 25. The operator brief digest rides every decision, and the Conductor
     * never reads the brief file itself. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        s.brief_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        MetaOrchestrator o;
        const auto d = o.step(s);
        check(d.brief_sha256 == s.brief_sha256, "brief digest propagates to the decision");
    }

    /* 26. The deliberator has latitude to revise the action ... */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        bool called = false;
        o.set_deliberator([&](const WorldState&, const cyber::arch::MacroArchGraph*,
                              const MetaDecision& policy) {
            called = true;
            MetaDecision d = policy;
            d.action = MetaAction::Replan;
            d.reason = "deliberated-test";
            return d;
        });
        const auto d = o.step(s);
        check(called, "deliberator is called");
        check(d.action == MetaAction::Replan, "deliberator can revise the action");
    }

    /* 26b. The deliberator cannot abandon/retire a goal or invent a stop. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        o.set_deliberator([](const WorldState&, const cyber::arch::MacroArchGraph*,
                             const MetaDecision& policy) {
            MetaDecision d = policy;
            d.action = MetaAction::Abandon;
            d.retire_goal_id = "g1";
            d.retire_reason = "deliberated: nonsense";
            d.reason = "deliberated: violates quantum constraints";
            return d;
        });
        const auto d = o.step(s);
        check(d.action == MetaAction::Dispatch,
              "model abandon/retire is rejected; deterministic Dispatch kept");
        check(d.retire_goal_id.empty(), "deliberator cannot set retire_goal_id");
        check(d.reason.find("deliberated_override=NODATA:model-action-forbidden") !=
                  std::string::npos,
              "rejected deliberation records a typed override");
    }

    /* 27. ... but it cannot invent a work item that does not exist. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        o.set_deliberator([](const WorldState&, const cyber::arch::MacroArchGraph*,
                             const MetaDecision&) {
            MetaDecision d;
            d.action = MetaAction::Dispatch;
            d.work_id = "ghost";
            d.reason = "made-up";
            return d;
        });
        const auto d = o.step(s);
        check(d.action == MetaAction::Dispatch, "deliberator action accepted");
        check(d.work_id == "w1", "unknown work id is rejected, policy id kept");
    }

    /* 27b. A deliberated Dispatch that names a vanished work item resolves to
     * the queue head instead of emitting a dead "runner-unavailable". */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        o.set_deliberator([](const WorldState&, const cyber::arch::MacroArchGraph*,
                             const MetaDecision&) {
            MetaDecision d;
            d.action = MetaAction::Dispatch;
            d.work_id = "ghost";
            d.reason = "made-up";
            return d;
        });
        std::string ran;
        auto runner = [&](const WorkItem& w) {
            ran = w.id;
            return MetaCycleOutcome{};
        };
        const auto d = o.run_once(s, runner);
        check(ran == "w1", "ghost work id resolves to the queue head");
        check(d.action == MetaAction::Dispatch, "resolved dispatch is not NoData");
    }

    /* 27c. With nothing runnable, Dispatch degrades to a typed NoData rather
     * than a dead dispatch. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem dead = item("w1", "g1");
        dead.state = WorkState::Escalated;
        s.queue = {dead};
        MetaOrchestrator o;
        o.set_deliberator([](const WorldState&, const cyber::arch::MacroArchGraph*,
                             const MetaDecision&) {
            MetaDecision d;
            d.action = MetaAction::Dispatch;
            d.reason = "force";
            return d;
        });
        auto runner = [](const WorkItem&) { return MetaCycleOutcome{}; };
        const auto d = o.run_once(s, runner);
        check(d.action == MetaAction::NoData, "nothing runnable is NoData");
        check(d.reason == "no-runnable-work", "typed no-runnable-work reason");
    }

    /* 28. Replan materializes a validated architecture proposal as new work,
     * bounded per goal. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem dead = item("w1", "g1");
        dead.state = WorkState::Abandoned;
        s.queue = {dead};
        auto mag = mag_fixture();
        MetaOrchestrator o;
        const auto d = o.run_once(s, {}, {}, &mag, 800);
        check(d.action == MetaAction::Replan, "replan when nothing is actionable");
        check(s.queue.size() > 1, "replan enqueued new work items");
        bool has_target = false;
        for (size_t i = 1; i < s.queue.size(); ++i) {
            if (!s.queue[i].target_symbol.empty()) has_target = true;
            check(s.queue[i].goal_id == "g1", "expanded item belongs to its goal");
        }
        check(has_target, "expanded work items carry a target");
        check(s.goals[0].expansions == 1, "expansion counted");
        check(d.reason.find("expanded=") != std::string::npos, "decision reports expansion");

        /* A second replan expands again, up to the cap. */
        for (int i = 0; i < 5; ++i) {
            for (auto& w : s.queue) w.state = WorkState::Abandoned;
            (void)o.run_once(s, {}, {}, &mag, 800);
        }
        check(s.goals[0].expansions == 3, "expansion is capped at 3 per goal");
    }

    /* 29. An AI revision re-scopes a goal and queues the new path. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem dead = item("w1", "g1");
        dead.state = WorkState::Abandoned;
        s.queue = {dead};
        auto mag = mag_fixture();
        MetaOrchestrator o;
        o.set_deliberator([](const WorldState&, const cyber::arch::MacroArchGraph*,
                             const MetaDecision& policy) {
            MetaDecision d = policy;
            d.action = MetaAction::Replan;
            GoalRevision r;
            r.goal_id = "g1";
            r.statement = "narrowed statement";
            r.target_file = "src/core/core.cpp";
            r.target_symbol = "sha256_scalar";
            d.revision = r;
            return d;
        });
        const auto d = o.run_once(s, {}, {}, &mag, 800);
        check(d.action == MetaAction::Replan, "revision decision is Replan");
        check(s.goals[0].statement == "narrowed statement", "goal statement revised");
        check(s.goals[0].expansions == 0, "expansion budget reset");
        bool queued = false;
        for (const auto& w : s.queue) {
            if (w.id == "w:rev:g1:1" && w.target_symbol == "sha256_scalar" &&
                w.state == WorkState::Pending) {
                queued = true;
            }
        }
        check(queued, "revision queued the new path");
        check(d.proposal_json.find("revision_applied") != std::string::npos, "revision recorded");
    }

    /* 30. A revision for an unknown goal is rejected and changes nothing. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        auto mag = mag_fixture();
        MetaOrchestrator o;
        o.set_deliberator([](const WorldState&, const cyber::arch::MacroArchGraph*,
                             const MetaDecision& policy) {
            MetaDecision d = policy;
            d.action = MetaAction::Replan;
            GoalRevision r;
            r.goal_id = "ghost";
            r.statement = "x";
            d.revision = r;
            return d;
        });
        const std::string before = s.goals[0].statement;
        (void)o.run_once(s, {}, {}, &mag, 800);
        check(s.goals[0].statement == before, "unknown goal revision changes nothing");
    }

    /* 31. An exhausted goal parks and is not re-dispatched or retried. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 3;
        w.last_reason = "NODATA:unsealed";
        s.queue = {w};
        s.failure_counts["NODATA:unsealed"] = 3;
        MetaOrchestrator o;
        auto runner = [](const WorkItem&) {
            MetaCycleOutcome out;
            out.reason = "NODATA:unsealed";
            return out;
        };
        const auto d1 = o.run_once(s, runner);
        check(d1.action == MetaAction::Escalate, "3-attempt goal escalates first");
        check(s.queue[0].state == WorkState::Escalated, "item escalated");

        int calls = 0;
        auto counting_runner = [&calls](const WorkItem&) {
            ++calls;
            return MetaCycleOutcome{};
        };
        const auto d2 = o.run_once(s, counting_runner);
        check(s.goals[0].parked, "exhausted goal parks");
        check(d2.action == MetaAction::NoData, "parked goal is not dispatched");
        check(calls == 0, "parked goal is not retried");
        check(s.queue[0].attempts == 3, "parked goal attempts do not grow");
    }

    /* 32. Re-expanding the same architecture does not recreate work. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1", WorkState::Abandoned)};
        auto mag = mag_fixture();
        MetaOrchestrator o;
        const size_t first = o.expand_from_architecture(s, mag);
        check(first > 0, "first expansion adds work");
        const uint32_t skipped_before = s.goals[0].skipped_expansions;
        const size_t second = o.expand_from_architecture(s, mag);
        check(second == 0, "repeat expansion adds nothing");
        check(s.goals[0].skipped_expansions > skipped_before,
              "deduped expansions are counted");
    }

    /* 33. A new receipt unparks a goal, and a sealed target is preferred. */
    {
        WorldState s;
        Goal gs = goal("gsealed");
        gs.master_plane = "L4";
        Goal go = goal("gother");
        go.master_plane = "L9";
        s.goals = {gs, go};
        WorkItem sealed = item("s1", "gsealed", WorkState::Sealed);
        sealed.target_file = "src/x.cpp";
        WorkItem other = item("w:1", "gother");
        other.target_file = "src/y.cpp";
        WorkItem hit = item("w:2", "gsealed");
        hit.target_file = "src/x.cpp";
        s.queue = {sealed, other, hit};
        s.goals[0].parked = true;

        MetaCycleOutcome reseal;
        reseal.sealed = true;
        reseal.reason = "P7_SEALED";
        reseal.receipt_sha = "abc123";
        MetaOrchestrator::apply_outcome(s, "s1", reseal);
        check(!s.goals[0].parked, "new receipt unparks the goal");

        MetaOrchestrator o;
        const auto d = o.step(s);
        check(d.action == MetaAction::Dispatch && d.work_id == "w:2",
              "sealed target is preferred over a lower id");
    }

    /* 34. A goal revision unparks and resets the expansion budget. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::Escalated);
        w.attempts = 3;
        w.last_reason = "NODATA:unsealed";
        s.queue = {w};
        s.goals[0].parked = true;
        s.goals[0].park_reason = "exhausted";
        auto mag = mag_fixture();
        MetaOrchestrator o;
        o.set_deliberator([](const WorldState&, const cyber::arch::MacroArchGraph*,
                             const MetaDecision& policy) {
            MetaDecision d = policy;
            d.action = MetaAction::Replan;
            GoalRevision r;
            r.goal_id = "g1";
            r.statement = "narrowed statement";
            r.target_file = "src/core/core.cpp";
            r.target_symbol = "sha256_scalar";
            d.revision = r;
            return d;
        });
        (void)o.run_once(s, {}, {}, &mag, 800);
        check(!s.goals[0].parked, "revision unparks the goal");
        check(s.goals[0].expansions == 0, "revision resets expansions");
        check(s.goals[0].park_reason.empty(), "revision clears the parking reason");
    }

    /* 35. Parking is recorded in the ledger and survives recording/replay. */
    {
        const std::string path = scratch("meta_ledger_park.jsonl").string();
        std::remove(path.c_str());
        MetaOrchestrator o(path);
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::Escalated);
        w.attempts = 3;
        w.last_reason = "NODATA:unsealed";
        s.queue = {w};
        const auto d = o.run_once(s, {}, {}, nullptr, 800);
        check(s.goals[0].parked, "goal parked after run");
        check(d.reason.find("parked=") != std::string::npos,
              "parking recorded in the decision reason");
        check(!o.ledger().empty() &&
                  o.ledger().back().find("parked=") != std::string::npos,
              "parking recorded in the ledger");
        check(s.goals[0].parked, "parked state survives recording");
        std::vector<std::string> lines;
        check(o.replay(&lines), "parking ledger replays");
        std::remove(path.c_str());
    }

    /* 36. Two identical runs are deterministic. */
    {
        auto run = [](std::vector<std::string>* ledger) {
            WorldState s;
            s.goals = {goal("g1")};
            s.queue = {item("w1", "g1"), item("w2", "g1")};
            MetaOrchestrator o;
            auto runner = [](const WorkItem&) {
                MetaCycleOutcome out;
                out.reason = "NODATA:unsealed";
                return out;
            };
            for (int i = 0; i < 3; ++i) (void)o.run_once(s, runner);
            *ledger = o.ledger();
        };
        std::vector<std::string> a;
        std::vector<std::string> b;
        run(&a);
        run(&b);
        check(a == b, "two identical runs produce identical ledgers");
    }

    /* 37. A bad_alloc in a cycle is typed, recorded, and the next item runs. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1"), item("w2", "g1")};
        MetaOrchestrator o;
        int calls = 0;
        auto runner = [&calls](const WorkItem& w) {
            ++calls;
            if (w.id == "w1") throw std::bad_alloc();
            MetaCycleOutcome out;
            out.reason = "NODATA:unsealed";
            return out;
        };
        const auto d = o.run_once(s, runner);
        check(calls == 2, "bad_alloc does not kill the cycle; next item runs");
        check(s.queue[0].state == WorkState::FailedNodata &&
                  s.queue[0].last_reason.find("phase=runner") != std::string::npos,
              "bad_alloc recorded as typed NODATA with its phase");
        check(s.queue[1].attempts == 1, "next goal dispatched after bad_alloc");
        check(d.work_id == "w2", "decision targets the surviving item");
    }

    /* 38. A parked goal with no new MAG signature stays parked and records
     * the typed rejection instead of Replanning into the same decomposition. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "sym:old", NodeKind::Symbol, EvidenceState::Observed,
                     "src/old.cpp", "old");
        WorldState s;
        s.goals = {goal("g1")};
        s.goals[0].parked = true;
        s.goals[0].park_reason = "exhausted";
        WorkItem w = item("w1", "g1", WorkState::Escalated);
        w.attempts = 3;
        w.last_reason = "NODATA:unsealed";
        w.target_file = "src/old.cpp";
        w.target_symbol = "old";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.run_once(s, {}, {}, &mag, 800);
        check(s.goals[0].parked, "no-evidence goal stays parked");
        check(d.reason.find("revision_rejected:no-new-evidence") != std::string::npos,
              "no-evidence rejection is typed in the decision");
        check(!o.ledger().empty() &&
                  o.ledger().back().find("revision_rejected:no-new-evidence") !=
                      std::string::npos,
              "no-evidence rejection is recorded in the ledger");
    }

    /* 39. An unattempted Requirement in the MAG restructures a parked goal:
     * it unparks, queues a NEW signature and the next step dispatches it. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "sym:old", NodeKind::Symbol, EvidenceState::Observed,
                     "src/old.cpp", "old");
        add_mag_node(mag, "req:new", NodeKind::Requirement, EvidenceState::Reachable,
                     "src/core/core.cpp", "new_symbol");
        WorldState s;
        s.goals = {goal("g1")};
        s.goals[0].parked = true;
        s.goals[0].park_reason = "exhausted";
        WorkItem w = item("w1", "g1", WorkState::Escalated);
        w.attempts = 3;
        w.last_reason = "NODATA:unsealed";
        w.target_file = "src/old.cpp";
        w.target_symbol = "old";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.run_once(s, {}, {}, &mag, 800);
        check(!s.goals[0].parked, "MAG evidence unparks the goal");
        check(s.goals[0].revisions == 1, "revision counted");
        check(s.goals[0].expansions == 0, "revision resets the expansion budget");
        check(s.goals[0].expansion_cap == 2, "revision grants a fresh bounded budget");
        check(d.proposal_json.find("revision_applied") != std::string::npos,
              "revision is recorded as applied");
        bool queued = false;
        for (const auto& q : s.queue) {
            if (q.id == "w:rev:g1:1" && q.target_file == "src/core/core.cpp" &&
                q.target_symbol == "new_symbol" && q.state == WorkState::Pending) {
                queued = true;
            }
        }
        check(queued, "revision queued the NEW MAG signature");
        const auto next = o.step(s, &mag, 800);
        check(next.action == MetaAction::Dispatch && next.work_id == "w:rev:g1:1",
              "next step dispatches the revised work");
    }

    /* 40. A compile/type failure routes to the ORACLE (the test), not a retry
     * of the same symbol. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "sym:foo", NodeKind::Symbol, EvidenceState::NoData,
                     "src/foo.cpp", "foo");
        add_mag_node(mag, "test:foo", NodeKind::Test, EvidenceState::Reachable,
                     "tests/test_foo.cpp", "test_foo");
        add_mag_edge(mag, "test:foo", "sym:foo", EdgeKind::Tests);
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 1;
        w.last_reason = "COMPILE_ERROR: undefined reference to foo";
        w.target_file = "src/foo.cpp";
        w.target_symbol = "sym:foo";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.step(s, &mag, 800);
        check(d.action == MetaAction::Replan, "compile family replans instead of retrying");
        check(d.follow_up.has_value(), "compile family carries a follow-up");
        if (d.follow_up.has_value()) {
            check(d.follow_up->target_file == "tests/test_foo.cpp" &&
                      d.follow_up->target_symbol == "test_foo",
                  "follow-up targets the oracle test");
        }
        (void)o.run_once(s, {}, {}, &mag, 800);
        bool queued = false;
        for (const auto& q : s.queue) {
            if (q.target_file == "tests/test_foo.cpp" &&
                q.target_symbol == "test_foo") {
                queued = true;
            }
        }
        check(queued, "oracle follow-up is materialized once");
        const std::size_t size_after = s.queue.size();
        for (auto& q : s.queue) {
            if (q.id == "w1") q.state = WorkState::FailedNodata;
        }
        (void)o.run_once(s, {}, {}, &mag, 800);
        check(s.queue.size() == size_after, "oracle follow-up dedupes by signature");
    }

    /* 41. A no-diff failure narrows the scope to a child target. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "src:foo", NodeKind::SourceUnit, EvidenceState::NoData,
                     "src/foo.cpp", "foo_unit");
        add_mag_node(mag, "sym:bar", NodeKind::Symbol, EvidenceState::NoData,
                     "src/foo.cpp", "bar");
        add_mag_edge(mag, "src:foo", "sym:bar", EdgeKind::DependsOn);
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 1;
        w.last_reason = "NODATA:no-diff patch produced no change";
        w.target_file = "src/foo.cpp";
        w.target_symbol = "src:foo";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.step(s, &mag, 800);
        check(d.action == MetaAction::Replan, "no-diff family replans");
        check(d.follow_up.has_value(), "no-diff family carries a narrowing item");
        if (d.follow_up.has_value()) {
            check(d.follow_up->target_symbol == "bar", "narrowing targets the child symbol");
        }
    }

    /* 42. Revisions are capped per goal and the cap is recorded. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "req:new", NodeKind::Requirement, EvidenceState::Reachable,
                     "src/core/core.cpp", "new_symbol");
        WorldState s;
        s.goals = {goal("g1")};
        s.goals[0].parked = true;
        s.goals[0].revisions = 3;
        s.goals[0].revision_budget = 3;
        WorkItem w = item("w1", "g1", WorkState::Escalated);
        w.attempts = 3;
        w.last_reason = "NODATA:unsealed";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.run_once(s, {}, {}, &mag, 800);
        check(s.goals[0].parked, "capped goal stays parked");
        check(s.goals[0].revisions == 3, "revision count does not exceed the cap");
        check(d.reason.find("revision_rejected:cap") != std::string::npos,
              "cap rejection is typed");
    }

    /* 43. Two identical revision runs are deterministic. */
    {
        using namespace cyber::arch;
        auto run = [](std::vector<std::string>* ledger, std::vector<std::string>* ids) {
            MacroArchGraph mag;
            add_mag_node(mag, "sym:old", NodeKind::Symbol, EvidenceState::Observed,
                         "src/old.cpp", "old");
            add_mag_node(mag, "req:new", NodeKind::Requirement,
                         EvidenceState::Reachable, "src/core/core.cpp", "new_symbol");
            WorldState s;
            s.goals = {goal("g1")};
            s.goals[0].parked = true;
            WorkItem w = item("w1", "g1", WorkState::Escalated);
            w.attempts = 3;
            w.last_reason = "NODATA:unsealed";
            w.target_file = "src/old.cpp";
            w.target_symbol = "old";
            s.queue = {w};
            MetaOrchestrator o;
            (void)o.run_once(s, {}, {}, &mag, 800);
            (void)o.run_once(s, {}, {}, &mag, 800);
            *ledger = o.ledger();
            ids->clear();
            for (const auto& q : s.queue) ids->push_back(q.id);
        };
        std::vector<std::string> la;
        std::vector<std::string> lb;
        std::vector<std::string> ia;
        std::vector<std::string> ib;
        run(&la, &ia);
        run(&lb, &ib);
        check(la == lb, "revision ledgers are deterministic");
        check(ia == ib, "revision queue order is deterministic");
    }

    /* 44. The goal store round-trips and survives a restart. */
    {
        const std::string path = scratch("goals_store_test.db").string();
        std::remove(path.c_str());
        std::remove((path + "-wal").c_str());
        std::remove((path + "-shm").c_str());

        WorldState s;
        Goal ga = goal("gA");
        ga.master_plane = "L4";
        ga.owning_plan = "07";
        ga.target_file = "src/a.cpp";
        ga.target_symbol = "a";
        ga.source = "test";
        Goal gb = goal("gB");
        gb.state = GoalState::Retired;
        gb.retire_reason = "sealed";
        gb.receipt_sha = "abc123";
        s.goals = {ga, gb};

        {
            GoalStore store(path);
            std::string err;
            check(store.open(&err), "goal store opens");
            check(store.save(s, &err), "goal store saves");
        }
        {
            GoalStore store(path);
            std::string err;
            check(store.open(&err), "goal store reopens after restart");
            bool empty = true;
            check(store.is_empty(&empty, &err) && !empty,
                  "goal store is not empty after save");
            WorldState out;
            check(store.load(out, &err), "goal store loads");
            check(out.goals.size() == 2, "goal store round-trips every goal");
            check(out.queue.size() == 1 && out.queue[0].target_symbol == "a",
                  "only the active goal queues work on load");
            bool retired_ok = false;
            for (const Goal& g : out.goals) {
                if (g.id == "gB") {
                    retired_ok = g.state == GoalState::Retired &&
                                 g.receipt_sha == "abc123";
                }
            }
            check(retired_ok, "retired state and receipt round-trip");
        }
        std::remove(path.c_str());
        std::remove((path + "-wal").c_str());
        std::remove((path + "-shm").c_str());
    }

    /* 44b. A TSV-imported goal carries its statement, owning plan and master
     * plane through the durable store into the rebuilt WorkItem so the
     * pipeline runner receives the real goal contract (not only prose). */
    {
        const std::filesystem::path tsv = scratch("goals_contract.tsv");
        {
            std::ofstream out(tsv, std::ios::binary | std::ios::trunc);
            out << "g-contract\tL4\t07\tsrc/core/core.cpp\tsha256_scalar\t"
                   "refactor sha256_scalar preserving exact output\tmake\tmake test\t"
                   "make bench\n";
        }
        const std::string path = scratch("goals_contract.db").string();
        std::remove(path.c_str());
        std::remove((path + "-wal").c_str());
        std::remove((path + "-shm").c_str());
        GoalStore store(path);
        std::string err;
        check(store.open(&err), "contract store opens");
        check(store.import_tsv(tsv.string(), &err), "contract TSV imports");
        WorldState out;
        check(store.load(out, &err), "contract store loads");
        check(out.queue.size() == 1, "contract goal queues one WorkItem");
        if (!out.queue.empty()) {
            const WorkItem& w = out.queue.front();
            check(w.goal_id == "g-contract", "WorkItem carries the goal id");
            check(w.statement == "refactor sha256_scalar preserving exact output",
                  "WorkItem carries the goal statement");
            check(w.owning_plan == "07", "WorkItem carries the owning plan");
            check(w.master_plane == "L4", "WorkItem carries the master plane");
        }
        (void)store.close();
        std::remove(path.c_str());
        std::remove((path + "-wal").c_str());
        std::remove((path + "-shm").c_str());
        std::remove(tsv.string().c_str());
    }

    /* 44c. A multi-file TSV row fans out into one goal and one WorkItem per
     * file, each carrying the shared statement plus its component scope. */
    {
        const std::filesystem::path tsv = scratch("goals_multifile.tsv");
        {
            std::ofstream out(tsv, std::ios::binary | std::ios::trunc);
            out << "g-multi\tL4\t07\tsrc/a.cpp;src/b.cpp\t\t"
                   "upgrade both components preserving their shared contract\t"
                   "make\tmake test\tmake bench\n";
        }
        const std::string path = scratch("goals_multifile.db").string();
        std::remove(path.c_str());
        std::remove((path + "-wal").c_str());
        std::remove((path + "-shm").c_str());
        GoalStore store(path);
        std::string err;
        check(store.open(&err), "multi-file store opens");
        check(store.import_tsv(tsv.string(), &err), "multi-file TSV imports");
        WorldState out;
        check(store.load(out, &err), "multi-file store loads");
        check(out.goals.size() == 2, "multi-file row creates one goal per file");
        check(out.queue.size() == 2, "multi-file row queues one WorkItem per file");
        bool saw_a = false, saw_b = false, suffix = false;
        for (const WorkItem& w : out.queue) {
            if (w.target_file == "src/a.cpp" && w.goal_id == "g-multi") saw_a = true;
            if (w.target_file == "src/b.cpp" && w.goal_id == "g-multi::f2") {
                saw_b = true;
                suffix = w.statement.find("[multi-file g-multi component 2/2: src/b.cpp]") !=
                         std::string::npos;
            }
        }
        check(saw_a && saw_b && suffix,
              "multi-file goals name each file and keep the shared contract");
        (void)store.close();
        std::remove(path.c_str());
        std::remove((path + "-wal").c_str());
        std::remove((path + "-shm").c_str());
        std::remove(tsv.string().c_str());
    }

    /* 45. A MAG gap creates exactly one deduped goal. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "req:orphan", NodeKind::Requirement,
                     EvidenceState::Reachable, "src/x.cpp", "x_sym");
        WorldState s;
        s.goals = {goal("g1")};
        s.goals[0].parked = true;
        MetaOrchestrator o;
        const auto first = o.mine_goals_from_mag(s, mag);
        check(first.size() == 1, "one MAG gap creates one goal");
        check(s.goals.size() == 2, "mined goal is appended");
        check(s.queue.size() == 1 && s.queue[0].target_symbol == "x_sym",
              "mined goal queues its target");
        check(s.queue.size() == 1 && s.queue[0].statement == s.goals[1].statement &&
                  s.queue[0].owning_plan == "07" && s.queue[0].master_plane == "L4",
              "mined WorkItem carries its goal statement, plan and plane");
        const auto second = o.mine_goals_from_mag(s, mag);
        check(second.empty(), "the same MAG gap is deduped");
    }

    /* 46. Goal creation is capped per cycle and in total. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        for (int i = 0; i < 5; ++i) {
            const std::string id = "req:c" + std::to_string(i);
            const std::string file = "src/c" + std::to_string(i) + ".cpp";
            const std::string sym = "c" + std::to_string(i);
            add_mag_node(mag, id.c_str(), NodeKind::Requirement,
                         EvidenceState::Reachable, file.c_str(), sym.c_str());
        }
        WorldState s;
        s.goals = {goal("g1")};
        MetaOrchestrator o;
        const auto created = o.mine_goals_from_mag(s, mag);
        check(created.size() == 2, "at most two goals are created per cycle");

        WorldState full;
        for (int i = 0; i < 256; ++i) {
            full.goals.push_back(goal("g" + std::to_string(i)));
        }
        const auto none = o.mine_goals_from_mag(full, mag);
        check(none.empty(), "the total goal cap stops creation");
    }

    /* 47. Goal creation order is deterministic. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "req:z", NodeKind::Requirement, EvidenceState::Reachable,
                     "src/z.cpp", "z");
        add_mag_node(mag, "req:a", NodeKind::Requirement, EvidenceState::Reachable,
                     "src/a.cpp", "a");
        WorldState s1;
        s1.goals = {goal("g1")};
        WorldState s2;
        s2.goals = {goal("g1")};
        MetaOrchestrator o;
        const auto a = o.mine_goals_from_mag(s1, mag);
        const auto b = o.mine_goals_from_mag(s2, mag);
        check(a == b, "mined goal order is deterministic");
    }

    /* 48. A retired goal never dispatches. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.goals[0].state = GoalState::Retired;
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        const auto d = o.step(s);
        check(d.action != MetaAction::Dispatch, "retired goal never dispatches");
    }

    /* 49. A sealed goal retires with its receipt. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        MetaCycleOutcome out;
        out.sealed = true;
        out.receipt_sha = "deadbeef";
        out.reason = "P7_SEALED";
        MetaOrchestrator::apply_outcome(s, "w1", out);
        check(s.goals[0].state == GoalState::Retired,
              "a fully sealed goal retires");
        check(s.goals[0].receipt_sha == "deadbeef",
              "retirement carries the seal receipt");
    }

    /* 50. A repeated failure with no untried MAG signature retires the goal
     * and records a hypothesis in the ledger instead of re-escalating. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "sym:only", NodeKind::Symbol, EvidenceState::NoData,
                     "src/only.cpp", "only");
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 3;
        w.last_reason = "NODATA:unsealed";
        w.target_file = "src/only.cpp";
        w.target_symbol = "sym:only";
        s.queue = {w};
        s.failure_counts["NODATA:unsealed"] = 3;
        MetaOrchestrator o;
        const auto d = o.run_once(s, {}, {}, &mag, 800);
        check(s.goals[0].state == GoalState::Retired,
              "no-alternative escalation retires the goal");
        check(!d.hypothesis.empty(), "retrospective hypothesis is set");
        check(!o.ledger().empty() &&
                  o.ledger().back().find("\"hypothesis\":") != std::string::npos,
              "hypothesis is recorded in the ledger");
        check(s.queue[0].state == WorkState::Abandoned,
              "the retired item is abandoned, not re-escalated");
    }

    /* 50b. A synthesis-quality refusal is not goal infeasibility: repeated
     * splice/compile failures park the goal without retiring it. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "sym:only2", NodeKind::Symbol, EvidenceState::NoData,
                     "src/only.cpp", "only2");
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1", WorkState::FailedNodata);
        w.attempts = 3;
        w.last_reason =
            "T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE [hole=0 ttc=0 parity=1]";
        w.target_file = "src/only.cpp";
        w.target_symbol = "sym:only2";
        s.queue = {w};
        s.failure_counts[MetaOrchestrator::failure_class(w.last_reason)] = 3;
        MetaOrchestrator o;
        const auto d = o.run_once(s, {}, {}, &mag, 800);
        check(s.goals[0].state != GoalState::Retired,
              "synthesis-quality failure never retires the goal");
        check(d.retire_goal_id.empty(), "no retire id emitted for synthesis-quality failure");
        check(d.reason.find("synthesis-quality-blocked") != std::string::npos,
              "synthesis-quality block is typed");
        check(s.goals[0].park_reason.find("blocked:synthesis-quality") != std::string::npos,
              "the goal is parked blocked:synthesis-quality");
    }

    /* 50c. A no-oracle prerequisite never copies target_file into target_symbol. */
    {
        WorldState s;
        Goal g = goal("g-no-oracle");
        g.target_file = "src/core/resources.cpp";
        g.target_symbol = "admit_work";
        s.goals = {g};
        WorkItem w = item("w1", "g-no-oracle", WorkState::FailedNodata);
        w.attempts = 2;
        w.repeated_failures = 2;
        w.target_file = "src/core/resources.cpp";
        w.target_symbol = "src/core/resources.cpp";
        w.last_reason = "NODATA:no-oracle:src/core/resources.cpp";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.run_once(s, {}, {}, nullptr, 800);
        bool found_prereq = false;
        bool bad_symbol = false;
        for (const Goal& pg : s.goals) {
            if (pg.prerequisite_of != "g-no-oracle") continue;
            found_prereq = true;
            if (pg.target_symbol == pg.target_file ||
                pg.target_symbol.find(".cpp") != std::string::npos) {
                bad_symbol = true;
            }
        }
        check(found_prereq, "a valid-symbol no-oracle prerequisite is created");
        check(!bad_symbol, "prerequisite target_symbol is never the file path");
        check(d.reason.find("prerequisite_created=") != std::string::npos,
              "prerequisite creation is recorded");
    }

    /* 51. Goal ideation is recorded in the ledger. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "req:orphan2", NodeKind::Requirement,
                     EvidenceState::Reachable, "src/y.cpp", "y_sym");
        WorldState s;
        s.goals = {goal("g1")};
        s.goals[0].parked = true;
        s.goals[0].revisions = 3;
        s.goals[0].revision_budget = 3;
        WorkItem w = item("w1", "g1", WorkState::Escalated);
        w.attempts = 3;
        w.last_reason = "NODATA:unsealed";
        s.queue = {w};
        MetaOrchestrator o;
        const auto d = o.run_once(s, {}, {}, &mag, 800);
        check(d.reason.find("ideated=") != std::string::npos,
              "ideation is reported in the decision");
        check(!o.ledger().empty() &&
                  o.ledger().back().find("ideated=") != std::string::npos,
              "ideation is recorded in the ledger");
    }

    /* 52. Closure on seal: the item seals, the goal retires with its receipt,
     * and the MAG target becomes Observed with the receipt as the reason. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "sym:sha", NodeKind::Symbol, EvidenceState::NoData,
                     "src/sha.cpp", "sha");
        WorldState s;
        s.goals = {goal("g1")};
        s.goals[0].owning_plan = "07";
        WorkItem w = item("w1", "g1");
        w.target_file = "src/sha.cpp";
        w.target_symbol = "sha";
        s.queue = {w};

        MetaCycleOutcome out;
        out.sealed = true;
        out.receipt_sha = "rcpt-1";
        out.reason = "P7_SEALED";
        MetaOrchestrator::apply_outcome(s, "w1", out, &mag);

        check(s.queue[0].state == WorkState::Sealed, "closure: item sealed");
        check(s.goals[0].state == GoalState::Retired, "closure: goal retired");
        check(s.goals[0].receipt_sha == "rcpt-1", "closure: goal carries the receipt");
        check(s.goals[0].retire_reason.find("rcpt-1") != std::string::npos,
              "closure: retire reason references the receipt");
        const Node* n = mag.node("sym:sha");
        check(n != nullptr && n->evidence == EvidenceState::Observed,
              "closure: MAG target is Observed");
        check(n != nullptr && n->evidence_reason.find("rcpt-1") != std::string::npos,
              "closure: MAG evidence reason is the receipt");
    }

    /* 53. An unsealed outcome - or a claimed seal without a receipt - never
     * closes anything and never touches the MAG. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "sym:sha", NodeKind::Symbol, EvidenceState::NoData,
                     "src/sha.cpp", "sha");
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1");
        w.target_file = "src/sha.cpp";
        w.target_symbol = "sha";
        s.queue = {w};

        MetaCycleOutcome out;
        out.sealed = false;
        out.reason = "NODATA:unsealed";
        MetaOrchestrator::apply_outcome(s, "w1", out, &mag);
        check(s.queue[0].state == WorkState::FailedNodata, "unsealed: item is NODATA");
        check(s.goals[0].state == GoalState::Active, "unsealed: goal stays active");
        check(mag.node("sym:sha")->evidence == EvidenceState::NoData,
              "unsealed: MAG evidence unchanged");

        MetaCycleOutcome no_receipt;
        no_receipt.sealed = true;
        no_receipt.receipt_sha = "";
        no_receipt.reason = "trust-me";
        MetaOrchestrator::apply_outcome(s, "w1", no_receipt, &mag);
        check(s.queue[0].state == WorkState::FailedNodata,
              "no-receipt seal: rejected");
        check(s.queue[0].last_reason == "RED:sealed-without-receipt",
              "no-receipt seal: typed reason");
        check(s.goals[0].state == GoalState::Active, "no-receipt seal: goal stays active");
        check(mag.node("sym:sha")->evidence == EvidenceState::NoData,
              "no-receipt seal: MAG evidence unchanged");
    }

    /* 54. Expanded and mined work inherit the goal's tooling commands. */
    {
        using namespace cyber::arch;
        {
            WorldState s;
            Goal g = goal("g1");
            g.compile_cmd = "cc -c";
            g.test_cmd = "tt";
            g.bench_cmd = "bb";
            s.goals = {g};
            s.queue = {item("w0", "g1", WorkState::Abandoned)};
            auto mag = mag_fixture();
            MetaOrchestrator o;
            const size_t added = o.expand_from_architecture(s, mag);
            check(added > 0, "expansion added work");
            bool inherited = true;
            for (size_t i = 1; i < s.queue.size(); ++i) {
                const auto& q = s.queue[i];
                if (q.goal_id != "g1") continue;
                if (q.compile_cmd != "cc -c" || q.test_cmd != "tt" || q.bench_cmd != "bb") {
                    inherited = false;
                }
            }
            check(inherited, "expanded work inherits the goal tooling");
        }
        {
            MacroArchGraph mag;
            add_mag_node(mag, "req:m", NodeKind::Requirement, EvidenceState::Reachable,
                         "src/m.cpp", "m_sym");
            WorldState s;
            s.goals = {goal("g1")};
            s.goals[0].owning_plan = "07"; /* tooling is owned per plan */
            s.goals[0].compile_cmd = "cc";
            s.goals[0].test_cmd = "tt";
            s.goals[0].bench_cmd = "bb";
            MetaOrchestrator o;
            const auto created = o.mine_goals_from_mag(s, mag);
            check(created.size() == 1, "mining created one goal");
            bool goal_ok = false;
            bool item_ok = false;
            for (const auto& g : s.goals) {
                if (g.id == created[0]) {
                    goal_ok = g.compile_cmd == "cc" && g.test_cmd == "tt" &&
                              g.bench_cmd == "bb";
                }
            }
            for (const auto& q : s.queue) {
                if (q.goal_id == created[0]) {
                    item_ok = q.compile_cmd == "cc" && q.test_cmd == "tt" &&
                              q.bench_cmd == "bb";
                }
            }
            check(goal_ok, "mined goal inherits tooling from the plan");
            check(item_ok, "mined work inherits the goal tooling");
        }
    }

    /* 55. A tooling-less goal parks as NODATA:no-tooling instead of
     * dispatching; supplying tooling unparks it. */
    {
        WorldState s;
        Goal g;
        g.id = "g1";
        g.statement = "no tooling";
        s.goals = {g};
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        int calls = 0;
        auto runner = [&calls](const WorkItem&) {
            ++calls;
            return MetaCycleOutcome{};
        };
        const auto d = o.run_once(s, runner);
        check(calls == 0, "tooling-less goal is not dispatched");
        check(s.goals[0].parked, "tooling-less goal is parked");
        check(s.goals[0].park_reason == "NODATA:no-tooling",
              "tooling-less goal has the typed reason");
        check(d.reason.find("NODATA:no-tooling") != std::string::npos,
              "tooling-less parking is in the decision reason");
        check(!o.ledger().empty() &&
                  o.ledger().back().find("NODATA:no-tooling") != std::string::npos,
              "tooling-less parking is in the ledger");

        s.goals[0].compile_cmd = "cc";
        const auto d2 = o.run_once(s, runner);
        check(!s.goals[0].parked, "supplying tooling unparks the goal");
        check(calls == 1, "tooled goal dispatches");
        check(d2.action == MetaAction::Dispatch, "tooled goal decision is Dispatch");
    }

    /* 56. Requirement ids are parsed from work ids that encode them. */
    {
        check(MetaOrchestrator::requirement_from_work_id(
                  "wi-goal:mag:inv:00:CW_AUTOPILOT_UNWIRED-req:01:REQ-A01-01") ==
                  "REQ-A01-01",
              "requirement parsed from a work id");
        check(MetaOrchestrator::requirement_from_work_id(
                  "wi-x-req:05:REQ-05-EFFECT-CLAIM-DURABLE") == "REQ-05-EFFECT-CLAIM-DURABLE",
              "requirement keeps its internal dashes");
        check(MetaOrchestrator::requirement_from_work_id("w:goal:x").empty(),
              "work id without a requirement yields empty");
    }

    /* 57. A sealed run records a machine-readable closure line keyed by
     * plan + requirement. */
    {
        const std::string path = scratch("meta_closure_ledger.jsonl").string();
        std::remove(path.c_str());
        WorldState s;
        s.goals = {goal("g1")};
        s.goals[0].owning_plan = "07";
        s.queue = {item("wi-x-req:01:REQ-A01-01", "g1")};
        MetaOrchestrator o(path);
        auto runner = [](const WorkItem&) {
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "rcpt-9";
            out.reason = "P7_SEALED";
            return out;
        };
        (void)o.run_once(s, runner);
        check(!o.ledger().empty(), "closure ledger line recorded");
        const std::string& line = o.ledger().back();
        check(line.find("\"closure\":true") != std::string::npos,
              "closure line is marked");
        check(line.find("\"receipt_sha\":\"rcpt-9\"") != std::string::npos,
              "closure line carries the receipt");
        check(line.find("\"owning_plan\":\"07\"") != std::string::npos,
              "closure line carries the owning plan");
        check(line.find("\"requirement\":\"REQ-A01-01\"") != std::string::npos,
              "closure line carries the requirement");
        check(line.find("\"completion\":\"07/REQ-A01-01\"") != std::string::npos,
              "closure line carries the plan/REQ completion key");
        check(o.replay(), "closure ledger replays");
        std::remove(path.c_str());
    }

    /* 58. Two identical closure runs are deterministic. */
    {
        auto run = [](std::vector<std::string>* ledger) {
            WorldState s;
            s.goals = {goal("g1")};
            s.goals[0].owning_plan = "07";
            s.queue = {item("wi-x-req:01:REQ-A01-01", "g1")};
            MetaOrchestrator o;
            auto runner = [](const WorkItem&) {
                MetaCycleOutcome out;
                out.sealed = true;
                out.receipt_sha = "rcpt-9";
                return out;
            };
            (void)o.run_once(s, runner);
            *ledger = o.ledger();
        };
        std::vector<std::string> a;
        std::vector<std::string> b;
        run(&a);
        run(&b);
        check(a == b, "two identical closure runs produce identical ledgers");
    }

    /* 59. The release plan dedupes by signature and orders dependencies
     * before dependents. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "sym:b", NodeKind::Symbol, EvidenceState::NoData,
                     "src/b.cpp", "b");
        add_mag_node(mag, "req:a", NodeKind::Requirement, EvidenceState::NoData,
                     "src/a.cpp", "a");
        add_mag_edge(mag, "req:a", "sym:b", EdgeKind::DependsOn);
        WorldState s;
        s.goals = {goal("g1")};
        s.goals[0].owning_plan = "07";
        WorkItem w1 = item("w1", "g1");
        w1.target_file = "src/a.cpp";
        w1.target_symbol = "a";
        WorkItem w2 = item("w2", "g1");
        w2.target_file = "src/a.cpp";
        w2.target_symbol = "a";
        s.queue = {w1, w2};
        MetaOrchestrator o;
        const ReleasePlan p = compile_release_plan(s, &mag, 64);
        const auto index_of = [&p](const std::string& sym) -> long {
            for (size_t i = 0; i < p.items.size(); ++i) {
                if (p.items[i].target_symbol == sym) return static_cast<long>(i);
            }
            return -1;
        };
        check(index_of("a") >= 0 && index_of("b") >= 0, "plan carries both targets");
        long count_a = 0;
        for (const PlanItem& it : p.items) {
            if (it.target_symbol == "a") ++count_a;
        }
        check(count_a == 1, "plan dedupes the duplicated signature");
        check(index_of("b") < index_of("a"), "dependency is ordered before its dependent");
        bool gates = true;
        for (const PlanItem& it : p.items) {
            if (it.expected_gate.empty() || it.expected_gate.rfind("NODATA", 0) == 0) {
                gates = false;
            }
        }
        check(gates, "every planned item has an expected gate");
        check(!p.plan_sha256.empty(), "plan carries a sha");
        const ReleasePlan q = compile_release_plan(s, &mag, 64);
        check(release_plan_to_json(p) == release_plan_to_json(q),
              "twin plan compilations are byte-identical");
    }

    /* 60. A toolless untargeted item is excluded, not invalidated; a
     * dependency cycle is still a structural invalidation. */
    {
        WorldState s;
        Goal g;
        g.id = "g1";
        g.statement = "no tooling";
        s.goals = {g};
        MetaOrchestrator o;
        const ReleasePlan p = compile_release_plan(s, nullptr, 64);
        std::string why;
        check(p.items.empty(), "toolless untargeted item is not executable");
        check(!p.exclusions.empty() &&
                  p.exclusions[0].find("excluded:NODATA:no-tooling") != std::string::npos,
              "exclusion carries a typed receipt");
        check(validate_release_plan(s, p, &why),
              "an exclusion does not invalidate the plan");

        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "req:x", NodeKind::Requirement, EvidenceState::NoData,
                     "src/x.cpp", "x");
        add_mag_node(mag, "req:y", NodeKind::Requirement, EvidenceState::NoData,
                     "src/y.cpp", "y");
        add_mag_edge(mag, "req:x", "req:y", EdgeKind::DependsOn);
        add_mag_edge(mag, "req:y", "req:x", EdgeKind::DependsOn);
        WorldState c;
        c.goals = {goal("g1")};
        const ReleasePlan cyclic = compile_release_plan(c, &mag, 64);
        std::string cycle_why;
        check(!validate_release_plan(c, cyclic, &cycle_why), "cyclic plan is rejected");
        check(cycle_why.find("dependency-cycle") != std::string::npos,
              "rejection names the cycle");
    }

    /* 61. Nothing dispatches before the plan validates. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "req:x", NodeKind::Requirement, EvidenceState::NoData,
                     "src/x.cpp", "x");
        add_mag_node(mag, "req:y", NodeKind::Requirement, EvidenceState::NoData,
                     "src/y.cpp", "y");
        add_mag_edge(mag, "req:x", "req:y", EdgeKind::DependsOn);
        add_mag_edge(mag, "req:y", "req:x", EdgeKind::DependsOn);
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        int calls = 0;
        auto runner = [&calls](const WorkItem&) {
            ++calls;
            return MetaCycleOutcome{};
        };
        const auto blocked = o.run_once(s, runner, {}, &mag, 800);
        check(blocked.action == MetaAction::NoData, "invalid plan blocks dispatch");
        check(blocked.reason.find("plan-invalid") != std::string::npos,
              "invalid plan is a typed NoData");
        check(calls == 0, "runner is not called before validation");
        check(blocked.release.has_value() && !blocked.plan_ready,
              "decision carries the unvalidated plan view");
        const auto allowed = o.run_once(s, runner, {}, nullptr, 800);
        check(allowed.action == MetaAction::Dispatch, "a valid plan allows dispatch");
        check(calls == 1, "runner runs once the plan validates");
    }

    /* 62. An unsealed outcome dials: compile -> oracle, no-diff -> narrow,
     * and the cap blocks with an honest reason. */
    {
        check(derive_dial("COMPILE_ERROR: undefined reference to foo", 0).dial_action ==
                  "new-oracle",
              "compile dials to a new oracle");
        check(derive_dial("NODATA:no-diff patch produced no change", 0).dial_action ==
                  "narrow",
              "no-diff dials narrower");
        check(derive_dial("NODATA:no-oracle:foo", 0).dial_action == "new-oracle",
              "oracle absence dials a new oracle");
        const DialDecision gate_dial =
            derive_dial("RED:CONTROL_GATE_HELD", 0);
        check(gate_dial.failure_class == "control" && gate_dial.dial_action == "audit",
              "control gate dials audit, never a blind retry");
        const DialDecision rights_dial =
            derive_dial("red:rights_violation", 0);
        check(rights_dial.failure_class == "rights" && rights_dial.dial_action == "audit",
              "case-folded rights violation stays in the rights family");
        const DialDecision capped = derive_dial("COMPILE_ERROR: foo", 5, 5);
        check(capped.blocked && capped.round == 6, "cap blocks a spent dial budget");

        using namespace cyber::arch;
        MacroArchGraph mag;
        add_mag_node(mag, "sym:foo", NodeKind::Symbol, EvidenceState::NoData,
                     "src/foo.cpp", "foo");
        add_mag_node(mag, "test:foo", NodeKind::Test, EvidenceState::Reachable,
                     "tests/test_foo.cpp", "test_foo");
        add_mag_edge(mag, "test:foo", "sym:foo", EdgeKind::Tests);
        WorldState s;
        s.goals = {goal("g1")};
        WorkItem w = item("w1", "g1");
        w.target_file = "src/foo.cpp";
        w.target_symbol = "sym:foo";
        s.queue = {w};
        MetaOrchestrator o;
        auto runner = [](const WorkItem&) {
            MetaCycleOutcome out;
            out.reason = "COMPILE_ERROR: undefined reference to foo";
            return out;
        };
        const auto d = o.run_once(s, runner, {}, &mag, 800);
        check(d.action == MetaAction::Dispatch, "compile failure ran");
        check(d.dial_class == "compile" && d.dial_action == "new-oracle",
              "compile outcome dials to the oracle");
        check(d.dial_round == 1, "dial round is counted");
        check(s.release_plan.has_value(), "plan survives the cycle");
        bool running = false;
        for (const PlanItem& it : s.release_plan->items) {
            if (it.target_symbol == "sym:foo") {
                running = it.state == "running" && it.dial_rounds == 1;
            }
        }
        check(running, "plan item records the dial round");
        const auto next = o.run_once(s, runner, {}, &mag, 800);
        check(next.action == MetaAction::Replan, "compile family replans to the oracle");
        bool oracle_queued = false;
        for (const WorkItem& q : s.queue) {
            if (q.target_file == "tests/test_foo.cpp" && q.target_symbol == "test_foo") {
                oracle_queued = true;
            }
        }
        check(oracle_queued, "dial materializes the oracle signature");

        /* Cap: a plan item with a spent budget blocks instead of dialling. */
        WorldState c;
        c.goals = {goal("g1")};
        WorkItem cw = item("w1", "g1");
        cw.target_file = "src/foo.cpp";
        cw.target_symbol = "foo";
        c.queue = {cw};
        ReleasePlan plan = compile_release_plan(c, &mag, 64);
        std::string why;
        plan.validated = validate_release_plan(c, plan, &why);
        for (PlanItem& it : plan.items) {
            if (it.target_symbol == "foo") it.dial_rounds = 5;
        }
        c.release_plan = plan;
        MetaOrchestrator o2;
        const auto blocked = o2.run_once(c, runner, {}, &mag, 800);
        check(blocked.dial_action == "blocked", "spent dial budget blocks");
        check(blocked.reason.find("dial=blocked:cap") != std::string::npos,
              "block is recorded with its reason");
        bool is_blocked = false;
        for (const PlanItem& it : c.release_plan->items) {
            if (it.target_symbol == "foo") is_blocked = it.state == "blocked";
        }
        check(is_blocked, "plan item is blocked at the cap");
    }

    /* 63. Only a sealed receipt with a gate report marks an item passed, and
     * a ready plan stamps v1 then v2. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        auto runner = [](const WorkItem&) {
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "rcpt-v1";
            out.reason = "P7_SEALED";
            return out;
        };
        const auto d1 = o.run_once(s, runner);
        check(d1.release_record.has_value() && d1.release_record->version == 1,
              "a ready release stamps v1");
        check(s.release_version == 1, "world records v1");
        check(d1.release_record->readiness == "production-ready", "record is production ready");
        check(!d1.release_record->receipt_sha.empty(), "release record carries a receipt");

        s.goals.push_back(goal("g2"));
        s.queue.push_back(item("w2", "g2"));
        const auto d2 = o.run_once(s, runner);
        check(d2.release_record.has_value() && d2.release_record->version == 2,
              "the next ready release stamps v2");
        check(s.release_version == 2 && s.releases.size() == 2, "versions are monotonic");
    }

    /* 64. Readiness rejects a blocked item and accepts an all-passed plan. */
    {
        ReleasePlan blocked;
        blocked.validated = true;
        blocked.plan_sha256 = "sha";
        PlanItem bi;
        bi.id = "pi:1";
        bi.state = "blocked";
        bi.last_reason = "NODATA:dial-cap:compile";
        blocked.items = {bi};
        std::string why;
        check(!is_production_ready(blocked, {}, &why), "blocked item is not ready");
        check(why.find("blocked") != std::string::npos, "readiness names the blocker");

        ReleasePlan passed = blocked;
        passed.items[0].state = "passed";
        passed.items[0].last_reason = "sealed receipt=r1 gate=PASS";
        WorkItem sealed = item("w1", "");
        sealed.state = WorkState::Sealed;
        check(is_production_ready(passed, {sealed}, &why), "all-passed plan is ready");

        ReleasePlan no_gate = passed;
        no_gate.items[0].last_reason = "sealed receipt=r1";
        check(!is_production_ready(no_gate, {sealed}, &why),
              "a pass without a gate report is rejected");

        ReleasePlan not_validated = passed;
        not_validated.validated = false;
        check(!is_production_ready(not_validated, {sealed}, &why),
              "an unvalidated plan is never ready");
    }

    /* 65. A toolless C++ item derives the documented default tooling. */
    {
        WorldState s;
        Goal g;
        g.id = "g1";
        g.statement = "untooled C++ goal";
        g.target_file = "src/core/core.cpp";
        g.target_symbol = "sha256_scalar";
        s.goals = {g};
        const ReleasePlan p = compile_release_plan(s, nullptr, 64);
        check(p.exclusions.empty(), "a C++ target is not excluded");
        check(p.items.size() == 1, "the C++ target is planned");
        const PlanItem& it = p.items[0];
        check(it.compile_cmd.find("-fsyntax-only src/core/core.cpp") != std::string::npos,
              "default compile template is derived");
        check(it.compile_cmd.find("-Werror") != std::string::npos,
              "default template keeps -Werror");
        check(it.test_cmd == "build/test_core", "owning test binary is derived");
        check(it.bench_cmd.find("tests/bench_tost.cpp") != std::string::npos &&
                  it.bench_cmd.find("--bench sha256_scalar") != std::string::npos,
              "registered bench harness is derived");
        check(it.last_reason.find("derived-tooling:compile") != std::string::npos &&
                  it.last_reason.find("derived-tooling:test") != std::string::npos &&
                  it.last_reason.find("derived-tooling:bench") != std::string::npos,
              "each derivation is recorded");
        const ReleasePlan q = compile_release_plan(s, nullptr, 64);
        check(release_plan_to_json(p) == release_plan_to_json(q),
              "derivation is deterministic");
    }

    /* 66. A toolless non-C++ item is excluded with a receipt while the rest of
     * the plan still dispatches. */
    {
        WorldState s;
        Goal docs;
        docs.id = "g1";
        docs.statement = "docs only";
        docs.target_file = "docs/readme.md";
        docs.target_symbol = "readme";
        s.goals = {docs, goal("g2")};
        s.queue = {item("w2", "g2")};
        MetaOrchestrator o;
        const ReleasePlan p = compile_release_plan(s, nullptr, 64);
        check(!p.exclusions.empty() &&
                  p.exclusions[0].find("pi:goal:g1") != std::string::npos,
              "non-C++ toolless item is excluded");
        bool g1_present = false;
        for (const PlanItem& it : p.items) {
            if (it.goal_id == "g1") g1_present = true;
        }
        check(!g1_present, "excluded item is not in the executable plan");
        std::string why;
        check(validate_release_plan(s, p, &why), "an exclusion does not invalidate the plan");

        int calls = 0;
        auto runner = [&calls](const WorkItem&) {
            ++calls;
            return MetaCycleOutcome{};
        };
        const auto d = o.run_once(s, runner);
        check(calls == 1 && d.work_id == "w2", "the remaining item still dispatches");
        check(!o.ledger().empty() &&
                  o.ledger().back().find("excluded:NODATA:no-tooling") !=
                      std::string::npos,
              "the exclusion receipt is in the ledger");
    }

    /* 67. The plan digest changes only when the plan changes; progress is
     * recorded against the same digest and the plan is recorded once. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1")};
        const ReleasePlan a = compile_release_plan(s, nullptr, 64);
        const ReleasePlan b = compile_release_plan(s, nullptr, 64);
        check(a.plan_sha256 == b.plan_sha256, "digest is stable for an unchanged plan");

        WorkItem extra = item("w2", "g1");
        extra.target_file = "src/zzz.cpp";
        extra.target_symbol = "zzz";
        s.queue.push_back(extra);
        const ReleasePlan c = compile_release_plan(s, nullptr, 64);
        check(c.plan_sha256 != a.plan_sha256, "a new item changes the digest");

        WorldState r;
        r.goals = {goal("g1")};
        r.queue = {item("w1", "g1")};
        MetaOrchestrator o;
        auto runner = [](const WorkItem&) {
            MetaCycleOutcome out;
            out.reason = "COMPILE_ERROR: x";
            return out;
        };
        (void)o.run_once(r, runner);
        check(r.release_plan.has_value(), "plan persists across a dial");
        const std::string sha = r.release_plan->plan_sha256;
        bool dialed = false;
        for (const PlanItem& it : r.release_plan->items) {
            if (it.dial_rounds > 0) dialed = true;
        }
        check(dialed, "a dial round was recorded");
        size_t full_records = 0;
        for (const std::string& line : o.ledger()) {
            if (line.find("\"plan\":{") != std::string::npos) ++full_records;
        }
        check(full_records == 1, "the full plan is recorded once");
        check(o.ledger().back().find("\"plan_sha256\":\"" + sha + "\"") !=
                  std::string::npos,
              "progress is recorded against the same digest");
    }

    /* 68. Twin release runs (derivation + exclusion + dial) are byte-identical. */
    {
        auto run = [](std::vector<std::string>* ledger, std::string* sha) {
            WorldState s;
            Goal cpp;
            cpp.id = "g1";
            cpp.target_file = "src/core/core.cpp";
            cpp.target_symbol = "sha256_scalar";
            Goal docs;
            docs.id = "gx";
            docs.target_file = "docs/x.md";
            docs.target_symbol = "x";
            s.goals = {cpp, docs};
            MetaOrchestrator o;
            auto runner = [](const WorkItem&) { return MetaCycleOutcome{}; };
            (void)o.run_once(s, runner);
            *ledger = o.ledger();
            *sha = s.release_plan.has_value() ? s.release_plan->plan_sha256 : std::string{};
        };
        std::vector<std::string> la;
        std::vector<std::string> lb;
        std::string sa;
        std::string sb;
        run(&la, &sa);
        run(&lb, &sb);
        check(la == lb, "twin release ledgers are identical");
        check(!sa.empty() && sa == sb, "twin release digests are identical");
    }

    /* 69. Audit detects every finding class on planted goals, in a
     * deterministic (goal id, class) order. */
    {
        using namespace cyber::arch;
        MacroArchGraph mag;
        Node pn;
        pn.id = "plan:07";
        pn.name = "07";
        pn.kind = NodeKind::Plan;
        pn.owning_plan = "07";
        std::string err;
        mag.add_node(std::move(pn), &err);

        WorldState s;
        Goal missing = goal("g-missing");
        missing.target_file = "src/does_not_exist.cpp";
        missing.target_symbol = "gone";
        Goal bad = goal("g-bad");
        bad.target_file = "src/core/core.cpp";
        bad.target_symbol = "sha256_scalar";
        bad.compile_cmd = "make -j";
        Goal dup1 = goal("g-dup1");
        dup1.target_file = "src/core/core.cpp";
        dup1.target_symbol = "dup";
        Goal dup2 = goal("g-dup2");
        dup2.target_file = "src/core/core.cpp";
        dup2.target_symbol = "dup";
        Goal stale = goal("g-stale");
        stale.target_file = "src/core/core.cpp";
        stale.target_symbol = "stale";
        Goal scope = goal("g-scope");
        scope.target_file = "src/core/core.cpp";
        scope.target_symbol = "scope";
        scope.owning_plan = "99";
        Goal vague = goal("g-vague");
        vague.target_file = "src/core/core.cpp";
        vague.target_symbol = "vague";
        vague.statement = "the thing";
        s.goals = {missing, bad, dup1, dup2, stale, scope, vague};
        s.queue = {item("ws", "g-stale", WorkState::Sealed)};

        MetaOrchestrator o;
        const auto findings = o.audit_goals(s, &mag, ".");
        const auto has = [&findings](const char* cls) {
            for (const GoalAuditFinding& f : findings) {
                if (f.finding_class == cls) return true;
            }
            return false;
        };
        check(has("missing-target"), "audit: missing-target");
        check(has("invalid-tooling"), "audit: invalid-tooling");
        check(has("duplicate"), "audit: duplicate");
        check(has("stale-sealed"), "audit: stale-sealed");
        check(has("out-of-scope"), "audit: out-of-scope");
        check(has("unactionable"), "audit: unactionable");
        bool sorted = true;
        for (size_t i = 1; i < findings.size(); ++i) {
            if (std::make_tuple(findings[i - 1].goal_id,
                                findings[i - 1].finding_class) >
                std::make_tuple(findings[i].goal_id, findings[i].finding_class)) {
                sorted = false;
            }
        }
        check(sorted, "audit order is (goal id, class)");
        const auto again = o.audit_goals(s, &mag, ".");
        check(again.size() == findings.size(), "audit is deterministic");
    }

    /* 70. Retarget fixes a duplicate; the amendment is receipt-shaped and
     * carries prev_* provenance and a version bump. */
    {
        WorldState s;
        Goal a = goal("g1");
        a.target_file = "src/core/core.cpp";
        a.target_symbol = "same";
        Goal b = goal("g2");
        b.target_file = "src/core/core.cpp";
        b.target_symbol = "same";
        s.goals = {a, b};
        MetaOrchestrator o;
        GoalAmendment am;
        am.goal_id = "g2";
        am.action = "retarget";
        am.fields["target_file"] = "src/control/meta_orchestrator.cpp";
        am.fields["target_symbol"] = "unique";
        am.rationale = "test retarget";
        std::string why;
        check(o.apply_amendment(s, am, &why), "retarget applies");
        check(s.goals[1].target_file == "src/control/meta_orchestrator.cpp",
              "retarget changed the target");
        check(s.goals[1].version == 2, "version incremented");
        bool dup = false;
        for (const GoalAuditFinding& f : o.audit_goals(s, nullptr, ".")) {
            if (f.finding_class == "duplicate") dup = true;
        }
        check(!dup, "retarget resolved the duplicate");
        check(!o.ledger().empty() &&
                  o.ledger().back().find("\"prev_target_file\":\"src/core/core.cpp\"") !=
                      std::string::npos,
              "prev_* provenance is in the ledger");
        check(o.ledger().back().find("\"receipt_sha\":\"") != std::string::npos,
              "amendment ledger line is receipt-shaped");
        check(o.ledger().back().find("\"action\":\"Amendment\"") != std::string::npos,
              "amendment ledger line names the action");
        check(o.replay(), "amendment ledger replays");
    }

    /* 71. Stale-sealed proposes retire and retiring keeps the goal with a
     * reason. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1", WorkState::Sealed)};
        MetaOrchestrator o;
        bool proposed = false;
        for (const GoalAmendment& a : o.generate_amendments(s, nullptr, ".", 3)) {
            if (a.goal_id == "g1" && a.action == "retire") proposed = true;
        }
        check(proposed, "stale-sealed proposes retire");
        GoalAmendment am;
        am.goal_id = "g1";
        am.action = "retire";
        am.fields["reason"] = "stale-sealed";
        std::string why;
        check(o.apply_amendment(s, am, &why), "retire applies");
        check(s.goals[0].state == GoalState::Retired && s.goals[0].parked &&
                  s.goals[0].park_reason == "stale-sealed",
              "retire keeps the goal with its reason");
    }

    /* 72. Reword fixes an unactionable statement. */
    {
        WorldState s;
        Goal g = goal("g1");
        g.statement = "the thing";
        s.goals = {g};
        MetaOrchestrator o;
        const auto proposals = o.generate_amendments(s, nullptr, ".", 3);
        const GoalAmendment* reword = nullptr;
        for (const GoalAmendment& a : proposals) {
            if (a.action == "reword") reword = &a;
        }
        check(reword != nullptr, "unactionable proposes reword");
        if (reword != nullptr) {
            std::string why;
            check(o.apply_amendment(s, *reword, &why), "reword applies");
        }
        bool unactionable = false;
        for (const GoalAuditFinding& f : o.audit_goals(s, nullptr, ".")) {
            if (f.finding_class == "unactionable") unactionable = true;
        }
        check(!unactionable, "reword resolved the unactionable goal");
    }

    /* 73. Retool adds derivable tooling to a C++ goal. */
    {
        WorldState s;
        Goal g;
        g.id = "g1";
        g.statement = "Implement the thing";
        g.target_file = "src/core/core.cpp";
        g.target_symbol = "sha256_scalar";
        s.goals = {g};
        MetaOrchestrator o;
        const auto proposals = o.generate_amendments(s, nullptr, ".", 3);
        const GoalAmendment* retool = nullptr;
        for (const GoalAmendment& a : proposals) {
            if (a.action == "retool") retool = &a;
        }
        check(retool != nullptr, "missing tooling proposes retool");
        if (retool != nullptr) {
            std::string why;
            check(o.apply_amendment(s, *retool, &why), "retool applies");
        }
        check(!s.goals[0].compile_cmd.empty(), "retool added a compile command");
        check(s.goals[0].version == 2, "retool bumped the version");
        bool invalid = false;
        for (const GoalAuditFinding& f : o.audit_goals(s, nullptr, ".")) {
            if (f.finding_class == "invalid-tooling") invalid = true;
        }
        check(!invalid, "retool resolved invalid-tooling");
    }

    /* 74. A sealed goal refuses an amendment; clearing tooling is refused. */
    {
        WorldState s;
        Goal sealed = goal("g1");
        sealed.target_file = "src/core/core.cpp";
        sealed.target_symbol = "x";
        sealed.state = GoalState::Retired;
        sealed.receipt_sha = "r1";
        sealed.retire_reason = "sealed receipt=r1";
        s.goals = {sealed};
        MetaOrchestrator o;
        GoalAmendment am;
        am.goal_id = "g1";
        am.action = "retarget";
        am.fields["target_file"] = "src/control/meta_orchestrator.cpp";
        am.fields["target_symbol"] = "y";
        std::string why;
        check(!o.apply_amendment(s, am, &why), "sealed goal refuses amendment");
        check(why.find("sealed") != std::string::npos, "refusal names the sealed goal");

        WorldState t;
        t.goals = {goal("g1")};
        GoalAmendment clear;
        clear.goal_id = "g1";
        clear.action = "retool";
        check(!o.apply_amendment(t, clear, &why), "clearing tooling is refused");
        check(t.goals[0].version == 1, "a refusal does not bump the version");
        check(why.find("clears-tooling") != std::string::npos,
              "refusal names the invariant");
    }

    /* 75. Amendment generation is capped, deduped and deterministic. */
    {
        WorldState s;
        for (int i = 0; i < 6; ++i) {
            Goal g;
            g.id = "g" + std::to_string(i);
            g.statement = "the thing";
            g.target_file = "src/core/core.cpp";
            g.target_symbol = "s" + std::to_string(i);
            s.goals.push_back(g);
        }
        MetaOrchestrator o;
        const auto first = o.generate_amendments(s, nullptr, ".", 3);
        check(first.size() <= 3, "amendments are capped per cycle");
        std::set<std::string> keys;
        bool unique = true;
        for (const GoalAmendment& a : first) {
            if (!keys.insert(a.goal_id + "|" + a.action).second) unique = false;
        }
        check(unique, "amendments are deduped");
        const auto second = o.generate_amendments(s, nullptr, ".", 3);
        bool same = first.size() == second.size();
        for (size_t i = 0; same && i < first.size(); ++i) {
            same = first[i].goal_id == second[i].goal_id &&
                   first[i].action == second[i].action &&
                   first[i].fields == second[i].fields;
        }
        check(same, "amendment generation is deterministic");
    }

    /* 76. The ideation seam feeds generation but still goes through the
     * amendment gate. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        MetaOrchestrator o;
        o.set_amendment_source([](const WorldState&) {
            GoalAmendment a;
            a.goal_id = "g1";
            a.action = "reword";
            a.fields["statement"] = "Implement the seam target";
            a.rationale = "source";
            GoalAmendment bad;
            bad.goal_id = "g1";
            bad.action = "teleport";
            return std::vector<GoalAmendment>{a, bad};
        });
        GoalAmendment source;
        GoalAmendment bad;
        bool have_source = false;
        bool have_bad = false;
        for (const GoalAmendment& a : o.generate_amendments(s, nullptr, ".", 8)) {
            if (a.rationale == "source") {
                source = a;
                have_source = true;
            }
            if (a.action == "teleport") {
                bad = a;
                have_bad = true;
            }
        }
        check(have_source && have_bad, "source amendments are generated");
        std::string why;
        check(o.apply_amendment(s, source, &why), "source amendment goes through the gate");
        check(s.goals[0].statement == "Implement the seam target",
              "source amendment applied");
        check(!o.apply_amendment(s, bad, &why),
              "an unknown action from the source is refused");
    }

    /* 77. A MAG gap projects to an invention seed and the invention stack
     * unifies it into a non-empty architecture delta. */
    {
        using namespace cyber::arch;
        std::vector<Node> nodes;
        Node n;
        n.id = "sym:gap";
        n.name = "sym:gap";
        n.kind = NodeKind::Symbol;
        n.evidence = EvidenceState::NoData;
        n.master_plane = "L4";
        n.owning_plan = "07";
        n.attrs["target_file"] = "src/control/meta_orchestrator.cpp";
        n.attrs["symbol"] = "gap_symbol";
        nodes.push_back(n);
        const auto seeds = cyber::invent::collect_mag_seeds(nodes, {}, {});
        check(seeds.size() == 1, "a MAG gap yields one invention seed");
        const std::vector<std::string> sigs{"07|section|the conductor stays pure"};
        std::string nd;
        const auto candidates = cyber::invent::invent(seeds, sigs, 16, &nd);
        const auto delta = cyber::invent::unify(candidates);
        check(!delta.items.empty(), "a MAG gap seed produces an architecture delta");
        check(!delta.delta_sha256.empty(), "the delta carries its sha");
    }

    /* 78. An ideated item WITH an acceptance test is applied through the
     * amendment gate and recorded with its test. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        MetaOrchestrator o;
        cyber::invent::ArchitectureDelta delta;
        delta.delta_sha256 = "deadbeef";
        cyber::invent::Candidate c;
        c.id = "IDEA-test";
        c.title = "Harden the conductor seam";
        c.operator_name = "GENERALIZE";
        c.scale = cyber::invent::Scale::Symbol;
        c.target_file = "src/control/meta_orchestrator.cpp";
        c.target_symbol = "ideated_symbol";
        c.acceptance_test = "metric=unit test; control=HEAD; threshold=pass";
        delta.items.push_back(c);
        std::string note;
        const auto applied = o.apply_ideation_delta(s, delta, &note);
        check(applied.size() == 1, "an item with an acceptance test is applied");
        check(s.goals.size() == 2, "the ideated goal is added");
        check(note.find("ideated_delta=deadbeef") != std::string::npos,
              "the delta sha is recorded");
        check(note.find("item=IDEA-test") != std::string::npos,
              "the candidate id is recorded");
        check(note.find("scale=Symbol") != std::string::npos, "the scale is recorded");
        bool test_in_ledger = false;
        for (const std::string& line : o.ledger()) {
            if (line.find("acceptance=metric=unit test") != std::string::npos) {
                test_in_ledger = true;
            }
        }
        check(test_in_ledger, "the acceptance test is recorded in the ledger");
    }

    /* 79. An ideated item WITHOUT an acceptance test is never applied. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        MetaOrchestrator o;
        cyber::invent::ArchitectureDelta delta;
        delta.delta_sha256 = "cafe";
        cyber::invent::Candidate c;
        c.id = "IDEA-bare";
        c.scale = cyber::invent::Scale::Symbol;
        c.target_file = "src/control/meta_orchestrator.cpp";
        c.target_symbol = "bare_symbol";
        delta.items.push_back(c);
        std::string note;
        const auto applied = o.apply_ideation_delta(s, delta, &note);
        check(applied.empty(), "an item without an acceptance test is not applied");
        check(s.goals.size() == 1, "no goal is added without an acceptance test");
        check(note.find("NODATA:no-acceptance-test") != std::string::npos,
              "the rejection is typed");
    }

    /* 80. Ideation applies every deduped item; there is no static per-cycle cap.
     * Plan 30 (line 324) lists `kMaxIdeatedPerCycle` among the caps to remove:
     * "remove all static caps (`max_ideation_candidates`, `themes >= 8`,
     * `kMaxIdeatedPerCycle`)". Its exact edit (line 3410) names the constant:
     * "Remove static caps: ... `kMaxIdeatedPerCycle = 2`
     * (`meta_orchestrator.cpp:6669`)". Plan 02 §16 (line 298) adds that a cap
     * here is "a tuning default, not a boundary ... never mistaken for an
     * invariant".
     * The product comment at meta_orchestrator.cpp apply_ideation_delta agrees:
     * "No per-cycle cap: every delta item that survives the acceptance-test and
     * signature checks is applied." */
    {
        WorldState s;
        s.goals = {goal("g1")};
        MetaOrchestrator o;
        cyber::invent::ArchitectureDelta delta;
        delta.delta_sha256 = "c0ffee";
        const auto add_candidate = [&delta](const std::string& id,
                                            const std::string& symbol) {
            cyber::invent::Candidate c;
            c.id = id;
            c.title = "Ideate " + id;
            c.operator_name = "GENERALIZE";
            c.scale = cyber::invent::Scale::Symbol;
            c.target_file = "src/control/meta_orchestrator.cpp";
            c.target_symbol = symbol;
            c.acceptance_test = "metric=m; control=c; threshold=t";
            delta.items.push_back(c);
        };
        add_candidate("IDEA-0", "cap0");
        add_candidate("IDEA-dup", "cap0"); /* duplicate signature */
        add_candidate("IDEA-1", "cap1");
        add_candidate("IDEA-2", "cap2");
        std::string note;
        const auto applied = o.apply_ideation_delta(s, delta, &note);
        check(applied.size() == 3,
              "every item surviving acceptance and dedupe is applied per cycle");
        check(note.find("NODATA:duplicate-signature") != std::string::npos,
              "a duplicate signature is skipped");
    }

    /* 81. A cycle with no seeds records the typed NODATA. */
    {
        WorldState s;
        s.goals = {goal("g1")};
        s.queue = {item("w1", "g1", WorkState::Abandoned)};
        auto mag = mag_fixture();
        MetaOrchestrator o;
        std::vector<cyber::invent::Seed> seeds;
        std::vector<std::string> sigs;
        const auto d = o.run_once(s, {}, {}, &mag, 800, &seeds, &sigs);
        check(d.reason.find("NODATA:no-ideation-seeds") != std::string::npos,
              "a cycle with no seeds records NODATA:no-ideation-seeds");
    }

    /* 82. The same seeds produce the same ledger and goal order. */
    {
        const auto run = [](std::vector<std::string>* ledger,
                            std::vector<std::string>* goal_ids) {
            WorldState s;
            s.goals = {goal("g1")};
            s.queue = {item("w1", "g1", WorkState::Abandoned)};
            auto mag = mag_fixture();
            MetaOrchestrator o;
            std::vector<cyber::invent::Seed> seeds;
            cyber::invent::Seed seed;
            seed.id = "seed:1";
            seed.kind = "gap";
            seed.text = "close the conductor gap";
            seed.target_file = "src/control/meta_orchestrator.cpp";
            seed.target_symbol = "deterministic_symbol";
            seed.scale = cyber::invent::Scale::Symbol;
            seed.plane = "L4";
            seed.plan = "07";
            seed.weight = 3;
            seeds.push_back(seed);
            std::vector<std::string> sigs{"07|section|the conductor stays pure"};
            (void)o.run_once(s, {}, {}, &mag, 800, &seeds, &sigs);
            *ledger = o.ledger();
            goal_ids->clear();
            for (const Goal& g : s.goals) goal_ids->push_back(g.id);
        };
        std::vector<std::string> la;
        std::vector<std::string> lb;
        std::vector<std::string> ga;
        std::vector<std::string> gb;
        run(&la, &ga);
        run(&lb, &gb);
        check(la == lb, "ideation ledgers are deterministic");
        check(ga == gb, "ideation goal order is deterministic");
    }

    /* ====================================================================== */
    /* Discovery loop                                                         */
    /* ====================================================================== */

    const auto discovery_report = []() {
        cyber::diag::BottleneckReport r;
        r.cls = cyber::diag::BottleneckClass::MemoryBound;
        r.sha256 = "feedfacecafebeef";
        r.next_experiments = {
            "narrow: tile the working set to L2 and re-measure GB/s",
            "new-oracle: add a STREAM triad control",
            "audit: pre-touch every page",
        };
        return r;
    };
    const auto prototype = [](const std::string& key, double primary) {
        cyber::tour::PrototypeSpec s;
        s.hyp.id = key;
        s.build_and_measure = [primary]() {
            cyber::tour::PrototypeResult r;
            r.ok = true;
            r.primary_metric = primary;
            r.secondary_metric = 1.0;
            r.secondary_metric2 = 1.0;
            return r;
        };
        return s;
    };

    /* 83. A bottleneck report yields >= 2 orthogonal, ranked hypotheses. */
    {
        Goal g = goal("g1");
        g.statement = "make the conductor's planning measured";
        g.target_symbol = "MetaOrchestrator::discover";
        const cyber::diag::BottleneckReport rep = discovery_report();
        DiscoveryConfig cfg;
        cfg.seed = 7;
        const auto hyps =
            derive_hypotheses(g, rep, cyber::taste::default_taste_profile(), cfg);
        check(hyps.size() >= 2, "a bottleneck report yields at least two hypotheses");
        check(hyps.size() <= cfg.max_hypotheses, "the hypothesis count is bounded");
        std::set<std::string> kinds;
        for (const auto& h : hyps) {
            kinds.insert(h.kind);
            check(!h.id.empty() && !h.thesis.empty() && !h.mechanism.empty() &&
                      !h.source.empty(),
                  "every hypothesis carries id/thesis/mechanism/source");
            check(h.source.rfind("bottleneck:", 0) == 0 || h.source.rfind("goal:", 0) == 0,
                  "every hypothesis carries its provenance");
        }
        check(kinds.size() == hyps.size(), "hypotheses are orthogonal (one per kind)");
        check(hyps[0].id == "h01", "ranked hypotheses are numbered from h01");
    }

    /* 84. Taste ranks an aligned hypothesis above a buzzword one. */
    {
        Goal g = goal("g1");
        g.statement = "improve the loop";
        cyber::diag::BottleneckReport rep;
        rep.cls = cyber::diag::BottleneckClass::ComputeBound;
        rep.next_experiments = {
            "new-axis: add a framework abstraction layer, obviously faster, trust me",
            "repair: vectorize the inner loop with AVX2 and measure IPC against a receipt",
        };
        DiscoveryConfig cfg;
        const auto hyps =
            derive_hypotheses(g, rep, cyber::taste::default_taste_profile(), cfg);
        double aligned = -2.0;
        double buzzword = 2.0;
        size_t aligned_rank = hyps.size();
        size_t buzzword_rank = hyps.size();
        for (size_t i = 0; i < hyps.size(); ++i) {
            if (hyps[i].kind == "repair") {
                aligned = hyps[i].taste;
                aligned_rank = i;
            }
            if (hyps[i].kind == "new-axis") {
                buzzword = hyps[i].taste;
                buzzword_rank = i;
            }
        }
        check(aligned > buzzword, "taste ranks the aligned hypothesis above the buzzword one");
        check(aligned_rank < buzzword_rank, "the aligned hypothesis is ordered before the buzzword");
    }

    /* 85. No measurable workload => typed NODATA, no revision. */
    {
        MetaOrchestrator o;
        DiscoveryRequest req;
        req.goal = goal("g1");
        req.goal.statement = "improve something unmeasurable";
        const auto r = o.discover(req);
        check(!r.measured, "no workload means not measured");
        check(r.bottleneck_nodata == "NODATA:bottleneck-unmeasurable", "the NODATA is typed");
        check(!r.revision.has_value(), "NODATA never produces a plan revision");
        check(r.hypotheses.size() >= 2, "the goal text still yields hypotheses");
        check(!r.receipt_sha.empty(), "the NODATA decision is receipted");
        check(r.ledger_seq == 1, "the discovery receipt is recorded in the ledger");
        bool in_ledger = false;
        for (const std::string& line : o.ledger()) {
            if (line.find("\"discovery\":") != std::string::npos &&
                line.find(r.receipt_sha) != std::string::npos) {
                in_ledger = true;
            }
        }
        check(in_ledger, "the ledger line binds the receipt");
    }

    /* 86. The tournament winner becomes the plan revision (and is printed). */
    {
        const cyber::diag::BottleneckReport rep = discovery_report();
        MetaOrchestrator o;
        DiscoveryRequest req;
        req.goal = goal("g1");
        req.goal.statement = "make planning measured";
        req.report = &rep;
        req.prototypes = {prototype("@rank1", 1.0), prototype("@rank2", 2.0)};
        const auto r = o.discover(req);
        check(r.measured, "an injected report counts as measured");
        check(r.winner.has_value(), "a prototype that improves on the baseline wins");
        check(r.revision.has_value(), "the tournament winner becomes a plan revision");
        if (r.revision.has_value()) {
            check(r.revision->goal_id == "g1", "the revision targets the goal");
            check(r.revision->statement.find("discovery") != std::string::npos,
                  "the revision records the discovery provenance");
            check(r.revision->evidence.find(r.receipt_sha) != std::string::npos,
                  "the revision evidence binds the discovery receipt");
        }
        std::printf("  discovery ranking (bottleneck=%s):\n", r.bottleneck_class.c_str());
        std::printf("  rank  id   kind         taste    prior   result\n");
        for (size_t i = 0; i < r.hypotheses.size(); ++i) {
            const DiscoveryHypothesis& h = r.hypotheses[i];
            std::printf("  %-4zu  %-4s %-11s %+7.4f  %6.4f", i + 1, h.id.c_str(),
                        h.kind.c_str(), h.taste, h.prior);
            if (i < r.results.size()) {
                std::printf("  %s primary=%.3f", r.results[i].ok ? "ok" : "NODATA",
                            r.results[i].primary_metric);
            }
            std::printf("\n");
        }
        std::printf("  discovery receipt: %s\n", r.receipt_sha.c_str());
        std::printf("  ledger: %s\n", o.ledger().back().c_str());
    }

    /* 87. No improvement => no winner and no plan revision. */
    {
        const cyber::diag::BottleneckReport rep = discovery_report();
        MetaOrchestrator o;
        DiscoveryRequest req;
        req.goal = goal("g1");
        req.report = &rep;
        req.prototypes = {prototype("@rank1", 1.0), prototype("@rank2", 1.0)};
        const auto r = o.discover(req);
        check(!r.winner.has_value(), "equal prototypes produce no winner");
        check(!r.revision.has_value(), "no winner means no plan revision");
        check(r.selection_nodata == "NODATA:no-improvement", "the reason is typed");
    }

    /* 88. A failing prototype never blocks the others. */
    {
        const cyber::diag::BottleneckReport rep = discovery_report();
        MetaOrchestrator o;
        DiscoveryRequest req;
        req.goal = goal("g1");
        req.report = &rep;
        cyber::tour::PrototypeSpec failing = prototype("@rank1", 0.0);
        failing.build_and_measure = []() {
            cyber::tour::PrototypeResult r;
            r.ok = false;
            r.nodata = "NODATA:prototype-failed";
            return r;
        };
        req.prototypes = {failing, prototype("@rank2", 1.0), prototype("@rank3", 5.0)};
        const auto r = o.discover(req);
        check(r.winner.has_value(), "a failed prototype does not block the others");
        check(r.results.size() == 3, "every prototype is still reported");
        check(!r.results[0].ok && r.results[0].nodata == "NODATA:prototype-failed",
              "the failed prototype is recorded as NODATA, not zero");
        check(r.winner_id == "h03", "the winner is the improving prototype after the failure");
    }

    /* 89. Same inputs + same seed => same ordering and the same receipt. */
    {
        const cyber::diag::BottleneckReport rep = discovery_report();
        const auto run = [&rep, &prototype]() {
            MetaOrchestrator o;
            DiscoveryRequest req;
            req.goal = goal("g1");
            req.goal.statement = "make planning measured";
            req.config.seed = 11;
            req.report = &rep;
            req.prototypes = {prototype("@rank1", 1.0), prototype("@rank2", 2.0)};
            return o.discover(req);
        };
        const auto a = run();
        const auto b = run();
        check(a.receipt_sha == b.receipt_sha, "the discovery receipt is deterministic");
        check(a.hypotheses.size() == b.hypotheses.size(), "the hypothesis count is stable");
        bool same_order = a.hypotheses.size() == b.hypotheses.size();
        for (size_t i = 0; i < a.hypotheses.size() && i < b.hypotheses.size(); ++i) {
            if (a.hypotheses[i].id != b.hypotheses[i].id ||
                a.hypotheses[i].kind != b.hypotheses[i].kind) {
                same_order = false;
            }
        }
        check(same_order, "the hypothesis ordering is deterministic");
    }

    /* 90. An attached workload is diagnosed and receipted. */
    {
        MetaOrchestrator o;
        DiscoveryRequest req;
        req.goal = goal("g1");
        req.goal.statement = "measure a real workload";
        volatile uint64_t sink = 0;
        cyber::diag::WorkloadSpec w;
        w.name = "lcg";
        w.run = [&sink]() {
            uint64_t x = 1;
            for (int i = 0; i < 100000; ++i) {
                x = x * 6364136223846793005ull + 1442695040888963407ull;
            }
            sink = x;
        };
        w.working_set_bytes = 64;
        w.expected_ops = 100000;
        req.workload = &w;
        req.config.diagnose_repeats = 3;
        const auto r = o.discover(req);
        check(r.measured, "an attached workload is diagnosed");
        check(!r.bottleneck_sha.empty(), "the diagnosis is receipted with a sha");
        check(r.bottleneck_nodata.empty(), "a measured bottleneck is not NODATA");
        check(r.hypotheses.size() >= 2, "the diagnosis yields hypotheses");
        check(r.selection_nodata == "NODATA:no-prototype", "no sandbox means no tournament");
        check(!r.revision.has_value(), "no sandbox means no revision");
    }

    /* 90b. Plan 29 cut-wire identifiers are enumerable, unique and prefixed;
     * taste::rank is a production receipt field and remains rank-only. */
    {
        std::set<std::string> names;
        for (int i = 0; i < static_cast<int>(DiscoveryCutwire::Count); ++i) {
            const char* n = discovery_cutwire_name(static_cast<DiscoveryCutwire>(i));
            check(std::string(n).rfind("CW_A29_", 0) == 0,
                  "every Plan 29 cut-wire is CW_A29_*");
            names.insert(n);
        }
        check(names.size() == static_cast<size_t>(DiscoveryCutwire::Count),
              "Plan 29 cut-wire identifiers are unique");

        MetaOrchestrator o;
        DiscoveryRequest req;
        req.goal = goal("g1");
        req.goal.statement = "improve something unmeasured";
        const auto r = o.discover(req);
        std::vector<cyber::taste::TasteScore> scores;
        for (const auto& h : r.hypotheses) {
            scores.push_back(cyber::taste::score_text(
                cyber::taste::default_taste_profile(), h.thesis + " " + h.mechanism));
        }
        const double expected =
            cyber::taste::rank(cyber::taste::default_taste_profile(), scores);
        check(std::abs(r.taste_rank - expected) < 1e-12,
              "the discovery receipt carries the taste::rank aggregate");
        check(!r.revision.has_value(),
              "CW_A29_TASTE_PROMOTES: a taste prior alone never promotes a revision");
    }

    /* 91. Conductor actuation: a null actuator is a typed NoData; with an
     * injected envelope every side effect is governed and audited. */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_act_envelope");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "ws");
        fs::create_directories(root / "work");
        {
            std::ofstream out(root / "ws" / "inspect.txt");
            out << "inspect-me";
        }

        cyber::free::Policy policy =
            cyber::free::default_policy((root / "ws").string(), (root / "work").string());
        /* The DAG below round-trips a data artifact through the work root: one
         * node writes work/dag.txt and a dependent node reads it back.
         * default_policy keeps `work` writable-only, so the fixture grants read
         * on the same sandbox root. This is fixture setup, not a weakening of
         * the product split: `ws` stays read-only and the non-vacuity probe
         * below still proves that a read outside every readable root is
         * refused. */
        policy.readable_roots.push_back((root / "work").string());

        MetaOrchestrator conductor;
        cyber::free::ActionRequest read;
        read.kind = cyber::free::ActionRequest::Kind::ReadFile;
        read.target = (root / "ws" / "inspect.txt").string();
        const auto null_result = conductor.act(read);
        check(null_result.status == cyber::free::ActionResult::Status::NoData,
              "a null actuator is NoData");
        check(null_result.reason == "NODATA:no-actuator", "the null-actuator reason is typed");

        cyber::free::FreedomEnvelope env(policy);
        conductor.set_actuator(&env);
        const auto inspection = conductor.act(read);
        check(inspection.status == cyber::free::ActionResult::Status::Ok,
              "the Conductor inspects through the envelope");
        check(inspection.output == "inspect-me", "the inspection returns the file content");

        cyber::free::ActionRequest write;
        write.kind = cyber::free::ActionRequest::Kind::WriteFile;
        write.target = (root / "work" / "plan.json").string();
        write.payload = "{\"plan\":1}\n";
        const auto plan_write = conductor.act(write);
        check(plan_write.status == cyber::free::ActionResult::Status::Ok,
              "the Conductor writes its plan through the envelope");
        check(fs::exists(root / "work" / "plan.json"), "the Conductor's plan is on disk");
        check(!env.audit_ledger().empty(), "every Conductor action is audited");

        /* Free-range conductor: a DAG of governed actions with a real
         * dependency, so shell/edit work is not stuck in the 7-phase pipeline. */
        std::vector<ConductorNodeSpec> acts;
        ConductorNodeSpec wnode;
        wnode.id = "act:write";
        wnode.kind = ConductorNodeKind::Act;
        wnode.action_kind = "write";
        wnode.action_target = (root / "work" / "dag.txt").string();
        wnode.action_payload = "hello\n";
        acts.push_back(wnode);
        ConductorNodeSpec rnode;
        rnode.id = "act:read";
        rnode.kind = ConductorNodeKind::Act;
        rnode.action_kind = "read";
        rnode.action_target = (root / "work" / "dag.txt").string();
        rnode.depends_on = {"act:write"};
        acts.push_back(rnode);
        /* Data flow: the read node's data artifact feeds the writer. */
        ConductorNodeSpec cnode;
        cnode.id = "act:copy";
        cnode.kind = ConductorNodeKind::Act;
        cnode.action_kind = "write";
        cnode.action_target = (root / "work" / "copy.txt").string();
        cnode.action_payload = "{DEPS}";
        cnode.depends_on = {"act:read"};
        acts.push_back(cnode);
        ConductorDagLimits lim;
        lim.max_parallel = 2;
        const ConductorDagResult dag = conductor.run_conductor_actions(acts, lim);
        bool all_ok = !dag.nodes.empty();
        for (const auto& n : dag.nodes) {
            if (n.state != "Succeeded") all_ok = false;
        }
        check(all_ok, "the conductor runs a free-form action DAG");
        check(fs::exists(root / "work" / "dag.txt"), "the action DAG wrote the file");
        check(fs::exists(root / "work" / "copy.txt") &&
                  read_file(root / "work" / "copy.txt") == "hello\n",
              "a downstream node consumes its dependency's data artifact");
        check(!dag.receipt.empty(), "the action DAG has a deterministic receipt");

        ConductorNodeSpec bad;
        bad.id = "act:escape";
        bad.kind = ConductorNodeKind::Act;
        bad.action_kind = "write";
        bad.action_target = "/etc/cyber_should_not_write";
        bad.action_payload = "x";
        const ConductorDagResult denied = conductor.run_conductor_actions({bad});
        check(!denied.nodes.empty() && denied.nodes[0].state == "Failed",
              "an out-of-root write is a typed refusal");
        check(!fs::exists("/etc/cyber_should_not_write"), "nothing escaped the work root");

        /* Non-vacuity: `outside` is under the fixture root but outside every
         * readable root (ws and work). It must still be refused, with the
         * typed reason, so granting read on work did not turn the jail into a
         * no-op. */
        fs::create_directories(root / "outside", ec);
        {
            std::ofstream out(root / "outside" / "secret.txt");
            out << "not-for-the-conductor";
        }
        cyber::free::ActionRequest outside_read;
        outside_read.kind = cyber::free::ActionRequest::Kind::ReadFile;
        outside_read.target = (root / "outside" / "secret.txt").string();
        const auto refused = conductor.act(outside_read);
        check(refused.status == cyber::free::ActionResult::Status::Denied,
              "a read outside every readable root is denied");
        check(refused.reason == "path outside readable roots",
              "the out-of-root read reason is typed");

        fs::remove_all(root, ec);
    }

    /* 92. Planning context: every source supplied, then every source missing.
     * Raw transcript text never reaches the context: themes are counts only. */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_context_sources");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "pmem", ec);
        fs::create_directories(root / "repo" / "src", ec);
        {
            std::ofstream out(root / "pmem" / "project.md");
            out << "# transcript\n"
                << "user: SECRET_RAW_PROMPT_XYZ please build it\n"
                << "assistant: cannot build, missing tool, had to do it by hand\n"
                << "user: wrong again, instead use the oracle\n"
                << "assistant: the receipt is missing\n";
        }
        {
            std::ofstream out(root / "repo" / "CMakeLists.txt");
            out << "cmake_minimum_required(VERSION 3.25)\nproject(hot)\n";
        }
        {
            std::ofstream out(root / "repo" / "src" / "hot.cpp");
            out << "int sha_optimizer(int x) { return x * 2; }\n"
                << "int helper(int y) { return sha_optimizer(y); }\n";
        }
        const fs::path bus_db = root / "bus.db";
        const fs::path umem_db = root / "umem.db";
        const fs::path ws_db = root / "ws.db";
        {
            cyber::bus::SessionBus bus;
            std::string err;
            check(bus.open(bus_db.string(), err), "session bus fixture opens");
            cyber::bus::Finding f;
            f.session = "s1";
            f.project = "proj";
            f.topic = "build";
            f.text = "cannot link the oracle";
            f.kind = cyber::bus::FindingKind::Failure;
            bus.publish(f, err);
            bus.close();
        }
        {
            cyber::umem::UniversalMemory memory;
            std::string err;
            check(memory.open(umem_db.string(), err), "universal memory fixture opens");
            cyber::umem::SolvedUnit u;
            u.project = "proj";
            u.problem = "optimize the sha256 hot loop";
            u.approach = "vectorize with avx2 and measure";
            u.tags = {"hashing", "avx2"};
            memory.remember(u, err);
            memory.close();
        }
        {
            cyber::workspace::WorkspaceIndexer idx(ws_db);
            const auto r = idx.index(root / "repo", cyber::workspace::IndexLimits{});
            check(r.symbols > 0, "workspace fixture indexed symbols");
        }

        Goal g = goal("g-ctx");
        g.statement = "speed up the sha256 hot loop";
        g.target_symbol = "sha_optimizer";

        MetaOrchestrator o;
        ContextSourceConfig cfg;
        cfg.project_memory_dir = (root / "pmem").string();
        cfg.session_bus_db = bus_db.string();
        cfg.universal_memory_db = umem_db.string();
        cfg.workspace_db = ws_db.string();
        cfg.project = "proj";
        cfg.semantic_ef = 200;
        cfg.max_items = 4;
        o.set_context_sources(cfg);

        const ContextAssembly all = o.assemble_context(g);
        std::set<std::string> prefixes;
        bool leaked = false;
        for (const ContextEntry& e : all.entries) {
            const std::size_t colon = e.id.find(':');
            const std::size_t next = e.id.find(':', colon == std::string::npos ? 0 : colon + 1);
            prefixes.insert(e.id.substr(0, next));
            if (e.summary.find("SECRET_RAW_PROMPT_XYZ") != std::string::npos) leaked = true;
        }
        check(prefixes.count("pm:theme") == 1, "project-memory themes are in context");
        check(prefixes.count("bus:finding") == 1, "session-bus findings are in context");
        check(prefixes.count("um:unit") == 1, "universal-memory recall is in context");
        check(prefixes.count("ws:symbol") == 1,
              "semantic retrieval falls back to the lexical path");
        bool fallback_typed = false;
        for (const std::string& n : all.nodata) {
            if (n.rfind("NODATA:semantic-index-unavailable", 0) == 0) fallback_typed = true;
        }
        check(fallback_typed, "the lexical fallback carries a typed reason");
        check(!leaked, "raw transcript prompt text never reaches the context");

        const ContextAssembly again = o.assemble_context(g);
        check(all.sha256 == again.sha256, "context assembly is deterministic");

        /* Build the ANN index: the same goal now retrieves through HNSW. */
        {
            cyber::workspace::WorkspaceIndexer idx(ws_db);
            check(idx.build_semantic_index(), "semantic index builds");
        }
        const ContextAssembly ann = o.assemble_context(g);
        bool hnsw = false;
        for (const ContextEntry& e : ann.entries) {
            if (e.id.rfind("hnsw:symbol", 0) == 0) hnsw = true;
        }
        check(hnsw, "a built semantic index yields hnsw:symbol context");

        /* No source at all: every absence is typed, never a silent empty. */
        MetaOrchestrator bare;
        bare.set_context_sources(ContextSourceConfig{});
        const ContextAssembly none = bare.assemble_context(g);
        check(none.entries.empty(), "no source yields no entries");
        check(none.nodata.size() >= 4, "every missing source is a typed NODATA");
        check(none.nodata[0] == "NODATA:project-memory:not-supplied", "project memory NODATA");
        check(none.nodata[1] == "NODATA:session-bus:not-supplied", "session bus NODATA");
        check(none.nodata[2] == "NODATA:universal-memory:not-supplied",
              "universal memory NODATA");
        check(none.nodata[3] == "NODATA:workspace-index:not-supplied",
              "workspace index NODATA");

        std::printf("context ids all-sources:\n");
        for (const ContextEntry& e : all.entries) {
            std::printf("  %-28s %-24s %s\n", e.id.c_str(), e.provenance.c_str(),
                        e.summary.c_str());
        }
        std::printf("context ids no-sources:\n");
        for (const std::string& n : none.nodata) std::printf("  %s\n", n.c_str());

        std::printf("context ids with hnsw index:\n");
        for (const ContextEntry& e : ann.entries) {
            std::printf("  %-28s %s\n", e.id.c_str(), e.summary.c_str());
        }

        /* A missing source never zeros the plan: run_once still dispatches. */
        WorldState s;
        s.goals = {goal("g-run")};
        s.queue = {item("w-run", "g-run")};
        MetaOrchestrator ro;
        ContextSourceConfig missing;
        missing.project_memory_dir = (root / "absent-pmem").string();
        missing.session_bus_db = (root / "absent-bus.db").string();
        missing.universal_memory_db = (root / "absent-umem.db").string();
        missing.workspace_db = (root / "absent-ws.db").string();
        ro.set_context_sources(missing);
        const auto d = ro.run_once(s, [](const WorkItem&) {
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "ctx-receipt";
            return out;
        });
        check(d.action == MetaAction::Dispatch, "a missing context source does not zero dispatch");
        check(d.reason.find("NODATA:project-memory:unreadable") != std::string::npos,
              "the missing project-memory source is recorded on the decision");

        fs::remove_all(root, ec);
    }

    /* 93. Discovery is invoked from the planning path: a supplied report yields
     * ranked hypotheses that ride on the decision and the ledger. */
    {
        WorldState s;
        s.goals = {goal("g-disc")};
        s.queue = {item("w-disc", "g-disc")};
        cyber::diag::BottleneckReport report;
        report.cls = cyber::diag::BottleneckClass::MemoryBound;
        report.next_experiments = {"repair:prefetch the hot loop", "narrow:l1 working set"};
        report.sha256 = "feedfacecafebeef";
        DiscoveryRequest req;
        req.goal = s.goals.front();
        req.report = &report;
        req.config.max_hypotheses = 5;

        const std::string ledger = scratch("meta_discovery_ledger.jsonl").string();
        std::error_code ec;
        std::filesystem::remove(ledger, ec);
        MetaOrchestrator o(ledger);
        const auto d = o.run_once(
            s,
            [](const WorkItem&) {
                MetaCycleOutcome out;
                out.sealed = true;
                out.receipt_sha = "disc-receipt";
                return out;
            },
            {}, nullptr, 800, nullptr, nullptr, &req);
        check(d.discovery_hypotheses.size() >= 2, "discovery hypotheses are plan candidates");
        check(d.reason.find("discovery=measured") != std::string::npos,
              "the planning path records the measured discovery");
        bool recorded = false;
        for (const std::string& line : o.ledger()) {
            if (line.find("\"hypotheses\":[") != std::string::npos) recorded = true;
        }
        check(recorded, "discovery hypotheses are recorded in the ledger");
        std::filesystem::remove(ledger, ec);
    }

    /* 94. Conductor DAG: the plan becomes session-per-node work. */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_conductor_dag");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root, ec);

        const auto node = [](const std::string& id, ConductorNodeKind kind,
                             std::vector<std::string> deps = {}, uint32_t attempts = 1) {
            ConductorNodeSpec n;
            n.id = id;
            n.kind = kind;
            n.goal_id = "g-" + id;
            n.prompt = "do " + id;
            n.depends_on = std::move(deps);
            n.max_attempts = attempts;
            return n;
        };

        /* 94a. plan_conductor_nodes maps plan items to node kinds and deps. */
        {
            WorldState s;
            s.goals = {goal("g1"), goal("g2")};
            WorkItem wa = item("w-a", "g1");
            wa.target_file = "src/a.cpp";
            wa.target_symbol = "a";
            WorkItem wb = item("w-b", "g1");
            wb.target_file = "src/b.cpp";
            wb.target_symbol = "b";
            WorkItem wc = item("w-c", "g2");
            wc.target_file = "src/c.cpp";
            wc.target_symbol = "c";
            s.queue = {wa, wb, wc};

            ReleasePlan plan;
            PlanItem a;
            a.id = "pi:a";
            a.goal_id = "g1";
            a.target_file = "src/a.cpp";
            a.target_symbol = "a";
            a.expected_gate = "compile";
            PlanItem b;
            b.id = "pi:b";
            b.goal_id = "g1";
            b.target_file = "src/b.cpp";
            b.target_symbol = "b";
            b.depends_on = {"pi:a"};
            b.last_reason = "dial:audit:round=1";
            PlanItem c;
            c.id = "pi:c";
            c.goal_id = "g2";
            c.target_file = "src/c.cpp";
            c.target_symbol = "c";
            c.last_reason = "dial:new-oracle:round=1";
            plan.items = {a, b, c};

            ConductorDagLimits limits;
            limits.max_nodes = 8;
            std::vector<std::string> notes;
            const auto nodes = plan_conductor_nodes(s, plan, limits, &notes);
            check(nodes.size() == 3, "one conductor node per plan item");
            check(nodes[0].kind == ConductorNodeKind::Pipeline, "default node is pipeline");
            check(nodes[0].work_id == "w-a", "the conductor node resolves its work item");
            check(nodes[1].kind == ConductorNodeKind::Audit, "an audit dial becomes an audit node");
            check(nodes[2].kind == ConductorNodeKind::Oracle, "an oracle dial becomes an oracle node");
            bool b_depends_a = false;
            for (const std::string& dep : nodes[1].depends_on) {
                if (dep == nodes[0].id) b_depends_a = true;
            }
            check(b_depends_a, "plan prerequisites become DAG dependencies");
            check(notes.empty(), "an untruncated plan has no NODATA");
        }

        /* 94b. Dependency order, parallel where allowed. */
        {
            const fs::path db = root / "order.db";
            const std::vector<ConductorNodeSpec> nodes = {
                node("n-pipe", ConductorNodeKind::Pipeline),
                node("n-audit", ConductorNodeKind::Audit),
                node("n-retool", ConductorNodeKind::Retool, {"n-pipe"})};
            ConductorDagLimits limits;
            limits.max_nodes = 8;
            limits.max_parallel = 2;

            std::mutex mu;
            std::map<std::string, int> pos;
            int seq = 0;
            ConductorNodeExecutor ex = [&](const ConductorNodeSpec& n,
                                           const ConductorSteer&) {
                std::lock_guard lk(mu);
                pos[n.id] = seq++;
                ConductorNodeOutcome o;
                o.ok = true;
                o.receipt = "rc-" + n.id;
                return o;
            };
            const ConductorDagResult r =
                run_conductor_dag(nodes, limits, ex, db.string(), false);
            check(r.ran, "the conductor DAG runs");
            check(pos["n-pipe"] < pos["n-retool"], "dependents run after their prerequisites");
            check(r.nodes.size() == 3, "the DAG reports every node");
            bool all_ok = true;
            for (const auto& rec : r.nodes) {
                if (rec.state != "Succeeded") all_ok = false;
            }
            check(all_ok, "every conductor node succeeded");
            check(r.max_parallel_observed >= 1, "parallelism is observed");
            std::printf("\nconductor DAG execution (order):\n");
            std::printf("node       kind       session        state       attempts\n");
            for (const auto& rec : r.nodes) {
                std::printf("%-10s %-10s %-14s %-11s %u\n", rec.id.c_str(),
                            rec.kind.c_str(), rec.session_id.substr(0, 12).c_str(),
                            rec.state.c_str(), rec.attempts);
            }
        }

        /* 94c. A failing audit retries, then skips only its dependents. */
        {
            const fs::path db = root / "retry.db";
            const std::vector<ConductorNodeSpec> nodes = {
                node("r-audit", ConductorNodeKind::Audit, {}, 2),
                node("r-child", ConductorNodeKind::Retool, {"r-audit"}),
                node("r-free", ConductorNodeKind::Pipeline)};
            ConductorDagLimits limits;
            limits.max_nodes = 8;
            limits.max_parallel = 1;
            ConductorNodeExecutor ex = [](const ConductorNodeSpec& n,
                                          const ConductorSteer&) {
                ConductorNodeOutcome o;
                if (n.kind == ConductorNodeKind::Audit) {
                    o.ok = false;
                    o.nodata = "NODATA:audit-unreadable";
                } else {
                    o.ok = true;
                    o.receipt = "ok-" + n.id;
                }
                return o;
            };
            const ConductorDagResult r =
                run_conductor_dag(nodes, limits, ex, db.string(), false);
            check(r.ran, "the retrying DAG completes");
            for (const auto& rec : r.nodes) {
                if (rec.id == "r-audit") {
                    check(rec.state == "Failed", "the audit exhausts its attempts");
                    check(rec.attempts == 2, "the audit was retried");
                } else if (rec.id == "r-child") {
                    check(rec.state == "Skipped", "only the dependent is skipped");
                    check(rec.nodata == "NODATA:upstream-failed:r-audit",
                          "the skip reason is typed");
                } else if (rec.id == "r-free") {
                    check(rec.state == "Succeeded", "independent work still runs");
                }
            }
        }

        /* 94d. Steering cancels a queued node. */
        {
            const fs::path db = root / "steer.db";
            const std::vector<ConductorNodeSpec> nodes = {
                node("s-a", ConductorNodeKind::Pipeline),
                node("s-b", ConductorNodeKind::Pipeline),
                node("s-c", ConductorNodeKind::Pipeline)};
            ConductorDagLimits limits;
            limits.max_nodes = 8;
            limits.max_parallel = 1;
            ConductorNodeExecutor ex = [](const ConductorNodeSpec& n,
                                          const ConductorSteer& steer) {
                ConductorNodeOutcome o;
                if (n.id == "s-a") check(steer("s-c", "cancel"), "steering is accepted");
                o.ok = true;
                o.receipt = "ok-" + n.id;
                return o;
            };
            const ConductorDagResult r =
                run_conductor_dag(nodes, limits, ex, db.string(), false);
            check(r.ran, "the steered DAG completes");
            for (const auto& rec : r.nodes) {
                if (rec.id == "s-c") {
                    check(rec.state == "Cancelled", "steering cancels the queued node");
                    check(rec.attempts == 0, "a cancelled queued node never ran");
                }
            }
        }

        /* 94e. Resume after a crash does not re-run succeeded nodes. */
        {
            const fs::path db = root / "resume.db";
            const std::vector<ConductorNodeSpec> nodes = {
                node("c-a", ConductorNodeKind::Pipeline),
                node("c-b", ConductorNodeKind::Audit, {"c-a"}),
                node("c-c", ConductorNodeKind::Retool, {"c-b"})};
            ConductorDagLimits limits;
            limits.max_nodes = 8;
            limits.max_parallel = 1;

            std::mutex mu;
            std::map<std::string, int> first_calls;
            ConductorNodeExecutor crash = [&](const ConductorNodeSpec& n,
                                               const ConductorSteer&) {
                {
                    std::lock_guard lk(mu);
                    ++first_calls[n.id];
                }
                if (n.id == "c-b") throw std::runtime_error("simulated crash");
                ConductorNodeOutcome o;
                o.ok = true;
                o.receipt = "first-" + n.id;
                return o;
            };
            const ConductorDagResult first =
                run_conductor_dag(nodes, limits, crash, db.string(), false);
            check(!first.ran, "the crashed run reports failure");

            std::set<std::string> rerun;
            ConductorNodeExecutor healthy = [&](const ConductorNodeSpec& n,
                                                const ConductorSteer&) {
                std::lock_guard lk(mu);
                rerun.insert(n.id);
                ConductorNodeOutcome o;
                o.ok = true;
                o.receipt = "second-" + n.id;
                return o;
            };
            const ConductorDagResult second =
                run_conductor_dag(nodes, limits, healthy, db.string(), true);
            check(second.ran, "the resumed run completes");
            check(rerun.count("c-a") == 0, "a succeeded node is not re-run on resume");
            check(rerun.count("c-b") == 1 && rerun.count("c-c") == 1,
                  "unfinished nodes are re-admitted on resume");
        }

        /* 94f. Deterministic receipt and typed truncation. */
        {
            const std::vector<ConductorNodeSpec> nodes = {
                node("d-a", ConductorNodeKind::Pipeline),
                node("d-b", ConductorNodeKind::Audit, {"d-a"}),
                node("d-c", ConductorNodeKind::Retool, {"d-b"})};
            ConductorDagLimits limits;
            limits.max_nodes = 8;
            limits.max_parallel = 2;
            ConductorNodeExecutor ex = [](const ConductorNodeSpec& n,
                                          const ConductorSteer&) {
                ConductorNodeOutcome o;
                o.ok = true;
                o.receipt = "det-" + n.id;
                o.artifacts.push_back("artifact-" + n.id);
                return o;
            };
            const ConductorDagResult r1 =
                run_conductor_dag(nodes, limits, ex, (root / "det1.db").string(), false);
            const ConductorDagResult r2 =
                run_conductor_dag(nodes, limits, ex, (root / "det2.db").string(), false);
            check(r1.receipt == r2.receipt, "the conductor DAG receipt is deterministic");

            ConductorDagLimits tight;
            tight.max_nodes = 2;
            tight.max_parallel = 2;
            const ConductorDagResult t =
                run_conductor_dag(nodes, tight, ex, (root / "tight.db").string(), false);
            check(t.nodata.find("NODATA:conductor-nodes-truncated") != std::string::npos,
                  "truncation is a typed NODATA");
            check(t.nodes.size() <= 2, "the DAG is bounded");
        }

        /* 94g. run_once routes the release plan through the conductor DAG. */
        {
            WorldState s;
            s.goals = {goal("g-dag")};
            s.queue = {item("w-dag", "g-dag")};
            MetaOrchestrator o;
            ConductorDagLimits limits;
            limits.max_nodes = 8;
            limits.max_parallel = 1;
            o.set_conductor_dag(true, (root / "once.db").string(), limits);
            int runner_calls = 0;
            const auto d = o.run_once(s, [&runner_calls](const WorkItem&) {
                ++runner_calls;
                MetaCycleOutcome out;
                out.sealed = true;
                out.receipt_sha = "dag-receipt";
                return out;
            });
            check(d.reason.rfind("conductor-dag", 0) == 0,
                  "run_once reports the conductor DAG");
            check(runner_calls == 1, "the pipeline node invokes the runner once");
            bool sealed = false;
            for (const WorkItem& w : s.queue) {
                if (w.state == WorkState::Sealed) sealed = true;
            }
            check(sealed, "the pipeline node applies its outcome");
        }

        /* 94h. Conductor waves bound each run_once and continue remaining work. */
        {
            WorldState s;
            s.goals = {goal("g-wave1"), goal("g-wave2"), goal("g-wave3")};
            s.queue = {item("w-wave1", "g-wave1"), item("w-wave2", "g-wave2"),
                       item("w-wave3", "g-wave3")};
            ConductorDagLimits limits;
            limits.max_nodes = 8;
            limits.max_parallel = 1;
            limits.wave_nodes = 2;
            const std::string wave_db = (root / "wave.db").string();
            MetaOrchestrator o1;
            o1.set_conductor_dag(true, wave_db, limits);
            std::set<std::string> ran;
            int wave1_calls = 0;
            const auto d1 = o1.run_once(s, [&](const WorkItem& w) {
                ++wave1_calls;
                ran.insert(w.id);
                MetaCycleOutcome out;
                out.sealed = true;
                out.receipt_sha = "wave-receipt-" + w.id;
                return out;
            });
            check(d1.reason.rfind("conductor-dag", 0) == 0,
                  "the wave run reports the conductor DAG");
            check(d1.reason.find("wave=") != std::string::npos,
                  "the conductor DAG reason reports the wave bound");
            check(wave1_calls <= 2, "a wave executes at most wave_nodes runners");
            std::size_t pending = 0;
            for (const WorkItem& w : s.queue) {
                if (w.state == WorkState::Pending) ++pending;
            }
            check(pending == 1, "remaining work stays pending after a wave");

            MetaOrchestrator o2;
            o2.set_conductor_dag(true, wave_db, limits);
            int wave2_calls = 0;
            const auto d2 = o2.run_once(s, [&](const WorkItem& w) {
                ++wave2_calls;
                ran.insert(w.id);
                MetaCycleOutcome out;
                out.sealed = true;
                out.receipt_sha = "wave-receipt-" + w.id;
                return out;
            });
            check(d2.reason.rfind("conductor-dag", 0) == 0,
                  "the continuation wave reports the conductor DAG");
            check(wave2_calls == 1,
                  "the second wave executes the remaining item");
            bool all_sealed = true;
            for (const WorkItem& w : s.queue) {
                if (w.state != WorkState::Sealed) all_sealed = false;
            }
            check(all_sealed && ran.size() == 3,
                  "wave continuation seals the remaining work without loss");
        }

        fs::remove_all(root, ec);
    }

    /* ====================================================================== */
    /* Oracle-ranked target selection and the blocker->prerequisite loop       */
    /* ====================================================================== */

    /* 95. suggest_target ranks the goal's candidates Resolvable > Generatable
     * > NoOracle, the goal is retargeted to the winnable symbol, and the
     * ranking is recorded in the ledger. */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_oracle_rank");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "src", ec);
        fs::create_directories(root / "tests", ec);
        const auto write = [](const fs::path& p, const std::string& text) {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out << text;
        };
        write(root / "src" / "mixed.cpp",
              "#include <cstdint>\n"
              "#define ATTR __attribute__((unused))\n"
              "int covered_fn(int x) { return x + 1; }\n"
              "int winnable(int x) { return x * 3; }\n"
              "struct Closed {\n"
              "    explicit Closed(int v) : v_(v) {}\n"
              "    int get();\n"
              "    int v_;\n"
              "};\n"
              "int Closed::get() { return v_; }\n");
        write(root / "tests" / "test_covered.cpp",
              "#include <cstdint>\n"
              "int covered_fn(int x);\n"
              "int main() { return covered_fn(1) == 2 ? 0 : 1; }\n");

        cyber::oracle::OracleOptions opt;
        opt.repo_root = root.string();
        opt.tests_dir = "tests";
        opt.build_dir = exe_dir.string();
        opt.compile_flags = oracle_compile_flags();
        opt.scratch_dir = (root / ".cyber" / "oracle").string();

        Goal g = goal("g-rank");
        g.target_file = "src/mixed.cpp";
        g.target_symbol = "Closed::get";
        g.candidate_symbols = {"Closed::get", "winnable", "covered_fn", "__attribute__"};

        std::printf("  target ranking before: %s\n", g.target_symbol.c_str());
        const TargetChoice choice = rank_goal_targets(g, opt);
        check(choice.chosen, "a non-NoOracle target is chosen");
        check(choice.symbol == "covered_fn", "the Resolvable target wins over NoOracle");
        check(choice.ranking.size() == 3,
              "every definable candidate is ranked once (the macro token is dropped)");
        check(choice.reason.find("NODATA:candidate-not-a-function:__attribute__") !=
                  std::string::npos,
              "the dropped macro token carries a typed reason");
        for (const auto& score : choice.ranking) {
            check(score.symbol != "__attribute__",
                  "a macro token never reaches the oracle ranking");
        }
        if (choice.ranking.size() == 3) {
            check(choice.ranking[0].symbol == "covered_fn" &&
                      choice.ranking[0].tier == cyber::oracle::OracleTier::Resolvable,
                  "ranking: Resolvable first");
            check(choice.ranking[1].symbol == "winnable" &&
                      choice.ranking[1].tier == cyber::oracle::OracleTier::Generatable,
                  "ranking: Generatable second");
            check(choice.ranking[2].symbol == "Closed::get" &&
                      choice.ranking[2].tier == cyber::oracle::OracleTier::NoOracle,
                  "ranking: NoOracle last");
        }
        std::printf("  target ranking after:\n");
        for (const auto& score : choice.ranking) {
            std::printf("    %-12s %-12s %s\n", oracle_tier_name(score.tier),
                        score.symbol.c_str(), score.reason.c_str());
        }

        WorldState s;
        WorkItem w = item("w-rank", "g-rank");
        w.target_file = g.target_file;
        w.target_symbol = g.target_symbol;
        s.goals = {g};
        s.queue = {w};
        MetaOrchestrator o;
        o.set_oracle_options(opt);
        (void)o.run_once(s, [](const WorkItem&) {
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "rank-receipt";
            return out;
        });
        check(s.goals[0].target_symbol == "covered_fn",
              "the goal is retargeted to the ranked winner");
        bool ranked_in_ledger = false;
        for (const std::string& line : o.ledger()) {
            if (line.find("target_ranking") != std::string::npos &&
                line.find("Resolvable:covered_fn") != std::string::npos) {
                ranked_in_ledger = true;
            }
        }
        check(ranked_in_ledger, "the ranking is recorded in the ledger");
        bool cache_in_ledger = false;
        for (const std::string& line : o.ledger()) {
            if (line.find("oracle_cache") != std::string::npos) cache_in_ledger = true;
        }
        check(cache_in_ledger, "the oracle cache hit/miss counter is in the ledger");
    }

    /* 96. Two identical failures spawn exactly ONE prerequisite, and the
     * blocked goal is parked waiting on it. */
    {
        const auto initial = []() {
            WorldState s;
            Goal g = goal("g-prereq");
            g.target_file = scratch("meta_absent/oracle_target.cpp").string();
            g.target_symbol = "missing_symbol";
            s.goals = {g};
            WorkItem w = item("w-prereq", "g-prereq", WorkState::FailedNodata);
            w.target_file = g.target_file;
            w.target_symbol = g.target_symbol;
            w.attempts = 2;
            w.last_reason = "NODATA:no-oracle:missing_symbol";
            w.last_failure_class = MetaOrchestrator::failure_class(w.last_reason);
            w.repeated_failures = 2;
            s.queue = {w};
            s.blocker_threshold = 2;
            return s;
        };
        cyber::oracle::OracleOptions missing;
        missing.repo_root = scratch("meta_absent_repo").string();

        WorldState s = initial();
        MetaOrchestrator o;
        o.set_oracle_options(missing);
        const auto runner = [](const WorkItem&) {
            MetaCycleOutcome out;
            out.reason = "NODATA:no-oracle:missing_symbol";
            return out;
        };
        const auto d = o.run_once(s, runner);
        check(d.reason.find("prerequisite_created=") != std::string::npos,
              "the repeated blocker creates a prerequisite");
        check(s.goals[0].parked &&
                  s.goals[0].park_reason.find("prerequisite-pending:") != std::string::npos,
              "the blocked goal is parked pending its prerequisite");
        std::size_t prereqs = 0;
        std::string prereq_id;
        for (const Goal& g : s.goals) {
            if (g.prerequisite_of == "g-prereq") {
                ++prereqs;
                prereq_id = g.id;
            }
        }
        check(prereqs == 1, "exactly one prerequisite exists");
        check(prereq_id == prerequisite_goal_id("g-prereq", "no-oracle"),
              "the prerequisite id is deterministic");

        (void)o.run_once(s, runner);
        std::size_t again = 0;
        for (const Goal& g : s.goals) {
            if (g.prerequisite_of == "g-prereq") ++again;
        }
        check(again == 1, "a second identical failure does not spawn a second prerequisite");
    }

    /* 97. A successful prerequisite attaches its receipt and resumes the
     * original goal (its blocked work is reset, not abandoned). */
    {
        WorldState s;
        Goal parent = goal("g-orig");
        parent.target_file = scratch("meta_absent/o.cpp").string();
        parent.target_symbol = "missing_symbol";
        parent.prerequisite_goal_id = "goal:prereq:no-oracle:abc";
        parent.parked = true;
        parent.park_reason = "prerequisite-pending:" + parent.prerequisite_goal_id;
        Goal child = goal(parent.prerequisite_goal_id);
        child.prerequisite_of = "g-orig";
        child.prerequisite_depth = 1;
        WorkItem pw = item("w-orig", "g-orig", WorkState::FailedNodata);
        pw.target_file = parent.target_file;
        pw.target_symbol = parent.target_symbol;
        pw.last_reason = "NODATA:no-oracle:missing_symbol";
        pw.last_failure_class = MetaOrchestrator::failure_class(pw.last_reason);
        pw.repeated_failures = 2;
        WorkItem cw = item("w-child", child.id, WorkState::Sealed);
        cw.last_reason = "sealed receipt=r-child";
        s.goals = {parent, child};
        s.queue = {pw, cw};

        MetaOrchestrator o;
        (void)o.run_once(s, [](const WorkItem&) {
            /* The resumed item runs again but still cannot seal this cycle;
             * what matters is that it was reset and dispatched at all. */
            MetaCycleOutcome out;
            out.reason = "NODATA:still-blocked";
            return out;
        });
        check(s.goals[0].prerequisite_ok && s.goals[0].prerequisite_done,
              "the prerequisite result is attached");
        check(s.goals[0].prerequisite_result.find("r-child") != std::string::npos,
              "the attached result carries the prerequisite receipt");
        check(!s.goals[0].parked, "the original goal resumes");
        check(s.queue[0].attempts == 1,
              "the resumed work is dispatched (attempt counted)");
        check(s.queue[0].repeated_failures == 1,
              "the resumed work was reset: one new failure, not the old two");
    }

    /* 98. A failed prerequisite parks the original with the exact reason. */
    {
        WorldState s;
        Goal parent = goal("g-orig2");
        parent.prerequisite_goal_id = "goal:prereq:synthesis:def";
        parent.parked = true;
        parent.park_reason = "prerequisite-pending:" + parent.prerequisite_goal_id;
        Goal child = goal(parent.prerequisite_goal_id);
        child.prerequisite_of = "g-orig2";
        child.prerequisite_depth = 1;
        WorkItem cw = item("w-child2", child.id, WorkState::FailedNodata);
        cw.last_reason = "COMPILE_ERROR: boom";
        cw.last_failure_class = MetaOrchestrator::failure_class(cw.last_reason);
        cw.repeated_failures = 2;
        s.goals = {parent, child};
        s.queue = {cw};

        MetaOrchestrator o;
        (void)o.run_once(s, [](const WorkItem&) {
            MetaCycleOutcome out;
            out.reason = "COMPILE_ERROR: boom";
            return out;
        });
        check(s.goals[0].parked &&
                  s.goals[0].park_reason.find("prerequisite-failed:COMPILE_ERROR: boom") !=
                      std::string::npos,
              "a failed prerequisite parks the original with the reason");
        check(!s.goals[0].prerequisite_ok && s.goals[0].prerequisite_done,
              "the failed prerequisite is recorded, not dropped");
    }

    /* 99. At the depth bound an unachievable goal is retired with evidence. */
    {
        WorldState s;
        s.max_prerequisite_depth = 3;
        Goal parent = goal("g-unachievable");
        parent.prerequisite_goal_id = "goal:prereq:unmeasurable-axis:ghi";
        parent.prerequisite_depth = 3;
        parent.parked = true;
        parent.park_reason = "prerequisite-pending:" + parent.prerequisite_goal_id;
        Goal child = goal(parent.prerequisite_goal_id);
        child.prerequisite_of = "g-unachievable";
        child.prerequisite_depth = 4;
        WorkItem cw = item("w-child3", child.id, WorkState::FailedNodata);
        cw.last_reason = "NODATA:rss-unmeasurable";
        cw.last_failure_class = MetaOrchestrator::failure_class(cw.last_reason);
        cw.repeated_failures = 2;
        s.goals = {parent, child};
        s.queue = {cw};

        MetaOrchestrator o;
        (void)o.run_once(s, [](const WorkItem&) { return MetaCycleOutcome{}; });
        check(s.goals[0].state == GoalState::Retired,
              "an unachievable goal is retired at the depth bound");
        check(s.goals[0].retire_reason.find("unachievable-as-written") != std::string::npos &&
                  s.goals[0].retire_reason.find("rss-unmeasurable") != std::string::npos,
              "the retirement records the evidence");
        bool recorded = false;
        for (const std::string& line : o.ledger()) {
            if (line.find("retired-unachievable") != std::string::npos) recorded = true;
        }
        check(recorded, "the retirement is recorded in the ledger");
    }

    /* 100. The prerequisite chain is depth-bounded; truncation is a typed
     * NODATA and no prerequisite is created past the bound. */
    {
        WorldState s;
        s.max_prerequisite_depth = 3;
        s.blocker_threshold = 2;
        Goal g = goal("g-depth");
        g.target_file = scratch("meta_absent/depth.cpp").string();
        g.target_symbol = "deep_symbol";
        g.prerequisite_depth = 3;
        s.goals = {g};
        WorkItem w = item("w-depth", "g-depth", WorkState::FailedNodata);
        w.target_file = g.target_file;
        w.target_symbol = g.target_symbol;
        w.last_reason = "NODATA:no-oracle:deep_symbol";
        w.last_failure_class = MetaOrchestrator::failure_class(w.last_reason);
        w.repeated_failures = 2;
        s.queue = {w};

        MetaOrchestrator o;
        (void)o.run_once(s, [](const WorkItem&) { return MetaCycleOutcome{}; });
        check(s.goals.size() == 1, "no prerequisite is created past the depth bound");
        check(s.goals[0].parked &&
                  s.goals[0].park_reason.find("NODATA:prerequisite-depth-exceeded") !=
                      std::string::npos,
              "depth truncation is a typed NODATA");
        bool truncated = false;
        for (const std::string& line : o.ledger()) {
            if (line.find("prerequisite_truncated") != std::string::npos) truncated = true;
        }
        check(truncated, "depth truncation is recorded in the ledger");
    }

    /* 101. Twin prerequisite runs produce identical ledgers and goal order. */
    {
        const auto run = [&exe_dir](std::vector<std::string>* ledger,
                                    std::vector<std::string>* ids) {
            (void)exe_dir;
            WorldState s;
            Goal g = goal("g-det");
            g.target_file = scratch("meta_absent/det.cpp").string();
            g.target_symbol = "det_symbol";
            s.goals = {g};
            WorkItem w = item("w-det", "g-det", WorkState::FailedNodata);
            w.target_file = g.target_file;
            w.target_symbol = g.target_symbol;
            w.last_reason = "NODATA:abi-unmeasurable";
            w.last_failure_class = MetaOrchestrator::failure_class(w.last_reason);
            w.repeated_failures = 2;
            s.queue = {w};
            s.blocker_threshold = 2;
            cyber::oracle::OracleOptions missing;
            missing.repo_root = scratch("meta_absent_repo").string();
            MetaOrchestrator o;
            o.set_oracle_options(missing);
            (void)o.run_once(s, [](const WorkItem&) { return MetaCycleOutcome{}; });
            *ledger = o.ledger();
            ids->clear();
            for (const Goal& gg : s.goals) ids->push_back(gg.id);
        };
        std::vector<std::string> la;
        std::vector<std::string> lb;
        std::vector<std::string> ia;
        std::vector<std::string> ib;
        run(&la, &ia);
        run(&lb, &ib);
        check(la == lb, "twin prerequisite ledgers are identical");
        check(ia == ib, "twin prerequisite goal order is identical");
    }

    /* 102. Candidate symbols are derived from a readable target file at
     * import/load time, bounded and deterministic; an unreadable target is a
     * typed NODATA and an empty candidate set. */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_candidates");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "src", ec);
        {
            std::ofstream out(root / "src" / "cand.cpp",
                              std::ios::binary | std::ios::trunc);
            out << "int alpha(int x) { return x + 1; }\n"
                   "struct Widget { int beta(); };\n"
                   "int Widget::beta() { return 2; }\n";
        }
        const auto derive = [&root]() {
            WorldState s;
            Goal g = goal("g-cand");
            g.target_file = "src/cand.cpp";
            g.target_symbol = "alpha";
            s.goals = {g};
            std::vector<std::string> nodata;
            GoalStore::populate_candidates(s, root.string(), "", &nodata);
            return s;
        };
        const WorldState a = derive();
        const WorldState b = derive();
        check(!a.goals[0].candidate_symbols.empty(),
              "a readable target yields candidate symbols");
        check(a.goals[0].candidate_symbols.size() <= 16,
              "candidate symbols are bounded");
        bool has_alpha = false;
        bool has_beta = false;
        for (const std::string& sym : a.goals[0].candidate_symbols) {
            if (sym == "alpha") has_alpha = true;
            if (sym == "Widget::beta") has_beta = true;
        }
        check(has_alpha && has_beta, "the target's definitions become candidates");
        check(a.goals[0].candidate_symbols == b.goals[0].candidate_symbols,
              "candidate derivation is deterministic");
        std::printf("\ncandidate ranking table (derived for src/cand.cpp):\n");
        for (const std::string& sym : a.goals[0].candidate_symbols) {
            std::printf("  %-20s %s\n", sym.c_str(), "derived");
        }

        WorldState missing;
        Goal gm = goal("g-missing");
        gm.target_file = "src/does_not_exist.cpp";
        missing.goals = {gm};
        std::vector<std::string> nodata;
        GoalStore::populate_candidates(missing, root.string(), "", &nodata);
        check(missing.goals[0].candidate_symbols.empty(),
              "an unreadable target leaves candidates empty");
        check(missing.goals[0].candidate_nodata ==
                  "NODATA:candidates:target-unreadable:src/does_not_exist.cpp",
              "an unreadable target is a typed NODATA");
        check(!nodata.empty(), "the NODATA is reported to the caller");
    }

    /* 103. The conductor DAG is sized from the plan: >64 ready nodes are not
     * clipped at the old fixed default, and the tunable cap still truncates
     * with a typed NODATA. */
    {
        WorldState s;
        ReleasePlan plan;
        for (int i = 0; i < 100; ++i) {
            PlanItem it;
            it.id = "pi:" + std::to_string(i);
            it.goal_id = "g-dag-size";
            it.target_file = "src/dag.cpp";
            it.target_symbol = "sym" + std::to_string(i);
            it.expected_gate = "compile";
            plan.items.push_back(std::move(it));
        }
        ConductorDagLimits limits;
        limits.derive_max_nodes = true;
        limits.max_nodes_cap = 512;
        std::vector<std::string> notes;
        const std::size_t derived = conductor_node_limit(plan, limits);
        const auto nodes = plan_conductor_nodes(s, plan, limits, &notes);
        std::printf("\nconductor DAG size: old-default=64 derived=%zu nodes=%zu\n",
                    derived, nodes.size());
        check(derived == 100, "the node limit is derived from the ready plan");
        check(nodes.size() == 100, "a 100-node plan is not truncated at 64");
        check(notes.empty(), "no truncation is reported below the cap");

        limits.max_nodes_cap = 64;
        notes.clear();
        const auto capped = plan_conductor_nodes(s, plan, limits, &notes);
        check(capped.size() == 64, "the tunable cap still bounds the DAG");
        bool typed = false;
        for (const std::string& note : notes) {
            if (note.find("NODATA:conductor-nodes-truncated") != std::string::npos) {
                typed = true;
            }
        }
        check(typed, "truncation at the cap stays a typed NODATA");
    }

    /* 104. The oracle-resolution cache returns the same tier on a repeat and
     * misses after the source changes; a NoOracle candidate never wins while
     * a Resolvable one exists. */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_oracle_cache");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "src", ec);
        fs::create_directories(root / "tests", ec);
        const auto write = [](const fs::path& p, const std::string& text) {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out << text;
        };
        write(root / "src" / "mixed.cpp",
              "int covered_fn(int x) { return x + 1; }\n"
              "int unoracled_fn(int x) { return x - 1; }\n"
              "int late_fn(int x) { return x - 2; }\n");
        write(root / "tests" / "test_covered.cpp",
              "int covered_fn(int x);\n"
              "int main() { return covered_fn(1) == 2 ? 0 : 1; }\n");

        cyber::oracle::OracleOptions opt;
        opt.repo_root = root.string();
        opt.tests_dir = "tests";
        opt.build_dir = exe_dir.string();
        opt.compile_flags = oracle_compile_flags();
        opt.scratch_dir = (root / ".cyber" / "oracle").string();

        Goal g = goal("g-cache");
        g.target_file = "src/mixed.cpp";
        g.target_symbol = "unoracled_fn";
        g.candidate_symbols = {"unoracled_fn", "covered_fn", "late_fn"};

        OracleResolutionCache cache;
        const TargetChoice first = rank_goal_targets(g, opt, &cache);
        check(first.chosen && first.symbol == "covered_fn",
              "a Resolvable candidate wins over a NoOracle one");
        check(first.ranking.size() == 2 && first.ranking_prefix,
              "the cache path stops after the first Resolvable candidate");
        const OracleResolutionCacheStats miss1 = cache.stats();
        check(miss1.misses >= 2, "the first pass misses the cache");

        const TargetChoice second = rank_goal_targets(g, opt, &cache);
        const OracleResolutionCacheStats hit = cache.stats();
        check(hit.hits >= 2, "a repeat cycle hits the cache");
        check(!second.ranking.empty() && !first.ranking.empty() &&
                  second.ranking[0].tier == first.ranking[0].tier,
              "a cache hit returns the same tier");

        write(root / "src" / "mixed.cpp",
              "int covered_fn(int x) { return x + 1; }\n"
              "int unoracled_fn(int x) { return x - 1; }\n"
              "int late_fn(int x) { return x - 2; }\n/* source changed */\n");
        const TargetChoice third = rank_goal_targets(g, opt, &cache);
        const OracleResolutionCacheStats after = cache.stats();
        check(after.misses > hit.misses, "a source change is a cache miss");
        check(after.invalidations >= 2, "the stale entries are invalidated");
        check(!third.ranking.empty() && !first.ranking.empty() &&
                  third.ranking[0].tier == first.ranking[0].tier,
              "the re-resolved tier is unchanged for the same oracle");
        std::printf("\noracle cache: first h=%llu m=%llu, repeat h=%llu m=%llu, "
                    "after-source-change h=%llu m=%llu inv=%llu\n",
                    static_cast<unsigned long long>(miss1.hits),
                    static_cast<unsigned long long>(miss1.misses),
                    static_cast<unsigned long long>(hit.hits),
                    static_cast<unsigned long long>(hit.misses),
                    static_cast<unsigned long long>(after.hits),
                    static_cast<unsigned long long>(after.misses),
                    static_cast<unsigned long long>(after.invalidations));
    }

    /* 106. Statement authority: a goal whose statement names
     * `src/targets.cpp::generate_ulid` keeps generate_ulid even when
     * crc32c_scalar ranks higher (it is the one with a covering test). The old
     * ranking retargeted the goal to crc32c_scalar and dispatched the wrong
     * function. The ranking itself is still recorded. */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_statement_authority");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "src", ec);
        fs::create_directories(root / "tests", ec);
        const auto write = [](const fs::path& p, const std::string& text) {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out << text;
        };
        write(root / "src" / "targets.cpp",
              "unsigned long long generate_ulid(unsigned long long seed) {\n"
              "    return seed * 2654435761ull;\n"
              "}\n"
              "unsigned int crc32c_scalar(unsigned int x) { return x ^ 1u; }\n"
              "unsigned int unoracled_fn(unsigned int x) { return x - 1u; }\n");
        write(root / "tests" / "test_targets.cpp",
              "unsigned int crc32c_scalar(unsigned int x);\n"
              "int main() { return crc32c_scalar(1) == 0 ? 0 : 1; }\n");

        cyber::oracle::OracleOptions opt;
        opt.repo_root = root.string();
        opt.tests_dir = "tests";
        opt.build_dir = exe_dir.string();
        opt.compile_flags = oracle_compile_flags();
        opt.scratch_dir = (root / ".cyber" / "oracle").string();

        Goal g = goal("g-statement");
        g.statement = "self-host src/targets.cpp::generate_ulid";
        g.target_file = "src/targets.cpp";
        g.target_symbol = "crc32c_scalar";
        g.candidate_symbols = {"crc32c_scalar", "generate_ulid"};

        const TargetChoice choice = rank_goal_targets(g, opt);
        check(choice.symbol == "generate_ulid",
              "the statement-named symbol wins over a higher-ranked candidate");
        check(!choice.ranking.empty() && choice.ranking[0].symbol == "crc32c_scalar",
              "the ranked winner is still recorded (ranking is not discarded)");

        WorldState s;
        WorkItem w = item("w-statement", "g-statement");
        w.target_file = g.target_file;
        w.target_symbol = g.target_symbol;
        s.goals = {g};
        s.queue = {w};
        MetaOrchestrator o;
        o.set_oracle_options(opt);
        (void)o.run_once(s, [](const WorkItem&) {
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "statement-receipt";
            return out;
        });
        check(s.goals[0].target_symbol == "generate_ulid",
              "the goal is never retargeted away from its statement");
        check(s.queue[0].target_symbol == "generate_ulid",
              "the queued work follows the statement, not the ranked winner");
        bool substituted = false;
        for (const std::string& line : o.ledger()) {
            if (line.find("retargeted=") != std::string::npos &&
                line.find("->crc32c_scalar") != std::string::npos) {
                substituted = true;
            }
        }
        check(!substituted, "no ledger line records a substitution to crc32c_scalar");
        fs::remove_all(root, ec);
    }

    /* 106b. Statement authority on a large candidate set resolves only the
     * named symbol (never compiling dozens of unrelated candidates first). */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_statement_fastpath");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "src", ec);
        const auto write = [](const fs::path& p, const std::string& text) {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out << text;
        };
        write(root / "src" / "targets.cpp",
              "unsigned int named_fn(unsigned int x) { return x + 1u; }\n"
              "unsigned int extra1(unsigned int x) { return x + 2u; }\n"
              "unsigned int extra2(unsigned int x) { return x + 3u; }\n"
              "unsigned int extra3(unsigned int x) { return x + 4u; }\n"
              "unsigned int extra4(unsigned int x) { return x + 5u; }\n"
              "unsigned int extra5(unsigned int x) { return x + 6u; }\n");
        cyber::oracle::OracleOptions opt;
        opt.repo_root = root.string();
        opt.tests_dir = "tests";
        opt.build_dir = exe_dir.string();
        opt.compile_flags = oracle_compile_flags();
        opt.scratch_dir = (root / ".cyber" / "oracle").string();
        Goal g = goal("g-fastpath");
        g.statement = "upgrade src/targets.cpp::named_fn now";
        g.target_file = "src/targets.cpp";
        g.target_symbol = "extra1";
        g.candidate_symbols = {"extra1", "extra2", "extra3", "extra4", "extra5",
                               "named_fn"};
        const TargetChoice choice = rank_goal_targets(g, opt);
        check(choice.chosen && choice.symbol == "named_fn",
              "the statement-named symbol is resolved and chosen");
        check(choice.ranking.size() == 1 && choice.ranking_prefix,
              "a large candidate set ranks only the authoritative statement symbol");
        fs::remove_all(root, ec);
    }

    /* 107. An unresolvable statement-named symbol is a typed refusal: the
     * goal keeps the named symbol and parks with NODATA, never silently
     * switching to a candidate that does resolve. */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_statement_refusal");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "src", ec);
        fs::create_directories(root / "tests", ec);
        const auto write = [](const fs::path& p, const std::string& text) {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out << text;
        };
        write(root / "src" / "targets.cpp",
              "unsigned int crc32c_scalar(unsigned int x) { return x ^ 1u; }\n");
        write(root / "tests" / "test_targets.cpp",
              "unsigned int crc32c_scalar(unsigned int x);\n"
              "int main() { return crc32c_scalar(1) == 0 ? 0 : 1; }\n");

        cyber::oracle::OracleOptions opt;
        opt.repo_root = root.string();
        opt.tests_dir = "tests";
        opt.build_dir = exe_dir.string();
        opt.compile_flags = oracle_compile_flags();
        opt.scratch_dir = (root / ".cyber" / "oracle").string();

        Goal g = goal("g-absent");
        g.statement = "self-host src/targets.cpp::absent_symbol";
        g.target_file = "src/targets.cpp";
        g.target_symbol = "crc32c_scalar";
        g.candidate_symbols = {"crc32c_scalar"};

        const TargetChoice choice = rank_goal_targets(g, opt);
        check(!choice.chosen, "an unresolvable named target is a refusal, not a choice");
        check(choice.symbol == "absent_symbol", "the named symbol is kept, not replaced");
        check(choice.reason.rfind("NODATA:statement-target-unresolvable:", 0) == 0,
              "the refusal carries a typed NODATA reason");

        WorldState s;
        WorkItem w = item("w-absent", "g-absent");
        w.target_file = g.target_file;
        w.target_symbol = g.target_symbol;
        s.goals = {g};
        s.queue = {w};
        MetaOrchestrator o;
        o.set_oracle_options(opt);
        (void)o.run_once(s, [](const WorkItem&) {
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "never";
            return out;
        });
        check(s.goals[0].target_symbol == "absent_symbol",
              "the goal keeps the unresolvable statement target");
        check(s.goals[0].parked, "the goal is parked instead of churning");
        check(s.goals[0].park_reason.rfind("NODATA:statement-target-unresolvable:", 0) == 0,
              "the park reason is the typed refusal");
        fs::remove_all(root, ec);
    }

    /* 108. A goal whose statement names no symbol keeps the old ranking
     * behaviour: the best non-NoOracle candidate is selected and retargeted. */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_statement_unnamed");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "src", ec);
        fs::create_directories(root / "tests", ec);
        const auto write = [](const fs::path& p, const std::string& text) {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out << text;
        };
        write(root / "src" / "targets.cpp",
              "unsigned int crc32c_scalar(unsigned int x) { return x ^ 1u; }\n"
              "unsigned int unoracled_fn(unsigned int x) { return x - 1u; }\n");
        write(root / "tests" / "test_targets.cpp",
              "unsigned int crc32c_scalar(unsigned int x);\n"
              "int main() { return crc32c_scalar(1) == 0 ? 0 : 1; }\n");

        cyber::oracle::OracleOptions opt;
        opt.repo_root = root.string();
        opt.tests_dir = "tests";
        opt.build_dir = exe_dir.string();
        opt.compile_flags = oracle_compile_flags();
        opt.scratch_dir = (root / ".cyber" / "oracle").string();

        Goal g = goal("g-noname");
        g.statement = "do the work";
        g.target_file = "src/targets.cpp";
        g.target_symbol = "unoracled_fn";
        g.candidate_symbols = {"unoracled_fn", "crc32c_scalar"};

        const TargetChoice choice = rank_goal_targets(g, opt);
        check(choice.chosen && choice.symbol == "crc32c_scalar",
              "without a statement symbol the ranked winner is still chosen");

        WorldState s;
        WorkItem w = item("w-noname", "g-noname");
        w.target_file = g.target_file;
        w.target_symbol = g.target_symbol;
        s.goals = {g};
        s.queue = {w};
        MetaOrchestrator o;
        o.set_oracle_options(opt);
        (void)o.run_once(s, [](const WorkItem&) {
            MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "noname-receipt";
            return out;
        });
        check(s.goals[0].target_symbol == "crc32c_scalar",
              "an unnamed goal is still retargeted to the ranked winner");
        fs::remove_all(root, ec);
    }

    /* 105. Definability gate: a candidate must name its own function
     * definition. A macro token, a namespace, a class and a declaration-only
     * name are dropped with a typed reason; only the real function survives. */
    {
        const std::string source =
            "#define ATTR __attribute__((unused))\n"
            "namespace cyber::core {\n"
            "int inside_ns(int x) { return x; }\n"
            "}\n"
            "class Widget {\n"
            "public:\n"
            "    explicit Widget(int v) : v_(v) {}\n"
            "    int get() const;\n"
            "    int v_;\n"
            "};\n"
            "int declared_only(int x);\n"
            "int real_function(int x) { return x + 1; }\n";
        std::vector<std::string> dropped;
        const std::vector<std::string> kept = filter_definable_candidates(
            source, {"__attribute__", "cyber::core", "Widget", "declared_only",
                     "real_function"},
            &dropped);
        check(kept.size() == 1 && kept[0] == "real_function",
              "only the real function survives the definability gate");
        check(dropped.size() == 4, "every non-function candidate is dropped");
        const auto has_drop = [&dropped](const std::string& tail) {
            for (const std::string& d : dropped) {
                if (d == "NODATA:candidate-not-a-function:" + tail) return true;
            }
            return false;
        };
        check(has_drop("__attribute__"), "the macro token is refused");
        check(has_drop("cyber::core"), "the namespace is refused");
        check(has_drop("Widget"), "the class name is refused");
        check(has_drop("declared_only"), "the declaration-only name is refused");
        std::printf("\ndefinability gate: kept=%zu dropped=%zu", kept.size(),
                    dropped.size());
        for (const std::string& d : dropped) std::printf(" [%s]", d.c_str());
        std::printf("\n");
    }

    /* 27. Dynamic context budget: one window-derived budget sizes every
     * prompt; a 4M window yields larger caps than a 32k one, allocation never
     * exceeds the budget, a tiny budget truncates with typed markers, and
     * assembled summaries (not just ids) reach the deliberator text. */
    {
        cyber::ctxm::LimitRegistry limits;
        const ContextBudget big = resolve_context_budget(limits, "subq", "subq-savant-1.4");
        check(big.usable_tokens == 2'975'424, "SubQ 4M window -> 75% high-water budget");
        check(big.source.find("provider-window:subq/subq-savant-1.4") == 0,
              "budget records its provenance");

        std::string err;
        check(limits.apply_discovered_window("lmstudio", "m", 32'768, &err),
              "discovered 32k window is accepted");
        const ContextBudget small = resolve_context_budget(limits, "lmstudio", "m");
        check(small.usable_tokens < big.usable_tokens, "32k window budget is smaller");

        const PromptCaps big_caps = synthesis_prompt_caps(big);
        const PromptCaps small_caps = synthesis_prompt_caps(small);
        ContextBudget eight_k;
        eight_k.usable_tokens = 8'192;
        const PromptCaps eight_k_caps = synthesis_prompt_caps(eight_k);
        const PromptCaps rep_big = repair_prompt_caps(big);
        const PromptCaps rep_small = repair_prompt_caps(small);
        const PromptCaps rep_eight_k = repair_prompt_caps(eight_k);

        /* Differential: every cap is proportional to the window and the sum of
         * one prompt's caps never exceeds the usable window. */
        check(big_caps.total_tokens() <= big.usable_tokens,
              "synthesis caps fit the 4M usable window");
        check(small_caps.total_tokens() <= small.usable_tokens,
              "synthesis caps fit the 32k usable window");
        check(eight_k_caps.total_tokens() <= eight_k.usable_tokens,
              "synthesis caps fit the 8k usable window");
        check(rep_big.total_tokens() <= big.usable_tokens &&
                  rep_eight_k.total_tokens() <= eight_k.usable_tokens,
              "repair caps fit the 4M and 8k usable windows");
        check(big_caps.file > small_caps.file &&
                  small_caps.file > eight_k_caps.file,
              "file cap grows monotonically with the window");
        check(big_caps.definition > small_caps.definition &&
                  small_caps.definition > eight_k_caps.definition,
              "definition cap grows monotonically with the window");
        check(rep_big.previous > rep_small.previous &&
                  rep_small.previous > rep_eight_k.previous,
              "repair previous-body cap grows monotonically with the window");
        check(big_caps.file >= 100'000,
              "4M window file cap is at least 100000 bytes");
        check(big_caps.file > 12'000,
              "4M window file cap is strictly greater than the old 12000 cap");
        check(eight_k_caps.file > 0 && eight_k_caps.file < 20'000,
              "8k window keeps a small but nonzero file cap");
        check(eight_k_caps.includes > 0 && eight_k_caps.signature > 0,
              "8k window still funds every synthesis section");
        check(eight_k_caps.previous > 0 && eight_k_caps.diagnostics > 0,
              "8k window still funds every repair-relevant section");

        std::printf("\ncontext budget allocation (bytes, purely proportional):\n"
                    "  section             4M-window   32k-window     8k-window\n"
                    "  includes            %9llu %9llu %9llu\n"
                    "  signature           %9llu %9llu %9llu\n"
                    "  definition          %9llu %9llu %9llu\n"
                    "  current file        %9llu %9llu %9llu\n"
                    "  previous body       %9llu %9llu %9llu\n"
                    "  diagnostics         %9llu %9llu %9llu\n"
                    "  total tokens        %9llu %9llu %9llu (usable %llu/%llu/%llu)\n",
                    static_cast<unsigned long long>(big_caps.includes),
                    static_cast<unsigned long long>(small_caps.includes),
                    static_cast<unsigned long long>(eight_k_caps.includes),
                    static_cast<unsigned long long>(big_caps.signature),
                    static_cast<unsigned long long>(small_caps.signature),
                    static_cast<unsigned long long>(eight_k_caps.signature),
                    static_cast<unsigned long long>(big_caps.definition),
                    static_cast<unsigned long long>(small_caps.definition),
                    static_cast<unsigned long long>(eight_k_caps.definition),
                    static_cast<unsigned long long>(big_caps.file),
                    static_cast<unsigned long long>(small_caps.file),
                    static_cast<unsigned long long>(eight_k_caps.file),
                    static_cast<unsigned long long>(rep_big.previous),
                    static_cast<unsigned long long>(rep_small.previous),
                    static_cast<unsigned long long>(rep_eight_k.previous),
                    static_cast<unsigned long long>(big_caps.diagnostics),
                    static_cast<unsigned long long>(small_caps.diagnostics),
                    static_cast<unsigned long long>(eight_k_caps.diagnostics),
                    static_cast<unsigned long long>(big_caps.total_tokens()),
                    static_cast<unsigned long long>(small_caps.total_tokens()),
                    static_cast<unsigned long long>(eight_k_caps.total_tokens()),
                    static_cast<unsigned long long>(big.usable_tokens),
                    static_cast<unsigned long long>(small.usable_tokens),
                    static_cast<unsigned long long>(eight_k.usable_tokens));

        const std::vector<BudgetSection> requested = {
            {"a", 1, 100, 100'000}, {"b", 2, 50, 100'000}, {"empty", 1, 0, 0}};
        const BudgetAllocation alloc = allocate_budget(small.usable_tokens, requested);
        check(alloc.allocated() <= small.usable_tokens,
              "allocation never exceeds the usable budget");
        check(alloc.sections[0].allocated >= 100 && alloc.sections[1].allocated >= 50,
              "minimums are reserved first");
        check(alloc.sections[2].allocated == 0, "an empty section gets nothing");
        const BudgetAllocation again = allocate_budget(small.usable_tokens, requested);
        check(again.allocated() == alloc.allocated() &&
                  again.sections[1].allocated == alloc.sections[1].allocated,
              "allocation is deterministic");

        ContextAssembly ca;
        ContextEntry e;
        e.id = "pm:theme:x";
        e.provenance = "project-memory";
        e.summary = std::string(4000, 'a');
        e.tokens = 1000;
        ca.entries.push_back(e);
        ContextBudget tiny;
        tiny.usable_tokens = 60;
        tiny.max_items = 4;
        const auto tiny_sections = budget_context_sections(ca, "arch line", tiny);
        bool typed_truncation = false;
        for (const BudgetedSection& s : tiny_sections) {
            if (s.truncated && s.text.find("NODATA:truncated:") != std::string::npos) {
                typed_truncation = true;
            }
        }
        check(typed_truncation, "a small window truncates with a typed marker");

        const auto full_sections = budget_context_sections(ca, "arch-projection-line", big);
        const std::string rendered = render_budgeted_context(full_sections);
        check(rendered.find("pm:theme:x") != std::string::npos,
              "the assembled entry id reaches the deliberator text");
        check(rendered.find(std::string(4000, 'a')) != std::string::npos,
              "the assembled entry SUMMARY (not just the id) reaches the text");
        check(rendered.find("architecture-projection") != std::string::npos &&
                  rendered.find("arch-projection-line") != std::string::npos,
              "the MAG projection is its own labelled section");

        /* A multi-source assembly so the printed allocation table covers one
         * row per labelled section for both windows. */
        ContextAssembly multi = ca;
        const auto add_entry = [&multi](const char* id, char fill, uint64_t tokens) {
            ContextEntry x;
            x.id = id;
            x.provenance = "test";
            x.summary = std::string(1200, fill);
            x.tokens = tokens;
            multi.entries.push_back(std::move(x));
        };
        add_entry("bus:finding:1", 'b', 400);
        add_entry("um:unit:1", 'u', 400);
        add_entry("hnsw:symbol:1", 'h', 400);
        const auto big_secs = budget_context_sections(multi, "arch", big);
        const auto small_secs = budget_context_sections(multi, "arch", small);
        std::printf("\ncontext section allocation (tokens):\n"
                    "  section                 4M-window   32k-window\n");
        for (const BudgetedSection& bs : big_secs) {
            uint64_t small_tokens = 0;
            for (const BudgetedSection& ss : small_secs) {
                if (ss.name == bs.name) small_tokens = ss.tokens;
            }
            std::printf("  %-20s %10llu %12llu\n", bs.name.c_str(),
                        static_cast<unsigned long long>(bs.tokens),
                        static_cast<unsigned long long>(small_tokens));
        }
        /* Deliberator prompt excerpt: labelled sections carrying entry
         * SUMMARIES, with typed truncation under a small budget. */
        ContextAssembly demo;
        const auto add_demo = [&demo](const char* id, const char* prov,
                                      const std::string& summary) {
            ContextEntry x;
            x.id = id;
            x.provenance = prov;
            x.summary = summary;
            x.tokens = summary.size() / 4 + 1;
            demo.entries.push_back(std::move(x));
        };
        add_demo("pm:theme:session-42", "project-memory",
                 "lines=120 themes=build:4,blocked:2,receipt:1,oracle:1");
        add_demo("bus:finding:9cdcf471", "session-bus",
                 "kind=failure topic=build tags=0");
        add_demo("um:unit:45f1c598", "universal-memory",
                 "state=candidate problem=optimize the sha256 hot loop "
                 "approach=vectorize with avx2 and measure");
        add_demo("hnsw:symbol:sym_8243", "hnsw:src/hot.cpp",
                 "sha_optimizer kind=function file=src/hot.cpp line=1 distance=0.5783");
        ContextBudget demo_budget;
        demo_budget.usable_tokens = 40;
        demo_budget.max_items = 8;
        std::printf("\ndeliberator prompt excerpt (40-token budget):\n%s\n",
                    render_budgeted_context(
                        budget_context_sections(demo, "Focus: sha256 <- caller:run",
                                                demo_budget))
                        .c_str());
    }

    /* 28. Graph-driven self-model: callers, callees, enclosing class,
     * invariants and recorded node ids; typed NODATA when unresolved. */
    {
        using namespace cyber::arch;
        MacroArchGraph g;
        const auto addn = [&g](const char* id, NodeKind kind, const char* name,
                               const char* file = nullptr) {
            Node n;
            n.id = id;
            n.name = name;
            n.kind = kind;
            n.master_plane = "L4";
            n.owning_plan = "07";
            if (file != nullptr) n.attrs["file"] = file;
            std::string err;
            g.add_node(std::move(n), &err);
        };
        addn("fn:target", NodeKind::Function, "target", "src/x.cpp");
        addn("fn:caller", NodeKind::Function, "caller");
        addn("fn:callee", NodeKind::Function, "callee");
        addn("cls:owner", NodeKind::Class, "Owner");
        addn("inv:1", NodeKind::Invariant, "no-realloc");
        std::string edge_err;
        g.add_edge(Edge{"fn:caller", "fn:target", EdgeKind::DependsOn, {}}, &edge_err);
        g.add_edge(Edge{"fn:target", "fn:callee", EdgeKind::DependsOn, {}}, &edge_err);
        g.add_edge(Edge{"cls:owner", "fn:target", EdgeKind::Contains, {}}, &edge_err);
        g.add_edge(Edge{"inv:1", "fn:target", EdgeKind::HasInvariant, {}}, &edge_err);

        const GraphSelfModel m = derive_graph_self_model(g, "src/x.cpp", "target");
        check(m.target_node == "fn:target", "graph self-model resolves the target");
        check(m.caller_ids.size() == 1 && m.caller_ids[0] == "fn:caller",
              "the caller is recorded");
        check(m.callee_ids.size() == 1 && m.callee_ids[0] == "fn:callee",
              "the callee is recorded");
        check(m.enclosing_class == "cls:owner", "the enclosing class is recorded");
        bool invariant = false;
        for (const std::string& s : m.must_preserve) {
            if (s.find("invariant:no-realloc") != std::string::npos) invariant = true;
        }
        check(invariant, "an invariant becomes a must-preserve behaviour");
        bool caller_contract = false;
        for (const std::string& s : m.must_preserve) {
            if (s.find("caller-contract:fn:caller") != std::string::npos) caller_contract = true;
        }
        check(caller_contract, "a caller contract becomes a must-preserve behaviour");
        check(!m.graph_node_ids.empty() &&
                  m.graph_node_ids.front().rfind("graph:node:", 0) == 0,
              "consulted graph items are recorded with the graph:node prefix");
        std::printf("\ngraph self-model items:");
        for (const std::string& gid : m.graph_node_ids) std::printf(" %s", gid.c_str());
        std::printf("\ngraph self-model must-preserve:");
        for (const std::string& s : m.must_preserve) std::printf(" [%s]", s.c_str());
        std::printf("\n");
        const GraphSelfModel m2 = derive_graph_self_model(g, "src/x.cpp", "target");
        check(m.graph_node_ids == m2.graph_node_ids &&
                  m.must_preserve == m2.must_preserve,
              "graph self-model is deterministic");

        const GraphSelfModel none = derive_graph_self_model(g, "nope.cpp", "nope");
        check(none.nodata.rfind("NODATA:graph-self-model:target-not-found", 0) == 0,
              "an unresolved target is a typed NODATA, never a silent empty");
        check(none.graph_node_ids.empty(), "NODATA carries no invented graph items");
    }

    /* 29. Phase handoff: every consumed field is derived from a recorded
     * producer, and a lost or unrecorded field is reported. */
    {
        std::vector<PhaseArtifact> produced = {
            {"P0", "oracle.tier", "Resolvable", "rank_goal_targets"},
            {"P4", "candidate.outcome", "accepted", "verify"}};
        std::vector<PhaseArtifact> consumed = {
            {"P0", "oracle.tier", "Resolvable", "P4 prompt"},
            {"P4", "candidate.outcome", "accepted", "P5 gate"}};
        const PhaseHandoffReceipt ok = audit_phase_handoff(produced, consumed);
        check(ok.complete, "a fully forwarded handoff is complete");
        check(ok.lost.empty() && ok.unrecorded.empty(), "no loss, no unrecorded field");
        for (const PhaseArtifact& c : ok.consumed) {
            bool derived = false;
            for (const PhaseArtifact& p : ok.produced) {
                if (p.phase == c.phase && p.field == c.field && p.value == c.value) {
                    derived = true;
                }
            }
            check(derived, "every receipt field is derived from a recorded phase output");
        }
        const PhaseHandoffReceipt lost =
            audit_phase_handoff(produced, {consumed[0]});
        check(!lost.complete && lost.lost.size() == 1 &&
                  lost.lost[0] == "P4.candidate.outcome",
              "a produced field with no consumer is reported LOST");
        const PhaseHandoffReceipt unrec =
            audit_phase_handoff(produced, {{"P5", "tost.verdict", "ADOPTED", "P6"}});
        check(!unrec.complete && !unrec.unrecorded.empty() &&
                  unrec.unrecorded[0] == "P5.tost.verdict",
              "a consumed field with no producer is reported UNRECORDED");
        const PhaseHandoffReceipt ok2 = audit_phase_handoff(produced, consumed);
        check(ok.sha256 == ok2.sha256, "handoff receipt is deterministic");
    }


    /* 105. Plan-router expansion is the conductor's planning path: a Macro
     * goal fans out into >= 2 grounded child goals, a single-file goal stays a
     * Task, the decision is recorded in the ledger with its sha, determinism
     * holds, and a bounded decomposition is typed on the parent. */
    {
        namespace fs = std::filesystem;
        const fs::path root = scratch("meta_plan_expansion");
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root / "memory", ec);
        fs::create_directories(root / "include" / "cyber", ec);
        fs::create_directories(root / "src" / "control", ec);
        {
            std::ofstream out(root / "memory" / "transcript.md",
                              std::ios::binary | std::ios::trunc);
            out << "control plane ledger replay\nmemory arena\nverification oracle\n";
        }
        {
            std::ofstream out(root / "include" / "cyber" / "probe.hpp",
                              std::ios::binary | std::ios::trunc);
            out << "#pragma once\nnamespace probe { int value(); }\n";
        }
        {
            std::ofstream out(root / "src" / "control" / "meta_orchestrator.cpp",
                              std::ios::binary | std::ios::trunc);
            out << "namespace probe { int value() { return 1; } }\n";
        }
        const auto sources = [&root]() {
            ContextSourceConfig cfg;
            cfg.project_memory_dir = (root / "memory").string();
            return cfg;
        };
        /* Hermetic routing roots: the fixture, never the live repo, so a
         * concurrently-edited source tree cannot change the digest. */
        const auto planning_limits = [&root]() {
            GoalPlanningLimits l;
            l.repo_root = root.string();
            l.source_roots = {(root / "include" / "cyber").string(),
                              (root / "src").string()};
            return l;
        };

        /* Macro: a planned (not yet existing) subsystem directory. */
        {
            WorldState s;
            Goal g = goal("g-macro");
            g.statement = "build a new subsystem from scratch";
            g.target_file = "src/zz_plan_expansion_probe";
            s.goals = {g};
            MetaOrchestrator o;
            o.set_context_sources(sources());
            o.set_goal_planning_limits(planning_limits());
            const std::vector<GoalPlanStep> steps = o.expand_goal_plans(s);
            check(steps.size() == 1, "one plan decision for one goal");
            check(!steps.empty() && steps[0].level == "Macro",
                  "a new subsystem routes to Macro");
            check(!steps.empty() && steps[0].child_goals_created >= 2,
                  "a Macro goal produces >= 2 child goals");
            check(s.goals.size() >= 3, "child goals are materialized in the world");

            bool every_child_grounded = true;
            for (const Goal& cg : s.goals) {
                if (cg.id == "g-macro") continue;
                bool acc = false;
                bool proof = false;
                bool integ = false;
                for (const std::string& c : cg.success_criteria) {
                    if (c.rfind("proof:", 0) == 0) proof = true;
                    else if (c.rfind("integration:", 0) == 0) integ = true;
                    else acc = true;
                }
                if (!acc || !proof || !integ) every_child_grounded = false;
            }
            check(every_child_grounded,
                  "every child goal carries acceptance, proof and integration");

            bool ledger_has = false;
            for (const std::string& line : o.ledger()) {
                if (line.find("\"plan_decision\"") != std::string::npos &&
                    line.find("\"goal_id\":\"g-macro\"") != std::string::npos &&
                    line.find("\"level\":\"Macro\"") != std::string::npos &&
                    line.find("\"sha\":\"") != std::string::npos) {
                    ledger_has = true;
                }
            }
            check(ledger_has, "the plan decision is recorded in the ledger with its sha");

            /* Deep engineering design: every routed goal receives a long-form,
             * evidence-bound design plan persisted under .cyber/design_plans
             * and linked in the Conductor ledger. */
            check(!steps.empty() && !steps[0].design_plan_sha256.empty(),
                  "routing synthesizes a deep engineering design plan");
            check(!steps.empty() && steps[0].design_sections >= 10 &&
                      steps[0].design_requirements >= 10 &&
                      steps[0].design_cutwires >= 6 &&
                      steps[0].design_kill_gates >= 3,
                  "design plan carries sections, requirements, cut-wires and kill gates");
            bool design_ledger_has = false;
            for (const std::string& line : o.ledger()) {
                if (line.find("\"plan_decision\"") != std::string::npos &&
                    line.find("\"goal_id\":\"g-macro\"") != std::string::npos &&
                    line.find("\"design_plan\":{") != std::string::npos &&
                    line.find("\"sha\":\"") != std::string::npos) {
                    design_ledger_has = true;
                }
            }
            check(design_ledger_has,
                  "the design plan path and digest ride the plan_decision ledger entry");
            if (!steps.empty() && !steps[0].design_plan_path.empty()) {
                std::ifstream design_in(steps[0].design_plan_path, std::ios::binary);
                const std::string design_md((std::istreambuf_iterator<char>(design_in)),
                                            std::istreambuf_iterator<char>());
                check(fs::exists(steps[0].design_plan_path) &&
                          design_md.find("DESIGN-ONLY") != std::string::npos &&
                          design_md.find("## ") != std::string::npos &&
                          design_md.find("REQ-") != std::string::npos &&
                          design_md.find("CW_") != std::string::npos &&
                          design_md.find("KG_") != std::string::npos &&
                          design_md.find("NODATA:target-file-absent") != std::string::npos,
                      "the persisted design plan is long-form, grounded and typed on absence");
            }

            std::printf("\nmacro plan tree (level=%s children=%zu):\n",
                        steps[0].level.c_str(), steps[0].children);
            for (const Goal& cg : s.goals) {
                if (cg.id == "g-macro") continue;
                std::printf("  - %s :: %s\n", cg.id.c_str(), cg.statement.c_str());
            }
            std::printf("plan ledger: %s\n", o.ledger().back().c_str());

            /* Determinism: a twin orchestrator over equal input produces the
             * same ledger decision (ids and digest included). */
            WorldState s2;
            Goal g2 = goal("g-macro");
            g2.statement = g.statement;
            g2.target_file = g.target_file;
            s2.goals = {g2};
            MetaOrchestrator o2;
            o2.set_context_sources(sources());
            o2.set_goal_planning_limits(planning_limits());
            (void)o2.expand_goal_plans(s2);
            check(o.ledger().size() == o2.ledger().size() &&
                      o.ledger().back() == o2.ledger().back(),
                  "plan routing is deterministic");

            const std::size_t goals_before = s.goals.size();
            (void)o.expand_goal_plans(s);
            check(s.goals.size() == goals_before,
                  "re-routing does not duplicate child goals");
            check(s.goals[0].expansions == 2,
                  "each routing consumes the bounded expansion budget");
        }

        /* Per-cycle deep design synthesis is independent of Replan: every
         * active goal gets a cached, evidence-bound design plan and ledger
         * entry; changing the goal invalidates the cache. */
        {
            WorldState ds;
            Goal dg = goal("g-design-direct");
            dg.statement = "upgrade the design planning path";
            dg.target_file = "src/control/meta_orchestrator.cpp";
            ds.goals = {dg};
            MetaOrchestrator do_;
            do_.set_context_sources(sources());
            do_.set_goal_planning_limits(planning_limits());
            const std::size_t w1 = do_.synthesize_goal_design_plans(ds);
            check(w1 == 1, "per-cycle design synthesis writes one plan for an active goal");
            const std::size_t w2 = do_.synthesize_goal_design_plans(ds);
            check(w2 == 0, "unchanged goal design synthesis is cached across cycles");
            bool design_entry = false;
            for (const std::string& line : do_.ledger()) {
                if (line.find("\"design_plan\"") != std::string::npos &&
                    line.find("\"goal_id\":\"g-design-direct\"") != std::string::npos &&
                    line.find("\"sha\":\"") != std::string::npos) {
                    design_entry = true;
                }
            }
            check(design_entry,
                  "per-cycle design synthesis records a standalone design_plan ledger entry");
            ds.goals[0].statement += " with changed scope";
            const std::size_t w3 = do_.synthesize_goal_design_plans(ds);
            check(w3 == 1, "a changed goal re-synthesizes its design plan");
        }

        /* Task: a single existing file stays a Task with no children. */
        {
            WorldState s;
            Goal g = goal("g-task");
            g.statement = "fix a typo in one file";
            g.target_file = "src/control/meta_orchestrator.cpp";
            s.goals = {g};
            MetaOrchestrator o;
            o.set_context_sources(sources());
            o.set_goal_planning_limits(planning_limits());
            const std::vector<GoalPlanStep> steps = o.expand_goal_plans(s);
            check(steps.size() == 1 && steps[0].level == "Task",
                  "a single-file goal stays a Task");
            check(steps[0].children == 0 && s.goals.size() == 1,
                  "a Task has no child goals");
        }

        /* Bounded decomposition: a tight unit cap is typed, never silent. */
        {
            WorldState s;
            Goal g = goal("g-bounded");
            g.statement = "build a new subsystem from scratch";
            g.target_file = "src/zz_plan_expansion_probe";
            s.goals = {g};
            MetaOrchestrator o;
            o.set_context_sources(sources());
            GoalPlanningLimits limits = planning_limits();
            limits.decompose_threshold = 1;
            limits.decomposition_max_units = 2;
            o.set_goal_planning_limits(limits);
            const std::vector<GoalPlanStep> steps = o.expand_goal_plans(s);
            bool typed = false;
            if (!steps.empty()) {
                for (const std::string& n : steps[0].nodata) {
                    if (n.rfind("NODATA:max-units", 0) == 0 ||
                        n.rfind("NODATA:max-depth:", 0) == 0) {
                        typed = true;
                    }
                }
                check(steps[0].decomposed, "the oversized goal was decomposed");
            }
            check(typed, "a bounded decomposition is typed NODATA, never silent");
            check(s.goals[0].plan_nodata.find("NODATA:") != std::string::npos,
                  "the typed absence is recorded on the parent goal");
        }

        /* The production call path: run_once's Replan branch routes the goal
         * through the planner and records the decision in its ledger. */
        {
            WorldState rs;
            Goal rg = goal("g-run");
            rg.statement = "build a new subsystem from scratch";
            rg.target_file = "src/zz_plan_expansion_probe";
            rs.goals = {rg};
            rs.queue = {item("w-run", "g-run", WorkState::Abandoned)};
            auto mag = mag_fixture();
            MetaOrchestrator ro;
            ro.set_context_sources(sources());
            ro.set_goal_planning_limits(planning_limits());
            const auto d = ro.run_once(
                rs, [](const WorkItem&) { return MetaCycleOutcome{}; }, {}, &mag, 800);
            check(d.action == MetaAction::Replan, "run_once replans an unactionable goal");
            check(rs.goals.size() >= 3, "run_once materializes the plan's child goals");
            check(d.reason.find("plan_goals=") != std::string::npos,
                  "the decision reports the plan routing");
            bool ledger_plan = false;
            for (const std::string& line : ro.ledger()) {
                if (line.find("\"plan_decision\"") != std::string::npos) ledger_plan = true;
            }
            check(ledger_plan, "run_once records the plan decision in the ledger");
        }

        fs::remove_all(root, ec);
    }

    /* ====================================================================
     * Exploration allocator: bounded UCB1 bandit over dispatch arms
     * ================================================================== */

    /* Negative control: exploration == 0 is the cut-wire. It returns exactly
     * the legacy greedy pick: highest selection_score, id tie-break. A sealed
     * item on the same file lifts w-1 above the lexicographically smaller
     * w-0, so a score-blind selector would pick the wrong one. */
    {
        WorldState s;
        Goal ga = goal("g-a"); ga.target_file = "src/control/alpha.cpp";
        Goal gb = goal("g-b"); gb.target_file = "src/control/beta.cpp";
        s.goals = {ga, gb};
        WorkItem w_low = item("w-0", "g-b"); w_low.target_file = "src/control/beta.cpp";
        WorkItem w_high = item("w-1", "g-a"); w_high.target_file = "src/control/alpha.cpp";
        WorkItem sealed = item("w-sealed", "g-a", WorkState::Sealed);
        sealed.target_file = "src/control/alpha.cpp";
        sealed.target_symbol = "other"; /* same file, different symbol */
        s.queue = {w_low, w_high, sealed};

        MetaOrchestrator greedy;
        const MetaDecision d0 = greedy.step(s);
        check(d0.work_id == "w-1", "exploration=0 keeps the greedy score pick, not the id pick");
        check(d0.bandit.has_value() && !d0.bandit->explored,
              "exploration=0 records an unexplored rationale");
        check(d0.bandit.has_value() && d0.bandit->exploration_bonus == 0.0,
              "exploration=0 adds no exploration bonus");
        check(d0.bandit.has_value() && d0.bandit->base_score == 4,
              "the sealed same-file signal is the recorded base score");

        /* With no history every score ties, so the legacy pick is the
         * lexicographically first id. */
        WorldState t;
        t.goals = {goal("g-a"), goal("g-b")};
        t.queue = {item("w-b", "g-b"), item("w-a", "g-a")};
        MetaOrchestrator tie;
        check(tie.step(t).work_id == "w-a", "equal scores keep the id tie-break");
    }

    /* Exploration tries the less-tried admissible arm; every applied outcome
     * is one recorded pull. */
    {
        WorldState s;
        Goal ga = goal("g-a"); ga.target_file = "src/control/alpha.cpp";
        Goal gb = goal("g-b"); gb.target_file = "src/kg/beta.cpp";
        s.goals = {ga, gb};
        WorkItem wa = item("w-a", "g-a"); wa.target_file = ga.target_file;
        WorkItem wb = item("w-b", "g-b"); wb.target_file = gb.target_file;
        s.queue = {wa, wb};

        MetaOrchestrator o;
        BanditConfig cfg;
        cfg.exploration = 8.0;
        cfg.seed = 42;
        o.set_bandit_config(cfg);

        std::set<std::string> picked;
        std::vector<std::string> seq;
        for (int i = 0; i < 4; ++i) {
            const MetaDecision d = o.step(s);
            check(!d.work_id.empty(), "an admissible arm is always selected");
            seq.push_back(d.work_id);
            picked.insert(d.work_id);
            MetaCycleOutcome fail;
            fail.reason = "NODATA:probe";
            MetaOrchestrator::apply_outcome(s, d.work_id, fail);
        }
        check(picked.size() == 2, "exploration eventually tries both arms");
        check(seq.size() == 4 && seq[0] != seq[1],
              "after one pull the less-tried arm wins the next selection");
        check(s.bandit.total_pulls == 4, "each applied outcome is one pull");
    }

    /* Exploration never widens the admissible set: a parked goal, a toolless
     * goal and a goal with an open prerequisite are refused no matter how
     * large the exploration coefficient is. */
    {
        WorldState s;
        Goal open = goal("g-open"); open.target_file = "src/control/open.cpp";
        Goal parked = goal("g-parked"); parked.target_file = "src/kg/parked.cpp";
        parked.parked = true;
        Goal no_tool = goal("g-notool"); no_tool.target_file = "src/net/nt.cpp";
        no_tool.compile_cmd.clear(); no_tool.test_cmd.clear(); no_tool.bench_cmd.clear();
        Goal blocked = goal("g-blocked"); blocked.target_file = "src/storage/b.cpp";
        blocked.prerequisite_goal_id = "goal:prereq:x";
        blocked.prerequisite_done = false;
        s.goals = {open, parked, no_tool, blocked};
        s.queue = {item("w-parked", "g-parked"), item("w-notool", "g-notool"),
                   item("w-blocked", "g-blocked"), item("w-open", "g-open")};

        MetaOrchestrator o;
        BanditConfig cfg;
        cfg.exploration = 1000.0;
        cfg.seed = 3;
        o.set_bandit_config(cfg);
        bool only_open = true;
        for (int i = 0; i < 8; ++i) {
            const MetaDecision d = o.step(s);
            if (d.work_id != "w-open") only_open = false;
            MetaCycleOutcome fail;
            fail.reason = "NODATA:gate";
            MetaOrchestrator::apply_outcome(s, d.work_id, fail);
        }
        check(only_open, "exploration never bypasses parked/tooling/prerequisite gates");
    }

    /* Dependency gate: a WorkItem whose depends_on ids are not all sealed is
     * never dispatched, however large the exploration coefficient. */
    {
        WorldState s;
        s.goals = {goal("g-dep")};
        WorkItem base = item("w-base", "g-dep");
        WorkItem consumer = item("w-a-consumer", "g-dep");
        consumer.depends_on = {"w-base"};
        s.queue = {consumer, base};

        MetaOrchestrator o;
        BanditConfig cfg;
        cfg.exploration = 1000.0;
        cfg.seed = 5;
        o.set_bandit_config(cfg);

        bool consumer_picked = false;
        bool base_picked = false;
        for (int i = 0; i < 6; ++i) {
            const MetaDecision d = o.step(s);
            if (d.work_id == "w-a-consumer") consumer_picked = true;
            if (d.work_id == "w-base") base_picked = true;
        }
        check(base_picked, "the dependency gate leaves the base item selectable");
        check(!consumer_picked,
              "a dependency-blocked item is never selected, even with exploration high");

        /* Negative control: the same fixture with the edge absent is the
         * pre-gate world, where the consumer wins on the id tie-break. */
        WorldState pre = s;
        pre.queue[0].depends_on.clear();
        MetaOrchestrator po; /* exploration == 0: the legacy comparator */
        check(po.step(pre).work_id == "w-a-consumer",
              "negative control: without the gate the blocked item was selected");

        /* Once the dependency seals, the consumer becomes selectable. */
        MetaCycleOutcome seal;
        seal.sealed = true;
        seal.receipt_sha = "r-base";
        seal.reason = "P7_SEALED";
        MetaOrchestrator::apply_outcome(s, "w-base", seal);
        check(o.step(s).work_id == "w-a-consumer",
              "the consumer is selectable once its dependency completes");
    }

    /* A dependency on an item that exists but is not sealed (Running, or a
     * terminal failure) is still open: only terminal success satisfies it. */
    {
        WorldState s;
        s.goals = {goal("g-open")};
        WorkItem running = item("w-running", "g-open", WorkState::Running);
        WorkItem waiter = item("w-waiter", "g-open");
        waiter.depends_on = {"w-running"};
        s.queue = {running, waiter};
        MetaOrchestrator o;
        const MetaDecision d = o.step(s);
        check(d.action == MetaAction::NoData, "a running dependency blocks dispatch");
        check(d.reason.find("NODATA:depends-on-open:w-running") != std::string::npos,
              "the open dependency is named in the refusal");

        WorldState f = s;
        f.queue[0].state = WorkState::Abandoned;
        const MetaDecision df = o.step(f);
        check(df.action == MetaAction::NoData,
              "an abandoned dependency is not terminal success");
        check(df.reason.find("NODATA:depends-on-open:w-running") != std::string::npos,
              "a terminal failure is reported as open, not satisfied");
    }

    /* A depends_on cycle is a typed refusal, never a hang. */
    {
        WorldState s;
        s.goals = {goal("g-cycle")};
        WorkItem a = item("w-a", "g-cycle");
        WorkItem b = item("w-b", "g-cycle");
        a.depends_on = {"w-b"};
        b.depends_on = {"w-a"};
        s.queue = {a, b};
        MetaOrchestrator o;
        const MetaDecision d = o.step(s);
        check(d.action == MetaAction::NoData, "a dependency cycle is a NoData refusal");
        check(d.reason.find("NODATA:depends-on-cycle:") != std::string::npos,
              "the cycle refusal is typed");
        check(d.work_id.empty(), "no arbitrary item is picked out of a cycle");
    }

    /* An unknown dependency id is excluded and reported, never assumed done. */
    {
        WorldState s;
        s.goals = {goal("g-unknown")};
        WorkItem w = item("w-unknown", "g-unknown");
        w.depends_on = {"w-absent"};
        s.queue = {w};
        MetaOrchestrator o;
        const MetaDecision d = o.step(s);
        check(d.action == MetaAction::NoData, "an unknown dependency is a NoData refusal");
        check(d.reason.find("NODATA:depends-on-unknown:w-absent") != std::string::npos,
              "the unknown dependency is named in the refusal");

        /* It only removes the blocked item: an independent item still runs. */
        WorkItem free_item = item("w-free", "g-unknown");
        s.queue.push_back(free_item);
        check(o.step(s).work_id == "w-free",
              "an unknown dependency does not block unrelated work");
    }

    /* Deterministic replay: same fixture, same outcomes, same seed -> the same
     * selection sequence. */
    {
        const auto sequence = [](uint64_t seed) {
            WorldState s;
            for (int i = 0; i < 3; ++i) {
                Goal g = goal("g" + std::to_string(i));
                g.target_file = "src/m" + std::to_string(i) + "/f.cpp";
                s.goals.push_back(g);
                WorkItem w = item("w" + std::to_string(i), g.id);
                w.target_file = g.target_file;
                s.queue.push_back(w);
            }
            MetaOrchestrator o;
            BanditConfig cfg;
            cfg.exploration = 1.5;
            cfg.seed = seed;
            o.set_bandit_config(cfg);
            std::vector<std::string> seq;
            for (int i = 0; i < 9; ++i) {
                const MetaDecision d = o.step(s);
                seq.push_back(d.work_id);
                MetaCycleOutcome out;
                out.reason = (i % 3 == 0) ? "NODATA:x" : "NODATA:y";
                MetaOrchestrator::apply_outcome(s, d.work_id, out);
            }
            return seq;
        };
        check(sequence(7) == sequence(7), "same seed replays the same selection sequence");
    }

    /* Reward updates change future choices: with equal pulls, the arm whose
     * outcomes earned reward wins. */
    {
        const auto choice_with = [](bool reward_control) {
            WorldState s;
            Goal ga = goal("g-a"); ga.target_file = "src/control/main.cpp";
            Goal gb = goal("g-b"); gb.target_file = "src/kg/main.cpp";
            s.goals = {ga, gb};
            WorkItem sa = item("w-sa", "g-a"); sa.target_file = "src/control/sacrifice.cpp";
            WorkItem sb = item("w-sb", "g-b"); sb.target_file = "src/kg/sacrifice.cpp";
            WorkItem ma = item("w-ma", "g-a"); ma.target_file = "src/control/main.cpp";
            WorkItem mb = item("w-mb", "g-b"); mb.target_file = "src/kg/main.cpp";
            s.queue = {sa, sb, ma, mb};
            MetaCycleOutcome seal;
            seal.sealed = true;
            seal.receipt_sha = "r-seal";
            seal.reason = "P7_SEALED";
            MetaCycleOutcome fail;
            fail.reason = "NODATA:no-evidence";
            MetaOrchestrator::apply_outcome(s, "w-sa", reward_control ? seal : fail);
            MetaOrchestrator::apply_outcome(s, "w-sb", reward_control ? fail : seal);
            MetaOrchestrator o;
            BanditConfig cfg;
            cfg.exploration = 1.0;
            cfg.seed = 11;
            o.set_bandit_config(cfg);
            return o.step(s).work_id;
        };
        check(choice_with(true) == "w-ma", "the rewarded arm is preferred");
        check(choice_with(false) == "w-mb", "flipping the rewards flips the choice");
    }

    /* Bounded memory: past the arm cap the ledger is evicted deterministically
     * but the pull total keeps counting. */
    {
        WorldState s;
        for (int i = 0; i < 200; ++i) {
            const std::string id = std::to_string(i);
            Goal g = goal("g" + id);
            g.target_file = "src/mod" + id + "/f.cpp";
            s.goals.push_back(g);
            WorkItem w = item("w" + id, g.id);
            w.target_file = g.target_file;
            s.queue.push_back(w);
        }
        for (const WorkItem& w : s.queue) {
            MetaCycleOutcome fail;
            fail.reason = "NODATA:pressure";
            MetaOrchestrator::apply_outcome(s, w.id, fail);
        }
        check(s.bandit.arms.size() <= kBanditArmCap, "the arm ledger stays bounded");
        check(s.bandit.total_pulls == 200, "every pull is counted even when evicted");
    }

    /* Durable round-trip: arm statistics survive GoalStore::save/load. */
    {
        const std::string path = scratch("meta_bandit_store.db").string();
        std::remove(path.c_str());
        GoalStore store(path);
        std::string err;
        check(store.open(&err), "bandit store opens");
        WorldState s;
        s.goals = {goal("g1")};
        s.bandit.arms["module:src/control"] = BanditArm{3, 2.5};
        s.bandit.arms["module:src/kg"] = BanditArm{1, 0.0};
        s.bandit.total_pulls = 4;
        check(store.save(s, &err), "bandit arms save");
        WorldState t;
        check(store.load(t, &err), "bandit arms load");
        check(t.bandit.total_pulls == 4, "total pulls round-trip");
        const auto it = t.bandit.arms.find("module:src/control");
        check(it != t.bandit.arms.end() && it->second.pulls == 3 &&
                  it->second.reward_sum == 2.5,
              "arm statistics round-trip");
        (void)store.close();
        std::remove(path.c_str());
    }

    /* The rationale is auditable from the ledger record alone. */
    {
        MetaOrchestrator o;
        MetaDecision d;
        d.action = MetaAction::Dispatch;
        d.work_id = "w1";
        d.reason = "pending-priority-head";
        BanditChoice b;
        b.arm = "module:src/control";
        b.pulls = 2;
        b.reward_mean = 0.5;
        b.exploration_bonus = 0.75;
        b.ucb = 1.25;
        b.base_score = 4;
        b.exploration = 1.5;
        b.seed = 42;
        b.total_pulls = 6;
        b.admissible = 3;
        b.explored = true;
        d.bandit = b;
        o.record(d, "");
        const std::string& line = o.ledger().back();
        check(line.find("\"bandit\":{") != std::string::npos, "the rationale is recorded");
        check(line.find("\"arm\":\"module:src/control\"") != std::string::npos,
              "the arm is recorded");
        check(line.find("\"pulls\":2") != std::string::npos, "the pulls are recorded");
        check(line.find("\"explored\":true") != std::string::npos,
              "the exploration flag is recorded");
        check(line.find("\"seed\":42") != std::string::npos, "the seed is recorded");
    }

    /* ====================================================================
     * Exploration allocator: bounded UCB1 bandit over goal-revision arms
     * ================================================================== */

    /* Fixture: two stalled goals, one MAG requirement each, no actionable
     * head (every item is terminal), so the revision allocator is the only
     * selector that runs. Each MAG node sits on its goal's master plane so the
     * derived revision is unambiguous. */
    const auto revision_fixture = [](WorldState& s, cyber::arch::MacroArchGraph& mag) {
        using namespace cyber::arch;
        Goal ga = goal("g-a");
        ga.master_plane = "L1";
        ga.parked = true;
        ga.expansions = 3;
        ga.expansion_cap = 3;
        Goal gb = goal("g-b");
        gb.master_plane = "L2";
        gb.parked = true;
        gb.expansions = 3;
        gb.expansion_cap = 3;
        s.goals = {ga, gb};
        WorkItem wa = item("w-a", "g-a", WorkState::Escalated);
        wa.attempts = 3;
        wa.last_reason = "NODATA:unsealed";
        wa.target_file = "src/a/old.cpp";
        wa.target_symbol = "old_a";
        WorkItem wb = item("w-b", "g-b", WorkState::Escalated);
        wb.attempts = 3;
        wb.last_reason = "NODATA:unsealed";
        wb.target_file = "src/b/old.cpp";
        wb.target_symbol = "old_b";
        s.queue = {wa, wb};
        add_mag_node(mag, "req:a", NodeKind::Requirement, EvidenceState::Reachable,
                     "src/a/new.cpp", "new_a", "L1");
        add_mag_node(mag, "req:b", NodeKind::Requirement, EvidenceState::Reachable,
                     "src/b/new.cpp", "new_b", "L2");
    };

    /* Negative control: exploration == 0 is the cut-wire for the revision
     * choice too. The ledger is seeded to favour g-b under pure exploitation;
     * the pick must still be the legacy first candidate, g-a, with no
     * exploration arithmetic recorded. */
    {
        WorldState s;
        cyber::arch::MacroArchGraph mag;
        revision_fixture(s, mag);
        s.bandit.arms["rev:plane:L2"] = BanditArm{10, 10.0};
        s.bandit.arms["rev:plane:L1"] = BanditArm{1, 0.0};
        s.bandit.total_pulls = 11;

        MetaOrchestrator o;
        BanditConfig cfg; /* exploration == 0 */
        o.set_bandit_config(cfg);
        const MetaDecision d = o.run_once(s, {}, {}, &mag, 800);
        check(d.revision.has_value() && d.revision->goal_id == "g-a",
              "exploration=0 keeps the legacy revision pick");
        check(d.revision_bandit.has_value() && !d.revision_bandit->explored,
              "exploration=0 records an unexplored revision rationale");
        check(d.revision_bandit.has_value() &&
                  d.revision_bandit->exploration_bonus == 0.0,
              "exploration=0 adds no revision exploration bonus");
        check(d.revision_bandit.has_value() &&
                  d.revision_bandit->arm == "rev:plane:L1",
              "the revision arm is the goal's master plane");
    }

    /* Exploration tries the less-tried admissible revision arm: L1 is the
     * greedy favourite (20 rewarded pulls) but L2 was never tried. */
    {
        WorldState s;
        cyber::arch::MacroArchGraph mag;
        revision_fixture(s, mag);
        s.bandit.arms["rev:plane:L1"] = BanditArm{20, 20.0};
        s.bandit.total_pulls = 20;

        MetaOrchestrator o;
        BanditConfig cfg;
        cfg.exploration = 2.0;
        cfg.seed = 5;
        o.set_bandit_config(cfg);
        const MetaDecision d = o.run_once(s, {}, {}, &mag, 800);
        check(d.revision.has_value() && d.revision->goal_id == "g-b",
              "exploration tries the less-tried admissible revision arm");
        check(d.revision_bandit.has_value() && d.revision_bandit->explored,
              "the explored revision is flagged");
        check(d.revision_bandit.has_value() && d.revision_bandit->pulls == 0,
              "the never-tried arm is recorded with zero pulls");
    }

    /* Gates filter BEFORE ranking: retired, prerequisite-blocked and toolless
     * goals are never revised, however large the exploration coefficient. */
    {
        const auto rev_pick = [](std::vector<Goal> goals,
                                 double exploration) -> std::string {
            using namespace cyber::arch;
            WorldState s;
            MacroArchGraph mag;
            s.goals = std::move(goals);
            int i = 0;
            for (const Goal& g : s.goals) {
                const std::string n = std::to_string(i);
                WorkItem w = item("w-" + g.id, g.id, WorkState::Escalated);
                w.attempts = 3;
                w.last_reason = "NODATA:unsealed";
                w.target_file = "src/t" + n + "/old.cpp";
                w.target_symbol = "old" + n;
                s.queue.push_back(w);
                add_mag_node(mag, ("req:t" + n).c_str(), NodeKind::Requirement,
                             EvidenceState::Reachable, ("src/t" + n + "/new.cpp").c_str(),
                             ("new" + n).c_str(),
                             g.master_plane.empty() ? "L4" : g.master_plane.c_str());
                ++i;
            }
            MetaOrchestrator o;
            BanditConfig cfg;
            cfg.exploration = exploration;
            cfg.seed = 3;
            o.set_bandit_config(cfg);
            const MetaDecision d = o.run_once(s, {}, {}, &mag, 800);
            return d.revision.has_value() ? d.revision->goal_id : std::string{};
        };

        Goal retired = goal("g-retired");
        retired.master_plane = "L1";
        retired.state = GoalState::Retired;
        retired.parked = true;
        Goal blocked = goal("g-blocked");
        blocked.master_plane = "L2";
        blocked.parked = true;
        blocked.prerequisite_goal_id = "goal:prereq:x";
        blocked.prerequisite_done = false;
        Goal no_tool = goal("g-notool");
        no_tool.master_plane = "L3";
        no_tool.parked = true;
        no_tool.compile_cmd.clear();
        no_tool.test_cmd.clear();
        no_tool.bench_cmd.clear();
        Goal ok = goal("g-ok");
        ok.master_plane = "L4";
        ok.parked = true;

        check(rev_pick({retired, ok}, 1000.0) == "g-ok",
              "exploration never revises a retired goal");
        check(rev_pick({blocked, ok}, 1000.0) == "g-ok",
              "exploration never revises a goal waiting on a prerequisite");
        check(rev_pick({no_tool, ok}, 1000.0) == "g-ok",
              "exploration never revises a toolless goal");
        check(rev_pick({retired}, 1000.0).empty(),
              "a retired goal is never chosen even with exploration high");
        check(rev_pick({blocked}, 1000.0).empty(),
              "a prerequisite-blocked goal is never chosen even with exploration high");
        check(rev_pick({no_tool}, 1000.0).empty(),
              "a toolless goal is never chosen even with exploration high");
    }

    /* Deterministic replay: same fixture, same seed -> same revision sequence. */
    {
        const auto sequence = [&revision_fixture](uint64_t seed) {
            WorldState s;
            cyber::arch::MacroArchGraph mag;
            revision_fixture(s, mag);
            MetaOrchestrator o;
            BanditConfig cfg;
            cfg.exploration = 1.5;
            cfg.seed = seed;
            o.set_bandit_config(cfg);
            std::vector<std::string> seq;
            for (int i = 0; i < 3; ++i) {
                const MetaDecision d = o.run_once(s, {}, {}, &mag, 800);
                seq.push_back(d.revision.has_value() ? d.revision->goal_id
                                                     : std::string{});
            }
            return seq;
        };
        check(sequence(7) == sequence(7),
              "same seed replays the same revision sequence");
    }

    /* A reward update flips a later revision choice, and the ledger that
     * caused it survives a GoalStore round-trip. */
    {
        WorldState s;
        cyber::arch::MacroArchGraph mag;
        revision_fixture(s, mag);
        /* Both goals unparked and expansion-exhausted: the legacy ordinal and
         * the arm statistics are the only difference between them. */
        for (Goal& g : s.goals) g.parked = false;
        WorkItem rev_item = item("w:rev:g-b:1", "g-b", WorkState::Abandoned);
        rev_item.target_file = "src/b/new.cpp";
        rev_item.target_symbol = "new_b";
        s.queue.push_back(rev_item);
        s.bandit.arms["rev:plane:L1"] = BanditArm{1, 0.2};
        s.bandit.arms["rev:plane:L2"] = BanditArm{1, 0.0};
        s.bandit.total_pulls = 2;

        MetaOrchestrator o;
        BanditConfig cfg;
        cfg.exploration = 1.0;
        cfg.seed = 9;
        o.set_bandit_config(cfg);

        WorldState control = s;
        const MetaDecision d0 = o.run_once(control, {}, {}, &mag, 800);
        check(d0.revision.has_value() && d0.revision->goal_id == "g-a",
              "the higher-earning revision arm wins before the update");

        MetaCycleOutcome seal;
        seal.sealed = true;
        seal.receipt_sha = "r-rev";
        seal.reason = "P7_SEALED";
        MetaOrchestrator::apply_outcome(s, "w:rev:g-b:1", seal);
        const auto arm = s.bandit.arms.find("rev:plane:L2");
        check(arm != s.bandit.arms.end() && arm->second.pulls == 2 &&
                  arm->second.reward_sum == 1.0,
              "a sealed revision is one rewarded pull for its arm");

        WorldState post = s;
        const MetaDecision d1 = o.run_once(post, {}, {}, &mag, 800);
        check(d1.revision.has_value() && d1.revision->goal_id == "g-b",
              "the reward update flips the later revision choice");

        const std::string path = scratch("meta_revision_bandit_store.db").string();
        std::remove(path.c_str());
        GoalStore store(path);
        std::string err;
        check(store.open(&err), "revision bandit store opens");
        check(store.save(s, &err), "revision bandit arms save");
        WorldState t;
        check(store.load(t, &err), "revision bandit arms load");
        const auto loaded = t.bandit.arms.find("rev:plane:L2");
        check(loaded != t.bandit.arms.end() && loaded->second.pulls == 2 &&
                  loaded->second.reward_sum == 1.0,
              "revision arm statistics round-trip");
        check(t.bandit.total_pulls == s.bandit.total_pulls,
              "revision pulls share the one persisted total");
        t.goals = s.goals;
        t.queue = s.queue;
        const MetaDecision d2 = o.run_once(t, {}, {}, &mag, 800);
        check(d2.revision.has_value() && d2.revision->goal_id == "g-b",
              "the persisted ledger replays the same revision choice");
        (void)store.close();
        std::remove(path.c_str());
    }

    /* Homeostatic adaptation through the real run_once path. */
    (void)case_homeostasis_wiring();

    /* BoR adaptive tool shortlisting. */
    (void)case_bor_tool_shortlist();

    /* Opt-in workflow tick dispatch used by cyberd. */
    (void)case_workflow_tick_dispatch();

    /* Campaign-mode conductor exploration, validation and self-generation. */
    (void)case_campaign_conductor();

    /* A failing check must fail the process: g_failures is the only verdict,
     * and "all checks passed" is printed only when it is zero. */
    if (g_failures != 0) {
        std::fprintf(stderr, "test_meta_orchestrator: %d check(s) FAILED\n", g_failures);
        return 1;
    }
    std::printf("test_meta_orchestrator: all checks passed\n");
    return 0;
}
