/*
 * Session-per-node DAG orchestrator tests.
 *
 * Covers: diamond topological ordering, cycle rejection, the bounded
 * parallelism measurement, retry-with-changed-instruction then typed
 * downstream skip, resume after a simulated crash, steering cancellation,
 * receipt determinism, the guarantee that a node only ever sees its
 * dependencies' artifacts, the per-node timeout (typed failure + upstream
 * skip), and the artifact size cap (typed refusal, no blob persisted).
 */

#include "cyber/session_dag.hpp"

#include "cyber/sqlite_dyn.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace cyber::dag;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << "[FAIL] line " << __LINE__ << ": " #cond "\n";       \
            ++g_failed;                                                      \
        } else {                                                             \
            ++g_passed;                                                      \
        }                                                                    \
    } while (0)

void cleanup(const std::string& path) {
    std::remove(path.c_str());
    std::remove((path + "-wal").c_str());
    std::remove((path + "-shm").c_str());
}

/* One per-process root shared by every case in this binary. */
std::string scratch(const std::string& name) {
    static const test_support::ScratchRoot root;
    return (root.path() / name).string();
}

DagNode node(std::string id, std::vector<std::string> deps = {},
             uint32_t max_attempts = 3) {
    DagNode n;
    n.id = std::move(id);
    n.kind = "fake";
    n.prompt = "do " + n.id;
    n.depends_on = std::move(deps);
    n.max_attempts = max_attempts;
    return n;
}

NodeArtifact artifact(const std::string& node_id, const std::string& text) {
    NodeArtifact a;
    a.node_id = node_id;
    a.name = "out-" + node_id;
    a.sha256 = "sha-" + node_id;
    a.text = text;
    return a;
}

NodeResult ok_result(const std::string& node_id, const std::string& text) {
    NodeResult r;
    r.ok = true;
    r.artifacts.push_back(artifact(node_id, text));
    r.instruction_next = "done " + node_id;
    return r;
}

/* Minimal raw SQLite access: lets a test inspect the on-disk checkpoint, inject
 * the kind of corruption a bad sector or a truncated write would leave, and
 * snapshot a live WAL. Mirrors the dynamic loader the library itself uses. */
struct RawDb {
    sqlite3* db = nullptr;

    explicit RawDb(const std::string& path) {
        const auto& api = cyber::sqlite::Api::get();
        if (api.open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX,
                        nullptr) != SQLITE_OK) {
            if (db) {
                api.close_v2(db);
                db = nullptr;
            }
        }
    }
    ~RawDb() {
        if (db) cyber::sqlite::Api::get().close_v2(db);
    }
    RawDb(const RawDb&) = delete;
    RawDb& operator=(const RawDb&) = delete;

    bool ok() const { return db != nullptr; }

    bool exec(const std::string& sql) const {
        return db != nullptr &&
               cyber::sqlite::Api::get().exec(db, sql.c_str(), nullptr, nullptr, nullptr) ==
                   SQLITE_OK;
    }

    int integer(const std::string& sql) const {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* st = nullptr;
        int out = -1;
        if (!db || api.prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
            return out;
        }
        if (api.step(st) == SQLITE_ROW) out = api.column_int(st, 0);
        api.finalize(st);
        return out;
    }

    std::string text(const std::string& sql) const {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* st = nullptr;
        std::string out;
        if (!db || api.prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
            return out;
        }
        if (api.step(st) == SQLITE_ROW) {
            const unsigned char* t = api.column_text(st, 0);
            if (t) {
                out.assign(reinterpret_cast<const char*>(t),
                           static_cast<std::size_t>(api.column_bytes(st, 0)));
            }
        }
        api.finalize(st);
        return out;
    }
};

std::string short_hex(const std::string& s) {
    return s.size() > 12 ? s.substr(0, 12) : s;
}

void print_table(const std::string& title, SessionDag& dag,
                 const std::function<int(const std::string&)>& attempts_of) {
    std::cout << "\n" << title << "\n";
    std::cout << "node        deps            state       attempts  session\n";
    for (const auto& n : dag.nodes()) {
        std::string deps;
        for (std::size_t i = 0; i < n.depends_on.size(); ++i) {
            if (i) deps += ",";
            deps += n.depends_on[i];
        }
        const std::string state = node_state_name(n.state);
        const std::string att = std::to_string(attempts_of(n.id));
        std::cout << n.id;
        for (std::size_t i = n.id.size(); i < 12; ++i) std::cout << ' ';
        std::cout << deps;
        for (std::size_t i = deps.size(); i < 16; ++i) std::cout << ' ';
        std::cout << state;
        for (std::size_t i = state.size(); i < 12; ++i) std::cout << ' ';
        std::cout << att;
        for (std::size_t i = att.size(); i < 10; ++i) std::cout << ' ';
        std::cout << short_hex(n.session_id) << '\n';
    }
}

struct Recorder {
    std::mutex mu;
    std::map<std::string, int> runs;
    std::map<std::string, std::vector<std::string>> seen;
    std::map<std::string, std::vector<std::string>> instructions;
    std::vector<std::string> start_order;

    void start(const DagNode& n, const std::vector<NodeArtifact>& inputs) {
        std::lock_guard lk(mu);
        ++runs[n.id];
        start_order.push_back(n.id);
        instructions[n.id].push_back(n.prompt);
        std::vector<std::string> ids;
        for (const auto& a : inputs) ids.push_back(a.node_id);
        std::sort(ids.begin(), ids.end());
        seen[n.id] = ids;
    }

    int runs_of(const std::string& id) {
        std::lock_guard lk(mu);
        return runs[id];
    }

    std::size_t position(const std::string& id) {
        std::lock_guard lk(mu);
        for (std::size_t i = 0; i < start_order.size(); ++i) {
            if (start_order[i] == id) return i;
        }
        return static_cast<std::size_t>(-1);
    }
};

/* 1 + 8: diamond ordering and artifact isolation. */
void test_diamond() {
    DagSpec spec;
    spec.name = "diamond";
    spec.nodes = {node("a"), node("b", {"a"}), node("c", {"a"}), node("d", {"b", "c"})};
    spec.max_parallel = 2;

    Recorder rec;
    Executor ex = [&rec](const DagNode& n, const std::vector<NodeArtifact>& inputs) {
        rec.start(n, inputs);
        return ok_result(n.id, "value-" + n.id);
    };

    const std::string db = scratch("dag_diamond.db");
    cleanup(db);
    SessionDag dag(spec, ex, db);
    std::string err;
    CHECK(dag.validate(&err));
    CHECK(dag.run(&err));

    CHECK(rec.position("a") < rec.position("b"));
    CHECK(rec.position("a") < rec.position("c"));
    CHECK(rec.position("b") < rec.position("d"));
    CHECK(rec.position("c") < rec.position("d"));

    /* Artifact isolation: each node saw exactly its declared dependencies. */
    CHECK(rec.seen["a"].empty());
    CHECK(rec.seen["b"] == (std::vector<std::string>{"a"}));
    CHECK(rec.seen["c"] == (std::vector<std::string>{"a"}));
    CHECK(rec.seen["d"] == (std::vector<std::string>{"b", "c"}));

    for (const auto& n : dag.nodes()) CHECK(n.state == NodeState::Succeeded);
    print_table("diamond execution", dag, [&rec](const std::string& id) { return rec.runs_of(id); });
}

/* 2: a cycle is rejected by validate before anything runs. */
void test_cycle_rejected() {
    DagSpec spec;
    spec.name = "cyclic";
    spec.nodes = {node("a", {"b"}), node("b", {"a"})};
    spec.max_parallel = 1;

    Executor ex = [](const DagNode& n, const std::vector<NodeArtifact>&) {
        return ok_result(n.id, "");
    };
    SessionDag dag(spec, ex, scratch("dag_cycle.db"));
    std::string err;
    CHECK(!dag.validate(&err));
    CHECK(err == "RED:cycle");
    CHECK(!dag.run(&err));
}

/* 3: the parallel bound is reached and never exceeded.
 *
 * The executor rendezvous replaces a sleep-and-sample: three workers must be
 * inside the executor AT ONCE, which is what max_parallel means. A fixed
 * sleep made this a scheduling lottery (under TSan only two threads overlapped
 * in one run), while a barrier decides it from the product's admission
 * behaviour. The wait is bounded and a miss is a typed failure, never a hang;
 * TSan gets a longer bound because it serializes thread startup, not because
 * the admission bound itself is relaxed. */
void test_parallel_bound() {
    DagSpec spec;
    spec.name = "wide";
    for (const char* id : {"n1", "n2", "n3", "n4", "n5", "n6"}) spec.nodes.push_back(node(id));
    spec.max_parallel = 3;

#if defined(__SANITIZE_THREAD__)
    constexpr bool kTsan = true;
#elif defined(__has_feature)
    constexpr bool kTsan = __has_feature(thread_sanitizer);
#else
    constexpr bool kTsan = false;
#endif
    const auto admission_deadline =
        std::chrono::seconds(kTsan ? 60 : 10);

    std::mutex              mu;
    std::condition_variable cv;
    int                     active = 0;
    int                     peak   = 0;
    bool                    bound_timed_out = false;
    Executor ex = [&](const DagNode& n, const std::vector<NodeArtifact>&) {
        {
            std::unique_lock lk(mu);
            ++active;
            peak = std::max(peak, active);
            cv.notify_all();
            if (!bound_timed_out &&
                !cv.wait_for(lk, admission_deadline, [&] { return active >= 3; })) {
                bound_timed_out = true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        {
            std::lock_guard lk(mu);
            --active;
            cv.notify_all();
        }
        return ok_result(n.id, "");
    };

    const std::string db = scratch("dag_wide.db");
    cleanup(db);
    SessionDag dag(spec, ex, db);
    std::string err;
    CHECK(dag.run(&err));
    CHECK(!bound_timed_out);
    CHECK(peak == 3);
    CHECK(peak <= 3);
    CHECK(dag.max_parallel_observed() == 3);
    std::cout << "parallelism: configured=" << spec.max_parallel
              << " observed=" << dag.max_parallel_observed()
              << " executor_peak=" << peak << '\n';
}

/* 4: retry with a changed instruction, then typed downstream skip. */
void test_retry_then_skip() {
    DagSpec spec;
    spec.name = "retry";
    spec.nodes = {node("a"), node("b", {"a"}, 3), node("c", {"b"}), node("d", {"c"})};
    spec.max_parallel = 1;

    Recorder rec;
    std::mutex ctr_mu;
    std::map<std::string, int> ctr;
    Executor ex = [&](const DagNode& n, const std::vector<NodeArtifact>& inputs) {
        rec.start(n, inputs);
        if (n.id == "b") {
            int attempt = 0;
            {
                std::lock_guard lk(ctr_mu);
                attempt = ++ctr[n.id];
            }
            NodeResult r;
            r.ok = false;
            r.nodata = "boom-" + std::to_string(attempt); /* varying diagnostics */
            return r;
        }
        return ok_result(n.id, "");
    };

    const std::string db = scratch("dag_retry.db");
    cleanup(db);
    SessionDag dag(spec, ex, db);
    std::string err;
    CHECK(dag.run(&err));
    CHECK(rec.runs_of("b") == 3);
    CHECK(rec.instructions["b"].size() == 3);
    CHECK(rec.instructions["b"][0] != rec.instructions["b"][1]);
    CHECK(rec.instructions["b"][1] != rec.instructions["b"][2]);
    CHECK(rec.runs_of("c") == 0);
    CHECK(rec.runs_of("d") == 0);

    bool b_failed = false, c_skipped = false, d_skipped = false;
    for (const auto& n : dag.nodes()) {
        if (n.id == "b") b_failed = n.state == NodeState::Failed;
        if (n.id == "c") c_skipped = n.state == NodeState::Skipped;
        if (n.id == "d") d_skipped = n.state == NodeState::Skipped;
    }
    CHECK(b_failed);
    CHECK(c_skipped);
    CHECK(d_skipped);

    const std::string r = dag.receipt();
    CHECK(r.find("NODATA:upstream-failed:b") != std::string::npos);
    CHECK(r.find("\"state\":\"Skipped\"") != std::string::npos);
    CHECK(r.find("\"state\":\"Failed\"") != std::string::npos);
    print_table("retry execution", dag, [&rec](const std::string& id) { return rec.runs_of(id); });
}

/* 5: resume after a simulated crash re-runs only Pending/Running nodes. */
void test_resume_after_crash() {
    DagSpec spec;
    spec.name = "resume";
    spec.nodes = {node("a"), node("b", {"a"}), node("c", {"b"})};
    spec.max_parallel = 1;

    const std::string db = scratch("dag_resume.db");
    cleanup(db);

    Executor crashing = [](const DagNode& n, const std::vector<NodeArtifact>&) {
        if (n.id == "b") throw std::runtime_error("simulated crash");
        return ok_result(n.id, "");
    };

    {
        SessionDag dag(spec, crashing, db);
        std::string err;
        CHECK(!dag.run(&err));
        CHECK(err.find("executor-exception") != std::string::npos);
        NodeState a = NodeState::Count, b = NodeState::Count, c = NodeState::Count;
        for (const auto& n : dag.nodes()) {
            if (n.id == "a") a = n.state;
            if (n.id == "b") b = n.state;
            if (n.id == "c") c = n.state;
        }
        CHECK(a == NodeState::Succeeded);
        CHECK(b == NodeState::Running); /* persisted before the crash */
        CHECK(c == NodeState::Pending);
    }

    Recorder rec;
    Executor healthy = [&rec](const DagNode& n, const std::vector<NodeArtifact>& inputs) {
        rec.start(n, inputs);
        return ok_result(n.id, "");
    };
    {
        SessionDag dag(spec, healthy, db);
        std::string err;
        CHECK(dag.resume(&err));
        CHECK(rec.runs_of("a") == 0); /* Succeeded node never re-runs */
        CHECK(rec.runs_of("b") == 1);
        CHECK(rec.runs_of("c") == 1);
        for (const auto& n : dag.nodes()) CHECK(n.state == NodeState::Succeeded);
    }
}

/* 6: steering cancels a queued node and cascades a typed skip. */
void test_steering_cancel() {
    DagSpec spec;
    spec.name = "steer";
    spec.nodes = {node("a"), node("b", {"a"}), node("c", {"b"})};
    spec.max_parallel = 1;

    SessionDag* dag_ptr = nullptr;
    Executor ex = [&dag_ptr](const DagNode& n, const std::vector<NodeArtifact>&) {
        if (n.id == "a" && dag_ptr != nullptr) {
            CHECK(dag_ptr->steer("b", "cancel"));
        }
        return ok_result(n.id, "");
    };

    const std::string db = scratch("dag_steer.db");
    cleanup(db);
    SessionDag dag(spec, ex, db);
    dag_ptr = &dag;
    std::string err;
    CHECK(dag.run(&err));

    bool b_cancelled = false, c_skipped = false;
    std::string c_reason;
    for (const auto& n : dag.nodes()) {
        if (n.id == "b") b_cancelled = n.state == NodeState::Cancelled;
        if (n.id == "c") {
            c_skipped = n.state == NodeState::Skipped;
            c_reason = n.sha256; /* sha is always present; reason is in receipt */
        }
    }
    (void)c_reason;
    CHECK(b_cancelled);
    CHECK(c_skipped);
    const std::string r = dag.receipt();
    CHECK(r.find("NODATA:upstream-cancelled:b") != std::string::npos);
}

/* 7: the receipt is deterministic and never drops a node. */
void test_receipt_determinism() {
    DagSpec spec;
    spec.name = "determinism";
    spec.seed = "seed-42";
    spec.nodes = {node("root"), node("x", {"root"}), node("y", {"root"}),
                  node("leaf", {"x", "y"})};
    spec.max_parallel = 2;

    Executor ex = [](const DagNode& n, const std::vector<NodeArtifact>&) {
        return ok_result(n.id, "stable-" + n.id);
    };

    const std::string db1 = scratch("dag_det1.db");
    const std::string db2 = scratch("dag_det2.db");
    cleanup(db1);
    cleanup(db2);
    SessionDag d1(spec, ex, db1);
    SessionDag d2(spec, ex, db2);
    std::string err;
    CHECK(d1.run(&err));
    CHECK(d2.run(&err));
    const std::string r1 = d1.receipt();
    const std::string r2 = d2.receipt();
    CHECK(r1 == r2);
    CHECK(d1.receipt() == r1); /* stable within one instance */

    std::size_t ids = 0;
    for (std::size_t pos = 0; (pos = r1.find("\"id\":", pos)) != std::string::npos; ++pos) ++ids;
    CHECK(ids == spec.nodes.size());
    CHECK(r1.find("\"total\":4") != std::string::npos);
}

/* 9: a node that exceeds its timeout fails with the typed reason, is not
 * retried, and its dependent is skipped as upstream-failed. The executor keeps
 * running in the background (it cannot be preempted); the DAG must not wait
 * for it and must not claim it was killed. */
void test_node_timeout() {
    DagSpec spec;
    spec.name = "timeout";
    DagNode slow = node("slow");
    slow.timeout_ns = 10'000'000; /* 10 ms */
    spec.nodes = {slow, node("after", {"slow"})};
    spec.max_parallel = 1;

    Executor ex = [](const DagNode& n, const std::vector<NodeArtifact>&) {
        if (n.id == "slow") std::this_thread::sleep_for(std::chrono::milliseconds(150));
        return ok_result(n.id, "late-" + n.id);
    };

    const std::string db = scratch("dag_timeout.db");
    cleanup(db);
    SessionDag dag(spec, ex, db);
    std::string err;
    CHECK(dag.run(&err));

    std::map<std::string, NodeState> states;
    for (const auto& n : dag.nodes()) states[n.id] = n.state;
    CHECK(states["slow"] == NodeState::Failed);
    CHECK(states["after"] == NodeState::Skipped);

    const std::string r = dag.receipt();
    CHECK(r.find("NODATA:node-timeout") != std::string::npos);
    CHECK(r.find("NODATA:upstream-failed:slow") != std::string::npos);
    /* A timeout is fatal: exactly one attempt, never a retry storm. */
    CHECK(r.find("\"attempts\":1") != std::string::npos);
    /* The late result was discarded, never admitted as success. */
    CHECK(r.find("late-slow") == std::string::npos);
}

/* 10: an artifact over kMaxArtifactBytes is refused with the typed byte count
 * and never persisted; the boundary (exactly the cap) is still admitted and a
 * normal small artifact is unchanged. */
void test_artifact_cap() {
    DagSpec spec;
    spec.name = "artifact-cap";
    spec.nodes = {node("ok"), node("edge"), node("big")};
    spec.max_parallel = 3;

    Executor ex = [](const DagNode& n, const std::vector<NodeArtifact>&) {
        if (n.id == "big") {
            return ok_result(n.id, std::string(kMaxArtifactBytes + 7, 'x'));
        }
        if (n.id == "edge") {
            return ok_result(n.id, std::string(kMaxArtifactBytes, 'y'));
        }
        return ok_result(n.id, "small");
    };

    const std::string db = scratch("dag_artifact_cap.db");
    cleanup(db);
    SessionDag dag(spec, ex, db);
    std::string err;
    CHECK(dag.run(&err));

    std::map<std::string, NodeState> states;
    for (const auto& n : dag.nodes()) states[n.id] = n.state;
    CHECK(states["ok"] == NodeState::Succeeded);
    CHECK(states["edge"] == NodeState::Succeeded); /* "larger than" is strict */
    CHECK(states["big"] == NodeState::Failed);

    const std::string r = dag.receipt();
    CHECK(r.find("NODATA:artifact-too-large:" + std::to_string(kMaxArtifactBytes + 7)) !=
          std::string::npos);
    CHECK(r.find("\"state\":\"Failed\"") != std::string::npos);
    CHECK(r.find("\"text\":\"small\"") != std::string::npos);
    /* The refused blob is absent from the receipt (and therefore from SQLite). */
    CHECK(r.find(std::string(64, 'x')) == std::string::npos);
}

/* 11: with a bounded ready set the admission order is deterministic (Kahn
 * serial): equal-priority ready nodes are admitted by id, dependencies first. */
void test_deterministic_serial_order() {
    DagSpec spec;
    spec.name = "det-serial";
    spec.nodes = {node("a"), node("b"), node("c"), node("d", {"b", "c"})};
    spec.max_parallel = 1;

    std::vector<std::string> first;
    std::vector<std::string> second;
    for (std::vector<std::string>* order : {&first, &second}) {
        Recorder rec;
        Executor ex = [&rec](const DagNode& n, const std::vector<NodeArtifact>& inputs) {
            rec.start(n, inputs);
            return ok_result(n.id, "");
        };
        const std::string db = scratch("dag_det_serial.db");
        cleanup(db);
        SessionDag dag(spec, ex, db);
        std::string err;
        CHECK(dag.run(&err));
        *order = rec.start_order;
    }
    CHECK(first == second);
    CHECK(first == (std::vector<std::string>{"a", "b", "c", "d"}));
}

/* 12: a WorkflowBarrier refuses a downstream deliverable while a prerequisite
 * node is RUNNING ("BLOCKED:barrier-open"), opens it once the prerequisite is
 * SEALED, and an all-blocked ready set is a typed refusal, never a hang. */
void test_barrier_blocks_running_prerequisite() {
    DagSpec spec;
    spec.name = "barrier-running";
    spec.max_parallel = 2;
    DagNode down = node("down");
    down.barrier_id = "b1";
    spec.nodes = {node("pre"), down};
    spec.barriers = {WorkflowBarrier{"b1", {"pre"}, false, true}};

    SessionDag* dag_ptr = nullptr;
    std::string seen_check;
    std::string seen_state;
    Executor ex = [&](const DagNode& n, const std::vector<NodeArtifact>&) {
        if (n.id == "pre" && dag_ptr != nullptr) {
            /* Called from inside the RUNNING prerequisite. */
            seen_check = dag_ptr->barrier_check("b1");
            seen_state = dag_ptr->barrier_state("b1");
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return ok_result(n.id, "");
    };
    const std::string db = scratch("dag_barrier_running.db");
    cleanup(db);
    SessionDag dag(spec, ex, db);
    dag_ptr = &dag;
    std::string err;
    CHECK(dag.run(&err));
    CHECK(seen_check == "BLOCKED:barrier-open");
    CHECK(seen_state == "blocked");
    CHECK(dag.barrier_check("b1").empty()); /* open after the prerequisite sealed */
    CHECK(dag.barrier_state("b1") == "open");

    /* Mutual barriers: every ready node is barred, so nothing can ever run.
     * The DAG must report the typed reason instead of waiting forever. */
    DagSpec dead;
    dead.name = "barrier-deadlock";
    dead.max_parallel = 2;
    DagNode x = node("x");
    x.barrier_id = "bx";
    DagNode y = node("y");
    y.barrier_id = "by";
    dead.nodes = {x, y};
    dead.barriers = {WorkflowBarrier{"bx", {"y"}, false, true},
                     WorkflowBarrier{"by", {"x"}, false, true}};
    Executor never = [](const DagNode&, const std::vector<NodeArtifact>&) {
        return ok_result("never", "");
    };
    const std::string db2 = scratch("dag_barrier_dead.db");
    cleanup(db2);
    SessionDag d2(dead, never, db2);
    std::string err2;
    CHECK(!d2.run(&err2));
    CHECK(err2 == "BLOCKED:barrier-open");
}

/* 13: priority preemption happens only at a node checkpoint. A higher-priority
 * ready node is admitted first, and a node already RUNNING is never displaced:
 * it runs to completion exactly once while the higher-priority node starts. */
void test_preemption_only_at_checkpoints() {
    /* 13a: admission order follows priority, then id, one at a time. */
    {
        DagSpec spec;
        spec.name = "priority-serial";
        DagNode a = node("a");
        a.workflow_priority = WorkflowPriority::P5_BACKGROUND_SYNC;
        DagNode b = node("b");
        b.workflow_priority = WorkflowPriority::P0_SAFETY_CANARY;
        DagNode c = node("c");
        c.workflow_priority = WorkflowPriority::P3_ACTIVE_EVOLVE;
        spec.nodes = {a, b, c};
        spec.max_parallel = 1;

        std::atomic<int> active{0};
        std::atomic<int> peak{0};
        std::mutex order_mu;
        std::vector<std::string> order;
        Executor ex = [&](const DagNode& n, const std::vector<NodeArtifact>&) {
            const int now = ++active;
            int prev = peak.load();
            while (now > prev && !peak.compare_exchange_weak(prev, now)) {}
            {
                std::lock_guard lk(order_mu);
                order.push_back(n.id);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            --active;
            return ok_result(n.id, "");
        };
        const std::string db = scratch("dag_priority.db");
        cleanup(db);
        SessionDag dag(spec, ex, db);
        std::string err;
        CHECK(dag.run(&err));
        CHECK(peak.load() == 1); /* serial: no two admitted at once */
        CHECK(order == (std::vector<std::string>{"b", "c", "a"}));
        CHECK(dag.preemption_cursor() == "a"); /* last checkpoint admission */
    }

    /* 13b: a running low-priority node is not preempted when a P0 node becomes
     * ready; the P0 node starts at the next checkpoint (a free slot). */
    {
        DagSpec spec;
        spec.name = "priority-running";
        spec.max_parallel = 2;
        DagNode low = node("low");
        low.workflow_priority = WorkflowPriority::P5_BACKGROUND_SYNC;
        DagNode trig = node("trig");
        trig.workflow_priority = WorkflowPriority::P3_ACTIVE_EVOLVE;
        DagNode high = node("high", {"trig"});
        high.workflow_priority = WorkflowPriority::P0_SAFETY_CANARY;
        spec.nodes = {low, trig, high};

        std::atomic<bool> high_started{false};
        std::atomic<bool> low_running_when_high{false};
        std::atomic<bool> low_finished{false};
        std::atomic<int> low_runs{0};
        Executor ex = [&](const DagNode& n, const std::vector<NodeArtifact>&) {
            if (n.id == "low") {
                ++low_runs;
                for (int i = 0; i < 2000 && !high_started.load(); ++i) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
                low_running_when_high = high_started.load();
                low_finished = true;
            } else if (n.id == "high") {
                high_started = true;
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            return ok_result(n.id, "");
        };
        const std::string db = scratch("dag_priority_running.db");
        cleanup(db);
        SessionDag dag(spec, ex, db);
        std::string err;
        CHECK(dag.run(&err));
        CHECK(low_runs.load() == 1);       /* never re-admitted or displaced */
        CHECK(low_finished.load());        /* the running node completed whole */
        CHECK(low_running_when_high.load()); /* high started while low was still running */
        CHECK(high_started.load());
    }
}

/* 14: durable checkpoint (a) and the RUNNING-at-crash policy (b). Every
 * transition is in SQLite; after destroy+reopen the DAG resumes and executes
 * ONLY the remaining nodes (0 repeats), and a node that was RUNNING is re-run
 * exactly once with its partial output discarded. */
void test_durable_checkpoint_resume() {
    DagSpec spec;
    spec.name = "durable-resume";
    spec.nodes = {node("a"), node("b", {"a"}), node("c", {"b"}), node("d", {"c"})};
    spec.max_parallel = 1;

    const std::string db = scratch("dag_durable.db");
    cleanup(db);

    std::map<std::string, int> crash_runs;
    Executor crashing = [&crash_runs](const DagNode& n, const std::vector<NodeArtifact>&) {
        ++crash_runs[n.id];
        if (n.id == "c") throw std::runtime_error("simulated crash");
        return ok_result(n.id, "attempt1-" + n.id);
    };

    std::string epoch_a, sid_a, epoch_c;
    {
        SessionDag dag(spec, crashing, db);
        std::string err;
        CHECK(!dag.run(&err));
        CHECK(err.find("executor-exception") != std::string::npos);
        CHECK(crash_runs["a"] == 1);
        CHECK(crash_runs["b"] == 1);
        CHECK(crash_runs["c"] == 1);
        for (const auto& n : dag.nodes()) {
            if (n.id == "a") {
                CHECK(n.state == NodeState::Succeeded);
                epoch_a = n.context_epoch;
                sid_a = n.session_id;
            }
            if (n.id == "b") CHECK(n.state == NodeState::Succeeded);
            if (n.id == "c") {
                CHECK(n.state == NodeState::Running); /* persisted before the crash */
                epoch_c = n.context_epoch;
            }
            if (n.id == "d") CHECK(n.state == NodeState::Pending);
        }
        CHECK(dag.preemption_cursor() == "c");
    }

    /* The on-disk checkpoint: completed set, running set, cursor and epochs. */
    {
        RawDb raw(db);
        CHECK(raw.ok());
        CHECK(raw.integer("SELECT state FROM dag_nodes WHERE node_id='a'") ==
              static_cast<int>(NodeState::Succeeded));
        CHECK(raw.integer("SELECT state FROM dag_nodes WHERE node_id='b'") ==
              static_cast<int>(NodeState::Succeeded));
        CHECK(raw.integer("SELECT state FROM dag_nodes WHERE node_id='c'") ==
              static_cast<int>(NodeState::Running));
        CHECK(raw.integer("SELECT state FROM dag_nodes WHERE node_id='d'") ==
              static_cast<int>(NodeState::Pending));
        CHECK(raw.integer("SELECT attempts FROM dag_nodes WHERE node_id='c'") == 1);
        CHECK(raw.text("SELECT cursor FROM dag_cursor") == "c");
        CHECK(raw.text("SELECT context_epoch FROM dag_nodes WHERE node_id='a'") == epoch_a);
        CHECK(raw.text("SELECT session_id FROM dag_nodes WHERE node_id='a'") == sid_a);
        CHECK(raw.text("SELECT context_epoch FROM dag_nodes WHERE node_id='c'") == epoch_c);
        CHECK(raw.text("SELECT status FROM dag_meta") == "aborted");
        /* No partial output is ever admitted for a RUNNING row. */
        CHECK(raw.text("SELECT artifacts FROM dag_nodes WHERE node_id='c'").empty());
    }

    Recorder rec;
    std::vector<std::string> order;
    Executor healthy = [&](const DagNode& n, const std::vector<NodeArtifact>& inputs) {
        rec.start(n, inputs);
        order.push_back(n.id);
        return ok_result(n.id, "attempt2-" + n.id);
    };
    {
        SessionDag dag(spec, healthy, db);
        std::string err;
        CHECK(dag.resume(&err));
        CHECK(err.empty());
        /* 0 repeats for completed nodes... */
        CHECK(rec.runs_of("a") == 0);
        CHECK(rec.runs_of("b") == 0);
        /* ...and the RUNNING node is re-run exactly once, not treated as done. */
        CHECK(rec.runs_of("c") == 1);
        CHECK(rec.runs_of("d") == 1);
        CHECK(order == (std::vector<std::string>{"c", "d"}));
        /* Restarted from scratch: the prompt, not a partial continuation. */
        CHECK(rec.instructions["c"].size() == 1);
        CHECK(rec.instructions["c"][0] == "do c");
        for (const auto& n : dag.nodes()) {
            CHECK(n.state == NodeState::Succeeded);
            if (n.id == "a") {
                CHECK(n.context_epoch == epoch_a); /* epoch survives reopen */
                CHECK(n.session_id == sid_a);
            }
        }
    }
    {
        RawDb raw(db);
        /* The interrupted attempt is counted, and only the fresh output kept. */
        CHECK(raw.integer("SELECT attempts FROM dag_nodes WHERE node_id='c'") == 2);
        CHECK(raw.text("SELECT artifacts FROM dag_nodes WHERE node_id='c'")
                  .find("attempt2-c") != std::string::npos);
        CHECK(raw.text("SELECT artifacts FROM dag_nodes WHERE node_id='c'")
                  .find("attempt1-c") == std::string::npos);
        CHECK(raw.text("SELECT status FROM dag_meta") == "complete");
    }
}

/* Builds a checkpoint left by a crash at node c (a,b Succeeded, c Running). */
void make_partial_checkpoint(const DagSpec& spec, const std::string& db) {
    cleanup(db);
    Executor crashing = [](const DagNode& n, const std::vector<NodeArtifact>&) {
        if (n.id == "c") throw std::runtime_error("simulated crash");
        return ok_result(n.id, "");
    };
    SessionDag dag(spec, crashing, db);
    std::string err;
    (void)dag.run(&err);
}

/* 15: (c) a corrupted/truncated checkpoint row is a typed NODATA refusal on
 * resume - never a silent partial resume and never a crash - and the reason is
 * logged for the operator, who may then start fresh. */
void test_corrupt_checkpoint_refused() {
    DagSpec spec;
    spec.name = "corrupt-resume";
    spec.nodes = {node("a"), node("b", {"a"}), node("c", {"b"})};
    spec.max_parallel = 1;
    const std::string db = scratch("dag_corrupt.db");

    struct Case {
        const char* sql;
        const char* expect;
    };
    const Case cases[] = {
        /* truncated length-prefixed encoding */
        {"UPDATE dag_nodes SET artifacts='1:b5:out' WHERE node_id='c'",
         "NODATA:corrupt-artifacts:c"},
        {"UPDATE dag_nodes SET history='9:bad' WHERE node_id='c'",
         "NODATA:corrupt-history:c"},
        /* out-of-range enum / corrupted identity columns */
        {"UPDATE dag_nodes SET state=99 WHERE node_id='c'", "NODATA:corrupt-state:c:99"},
        {"UPDATE dag_nodes SET context_epoch='bogus' WHERE node_id='c'",
         "NODATA:checkpoint-epoch-mismatch:c"},
        {"UPDATE dag_nodes SET session_id='bogus' WHERE node_id='c'",
         "NODATA:checkpoint-session-mismatch:c"},
        {"INSERT INTO dag_nodes (dag_id,node_id,state,attempts,session_id,context_epoch,"
         "sha256,nodata,instruction_next,artifacts,history) "
         "SELECT dag_id,'ghost',0,0,'','','','','','','' FROM dag_meta",
         "NODATA:unknown-node-in-checkpoint:ghost"},
    };

    for (const auto& c : cases) {
        make_partial_checkpoint(spec, db);
        {
            RawDb raw(db);
            CHECK(raw.ok());
            CHECK(raw.exec(c.sql));
        }
        Recorder rec;
        Executor healthy = [&rec](const DagNode& n, const std::vector<NodeArtifact>& inputs) {
            rec.start(n, inputs);
            return ok_result(n.id, "");
        };
        {
            SessionDag dag(spec, healthy, db);
            std::string err;
            CHECK(!dag.resume(&err));
            CHECK(err == std::string(c.expect));
            /* Nothing ran on a refused resume. */
            CHECK(rec.runs_of("a") == 0);
            CHECK(rec.runs_of("b") == 0);
            CHECK(rec.runs_of("c") == 0);
            /* No partially loaded checkpoint leaked into the runtime view. */
            for (const auto& n : dag.nodes()) CHECK(n.state == NodeState::Pending);
            /* Fresh start with the reason logged: the caller still holds err. */
            std::string fresh_err;
            CHECK(dag.run(&fresh_err));
            CHECK(fresh_err.empty());
            CHECK(rec.runs_of("a") == 1);
            CHECK(rec.runs_of("b") == 1);
            CHECK(rec.runs_of("c") == 1);
        }
    }
}

/* 16: (d) deterministic Kahn serial order is preserved across resume, and the
 * barrier rule still refuses a downstream node while a prerequisite is RUNNING
 * after a restart. */
void test_resume_order_and_barrier() {
    /* 16a: the resumed suffix is exactly the fresh run's suffix. */
    {
        DagSpec spec;
        spec.name = "resume-order";
        spec.nodes = {node("a"), node("b"), node("c", {"a"}), node("d", {"b", "c"})};
        spec.max_parallel = 1;
        const std::string db = scratch("dag_resume_order.db");
        const std::string fresh = scratch("dag_resume_order_fresh.db");

        std::vector<std::string> full;
        {
            Recorder rec;
            Executor ex = [&rec](const DagNode& n, const std::vector<NodeArtifact>& inputs) {
                rec.start(n, inputs);
                return ok_result(n.id, "");
            };
            cleanup(fresh);
            SessionDag dag(spec, ex, fresh);
            std::string err;
            CHECK(dag.run(&err));
            full = rec.start_order;
        }
        CHECK(full == (std::vector<std::string>{"a", "b", "c", "d"}));

        cleanup(db);
        Executor crashing = [](const DagNode& n, const std::vector<NodeArtifact>&) {
            if (n.id == "c") throw std::runtime_error("simulated crash");
            return ok_result(n.id, "");
        };
        {
            SessionDag dag(spec, crashing, db);
            std::string err;
            CHECK(!dag.run(&err));
        }

        Recorder rec;
        Executor healthy = [&rec](const DagNode& n, const std::vector<NodeArtifact>& inputs) {
            rec.start(n, inputs);
            return ok_result(n.id, "");
        };
        {
            SessionDag dag(spec, healthy, db);
            std::string err;
            CHECK(dag.resume(&err));
            CHECK(rec.start_order == (std::vector<std::string>{"c", "d"}));
            CHECK(std::vector<std::string>(full.begin() + 2, full.end()) ==
                  rec.start_order);
        }
    }

    /* 16b: after a restart a barred node is still refused while its
     * prerequisite is RUNNING. */
    {
        DagSpec spec;
        spec.name = "barrier-resume";
        spec.max_parallel = 2;
        DagNode down = node("down");
        down.barrier_id = "b1";
        spec.nodes = {node("pre"), down};
        spec.barriers = {WorkflowBarrier{"b1", {"pre"}, false, true}};
        const std::string db = scratch("dag_barrier_resume.db");
        cleanup(db);

        Executor crashing = [](const DagNode& n, const std::vector<NodeArtifact>&) {
            if (n.id == "pre") throw std::runtime_error("simulated crash");
            return ok_result(n.id, "");
        };
        {
            SessionDag dag(spec, crashing, db);
            std::string err;
            CHECK(!dag.run(&err));
        }

        SessionDag* dag_ptr = nullptr;
        std::string check_while_running;
        std::string state_while_running;
        Recorder rec;
        Executor healthy = [&](const DagNode& n, const std::vector<NodeArtifact>& inputs) {
            rec.start(n, inputs);
            if (n.id == "pre" && dag_ptr != nullptr) {
                check_while_running = dag_ptr->barrier_check("b1");
                state_while_running = dag_ptr->barrier_state("b1");
            }
            return ok_result(n.id, "");
        };
        {
            SessionDag dag(spec, healthy, db);
            dag_ptr = &dag;
            std::string err;
            CHECK(dag.resume(&err));
            CHECK(check_while_running == "BLOCKED:barrier-open");
            CHECK(state_while_running == "blocked");
            CHECK(rec.runs_of("pre") == 1);
            CHECK(rec.runs_of("down") == 1);
            CHECK(dag.barrier_state("b1") == "open");
        }
    }
}

/* 17: (e) a torn WAL (garbage appended after the last commit) does not lose
 * committed checkpoint rows: reopening recovers the last valid checkpoint and
 * resume continues from it. */
void test_torn_wal_recovery() {
    DagSpec spec;
    spec.name = "torn-wal";
    spec.nodes = {node("a"), node("b", {"a"}), node("c", {"b"}), node("d", {"c"})};
    spec.max_parallel = 1;

    const std::string db = scratch("dag_wal.db");
    const std::string torn = scratch("dag_wal_torn.db");
    cleanup(db);
    cleanup(torn);

    std::uintmax_t db_bytes = 0;
    std::uintmax_t wal_bytes = 0;

    {
        Executor crashing = [](const DagNode& n, const std::vector<NodeArtifact>&) {
            if (n.id == "c") throw std::runtime_error("simulated crash");
            return ok_result(n.id, "wal1-" + n.id);
        };
        SessionDag dag(spec, crashing, db);
        std::string err;
        CHECK(!dag.run(&err));

        /* Snapshot the live database and its WAL while the connection is open:
         * exactly what a crash would leave on disk. No -shm is copied, so
         * reopening must rebuild the WAL index by scanning frames. */
        CHECK(std::filesystem::exists(db + "-wal"));
        std::error_code ec;
        std::filesystem::copy_file(db, torn,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        CHECK(!ec);
        std::filesystem::copy_file(db + "-wal", torn + "-wal",
                                   std::filesystem::copy_options::overwrite_existing, ec);
        CHECK(!ec);
        db_bytes = std::filesystem::file_size(torn);
        wal_bytes = std::filesystem::file_size(torn + "-wal");
    }

    /* Tear the WAL tail: append garbage after the last commit. */
    const std::size_t garbage_size = 48 * 1024;
    {
        std::ofstream out(torn + "-wal", std::ios::binary | std::ios::app);
        CHECK(out.good());
        const std::string garbage(garbage_size, '\xAB');
        out.write(garbage.data(), static_cast<std::streamsize>(garbage.size()));
        out.flush();
        CHECK(out.good());
    }
    CHECK(std::filesystem::file_size(torn + "-wal") > garbage_size);
    std::cout << "torn-wal: main-db=" << db_bytes << "B wal=" << wal_bytes
              << "B torn-wal=" << std::filesystem::file_size(torn + "-wal") << "B\n";

    Recorder rec;
    Executor healthy = [&rec](const DagNode& n, const std::vector<NodeArtifact>& inputs) {
        rec.start(n, inputs);
        return ok_result(n.id, "wal2-" + n.id);
    };
    SessionDag dag(spec, healthy, torn);
    std::string err;
    CHECK(dag.resume(&err));
    CHECK(err.empty());
    /* The last valid checkpoint survived the torn tail: no repeats. */
    CHECK(rec.runs_of("a") == 0);
    CHECK(rec.runs_of("b") == 0);
    CHECK(rec.runs_of("c") == 1);
    CHECK(rec.runs_of("d") == 1);
    for (const auto& n : dag.nodes()) CHECK(n.state == NodeState::Succeeded);
}

} // namespace

int main() {
    test_diamond();
    test_cycle_rejected();
    test_parallel_bound();
    test_retry_then_skip();
    test_resume_after_crash();
    test_steering_cancel();
    test_receipt_determinism();
    test_node_timeout();
    test_artifact_cap();
    test_deterministic_serial_order();
    test_barrier_blocks_running_prerequisite();
    test_preemption_only_at_checkpoints();
    test_durable_checkpoint_resume();
    test_corrupt_checkpoint_refused();
    test_resume_order_and_barrier();
    test_torn_wal_recovery();

    std::cout << "session_dag: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
