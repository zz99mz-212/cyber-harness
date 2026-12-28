/* Standalone tests for the general DAG workflow engine.
 *
 * Build/run:
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_workflow.cpp \
 *       src/control/workflow.cpp -Lbuild -lcyber_harness -ldl -lpthread \
 *       -Wl,-rpath,$PWD/build -o /tmp/opencode/wf_test && /tmp/opencode/wf_test
 */

#include "cyber/core.hpp"
#include "cyber/workflow.hpp"

#include "scratch_root.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using namespace cyber::wf;

int g_failures = 0;

void check(bool cond, const char* what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

void check(bool cond, const std::string& what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
        ++g_failures;
    }
}

/* One per-process root shared by every case in this binary. */
std::string scratch(const std::string& name) {
    static const test_support::ScratchRoot root;
    return (root.path() / name).string();
}

uint64_t now_ms() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count());
}

struct Peak {
    std::atomic<int> active{0};
    std::atomic<int> peak{0};
    void enter() {
        const int v = active.fetch_add(1) + 1;
        int       p = peak.load();
        while (v > p && !peak.compare_exchange_weak(p, v)) {
        }
    }
    void leave() { active.fetch_sub(1); }
    int  max() const { return peak.load(); }
};

struct Rendezvous {
    std::mutex              mu;
    std::condition_variable cv;
    int                     arrived = 0;
    int                     target  = 2;
    bool wait(std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lk(mu);
        ++arrived;
        cv.notify_all();
        return cv.wait_for(lk, timeout, [&] { return arrived >= target; });
    }
};

const NodeReceipt* find_receipt(const std::vector<NodeReceipt>& rs, const std::string& id) {
    for (const auto& r : rs) {
        if (r.node_id == id) return &r;
    }
    return nullptr;
}

std::string serialize_receipts(const std::vector<NodeReceipt>& rs) {
    std::string s;
    for (const auto& r : rs) {
        s += r.node_id;
        s += "|";
        s += node_kind_name(r.kind);
        s += "|";
        s += std::to_string(r.rc);
        s += "|";
        s += r.verdict;
        s += "|";
        s += r.output_sha256;
        s += "|";
        s += std::to_string(r.attempts);
        s += "|";
        s += r.receipt_sha256;
        s += "|";
        s += std::to_string(r.total_wall_ms);
        s += "|";
        s += std::to_string(r.total_tokens);
        s += ";";
    }
    return s;
}

void dump_receipts(const char* tag, const std::vector<NodeReceipt>& rs) {
    std::printf("[RECEIPTS %s]\n", tag);
    for (const auto& r : rs) {
        std::printf("  %-12s kind=%-14s rc=%-3d attempts=%u verdict=%-40s sha=%.12s\n",
                    r.node_id.c_str(), node_kind_name(r.kind), r.rc, r.attempts,
                    r.verdict.c_str(), r.output_sha256.c_str());
    }
}

RunOptions base_opts() {
    RunOptions o;
    o.operator_key = "test-operator-key";
    return o;
}

void approve_manifest(RunOptions& o, const WorkflowDef& d) {
    o.manifest_approval_token =
        make_manifest_token(o.operator_key, d.definition_hash(), d.manifest_sha256());
}

NodeRunFn fixed_hook(const std::string& output = "ok") {
    return [output](const NodeSpec&) {
        NodeOutcome o;
        o.rc     = 0;
        o.output = output;
        return o;
    };
}

size_t count_lines(const std::string& s) {
    size_t n = 0;
    for (const char c : s) {
        if (c == '\n') ++n;
    }
    return n;
}

SteeringCommand make_cmd(SteeringKind kind, std::string target, uint64_t seq) {
    SteeringCommand c;
    c.kind      = kind;
    c.target_id = std::move(target);
    c.signer    = "conductor";
    c.seq       = seq;
    return c;
}

void sign_cmd(SteeringCommand& c, const std::string& key = "test-operator-key") {
    c.signature = make_steering_signature(key, c);
}

/* --------------------------------------------------------- base tests --- */

void test_dag_order() {
    std::mutex               mu;
    std::vector<std::string> order;
    WorkflowBuilder b("dag-order");
    b.limits(2).noop("a").noop("b", {"a"}).noop("c", {"b"});
    const WorkflowDef d = b.build(nullptr);

    RunOptions o = base_opts();
    o.override_executor = [&](const NodeSpec& n) {
        std::lock_guard<std::mutex> lk(mu);
        order.push_back(n.id);
        return NodeOutcome{};
    };
    WorkflowRunner r(d);
    std::string    err;
    check(r.run(o, &err), "dag run: " + err);
    check(order == std::vector<std::string>({"a", "b", "c"}), "dag executes in dependency order");
    check(r.receipts().size() == 3, "dag receipt count");
}

void test_parallel_independent_nodes() {
    WorkflowBuilder b("parallel");
    b.limits(4);
    for (int i = 0; i < 4; ++i) b.noop("n" + std::to_string(i));
    const WorkflowDef d = b.build(nullptr);

    Peak       peak;
    Rendezvous rv;
    std::atomic<bool> rendezvous_ok{true};

    RunOptions o = base_opts();
    o.override_executor = [&](const NodeSpec&) {
        peak.enter();
        if (!rv.wait(500ms)) rendezvous_ok.store(false);
        std::this_thread::sleep_for(20ms);
        peak.leave();
        return NodeOutcome{};
    };
    WorkflowRunner r(d);
    std::string    err;
    check(r.run(o, &err), "parallel run: " + err);
    check(rendezvous_ok.load(), "two independent nodes ran concurrently (rendezvous met)");
    check(peak.max() >= 2, "measured peak concurrency >= 2");
    std::printf("[MEASURE] parallel peak concurrent nodes = %d\n", peak.max());
}

void test_retry_then_success() {
    WorkflowBuilder b("retry");
    b.limits(1).noop("flaky");
    WorkflowDef d = b.build(nullptr);
    d.nodes[0].retries = 2;

    std::atomic<int> attempts{0};
    RunOptions       o = base_opts();
    o.retry_backoff_ms = 1;
    o.override_executor = [&](const NodeSpec&) {
        NodeOutcome out;
        const int   n = attempts.fetch_add(1) + 1;
        out.rc        = n < 3 ? 1 : 0;
        out.output    = "attempt" + std::to_string(n);
        return out;
    };
    WorkflowRunner r(d);
    std::string    err;
    check(r.run(o, &err), "retry run: " + err);
    const NodeReceipt* rec = find_receipt(r.receipts(), "flaky");
    check(rec != nullptr && rec->verdict == "OK", "retry eventually OK");
    check(rec != nullptr && rec->attempts == 3, "retry attempts == 3");
}

void test_timeout() {
    const std::string prog = scratch("wf_loop.awk");
    { std::ofstream(prog) << "BEGIN { while (1) { } }\n"; }
    WorkflowBuilder b("timeout");
    b.shell("slow", {"/usr/bin/awk", "-f", prog});
    WorkflowDef d = b.build(nullptr);
    d.nodes[0].timeout_ms = 100;

    WorkflowRunner r(d);
    RunOptions     o = base_opts();
    std::string    err;
    const uint64_t t0 = now_ms();
    check(r.run(o, &err), "timeout run completes: " + err);
    const uint64_t elapsed = now_ms() - t0;
    const NodeReceipt* rec = find_receipt(r.receipts(), "slow");
    check(rec != nullptr && rec->verdict == "NODATA:timeout", "timeout receipt typed");
    check(elapsed < 2000, "timeout killed the child promptly");
}

void test_upstream_failure() {
    WorkflowBuilder b("upstream");
    b.limits(2).noop("a").noop("b", {"a"}).noop("c", {"b"});
    const WorkflowDef d = b.build(nullptr);

    std::mutex        mu;
    std::set<std::string> executed;
    RunOptions        o = base_opts();
    o.override_executor = [&](const NodeSpec& n) {
        std::lock_guard<std::mutex> lk(mu);
        executed.insert(n.id);
        NodeOutcome out;
        out.rc = n.id == "a" ? 3 : 0;
        return out;
    };
    WorkflowRunner r(d);
    std::string    err;
    check(r.run(o, &err), "upstream run: " + err);
    const NodeReceipt* rb = find_receipt(r.receipts(), "b");
    const NodeReceipt* rc = find_receipt(r.receipts(), "c");
    check(rb != nullptr && rb->verdict == "NODATA:upstream-failed", "b upstream-failed");
    check(rc != nullptr && rc->verdict == "NODATA:upstream-failed", "c upstream-failed");
    check(executed.count("b") == 0, "b never executed");
}

void test_argv_only_metacharacter() {
    /* The harness is argv-only and never invokes a shell: a token carrying a
     * shell metacharacter is refused rather than handed to exec literally. */
    WorkflowBuilder b("argv");
    b.shell("echo", {"/bin/echo", "a;b$(c)`d`|e&f"});
    const WorkflowDef d = b.build(nullptr);
    WorkflowRunner    r(d);
    const RunOptions  o = base_opts();
    std::string       err;
    check(r.run(o, &err), "argv run: " + err);
    const NodeReceipt* rec = find_receipt(r.receipts(), "echo");
    check(rec != nullptr && rec->verdict.rfind("NODATA:destructive-command-refused:", 0) == 0,
          "metacharacter token refused (no shell is ever implied)");
}

void test_determinism_receipts() {
    WorkflowBuilder b("determinism");
    b.limits(2).noop("a").noop("b", {"a"});
    const WorkflowDef d = b.build(nullptr);

    const auto run_once = [&]() {
        RunOptions o = base_opts();
        o.override_executor = fixed_hook("fixed-output");
        WorkflowRunner r(d);
        std::string    err;
        check(r.run(o, &err), "determinism run: " + err);
        return r.replay();
    };
    const auto r1 = run_once();
    const auto r2 = run_once();
    check(serialize_receipts(r1) == serialize_receipts(r2),
          "replay receipts byte-identical across runs");
    dump_receipts("determinism", r1);
}

/* -------------------------------------------------- resume / partial ---- */

void test_resume_after_interruption() {
    const std::string ck = scratch("wf_resume.jsonl");
    std::remove(ck.c_str());

    WorkflowBuilder b("resume");
    b.limits(1).noop("a").noop("b", {"a"}).noop("c", {"b"});
    const WorkflowDef d = b.build(nullptr);

    std::atomic<int> a_count{0};
    std::atomic<int> b_count{0};
    std::atomic<int> c_count{0};
    CancelToken      cancel;

    RunOptions o = base_opts();
    o.checkpoint_path = ck;
    o.cancel          = &cancel;
    o.override_executor = [&](const NodeSpec& n) {
        if (n.id == "a") a_count.fetch_add(1);
        if (n.id == "b") {
            b_count.fetch_add(1);
            cancel.cancel(); /* interrupt after b */
        }
        if (n.id == "c") c_count.fetch_add(1);
        return NodeOutcome{};
    };
    WorkflowRunner r1(d);
    std::string    err;
    check(!r1.run(o, &err), "first run interrupted (returns false)");
    check(err == "NODATA:cancelled", "interruption is typed NODATA:cancelled");

    RunOptions o2 = base_opts();
    o2.checkpoint_path = ck;
    o2.resume          = true;
    o2.override_executor = o.override_executor;
    WorkflowRunner r2(d);
    std::string    err2;
    check(r2.run(o2, &err2), "resume run: " + err2);
    check(a_count.load() == 1, "resume skipped completed ancestor a");
    check(b_count.load() == 1, "resume skipped completed b");
    check(c_count.load() == 1, "resume re-ran pending c");
}

void test_definition_hash_mismatch() {
    const std::string ck = scratch("wf_hash.jsonl");
    std::remove(ck.c_str());

    WorkflowBuilder b("hash");
    b.noop("a");
    const WorkflowDef d1 = b.build(nullptr);

    RunOptions o = base_opts();
    o.checkpoint_path = ck;
    o.override_executor = fixed_hook();
    WorkflowRunner r1(d1);
    std::string    err;
    check(r1.run(o, &err), "hash baseline run: " + err);

    WorkflowDef d2 = d1;
    d2.nodes[0].retries = 7; /* definition changed */

    std::atomic<bool> executed{false};
    RunOptions o2 = base_opts();
    o2.checkpoint_path = ck;
    o2.resume          = true;
    o2.override_executor = [&](const NodeSpec&) {
        executed.store(true);
        return NodeOutcome{};
    };
    WorkflowRunner r2(d2);
    std::string    err2;
    check(!r2.run(o2, &err2), "resume refuses on definition mismatch");
    check(err2 == "RED:definition-hash-mismatch", "mismatch error typed");
    check(!executed.load(), "no node executed after refusal");
}

void test_partial_rerun_from() {
    const std::string ck = scratch("wf_partial.jsonl");
    std::remove(ck.c_str());

    WorkflowBuilder b("partial");
    b.limits(1).noop("a").noop("b", {"a"}).noop("c", {"b"});
    const WorkflowDef d = b.build(nullptr);

    std::atomic<int> a_count{0};
    std::atomic<int> b_count{0};
    std::atomic<int> c_count{0};
    RunOptions       o = base_opts();
    o.checkpoint_path = ck;
    o.override_executor = [&](const NodeSpec& n) {
        if (n.id == "a") a_count.fetch_add(1);
        if (n.id == "b") b_count.fetch_add(1);
        if (n.id == "c") c_count.fetch_add(1);
        return NodeOutcome{};
    };
    WorkflowRunner r1(d);
    std::string    err;
    check(r1.run(o, &err), "partial baseline run: " + err);

    RunOptions o2 = base_opts();
    o2.checkpoint_path = ck;
    o2.resume          = true;
    o2.resume_from     = "b";
    o2.override_executor = o.override_executor;
    WorkflowRunner r2(d);
    std::string    err2;
    check(r2.run(o2, &err2), "partial rerun: " + err2);
    check(a_count.load() == 1, "partial rerun reused ancestor a");
    check(b_count.load() == 2, "partial rerun re-executed b");
    check(c_count.load() == 2, "partial rerun re-executed descendant c");
}

/* ------------------------------------------------- approval (signed) --- */

void test_approval_blocking_and_token() {
    WorkflowBuilder b("approval");
    b.approval("gate", "Ship it?");
    const WorkflowDef d = b.build(nullptr);

    const std::string token =
        make_approval_token("test-operator-key", d.definition_hash(), d.nodes[0]);

    /* No gate, no token -> typed NODATA. */
    {
        WorkflowRunner r(d);
        RunOptions     o = base_opts();
        std::string    err;
        check(r.run(o, &err), "approval-required run: " + err);
        const NodeReceipt* rec = find_receipt(r.receipts(), "gate");
        check(rec != nullptr && rec->verdict == "NODATA:approval-required",
              "approval without token is NODATA:approval-required");
    }

    /* Gate releases the token from another thread; measure the block. */
    ApprovalGate gate;
    std::thread  releaser([&] {
        std::this_thread::sleep_for(60ms);
        gate.approve("gate", token);
    });
    WorkflowRunner r(d);
    RunOptions     o = base_opts();
    o.approvals      = &gate;
    std::string err;
    const uint64_t t0 = now_ms();
    check(r.run(o, &err), "gated approval run: " + err);
    const uint64_t elapsed = now_ms() - t0;
    releaser.join();
    const NodeReceipt* rec = find_receipt(r.receipts(), "gate");
    check(rec != nullptr && rec->verdict == "OK", "approval released with valid token");
    check(elapsed >= 50, "approval node blocked until the token arrived");
    std::printf("[MEASURE] approval blocked for %llu ms before token release\n",
                static_cast<unsigned long long>(elapsed));
}

void test_signed_approval_matrix() {
    WorkflowBuilder b("approval-matrix");
    b.approval("gate", "Ship it?");
    const WorkflowDef d = b.build(nullptr);

    const std::string key   = "matrix-key";
    const std::string dhash = d.definition_hash();
    const std::string valid = make_approval_token(key, dhash, d.nodes[0]);

    NodeSpec other  = d.nodes[0];
    other.id        = "other";
    NodeSpec otherp = d.nodes[0];
    otherp.approval_prompt = "Different payload?";

    struct Case {
        const char* name;
        std::string token;
        std::string key;
        std::string expect;
    };
    const std::vector<Case> cases{
        {"valid", valid, key, "OK"},
        {"wrong-node", make_approval_token(key, dhash, other), key,
         "RED:approval-rejected:wrong-node"},
        {"wrong-payload", make_approval_token(key, dhash, otherp), key,
         "RED:approval-rejected:wrong-payload"},
        {"missing-key", valid, "", "RED:approval-rejected:key-missing"},
        {"tampered-hmac", valid.substr(0, valid.size() - 1) + "0", key,
         "RED:approval-rejected:bad-hmac"},
    };

    std::printf("[APPROVAL MATRIX]\n");
    ::unsetenv(kOperatorKeyEnv);
    for (const auto& c : cases) {
        WorkflowRunner r(d);
        RunOptions     o = base_opts();
        o.operator_key    = c.key;
        o.approval_tokens["gate"] = c.token;
        std::string err;
        check(r.run(o, &err), std::string("matrix run ") + c.name + ": " + err);
        const NodeReceipt* rec = find_receipt(r.receipts(), "gate");
        const std::string  got = rec != nullptr ? rec->verdict : "<missing>";
        std::printf("  %-14s -> %-40s (expected %s)\n", c.name, got.c_str(),
                    c.expect.c_str());
        check(got == c.expect, std::string("approval matrix ") + c.name);
    }
}

/* ---------------------------------------------------- capabilities ----- */

WorkflowDef capability_workflow(std::vector<std::string> argv,
                                CapabilityManifest         cap) {
    WorkflowBuilder b("capability");
    b.shell("cap", std::move(argv));
    WorkflowDef d = b.build(nullptr);
    d.nodes[0].capability = std::move(cap);
    return d;
}

void test_capability_manifest() {
    const std::string cap_root = scratch("wf_cap");
    ::mkdir(cap_root.c_str(), 0755);
    ::mkdir((cap_root + "/allowed").c_str(), 0755);
    const std::string allowed = cap_root + "/allowed/ok.txt";
    std::remove(allowed.c_str());

    CapabilityManifest cap;
    cap.fs_write = {cap_root + "/allowed"};

    /* Manifest approval is mandatory for a non-empty union manifest. */
    {
        const WorkflowDef d = capability_workflow({"/bin/true"}, cap);
        WorkflowRunner    r(d);
        RunOptions        o = base_opts();
        o.operator_key.clear();
        ::unsetenv(kOperatorKeyEnv);
        std::string err;
        check(!r.run(o, &err), "manifest approval required (missing key)");
        check(err == "NODATA:approval-key-missing", "missing key typed");
    }
    {
        const WorkflowDef d = capability_workflow({"/bin/true"}, cap);
        WorkflowRunner    r(d);
        RunOptions        o = base_opts();
        o.manifest_approval_token = "deadbeef";
        std::string err;
        check(!r.run(o, &err), "manifest approval required (bad token)");
        check(err == "RED:workflow-manifest-not-approved", "bad manifest token typed");
    }

    /* Declared path is allowed; sandboxed write succeeds. */
    {
        const WorkflowDef d = capability_workflow({"/usr/bin/touch", allowed}, cap);
        WorkflowRunner    r(d);
        RunOptions        o = base_opts();
        approve_manifest(o, d);
        std::string err;
        check(r.run(o, &err), "capability allowed run: " + err);
        const NodeReceipt* rec = find_receipt(r.receipts(), "cap");
        check(rec != nullptr && rec->verdict == "OK", "declared fs_write path allowed");
        std::ifstream probe(allowed);
        check(static_cast<bool>(probe), "sandboxed write actually created the file");
    }

    /* Undeclared path is denied before execution. */
    {
        const std::string forbidden = cap_root + "/forbidden";
        const WorkflowDef d =
            capability_workflow({"/usr/bin/touch", forbidden}, cap);
        WorkflowRunner r(d);
        RunOptions     o = base_opts();
        approve_manifest(o, d);
        std::string err;
        check(r.run(o, &err), "capability denied run completes: " + err);
        const NodeReceipt* rec = find_receipt(r.receipts(), "cap");
        check(rec != nullptr &&
                  rec->verdict ==
                      "NODATA:capability-denied:cap:fs-path:" + forbidden,
              "undeclared path denied with typed NODATA");
    }

    /* MCP tool allow-list. */
    {
        WorkflowBuilder b("mcp-cap");
        b.mcp_tool("m", "forbidden_tool", "{}");
        WorkflowDef d = b.build(nullptr);
        d.nodes[0].capability.allowed_mcp_tools = {"allowed_tool"};
        WorkflowRunner r(d);
        RunOptions     o = base_opts();
        approve_manifest(o, d);
        std::string err;
        check(r.run(o, &err), "mcp capability run: " + err);
        const NodeReceipt* rec = find_receipt(r.receipts(), "m");
        check(rec != nullptr &&
                  rec->verdict == "NODATA:capability-denied:m:mcp-tool:forbidden_tool",
              "unlisted MCP tool denied with typed NODATA");
    }

    /* max_seconds is enforced for in-process executors after return. */
    {
        WorkflowBuilder b("seconds");
        b.noop("slow");
        WorkflowDef d = b.build(nullptr);
        d.nodes[0].capability.max_seconds = 1;
        WorkflowRunner r(d);
        RunOptions     o = base_opts();
        approve_manifest(o, d);
        o.override_executor = [](const NodeSpec&) {
            std::this_thread::sleep_for(1100ms);
            return NodeOutcome{};
        };
        std::string err;
        check(r.run(o, &err), "max-seconds run: " + err);
        const NodeReceipt* rec = find_receipt(r.receipts(), "slow");
        check(rec != nullptr &&
                  rec->verdict == "NODATA:capability-denied:slow:max-seconds",
              "manifest max_seconds exceeded -> typed capability denial");
    }
}

/* --------------------------------------------------------- budgets ----- */

void test_budget_accounting() {
    WorkflowBuilder b("budget");
    b.limits(1).noop("n1").noop("n2", {"n1"}).noop("n3");
    WorkflowDef d = b.build(nullptr);
    d.budget.model_tokens = 10;

    RunOptions o = base_opts();
    o.override_executor = [](const NodeSpec&) {
        NodeOutcome out;
        out.tokens_used = 6;
        out.output      = "spent";
        return out;
    };
    WorkflowRunner r(d);
    std::string    err;
    check(r.run(o, &err), "budget run: " + err);

    std::printf("[BUDGET REFUSALS]\n");
    for (const char* id : {"n1", "n2", "n3"}) {
        const NodeReceipt* rec = find_receipt(r.receipts(), id);
        const std::string  v   = rec != nullptr ? rec->verdict : "<missing>";
        std::printf("  %-4s -> %-40s total_tokens=%llu\n", id, v.c_str(),
                    static_cast<unsigned long long>(rec != nullptr ? rec->total_tokens : 0));
    }
    const NodeReceipt* n1 = find_receipt(r.receipts(), "n1");
    const NodeReceipt* n2 = find_receipt(r.receipts(), "n2");
    const NodeReceipt* n3 = find_receipt(r.receipts(), "n3");
    check(n1 != nullptr && n1->verdict == "OK", "n1 within budget");
    check(n2 != nullptr && n2->verdict == "NODATA:budget-exhausted:model-tokens",
          "n2 overran workflow token budget -> typed refusal");
    check(n3 != nullptr && n3->verdict == "NODATA:budget-exhausted:model-tokens",
          "n3 refused after budget exhausted");

    /* Node-level budget. */
    WorkflowBuilder nb("node-budget");
    nb.noop("x");
    WorkflowDef nd = nb.build(nullptr);
    nd.nodes[0].budget.model_tokens = 5;
    RunOptions no = base_opts();
    no.override_executor = [](const NodeSpec&) {
        NodeOutcome out;
        out.tokens_used = 6;
        return out;
    };
    WorkflowRunner nr(nd);
    std::string    nerr;
    check(nr.run(no, &nerr), "node budget run: " + nerr);
    const NodeReceipt* x = find_receipt(nr.receipts(), "x");
    check(x != nullptr && x->verdict == "NODATA:budget-exhausted:model-tokens",
          "node token budget overrun -> typed refusal");

    /* Model nodes must record provider/model. */
    WorkflowBuilder mb("model");
    mb.model("m", "subq-savant-1.4", "prompt://x");
    WorkflowDef md = mb.build(nullptr);
    RunOptions mo = base_opts();
    mo.model_executor = [](const NodeSpec&) {
        NodeOutcome out;
        out.provider    = "subq";
        out.model       = "subq-savant-1.4";
        out.tokens_used = 12;
        return out;
    };
    WorkflowRunner mr(md);
    std::string    merr;
    check(mr.run(mo, &merr), "model run: " + merr);
    const NodeReceipt* m = find_receipt(mr.receipts(), "m");
    check(m != nullptr && m->provider == "subq" && m->model == "subq-savant-1.4",
          "model receipt records provider and model");

    RunOptions mo2 = base_opts();
    mo2.model_executor = [](const NodeSpec&) { return NodeOutcome{}; };
    WorkflowRunner mr2(md);
    std::string    merr2;
    check(mr2.run(mo2, &merr2), "model no-provider run: " + merr2);
    const NodeReceipt* m2 = find_receipt(mr2.receipts(), "m");
    check(m2 != nullptr && m2->verdict == "NODATA:model-provider-unknown",
          "model without provider is typed NODATA");
}

/* ---------------------------------------------------- speculation ------ */

void test_speculation_benefit() {
    WorkflowBuilder b("speculation-benefit");
    b.limits(2).noop("slow").noop("branch", {"slow"});
    const WorkflowDef d = b.build(nullptr);

    /* Explicit timing: the run duration is measured around run(). */
    /* Explicit timing (the lambda above cannot see run duration). */
    const auto timed = [&](bool speculate) {
        RunOptions o = base_opts();
        o.speculation.enabled = speculate;
        o.override_executor   = [](const NodeSpec& n) {
            if (n.id == "slow") std::this_thread::sleep_for(200ms);
            if (n.id == "branch") std::this_thread::sleep_for(100ms);
            return NodeOutcome{};
        };
        WorkflowRunner r(d);
        std::string    err;
        const auto     t0 = std::chrono::steady_clock::now();
        check(r.run(o, &err), "speculation timed run: " + err);
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
            .count();
    };
    const auto off = timed(false);
    const auto on  = timed(true);
    std::printf("[SPECULATION BENEFIT]\n");
    std::printf("  speculation=off : %lld ms\n", static_cast<long long>(off));
    std::printf("  speculation=on  : %lld ms\n", static_cast<long long>(on));
    if (on < off) {
        std::printf("  measured benefit: %lld ms (%.0f%%)\n",
                    static_cast<long long>(off - on),
                    100.0 * static_cast<double>(off - on) / static_cast<double>(off));
    } else {
        std::printf("  NODATA:no-measured-benefit (on=%lld ms >= off=%lld ms)\n",
                    static_cast<long long>(on), static_cast<long long>(off));
    }
    check(on < off, "speculation measurably overlapped the independent branch");
}

void test_speculation_cancel_on_upstream_failure() {
    WorkflowBuilder b("speculation-cancel");
    b.limits(2).noop("slow").noop("branch", {"slow"});
    const WorkflowDef d = b.build(nullptr);

    RunOptions o = base_opts();
    o.speculation.enabled = true;
    o.override_executor   = [](const NodeSpec& n) {
        if (n.id == "slow") {
            std::this_thread::sleep_for(120ms);
            NodeOutcome out;
            out.rc = 1;
            return out;
        }
        std::this_thread::sleep_for(250ms);
        return NodeOutcome{};
    };
    WorkflowRunner r(d);
    std::string    err;
    check(r.run(o, &err), "speculation cancel run: " + err);
    const NodeReceipt* branch = find_receipt(r.receipts(), "branch");
    check(branch != nullptr && branch->verdict == "NODATA:upstream-failed",
          "speculative branch discarded when upstream failed");
}

/* ---------------------------------------------- replay verification ---- */

void test_replay_verification() {
    WorkflowBuilder b("replay");
    b.limits(1).noop("a").noop("b", {"a"}).noop("c", {"b"});
    const WorkflowDef d = b.build(nullptr);
    RunOptions        o = base_opts();
    o.override_executor = fixed_hook("stable");
    WorkflowRunner r(d);
    std::string    err;
    check(r.run(o, &err), "replay run: " + err);

    auto receipts = r.receipts();
    ReplayVerification v = verify_receipts(d, receipts);
    check(v.ok, "clean receipts verify: " + v.reason);

    auto tampered = receipts;
    tampered[1].output_sha256 = cyber::core::sha256_hex("evil");
    ReplayVerification vt = verify_receipts(d, tampered);
    check(!vt.ok && vt.first_bad_index == 1, "tampered receipt detected at first bad index");
    check(vt.reason == "receipt-hash-mismatch", "tamper reason is receipt-hash-mismatch");

    auto reordered = receipts;
    std::swap(reordered[0], reordered[1]);
    ReplayVerification vo = verify_receipts(d, reordered);
    check(!vo.ok && vo.first_bad_index == 0 && vo.reason == "topological-order",
          "out-of-order receipts rejected as topological-order at index 0");

    std::printf("[REPLAY VERIFICATION]\n");
    std::printf("  clean      -> ok=%d (%s)\n", static_cast<int>(v.ok), v.reason.c_str());
    std::printf("  tampered   -> ok=%d index=%zu (%s)\n", static_cast<int>(vt.ok),
                vt.first_bad_index, vt.reason.c_str());
    std::printf("  reordered  -> ok=%d index=%zu (%s)\n", static_cast<int>(vo.ok),
                vo.first_bad_index, vo.reason.c_str());
}

/* ----------------------------------------------------- JSON loader ----- */

void test_json_loader() {
    const std::string json = R"({
      "id": "json-wf", "version": "2", "max_workers": 3,
      "budget": {"wall_ms": 1000},
      "nodes": [
        {"id": "a", "kind": "noop"},
        {"id": "b", "kind": "shell", "depends_on": ["a"], "argv": ["/bin/echo", "hi"],
         "capability": {"fs_read": ["/src"], "max_seconds": 5},
         "budget": {"model_tokens": 10}}
      ]
    })";
    WorkflowDef d;
    std::string err;
    check(load_workflow_json(json, d, &err), "json load: " + err);
    check(d.id == "json-wf" && d.nodes.size() == 2, "json parsed id/nodes");
    check(d.max_workers == 3, "json parsed max_workers");
    check(d.nodes[1].capability.fs_read == std::vector<std::string>{"/src"},
          "json parsed nested capability");
    check(d.nodes[1].budget.model_tokens == 10, "json parsed nested budget");

    const std::string unknown = R"({"id":"x","nodes":[{"id":"a","kind":"noop","bogus":1}]})";
    WorkflowDef      d2;
    check(!load_workflow_json(unknown, d2, &err), "unknown field rejected");
    check(err == "RED:unknown-field:node[a].bogus", "unknown field typed error: " + err);

    const std::string badtype = R"({"id":"x","nodes":[{"id":"a","kind":"noop","retries":"two"}]})";
    WorkflowDef      d3;
    check(!load_workflow_json(badtype, d3, &err), "wrong field type rejected");
    check(err == "RED:field-type:node[a].retries", "wrong type typed error: " + err);
}

/* ------------------------------------------------ destructive guard ---- */

namespace fs = std::filesystem;

std::string fresh_dir(const std::string& p) {
    std::error_code ec;
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

bool is_destructive_refusal(const NodeReceipt* rec) {
    return rec != nullptr &&
           rec->verdict.rfind("NODATA:destructive-command-refused:", 0) == 0;
}

void test_rm_rf_refused_no_child() {
    const std::string dir = fresh_dir(scratch("wf_safety/keep"));
    { std::ofstream(dir + "/survivor.txt") << "x"; }

    WorkflowBuilder b("rm-rf");
    b.shell("nuke", {"/bin/rm", "-rf", dir});
    const WorkflowDef d = b.build(nullptr);
    WorkflowRunner     r(d);
    RunOptions         o = base_opts();
    std::string        err;
    check(r.run(o, &err), "rm -rf run completes: " + err);
    const NodeReceipt* rec = find_receipt(r.receipts(), "nuke");
    check(is_destructive_refusal(rec), "rm -rf refused with typed NODATA");
    check(rec != nullptr && rec->rc != 0, "rm -rf refusal has nonzero rc");
    check(fs::exists(dir + "/survivor.txt"), "no child spawned: rm -rf target survives");
    std::printf("[SAFETY] %-24s -> %s\n", "rm -rf <dir>",
                rec != nullptr ? rec->verdict.c_str() : "<missing>");
}

void test_single_rm_trashed() {
    const std::string home = fresh_dir(scratch("wf_trash_home"));
    ::setenv("XDG_DATA_HOME", home.c_str(), 1);
    const std::string dir    = fresh_dir(scratch("wf_trash_src"));
    const std::string victim = dir + "/victim.txt";
    { std::ofstream(victim) << "payload"; }

    WorkflowBuilder b("trash-one");
    b.shell("trash", {"/bin/rm", victim});
    const WorkflowDef d = b.build(nullptr);
    WorkflowRunner     r(d);
    RunOptions         o = base_opts();
    std::string        err;
    check(r.run(o, &err), "trash run completes: " + err);
    const NodeReceipt* rec = find_receipt(r.receipts(), "trash");
    check(rec != nullptr && rec->verdict == "OK", "plain rm rewritten to a trash move (OK)");
    check(!fs::exists(victim), "source moved out of place");
    check(fs::exists(home + "/Trash/files/victim.txt"), "file landed in Trash/files");
    check(fs::exists(home + "/Trash/info/victim.txt.trashinfo"),
          "the .trashinfo record was written");
    const std::string expect = "action=trashed path=" + victim;
    check(rec != nullptr && rec->output_sha256 == cyber::core::sha256_hex(expect),
          "receipt records action=trashed path=<p>");

    std::ifstream info(home + "/Trash/info/victim.txt.trashinfo");
    const std::string body((std::istreambuf_iterator<char>(info)),
                           std::istreambuf_iterator<char>());
    check(body.find("[Trash Info]") != std::string::npos, "trashinfo has the XDG header");
    check(body.find("Path=") != std::string::npos, "trashinfo records the original path");
    std::printf("[SAFETY] %-24s -> %s  (%s)\n", "rm <one file>",
                rec != nullptr ? rec->verdict.c_str() : "<missing>", expect.c_str());
}

void test_safe_command_still_runs() {
    WorkflowBuilder b("safe-echo");
    b.shell("echo", {"/bin/echo", "still-runs"});
    const WorkflowDef d = b.build(nullptr);
    WorkflowRunner     r(d);
    RunOptions         o = base_opts();
    std::string        err;
    check(r.run(o, &err), "safe run completes: " + err);
    const NodeReceipt* rec = find_receipt(r.receipts(), "echo");
    check(rec != nullptr && rec->verdict == "OK", "safe command still runs");
    check(rec != nullptr &&
              rec->output_sha256 == cyber::core::sha256_hex(std::string("still-runs\n")),
          "safe command output captured");
    std::printf("[SAFETY] %-24s -> %s\n", "/bin/echo still-runs",
                rec != nullptr ? rec->verdict.c_str() : "<missing>");
}

void test_retried_destructive_never_runs() {
    const std::string dir = fresh_dir(scratch("wf_safety/retry_keep"));
    { std::ofstream(dir + "/survivor.txt") << "x"; }

    WorkflowBuilder b("rm-rf-retry");
    b.shell("nuke", {"/bin/rm", "-rf", dir});
    WorkflowDef d = b.build(nullptr);
    d.nodes[0].retries = 2;
    WorkflowRunner r(d);
    RunOptions     o = base_opts();
    std::string    err;
    check(r.run(o, &err), "retried rm -rf run completes: " + err);
    const NodeReceipt* rec = find_receipt(r.receipts(), "nuke");
    check(is_destructive_refusal(rec), "retried node refused with typed NODATA");
    check(fs::exists(dir + "/survivor.txt"), "retries never reach exec");
    /* A NODATA refusal is terminal in the retry policy, so there is exactly
     * one attempt; no retry budget can ever turn it into an exec. */
    check(rec != nullptr && rec->attempts == 1, "refusal is terminal (attempts == 1)");
    std::printf("[RETRY] destructive node attempts=%u verdict=%s\n",
                rec != nullptr ? rec->attempts : 0,
                rec != nullptr ? rec->verdict.c_str() : "<missing>");
}

void test_trash_removal_disabled_refuses_rm() {
    const std::string dir    = fresh_dir(scratch("wf_safety/no_trash"));
    const std::string victim = dir + "/keep.txt";
    { std::ofstream(victim) << "keep"; }

    const std::string json =
        "{\"id\":\"no-trash\",\"nodes\":[{\"id\":\"rm\",\"kind\":\"shell\","
        "\"argv\":[\"/bin/rm\",\"" + victim + "\"],\"allow_trash_removal\":false}]}";
    WorkflowDef d;
    std::string err;
    check(load_workflow_json(json, d, &err), "allow_trash_removal=false loads: " + err);
    WorkflowRunner r(d);
    RunOptions     o = base_opts();
    check(r.run(o, &err), "no-trash run completes: " + err);
    const NodeReceipt* rec = find_receipt(r.receipts(), "rm");
    check(is_destructive_refusal(rec), "plain rm refused when trash removal is disabled");
    check(fs::exists(victim), "file survives when trash removal is disabled");
    std::printf("[SAFETY] %-24s -> %s\n", "rm (trash disabled)",
                rec != nullptr ? rec->verdict.c_str() : "<missing>");
}

void test_shell_metacharacter_manifest_still_refused() {
    const std::string json =
        R"({"id":"meta","nodes":[{"id":"m","kind":"shell","argv":["/bin/echo","a;b"],)"
        R"("capability":{"allow_shell_metacharacters":true}}]})";
    WorkflowDef d;
    std::string err;
    check(load_workflow_json(json, d, &err), "allow_shell_metacharacters loads: " + err);
    WorkflowRunner r(d);
    RunOptions     o = base_opts();
    check(r.run(o, &err), "metacharacter run completes: " + err);
    const NodeReceipt* rec = find_receipt(r.receipts(), "m");
    check(is_destructive_refusal(rec),
          "manifest cannot grant a shell: metacharacter argv still refused");
    std::printf("[SAFETY] %-24s -> %s\n", "allow_shell_meta=true",
                rec != nullptr ? rec->verdict.c_str() : "<missing>");
}

void test_refusal_receipt_determinism() {
    WorkflowBuilder b("refusal-determinism");
    b.shell("nuke", {"/bin/rm", "-rf", scratch("wf_safety/determinism")});
    const WorkflowDef d = b.build(nullptr);
    const auto run_once = [&]() {
        WorkflowRunner r(d);
        RunOptions     o = base_opts();
        std::string    err;
        check(r.run(o, &err), "refusal determinism run: " + err);
        return r.replay();
    };
    const auto r1 = run_once();
    const auto r2 = run_once();
    check(serialize_receipts(r1) == serialize_receipts(r2),
          "refusal receipts byte-identical across runs");
}

/* ---------------------------------------------------------- steering ---- */

void test_steering_cancel_at_boundary() {
    WorkflowBuilder b("steer-cancel");
    b.limits(1).noop("a").noop("b", {"a"}).noop("c", {"b"});
    const WorkflowDef d = b.build(nullptr);

    WorkflowRunner r(d);
    std::mutex            mu;
    std::set<std::string> executed;
    bool                  queued = false;
    std::string           queue_err;
    std::vector<std::string> active_during_a;

    RunOptions o = base_opts();
    o.override_executor = [&](const NodeSpec& n) {
        {
            std::lock_guard<std::mutex> lk(mu);
            executed.insert(n.id);
        }
        if (n.id == "a") {
            active_during_a = r.active();
            SteeringCommand c = make_cmd(SteeringKind::Cancel, d.id, 1);
            sign_cmd(c);
            queued = r.steer(c, &queue_err);
        }
        return NodeOutcome{};
    };

    std::string err;
    const bool  ok = r.run(o, &err);
    check(!ok, "steered cancel makes the run return false");
    check(err == "NODATA:cancelled", "steered cancel is typed NODATA:cancelled: " + err);
    check(queued, "cancel command accepted: " + queue_err);
    check(executed.count("b") == 0 && executed.count("c") == 0,
          "cancel honored at the boundary: downstream never starts");
    const NodeReceipt* rb = find_receipt(r.receipts(), "b");
    const NodeReceipt* rc = find_receipt(r.receipts(), "c");
    check(rb != nullptr && rb->verdict == "NODATA:cancelled", "b marked cancelled");
    check(rc != nullptr && rc->verdict == "NODATA:cancelled", "c marked cancelled");
    check(active_during_a == std::vector<std::string>{"a"},
          "active() reports the executing node");
    check(r.active().empty(), "active() is empty once the run has finished");
    check(count_lines(r.steering_ledger()) == 1, "cancel recorded exactly once");
}

void test_steering_pause_resume() {
    WorkflowBuilder b("steer-pause");
    b.limits(1).noop("a").noop("b", {"a"});
    const WorkflowDef d = b.build(nullptr);

    WorkflowRunner    r(d);
    std::atomic<uint64_t> a_end{0};
    std::atomic<uint64_t> b_start{0};
    std::atomic<bool>     pause_ok{false};
    std::atomic<bool>     resume_ok{false};
    std::thread           resumer;

    RunOptions o = base_opts();
    o.override_executor = [&](const NodeSpec& n) {
        if (n.id == "a") {
            SteeringCommand c = make_cmd(SteeringKind::Pause, d.id, 1);
            sign_cmd(c);
            std::string e;
            pause_ok.store(r.steer(c, &e));
            a_end.store(now_ms());
            resumer = std::thread([&] {
                std::this_thread::sleep_for(150ms);
                SteeringCommand rc = make_cmd(SteeringKind::Resume, d.id, 2);
                sign_cmd(rc);
                std::string re;
                resume_ok.store(r.steer(rc, &re));
            });
        } else if (n.id == "b") {
            b_start.store(now_ms());
        }
        return NodeOutcome{};
    };

    std::string err;
    check(r.run(o, &err), "pause/resume run completes: " + err);
    if (resumer.joinable()) resumer.join();
    check(pause_ok.load(), "pause accepted");
    check(resume_ok.load(), "resume accepted");
    check(b_start.load() >= a_end.load() + 100,
          "b did not start while paused (resumed after the boundary)");
}

void test_steering_reprioritize() {
    WorkflowBuilder b("steer-priority");
    b.limits(1).noop("a").noop("b").noop("c");
    const WorkflowDef d = b.build(nullptr);

    WorkflowRunner    r(d);
    std::mutex        mu;
    std::vector<std::string> order;
    bool              accepted = false;
    std::string       accept_err;

    RunOptions o = base_opts();
    o.override_executor = [&](const NodeSpec& n) {
        {
            std::lock_guard<std::mutex> lk(mu);
            order.push_back(n.id);
        }
        if (n.id == "a") {
            SteeringCommand c = make_cmd(SteeringKind::Reprioritize, "c", 1);
            c.priority = 10;
            sign_cmd(c);
            accepted = r.steer(c, &accept_err);
        }
        return NodeOutcome{};
    };

    std::string err;
    check(r.run(o, &err), "reprioritize run: " + err);
    check(accepted, "reprioritize accepted: " + accept_err);
    check(order == std::vector<std::string>({"a", "c", "b"}),
          "priority reorders pending work deterministically");
}

void test_steering_instruction_and_reassign() {
    WorkflowBuilder b("steer-instr");
    b.limits(1).noop("a").noop("b", {"a"});
    const WorkflowDef d = b.build(nullptr);

    WorkflowRunner           r(d);
    std::vector<std::string> seen_instr;
    std::string              seen_exec;
    bool                     accepted = false;
    std::string              accept_err;

    RunOptions o = base_opts();
    o.override_executor = [&](const NodeSpec& n) {
        if (n.id == "a") {
            SteeringCommand c1 = make_cmd(SteeringKind::AppendInstruction, "b", 1);
            c1.payload = "be careful";
            sign_cmd(c1);
            SteeringCommand c2 = make_cmd(SteeringKind::Reassign, "b", 2);
            c2.payload = "agent-7";
            sign_cmd(c2);
            std::string e;
            accepted = r.steer(c1, &e) && r.steer(c2, &e);
            accept_err = e;
        } else if (n.id == "b") {
            seen_instr = n.appended_instructions;
            seen_exec  = n.assigned_executor;
        }
        return NodeOutcome{};
    };

    std::string err;
    check(r.run(o, &err), "instruction/reassign run: " + err);
    check(accepted, "instruction and reassign accepted: " + accept_err);
    check(seen_instr == std::vector<std::string>{"be careful"},
          "appended instruction visible to the next step");
    check(seen_exec == "agent-7", "reassigned executor visible to the next step");
}

void test_steering_increase_budget() {
    WorkflowBuilder b("steer-budget");
    b.limits(1).noop("a").noop("b", {"a"});
    WorkflowDef d = b.build(nullptr);
    d.budget.model_tokens = 5;

    WorkflowRunner r(d);
    bool           accepted = false;
    std::string    accept_err;

    RunOptions o = base_opts();
    o.override_executor = [&](const NodeSpec& n) {
        if (n.id == "a") {
            SteeringCommand c = make_cmd(SteeringKind::IncreaseBudget, d.id, 1);
            c.payload      = "tokens";
            c.budget_delta = 100;
            sign_cmd(c);
            accepted = r.steer(c, &accept_err);
        }
        NodeOutcome out;
        out.tokens_used = 3;
        return out;
    };

    std::string err;
    check(r.run(o, &err), "budget steering run: " + err);
    check(accepted, "increase budget accepted: " + accept_err);
    const NodeReceipt* ra = find_receipt(r.receipts(), "a");
    const NodeReceipt* rb = find_receipt(r.receipts(), "b");
    check(ra != nullptr && ra->verdict == "OK", "a within the original budget");
    check(rb != nullptr && rb->verdict == "OK",
          "raised budget lets the next step run instead of NODATA");
}

void test_steering_refusals() {
    WorkflowBuilder b("steer-refuse");
    b.noop("a");
    const WorkflowDef d = b.build(nullptr);
    WorkflowRunner    r(d);
    std::string       err;

    /* Unsigned. */
    SteeringCommand c = make_cmd(SteeringKind::Cancel, d.id, 1);
    check(!r.steer(c, &err), "unsigned command refused");
    check(err == "RED:steer-signature-missing", "unsigned typed: " + err);

    /* Unknown target. */
    SteeringCommand u = make_cmd(SteeringKind::Pause, "nope", 2);
    sign_cmd(u);
    check(!r.steer(u, &err), "unknown target refused");
    check(err == "RED:unknown-target:nope", "unknown target typed: " + err);

    /* Wrong key. */
    ::setenv(kOperatorKeyEnv, "test-operator-key", 1);
    SteeringCommand w = make_cmd(SteeringKind::Pause, d.id, 3);
    sign_cmd(w, "wrong-key");
    check(!r.steer(w, &err), "bad signature refused");
    check(err == "RED:steer-bad-signature", "bad signature typed: " + err);
    ::unsetenv(kOperatorKeyEnv);
}

void test_steering_ledger_exactly_once() {
    WorkflowBuilder b("steer-ledger");
    b.limits(1).noop("a").noop("b", {"a"});
    const WorkflowDef d = b.build(nullptr);

    WorkflowRunner r(d);
    bool           accepted = true;
    std::string    accept_err;

    RunOptions o = base_opts();
    o.override_executor = [&](const NodeSpec& n) {
        if (n.id == "a") {
            uint64_t seq = 1;
            const auto push = [&](SteeringCommand c) {
                sign_cmd(c);
                accepted = accepted && r.steer(c, &accept_err);
            };
            push(make_cmd(SteeringKind::Pause, d.id, seq++));
            push(make_cmd(SteeringKind::Resume, d.id, seq++));
            SteeringCommand ap = make_cmd(SteeringKind::AppendInstruction, "b", seq++);
            ap.payload = "x";
            push(ap);
            SteeringCommand rp = make_cmd(SteeringKind::Reprioritize, "b", seq++);
            rp.priority = 3;
            push(rp);
            SteeringCommand ra = make_cmd(SteeringKind::Reassign, "b", seq++);
            ra.payload = "ag";
            push(ra);
            SteeringCommand ib = make_cmd(SteeringKind::IncreaseBudget, d.id, seq++);
            ib.payload      = "tokens";
            ib.budget_delta = 10;
            push(ib);
        }
        return NodeOutcome{};
    };

    std::string err;
    check(r.run(o, &err), "ledger run: " + err);
    check(accepted, "all ledger commands accepted: " + accept_err);

    const std::string ledger = r.steering_ledger();
    std::vector<std::string> lines;
    {
        std::istringstream ss(ledger);
        std::string        ln;
        while (std::getline(ss, ln)) {
            if (!ln.empty()) lines.push_back(ln);
        }
    }
    check(lines.size() == 6, "ledger has exactly one line per applied command");
    for (size_t i = 0; i < lines.size(); ++i) {
        check(lines[i].rfind("seq=" + std::to_string(i + 1) + " ", 0) == 0,
              "ledger seq is monotonic and unique");
    }
    std::printf("[STEERING LEDGER]\n%s", ledger.c_str());
}

/* ------------------------------------------------------- workflow FSM --- */

void test_fsm_legal_sequence() {
    WorkflowFsm fsm;
    check(fsm.state() == WorkflowState::Pending, "fsm starts pending");
    const std::vector<std::pair<WorkflowEvent, WorkflowState>> seq{
        {WorkflowEvent::Start, WorkflowState::Running},
        {WorkflowEvent::Pause, WorkflowState::Paused},
        {WorkflowEvent::Resume, WorkflowState::Running},
        {WorkflowEvent::Complete, WorkflowState::Succeeded},
    };
    for (const auto& [ev, expected] : seq) {
        const TransitionResult r = fsm.apply(ev);
        check(r.ok && r.status == TransitionStatus::Applied,
              std::string("legal transition applied: ") + workflow_event_name(ev));
        check(r.state == expected, "state advanced in the documented order");
        check(fsm.state() == expected, "fsm state matches the transition result");
    }
    check(fsm.terminal(), "succeeded is terminal");
}

void test_fsm_illegal_transition_refused() {
    WorkflowFsm fsm; /* Pending */
    const TransitionResult r = fsm.apply(WorkflowEvent::Pause);
    check(!r.ok && r.status == TransitionStatus::Refused, "illegal transition refused");
    check(r.reason == "RED:illegal-transition:pending:pause",
          "illegal transition carries a typed error");
    check(fsm.state() == WorkflowState::Pending, "illegal transition leaves state unchanged");
}

void test_fsm_terminal_never_transitions() {
    WorkflowFsm fsm;
    check(fsm.apply(WorkflowEvent::Start).ok, "start before terminal");
    check(fsm.apply(WorkflowEvent::Fail).ok, "fail reaches a terminal state");
    check(fsm.state() == WorkflowState::Failed, "fsm is failed");

    for (const WorkflowEvent ev : {WorkflowEvent::Start, WorkflowEvent::Pause,
                                   WorkflowEvent::Resume, WorkflowEvent::Complete,
                                   WorkflowEvent::Cancel}) {
        const TransitionResult r = fsm.apply(ev);
        check(!r.ok && r.status == TransitionStatus::Refused,
              "terminal state refuses every transition event");
        check(r.reason.rfind("RED:terminal-state:failed:", 0) == 0,
              "terminal refusal is typed");
        check(fsm.state() == WorkflowState::Failed, "terminal state never changes");
    }
}

void test_fsm_idempotent_reentry() {
    WorkflowFsm fsm;
    check(fsm.apply(WorkflowEvent::Start).transitioned(), "enter running");
    const TransitionResult again = fsm.apply(WorkflowEvent::Start);
    check(again.ok && again.status == TransitionStatus::ReentryNoop,
          "re-entering running is a no-op");
    check(again.reason == "noop:already-running", "re-entry reason is logged");
    check(fsm.state() == WorkflowState::Running, "re-entry leaves state unchanged");

    check(fsm.apply(WorkflowEvent::Pause).transitioned(), "enter paused");
    const TransitionResult paused = fsm.apply(WorkflowEvent::Pause);
    check(paused.ok && paused.status == TransitionStatus::ReentryNoop &&
              paused.reason == "noop:already-paused",
          "re-entering paused is a logged no-op");

    /* Heartbeat is the deterministic idempotent re-entry for every state,
     * including terminal ones (a no-op is not a transition). */
    WorkflowFsm terminal;
    check(terminal.apply(WorkflowEvent::Start).ok, "terminal fsm start");
    check(terminal.apply(WorkflowEvent::Complete).ok, "terminal fsm complete");
    const TransitionResult hb = terminal.apply(WorkflowEvent::Heartbeat);
    check(hb.ok && hb.status == TransitionStatus::ReentryNoop,
          "terminal heartbeat is an idempotent no-op");
    check(hb.reason == "noop:already-succeeded", "terminal re-entry reason is logged");
    check(terminal.state() == WorkflowState::Succeeded, "terminal heartbeat does not change state");
}

void test_fsm_determinism() {
    const std::vector<WorkflowEvent> events{
        WorkflowEvent::Start,  WorkflowEvent::Pause,  WorkflowEvent::Pause,
        WorkflowEvent::Resume, WorkflowEvent::Heartbeat, WorkflowEvent::Fail,
        WorkflowEvent::Start,  WorkflowEvent::Cancel, WorkflowEvent::Heartbeat,
    };
    std::vector<std::string> traces;
    traces.reserve(5);
    for (int run = 0; run < 5; ++run) {
        WorkflowFsm fsm;
        for (const WorkflowEvent ev : events) fsm.apply(ev);
        traces.push_back(fsm.trace_canonical());
    }
    bool all_equal = true;
    for (const auto& t : traces) all_equal = all_equal && (t == traces.front());
    check(all_equal, "identical event sequences produce identical traces across 5 runs");
    std::printf("[FSM TRACE]\n%s", traces.front().c_str());
}

} // namespace

int main() {
    test_json_loader();
    test_dag_order();
    test_parallel_independent_nodes();
    test_retry_then_success();
    test_timeout();
    test_upstream_failure();
    test_argv_only_metacharacter();
    test_determinism_receipts();
    test_resume_after_interruption();
    test_definition_hash_mismatch();
    test_partial_rerun_from();
    test_approval_blocking_and_token();
    test_signed_approval_matrix();
    test_capability_manifest();
    test_budget_accounting();
    test_speculation_benefit();
    test_speculation_cancel_on_upstream_failure();
    test_replay_verification();
    test_rm_rf_refused_no_child();
    test_single_rm_trashed();
    test_safe_command_still_runs();
    test_retried_destructive_never_runs();
    test_trash_removal_disabled_refuses_rm();
    test_shell_metacharacter_manifest_still_refused();
    test_refusal_receipt_determinism();
    test_steering_cancel_at_boundary();
    test_steering_pause_resume();
    test_steering_reprioritize();
    test_steering_instruction_and_reassign();
    test_steering_increase_budget();
    test_steering_refusals();
    test_steering_ledger_exactly_once();
    test_fsm_legal_sequence();
    test_fsm_illegal_transition_refused();
    test_fsm_terminal_never_transitions();
    test_fsm_idempotent_reentry();
    test_fsm_determinism();

    if (g_failures == 0) {
        std::printf("PASS: workflow engine tests\n");
        return 0;
    }
    std::fprintf(stderr, "FAILED: %d check(s)\n", g_failures);
    return 1;
}
