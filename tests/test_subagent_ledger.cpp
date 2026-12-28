#include "cyber/subagent_ledger.hpp"

#include "scratch_root.hpp"

#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::control;

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_tests_failed;                                                         \
            return false;                                                             \
        }                                                                             \
    } while (0)

fs::path scratch_dir() {
    static test_support::ScratchRoot root;
    static int counter = 0;
    std::error_code ec;
    const fs::path dir =
        root.path() / ("cyber_subagent_test_" + std::to_string(++counter));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

SubagentRecord mk(const std::string& parent, const std::string& description,
                   const std::string& brief = {}) {
    SubagentRecord r;
    r.parent_session = parent;
    r.description    = description;
    r.brief_sha      = brief;
    return r;
}

/* ------------------------------------------------------------------------- */

bool test_spawn_report_consume() {
    const fs::path dir = scratch_dir();
    SubagentLedger ledger;
    std::string    err;
    CHECK(ledger.open((dir / "sa.db").string(), err), "ledger opens");
    CHECK(ledger.is_open() && !ledger.is_readonly(), "writable by default");

    const std::string id = ledger.spawn(mk("parent-1", "summarize the diff"), err);
    CHECK(!id.empty(), "spawn returns an id");
    CHECK(id.rfind("sa_", 0) == 0, "auto id is prefixed");

    SubagentRecord rec;
    CHECK(ledger.get(id, rec), "row is readable");
    CHECK(rec.state == "spawned", "fresh child is spawned");
    CHECK(rec.brief_sha.size() == 64, "brief sha is derived when empty");
    CHECK(rec.spawned_ns != 0, "spawn timestamp is filled");
    CHECK(rec.ended_ns == 0, "no end timestamp yet");

    CHECK(ledger.report(id, "patch applied and tested", 111, err), "report attaches");
    CHECK(ledger.get(id, rec), "row still readable");
    CHECK(rec.state == "reported", "state is reported");
    CHECK(rec.result_summary == "patch applied and tested", "summary round-trips");
    CHECK(rec.ended_ns == 111, "end timestamp round-trips");
    CHECK(ledger.orphaned().size() == 1, "an unreviewed report is an orphan");

    CHECK(ledger.parent_decision(id, true, "", err), "parent consumes the report");
    CHECK(ledger.get(id, rec), "row readable after consume");
    CHECK(rec.state == "consumed", "state is consumed");
    CHECK(ledger.orphaned().empty(), "consumed report is no longer an orphan");

    err.clear();
    CHECK(!ledger.parent_decision(id, true, "", err), "second decision is refused");
    CHECK(err.find("already-decided") != std::string::npos, "refusal is typed");

    std::string rerr;
    const SubagentReceipt rcpt = ledger.receipt(id, rerr);
    CHECK(rerr.empty(), "receipt succeeds");
    CHECK(rcpt.id == id && rcpt.state == "consumed", "receipt carries the row");
    CHECK(rcpt.decision == "consume", "receipt records the decision");
    CHECK(rcpt.reason.empty(), "consume has no reason");
    CHECK(rcpt.sha256.size() == 64, "receipt is self-hashed");
    CHECK(ledger.receipt(id, rerr).sha256 == rcpt.sha256, "receipt hash is deterministic");

    /* Failed path: a child that never produced a usable report. */
    const std::string fid = ledger.spawn(mk("parent-1", "flaky child"), err);
    CHECK(ledger.fail(fid, "compile error", 222, err), "fail records a reason");
    CHECK(ledger.get(fid, rec) && rec.state == "failed", "state is failed");
    CHECK(ledger.receipt(fid, rerr).decision == "fail", "receipt records the failure");
    CHECK(ledger.receipt(fid, rerr).reason == "compile error", "failure reason is kept");
    CHECK(!ledger.report(fid, "late", 0, err), "a failed child cannot report");
    CHECK(err.find("bad-state") != std::string::npos, "report refusal is typed");

    ledger.close();
    CHECK(!ledger.is_open(), "close releases the handle");
    return true;
}

bool test_unconsumed_report_is_orphan() {
    const fs::path dir = scratch_dir();
    SubagentLedger ledger;
    std::string    err;
    CHECK(ledger.open((dir / "orphan.db").string(), err), "ledger opens");

    const std::string a = ledger.spawn(mk("parent-1", "brief A"), err);
    const std::string b = ledger.spawn(mk("parent-1", "brief B"), err);
    const std::string c = ledger.spawn(mk("parent-2", "brief C"), err);
    CHECK(ledger.report(a, "A done", 10, err), "A reports");
    CHECK(ledger.report(b, "B done", 20, err), "B reports");
    CHECK(ledger.report(c, "C done", 30, err), "C reports");

    const auto orphans = ledger.orphaned();
    CHECK(orphans.size() == 3, "all three reports are orphans");
    CHECK(orphans[0].id == a && orphans[1].id == b && orphans[2].id == c,
          "orphans are oldest first");

    CHECK(ledger.parent_decision(a, true, "", err), "consume A");
    CHECK(ledger.parent_decision(b, false, "answer is wrong", err), "reject B");
    const auto left = ledger.orphaned();
    CHECK(left.size() == 1 && left[0].id == c, "only the undecided report remains");
    return true;
}

bool test_rejection_recorded() {
    const fs::path dir = scratch_dir();
    SubagentLedger ledger;
    std::string    err;
    CHECK(ledger.open((dir / "reject.db").string(), err), "ledger opens");

    const std::string id = ledger.spawn(mk("parent-1", "risky brief"), err);
    err.clear();
    CHECK(!ledger.parent_decision(id, false, "too risky", err),
          "reject before a report is refused");
    CHECK(err.find("bad-state:spawned") != std::string::npos, "refusal names the state");

    CHECK(ledger.report(id, "done", 5, err), "report attaches");
    err.clear();
    CHECK(!ledger.parent_decision(id, false, "", err), "reject needs a reason");
    CHECK(err.find("reason-required") != std::string::npos, "reason refusal is typed");

    CHECK(ledger.parent_decision(id, false, "unverified claim", err), "reject succeeds");
    SubagentRecord rec;
    CHECK(ledger.get(id, rec) && rec.state == "rejected", "state is rejected");

    std::string rerr;
    const SubagentReceipt rcpt = ledger.receipt(id, rerr);
    CHECK(rcpt.decision == "reject", "receipt records the rejection");
    CHECK(rcpt.reason == "unverified claim", "rejection reason is kept");
    CHECK(ledger.orphaned().empty(), "a rejected report is not an orphan");
    return true;
}

bool test_dedupe() {
    const fs::path dir = scratch_dir();
    SubagentLedger ledger;
    std::string    err;
    CHECK(ledger.open((dir / "dedupe.db").string(), err), "ledger opens");

    const std::string first = ledger.spawn(mk("parent-1", "same brief"), err);
    const std::string again = ledger.spawn(mk("parent-1", "same brief"), err);
    CHECK(first == again, "same parent + brief dedupes to one child");
    CHECK(ledger.size() == 1, "dedupe wrote nothing");

    const std::string other_parent = ledger.spawn(mk("parent-2", "same brief"), err);
    CHECK(other_parent != first, "a different parent is a different spawn");
    CHECK(ledger.size() == 2, "second parent adds a row");

    const std::string explicit_sha(64, 'c');
    const std::string e1 = ledger.spawn(mk("parent-1", "desc one", explicit_sha), err);
    const std::string e2 = ledger.spawn(mk("parent-1", "desc two", explicit_sha), err);
    CHECK(e1 == e2, "an explicit brief sha dedupes regardless of description");
    CHECK(ledger.size() == 3, "explicit dedupe wrote nothing");

    const std::string other = ledger.spawn(mk("parent-1", "different brief"), err);
    CHECK(other != first, "a different brief is a new child");
    CHECK(ledger.size() == 4, "new brief adds a row");
    return true;
}

bool test_persistence() {
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "persist.db";

    std::string keep;
    std::string open_orphan;
    {
        SubagentLedger ledger;
        std::string    err;
        CHECK(ledger.open(db.string(), err), "seed opens");
        keep = ledger.spawn(mk("parent-1", "consumed brief"), err);
        open_orphan = ledger.spawn(mk("parent-1", "pending brief"), err);
        CHECK(ledger.report(keep, "done", 7, err), "seed reports");
        CHECK(ledger.parent_decision(keep, true, "", err), "seed consumes");
        CHECK(ledger.report(open_orphan, "waiting", 8, err), "seed leaves one reported");
        ledger.close();
    }

    SubagentLedger reopened;
    std::string    err;
    CHECK(reopened.open(db.string(), err), "reopens");
    CHECK(reopened.size() == 2, "rows survive reopen");
    SubagentRecord rec;
    CHECK(reopened.get(keep, rec) && rec.state == "consumed", "consumed state persists");
    CHECK(reopened.get(open_orphan, rec) && rec.state == "reported",
          "reported state persists");
    CHECK(reopened.orphaned().size() == 1 && reopened.orphaned()[0].id == open_orphan,
          "orphan query persists");
    CHECK(reopened.receipt(keep, err).decision == "consume", "receipt survives reopen");
    reopened.close();

    SubagentLedger ro;
    CHECK(ro.open_readonly(db.string(), err), "read-only open succeeds");
    CHECK(ro.is_readonly(), "mode is read-only");
    CHECK(ro.size() == 2, "read-only sees the rows");
    err.clear();
    CHECK(ro.spawn(mk("parent-1", "nope"), err).empty(), "spawn is refused and returns nothing");
    CHECK(err.find("read-only") != std::string::npos, "refusal is typed");
    ro.close();
    return true;
}

bool test_open_failures() {
    SubagentLedger ledger;
    std::string    err;
    CHECK(!ledger.open("/nonexistent-cyber-dir/sa.db", err), "unwritable path fails");
    CHECK(!err.empty(), "open failure is reported");
    CHECK(!ledger.is_open(), "failed open leaves the ledger closed");
    return true;
}

/* ------------------------------------------------------------------------- */
/* Exhaustive 6-gate delegation ledger                                        */
/* ------------------------------------------------------------------------- */

/* Every gate satisfied: depth 1, room under the ceiling, a child scope inside
 * the parent's, a sliced budget, a lease that expires first, and a handoff of
 * one cell to a new single writer. */
SubagentDelegationRequest valid_delegation_request() {
    SubagentDelegationRequest req;
    req.parent_session_id       = "sess-parent";
    req.child_session_id        = "sess-child";
    req.nesting_depth           = 1;
    req.active_children         = 1;
    req.max_children            = 4;
    req.parent_owned_paths      = {"/repo/src"};
    req.child_owned_paths       = {"/repo/src/a.cpp"};
    req.parent_budget           = 4096;
    req.child_budget            = 1024;
    req.parent_lease_expiry_ns  = 2'000'000;
    req.child_lease_expiry_ns   = 1'000'000;
    req.parent_cell_fence       = "tile0:cell7:writer-parent";
    req.child_cell_fence        = "tile0:cell7:writer-child";
    return req;
}

bool all_gates_enforced(const SubagentDelegationReceipt& receipt) {
    return std::all_of(receipt.gates.begin(), receipt.gates.end(),
                       [](const DelegationGate& gate) {
                           return gate.state == GateVerdict::Enforced;
                       });
}

bool test_delegation_six_gates_always_reported() {
    static_assert(kDelegationGateCount == 6, "the delegation record is fixed at six gates");

    const auto fresh = unevaluated_delegation_gates();
    CHECK(fresh.size() == kDelegationGateCount, "six unevaluated gates");
    for (std::size_t i = 0; i < fresh.size(); ++i) {
        CHECK(fresh[i].gate_name == delegation_gate_name(i), "gate names are stable");
        CHECK(fresh[i].state == GateVerdict::Unavailable, "an unevaluated gate is Unavailable");
        CHECK(fresh[i].reason ==
                  "NODATA:gate-not-evaluated:" + std::string(delegation_gate_name(i)),
              "an unevaluated gate carries a literal NODATA reason");
    }

    /* An empty request still reports all six gates: none is silently omitted
     * or silently defaulted to a pass. */
    SubagentDelegationRequest req;
    req.parent_session_id = "p";
    req.child_session_id  = "c";
    const SubagentDelegationReceipt receipt = evaluate_subagent_delegation(req);
    CHECK(receipt.gates.size() == kDelegationGateCount, "six gates are always present");
    for (std::size_t i = 0; i < receipt.gates.size(); ++i) {
        const DelegationGate& gate = receipt.gates[i];
        CHECK(gate.gate_name == delegation_gate_name(i), "every gate is named");
        CHECK(gate.state == GateVerdict::Enforced || gate.state == GateVerdict::Unavailable ||
                  gate.state == GateVerdict::Refused,
              "every gate has an explicit verdict");
        if (gate.state != GateVerdict::Enforced) {
            CHECK(!gate.reason.empty(), "a non-passing gate explains itself");
        }
        if (gate.state == GateVerdict::Unavailable) {
            CHECK(gate.reason.rfind("NODATA:", 0) == 0,
                  "Unavailable is a NODATA reason, never a silent pass");
        }
    }
    const std::string summary = delegation_gate_summary(receipt);
    for (std::size_t i = 0; i < kDelegationGateCount; ++i) {
        CHECK(summary.find(std::string(delegation_gate_name(i)) + "=") != std::string::npos,
              "the summary records every gate");
    }
    std::string why;
    CHECK(!valid_delegation_receipt(receipt, &why), "an incomplete delegation is invalid");
    CHECK(!why.empty(), "the refusal is typed");
    return true;
}

bool test_delegation_depth_cap() {
    for (const std::uint8_t depth : {std::uint8_t{1}, std::uint8_t{2}}) {
        SubagentDelegationRequest req = valid_delegation_request();
        req.nesting_depth             = depth;
        const auto receipt            = evaluate_subagent_delegation(req);
        CHECK(receipt.gates[0].state == GateVerdict::Enforced,
              "a depth inside 1..2 is enforced");
        CHECK(all_gates_enforced(receipt), "a fully-specified delegation enforces all six");
        std::string why;
        CHECK(valid_delegation_receipt(receipt, &why), "the receipt validates");
    }
    for (const std::uint8_t depth : {std::uint8_t{0}, std::uint8_t{3}, std::uint8_t{9}}) {
        SubagentDelegationRequest req = valid_delegation_request();
        req.nesting_depth             = depth;
        const auto receipt            = evaluate_subagent_delegation(req);
        CHECK(receipt.gates[0].state == GateVerdict::Refused,
              "a depth outside 1..2 is refused");
        CHECK(receipt.gates[0].reason.rfind("RED:", 0) == 0, "the refusal is RED");
        std::string why;
        CHECK(!valid_delegation_receipt(receipt, &why), "an over-deep receipt is invalid");
        CHECK(why.find("depth") != std::string::npos, "the refusal names depth");
    }
    return true;
}

bool test_delegation_budget_and_lease_chains() {
    {
        SubagentDelegationRequest req = valid_delegation_request();
        req.child_budget              = req.parent_budget + 1;
        const auto receipt            = evaluate_subagent_delegation(req);
        CHECK(receipt.gates[3].state == GateVerdict::Refused,
              "a child budget above its parent's is refused");
        CHECK(receipt.gates[3].reason.find("budget-exceeds-parent") != std::string::npos,
              "the refusal names the budget chain");
    }
    {
        SubagentDelegationRequest req = valid_delegation_request();
        req.child_budget              = req.parent_budget; /* equal is the boundary */
        const auto receipt            = evaluate_subagent_delegation(req);
        CHECK(receipt.gates[3].state == GateVerdict::Enforced,
              "an equal child budget is allowed");
    }
    {
        SubagentDelegationRequest req = valid_delegation_request();
        req.parent_budget             = 0;
        const auto receipt            = evaluate_subagent_delegation(req);
        CHECK(receipt.gates[3].state == GateVerdict::Unavailable,
              "an unknown parent budget is Unavailable, never a pass");
        CHECK(receipt.gates[3].reason.rfind("NODATA:", 0) == 0, "the reason is NODATA");
    }
    {
        SubagentDelegationRequest req = valid_delegation_request();
        req.child_lease_expiry_ns     = req.parent_lease_expiry_ns + 1;
        const auto receipt            = evaluate_subagent_delegation(req);
        CHECK(receipt.gates[4].state == GateVerdict::Refused,
              "a child lease outliving its parent is refused");
        CHECK(receipt.gates[4].reason.find("lease-exceeds-parent") != std::string::npos,
              "the refusal names the lease chain");
    }
    {
        SubagentDelegationRequest req = valid_delegation_request();
        req.child_lease_expiry_ns     = req.parent_lease_expiry_ns;
        const auto receipt            = evaluate_subagent_delegation(req);
        CHECK(receipt.gates[4].state == GateVerdict::Enforced,
              "an equal lease expiry is allowed");
    }
    {
        /* The receipt hash binds the gate verdicts: a forged gate is caught. */
        const auto receipt    = evaluate_subagent_delegation(valid_delegation_request());
        auto       tampered   = receipt;
        tampered.gates[3].reason = "forged";
        std::string why;
        CHECK(!valid_delegation_receipt(tampered, &why), "a tampered receipt is invalid");
        CHECK(why.find("receipt-sha-mismatch") != std::string::npos,
              "the tamper is caught by the receipt hash");
    }
    return true;
}

void print_orphan_table() {
    const fs::path dir = scratch_dir();
    SubagentLedger ledger;
    std::string    err;
    if (!ledger.open((dir / "report.db").string(), err)) return;
    const std::string a = ledger.spawn(mk("sess-alpha", "patch parser"), err);
    const std::string b = ledger.spawn(mk("sess-alpha", "audit allocator"), err);
    const std::string c = ledger.spawn(mk("sess-beta", "profile hot loop"), err);
    ledger.report(a, "parser patched", 100, err);
    ledger.report(b, "allocator audited", 200, err);
    ledger.report(c, "hot loop profiled", 300, err);
    ledger.parent_decision(a, true, "", err);
    /* b and c are left reported on purpose. */

    std::cout << "\nORPHANED SUBAGENT REPORTS\n";
    std::cout << "| id | parent_session | state | description | brief_sha | spawned_ns |\n";
    std::cout << "|---|---|---|---|---|---|\n";
    for (const auto& r : ledger.orphaned()) {
        std::cout << "| " << r.id << " | " << r.parent_session << " | " << r.state << " | "
                  << r.description << " | " << r.brief_sha.substr(0, 16) << " | "
                  << r.spawned_ns << " |\n";
    }
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"spawn_report_consume", test_spawn_report_consume},
        {"unconsumed_report_is_orphan", test_unconsumed_report_is_orphan},
        {"rejection_recorded", test_rejection_recorded},
        {"dedupe", test_dedupe},
        {"persistence", test_persistence},
        {"open_failures", test_open_failures},
        {"delegation_six_gates_always_reported", test_delegation_six_gates_always_reported},
        {"delegation_depth_cap", test_delegation_depth_cap},
        {"delegation_budget_and_lease_chains", test_delegation_budget_and_lease_chains},
    };

    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_tests_passed;
    }
    print_orphan_table();
    std::cout << "tests_passed=" << g_tests_passed << " tests_failed=" << g_tests_failed << "\n";
    return g_tests_failed == 0 ? 0 : 1;
}
