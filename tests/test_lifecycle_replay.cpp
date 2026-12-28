/*
 * Focused contract tests for src/control/lifecycle_replay.cpp:
 *   - TaskLifecycleManager  (EXECUTING pid vs VERIFYING verifier ownership)
 *   - EntropyLoopGuard      (deterministic repetition collapse)
 *   - LamportEventLog       (hash-chained append + deterministic replay)
 *
 * The replay tests are idempotent by construction: replay() is const, so the
 * same event range replayed twice must produce byte-identical results and must
 * not grow or mutate the log.  An unknown event verb is opaque payload and is
 * preserved, never silently dropped; an unknown task id is a typed absence
 * (std::nullopt) and an illegal transition is a typed refusal (false).
 */

#include "cyber/control.hpp"

#include <cstdint>
#include <functional>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_failed;                                                               \
            return false;                                                             \
        }                                                                             \
    } while (0)

using cyber::control::EntropyLoopGuard;
using cyber::control::LamportEvent;
using cyber::control::LamportEventLog;
using cyber::control::ManagedTask;
using cyber::control::ReplayResult;
using cyber::control::ReplayStatus;
using cyber::control::TaskLifecycleManager;
using cyber::control::TaskLifecycleState;

std::string serialize_task(const ManagedTask& t) {
    return t.task_id + "|" + std::to_string(static_cast<int>(t.state)) + "|" +
           std::to_string(t.worker_pid) + "|" + std::to_string(t.verifier_tid) + "|" +
           std::to_string(t.last_verifier_heartbeat_ns) + "|" + t.result_sha256;
}

std::string serialize_event(const LamportEvent& e) {
    return std::to_string(e.lamport_seq) + "|" + std::to_string(e.ts_ns) + "|" + e.prev_sha256 +
           "|" + e.event_sha256 + "|" + e.actor + "|" + e.verb + "|" + e.payload;
}

std::string serialize_replay(const ReplayResult& r) {
    std::string out = std::to_string(static_cast<int>(r.status)) + "|" + r.status_code + "|" +
                      std::to_string(r.replayed_count) + "|" + std::to_string(r.diverged_seq) +
                      "|" + r.final_checkpoint_sha + "|" + r.diagnostic;
    for (const LamportEvent& e : r.replayed_events) out += "\n" + serialize_event(e);
    return out;
}

/* ------------------------------------------------------------ lifecycle */

bool test_lifecycle_happy_path() {
    TaskLifecycleManager mgr;
    CHECK(mgr.start_executing("task-1", 4242), "start_executing accepts a positive pid");
    auto t = mgr.get_task("task-1");
    CHECK(t.has_value() && t->state == TaskLifecycleState::EXECUTING, "task is EXECUTING");
    CHECK(t->worker_pid == 4242 && t->verifier_tid == 0, "executing owns the worker pid only");

    CHECK(mgr.transition_to_verifying("task-1", 77, 1000), "EXECUTING -> VERIFYING");
    t = mgr.get_task("task-1");
    CHECK(t->state == TaskLifecycleState::VERIFYING && t->verifier_tid == 77,
          "verifying owns the verifier tid");
    CHECK(t->last_verifier_heartbeat_ns == 1000, "transition records the heartbeat time");

    CHECK(mgr.heartbeat_verifier("task-1", 77, 1500), "owning verifier can heartbeat");
    CHECK(!mgr.heartbeat_verifier("task-1", 78, 1500), "a foreign tid cannot heartbeat");
    CHECK(mgr.transition_to_committing("task-1", 2000), "VERIFYING -> COMMITTING");
    CHECK(mgr.heartbeat_verifier("task-1", 77, 2100), "COMMITTING still accepts heartbeats");
    CHECK(mgr.transition_to_sealed("task-1", "sha-result", 2200), "COMMITTING -> SEALED");
    t = mgr.get_task("task-1");
    CHECK(t->state == TaskLifecycleState::SEALED && t->result_sha256 == "sha-result",
          "sealed carries the result sha");
    return true;
}

bool test_lifecycle_input_validation() {
    TaskLifecycleManager mgr;
    CHECK(!mgr.start_executing("", 1), "empty task id is refused");
    CHECK(!mgr.start_executing("t", 0), "pid 0 is refused");
    CHECK(!mgr.start_executing("t", -5), "negative pid is refused");
    CHECK(!mgr.transition_to_verifying("missing", 1, 0), "unknown task cannot start verifying");
    CHECK(!mgr.transition_to_committing("missing", 0), "unknown task cannot commit");
    CHECK(!mgr.transition_to_sealed("missing", "sha", 0), "unknown task cannot seal");
    CHECK(!mgr.heartbeat_verifier("missing", 1, 0), "unknown task cannot heartbeat");

    CHECK(mgr.start_executing("t", 1), "valid start");
    CHECK(!mgr.transition_to_verifying("t", 0, 0), "verifier tid 0 is refused");
    CHECK(mgr.transition_to_verifying("t", 5, 0), "valid transition");
    CHECK(!mgr.transition_to_sealed("t", "", 0), "an empty result sha cannot seal");
    CHECK(mgr.get_task("t")->state == TaskLifecycleState::VERIFYING,
          "refused seal leaves the state untouched");
    return true;
}

bool test_watchdog_ownership_split() {
    const auto dead_pid = [](int32_t) { return false; };
    const auto live_pid = [](int32_t) { return true; };

    /* EXECUTING: the worker pid is monitored and a dead pid is reaped once. */
    TaskLifecycleManager exec_mgr;
    CHECK(exec_mgr.start_executing("exec", 999), "start executing");
    CHECK(exec_mgr.poll_watchdogs(0, live_pid) == 0, "live worker is not reaped");
    CHECK(exec_mgr.poll_watchdogs(0, dead_pid) == 1, "dead worker is reaped");
    CHECK(exec_mgr.stale_pid_reaps() == 1, "one stale-pid reap counted");
    CHECK(exec_mgr.poll_watchdogs(0, dead_pid) == 0, "a reaped task is never re-reaped");
    CHECK(exec_mgr.stale_pid_reaps() == 1, "the counter does not double count");

    /* VERIFYING: the worker pid is dead, but only the verifier heartbeat matters. */
    TaskLifecycleManager mgr(1000 /* timeout ns */);
    CHECK(mgr.start_executing("verify", 123), "start executing");
    CHECK(mgr.transition_to_verifying("verify", 7, 100), "start verifying");
    CHECK(mgr.poll_watchdogs(200, dead_pid) == 0,
          "a dead worker pid must never reap a VERIFYING task");
    CHECK(mgr.stale_pid_reaps() == 0, "no stale-pid reap during VERIFYING");

    /* Exactly at the timeout is still alive; one nanosecond past it fails once. */
    CHECK(mgr.poll_watchdogs(100 + 1000, dead_pid) == 0, "heartbeat age == timeout is alive");
    CHECK(mgr.verifier_timeouts() == 0, "no timeout at the boundary");
    CHECK(mgr.poll_watchdogs(100 + 1001, dead_pid) == 1, "heartbeat age > timeout fails");
    CHECK(mgr.verifier_timeouts() == 1, "one verifier timeout counted");
    CHECK(mgr.get_task("verify")->state == TaskLifecycleState::FAILED, "task is FAILED");
    CHECK(mgr.poll_watchdogs(100 + 9999, dead_pid) == 0, "a FAILED task is never re-reaped");
    CHECK(mgr.verifier_timeouts() == 1, "the timeout counter does not double count");

    /* A fresh heartbeat keeps the same task alive past the old deadline. */
    TaskLifecycleManager hb_mgr(1000);
    CHECK(hb_mgr.start_executing("hb", 1), "start");
    CHECK(hb_mgr.transition_to_verifying("hb", 3, 0), "verify at 0");
    CHECK(hb_mgr.heartbeat_verifier("hb", 3, 900), "heartbeat");
    CHECK(hb_mgr.poll_watchdogs(1500, dead_pid) == 0, "heartbeat renews the deadline");
    return true;
}

bool test_lifecycle_deterministic_and_idempotent() {
    const auto drive = []() {
        TaskLifecycleManager m;
        m.start_executing("t", 11);
        m.transition_to_verifying("t", 22, 5);
        m.heartbeat_verifier("t", 22, 6);
        m.transition_to_committing("t", 7);
        m.transition_to_sealed("t", "abc", 8);
        return serialize_task(*m.get_task("t"));
    };
    CHECK(drive() == drive(), "same event sequence => identical task state");

    TaskLifecycleManager mgr;
    CHECK(mgr.start_executing("t", 11), "start");
    CHECK(mgr.transition_to_verifying("t", 22, 5), "verify");
    const std::string once = serialize_task(*mgr.get_task("t"));
    CHECK(!mgr.transition_to_verifying("t", 22, 6), "replaying the same event is refused");
    CHECK(!mgr.transition_to_verifying("t", 99, 7), "a second verifier cannot take over");
    CHECK(serialize_task(*mgr.get_task("t")) == once, "the refused replay changes nothing");

    CHECK(mgr.transition_to_committing("t", 8), "commit");
    CHECK(!mgr.transition_to_committing("t", 9), "commit replay is refused");
    CHECK(mgr.transition_to_sealed("t", "sha", 10), "seal");
    CHECK(!mgr.transition_to_sealed("t", "sha2", 11), "SEALED is terminal");
    CHECK(mgr.get_task("t")->result_sha256 == "sha", "the first seal receipt is preserved");
    return true;
}

bool test_unknown_task_is_typed_absence() {
    TaskLifecycleManager mgr;
    CHECK(!mgr.get_task("never-seen").has_value(), "unknown task is nullopt, not a default task");
    CHECK(!mgr.get_task("").has_value(), "empty id is nullopt");
    return true;
}

bool test_start_never_clobbers() {
    TaskLifecycleManager mgr;
    CHECK(mgr.start_executing("t", 10), "first start");
    CHECK(mgr.transition_to_verifying("t", 9, 100), "start verifying");
    CHECK(mgr.heartbeat_verifier("t", 9, 150), "heartbeat");
    CHECK(!mgr.start_executing("t", 11), "a live task id is never reset to EXECUTING");
    auto t = mgr.get_task("t");
    CHECK(t->state == TaskLifecycleState::VERIFYING, "verifying state is preserved");
    CHECK(t->verifier_tid == 9 && t->worker_pid == 10, "ownership is preserved");
    CHECK(t->last_verifier_heartbeat_ns == 150, "heartbeat is preserved");

    CHECK(mgr.transition_to_sealed("t", "sha", 200), "the original owner can still seal");
    CHECK(!mgr.start_executing("t", 12), "a sealed receipt is never overwritten");
    CHECK(mgr.get_task("t")->state == TaskLifecycleState::SEALED, "sealed is terminal");
    CHECK(mgr.get_task("t")->result_sha256 == "sha", "the seal receipt survives");
    return true;
}

/* -------------------------------------------------------------- entropy */

bool test_entropy_guard() {
    const std::string repeated = "wait wait wait wait wait wait wait wait";
    const std::string rich =
        "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu";

    CHECK(EntropyLoopGuard::shannon_bits_per_token(repeated) ==
              EntropyLoopGuard::shannon_bits_per_token(repeated),
          "entropy is deterministic");
    CHECK(EntropyLoopGuard::shannon_bits_per_token("") == 0.0, "empty block has zero entropy");
    CHECK(EntropyLoopGuard::shannon_bits_per_token("     ") == 0.0,
          "whitespace-only block has zero tokens");
    CHECK(EntropyLoopGuard::shannon_bits_per_token(rich) > 3.0, "rich text is high entropy");
    CHECK(EntropyLoopGuard::shannon_bits_per_token(repeated) <= 1.25,
          "repeated text is low entropy");

    EntropyLoopGuard a(12, 1.25);
    EntropyLoopGuard b(12, 1.25);
    for (int i = 0; i < 11; ++i) {
        CHECK(!a.observe_block(repeated), "no collapse before the threshold");
        b.observe_block(repeated);
    }
    CHECK(a.consecutive_low_entropy_repeats() == 11, "eleven consecutive repeats");
    CHECK(a.observe_block(repeated) && a.collapsed(), "collapse on the twelfth repeat");
    CHECK(b.observe_block(repeated) && b.collapsed(), "the twin guard collapses identically");
    CHECK(a.consecutive_low_entropy_repeats() == b.consecutive_low_entropy_repeats(),
          "both guards report the same count");

    EntropyLoopGuard g(12, 1.25);
    for (int i = 0; i < 20; ++i) CHECK(!g.observe_block(rich), "rich text never collapses");

    /* A different low-entropy block restarts the run at one. */
    EntropyLoopGuard mixed(3, 1.25);
    CHECK(!mixed.observe_block(repeated), "first block");
    CHECK(!mixed.observe_block(repeated), "second block");
    CHECK(!mixed.observe_block("so so so so"), "a different block resets the run");
    CHECK(mixed.consecutive_low_entropy_repeats() == 1, "run restarted at one");
    CHECK(!mixed.observe_block("so so so so"), "same new block again");
    CHECK(mixed.observe_block("so so so so") && mixed.collapsed(),
          "three of the new block collapse at threshold three");

    mixed.reset();
    CHECK(!mixed.collapsed() && mixed.consecutive_low_entropy_repeats() == 0,
          "reset clears the latch");
    return true;
}

/* -------------------------------------------------------------- lamport */

bool test_lamport_append() {
    CHECK(LamportEventLog::genesis_sha256() == std::string(64, '0'),
          "genesis is sixty-four zeros");
    LamportEventLog empty;
    CHECK(empty.head_sha256() == LamportEventLog::genesis_sha256(),
          "empty log head is genesis");
    CHECK(empty.size() == 0, "empty log size");

    LamportEventLog a;
    LamportEventLog b;
    const LamportEvent ea = a.append("actor", "VERB", "payload", 12345);
    const LamportEvent eb = b.append("actor", "VERB", "payload", 12345);
    CHECK(ea.lamport_seq == 1, "lamport sequence starts at one");
    CHECK(ea.ts_ns == 12345, "explicit timestamp is kept");
    CHECK(ea.prev_sha256 == LamportEventLog::genesis_sha256(), "first prev is genesis");
    CHECK(ea.event_sha256 == eb.event_sha256, "same input twice => identical event sha");
    CHECK(ea.event_sha256 == LamportEventLog::compute_event_sha256(
                                1, 12345, LamportEventLog::genesis_sha256(), "actor", "VERB",
                                "payload"),
          "event sha is recomputable");

    const LamportEvent second = a.append("actor", "VERB2", "p2", 12346);
    CHECK(second.lamport_seq == 2, "sequence advances");
    CHECK(second.prev_sha256 == ea.event_sha256, "chain links to the previous sha");
    CHECK(a.head_sha256() == second.event_sha256, "head is the last event sha");
    CHECK(a.size() == 2, "size tracks appended events");
    return true;
}

bool test_lamport_replay_idempotent() {
    LamportEventLog log;
    for (uint64_t i = 1; i <= 64; ++i) {
        log.append("cyberd", "STATE_TRANSITION", "payload_" + std::to_string(i),
                   1'000'000 + i * 1000);
    }
    const size_t size_before = log.size();
    const std::string head_before = log.head_sha256();

    const ReplayResult r1 = log.replay(10, 20);
    const ReplayResult r2 = log.replay(10, 20);
    CHECK(r1.status == ReplayStatus::OK && r1.status_code == "OK", "range replay succeeds");
    CHECK(r1.replayed_count == 11, "inclusive range count");
    CHECK(r1.replayed_events.size() == 11, "all events returned");
    CHECK(r1.replayed_events.front().lamport_seq == 10 &&
              r1.replayed_events.back().lamport_seq == 20,
          "range endpoints are exact");
    CHECK(serialize_replay(r1) == serialize_replay(r2), "replaying twice is byte-identical");
    CHECK(log.size() == size_before, "replay never appends");
    CHECK(log.head_sha256() == head_before, "replay never mutates the chain");

    const ReplayResult full1 = log.replay(1, 64, head_before);
    const ReplayResult full2 = log.replay(1, 64, head_before);
    CHECK(full1.status == ReplayStatus::OK && full1.replayed_count == 64,
          "full replay succeeds");
    CHECK(full1.final_checkpoint_sha == head_before, "checkpoint is the head");
    CHECK(serialize_replay(full1) == serialize_replay(full2), "full replay is deterministic");
    return true;
}

bool test_lamport_unknown_verb_preserved() {
    LamportEventLog log;
    log.append("cyberd", "KNOWN_EVENT", "{}", 1);
    const LamportEvent unknown = log.append("cyberd", "TOTALLY_UNKNOWN_EVENT_KIND", "{\"x\":1}", 2);
    log.append("cyberd", "KNOWN_EVENT", "{}", 3);

    const ReplayResult r = log.replay(1, 3);
    CHECK(r.status == ReplayStatus::OK, "replay with an unknown verb still succeeds");
    CHECK(r.replayed_events.size() == 3, "the unknown event is not dropped");
    CHECK(r.replayed_events[1].verb == "TOTALLY_UNKNOWN_EVENT_KIND",
          "unknown verb is preserved verbatim");
    CHECK(r.replayed_events[1].event_sha256 == unknown.event_sha256,
          "unknown event keeps its hash");
    CHECK(r.replayed_events[1].payload == "{\"x\":1}", "unknown event keeps its payload");
    return true;
}

bool test_lamport_typed_failures() {
    LamportEventLog empty;
    ReplayResult r = empty.replay(1, 1);
    CHECK(r.status == ReplayStatus::INVALID_RANGE && r.status_code == "INVALID_RANGE",
          "empty log is a typed INVALID_RANGE");
    CHECK(!r.diagnostic.empty(), "INVALID_RANGE carries a diagnostic");

    LamportEventLog log;
    for (int i = 0; i < 5; ++i) log.append("a", "V", "p", static_cast<uint64_t>(i + 1));

    r = log.replay(0, 1);
    CHECK(r.status == ReplayStatus::INVALID_RANGE, "from_seq 0 is refused");
    r = log.replay(3, 2);
    CHECK(r.status == ReplayStatus::INVALID_RANGE, "to_seq < from_seq is refused");
    r = log.replay(1, 6);
    CHECK(r.status == ReplayStatus::INVALID_RANGE && r.replayed_events.empty(),
          "a range past the log tail is refused and returns no events");
    r = log.replay(6, 6);
    CHECK(r.status == ReplayStatus::INVALID_RANGE, "a range starting past the tail is refused");

    /* Corrupted prev link: the very event that breaks the chain is reported. */
    LamportEventLog broken_link;
    for (int i = 0; i < 3; ++i) broken_link.append("a", "V", "p", static_cast<uint64_t>(i + 1));
    broken_link.mutable_events_for_test()[1].prev_sha256 =
        std::string(64, 'f');
    r = broken_link.replay(1, 3);
    CHECK(r.status == ReplayStatus::RESUME_DIVERGED && r.status_code == "RESUME_DIVERGED",
          "a broken prev link diverges");
    CHECK(r.diverged_seq == 2, "divergence is attributed to the broken event");

    /* Corrupted event body: recomputed sha no longer matches. */
    LamportEventLog broken_body;
    for (int i = 0; i < 3; ++i) broken_body.append("a", "V", "p", static_cast<uint64_t>(i + 1));
    broken_body.mutable_events_for_test()[2].payload = "tampered";
    r = broken_body.replay(1, 3);
    CHECK(r.status == ReplayStatus::RESUME_DIVERGED && r.diverged_seq == 3,
          "a tampered payload diverges at its own sequence");

    /* Wrong expected checkpoint: the range replays but fails the checkpoint. */
    LamportEventLog checkpoint;
    for (int i = 0; i < 3; ++i) checkpoint.append("a", "V", "p", static_cast<uint64_t>(i + 1));
    r = checkpoint.replay(1, 3, std::string(64, 'a'));
    CHECK(r.status == ReplayStatus::RESUME_DIVERGED && r.status_code == "RESUME_DIVERGED",
          "a wrong checkpoint diverges");
    CHECK(r.replayed_events.empty(), "a diverged replay returns no events");
    return true;
}

} // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<bool()>>> tests = {
        {"lifecycle_happy_path", test_lifecycle_happy_path},
        {"lifecycle_input_validation", test_lifecycle_input_validation},
        {"watchdog_ownership_split", test_watchdog_ownership_split},
        {"lifecycle_deterministic_and_idempotent", test_lifecycle_deterministic_and_idempotent},
        {"unknown_task_is_typed_absence", test_unknown_task_is_typed_absence},
        {"start_never_clobbers", test_start_never_clobbers},
        {"entropy_guard", test_entropy_guard},
        {"lamport_append", test_lamport_append},
        {"lamport_replay_idempotent", test_lamport_replay_idempotent},
        {"lamport_unknown_verb_preserved", test_lamport_unknown_verb_preserved},
        {"lamport_typed_failures", test_lamport_typed_failures},
    };
    for (const auto& t : tests) {
        const bool ok = t.second();
        std::cout << (ok ? "[ok] " : "[fail] ") << t.first << "\n";
    }
    std::cout << (g_failed == 0 ? "ALL PASS" : "FAILURES") << " (" << g_failed << ")\n";
    return g_failed == 0 ? 0 : 1;
}
