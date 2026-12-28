/*
 * test_dual_supervisor.cpp - HandoffLedger: exactly-once engine handoff,
 * crash requeue (no task lost), idempotent redelivery and a monotone epoch
 * that never regresses across restart.
 *
 * Plan 30 Law 7 / F05 (engine split). Scratch space: /tmp/opencode.
 */
#include "cyber/dual_supervisor.hpp"

#include "cyber/core.hpp"
#include "cyber/runtime.hpp"
#include "cyber/storage.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::runtime;

/* Defined in src/control/dual_supervisor.cpp. Declared here because
 * dual_supervisor.hpp is not owned by this lane; the integration parent may
 * move it into the header. */
namespace cyber::runtime {
bool await_shutdown_completion(const std::atomic<bool>& done, uint64_t grace_ms);
}

namespace {

int g_checks = 0;
int g_fail   = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        ++g_checks;                                                          \
        if (!(cond)) {                                                       \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";         \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

const std::string& scratch_root() {
    static const std::string root = [] {
        std::error_code ec;
        if (fs::is_directory("/tmp/opencode", ec)) {
            return std::string("/tmp/opencode");
        }
        return fs::temp_directory_path().string();
    }();
    return root;
}

struct TempDb {
    fs::path dir;
    fs::path db;

    TempDb() {
        static std::atomic<unsigned> seq{0};
        dir = fs::path(scratch_root()) / ("w2_dual_" + std::to_string(::getpid()) + "_" +
                                         std::to_string(seq.fetch_add(1)));
        std::error_code ec;
        fs::remove_all(dir, ec);
        fs::create_directories(dir, ec);
        db = dir / "handoff.db";
    }
    ~TempDb() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    TempDb(const TempDb&)            = delete;
    TempDb& operator=(const TempDb&) = delete;

    std::string path() const { return db.string(); }
};

void case_handoff_exactly_once_and_crash_requeue() {
    TempDb tmp;
    cyber::storage::AsyncWalWriter wal(tmp.path());
    EngineHandoffBus              bus(wal);
    HandoffLedger                 ledger(wal, bus);

    constexpr uint32_t kN = 10;
    for (uint32_t i = 0; i < kN; ++i) {
        const std::string id = ledger.publish("task-" + std::to_string(i),
                                             1000 + static_cast<int32_t>(i));
        CHECK(!id.empty());
    }
    CHECK(bus.pending_count() == kN);

    std::vector<std::string> executed;
    auto effect = [&executed](const HandoffEnvelope& env) {
        executed.push_back(env.task_id); /* the counted real side effect */
    };

    /* Engine B claims a batch and "crashes" on the first item: it is claimed
     * (CLAIMED) but never acked. The other two are executed and acked. */
    auto batch = ledger.claim(3);
    CHECK(batch.size() == 3);
    uint32_t crashed = 0;
    for (size_t i = 0; i < batch.size(); ++i) {
        if (i == 0) {
            ++crashed; /* simulate crash mid-handoff: no ack */
            continue;
        }
        CHECK(ledger.execute_once(batch[i], effect) == HandoffExecStatus::Executed);
    }
    CHECK(crashed == 1);
    CHECK(executed.size() == 2);
    CHECK(bus.pending_count() == kN - 3);

    /* Engine A notices the un-acked claim and requeues it. */
    CHECK(ledger.requeue_unacked() == crashed);
    CHECK(bus.pending_count() == kN - 2);

    /* Restarted Engine B drains the rest; no task is lost. */
    uint32_t guard = 0;
    while (bus.pending_count() > 0 && guard++ < 100) {
        auto more = ledger.claim(4);
        if (more.empty()) {
            break;
        }
        for (const auto& env : more) {
            CHECK(ledger.execute_once(env, effect) == HandoffExecStatus::Executed);
        }
    }
    CHECK(bus.pending_count() == 0);

    std::set<std::string> unique(executed.begin(), executed.end());
    CHECK(executed.size() == kN);       /* every task delivered exactly once */
    CHECK(unique.size() == kN);         /* and no task twice */
    CHECK(ledger.stats().executed == kN);
    CHECK(ledger.stats().requeued == crashed);
    CHECK(ledger.stats().duplicates_suppressed == 0);
}

void case_duplicate_redelivery_is_noop() {
    TempDb tmp;
    cyber::storage::AsyncWalWriter wal(tmp.path());
    EngineHandoffBus              bus(wal);
    HandoffLedger                 ledger(wal, bus);

    uint32_t effects = 0;
    auto effect = [&effects](const HandoffEnvelope&) { ++effects; };

    CHECK(!ledger.publish("task-dup", 7).empty());
    auto first = ledger.claim(1);
    CHECK(first.size() == 1);
    CHECK(ledger.execute_once(first[0], effect) == HandoffExecStatus::Executed);
    CHECK(effects == 1);
    CHECK(ledger.is_acked("task-dup"));

    /* Re-deliver the same unit of work under a fresh handoff id. */
    CHECK(!ledger.publish("task-dup", 7).empty());
    auto second = ledger.claim(1);
    CHECK(second.size() == 1);
    CHECK(second[0].task_id == "task-dup");
    CHECK(ledger.execute_once(second[0], effect) ==
          HandoffExecStatus::DuplicateSuppressed);
    CHECK(effects == 1); /* never a double execution */
    CHECK(ledger.stats().duplicates_suppressed == 1);
    CHECK(ledger.stats().executed == 1);

    /* The durable ack survives a reopen of the writer. */
    wal.flush();
    auto ro = wal.open_reader();
    int64_t rows = 0;
    CHECK(ro.query_int64("SELECT COUNT(*) FROM handoff_ack WHERE task_key = 'task-dup';",
                         rows) == SQLITE_OK);
    CHECK(rows == 1);
}

void case_epoch_never_regresses() {
    TempDb tmp;
    {
        cyber::storage::AsyncWalWriter wal(tmp.path());
        EngineHandoffBus              bus(wal);
        HandoffLedger                 ledger(wal, bus);
        CHECK(ledger.epoch() == 0);
        CHECK(ledger.advance_epoch(7) == 7);
        CHECK(ledger.epoch() == 7);
        /* A stale local epoch inside one process is rebased, not applied. */
        CHECK(ledger.advance_epoch(4) == 7);
        CHECK(ledger.epoch() == 7);
    }
    {
        cyber::storage::AsyncWalWriter wal(tmp.path());
        EngineHandoffBus              bus(wal);
        HandoffLedger                 ledger(wal, bus);
        /* Restart hands in a lower local epoch: the durable floor wins. */
        CHECK(ledger.epoch() == 7);
        CHECK(ledger.advance_epoch(3) == 7);
        CHECK(ledger.epoch() == 7);
        /* Forward progress still works. */
        CHECK(ledger.advance_epoch(9) == 9);
        CHECK(ledger.epoch() == 9);
    }
}

/* The bounded-shutdown primitive: completion is observed, and a component
 * that never drains is abandoned at the deadline (never later than grace plus
 * one poll slice), so a SIGTERM can never wait forever. */
void case_shutdown_deadline_is_bounded() {
    using clock = std::chrono::steady_clock;

    std::atomic<bool> already_done{true};
    CHECK(await_shutdown_completion(already_done, 1000));

    std::atomic<bool> late{false};
    std::thread       setter([&late] {
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        late.store(true, std::memory_order_release);
    });
    const auto t0 = clock::now();
    CHECK(await_shutdown_completion(late, 2000));
    const auto late_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t0).count();
    setter.join();
    CHECK(late_ms < 2000);

    std::atomic<bool> never{false};
    const auto        t1 = clock::now();
    CHECK(!await_shutdown_completion(never, 150));
    const auto never_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t1).count();
    CHECK(never_ms >= 150);  /* the deadline was actually waited out */
    CHECK(never_ms < 1500);  /* and the wait is bounded, not the caller's timeout */
}

/* A stop request must drain the supervisor promptly: both engine threads see
 * the shutdown predicate, the current tick completes, and run_forever returns
 * 0 well inside any supervisor grace period. */
void case_supervisor_stop_is_prompt() {
    using clock = std::chrono::steady_clock;
    TempDb tmp;
    cyber::storage::AsyncWalWriter wal(tmp.path());
    ASTScopeLeaseManager           lease_mgr(&wal);
    SupervisorConfig               cfg;
    cfg.tick_interval_ms  = 5;
    cfg.pulse_every_ticks = 1;
    DualEngineSupervisor sup(wal, lease_mgr, cfg);

    std::atomic<uint64_t> ticks_seen{0};
    sup.set_engine_a_callback([&ticks_seen](uint64_t tick, EngineHandoffBus&) {
        ticks_seen.store(tick, std::memory_order_release);
    });
    sup.set_engine_b_callback([](uint64_t, EngineHandoffBus&) {});

    std::atomic<bool> stop{false};
    int               rc = -1;
    const auto        t0 = clock::now();
    std::thread       runner([&] { rc = sup.run_forever(stop, 0); });
    for (int i = 0; i < 2000 && ticks_seen.load(std::memory_order_acquire) < 3; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    CHECK(ticks_seen.load() >= 3);
    stop.store(true, std::memory_order_release);
    runner.join();
    const auto stop_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t0).count();
    CHECK(rc == 0);
    CHECK(sup.stats().last_exit_code == 0);
    CHECK(stop_ms < 5000);
}

} // namespace

int main() {
    case_handoff_exactly_once_and_crash_requeue();
    case_duplicate_redelivery_is_noop();
    case_epoch_never_regresses();
    case_shutdown_deadline_is_bounded();
    case_supervisor_stop_is_prompt();

    if (g_fail == 0) {
        std::printf("test_dual_supervisor: PASS (%d assertions)\n", g_checks);
        return 0;
    }
    std::printf("test_dual_supervisor: %d FAILURE(S) in %d assertions\n", g_fail, g_checks);
    return 1;
}
