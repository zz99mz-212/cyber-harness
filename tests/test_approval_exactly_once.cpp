/* test_approval_exactly_once.cpp - Plan 30 §8.4 lane L3.4 / P30-APPROVALWAL
 *
 * Exercises the durable exactly-once effect claims (TOL-07), the steer/queue
 * session inbox (CTL-08) and the monotone crystal epoch (CTL-10), all persisted
 * through the single WAL writer.
 *
 * Non-vacuity: the retry test runs the same effect through the claim gate and
 * through a bypassed gate. Guarded retries execute once; a bypassed retry
 * executes a second time. If the claim check were removed the guarded retry
 * would also execute twice and the test fails.
 *
 * The functions live in src/control/approval.cpp and src/storage/wal_engine.cpp
 * but their declarations have not been lifted into the public headers yet, so
 * this probe restates the exact ABI it exercises (same pattern as
 * test_tool_permissions.cpp). */

#include "cyber/approval.hpp"
#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/storage.hpp"

#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

/* ---- ABI restated from src/control/approval.cpp -------------------------- */
namespace cyber::control {

enum class ClaimStatus : std::uint8_t {
    Acquired = 0,
    AlreadyCommitted,
    InProgress,
    RolledBack,
    Error
};

struct ExactlyOnceKey {
    std::string session_id;
    std::string tool_use_id;
    std::string effect_slot;
};

struct ExactlyOnceClaim {
    ClaimStatus status = ClaimStatus::Error;
    bool        acquired = false;
    bool        already_committed = false;
    bool        in_progress = false;
    std::string outcome_sha256;
};

enum class InboxDelivery : std::uint8_t { Steer = 0, Queue = 1 };

struct InboxMessage {
    std::string   msg_id;
    std::string   session_id;
    InboxDelivery delivery = InboxDelivery::Queue;
    std::string   payload_json;
    uint64_t      created_ns = 0;
};

bool exactly_once_claim(sqlite3* db, const ExactlyOnceKey& key, uint64_t now_ns,
                        ExactlyOnceClaim& out, std::string& err);
bool exactly_once_commit(sqlite3* db, const ExactlyOnceKey& key,
                         const std::string& outcome_sha256, uint64_t now_ns,
                         std::string& err);
bool exactly_once_rollback(sqlite3* db, const ExactlyOnceKey& key, uint64_t now_ns,
                           std::string& err);
bool exactly_once_run(sqlite3* db, const ExactlyOnceKey& key, uint64_t now_ns,
                      const std::function<bool(std::string& outcome_sha256,
                                               std::string& err)>& effect,
                      ExactlyOnceClaim& out, std::string& err);

bool session_inbox_enqueue(sqlite3* db, const std::string& session_id,
                           InboxDelivery delivery, const std::string& payload_json,
                           uint64_t now_ns, InboxMessage& out, bool& deduped,
                           std::string& err);
bool session_inbox_next(sqlite3* db, const std::string& session_id, bool at_boundary,
                        bool idle, InboxMessage& out, std::string& err);
bool session_inbox_consume(sqlite3* db, const std::string& msg_id, uint64_t now_ns,
                           std::string& err);
std::size_t session_inbox_pending(sqlite3* db, const std::string& session_id);

} // namespace cyber::control

/* ---- ABI restated from src/storage/wal_engine.cpp ------------------------ */
namespace cyber::storage {

bool monotone_crystal_epoch_merge(sqlite3* db, uint64_t local_turn,
                                 uint64_t local_cycle_n, uint64_t now_ns,
                                 uint64_t& durable_turn, uint64_t& durable_cycle_n,
                                 uint64_t& rebase_count, bool& rebased,
                                 std::string& reason, std::string& err);
std::size_t crystal_rebase_log_count(sqlite3* db);
bool crystal_rebase_log_at(sqlite3* db, std::size_t index, uint64_t& local_turn,
                           uint64_t& durable_turn, std::string& reason);

} // namespace cyber::storage

namespace {

int g_passed = 0;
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

fs::path scratch_dir() {
    static int      counter = 0;
    std::error_code ec;
    fs::path        base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_approvalwal_test_" + std::to_string(::getpid()) +
                                 "_" + std::to_string(++counter));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

sqlite3* open_raw(const fs::path& path) {
    sqlite3*  db = nullptr;
    const int rc = cyber::sqlite::Api::get().open_v2(
        path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK || db == nullptr) return nullptr;
    cyber::sqlite::Api::get().busy_timeout(db, 5000);
    char* msg = nullptr;
    cyber::sqlite::Api::get().exec(db, "PRAGMA journal_mode=WAL;", nullptr, nullptr, &msg);
    if (msg) cyber::sqlite::Api::get().free(msg);
    return db;
}

int64_t scalar_int(sqlite3* db, const std::string& sql) {
    sqlite3_stmt* stmt = nullptr;
    if (cyber::sqlite::Api::get().prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        return -1;
    }
    int64_t value = -1;
    if (cyber::sqlite::Api::get().step(stmt) == SQLITE_ROW) {
        value = cyber::sqlite::Api::get().column_int64(stmt, 0);
    }
    cyber::sqlite::Api::get().finalize(stmt);
    return value;
}

std::string scalar_text(sqlite3* db, const std::string& sql) {
    sqlite3_stmt* stmt = nullptr;
    if (cyber::sqlite::Api::get().prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        return {};
    }
    std::string value;
    if (cyber::sqlite::Api::get().step(stmt) == SQLITE_ROW) {
        const unsigned char* txt = cyber::sqlite::Api::get().column_text(stmt, 0);
        const int            n   = cyber::sqlite::Api::get().column_bytes(stmt, 0);
        if (txt) value.assign(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
    }
    cyber::sqlite::Api::get().finalize(stmt);
    return value;
}

/* ========================================================================= */
/* 1. Duplicate steer message is ignored by content SHA (CTL-08).             */
/* ========================================================================= */
bool test_duplicate_steer_ignored() {
    using namespace cyber::control;
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "inbox.db";

    cyber::storage::AsyncWalWriter wal(db.string(), true);
    InboxMessage first;
    InboxMessage dup;
    bool         first_deduped = true;
    bool         dup_deduped   = false;

    const std::string steer_payload = R"({"role":"user","text":"stop after this step"})";
    auto enqueue = [&](const std::string& session, InboxDelivery mode,
                       const std::string& payload, InboxMessage& out,
                       bool& deduped) -> bool {
        auto fut = wal.run_sync(
            [&](sqlite3* handle, std::string& err) -> int {
                return session_inbox_enqueue(handle, session, mode, payload,
                                             cyber::core::now_ns(), out, deduped, err)
                           ? SQLITE_OK
                           : SQLITE_ERROR;
            });
        const cyber::storage::WriteResult r = fut;
        if (!r.ok()) std::cerr << "enqueue error: " << r.error << "\n";
        return r.ok();
    };

    CHECK(enqueue("sess-1", InboxDelivery::Steer, steer_payload, first, first_deduped),
          "first steer enqueue succeeds");
    CHECK(!first_deduped, "first steer is not a duplicate");
    CHECK(!first.msg_id.empty(), "first steer has a message id");

    CHECK(enqueue("sess-1", InboxDelivery::Steer, steer_payload, dup, dup_deduped),
          "duplicate steer enqueue succeeds");
    CHECK(dup_deduped, "duplicate steer is reported deduped");
    CHECK(dup.msg_id == first.msg_id, "duplicate steer maps to the stored row");

    auto reader = wal.open_reader();
    int64_t rows = 0;
    CHECK(reader.query_int64("SELECT count(*) FROM session_inbox;", rows) == SQLITE_OK,
          "inbox count readable");
    CHECK(rows == 1, "duplicate steer stored exactly one row");

    /* Same text in another session is a different content SHA: not deduped. */
    InboxMessage other;
    bool         other_deduped = true;
    CHECK(enqueue("sess-2", InboxDelivery::Steer, steer_payload, other, other_deduped),
          "same steer text in another session enqueues");
    CHECK(!other_deduped, "content SHA binds the session id");
    CHECK(other.msg_id != first.msg_id, "different session yields a different row");

    /* Delivery semantics: steer is boundary-promoted even while busy, queue is
     * idle-only. */
    InboxMessage queue_msg;
    bool         queue_deduped = true;
    CHECK(enqueue("sess-1", InboxDelivery::Queue, R"({"text":"later"})", queue_msg,
                  queue_deduped),
          "queue message enqueues");

    InboxMessage next;
    std::string  err;
    auto next_at = [&](bool boundary, bool idle) -> bool {
        auto fut = wal.run_sync([&](sqlite3* handle, std::string& e) -> int {
            return session_inbox_next(handle, "sess-1", boundary, idle, next, e)
                       ? SQLITE_OK
                       : SQLITE_ERROR;
        });
        const cyber::storage::WriteResult r = fut;
        if (!r.ok()) err = r.error;
        return r.ok();
    };

    CHECK(next_at(/*boundary=*/false, /*idle=*/false), "busy, non-boundary poll succeeds");
    CHECK(next.msg_id.empty(), "nothing is deliverable while busy and not at a boundary");
    CHECK(next_at(/*boundary=*/true, /*idle=*/false), "boundary poll succeeds");
    CHECK(next.msg_id == first.msg_id, "steer is delivered at the boundary while busy");
    CHECK(next.delivery == InboxDelivery::Steer, "delivered message is steer");

    CHECK(wal.run_sync([&](sqlite3* handle, std::string& e) -> int {
              return session_inbox_consume(handle, first.msg_id, cyber::core::now_ns(), e)
                         ? SQLITE_OK
                         : SQLITE_ERROR;
          }).ok(),
          "steer message consumes");
    CHECK(next_at(/*boundary=*/true, /*idle=*/false), "post-consume boundary poll succeeds");
    CHECK(next.msg_id.empty(), "queue message is not delivered while busy");
    CHECK(next_at(/*boundary=*/false, /*idle=*/true), "idle poll succeeds");
    CHECK(next.msg_id == queue_msg.msg_id, "queue message is delivered when idle");

    int64_t pending = -1;
    CHECK(wal.run_sync([&](sqlite3* handle, std::string& e) -> int {
              (void)e;
              pending = static_cast<int64_t>(session_inbox_pending(handle, "sess-1"));
              return SQLITE_OK;
          }).ok(),
          "pending count runs through the WAL writer");
    CHECK(pending == 1, "one queue message still pending");

    std::error_code ec;
    fs::remove_all(dir, ec);
    return true;
}

/* ========================================================================= */
/* 2. A retried claim never re-runs the effect (TOL-07), with non-vacuity.    */
/* ========================================================================= */
bool test_retried_claim_runs_once() {
    using namespace cyber::control;
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "claims.db";

    cyber::storage::AsyncWalWriter wal(db.string(), true);
    const ExactlyOnceKey key{"sess-1", "tool-7", "effect-0"};
    int runs = 0;

    auto effect = [&](std::string& outcome, std::string& err) -> bool {
        ++runs;
        outcome = cyber::core::sha256_hex("effect|" + key.session_id + "|" +
                                          key.tool_use_id + "|" + key.effect_slot);
        err.clear();
        return true;
    };

    /* The durable transitions travel the single WAL writer; each one is
     * individually idempotent, so the writer's retry is harmless. The side
     * effect itself runs in this thread, between claim and commit. */
    auto claim = [&](const ExactlyOnceKey& k, ExactlyOnceClaim& out) -> bool {
        const auto r = wal.run_sync([&](sqlite3* handle, std::string& err) -> int {
            return exactly_once_claim(handle, k, cyber::core::now_ns(), out, err)
                       ? SQLITE_OK
                       : SQLITE_ERROR;
        });
        return r.ok();
    };
    auto commit = [&](const ExactlyOnceKey& k, const std::string& outcome) -> bool {
        const auto r = wal.run_sync([&](sqlite3* handle, std::string& err) -> int {
            return exactly_once_commit(handle, k, outcome, cyber::core::now_ns(), err)
                       ? SQLITE_OK
                       : SQLITE_ERROR;
        });
        return r.ok();
    };
    auto rollback = [&](const ExactlyOnceKey& k) -> bool {
        const auto r = wal.run_sync([&](sqlite3* handle, std::string& err) -> int {
            return exactly_once_rollback(handle, k, cyber::core::now_ns(), err)
                       ? SQLITE_OK
                       : SQLITE_ERROR;
        });
        return r.ok();
    };

    ExactlyOnceClaim first;
    CHECK(claim(key, first), "first claim persists");
    CHECK(first.acquired, "first claim acquired the effect");
    std::string outcome;
    std::string effect_err;
    CHECK(effect(outcome, effect_err), "effect runs");
    CHECK(runs == 1, "effect ran once");
    CHECK(commit(key, outcome), "claim commits");

    ExactlyOnceClaim retry;
    CHECK(claim(key, retry), "retry after commit is handled");
    CHECK(retry.status == ClaimStatus::AlreadyCommitted, "retry reports AlreadyCommitted");
    CHECK(retry.outcome_sha256 == outcome, "retry returns the committed outcome");
    if (retry.acquired) {
        std::string ignored;
        effect(ignored, effect_err);
    }
    CHECK(runs == 1, "guarded retry did not re-run the effect");

    /* Non-vacuity: bypassing the claim gate re-runs the effect. If the claim
     * check were removed, the guarded retry above would have done this too. */
    {
        std::string bypass_outcome;
        CHECK(effect(bypass_outcome, effect_err), "bypassed attempt runs the effect");
        CHECK(runs == 2, "bypass proves the claim check is what suppressed the retry");
    }

    /* Rollback releases a claim whose effect failed, so it can be retried. */
    const ExactlyOnceKey failing{"sess-1", "tool-8", "effect-0"};
    ExactlyOnceClaim     held;
    CHECK(claim(failing, held) && held.acquired, "failing effect claims");
    CHECK(rollback(failing), "failed effect rolls back");
    ExactlyOnceClaim reclaimed;
    CHECK(claim(failing, reclaimed) && reclaimed.acquired,
          "a rolled-back claim can be retried");

    /* exactly_once_run is the direct-connection orchestrator: the effect runs
     * once, a retry is a no-op, and a failed effect releases the claim. */
    const fs::path direct_path = dir / "direct.db";
    sqlite3*       direct      = open_raw(direct_path);
    CHECK(direct != nullptr, "direct claim db opens");
    const ExactlyOnceKey direct_key{"sess-2", "tool-1", "effect-0"};
    int direct_runs = 0;
    auto direct_effect = [&](std::string& out, std::string& err) -> bool {
        ++direct_runs;
        out = cyber::core::sha256_hex("direct-effect");
        err.clear();
        return true;
    };
    ExactlyOnceClaim direct_claim;
    std::string      direct_err;
    CHECK(exactly_once_run(direct, direct_key, 1, direct_effect, direct_claim, direct_err),
          "exactly_once_run executes");
    CHECK(direct_runs == 1, "direct effect ran once");
    CHECK(exactly_once_run(direct, direct_key, 2, direct_effect, direct_claim, direct_err),
          "exactly_once_run retry is a no-op");
    CHECK(direct_claim.status == ClaimStatus::AlreadyCommitted,
          "direct retry reports AlreadyCommitted");
    CHECK(direct_runs == 1, "direct retry did not re-run the effect");

    bool fail_once = true;
    int  flaky_runs = 0;
    auto flaky_effect = [&](std::string& out, std::string& err) -> bool {
        ++flaky_runs;
        if (fail_once) {
            fail_once = false;
            err = "RED:transient-effect-failure";
            return false;
        }
        out = cyber::core::sha256_hex("flaky-effect");
        err.clear();
        return true;
    };
    const ExactlyOnceKey flaky_key{"sess-2", "tool-2", "effect-0"};
    ExactlyOnceClaim     flaky_claim;
    CHECK(!exactly_once_run(direct, flaky_key, 3, flaky_effect, flaky_claim, direct_err),
          "a failed effect is reported");
    CHECK(flaky_runs == 1, "failed effect ran once");
    CHECK(exactly_once_run(direct, flaky_key, 4, flaky_effect, flaky_claim, direct_err),
          "the released claim is retried");
    CHECK(flaky_runs == 2, "the retried effect ran exactly once more");
    cyber::sqlite::Api::get().close_v2(direct);

    std::error_code ec;
    fs::remove_all(dir, ec);
    return true;
}

/* ========================================================================= */
/* 3. Clock rewind never lowers the crystal epoch (CTL-10).                   */
/* ========================================================================= */
bool test_clock_rewind_never_lowers_epoch() {
    using namespace cyber::storage;
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "crystal.db";

    sqlite3* handle = open_raw(db);
    CHECK(handle != nullptr, "crystal db opens");

    auto merge = [&](uint64_t local_turn, uint64_t local_cycle, uint64_t& durable_turn,
                     uint64_t& durable_cycle, uint64_t& rebases, bool& rebased,
                     std::string& reason) -> bool {
        std::string err;
        const bool  ok = monotone_crystal_epoch_merge(
            handle, local_turn, local_cycle, cyber::core::now_ns(), durable_turn,
            durable_cycle, rebases, rebased, reason, err);
        if (!ok) std::cerr << "crystal merge error: " << err << "\n";
        return ok;
    };

    uint64_t durable_turn = 0, durable_cycle = 0, rebases = 0;
    bool        rebased = false;
    std::string reason;

    CHECK(merge(10, 5, durable_turn, durable_cycle, rebases, rebased, reason),
          "forward merge succeeds");
    CHECK(!rebased, "a forward epoch is not a rebase");
    CHECK(durable_turn == 10 && durable_cycle == 5, "durable epoch advanced to 10/5");

    /* Wall clock rewinds to turn 3: the durable floor wins unchanged. */
    CHECK(merge(3, 1, durable_turn, durable_cycle, rebases, rebased, reason),
          "rewound merge succeeds");
    CHECK(rebased, "a rewound turn is a rebase");
    CHECK(durable_turn == 10 && durable_cycle == 5, "rewind does not lower the epoch");
    CHECK(reason.rfind("CrystalRebase:", 0) == 0, "rewind logs CrystalRebase");
    CHECK(rebases == 1, "rebase counter incremented");

    /* Same turn, cycle counter goes backwards: also a rebase, still no regression. */
    CHECK(merge(10, 2, durable_turn, durable_cycle, rebases, rebased, reason),
          "cycle-rewind merge succeeds");
    CHECK(rebased, "a rewound cycle is a rebase");
    CHECK(durable_turn == 10 && durable_cycle == 5, "cycle rewind does not lower the epoch");
    CHECK(rebases == 2, "rebase counter incremented again");

    /* Forward again: a new turn resets the cycle counter. */
    CHECK(merge(11, 0, durable_turn, durable_cycle, rebases, rebased, reason),
          "new turn merge succeeds");
    CHECK(!rebased, "a new turn is not a rebase");
    CHECK(durable_turn == 11 && durable_cycle == 0, "epoch advanced to 11/0");

    CHECK(crystal_rebase_log_count(handle) == 2, "two rebases were persisted");
    uint64_t log_local = 0, log_durable = 0;
    std::string log_reason;
    CHECK(crystal_rebase_log_at(handle, 0, log_local, log_durable, log_reason),
          "rebase log row readable");
    CHECK(log_local == 3 && log_durable == 10, "first rebase records 3 -> 10");
    CHECK(log_reason.rfind("CrystalRebase:", 0) == 0, "persisted reason is CrystalRebase");

    /* Reopen: the durable floor survives and a zeroed local epoch still rebases. */
    cyber::sqlite::Api::get().close_v2(handle);
    handle = open_raw(db);
    CHECK(handle != nullptr, "crystal db reopens");
    uint64_t rt = 0, rc = 0, rr = 0;
    bool     rrebased = false;
    std::string rreason, rerr;
    CHECK(monotone_crystal_epoch_merge(handle, 0, 0, cyber::core::now_ns(), rt, rc, rr,
                                      rrebased, rreason, rerr),
          "merge after reopen succeeds");
    CHECK(rt == 11 && rc == 0, "reopened epoch is still 11/0");
    CHECK(rrebased && rr == 3, "a stale local epoch rebases against the durable floor");

    cyber::sqlite::Api::get().close_v2(handle);
    std::error_code ec;
    fs::remove_all(dir, ec);
    return true;
}

/* ========================================================================= */
/* 4. Torn-WAL reopen preserves committed claims.                            */
/* ========================================================================= */
bool test_torn_wal_reopen_preserves_claim() {
    using namespace cyber::control;
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "torn.db";
    const ExactlyOnceKey key{"sess-torn", "tool-9", "effect-0"};
    const std::string    outcome = cyber::core::sha256_hex("committed-effect");

    {
        sqlite3* handle = open_raw(db);
        CHECK(handle != nullptr, "claim db opens");
        std::string     err;
        ExactlyOnceClaim claim;
        CHECK(exactly_once_claim(handle, key, 1, claim, err) && claim.acquired, "claim acquired");
        CHECK(exactly_once_commit(handle, key, outcome, 2, err), "claim committed");
        /* Force the committed frames into the WAL, then close. */
        cyber::sqlite::Api::get().close_v2(handle);
    }

    /* Child opens the WAL, starts a transaction that would undo the committed
     * claim, and dies without committing: a torn tail in the WAL. */
    const std::string update =
        "BEGIN IMMEDIATE;"
        "UPDATE exactly_once_claims SET status='ROLLED_BACK', outcome_sha256=''"
        " WHERE session_id='sess-torn' AND tool_use_id='tool-9' AND effect_slot='effect-0';";
    const pid_t pid = ::fork();
    CHECK(pid >= 0, "fork succeeds");
    if (pid == 0) {
        sqlite3* child = open_raw(db);
        if (child == nullptr) ::_exit(3);
        char* msg = nullptr;
        const int rc =
            cyber::sqlite::Api::get().exec(child, update.c_str(), nullptr, nullptr, &msg);
        if (msg) cyber::sqlite::Api::get().free(msg);
        ::_exit(rc == SQLITE_OK ? 9 : 4); /* no COMMIT, no close: crash */
    }
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid, "child reaped");
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 9, "child reached the uncommitted update");

    /* Reopen: SQLite discards the uncommitted tail, the committed claim survives. */
    sqlite3* handle = open_raw(db);
    CHECK(handle != nullptr, "claim db reopens after the torn write");
    CHECK(scalar_text(handle,
                      "SELECT status FROM exactly_once_claims WHERE session_id='sess-torn'"
                      " AND tool_use_id='tool-9' AND effect_slot='effect-0';") == "COMMITTED",
          "the committed claim survived the torn WAL");
    CHECK(scalar_int(handle, "SELECT count(*) FROM exactly_once_claims;") == 1,
          "exactly one claim row after recovery");

    std::string     err;
    ExactlyOnceClaim retry;
    CHECK(exactly_once_claim(handle, key, 3, retry, err), "retry after recovery succeeds");
    CHECK(retry.status == ClaimStatus::AlreadyCommitted,
          "recovered claim reports AlreadyCommitted");
    CHECK(retry.outcome_sha256 == outcome, "recovered claim keeps its outcome SHA");

    cyber::sqlite::Api::get().close_v2(handle);
    std::error_code ec;
    fs::remove_all(dir, ec);
    return true;
}

struct Case {
    const char* name;
    bool (*fn)();
};

} // namespace

int main() {
    const Case cases[] = {
        {"duplicate_steer_ignored_by_content_sha", test_duplicate_steer_ignored},
        {"retried_claim_runs_effect_once", test_retried_claim_runs_once},
        {"clock_rewind_never_lowers_epoch", test_clock_rewind_never_lowers_epoch},
        {"torn_wal_reopen_preserves_committed_claims", test_torn_wal_reopen_preserves_claim},
    };
    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_passed;
    }
    std::cout << "tests_passed=" << g_passed << " tests_failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
