#include "cyber/approval.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::control;

/* The durable exactly-once claim ABI lives in src/control/approval.cpp but is
 * not lifted into the public header yet; restate exactly what this test links
 * against (same pattern as tests/test_tool_permissions.cpp). */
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

bool exactly_once_claim(sqlite3* db, const ExactlyOnceKey& key, uint64_t now_ns,
                        ExactlyOnceClaim& out, std::string& err);
bool exactly_once_commit(sqlite3* db, const ExactlyOnceKey& key,
                         const std::string& outcome_sha256, uint64_t now_ns,
                         std::string& err);
bool exactly_once_rollback(sqlite3* db, const ExactlyOnceKey& key, uint64_t now_ns,
                           std::string& err);
bool exactly_once_recover_stale(sqlite3* db, uint64_t stale_before_ns, uint64_t now_ns,
                                std::size_t& recovered, std::string& err);
bool exactly_once_run(sqlite3* db, const ExactlyOnceKey& key, uint64_t now_ns,
                      const std::function<bool(std::string& outcome_sha256,
                                               std::string& err)>& effect,
                      ExactlyOnceClaim& out, std::string& err);

} // namespace cyber::control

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
    static int counter = 0;
    std::error_code ec;
    fs::path base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_approval_test_" + std::to_string(::getpid()) +
                                "_" + std::to_string(++counter));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

constexpr const char* kKey = "approval-test-key";

ApprovalRequest mk(const std::string& action, const std::string& target = "cluster-a",
                   const std::string& requester = "engineer", int risk = 2,
                   uint64_t ttl_ns = 0) {
    ApprovalRequest r;
    r.action    = action;
    r.target    = target;
    r.requester = requester;
    r.reason    = "routine change";
    r.risk      = risk;
    r.ttl_ns    = ttl_ns;
    return r;
}

std::string sign_grant(const std::string& id, const std::string& signer) {
    return make_approval_signature(kKey, approval_grant_message(id, signer));
}

std::string sign_deny(const std::string& id, const std::string& signer,
                      const std::string& reason) {
    return make_approval_signature(kKey, approval_deny_message(id, signer, reason));
}

bool open_store(ApprovalStore& store, const fs::path& db, std::string& err) {
    if (!store.open(db.string(), err)) return false;
    store.set_signing_key(kKey);
    return true;
}

sqlite3* open_raw(const fs::path& path) {
    sqlite3*  db = nullptr;
    const int rc = cyber::sqlite::Api::get().open_v2(
        path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK || db == nullptr) return nullptr;
    cyber::sqlite::Api::get().busy_timeout(db, 5000);
    char* msg = nullptr;
    cyber::sqlite::Api::get().exec(db, "PRAGMA journal_mode=WAL;", nullptr, nullptr, &msg);
    if (msg != nullptr) cyber::sqlite::Api::get().free(msg);
    return db;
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
        if (txt != nullptr) value.assign(reinterpret_cast<const char*>(txt),
                                        static_cast<std::size_t>(n));
    }
    cyber::sqlite::Api::get().finalize(stmt);
    return value;
}

/* ------------------------------------------------------------------------- */

bool test_grant_then_consume_once() {
    const fs::path dir = scratch_dir();
    ApprovalStore  store;
    std::string    err;
    CHECK(open_store(store, dir / "a.db", err), err);

    const std::string id = store.request(mk("deploy"), err);
    CHECK(!id.empty(), err);
    CHECK(store.pending().size() == 1, "one pending request");

    CHECK(store.grant(id, "ops", sign_grant(id, "ops"), err), err);
    CHECK(store.pending().empty(), "granted request leaves the pending set");

    ApprovalReceipt receipt;
    CHECK(store.consume(id, "worker-a", &receipt, err), err);
    CHECK(receipt.approval_id == id, "receipt names the approval");
    CHECK(receipt.decision == "consumed", "consume receipt decision");
    CHECK(receipt.signer == "ops", "consume receipt carries the grant signer");
    CHECK(receipt.consumed_by == "worker-a", "consume receipt carries the consumer");
    CHECK(receipt.sha256.size() == 64, "receipt is SHA-256 bound");

    const std::vector<std::string> ledger = store.ledger_for(id);
    CHECK(ledger.size() == 3, "request, grant, consume are all in the ledger");
    CHECK(ledger[0] == "->pending", ledger[0]);
    CHECK(ledger[1] == "pending->granted", ledger[1]);
    CHECK(ledger[2] == "granted->consumed", ledger[2]);
    CHECK(store.ledger_entries() == 3, "ledger is append-only and complete");

    CHECK(store.receipt(id).sha256 == receipt.sha256,
          "persisted receipt matches the returned receipt");
    return true;
}

bool test_second_consume_refused() {
    const fs::path dir = scratch_dir();
    ApprovalStore  store;
    std::string    err;
    CHECK(open_store(store, dir / "b.db", err), err);

    const std::string id = store.request(mk("rotate-key"), err);
    CHECK(!id.empty(), err);
    CHECK(store.grant(id, "ops", sign_grant(id, "ops"), err), err);

    ApprovalReceipt first;
    CHECK(store.consume(id, "worker-a", &first, err), err);

    ApprovalReceipt second;
    err.clear();
    CHECK(!store.consume(id, "worker-b", &second, err), "second consume must fail");
    CHECK(err == "NODATA:already-consumed:worker-a", err);

    CHECK(store.ledger_for(id).size() == 3, "no ledger entry for the refused consume");
    return true;
}

bool test_deny_yields_denial_receipt() {
    const fs::path dir = scratch_dir();
    ApprovalStore  store;
    std::string    err;
    CHECK(open_store(store, dir / "c.db", err), err);

    const std::string id = store.request(mk("drop-table"), err);
    CHECK(!id.empty(), err);

    ApprovalReceipt denial;
    CHECK(store.deny(id, "security", sign_deny(id, "security", "not approved"),
                     "not approved", &denial, err),
          err);
    CHECK(denial.approval_id == id, "denial names the approval");
    CHECK(denial.decision == "denied", "denial decision");
    CHECK(denial.signer == "security", "denial signer");
    CHECK(denial.consumed_by.empty(), "denial consumes nothing");
    CHECK(denial.sha256.size() == 64, "denial receipt is SHA-256 bound");
    CHECK(store.receipt(id).sha256 == denial.sha256, "stored denial receipt matches");

    ApprovalReceipt after;
    CHECK(!store.consume(id, "worker", &after, err), "a denied request cannot run");
    CHECK(err == "NODATA:not-granted:denied", err);
    return true;
}

bool test_expired_cannot_be_consumed() {
    const fs::path dir = scratch_dir();
    ApprovalStore  store;
    std::string    err;
    CHECK(open_store(store, dir / "d.db", err), err);

    ApprovalRequest req = mk("migrate", "db-1", "engineer", 3, /*ttl_ns=*/1'000'000);
    req.created_ns      = 1'000'000;
    const std::string id = store.request(req, err);
    CHECK(!id.empty(), err);

    const uint64_t now = 2'000'001ULL;
    CHECK(store.expire_due(now) == 1, "the due request expires");

    ApprovalReceipt after;
    err.clear();
    CHECK(!store.consume(id, "worker", &after, err), "an expired request cannot run");
    CHECK(err == "NODATA:not-granted:expired", err);
    CHECK(store.receipt(id).decision == "expired", "receipt reports expiry");
    return true;
}

bool test_dedupe_while_pending() {
    const fs::path dir = scratch_dir();
    ApprovalStore  store;
    std::string    err;
    CHECK(open_store(store, dir / "e.db", err), err);

    const std::string first  = store.request(mk("deploy"), err);
    const std::string second = store.request(mk("deploy"), err);
    CHECK(!first.empty(), err);
    CHECK(first == second, "identical pending request dedupes");
    CHECK(store.pending().size() == 1, "dedupe leaves one pending row");

    const std::string other = store.request(mk("deploy", "cluster-b"), err);
    CHECK(!other.empty() && other != first, "a different payload is a new request");
    CHECK(store.pending().size() == 2, "two distinct pending rows");

    CHECK(store.grant(first, "ops", sign_grant(first, "ops"), err), err);
    ApprovalReceipt receipt;
    CHECK(store.consume(first, "worker", &receipt, err), err);

    const std::string third = store.request(mk("deploy"), err);
    CHECK(!third.empty() && third != first,
          "dedupe only applies while the earlier request is pending");
    return true;
}

bool test_signature_required() {
    const fs::path dir = scratch_dir();
    ApprovalStore  store;
    std::string    err;
    CHECK(open_store(store, dir / "f.db", err), err);

    const std::string id = store.request(mk("promote"), err);
    CHECK(!id.empty(), err);

    err.clear();
    CHECK(!store.grant(id, "", sign_grant(id, ""), err), "empty signer refused");
    CHECK(err == "RED:approval-signer-missing", err);

    err.clear();
    CHECK(!store.grant(id, "ops", "", err), "empty signature refused");
    CHECK(err == "RED:approval-signature-missing", err);

    err.clear();
    CHECK(!store.grant(id, "ops", "deadbeef", err), "bad signature refused");
    CHECK(err == "RED:approval-bad-signature", err);

    CHECK(store.grant(id, "ops", sign_grant(id, "ops"), err), err);
    return true;
}

bool test_persistence_across_reopen() {
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "g.db";
    std::string    id;
    {
        ApprovalStore store;
        std::string   err;
        CHECK(open_store(store, db, err), err);
        id = store.request(mk("cutover"), err);
        CHECK(!id.empty(), err);
        CHECK(store.grant(id, "ops", sign_grant(id, "ops"), err), err);
    }
    {
        ApprovalStore store;
        std::string   err;
        CHECK(open_store(store, db, err), err);
        CHECK(store.pending().empty(), "granted row survives reopen as granted");
        ApprovalReceipt receipt;
        CHECK(store.consume(id, "worker", &receipt, err), err);
        CHECK(receipt.sha256.size() == 64, "receipt after reopen");
    }
    {
        ApprovalStore store;
        std::string   err;
        CHECK(open_store(store, db, err), err);
        ApprovalReceipt receipt;
        err.clear();
        CHECK(!store.consume(id, "worker-2", &receipt, err), "consumed state persists");
        CHECK(err == "NODATA:already-consumed:worker", err);
    }
    return true;
}

bool test_concurrent_consume_exactly_one() {
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "h.db";
    std::string    id;
    {
        ApprovalStore store;
        std::string   err;
        CHECK(open_store(store, db, err), err);
        id = store.request(mk("failover"), err);
        CHECK(!id.empty(), err);
        CHECK(store.grant(id, "ops", sign_grant(id, "ops"), err), err);
    }

    ApprovalStore a;
    ApprovalStore b;
    std::string   err;
    CHECK(open_store(a, db, err), err);
    CHECK(open_store(b, db, err), err);

    std::atomic<int> wins{0};
    std::atomic<int> effects{0}; /* the real side effect, run only on a win */
    bool             ok_a = false;
    bool             ok_b = false;
    std::string      err_a;
    std::string      err_b;

    std::thread ta([&] {
        ApprovalReceipt r;
        ok_a = a.consume(id, "worker-a", &r, err_a);
        if (ok_a) {
            wins.fetch_add(1);
            effects.fetch_add(1);
        }
    });
    std::thread tb([&] {
        ApprovalReceipt r;
        ok_b = b.consume(id, "worker-b", &r, err_b);
        if (ok_b) {
            wins.fetch_add(1);
            effects.fetch_add(1);
        }
    });
    ta.join();
    tb.join();

    CHECK(wins.load() == 1, "exactly one consumer wins");
    CHECK(effects.load() == 1, "the real side effect runs exactly once");
    CHECK(ok_a != ok_b, "the two calls disagree");
    const std::string& loser = ok_a ? err_b : err_a;
    CHECK(loser.rfind("NODATA:already-consumed:", 0) == 0, loser);
    return true;
}

bool test_denied_never_executes() {
    const fs::path dir = scratch_dir();
    ApprovalStore  store;
    std::string    err;
    CHECK(open_store(store, dir / "deny.db", err), err);

    const std::string id = store.request(mk("rotate-operator-key"), err);
    CHECK(!id.empty(), err);
    ApprovalReceipt denial;
    CHECK(store.deny(id, "security", sign_deny(id, "security", "not approved"),
                     "not approved", &denial, err),
          err);

    int effects = 0; /* a real counter side effect, run only if consume wins */
    ApprovalReceipt receipt;
    if (store.consume(id, "worker", &receipt, err)) ++effects;
    CHECK(effects == 0, "a denied approval never executes its side effect");
    CHECK(err.rfind("NODATA:not-granted:denied", 0) == 0, err);
    return true;
}

bool test_retried_effect_exactly_once() {
    const fs::path dir = scratch_dir();
    sqlite3*       db  = open_raw(dir / "eo.db");
    CHECK(db != nullptr, "claim db opens");

    const ExactlyOnceKey key{"sess-eo", "tool-1", "slot-0"};
    int                  runs = 0;
    auto effect = [&](std::string& outcome, std::string& err) -> bool {
        ++runs;
        outcome = cyber::core::sha256_hex("effect|" + key.session_id + "|" +
                                          key.tool_use_id + "|" + key.effect_slot);
        err.clear();
        return true;
    };

    ExactlyOnceClaim claim;
    std::string      err;
    CHECK(exactly_once_run(db, key, 1, effect, claim, err), err);
    CHECK(runs == 1, "first attempt runs the effect once");

    CHECK(exactly_once_run(db, key, 2, effect, claim, err), err);
    CHECK(claim.status == ClaimStatus::AlreadyCommitted, "retry is AlreadyCommitted");
    CHECK(runs == 1, "retried approval executes the side effect exactly once");

    /* Non-vacuity: bypassing the claim gate runs the effect again. If the claim
     * check were removed the retry above would have done this too. */
    std::string bypass_outcome;
    std::string bypass_err;
    effect(bypass_outcome, bypass_err);
    CHECK(runs == 2, "bypass proves the claim gate suppressed the retry");

    cyber::sqlite::Api::get().close_v2(db);
    return true;
}

bool test_crash_between_claim_and_commit_recovers_rolled_back() {
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "crash.db";
    const ExactlyOnceKey key{"sess-crash", "tool-9", "slot-0"};

    /* Attempt 1 claims, then "crashes" before running the effect or committing:
     * the CLAIMED row is durable (autocommit), the process disappears. */
    {
        sqlite3* dbh = open_raw(db);
        CHECK(dbh != nullptr, "claim db opens");
        ExactlyOnceClaim claim;
        std::string      err;
        CHECK(exactly_once_claim(dbh, key, 1000, claim, err), err);
        CHECK(claim.acquired, "crash attempt acquired the claim");
        cyber::sqlite::Api::get().close_v2(dbh); /* no commit, no rollback */
    }

    int runs = 0;
    auto effect = [&](std::string& outcome, std::string& err) -> bool {
        ++runs;
        outcome = cyber::core::sha256_hex("crash-effect");
        err.clear();
        return true;
    };

    /* Restart: the stale claim is recovered as ROLLED_BACK, then retried. */
    {
        sqlite3* dbh = open_raw(db);
        CHECK(dbh != nullptr, "claim db reopens after the crash");
        std::size_t recovered = 0;
        std::string err;
        /* Negative control: a claim inside its lease is not stolen. */
        CHECK(exactly_once_recover_stale(dbh, /*stale_before=*/500, /*now=*/600,
                                         recovered, err),
              err);
        CHECK(recovered == 0, "a fresh CLAIMED row is not recovered");
        CHECK(scalar_text(dbh,
                          "SELECT status FROM exactly_once_claims WHERE"
                          " session_id='sess-crash' AND tool_use_id='tool-9'"
                          " AND effect_slot='slot-0';") == "CLAIMED",
              "fresh claim stays CLAIMED");
        CHECK(exactly_once_recover_stale(dbh, /*stale_before=*/2000, /*now=*/3000,
                                         recovered, err),
              err);
        CHECK(recovered == 1, "the crashed CLAIMED row is recovered");
        CHECK(scalar_text(dbh,
                          "SELECT status FROM exactly_once_claims WHERE"
                          " session_id='sess-crash' AND tool_use_id='tool-9'"
                          " AND effect_slot='slot-0';") == "ROLLED_BACK",
              "recovered claim is ROLLED_BACK, not silently dropped");
        CHECK(runs == 0, "recovery itself never runs the effect");

        ExactlyOnceClaim claim;
        CHECK(exactly_once_run(dbh, key, 3001, effect, claim, err), err);
        CHECK(runs == 1, "the retried effect runs exactly once after recovery");
        CHECK(exactly_once_run(dbh, key, 3002, effect, claim, err), err);
        CHECK(runs == 1, "a further retry never double-executes");
        cyber::sqlite::Api::get().close_v2(dbh);
    }
    return true;
}

bool test_two_concurrent_claims_one_effect() {
    const fs::path       dir = scratch_dir();
    const fs::path       db  = dir / "race.db";
    const ExactlyOnceKey key{"sess-race", "tool-3", "slot-0"};

    std::atomic<int> effects{0};
    std::atomic<int> ready{0};
    auto worker = [&]() {
        sqlite3* dbh = open_raw(db);
        if (dbh == nullptr) return;
        auto effect = [&](std::string& outcome, std::string& err) -> bool {
            effects.fetch_add(1);
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            outcome = cyber::core::sha256_hex("race-effect");
            err.clear();
            return true;
        };
        ready.fetch_add(1);
        while (ready.load() < 2) std::this_thread::yield();
        ExactlyOnceClaim claim;
        std::string      err;
        exactly_once_run(dbh, key, 1, effect, claim, err);
        cyber::sqlite::Api::get().close_v2(dbh);
    };
    std::thread a(worker);
    std::thread b(worker);
    a.join();
    b.join();
    CHECK(effects.load() == 1, "two concurrent approvals for one slot execute once");
    return true;
}

void print_lifecycle_table() {
    const fs::path dir = scratch_dir();
    ApprovalStore  store;
    std::string    err;
    if (!open_store(store, dir / "table.db", err)) return;

    const std::string consumed = store.request(mk("deploy"), err);
    store.grant(consumed, "ops", sign_grant(consumed, "ops"), err);
    ApprovalReceipt r;
    store.consume(consumed, "worker", &r, err);

    const std::string denied = store.request(mk("drop-table"), err);
    store.deny(denied, "security", sign_deny(denied, "security", "unsafe"), "unsafe",
               nullptr, err);

    ApprovalRequest expiring = mk("migrate", "db-1", "engineer", 3, 1'000'000);
    expiring.created_ns      = 1'000'000;
    const std::string expired = store.request(expiring, err);
    store.expire_due(2'000'001ULL);

    std::cout << "\nAPPROVAL LIFECYCLE\n";
    std::cout << "| scenario | approval | ledger transitions |\n";
    std::cout << "|---|---|---|\n";
    const struct {
        const char* scenario;
        std::string id;
    } rows[] = {{"grant+consume", consumed}, {"deny", denied}, {"expire", expired}};
    for (const auto& row : rows) {
        std::cout << "| " << row.scenario << " | " << row.id << " | ";
        const auto transitions = store.ledger_for(row.id);
        for (std::size_t i = 0; i < transitions.size(); ++i) {
            if (i != 0) std::cout << " &rarr; ";
            std::cout << transitions[i];
        }
        std::cout << " |\n";
    }
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"grant_then_consume_once", test_grant_then_consume_once},
        {"second_consume_refused", test_second_consume_refused},
        {"deny_yields_denial_receipt", test_deny_yields_denial_receipt},
        {"expired_cannot_be_consumed", test_expired_cannot_be_consumed},
        {"dedupe_while_pending", test_dedupe_while_pending},
        {"signature_required", test_signature_required},
        {"persistence_across_reopen", test_persistence_across_reopen},
        {"concurrent_consume_exactly_one", test_concurrent_consume_exactly_one},
        {"denied_never_executes", test_denied_never_executes},
        {"retried_effect_exactly_once", test_retried_effect_exactly_once},
        {"crash_between_claim_and_commit_recovers_rolled_back",
         test_crash_between_claim_and_commit_recovers_rolled_back},
        {"two_concurrent_claims_one_effect", test_two_concurrent_claims_one_effect},
    };

    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_tests_passed;
    }
    print_lifecycle_table();
    std::cout << "tests_passed=" << g_tests_passed << " tests_failed=" << g_tests_failed
              << "\n";
    return g_tests_failed == 0 ? 0 : 1;
}
