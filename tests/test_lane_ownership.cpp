#include "cyber/lane_ownership.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::lanes;

namespace {

int g_fail = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";         \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

fs::path fresh_dir(const char* name) {
    static int counter = 0;
    const fs::path dir = fs::temp_directory_path() /
                         (std::string("cyber_lanes_") + name + "_" +
                          std::to_string(++counter));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

void cleanup(const fs::path& dir) {
    std::error_code ec;
    fs::remove_all(dir, ec);
}

bool only_db_files(const fs::path& dir, const std::string& stem) {
    bool ok = true;
    for (const auto& entry : fs::directory_iterator(dir)) {
        const std::string name = entry.path().filename().string();
        if (name.rfind(stem, 0) != 0) {
            std::cerr << "unexpected file written: " << entry.path() << "\n";
            ok = false;
        }
    }
    return ok;
}

bool has_ledger(const std::vector<LedgerEntry>& entries, const std::string& action,
                const std::string& lane_id) {
    return std::any_of(entries.begin(), entries.end(), [&](const LedgerEntry& e) {
        return e.action == action && e.lane_id == lane_id;
    });
}

bool test_overlap_refused_and_disjoint_granted() {
    const fs::path dir = fresh_dir("overlap");
    const std::string db = (dir / "lanes.db").string();
    {
        LaneControl lanes(db);
        const ClaimResult a =
            lanes.claim("lane-a", "alice", "control plane", {"src/control"}, 1);
        CHECK(a.granted);
        CHECK(a.reason == "granted");
        CHECK(a.lane.claimed_ns > 0);

        const ClaimResult b = lanes.claim("lane-b", "bob", "inbox impl",
                                          {"docs/readme.md", "src/control/operator_inbox.cpp"});
        CHECK(!b.granted);
        CHECK(b.reason == "overlap");
        CHECK(!b.conflicts.empty());
        CHECK(b.conflicts[0] == "src/control");
        CHECK(b.conflict_owners.size() == b.conflicts.size());
        CHECK(b.conflict_owners[0] == "alice");

        std::cout << "\nlane claim refusal\n";
        std::cout << "requested owner  conflicting_path             owner\n";
        for (std::size_t i = 0; i < b.conflicts.size(); ++i) {
            std::cout << b.lane.id << "      " << b.lane.owner << "  " << b.conflicts[i]
                      << "  " << b.conflict_owners[i] << "\n";
        }

        /* Sibling name, not a component prefix: allowed. */
        const ClaimResult d = lanes.claim("lane-d", "dana", "controller", {"src/controller"});
        CHECK(d.granted);

        const ClaimResult c = lanes.claim("lane-c", "carol", "kg",
                                          {"src/kg", "include/cyber/kg.hpp"}, 2);
        CHECK(c.granted);

        /* Exact duplicate id while active is refused with a typed reason. */
        const ClaimResult again = lanes.claim("lane-a", "mallory", "steal", {"docs"});
        CHECK(!again.granted);
        CHECK(again.reason == "lane-exists");
    }
    CHECK(only_db_files(dir, "lanes.db"));
    cleanup(dir);
    return true;
}

bool test_release_reclaim_steer_lookup() {
    const fs::path dir = fresh_dir("lifecycle");
    const std::string db = (dir / "lanes.db").string();
    {
        LaneControl lanes(db);
        CHECK(lanes.claim("lane-a", "alice", "control", {"src/control"}, 1).granted);
        CHECK(lanes.claim("lane-c", "carol", "kg", {"src/kg"}).granted);

        CHECK(lanes.release("lane-a"));
        CHECK(!lanes.release("lane-a"));
        CHECK(!lanes.get("lane-a").has_value());

        const ClaimResult reclaim =
            lanes.claim("lane-a", "dave", "control again", {"src/control"}, 3);
        CHECK(reclaim.granted);
        CHECK(reclaim.reason == "granted");
        const auto got = lanes.get("lane-a");
        CHECK(got.has_value() && got->owner == "dave");

        CHECK(lanes.steer("lane-a", "erin", 8));
        CHECK(!lanes.steer("lane-missing", "erin", 8));
        const auto steered = lanes.get("lane-a");
        CHECK(steered.has_value() && steered->owner == "erin");

        auto ledger = lanes.ledger();
        CHECK(has_ledger(ledger, "claim", "lane-a"));
        CHECK(has_ledger(ledger, "release", "lane-a"));
        CHECK(has_ledger(ledger, "reclaim", "lane-a"));
        CHECK(has_ledger(ledger, "steer", "lane-a"));
        const auto steer_row = std::find_if(ledger.begin(), ledger.end(),
                                            [](const LedgerEntry& e) {
                                                return e.action == "steer";
                                            });
        CHECK(steer_row != ledger.end());
        CHECK(steer_row->detail.find("from=dave") != std::string::npos);
        CHECK(steer_row->detail.find("priority=3->8") != std::string::npos);

        const auto hit = lanes.check("src/control/deep/file.cpp");
        CHECK(hit.has_value() && hit->id == "lane-a" && hit->owner == "erin");
        const auto kg = lanes.check("src/kg/ast_ingestor.cpp");
        CHECK(kg.has_value() && kg->id == "lane-c");
        CHECK(!lanes.check("src/other"));
        CHECK(!lanes.check(""));
        CHECK(lanes.active().size() == 2);
    }
    CHECK(only_db_files(dir, "lanes.db"));
    cleanup(dir);
    return true;
}

bool test_ledger_append_only_and_persistence() {
    const fs::path dir = fresh_dir("ledger");
    const std::string db = (dir / "lanes.db").string();
    std::string receipt;
    {
        LaneControl lanes(db);
        CHECK(lanes.claim("lane-a", "alice", "control", {"src/control"}).granted);
        CHECK(lanes.claim("lane-b", "bob", "kg", {"src/kg"}).granted);

        const std::vector<LedgerEntry> before = lanes.ledger();
        receipt = lanes.ledger_receipt();
        CHECK(receipt.size() == 64);
        CHECK(before.size() == 2);

        /* The SQLite triggers refuse UPDATE and DELETE on the ledger. */
        const auto& api = cyber::sqlite::Api::get();
        sqlite3* raw = nullptr;
        CHECK(api.open_v2(db.c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
        CHECK(raw != nullptr);
        if (raw) {
            char* msg = nullptr;
            const int del = api.exec(raw, "DELETE FROM lane_ledger;", nullptr, nullptr, &msg);
            CHECK(del != SQLITE_OK);
            if (msg) api.free(msg);
            msg = nullptr;
            const int upd =
                api.exec(raw, "UPDATE lane_ledger SET owner='mallory';", nullptr, nullptr, &msg);
            CHECK(upd != SQLITE_OK);
            if (msg) api.free(msg);
            api.close_v2(raw);
        }

        CHECK(lanes.ledger().size() == before.size());
        CHECK(lanes.release("lane-b"));
        CHECK(lanes.ledger_receipt() != receipt);
        receipt = lanes.ledger_receipt();
    }
    CHECK(only_db_files(dir, "lanes.db"));
    {
        LaneControl lanes(db);
        CHECK(lanes.active().size() == 1);
        CHECK(lanes.active()[0].id == "lane-a");
        CHECK(lanes.ledger_receipt() == receipt);
        CHECK(lanes.check("src/control/x.cpp").has_value());
        CHECK(!lanes.check("src/kg/x.cpp"));
    }
    cleanup(dir);
    return true;
}

/* A hang is a failure, not a wait: the watchdog turns an unbounded block into
 * a loud process exit instead of a stuck test binary. */
class Watchdog {
public:
    Watchdog(std::chrono::milliseconds limit, std::string what)
        : what_(std::move(what)) {
        thread_ = std::thread([this, limit] {
            std::unique_lock lk(mu_);
            if (!cv_.wait_for(lk, limit, [this] { return disarmed_; })) {
                std::cerr << "[FAIL] watchdog: " << what_ << " exceeded "
                          << limit.count() << " ms\n";
                std::_Exit(3);
            }
        });
    }
    ~Watchdog() { disarm(); }
    Watchdog(const Watchdog&) = delete;
    Watchdog& operator=(const Watchdog&) = delete;

    void disarm() {
        {
            std::lock_guard lk(mu_);
            if (disarmed_) return;
            disarmed_ = true;
        }
        cv_.notify_all();
        if (thread_.joinable()) thread_.join();
    }

private:
    std::mutex              mu_;
    std::condition_variable cv_;
    bool                    disarmed_ = false;
    std::string             what_;
    std::thread             thread_;
};

/* The constexpr 5x5 matrix is the whole locking semantics: prove every
 * property the plan claims, not just a sample. */
bool test_ast_lock_compatibility_matrix() {
    using M = AstLockMode;
    static_assert(kAstLockModeCount == 5, "the AST lock has exactly five modes");
    const M modes[] = {M::IX, M::S_READ, M::S_SIG, M::X_BODY, M::X};

    /* Symmetric over all 25 pairs (a one-directional bit would be a bug). */
    for (M a : modes) {
        for (M b : modes) {
            CHECK(ast_locks_compatible(a, b) == ast_locks_compatible(b, a));
        }
    }
    /* X is mutually exclusive with everything, including itself. */
    for (M m : modes) {
        CHECK(!ast_locks_compatible(M::X, m));
        CHECK(!ast_locks_compatible(m, M::X));
    }
    /* The concurrency breakthrough: signature readers never block the body
     * writer of the same function. */
    CHECK(ast_locks_compatible(M::S_SIG, M::X_BODY));
    CHECK(ast_locks_compatible(M::X_BODY, M::S_SIG));
    /* ...while a full read of the body does exclude a body writer. */
    CHECK(!ast_locks_compatible(M::S_READ, M::X_BODY));
    CHECK(!ast_locks_compatible(M::X_BODY, M::S_READ));
    /* IX: intent lock, compatible with the shared modes and X-BODY, never X. */
    CHECK(ast_locks_compatible(M::IX, M::S_READ));
    CHECK(ast_locks_compatible(M::IX, M::S_SIG));
    CHECK(ast_locks_compatible(M::IX, M::X_BODY));
    CHECK(!ast_locks_compatible(M::IX, M::X));
    /* Self-compatibility: the shared modes and IX share with themselves; the
     * two exclusive writers (X-BODY, X) never do. */
    CHECK(ast_locks_compatible(M::IX, M::IX));
    CHECK(ast_locks_compatible(M::S_READ, M::S_READ));
    CHECK(ast_locks_compatible(M::S_SIG, M::S_SIG));
    CHECK(!ast_locks_compatible(M::X_BODY, M::X_BODY));
    CHECK(!ast_locks_compatible(M::X, M::X));

    /* Names round-trip and accept the documented spellings. */
    for (M m : modes) {
        const auto parsed = parse_ast_lock_mode(ast_lock_mode_name(m));
        CHECK(parsed.has_value() && *parsed == m);
    }
    CHECK(parse_ast_lock_mode("s-sig") == M::S_SIG);
    CHECK(parse_ast_lock_mode("X_BODY") == M::X_BODY);
    CHECK(!parse_ast_lock_mode("garbage").has_value());
    return true;
}

/* The matrix is not just arithmetic: the claim path enforces it end to end. */
bool test_ast_lock_claims() {
    const fs::path dir = fresh_dir("ast_modes");
    const std::string db = (dir / "lanes.db").string();
    {
        LaneControl lanes(db);

        /* S-SIG and X-BODY on the SAME path acquire together. */
        CHECK(lanes.claim("sig", "reader", "header read", {"src/x.hpp"}, 0,
                          AstLockMode::S_SIG)
                  .granted);
        CHECK(lanes.claim("body", "writer", "body edit", {"src/x.hpp"}, 0,
                          AstLockMode::X_BODY)
                  .granted);

        /* X excludes every mode on a path it holds, including X itself. */
        for (const AstLockMode m :
             {AstLockMode::IX, AstLockMode::S_READ, AstLockMode::S_SIG,
              AstLockMode::X_BODY, AstLockMode::X}) {
            const std::string path = std::string("excl/") + ast_lock_mode_name(m);
            CHECK(lanes.claim(std::string("holder-") + ast_lock_mode_name(m), "h", "hold",
                              {path}, 0, AstLockMode::X)
                      .granted);
            const ClaimResult r =
                lanes.claim(std::string("want-") + ast_lock_mode_name(m), "w", "want",
                            {path}, 0, m);
            CHECK(!r.granted);
            CHECK(r.reason == "overlap");
        }

        /* IX shares with S-READ / S-SIG / X-BODY. */
        for (const AstLockMode m : {AstLockMode::S_READ, AstLockMode::S_SIG,
                                    AstLockMode::X_BODY}) {
            const std::string path = std::string("ix/") + ast_lock_mode_name(m);
            CHECK(lanes.claim(std::string("ix-") + ast_lock_mode_name(m), "h", "intent",
                              {path}, 0, AstLockMode::IX)
                      .granted);
            CHECK(lanes.claim(std::string("peer-") + ast_lock_mode_name(m), "p", "peer",
                              {path}, 0, m)
                      .granted);
        }
    }
    CHECK(only_db_files(dir, "lanes.db"));
    cleanup(dir);
    return true;
}

/* A -> B -> A in the wait-for graph is a typed deadlock, never a wait. */
bool test_wait_for_cycle_is_typed() {
    Watchdog watchdog(std::chrono::milliseconds(5000), "wait-for cycle search");
    const fs::path dir = fresh_dir("wait_cycle");
    const std::string db = (dir / "lanes.db").string();
    {
        LaneControl lanes(db);
        /* A holds X on f1 and wants f2; B holds X on f2 and wants f1. */
        CHECK(lanes.claim("A", "a", "holds f1", {"f1"}, 0, AstLockMode::X).granted);
        CHECK(lanes.claim("B", "b", "holds f2", {"f2"}, 0, AstLockMode::X).granted);

        const WaitResult first = lanes.register_wait("A", "B");
        CHECK(!first.deadlock);
        CHECK(first.reason == "waiting");
        CHECK(first.cycle.empty());

        const WaitResult second = lanes.register_wait("B", "A");
        CHECK(second.deadlock);
        CHECK(second.reason == "deadlock");
        CHECK(second.cycle.size() >= 3);
        CHECK(!second.cycle.empty() && second.cycle.front() == second.cycle.back());
        const auto has = [&second](const std::string& node) {
            return std::find(second.cycle.begin(), second.cycle.end(), node) !=
                   second.cycle.end();
        };
        CHECK(has("A") && has("B"));

        /* Breaking one edge breaks the cycle: no stale deadlock is reported. */
        CHECK(lanes.clear_wait("A"));
        CHECK(lanes.wait_cycle().empty());
    }
    CHECK(only_db_files(dir, "lanes.db"));
    cleanup(dir);
    watchdog.disarm();
    return true;
}

/* A contended acquire blocks for a bounded time and returns "timeout": it
 * never spins forever and never hangs. */
bool test_acquire_wait_is_bounded() {
    Watchdog watchdog(std::chrono::milliseconds(15000), "bounded acquire_wait");
    const fs::path dir = fresh_dir("bounded_wait");
    const std::string db = (dir / "lanes.db").string();
    {
        LaneControl lanes(db);
        CHECK(lanes.claim("holder", "h", "hold", {"f"}, 0, AstLockMode::X).granted);

        AstLockRequest req;
        req.lane_id = "waiter";
        req.owner = "w";
        req.purpose = "blocked on X";
        req.paths = {"f"};
        req.mode = AstLockMode::S_SIG;
        const auto start = std::chrono::steady_clock::now();
        const ClaimResult r = lanes.acquire_wait(req, 150'000'000ull /* 150 ms */);
        const auto elapsed = std::chrono::steady_clock::now() - start;

        CHECK(!r.granted);
        CHECK(r.reason == "timeout");
        CHECK(elapsed >= std::chrono::milliseconds(150));
        CHECK(elapsed < std::chrono::seconds(10));
        CHECK(lanes.wait_cycle().empty());
        std::cout << "bounded wait: reason=" << r.reason << " elapsed_ms="
                  << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count()
                  << "\n";
        /* Once the holder leaves, the same request is granted. */
        CHECK(lanes.release("holder"));
        const ClaimResult again = lanes.acquire_wait(req, 1'000'000'000ull);
        CHECK(again.granted);
        CHECK(lanes.release("waiter"));
    }
    CHECK(only_db_files(dir, "lanes.db"));
    cleanup(dir);
    watchdog.disarm();
    return true;
}

/* Priority reservation fences keep a continuous S-READ stream from starving a
 * pending X macro-refactor. */
bool test_priority_reservation_prevents_starvation() {
    const fs::path dir = fresh_dir("reservation");
    const std::string db = (dir / "lanes.db").string();
    {
        LaneControl lanes(db);
        const std::string path = "src/macro.cpp";

        /* Matched control: with no reservation, a reader is admitted. */
        CHECK(lanes.claim("reader-control", "readers", "stream", {path}, 1,
                          AstLockMode::S_READ)
                  .granted);
        CHECK(lanes.release("reader-control"));

        /* The pending exclusive refactor reserves the path at priority 10. */
        AstLockRequest pending;
        pending.lane_id = "pending-x";
        pending.owner = "refactorer";
        pending.purpose = "macro refactor";
        pending.paths = {path};
        pending.mode = AstLockMode::X;
        pending.priority = 10;
        CHECK(lanes.reserve(pending));
        CHECK(lanes.reservation("pending-x").has_value());

        /* A continuous stream of lower-priority readers is fenced: none of
         * them gets in, so the X cannot starve behind an endless stream. */
        int fenced = 0;
        for (int i = 0; i < 32; ++i) {
            const ClaimResult r =
                lanes.claim("reader-" + std::to_string(i), "readers", "stream", {path}, 1,
                            AstLockMode::S_READ);
            if (!r.granted && r.reason == "reservation-fence") {
                ++fenced;
                CHECK(!r.conflict_lanes.empty());
                CHECK(r.conflict_lanes[0] == "pending-x");
            }
        }
        CHECK(fenced == 32);

        /* The reserved X finally runs (its own reservation never fences it). */
        const ClaimResult x = lanes.claim("pending-x", "refactorer", "macro refactor",
                                          {path}, 10, AstLockMode::X);
        CHECK(x.granted);
        CHECK(lanes.release("pending-x"));

        /* After the refactor, readers flow again. */
        CHECK(lanes.claim("reader-after", "readers", "stream", {path}, 1,
                          AstLockMode::S_READ)
                  .granted);
    }
    CHECK(only_db_files(dir, "lanes.db"));
    cleanup(dir);
    return true;
}

} // namespace

int main() {
    test_overlap_refused_and_disjoint_granted();
    test_release_reclaim_steer_lookup();
    test_ledger_append_only_and_persistence();
    test_ast_lock_compatibility_matrix();
    test_ast_lock_claims();
    test_wait_for_cycle_is_typed();
    test_acquire_wait_is_bounded();
    test_priority_reservation_prevents_starvation();

    if (g_fail != 0) {
        std::cerr << "\nlane_ownership: " << g_fail << " check(s) failed\n";
        return 1;
    }
    std::cout << "\nlane_ownership: all checks passed\n";
    return 0;
}
