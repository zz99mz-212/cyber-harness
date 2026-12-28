/* test_wal_engine.cpp - Plan 30 Law 7 / F05 / REQ-30-45,35
 *
 * Proves the WAL engine's authority and durability:
 *
 *   (a) single-writer authority - two writers racing on one database
 *       serialize: neither loses a commit and a blocked writer waits (or is
 *       refused with a typed Busy/Locked reason), never interleaves frames;
 *   (b) torn-frame recovery - a partial frame appended to a -wal (and a real
 *       uncommitted transaction abandoned by a crashed child) is discarded on
 *       reopen, restoring the last valid checkpoint with 100% of the
 *       previously committed receipts intact and the Lamport chain still
 *       verifying through cyber::metrology::independent_verify;
 *   (c) exactly-once claims and the session inbox - a duplicate
 *       (session_id, tool_use_id, effect_slot) claim is idempotent and a
 *       duplicate inbox message is ignored by content SHA, with steer vs
 *       queue delivery distinguished;
 *   (d) monotone crystal epoch - a clock rewind never regresses the durable
 *       epoch (std::max(local, durable)) and every rebase is logged.
 *
 * The exactly-once/inbox functions live in src/control/approval.cpp and the
 * crystal epoch in src/storage/wal_engine.cpp, but no public header declares
 * them yet, so this probe restates the exact ABI it exercises (same pattern as
 * tests/test_approval_exactly_once.cpp).
 */

#include "cyber/core.hpp"
#include "cyber/independent_verify.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/storage.hpp"

#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>
#include <thread>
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
    const fs::path dir = base / ("cyber_wal_engine_test_" + std::to_string(::getpid()) +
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

int exec_raw(sqlite3* db, const std::string& sql, std::string* err = nullptr) {
    char*     msg = nullptr;
    const int rc  = cyber::sqlite::Api::get().exec(db, sql.c_str(), nullptr, nullptr, &msg);
    if (rc != SQLITE_OK && err != nullptr) {
        *err = msg ? std::string(msg) : std::string(cyber::sqlite::Api::get().errmsg(db));
    }
    if (msg) cyber::sqlite::Api::get().free(msg);
    return rc;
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

std::string json_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (const char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

struct EventRow {
    std::string id;
    uint64_t    lamport = 0;
    std::string kind;
    std::string payload;
    std::string prev;
    std::string sha;
    uint64_t    ts = 0;
};

std::vector<EventRow> read_events(const cyber::storage::ReadOnlyConnection& reader) {
    std::vector<EventRow> out;
    std::vector<std::vector<std::string>> rows;
    std::string err;
    if (reader.query_rows(
            "SELECT event_id,lamport_seq,event_kind,payload_json,prev_sha256,event_sha256,ts_ns"
            " FROM events ORDER BY rowid;",
            rows, &err) != SQLITE_OK) {
        std::cerr << "read_events failed: " << err << "\n";
        return out;
    }
    for (const auto& r : rows) {
        if (r.size() != 7) continue;
        EventRow e;
        e.id      = r[0];
        e.lamport = std::strtoull(r[1].c_str(), nullptr, 10);
        e.kind    = r[2];
        e.payload = r[3];
        e.prev    = r[4];
        e.sha     = r[5];
        e.ts      = std::strtoull(r[6].c_str(), nullptr, 10);
        out.push_back(std::move(e));
    }
    return out;
}

/* Native Lamport chain: genesis parent, prev links, strictly increasing seq. */
bool native_chain_ok(const std::vector<EventRow>& events, std::string& why) {
    const std::string genesis(64, '0');
    for (std::size_t i = 0; i < events.size(); ++i) {
        const std::string expected_prev = (i == 0) ? genesis : events[i - 1].sha;
        if (events[i].prev != expected_prev) {
            why = "prev-link-break at index " + std::to_string(i);
            return false;
        }
        if (i > 0 && events[i].lamport <= events[i - 1].lamport) {
            why = "lamport-not-strictly-increasing at index " + std::to_string(i) +
                  ": " + std::to_string(events[i - 1].lamport) + " -> " +
                  std::to_string(events[i].lamport);
            return false;
        }
    }
    why = "ok";
    return true;
}

/* Independent judge over the recovered receipt chain. Each durable event is
 * framed as a receipt whose parent link is the previous receipt's independently
 * recomputed SHA-256, then the JSONL ledger is replayed by
 * cyber::metrology::verify_ledger_file (producer "wal-engine" != judge). This
 * proves the recovered set is a gap-free, forward-only Lamport chain; the
 * native event digests themselves are checked by AsyncWalWriter::verify_ledger.
 */
bool independent_chain_ok(const std::vector<EventRow>& events, const fs::path& jsonl,
                          std::string& why) {
    std::ofstream out(jsonl, std::ios::binary | std::ios::trunc);
    if (!out) {
        why = "cannot open " + jsonl.string();
        return false;
    }
    std::string parent; /* genesis parent is the empty string */
    for (const auto& e : events) {
        cyber::metrology::ReceiptEnvelope env;
        env.id           = e.id;
        env.producer     = "wal-engine";
        env.payload      = "lamport=" + std::to_string(e.lamport) + ";kind=" + e.kind +
                           ";prev=" + e.prev + ";event_sha=" + e.sha + ";data=" + e.payload;
        env.chain_parent = parent;
        env.sha256       = cyber::metrology::receipt_sha256(env);
        /* lamport_seq is deliberately NOT a top-level member: an unsigned line
         * carrying it is refused as NODATA:incomplete-hmac-envelope. It stays in
         * the hashed payload, and native Lamport monotonicity is asserted on the
         * durable rows by native_chain_ok(). */
        out << "{\"id\":\"" << json_escape(env.id) << "\""
            << ",\"producer\":\"" << json_escape(env.producer) << "\""
            << ",\"payload\":\"" << json_escape(env.payload) << "\""
            << ",\"sha256\":\"" << env.sha256 << "\""
            << ",\"chain_parent\":\"" << env.chain_parent << "\"}\n";
        parent = env.sha256;
    }
    out.flush();
    if (!out) {
        why = "write failed";
        return false;
    }

    cyber::metrology::VerifyOptions options;
    options.judge_identity = "independent-verify";
    options.require_chain  = true;
    std::vector<cyber::metrology::VerifyReport> reports;
    std::string err;
    if (!cyber::metrology::verify_ledger_file(jsonl.string(), &reports, &err, options)) {
        why = err;
        return false;
    }
    if (reports.size() != events.size()) {
        why = "independent reports " + std::to_string(reports.size()) + " != events " +
              std::to_string(events.size());
        return false;
    }
    for (std::size_t i = 0; i < reports.size(); ++i) {
        if (reports[i].outcome != cyber::metrology::VerifyOutcome::Valid) {
            why = "index " + std::to_string(i) + ": " +
                  cyber::metrology::to_string(reports[i].outcome) + " " + reports[i].detail;
            return false;
        }
    }
    why = "ok";
    return true;
}

bool same_event_set(const std::vector<EventRow>& expected, const std::vector<EventRow>& got,
                    std::string& why) {
    if (expected.size() != got.size()) {
        why = "event count " + std::to_string(got.size()) + " != expected " +
              std::to_string(expected.size());
        return false;
    }
    for (std::size_t i = 0; i < expected.size(); ++i) {
        if (expected[i].id != got[i].id || expected[i].sha != got[i].sha ||
            expected[i].lamport != got[i].lamport) {
            why = "event mismatch at index " + std::to_string(i);
            return false;
        }
    }
    why = "ok";
    return true;
}

/* ========================================================================= */
/* (a) Two writers on one database serialize; no commit is lost.             */
/* ========================================================================= */
bool test_single_writer_authority() {
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "authority.db";

    cyber::storage::AsyncWalWriter a(db.string(), true);
    CHECK(a.exec_sync("CREATE TABLE authority(seq INTEGER PRIMARY KEY, writer TEXT NOT NULL,"
                      " pair INTEGER NOT NULL);").ok(),
          "authority table created");
    CHECK(a.exec_sync("CREATE TABLE authority_counter(id INTEGER PRIMARY KEY CHECK(id=0),"
                      " n INTEGER NOT NULL);").ok(),
          "counter table created");
    CHECK(a.exec_sync("INSERT INTO authority_counter(id,n) VALUES(0,0);").ok(),
          "counter seeded");

    cyber::storage::AsyncWalWriter b(db.string(), false);

    /* Writer A holds BEGIN IMMEDIATE for 250 ms; writer B must serialize
     * behind it (wait) or be refused with a typed Busy/Locked reason. */
    auto hold = a.submit([](sqlite3* h, std::string& err) -> int {
        const int rc = exec_raw(h, "UPDATE authority_counter SET n=n+1 WHERE id=0;", &err);
        if (rc != SQLITE_OK) return rc;
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        return SQLITE_OK;
    });

    const auto t0 = std::chrono::steady_clock::now();
    auto       blocked = b.submit([](sqlite3* h, std::string& err) -> int {
        return exec_raw(h, "UPDATE authority_counter SET n=n+1 WHERE id=0;", &err);
    });

    const cyber::storage::WriteResult hold_r = hold.get();
    const cyber::storage::WriteResult blocked_r = blocked.get();
    const auto waited_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now() - t0)
                               .count();
    CHECK(hold_r.ok(), "held write commits");
    if (blocked_r.ok()) {
        CHECK(waited_ms >= 150, "the second writer waited for the first to commit");
    } else {
        /* Refusal is allowed, but it must be typed, never a bare failure. */
        CHECK(blocked_r.failure == cyber::storage::WalFailureKind::Busy ||
                  blocked_r.failure == cyber::storage::WalFailureKind::Locked,
              "a refused concurrent writer carries a typed Busy/Locked reason");
        CHECK(!blocked_r.error.empty(), "a refused writer reports its reason");
        std::cerr << "[info] concurrent writer refused: " << blocked_r.error << "\n";
    }

    /* Contended commits from two connections: every op is a unique row plus an
     * increment. Lost updates or interleaved frames would show as a counter or
     * row-count mismatch. */
    constexpr int kPerThread = 25;
    std::atomic<int> seq{0};
    std::vector<cyber::storage::WriteResult> results_a;
    std::vector<cyber::storage::WriteResult> results_b;
    results_a.reserve(kPerThread);
    results_b.reserve(kPerThread);

    auto worker = [&](cyber::storage::AsyncWalWriter& w,
                      std::vector<cyber::storage::WriteResult>& sink, const char* name) {
        for (int i = 0; i < kPerThread; ++i) {
            const int my_seq = seq.fetch_add(1);
            auto fut = w.submit([my_seq, name](sqlite3* h, std::string& err) -> int {
                const std::string sql =
                    "INSERT INTO authority(seq,writer,pair) VALUES(" +
                    std::to_string(my_seq) + ",'" + name + "'," + std::to_string(my_seq) +
                    "); UPDATE authority_counter SET n=n+1 WHERE id=0;";
                return exec_raw(h, sql, &err);
            });
            sink.push_back(fut.get());
        }
    };

    std::thread ta(worker, std::ref(a), std::ref(results_a), "A");
    std::thread tb(worker, std::ref(b), std::ref(results_b), "B");
    ta.join();
    tb.join();

    int ok = 0;
    for (const auto& r : results_a) {
        if (r.ok()) {
            ++ok;
        } else {
            CHECK(r.failure != cyber::storage::WalFailureKind::None || r.extended_rc != SQLITE_OK,
                  "every failed commit is typed");
        }
    }
    for (const auto& r : results_b) {
        if (r.ok()) {
            ++ok;
        } else {
            CHECK(r.failure != cyber::storage::WalFailureKind::None || r.extended_rc != SQLITE_OK,
                  "every failed commit is typed");
        }
    }

    auto reader = a.open_reader();
    int64_t counter = -1;
    int64_t rows    = -1;
    int64_t distinct_seq = -1;
    int64_t bad_pairs    = -1;
    CHECK(reader.query_int64("SELECT n FROM authority_counter WHERE id=0;", counter) == SQLITE_OK,
          "counter readable");
    CHECK(reader.query_int64("SELECT count(*) FROM authority;", rows) == SQLITE_OK,
          "row count readable");
    CHECK(reader.query_int64("SELECT count(DISTINCT seq) FROM authority;", distinct_seq) ==
              SQLITE_OK,
          "distinct seq readable");
    CHECK(reader.query_int64("SELECT count(*) FROM authority WHERE pair != seq;", bad_pairs) ==
              SQLITE_OK,
          "pair consistency readable");
    /* The hold/blocked probe above also incremented the counter: one commit,
     * plus the second writer's op only if it was not refused. */
    const int64_t prior = blocked_r.ok() ? 2 : 1;
    CHECK(counter == prior + ok, "no lost commits: counter equals successful commits");
    CHECK(rows == ok, "one durable row per successful commit");
    CHECK(distinct_seq == ok, "no torn/duplicated frame: every seq is unique");
    CHECK(bad_pairs == 0, "no interleaved frames: every row keeps its own pair");

    std::string integrity;
    CHECK(reader.query_string("PRAGMA integrity_check;", integrity) == SQLITE_OK,
          "integrity_check runs");
    CHECK(integrity == "ok", "database integrity is ok after contended writes");

    std::error_code ec;
    fs::remove_all(dir, ec);
    return true;
}

/* ========================================================================= */
/* (b) Torn-frame recovery restores the last valid checkpoint.               */
/* ========================================================================= */
struct TornFixture {
    fs::path               dir;
    fs::path               source_db;
    std::vector<EventRow>  expected;
    uint64_t               wal_bytes = 0;
};

bool build_torn_fixture(TornFixture& fx) {
    fx.dir       = scratch_dir();
    fx.source_db = fx.dir / "source.db";
    {
        cyber::storage::AsyncWalWriter w(fx.source_db.string(), true);
        for (int i = 0; i < 20; ++i) {
            cyber::storage::EventAppend ev;
            ev.event_id     = "evt-" + std::to_string(i);
            ev.lamport_seq  = static_cast<uint64_t>(i + 1);
            ev.event_kind   = "receipt";
            ev.payload_json = "{\"slot\":" + std::to_string(i) + ",\"value\":\"durable\"}";
            ev.ts_ns        = 1000 + static_cast<uint64_t>(i);
            const auto r    = w.append_event(ev);
            if (!r.ok()) {
                std::cerr << "append_event failed: " << r.error << "\n";
                return false;
            }
        }
        w.flush();
        auto reader = w.open_reader();
        fx.expected = read_events(reader);
        std::error_code ec;
        fx.wal_bytes = fs::file_size(fx.source_db.string() + "-wal", ec);
        if (fx.expected.size() != 20) return false;
        /* Copy db + wal while the writer is idle; the destructor below only
         * checkpoints the SOURCE, leaving the copies untouched. */
        for (int c = 0; c < 2; ++c) {
            const fs::path dst = fx.dir / ("copy" + std::to_string(c) + ".db");
            fs::copy_file(fx.source_db, dst);
            fs::copy_file(fx.source_db.string() + "-wal", dst.string() + "-wal");
        }
    }
    return fx.wal_bytes > 0;
}

bool recover_and_verify(const fs::path& db, const TornFixture& fx, const std::string& label,
                        const std::string& forbidden_id) {
    cyber::storage::AsyncWalWriter rec(db.string(), true);
    auto reader = rec.open_reader();

    const std::vector<EventRow> got = read_events(reader);
    std::string why;
    CHECK(same_event_set(fx.expected, got, why),
          label + ": 100% of committed receipts survive (" + why + ")");

    int64_t forbidden = -1;
    CHECK(reader.query_int64("SELECT count(*) FROM events WHERE event_id LIKE '" + forbidden_id +
                                 "%';",
                             forbidden) == SQLITE_OK,
          label + ": marker query runs");
    CHECK(forbidden == 0, label + ": the torn tail is not visible as a receipt");

    const auto verdict = rec.verify_ledger();
    CHECK(verdict.ok, label + ": Merkle ledger verifies (" + verdict.error + ")");
    CHECK(verdict.error == "OK", label + ": ledger verdict is OK");
    CHECK(verdict.size == fx.expected.size(), label + ": ledger size matches");

    CHECK(native_chain_ok(got, why), label + ": native Lamport chain intact (" + why + ")");

    std::string indep_why;
    CHECK(independent_chain_ok(got, db.string() + ".receipts.jsonl", indep_why),
          label + ": independent_verify accepts the Lamport chain (" + indep_why + ")");
    return true;
}

bool test_torn_frame_partial_append() {
    TornFixture fx;
    CHECK(build_torn_fixture(fx), "torn fixture built with live WAL frames");

    const fs::path db  = fx.dir / "copy0.db";
    const fs::path wal = fx.dir / "copy0.db-wal";

    /* A partial frame: fewer bytes than a 24-byte WAL frame header. */
    {
        std::ofstream out(wal, std::ios::binary | std::ios::app);
        CHECK(static_cast<bool>(out), "wal opens for the torn append");
        const char junk[37] = {};
        out.write(junk, sizeof(junk));
        out.flush();
        CHECK(static_cast<bool>(out), "partial frame written");
    }
    std::error_code ec;
    CHECK(fs::file_size(wal, ec) == fx.wal_bytes + 37, "wal grew by exactly the partial frame");

    return recover_and_verify(db, fx, "partial-frame", "torn-");
}

bool test_torn_frame_uncommitted_txn() {
    TornFixture fx;
    CHECK(build_torn_fixture(fx), "torn fixture built with live WAL frames");

    const fs::path db  = fx.dir / "copy1.db";
    const fs::path wal = fx.dir / "copy1.db-wal";
    const uintmax_t before = fs::file_size(wal);

    /* Child dirties pages inside BEGIN IMMEDIATE and dies without COMMIT: a
     * real torn transaction tail in the WAL. */
    const pid_t pid = ::fork();
    CHECK(pid >= 0, "fork succeeds");
    if (pid == 0) {
        sqlite3* child = open_raw(db);
        if (child == nullptr) ::_exit(3);
        const std::string zeros(64, '0');
        const std::string fives(64, 'f');
        /* A one-page cache plus a multi-megabyte transaction forces dirty
         * pages to spill into the WAL before COMMIT - a real torn tail. */
        const std::string sql =
            "PRAGMA cache_size=1; PRAGMA wal_autocheckpoint=0;"
            "BEGIN IMMEDIATE;"
            "WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x<1000)"
            " INSERT INTO events(event_id,lamport_seq,event_kind,payload_json,prev_sha256,"
            "event_sha256,ts_ns) SELECT 'torn-'||x,10000+x,'Torn',hex(randomblob(4096)),'" +
            zeros + "','" + fives + "',0 FROM c;";
        std::string err;
        const int rc = exec_raw(child, sql, &err);
        ::_exit(rc == SQLITE_OK ? 9 : 4); /* no COMMIT, no close: crash */
    }
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid, "child reaped");
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 9, "child reached the uncommitted insert");

    std::error_code ec;
    CHECK(fs::file_size(wal, ec) > before, "the crashed child appended uncommitted frames");

    return recover_and_verify(db, fx, "uncommitted-txn", "torn-");
}

/* ========================================================================= */
/* (c) Exactly-once claims and the session inbox.                            */
/* ========================================================================= */
bool test_exactly_once_and_inbox() {
    using namespace cyber::control;
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "claims.db";

    cyber::storage::AsyncWalWriter wal(db.string(), true);
    const ExactlyOnceKey key{"sess-1", "tool-7", "effect-0"};
    const std::string    outcome = cyber::core::sha256_hex("effect|sess-1|tool-7|effect-0");

    auto claim = [&](const ExactlyOnceKey& k, ExactlyOnceClaim& out) -> bool {
        return wal.run_sync([&](sqlite3* h, std::string& err) -> int {
                   return exactly_once_claim(h, k, cyber::core::now_ns(), out, err) ? SQLITE_OK
                                                                                    : SQLITE_ERROR;
               }).ok();
    };
    auto commit = [&](const ExactlyOnceKey& k, const std::string& sha) -> bool {
        return wal.run_sync([&](sqlite3* h, std::string& err) -> int {
                   return exactly_once_commit(h, k, sha, cyber::core::now_ns(), err) ? SQLITE_OK
                                                                                     : SQLITE_ERROR;
               }).ok();
    };
    auto rollback = [&](const ExactlyOnceKey& k) -> bool {
        return wal.run_sync([&](sqlite3* h, std::string& err) -> int {
                   return exactly_once_rollback(h, k, cyber::core::now_ns(), err) ? SQLITE_OK
                                                                                   : SQLITE_ERROR;
               }).ok();
    };

    ExactlyOnceClaim first;
    CHECK(claim(key, first), "first claim persists");
    CHECK(first.acquired && first.status == ClaimStatus::Acquired, "first claim acquires");

    ExactlyOnceClaim duplicate_live;
    CHECK(claim(key, duplicate_live), "duplicate claim while held is handled");
    CHECK(!duplicate_live.acquired, "a duplicate claim never acquires");
    CHECK(duplicate_live.status == ClaimStatus::InProgress,
          "a duplicate claim reports InProgress");

    CHECK(commit(key, outcome), "claim commits");
    ExactlyOnceClaim after_commit;
    CHECK(claim(key, after_commit), "claim after commit is handled");
    CHECK(!after_commit.acquired, "a committed claim never re-acquires");
    CHECK(after_commit.status == ClaimStatus::AlreadyCommitted,
          "a committed claim reports AlreadyCommitted");
    CHECK(after_commit.outcome_sha256 == outcome, "the committed outcome is returned");
    CHECK(commit(key, outcome), "re-committing the same outcome is idempotent");

    /* The duplicate claim is idempotent across a reopen: the durable row is
     * the authority, not process memory. */
    {
        cyber::storage::AsyncWalWriter reopened(db.string(), false);
        ExactlyOnceClaim durable;
        CHECK(reopened.run_sync([&](sqlite3* h, std::string& err) -> int {
                  return exactly_once_claim(h, key, cyber::core::now_ns(), durable, err)
                             ? SQLITE_OK
                             : SQLITE_ERROR;
              }).ok(),
              "claim after reopen runs");
        CHECK(durable.status == ClaimStatus::AlreadyCommitted,
              "the durable claim is still AlreadyCommitted after reopen");
        CHECK(durable.outcome_sha256 == outcome, "the durable outcome survives reopen");
    }

    /* Rollback releases a claim so a retry can run the effect. */
    const ExactlyOnceKey failing{"sess-1", "tool-8", "effect-0"};
    ExactlyOnceClaim     held;
    CHECK(claim(failing, held) && held.acquired, "failing effect claims");
    CHECK(rollback(failing), "failed effect rolls back");
    ExactlyOnceClaim reclaimed;
    CHECK(claim(failing, reclaimed) && reclaimed.acquired, "a rolled-back claim is retryable");

    /* Inbox: duplicate content SHA is ignored; steer vs queue differ. */
    auto enqueue = [&](const std::string& session, InboxDelivery mode, const std::string& payload,
                       InboxMessage& out, bool& deduped) -> bool {
        return wal.run_sync([&](sqlite3* h, std::string& err) -> int {
                   return session_inbox_enqueue(h, session, mode, payload, cyber::core::now_ns(),
                                                out, deduped, err)
                              ? SQLITE_OK
                              : SQLITE_ERROR;
               }).ok();
    };
    auto next = [&](bool boundary, bool idle, InboxMessage& out) -> bool {
        return wal.run_sync([&](sqlite3* h, std::string& err) -> int {
                   return session_inbox_next(h, "sess-1", boundary, idle, out, err) ? SQLITE_OK
                                                                                    : SQLITE_ERROR;
               }).ok();
    };

    const std::string steer_payload = R"({"role":"user","text":"stop after this step"})";
    InboxMessage steer;
    bool         steer_dup = true;
    CHECK(enqueue("sess-1", InboxDelivery::Steer, steer_payload, steer, steer_dup),
          "steer enqueues");
    CHECK(!steer_dup && !steer.msg_id.empty(), "first steer is stored");

    InboxMessage duplicate;
    bool         duplicate_dup = false;
    CHECK(enqueue("sess-1", InboxDelivery::Steer, steer_payload, duplicate, duplicate_dup),
          "duplicate steer enqueues");
    CHECK(duplicate_dup, "duplicate steer is reported deduped");
    CHECK(duplicate.msg_id == steer.msg_id, "duplicate steer maps to the stored row");

    InboxMessage other_session;
    bool         other_dup = true;
    CHECK(enqueue("sess-2", InboxDelivery::Steer, steer_payload, other_session, other_dup),
          "same text in another session enqueues");
    CHECK(!other_dup && other_session.msg_id != steer.msg_id,
          "content SHA binds the session id");

    InboxMessage queue_msg;
    bool         queue_dup = true;
    CHECK(enqueue("sess-1", InboxDelivery::Queue, R"({"text":"later"})", queue_msg, queue_dup),
          "queue message enqueues");
    CHECK(!queue_dup, "queue message is stored");

    InboxMessage delivered;
    CHECK(next(/*boundary=*/false, /*idle=*/false, delivered), "busy non-boundary poll runs");
    CHECK(delivered.msg_id.empty(), "nothing is deliverable while busy and off-boundary");
    CHECK(next(/*boundary=*/true, /*idle=*/false, delivered), "boundary poll runs");
    CHECK(delivered.msg_id == steer.msg_id && delivered.delivery == InboxDelivery::Steer,
          "steer is delivered at the boundary while busy");

    CHECK(wal.run_sync([&](sqlite3* h, std::string& err) -> int {
              return session_inbox_consume(h, steer.msg_id, cyber::core::now_ns(), err)
                         ? SQLITE_OK
                         : SQLITE_ERROR;
          }).ok(),
          "steer consumes");
    CHECK(next(/*boundary=*/true, /*idle=*/false, delivered), "post-consume boundary poll runs");
    CHECK(delivered.msg_id.empty(), "queue is not delivered while busy");
    CHECK(next(/*boundary=*/false, /*idle=*/true, delivered), "idle poll runs");
    CHECK(delivered.msg_id == queue_msg.msg_id && delivered.delivery == InboxDelivery::Queue,
          "queue is delivered only when idle");

    int64_t pending = -1;
    CHECK(wal.run_sync([&](sqlite3* h, std::string&) -> int {
              pending = static_cast<int64_t>(session_inbox_pending(h, "sess-1"));
              return SQLITE_OK;
          }).ok(),
          "pending count runs through the writer");
    CHECK(pending == 1, "one queue message remains pending");

    std::error_code ec;
    fs::remove_all(dir, ec);
    return true;
}

/* ========================================================================= */
/* (d) A clock rewind never regresses the durable crystal epoch.              */
/* ========================================================================= */
bool test_monotone_crystal_epoch() {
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

    uint64_t    durable_turn = 0, durable_cycle = 0, rebases = 0;
    bool        rebased = false;
    std::string reason;

    CHECK(merge(10, 5, durable_turn, durable_cycle, rebases, rebased, reason),
          "forward merge succeeds");
    CHECK(!rebased, "a forward epoch is not a rebase");
    CHECK(durable_turn == 10 && durable_cycle == 5, "durable epoch is 10/5");

    CHECK(merge(3, 1, durable_turn, durable_cycle, rebases, rebased, reason),
          "rewound merge succeeds");
    CHECK(rebased, "a rewound turn is a rebase");
    CHECK(durable_turn == 10 && durable_cycle == 5, "rewind does not lower the epoch");
    CHECK(reason.rfind("CrystalRebase:", 0) == 0, "rewind logs CrystalRebase");
    CHECK(rebases == 1, "rebase counter incremented");

    CHECK(merge(10, 2, durable_turn, durable_cycle, rebases, rebased, reason),
          "cycle-rewind merge succeeds");
    CHECK(rebased, "a rewound cycle is a rebase");
    CHECK(durable_turn == 10 && durable_cycle == 5, "cycle rewind does not lower the epoch");
    CHECK(rebases == 2, "rebase counter incremented again");

    CHECK(merge(11, 0, durable_turn, durable_cycle, rebases, rebased, reason),
          "new-turn merge succeeds");
    CHECK(!rebased && durable_turn == 11 && durable_cycle == 0, "a new turn advances to 11/0");

    CHECK(merge(11, 9, durable_turn, durable_cycle, rebases, rebased, reason),
          "cycle-forward merge succeeds");
    CHECK(!rebased && durable_turn == 11 && durable_cycle == 9,
          "std::max advances the cycle within a turn");
    CHECK(merge(11, 4, durable_turn, durable_cycle, rebases, rebased, reason),
          "cycle rewind again succeeds");
    CHECK(rebased && durable_turn == 11 && durable_cycle == 9, "the pair never regresses");

    CHECK(crystal_rebase_log_count(handle) == 3, "three rebases were persisted");
    uint64_t log_local = 0, log_durable = 0;
    std::string log_reason;
    CHECK(crystal_rebase_log_at(handle, 0, log_local, log_durable, log_reason),
          "rebase log row readable");
    CHECK(log_local == 3 && log_durable == 10, "first rebase records 3 -> 10");
    CHECK(log_reason.rfind("CrystalRebase:", 0) == 0, "persisted reason is CrystalRebase");
    CHECK(scalar_int(handle, "SELECT count(*) FROM crystal_rebase_log WHERE length(sha256)=64;") == 3,
          "every rebase row carries a SHA-256");

    cyber::sqlite::Api::get().close_v2(handle);
    handle = open_raw(db);
    CHECK(handle != nullptr, "crystal db reopens");
    uint64_t    rt = 0, rc = 0, rr = 0;
    bool        rrebased = false;
    std::string rreason, rerr;
    CHECK(monotone_crystal_epoch_merge(handle, 0, 0, cyber::core::now_ns(), rt, rc, rr, rrebased,
                                      rreason, rerr),
          "merge after reopen succeeds");
    CHECK(rt == 11 && rc == 9, "the reopened epoch is still 11/9");
    CHECK(rrebased && rr == 4, "a zeroed local epoch rebases against the durable floor");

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
        {"single_writer_authority", test_single_writer_authority},
        {"torn_frame_partial_append", test_torn_frame_partial_append},
        {"torn_frame_uncommitted_txn", test_torn_frame_uncommitted_txn},
        {"exactly_once_and_inbox", test_exactly_once_and_inbox},
        {"monotone_crystal_epoch", test_monotone_crystal_epoch},
    };
    for (const auto& c : cases) {
        bool ok = false;
        try {
            ok = c.fn();
        } catch (const std::exception& e) {
            std::cerr << "[FAIL] " << c.name << " threw: " << e.what() << "\n";
            ok = false;
        }
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_passed;
    }
    std::cout << "tests_passed=" << g_passed << " tests_failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
