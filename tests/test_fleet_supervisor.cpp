#include "cyber/fleet_supervisor.hpp"
#include "cyber/sqlite_dyn.hpp"

#include "scratch_root.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

namespace fleet = cyber::fleet;

namespace {

test_support::ScratchRoot g_scratch;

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

std::optional<fleet::LaneRecord> find_lane(const fleet::FleetSupervisor& sup,
                                          std::string_view lane_id) {
    for (const auto& lane : sup.fleet_list()) {
        if (lane.lane_id == lane_id) return lane;
    }
    return std::nullopt;
}

/* ---------------------------------------------------------------------------
 * Durable-store test fixtures: a per-process scratch root (tests/scratch_root.hpp)
 * and a read probe that inspects the database out-of-band, so the
 * persistence assertions do not trust the supervisor's own memory.
 * ------------------------------------------------------------------------- */

std::string scratch_root() {
    return g_scratch.path().string();
}

struct TempDb {
    std::filesystem::path dir;
    std::filesystem::path db;

    TempDb() {
        static std::atomic<unsigned> seq{0};
        dir = std::filesystem::path(scratch_root()) /
              ("fleet_sup_" + std::to_string(::getpid()) + "_" +
               std::to_string(seq.fetch_add(1)));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        db = dir / "fleet.db";
    }
    ~TempDb() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    TempDb(const TempDb&) = delete;
    TempDb& operator=(const TempDb&) = delete;

    std::string path() const { return db.string(); }
};

class DbProbe {
public:
    explicit DbProbe(const std::string& path) {
        const auto& api = cyber::sqlite::Api::get();
        if (api.open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) {
            db_ = nullptr;
        }
    }
    ~DbProbe() {
        if (db_ != nullptr) cyber::sqlite::Api::get().close_v2(db_);
    }
    DbProbe(const DbProbe&) = delete;
    DbProbe& operator=(const DbProbe&) = delete;

    std::optional<std::string> text(const std::string& sql) {
        if (db_ == nullptr) return std::nullopt;
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* st = nullptr;
        if (api.prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
            return std::nullopt;
        }
        std::optional<std::string> out;
        if (api.step(st) == SQLITE_ROW) {
            const unsigned char* t = api.column_text(st, 0);
            const int n = api.column_bytes(st, 0);
            out = t != nullptr
                      ? std::string(reinterpret_cast<const char*>(t), static_cast<size_t>(n))
                      : std::string();
        }
        api.finalize(st);
        return out;
    }

    std::optional<int64_t> integer(const std::string& sql) {
        if (db_ == nullptr) return std::nullopt;
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* st = nullptr;
        if (api.prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
            return std::nullopt;
        }
        std::optional<int64_t> out;
        if (api.step(st) == SQLITE_ROW) out = api.column_int64(st, 0);
        api.finalize(st);
        return out;
    }

    /* Raw statement execution for out-of-band corruption/adversarial probes. */
    bool exec(const std::string& sql) {
        if (db_ == nullptr) return false;
        const auto& api = cyber::sqlite::Api::get();
        char* message = nullptr;
        const int rc = api.exec(db_, sql.c_str(), nullptr, nullptr, &message);
        if (message != nullptr) api.free(message);
        return rc == SQLITE_OK;
    }

private:
    sqlite3* db_{nullptr};
};

std::string probe_text(const std::string& db, const std::string& sql) {
    DbProbe probe(db);
    return probe.text(sql).value_or("<none>");
}

int64_t probe_int(const std::string& db, const std::string& sql) {
    DbProbe probe(db);
    return probe.integer(sql).value_or(-1);
}

/* CW_31_48: a Reserved slot without a launch receipt is reaped as a ghost after
 * the TTL; a confirmed launch is not. The empty-session launch attempt is the
 * non-vacuity hook: if confirm_launch() ever admitted it, the slot would stay
 * live and this case would fail. */
void test_ghost_reap() {
    fleet::FleetSupervisor sup(4);
    const uint64_t t0 = 1'000'000;
    std::string err;

    CHECK(sup.reserve_lane("L-ghost", {"src/a.cpp"}, t0, false, &err).has_value());
    CHECK(sup.reserve_lane("L-real", {"src/b.cpp"}, t0, false, &err).has_value());

    /* No session_id => no live launch. The slot must stay Reserved. */
    CHECK(!sup.confirm_launch("L-ghost", "", 4242, "/tmp/wt/ghost", t0 + 1));
    auto ghost = find_lane(sup, "L-ghost");
    CHECK(ghost.has_value());
    CHECK(ghost && ghost->state == fleet::LaneState::Reserved);
    CHECK(ghost && ghost->session_id.empty());

    /* A real launch receipt is durable. */
    CHECK(sup.confirm_launch("L-real", "ses_real", 4243, "/tmp/wt/real", t0 + 1));

    /* Exactly at the TTL nothing is reaped; one ns past it the ghost is. */
    auto rep = sup.sweep(t0 + 10'000'000'000ULL);
    CHECK(rep.ghost_slots_reaped == 0);
    rep = sup.sweep(t0 + 10'000'000'001ULL);
    CHECK(rep.ghost_slots_reaped == 1);

    ghost = find_lane(sup, "L-ghost");
    CHECK(ghost && ghost->state == fleet::LaneState::Reaped);
    CHECK(ghost && ghost->last_error == "REAPED:ghost-slot-no-launch-receipt");
    const auto real = find_lane(sup, "L-real");
    CHECK(real && real->state == fleet::LaneState::LiveModel);
    CHECK(real && real->session_id == "ses_real");
    CHECK(real && real->pid == 4243);
    CHECK(real && real->worktree_path == "/tmp/wt/real");
}

/* An Interrupted lane is resumed at most max_resumes times, then reaped with a
 * typed reason. */
void test_auto_resume_then_reap() {
    fleet::FleetSupervisor sup(2);
    constexpr uint32_t kMaxResumes = 3;
    uint64_t t = 10;

    CHECK(sup.reserve_lane("L1", {}, t, false).has_value());
    CHECK(sup.confirm_launch("L1", "ses_1", 100, "/tmp/wt/1", t));
    CHECK(sup.record_part_heartbeat("L1", fleet::LaneState::LiveTool, t, 1024));

    for (uint32_t i = 0; i < kMaxResumes; ++i) {
        CHECK(sup.record_part_heartbeat("L1", fleet::LaneState::Interrupted, t, 0,
                                       "ECONNRESET"));
        const auto rep =
            sup.sweep(t + 1, 10'000'000'000ULL, 900'000'000'000ULL, kMaxResumes);
        CHECK(rep.interrupted_relaunched == 1);
        CHECK(rep.hung_killed == 0);
        const auto lane = find_lane(sup, "L1");
        CHECK(lane && lane->state == fleet::LaneState::LiveModel);
        CHECK(lane && lane->resume_attempts == i + 1);
        t += 2;
    }

    CHECK(sup.record_part_heartbeat("L1", fleet::LaneState::Interrupted, t, 0,
                                   "ECONNRESET"));
    auto rep = sup.sweep(t + 1, 10'000'000'000ULL, 900'000'000'000ULL, kMaxResumes);
    CHECK(rep.interrupted_relaunched == 0);
    CHECK(rep.hung_killed == 1);
    auto lane = find_lane(sup, "L1");
    CHECK(lane && lane->state == fleet::LaneState::Reaped);
    CHECK(lane && lane->last_error == "REAPED:max-resumes-exceeded");
    CHECK(lane && lane->resume_attempts == kMaxResumes);

    /* A reaped lane is terminal: later sweeps do not resurrect it. */
    rep = sup.sweep(t + 2, 10'000'000'000ULL, 900'000'000'000ULL, kMaxResumes);
    CHECK(rep.interrupted_relaunched == 0);
    CHECK(rep.hung_killed == 0);
}

/* TextDone is a completed lane, reaped immediately even when hang_ttl is 0. */
void test_text_done_not_hung() {
    fleet::FleetSupervisor sup(2);
    const uint64_t t = 5;

    CHECK(sup.reserve_lane("T", {}, t, false).has_value());
    CHECK(sup.confirm_launch("T", "ses_t", 7, "/tmp/wt/t", t));
    CHECK(sup.record_part_heartbeat("T", fleet::LaneState::TextDone, t + 1, 2048));

    const auto rep = sup.sweep(t + 2, 10'000'000'000ULL, /*hang_ttl=*/0, 3);
    CHECK(rep.completed_reaped == 1);
    CHECK(rep.hung_killed == 0);

    const auto lane = find_lane(sup, "T");
    CHECK(lane && lane->state == fleet::LaneState::Reaped);
    CHECK(lane && lane->last_error.empty()); /* not "HUNG:..." */
    CHECK(lane && lane->peak_rss_bytes == 2048);
}

/* A silent live lane becomes Interrupted (hang), not a phantom-live record. */
void test_hang_detection() {
    fleet::FleetSupervisor sup(2);
    const uint64_t t = 100;
    constexpr uint64_t kHangTtl = 900'000'000'000ULL;

    CHECK(sup.reserve_lane("H", {}, t, false).has_value());
    CHECK(sup.confirm_launch("H", "ses_h", 9, "/tmp/wt/h", t));
    CHECK(sup.record_part_heartbeat("H", fleet::LaneState::LiveTool, t, 64));

    /* A heartbeat just inside the TTL keeps it live. */
    auto rep = sup.sweep(t + kHangTtl - 1, 10'000'000'000ULL, kHangTtl, 3);
    CHECK(rep.hung_killed == 0);
    CHECK(rep.live_count == 1);

    rep = sup.sweep(t + kHangTtl + 1, 10'000'000'000ULL, kHangTtl, 3);
    CHECK(rep.hung_killed == 1);
    const auto lane = find_lane(sup, "H");
    CHECK(lane && lane->state == fleet::LaneState::Interrupted);
    CHECK(lane && lane->last_error == "HUNG:no-part-heartbeat");
}

/* Capacity, one-writer file ownership (unless AST-CRDT), AST-CRDT sharing,
 * lane-id uniqueness, slot release on reap, and numstat accounting. */
void test_capacity_ownership_accounting() {
    fleet::FleetSupervisor cap(1);
    std::string err;
    CHECK(cap.reserve_lane("A", {"src/a.cpp"}, 0, false, &err).has_value());
    err.clear();
    CHECK(!cap.reserve_lane("B", {"src/b.cpp"}, 0, false, &err).has_value());
    CHECK(err == "FLEET_AT_CAPACITY");

    fleet::FleetSupervisor sup(4);
    CHECK(sup.reserve_lane("A", {"src/shared.cpp"}, 0, false, &err).has_value());
    err.clear();
    CHECK(sup.reserve_lane("A", {"src/other.cpp"}, 0, false, &err) == std::nullopt);
    CHECK(err == "LANE_ALREADY_ACTIVE:A");
    err.clear();
    CHECK(!sup.reserve_lane("B", {"src/b.cpp", "src/shared.cpp"}, 0, false, &err).has_value());
    CHECK(err == "FILE_OWNERSHIP_CONFLICT:src/shared.cpp");

    /* U25 proves commutativity, so AST-CRDT mode may share a file. */
    CHECK(sup.reserve_lane("C", {"src/shared.cpp"}, 0, true, &err).has_value());

    /* Reaping A releases its claim, but C still owns the file. */
    CHECK(sup.record_part_heartbeat("A", fleet::LaneState::TextDone, 1, 0));
    CHECK(sup.sweep(2).completed_reaped == 1);
    err.clear();
    CHECK(!sup.reserve_lane("D", {"src/shared.cpp"}, 3, false, &err).has_value());
    CHECK(err == "FILE_OWNERSHIP_CONFLICT:src/shared.cpp");

    CHECK(sup.record_part_heartbeat("C", fleet::LaneState::TextDone, 3, 0));
    CHECK(sup.sweep(4).completed_reaped == 1);
    CHECK(sup.reserve_lane("D", {"src/shared.cpp"}, 5, false, &err).has_value());

    /* REQ-31-14 per-lane git diff --numstat accounting. */
    CHECK(sup.record_diff_accounting("D", 3, 40, 7));
    const auto lane = find_lane(sup, "D");
    CHECK(lane && lane->diff_files == 3);
    CHECK(lane && lane->diff_added == 40);
    CHECK(lane && lane->diff_deleted == 7);
    CHECK(!sup.record_diff_accounting("no-such-lane", 1, 1, 1));
}

/* CW_31_49: duplicate strong definitions across reverse-dependent TUs block;
 * distinct symbols pass; inline/template repeats are legal. */
void test_odr_cross_tu_block() {
    using fleet::OdrTuSymbols;
    using fleet::OdrVerdict;
    const std::string header = "include/cyber/promoted.hpp";

    const OdrTuSymbols tu_a{"src/a.cpp", {"duplicate_symbol", "only_a"}, {}};
    const OdrTuSymbols tu_b{"src/b.cpp", {"duplicate_symbol", "only_b"}, {}};

    auto res = fleet::FleetSupervisor::check_header_promotion(header, {tu_a, tu_b});
    CHECK(!res.ok());
    CHECK(res.verdict == OdrVerdict::Collision);
    CHECK(res.reason == "RED:odr-collision");
    CHECK(res.header_path == header);
    CHECK(res.collisions.size() == 1);
    CHECK(!res.collisions.empty() && res.collisions[0].symbol == "duplicate_symbol");
    CHECK(!res.collisions.empty() && res.collisions[0].tus.size() == 2);

    /* Distinct definitions pass. */
    const OdrTuSymbols dist_a{"src/a.cpp", {"only_a"}, {}};
    const OdrTuSymbols dist_b{"src/b.cpp", {"only_b"}, {}};
    res = fleet::FleetSupervisor::check_header_promotion(header, {dist_a, dist_b});
    CHECK(res.ok());
    CHECK(res.verdict == OdrVerdict::Pass);
    CHECK(res.reason == "PASS");
    CHECK(res.collisions.empty());

    /* Inline/template definitions repeated in every TU are ODR-legal. */
    const OdrTuSymbols inline_a{"src/a.cpp", {}, {"inline_helper"}};
    const OdrTuSymbols inline_b{"src/b.cpp", {}, {"inline_helper"}};
    res = fleet::FleetSupervisor::check_header_promotion(header, {inline_a, inline_b});
    CHECK(res.ok());

    /* Strong in one TU and inline in another is still a violation. */
    const OdrTuSymbols strong_a{"src/a.cpp", {"mixed_symbol"}, {}};
    const OdrTuSymbols weak_b{"src/b.cpp", {}, {"mixed_symbol"}};
    res = fleet::FleetSupervisor::check_header_promotion(header, {strong_a, weak_b});
    CHECK(!res.ok());
    CHECK(res.reason == "RED:odr-collision");

    /* Repeating a symbol inside one TU is not a cross-TU collision. */
    const OdrTuSymbols repeat_a{"src/a.cpp", {"same_tu_twice", "same_tu_twice"}, {}};
    res = fleet::FleetSupervisor::check_header_promotion(header, {repeat_a});
    CHECK(res.ok());

    /* Malformed closure is typed absence, never a vacuous pass. */
    const OdrTuSymbols bad_tu{"", {"x"}, {}};
    res = fleet::FleetSupervisor::check_header_promotion(header, {bad_tu});
    CHECK(!res.ok());
    CHECK(res.verdict == OdrVerdict::NoData);
    CHECK(res.reason == "NODATA:parse-error");
    res = fleet::FleetSupervisor::check_header_promotion(header, {});
    CHECK(!res.ok());
    CHECK(res.verdict == OdrVerdict::NoData);
}

void test_ghost_reap_and_auto_resume() {
    test_ghost_reap();
    test_auto_resume_then_reap();
}

/* ---------------------------------------------------------------------------
 * Lane P31-FLEETPERSIST: durable SQLite WAL persistence
 * ------------------------------------------------------------------------- */

/* The migration is the real Appendix I.1 schema: WAL, user_version 1, the
 * three tables and both indexes. */
void test_migration_metadata() {
    TempDb tmp;
    fleet::FleetSupervisor sup(2, tmp.path());

    CHECK(probe_text(tmp.path(), "PRAGMA journal_mode;") == "wal");
    CHECK(probe_int(tmp.path(), "PRAGMA user_version;") == 1);
    CHECK(probe_int(tmp.path(),
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN "
                    "('fleet_lanes','fleet_heartbeat_log','fleet_odr_checks');") == 3);
    CHECK(probe_int(tmp.path(),
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name IN "
                    "('idx_fleet_lanes_state','idx_fleet_hb_lane');") == 2);
    CHECK(probe_int(tmp.path(),
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name IN "
                    "('fleet_lanes_live_requires_session_insert',"
                    "'fleet_lanes_live_requires_session_update');") == 2);
    CHECK(probe_int(tmp.path(), "SELECT COUNT(*) FROM fleet_lanes;") == 0);
}

/* Ghost-slot TTL reap is persisted: a fresh process sees the REAPED row with
 * its typed reason, and the confirmed lane is still live. */
void test_ghost_reap_persisted() {
    TempDb tmp;
    {
        fleet::FleetSupervisor sup(4, tmp.path());
        const uint64_t t0 = 1'000'000;
        std::string err;

        CHECK(sup.reserve_lane("L-ghost", {"src/a.cpp"}, t0, false, &err).has_value());
        CHECK(sup.reserve_lane("L-real", {"src/b.cpp"}, t0, false, &err).has_value());
        CHECK(!sup.confirm_launch("L-ghost", "", 4242, "/tmp/wt/ghost", t0 + 1));
        CHECK(sup.confirm_launch("L-real", "ses_real", 4243, "/tmp/wt/real", t0 + 1));

        auto rep = sup.sweep(t0 + 10'000'000'000ULL);
        CHECK(rep.ghost_slots_reaped == 0);
        rep = sup.sweep(t0 + 10'000'000'001ULL);
        CHECK(rep.ghost_slots_reaped == 1);

        /* Non-vacuity: the reap reached the WAL, not only the memory mirror. */
        CHECK(probe_text(tmp.path(),
                         "SELECT state FROM fleet_lanes WHERE lane_id='L-ghost';") ==
              "REAPED");
    }

    fleet::FleetSupervisor reopened(4, tmp.path());
    const auto ghost = find_lane(reopened, "L-ghost");
    CHECK(ghost && ghost->state == fleet::LaneState::Reaped);
    CHECK(ghost && ghost->last_error == "REAPED:ghost-slot-no-launch-receipt");
    const auto real = find_lane(reopened, "L-real");
    CHECK(real && real->state == fleet::LaneState::LiveModel);
    CHECK(real && real->session_id == "ses_real");
    CHECK(real && real->pid == 4243);
    CHECK(real && real->worktree_path == "/tmp/wt/real");
    CHECK(real && real->owned_files == (std::vector<std::string>{"src/b.cpp"}));
}

/* Auto-resume is persisted and capped: each restart sees the durable resume
 * counter, resumes up to max_resumes, and then reaps with a typed reason. */
void test_auto_resume_persisted() {
    TempDb tmp;
    {
        fleet::FleetSupervisor sup(2, tmp.path());
        CHECK(sup.reserve_lane("L1", {}, 10, false).has_value());
        CHECK(sup.confirm_launch("L1", "ses_1", 100, "/tmp/wt/1", 10));
        CHECK(sup.record_part_heartbeat("L1", fleet::LaneState::Interrupted, 11, 0,
                                       "ECONNRESET"));
        const auto rep = sup.sweep(12);
        CHECK(rep.interrupted_relaunched == 1);
        CHECK(probe_text(tmp.path(),
                         "SELECT new_state FROM fleet_heartbeat_log WHERE lane_id='L1' "
                         "ORDER BY hb_id DESC LIMIT 1;") == "LIVE_MODEL");
        CHECK(probe_text(tmp.path(),
                         "SELECT prev_state FROM fleet_heartbeat_log WHERE lane_id='L1' "
                         "ORDER BY hb_id DESC LIMIT 1;") == "INTERRUPTED");
    }
    {
        fleet::FleetSupervisor reopened(2, tmp.path());
        auto lane = find_lane(reopened, "L1");
        CHECK(lane && lane->state == fleet::LaneState::LiveModel);
        CHECK(lane && lane->resume_attempts == 1);
        CHECK(reopened.record_part_heartbeat("L1", fleet::LaneState::Interrupted, 13, 0,
                                            "ECONNRESET"));
        const auto rep = reopened.sweep(14, 10'000'000'000ULL, 900'000'000'000ULL, 3);
        CHECK(rep.interrupted_relaunched == 1);
        CHECK(rep.hung_killed == 0);
        CHECK(probe_int(tmp.path(),
                        "SELECT resume_attempts FROM fleet_lanes WHERE lane_id='L1';") == 2);
    }
    {
        fleet::FleetSupervisor reopened(2, tmp.path());
        const auto lane = find_lane(reopened, "L1");
        CHECK(lane && lane->state == fleet::LaneState::LiveModel);
        CHECK(lane && lane->resume_attempts == 2);
        CHECK(reopened.record_part_heartbeat("L1", fleet::LaneState::Interrupted, 15, 0,
                                            "ECONNRESET"));
        /* max_resumes == 2 is already spent: reap, never a third resume. */
        const auto rep = reopened.sweep(16, 10'000'000'000ULL, 900'000'000'000ULL, 2);
        CHECK(rep.interrupted_relaunched == 0);
        CHECK(rep.hung_killed == 1);
    }
    fleet::FleetSupervisor reopened(2, tmp.path());
    const auto lane = find_lane(reopened, "L1");
    CHECK(lane && lane->state == fleet::LaneState::Reaped);
    CHECK(lane && lane->last_error == "REAPED:max-resumes-exceeded");
    CHECK(lane && lane->resume_attempts == 2);
}

/* The launch-receipt law on every path: confirm_launch refuses an empty
 * session, heartbeats cannot promote a sessionless lane to LIVE, and a
 * sessionless Interrupted lane is reaped instead of auto-resumed. */
void test_live_requires_session() {
    fleet::FleetSupervisor sup(3);
    const uint64_t t = 1;
    std::string err;

    CHECK(sup.reserve_lane("S", {}, t, false, &err).has_value());
    CHECK(!sup.record_part_heartbeat("S", fleet::LaneState::LiveModel, t + 1, 0));
    CHECK(!sup.record_part_heartbeat("S", fleet::LaneState::LiveTool, t + 1, 0));
    auto lane = find_lane(sup, "S");
    CHECK(lane && lane->state == fleet::LaneState::Reserved);
    CHECK(lane && lane->session_id.empty());
    CHECK(!sup.confirm_launch("S", "", 1, "/tmp/wt/s", t + 2));
    lane = find_lane(sup, "S");
    CHECK(lane && lane->state == fleet::LaneState::Reserved);
    CHECK(sup.confirm_launch("S", "ses_s", 1, "/tmp/wt/s", t + 2));
    CHECK(sup.record_part_heartbeat("S", fleet::LaneState::LiveTool, t + 3, 8));

    /* An Interrupted lane without a session is a ghost, never resurrected. */
    CHECK(sup.reserve_lane("G", {}, t, false, &err).has_value());
    CHECK(sup.record_part_heartbeat("G", fleet::LaneState::Interrupted, t, 0,
                                   "ECONNRESET"));
    const auto rep = sup.sweep(t + 1);
    CHECK(rep.interrupted_relaunched == 0);
    CHECK(rep.ghost_slots_reaped == 1);
    const auto ghost = find_lane(sup, "G");
    CHECK(ghost && ghost->state == fleet::LaneState::Reaped);
    CHECK(ghost && ghost->last_error == "REAPED:ghost-slot-no-launch-receipt");
}

/* The same law is enforced by the durable store itself: the WAL refuses a LIVE
 * row with an empty session_id and a restart sees the lane still RESERVED. */
void test_live_requires_session_persisted() {
    TempDb tmp;
    fleet::FleetSupervisor sup(2, tmp.path());
    CHECK(sup.reserve_lane("S", {}, 1, false).has_value());
    CHECK(!sup.record_part_heartbeat("S", fleet::LaneState::LiveModel, 2, 0));
    CHECK(!sup.confirm_launch("S", "", 7, "/tmp/wt/s", 2));
    CHECK(probe_text(tmp.path(), "SELECT state FROM fleet_lanes WHERE lane_id='S';") ==
          "RESERVED");
    CHECK(probe_text(tmp.path(), "SELECT session_id FROM fleet_lanes WHERE lane_id='S';") ==
          "");

    /* Direct out-of-band promotion is rejected by the migration trigger. */
    DbProbe probe(tmp.path());
    CHECK(!probe.exec("UPDATE fleet_lanes SET state='LIVE_MODEL' WHERE lane_id='S';"));
    CHECK(probe.exec("UPDATE fleet_lanes SET state='LIVE_MODEL', session_id='ses_x'"
                     " WHERE lane_id='S';"));
    CHECK(probe.exec("UPDATE fleet_lanes SET session_id='' WHERE lane_id='S';") == false);
    CHECK(probe.exec("UPDATE fleet_lanes SET state='RESERVED', session_id=''"
                     " WHERE lane_id='S';"));
    CHECK(probe_text(tmp.path(), "SELECT state FROM fleet_lanes WHERE lane_id='S';") ==
          "RESERVED");

    fleet::FleetSupervisor reopened(2, tmp.path());
    const auto lane = find_lane(reopened, "S");
    CHECK(lane && lane->state == fleet::LaneState::Reserved);
}

/* A row written by an older binary (no trigger) with LIVE_MODEL and an empty
 * session_id is typed absence on reattach, never a phantom LIVE lane. */
void test_legacy_live_row_without_session_rejected() {
    TempDb tmp;
    {
        fleet::FleetSupervisor sup(2, tmp.path());
        CHECK(sup.reserve_lane("LEGACY", {}, 1, false).has_value());
    }
    {
        DbProbe probe(tmp.path());
        CHECK(probe.exec("DROP TRIGGER fleet_lanes_live_requires_session_update;"));
        CHECK(probe.exec("UPDATE fleet_lanes SET state='LIVE_MODEL' WHERE lane_id='LEGACY';"));
        CHECK(probe.text("SELECT state FROM fleet_lanes WHERE lane_id='LEGACY';") ==
              "LIVE_MODEL");
    }

    bool rejected = false;
    std::string what;
    try {
        fleet::FleetSupervisor reopened(2, tmp.path());
    } catch (const std::exception& e) {
        rejected = true;
        what = e.what();
    }
    CHECK(rejected);
    CHECK(what.find("NODATA:live-lane-without-session") != std::string::npos);
}

/* A lane-scoped ODR block is recorded in fleet_odr_checks with its verdict,
 * collision count and reverse-TU count; a later PASS is recorded too. */
void test_odr_recorded_persisted() {
    TempDb tmp;
    fleet::FleetSupervisor sup(2, tmp.path());
    std::string err;
    CHECK(sup.reserve_lane("L-odr", {}, 100, false, &err).has_value());
    CHECK(sup.confirm_launch("L-odr", "ses_odr", 7, "/tmp/wt/odr", 100));

    const std::string header = "include/cyber/promoted.hpp";
    const fleet::OdrTuSymbols tu_a{"src/a.cpp", {"duplicate_symbol"}, {}};
    const fleet::OdrTuSymbols tu_b{"src/b.cpp", {"duplicate_symbol"}, {}};

    const auto blocked = sup.check_header_promotion("L-odr", header, {tu_a, tu_b}, 101);
    CHECK(blocked.verdict == fleet::OdrVerdict::Collision);
    CHECK(blocked.reason == "RED:odr-collision");
    CHECK(probe_text(tmp.path(),
                     "SELECT verdict FROM fleet_odr_checks WHERE lane_id='L-odr' "
                     "ORDER BY check_id DESC LIMIT 1;") == "RED:odr-collision");
    CHECK(probe_int(tmp.path(),
                    "SELECT odr_collisions FROM fleet_odr_checks WHERE lane_id='L-odr' "
                    "ORDER BY check_id DESC LIMIT 1;") == 1);
    CHECK(probe_int(tmp.path(),
                    "SELECT reverse_tu_count FROM fleet_odr_checks WHERE lane_id='L-odr' "
                    "ORDER BY check_id DESC LIMIT 1;") == 2);
    CHECK(probe_text(tmp.path(),
                     "SELECT header_path FROM fleet_odr_checks WHERE lane_id='L-odr' "
                     "ORDER BY check_id DESC LIMIT 1;") == header);

    const fleet::OdrTuSymbols tu_c{"src/c.cpp", {"only_c"}, {}};
    const auto passed = sup.check_header_promotion("L-odr", header, {tu_c}, 102);
    CHECK(passed.ok());
    CHECK(probe_text(tmp.path(),
                     "SELECT verdict FROM fleet_odr_checks WHERE lane_id='L-odr' "
                     "ORDER BY check_id DESC LIMIT 1;") == "PASS");
    CHECK(probe_int(tmp.path(),
                    "SELECT COUNT(*) FROM fleet_odr_checks WHERE lane_id='L-odr';") == 2);
}

/* Reopen after restart sees the same lanes with every control field intact. */
void test_reopen_sees_same_lanes() {
    TempDb tmp;
    const uint64_t t = 500;
    {
        fleet::FleetSupervisor sup(3, tmp.path());
        std::string err;
        CHECK(sup.reserve_lane("A", {"src/a.cpp", "src/b.cpp"}, t, false, &err)
                  .has_value());
        CHECK(sup.confirm_launch("A", "ses_a", 11, "/tmp/wt/a", t + 1));
        CHECK(sup.record_part_heartbeat("A", fleet::LaneState::LiveTool, t + 2, 4096));
        CHECK(sup.record_diff_accounting("A", 2, 9, 3));
        CHECK(sup.reserve_lane("B", {}, t + 3, true, &err).has_value());

        /* Non-vacuity: both reservations exist in SQLite before the restart. */
        CHECK(probe_int(tmp.path(), "SELECT COUNT(*) FROM fleet_lanes;") == 2);
    }

    fleet::FleetSupervisor reopened(3, tmp.path());
    CHECK(reopened.fleet_list().size() == 2);
    const auto a = find_lane(reopened, "A");
    CHECK(a && a->session_id == "ses_a");
    CHECK(a && a->pid == 11);
    CHECK(a && a->worktree_path == "/tmp/wt/a");
    CHECK(a && a->state == fleet::LaneState::LiveTool);
    CHECK(a && a->started_at_ns == t);
    CHECK(a && a->last_part_at_ns == t + 2);
    CHECK(a && a->peak_rss_bytes == 4096);
    CHECK(a && a->diff_files == 2);
    CHECK(a && a->diff_added == 9);
    CHECK(a && a->diff_deleted == 3);
    CHECK(a && a->owned_files == (std::vector<std::string>{"src/a.cpp", "src/b.cpp"}));
    const auto b = find_lane(reopened, "B");
    CHECK(b && b->state == fleet::LaneState::Reserved);
}

/* A torn WAL tail (an incomplete frame appended after the committed frames)
 * must not lose committed lanes: SQLite recovery stops at the torn frame and
 * replays everything committed before it. */
void test_torn_wal_reopen() {
    TempDb tmp;
    const std::filesystem::path torn = tmp.dir / "torn.db";
    {
        fleet::FleetSupervisor sup(4, tmp.path());
        std::string err;
        CHECK(sup.reserve_lane("W1", {"src/w1.cpp"}, 1000, false, &err).has_value());
        CHECK(sup.confirm_launch("W1", "ses_w1", 21, "/tmp/wt/w1", 1001));
        CHECK(sup.reserve_lane("W2", {}, 1002, false, &err).has_value());

        /* Copy the database and its live WAL while the writer is still open, so
         * the committed lanes only exist in the WAL, not the main file. */
        const std::filesystem::path wal = tmp.db.string() + "-wal";
        CHECK(std::filesystem::exists(wal));
        CHECK(std::filesystem::exists(tmp.db));
        std::error_code ec;
        std::filesystem::copy_file(tmp.db, torn,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        CHECK(!ec);
        const std::filesystem::path torn_wal = torn.string() + "-wal";
        std::filesystem::copy_file(wal, torn_wal,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        CHECK(!ec);
        CHECK(std::filesystem::file_size(torn_wal) > 0);

        /* Simulate a crash mid-frame: append an incomplete frame header. */
        {
            std::ofstream out(torn_wal, std::ios::binary | std::ios::app);
            const char garbage[97] = {0};
            out.write(garbage, sizeof garbage);
            CHECK(static_cast<bool>(out));
        }
        std::filesystem::remove(torn.string() + "-shm", ec);
    }

    fleet::FleetSupervisor reopened(4, torn.string());
    const auto w1 = find_lane(reopened, "W1");
    CHECK(w1 && w1->state == fleet::LaneState::LiveModel);
    CHECK(w1 && w1->session_id == "ses_w1");
    CHECK(w1 && w1->pid == 21);
    const auto w2 = find_lane(reopened, "W2");
    CHECK(w2 && w2->state == fleet::LaneState::Reserved);
}

struct Case {
    const char* name;
    void (*fn)();
};

const Case kCases[] = {
    {"ghost_reap_and_auto_resume", test_ghost_reap_and_auto_resume},
    {"odr_cross_tu_block", test_odr_cross_tu_block},
    {"text_done_not_hung", test_text_done_not_hung},
    {"hang_detection", test_hang_detection},
    {"capacity_ownership_accounting", test_capacity_ownership_accounting},
    {"migration_metadata", test_migration_metadata},
    {"ghost_reap_persisted", test_ghost_reap_persisted},
    {"auto_resume_persisted", test_auto_resume_persisted},
    {"live_requires_session", test_live_requires_session},
    {"live_requires_session_persisted", test_live_requires_session_persisted},
    {"legacy_live_row_without_session_rejected",
     test_legacy_live_row_without_session_rejected},
    {"odr_recorded_persisted", test_odr_recorded_persisted},
    {"reopen_sees_same_lanes", test_reopen_sees_same_lanes},
    {"torn_wal_reopen", test_torn_wal_reopen},
};

} // namespace

int main(int argc, char** argv) {
    std::string requested_case;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--case" && i + 1 < argc) requested_case = argv[++i];
    }

    if (!requested_case.empty()) {
        for (const auto& c : kCases) {
            if (requested_case != c.name) continue;
            const int before = g_checks;
            c.fn();
            if (g_fail == 0) {
                std::printf("PASS:%s (%d assertions)\n", c.name, g_checks - before);
                return 0;
            }
            std::printf("RED:%s: %d failure(s) in %d assertions\n", c.name, g_fail,
                        g_checks - before);
            return 1;
        }
        std::fprintf(stderr, "test_fleet_supervisor: unknown --case %s\n",
                     requested_case.c_str());
        return 2;
    }

    for (const auto& c : kCases) {
        const int before = g_checks;
        c.fn();
        std::printf("  case %-32s %4d assertions\n", c.name, g_checks - before);
    }
    if (g_fail == 0) {
        std::printf("test_fleet_supervisor: PASS (%d assertions)\n", g_checks);
        return 0;
    }
    std::printf("test_fleet_supervisor: %d FAILURE(S) in %d assertions\n", g_fail,
                g_checks);
    return 1;
}
