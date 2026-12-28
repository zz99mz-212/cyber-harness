// tests/test_storage_migrations.cpp
//
// Plan 03 (storage) focused tests:
//   - §1.1 / REQ-07  SQLite >= 3.51.3 runtime pin seam (3051002 refused,
//                    3051003 accepted, actual host runtime accepted)
//   - §1.4 / REQ-38  reversible schema migrations: user_version +
//                    schema_migrations(version, applied_ns, checksum_sha256,
//                    reversible), up -> down -> up preserves row content and
//                    the Merkle replay/event hash, checksum tamper and missing
//                    rows are RED, newer user_version fails closed, and a
//                    non-reversible migration is RED (never NODATA)
//   - Plan 12 CP2 / Plan 11 §2  canonical registry carries the cvr_state
//                    promoted setpoint ledger (byte-identical to
//                    setpoint_registry's SQL) and the receipt.v3 persistence
//                    table; a clean-copy round-trip keeps the state hash and
//                    Merkle root, the governor's persist/load path uses the
//                    promoted schema, a failing down step is a typed RED with
//                    the honest partial version, and a runtime below the
//                    SQLite pin is refused
//   - §1.4 table coverage / drift / backup safety: every table the storage
//                    layer can create has one disposition (managed reversible
//                    vs irreversible baseline with a documented reason), the
//                    registry cannot drop a table it does not own, drift
//                    detection diffs the live schema against a reference built
//                    by the same open path, VACUUM INTO snapshots are
//                    content-addressed and restored only after CID +
//                    quick_check verification, legacy pre-registry DBs are
//                    adopted idempotently, and an irreversible marker is
//                    refused before any down executes
//   - §6 / REQ-03-R2-03/04  Mobius differential delta cache: wrapping
//                    apply/cancel exact inverse over >= 1,000,000 random cases
//                    including INT64_MIN/INT64_MAX, content-addressed dedup,
//                    slow-drift encoded footprint < full-state, resident
//                    budget fail-closed
//
// Standalone build (private scratch output, no shared build/):
//   g++ -std=c++23 -O2 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror
//       -Iinclude tests/test_storage_migrations.cpp src/storage/wal_engine.cpp
//       src/control/setpoint_registry.cpp src/core/core.cpp
//       -ldl -lpthread -lcrypto -o <scratch>/test_storage_migrations

#include "cyber/core.hpp"
#include "cyber/setpoint_registry.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/storage.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                            \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg) \
                      << "\n";                                                      \
            ++g_failed;                                                             \
            return false;                                                           \
        }                                                                           \
        ++g_passed;                                                                 \
    } while (0)

std::string hash_rows(const std::vector<std::vector<std::string>>& rows) {
    std::string material;
    for (const auto& row : rows) {
        for (const auto& cell : row) {
            material += cell;
            material.push_back('\x1f');
        }
        material.push_back('\n');
    }
    return cyber::core::sha256_hex(material);
}

bool contains_value(const std::vector<std::string>& values, const std::string& needle) {
    return std::find(values.begin(), values.end(), needle) != values.end();
}

bool exec_raw_sql(sqlite3* db, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    char* emsg = nullptr;
    const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &emsg);
    if (emsg) api.free(emsg);
    return rc == SQLITE_OK;
}

bool open_raw_db(const fs::path& path, sqlite3*& out) {
    const auto& api = cyber::sqlite::Api::get();
    out = nullptr;
    return api.open_v2(path.string().c_str(), &out,
                       SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, nullptr) == SQLITE_OK &&
           out != nullptr;
}

int64_t scalar_raw(sqlite3* db, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    int64_t out = -1;
    if (api.prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return -1;
    if (api.step(stmt) == SQLITE_ROW) out = api.column_int64(stmt, 0);
    api.finalize(stmt);
    return out;
}

bool test_sqlite_version_pin() {
    using namespace cyber::storage;
    const SqliteVersionCheck old = evaluate_sqlite_version(3051002);
    CHECK(!old.ok, "3051002 (3.51.2) must be refused");
    CHECK(old.error.rfind("NODATA:sqlite-too-old:3.51.2", 0) == 0,
          "typed error missing for 3.51.2: " + old.error);

    const SqliteVersionCheck exact = evaluate_sqlite_version(3051003);
    CHECK(exact.ok && exact.error.empty(), "3051003 (3.51.3) must pass");

    const SqliteVersionCheck newer = evaluate_sqlite_version(3054001);
    CHECK(newer.ok, "3054001 (3.54.1) must pass");

    const SqliteVersionCheck zero = evaluate_sqlite_version(0);
    CHECK(!zero.ok && zero.error.rfind("NODATA:sqlite-too-old:0.0.0", 0) == 0,
          "unmeasured version 0 must fail closed: " + zero.error);

    const SqliteVersionCheck actual = check_sqlite_version();
    CHECK(actual.ok, "host SQLite below pin: " + actual.error);
    CHECK(actual.version_number >= kSqliteMinVersionNumber,
          "host sqlite3_libversion_number below pin");
    CHECK(AsyncWalWriter::sqlite_version_number() == actual.version_number,
          "runtime version seam mismatch");

    std::cout << "[PASS] SQLITE_VERSION_PIN (3051002 refused, 3051003 accepted, host "
              << actual.version << "=" << actual.version_number << ")\n";
    return true;
}

bool test_mobius_delta_inverse_exhaustive() {
    using namespace cyber::storage;

    CHECK(kDeltaInt64Min == INT64_MIN && kDeltaInt64Max == INT64_MAX,
          "INT64_MIN/MAX constants wrong");
    CHECK(mobius_wrap_add(INT64_MAX, 1) == INT64_MIN, "MAX+1 != MIN");
    CHECK(mobius_wrap_sub(INT64_MIN, 1) == INT64_MAX, "MIN-1 != MAX");
    CHECK(mobius_wrap_neg(INT64_MIN) == INT64_MIN, "-MIN != MIN");
    CHECK(mobius_wrap_neg(0) == 0, "-0 != 0");
    CHECK(mobius_wrap_sub(INT64_MIN, INT64_MIN) == 0, "MIN-MIN != 0");
    CHECK(mobius_wrap_add(INT64_MIN, INT64_MIN) == 0, "MIN+MIN != 0");

    /* Deterministic xorshift64* for reproducible hostile vectors. */
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    auto next_u64 = [&rng]() -> uint64_t {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        return rng * 2685821657736338717ULL;
    };
    auto next_i64 = [&next_u64]() -> int64_t {
        return static_cast<int64_t>(next_u64());
    };

    static constexpr int64_t kSpecials[] = {
        INT64_MIN, INT64_MIN + 1, INT64_MAX, INT64_MAX - 1, -1, 0, 1,
        static_cast<int64_t>(0x8000000000000000ULL),
        static_cast<int64_t>(0x7fffffffffffffffULL)
    };

    constexpr uint64_t kCases = 1000000ULL;
    std::vector<int64_t> base;
    std::vector<int64_t> delta;
    std::vector<int64_t> state;
    std::vector<int64_t> next_state;
    std::vector<int64_t> back;
    for (uint64_t c = 0; c < kCases; ++c) {
        const size_t n = 1 + static_cast<size_t>(next_u64() % 8ULL);
        base.resize(n);
        delta.resize(n);
        state.resize(n);
        next_state.resize(n);
        back.resize(n);
        for (size_t i = 0; i < n; ++i) {
            base[i] = next_i64();
            delta[i] = next_i64();
            if (c < 32 || (c & 0x3ffULL) == 0) {
                base[i] = kSpecials[(c + i) % (sizeof(kSpecials) / sizeof(kSpecials[0]))];
                delta[i] = kSpecials[(c * 3 + i * 5) % (sizeof(kSpecials) / sizeof(kSpecials[0]))];
            }
        }
        state = base;
        mobius_delta_apply(state.data(), delta.data(), n);
        mobius_delta_cancel(state.data(), delta.data(), n);
        if (state != base) {
            CHECK(false, "apply->cancel mismatch at case " + std::to_string(c));
        }

        next_state = base;
        mobius_delta_apply(next_state.data(), delta.data(), n);
        mobius_delta_diff(base.data(), next_state.data(), back.data(), n);
        if (back != delta) {
            CHECK(false, "diff(base, base+delta) != delta at case " + std::to_string(c));
        }
        mobius_delta_apply(base.data(), back.data(), n);
        if (base != next_state) {
            CHECK(false, "apply(diff) did not reconstruct next at case " + std::to_string(c));
        }
    }
    /* Explicit hostile single-lane vectors (INT64_MIN is the required one). */
    {
        int64_t a = INT64_MIN;
        int64_t d = INT64_MIN;
        mobius_delta_apply(&a, &d, 1);
        if (a != 0) CHECK(false, "INT64_MIN + INT64_MIN must wrap to 0");
        mobius_delta_cancel(&a, &d, 1);
        if (a != INT64_MIN) CHECK(false, "INT64_MIN cancel must round-trip");
        int64_t one = INT64_MAX;
        int64_t neg = -1;
        mobius_delta_apply(&one, &neg, 1);
        if (one != INT64_MAX - 1) CHECK(false, "MAX + (-1) unexpected");
        mobius_delta_cancel(&one, &neg, 1);
        if (one != INT64_MAX) CHECK(false, "MAX round-trip unexpected");
    }

    std::cout << "[PASS] MOBIUS_DELTA_INVERSE (" << kCases
              << " cases incl. INT64_MIN/MAX: 0 bit diffs)\n";
    return true;
}

bool test_mobius_delta_cache_semantics() {
    using namespace cyber::storage;

    constexpr size_t kDim = 256;
    constexpr uint64_t kFrames = 200;
    MobiusDeltaCache cache(kDim, 4ULL * 1024ULL * 1024ULL);
    std::string err;
    std::vector<int64_t> state(kDim, 0);
    CHECK(cache.set_keyframe(state.data(), kDim, 0, &err), "set_keyframe failed: " + err);
    CHECK(cache.reconstruct(0, state, &err), "reconstruct keyframe failed: " + err);

    std::vector<int64_t> expected(kDim, 0);
    for (uint64_t t = 1; t <= kFrames; ++t) {
        for (size_t i = 0; i < kDim; ++i) {
            // Slow drift: every lane advances by 1 per frame.
            state[i] = mobius_wrap_add(state[i], 1);
        }
        CHECK(cache.record_state(state.data(), kDim, t, t * 1000ULL, &err),
              "record_state " + std::to_string(t) + " failed: " + err);
        CHECK(cache.resident_bytes() <= cache.resident_budget_bytes(),
              "resident bytes exceeded budget");
    }
    CHECK(cache.journal().size() == kFrames, "journal frame count wrong");
    CHECK(cache.unique_deltas() == 1, "identical slow-drift deltas must dedup to one address");
    CHECK(cache.journal().front().digest_sha256 == cache.journal().back().digest_sha256,
          "same delta at two positions must share one content address");
    CHECK(cache.journal().front().length == kDim, "journal length wrong");
    CHECK(cache.journal().back().state_index == kFrames, "journal state_index wrong");
    CHECK(cache.encoded_footprint_bytes() < cache.full_state_footprint_bytes(),
          "encoded footprint not smaller than full-state on slow-drift fixture: " +
              std::to_string(cache.encoded_footprint_bytes()) + " vs " +
              std::to_string(cache.full_state_footprint_bytes()));

    std::vector<int64_t> rec;
    const uint64_t probe_indices[] = {0ULL, 1ULL, 7ULL, 137ULL, kFrames};
    for (const uint64_t idx : probe_indices) {
        CHECK(cache.reconstruct(idx, rec, &err),
              "reconstruct " + std::to_string(idx) + " failed: " + err);
        CHECK(rec.size() == kDim, "reconstruct dimension wrong");
        CHECK(rec[0] == static_cast<int64_t>(idx) && rec[kDim - 1] == static_cast<int64_t>(idx),
              "reconstruct value wrong at " + std::to_string(idx));
    }
    CHECK(!cache.reconstruct(kFrames + 1, rec, &err) &&
              err.rfind("NODATA:delta-state-not-found", 0) == 0,
          "missing state must be typed NODATA: " + err);

    /* Apply then cancel a single record on a caller buffer. */
    std::vector<int64_t> buf(kDim, 0);
    CHECK(cache.apply_record(5, buf.data(), kDim, &err), "apply_record failed: " + err);
    CHECK(buf[0] == 1 && buf[kDim - 1] == 1, "apply_record result wrong");
    CHECK(cache.cancel_record(5, buf.data(), kDim, &err), "cancel_record failed: " + err);
    CHECK(buf[0] == 0 && buf[kDim - 1] == 0, "cancel_record result wrong");

    /* Hostile INT64_MIN state transitions reconstruct bit-exactly. */
    MobiusDeltaCache hostile(2, 4096);
    const int64_t hk[2] = {INT64_MIN, INT64_MAX};
    CHECK(hostile.set_keyframe(hk, 2, 0, &err), "hostile keyframe failed: " + err);
    const int64_t h1[2] = {0, INT64_MIN};
    const int64_t h2[2] = {INT64_MIN, INT64_MIN};
    CHECK(hostile.record_state(h1, 2, 1, 1, &err), "hostile record 1 failed: " + err);
    CHECK(hostile.record_state(h2, 2, 2, 2, &err), "hostile record 2 failed: " + err);
    CHECK(hostile.reconstruct(2, rec, &err) && rec.size() == 2 &&
              rec[0] == INT64_MIN && rec[1] == INT64_MIN,
          "hostile INT64_MIN reconstruction failed: " + err);
    CHECK(!hostile.record_state(h2, 2, 2, 3, &err) &&
              err.rfind("NODATA:delta-state-index-non-monotonic", 0) == 0,
          "non-monotonic state index not refused: " + err);

    /* Budget fail-closed: tiny cache must not allocate or silently evict. */
    MobiusDeltaCache tiny(4, 32);
    const int64_t kf[4] = {0, 0, 0, 0};
    CHECK(!tiny.set_keyframe(kf, 4, 0, &err) &&
              err.rfind("NODATA:delta-cache-budget-exceeded", 0) == 0,
          "tiny keyframe budget must fail closed: " + err);
    MobiusDeltaCache tight(4, 64 + 4 * 8 + 128 + 16);
    CHECK(tight.set_keyframe(kf, 4, 0, &err), "tight keyframe failed: " + err);
    const int64_t s1[4] = {1, 2, 3, 4};
    CHECK(tight.record_state(s1, 4, 1, 1, &err), "tight record 1 failed: " + err);
    const int64_t s2[4] = {2, 4, 6, 8};
    CHECK(!tight.record_state(s2, 4, 2, 2, &err) &&
              err.rfind("NODATA:delta-cache-budget-exceeded", 0) == 0,
          "second delta over budget must fail closed: " + err);
    CHECK(tight.resident_bytes() <= tight.resident_budget_bytes() &&
              tight.journal().size() == 1,
          "failed record mutated cache state");

    std::cout << "[PASS] MOBIUS_DELTA_CACHE (dedup=1, encoded="
              << cache.encoded_footprint_bytes() << "B < full="
              << cache.full_state_footprint_bytes() << "B, budget fail-closed)\n";
    return true;
}

bool test_schema_migrations(const fs::path& work_dir) {
    using namespace cyber::storage;
    fs::path db_path = work_dir / "schema_migrations.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);

    std::string original_root;
    std::string original_events_hash;
    std::string original_tasks_hash;
    int64_t original_events = 0;
    int64_t original_tasks = 0;

    {
        AsyncWalWriter wal(db_path.string(), true);
        auto task = wal.exec_sync(
            "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, target_path, created_ns, updated_ns) "
            "VALUES ('t_migr', 'dk_migr2', 'P1', 'FILE', 'READY', 'core', 'src/migr2.cpp', " +
            std::to_string(cyber::core::now_ns()) + ", " +
            std::to_string(cyber::core::now_ns()) + ");");
        CHECK(task.ok(), "task seed failed: " + task.error);
        for (int i = 0; i < 5; ++i) {
            EventAppend ev;
            ev.event_id = "ev_migr2_" + std::to_string(i);
            ev.lamport_seq = static_cast<uint64_t>(i + 1);
            ev.event_kind = "MIGRATION_ROUNDTRIP";
            ev.payload_json = "{\"i\":" + std::to_string(i) + "}";
            ev.ts_ns = cyber::core::now_ns();
            auto wr = wal.append_event(ev);
            CHECK(wr.ok(), "append_event failed: " + wr.error);
        }
        auto verified = wal.verify_ledger();
        CHECK(verified.ok && verified.root.size() == 64,
              "verify_ledger failed: " + verified.error);
        original_root = verified.root;
        auto reader = wal.open_reader();
        CHECK(reader.query_int64("SELECT count(*) FROM events;", original_events) == SQLITE_OK &&
                  original_events == 5,
              "event count wrong");
        CHECK(reader.query_int64("SELECT count(*) FROM tasks;", original_tasks) == SQLITE_OK &&
                  original_tasks == 1,
              "task count wrong");
        std::vector<std::vector<std::string>> event_rows;
        std::vector<std::vector<std::string>> task_rows;
        CHECK(reader.query_rows(
                  "SELECT event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns "
                  "FROM events ORDER BY rowid;",
                  event_rows) == SQLITE_OK,
              "event query failed");
        CHECK(reader.query_rows(
                  "SELECT task_id, dedup_key, phase, granularity, status, pillar, target_path "
                  "FROM tasks ORDER BY task_id;",
                  task_rows) == SQLITE_OK,
              "task query failed");
        original_events_hash = hash_rows(event_rows);
        original_tasks_hash = hash_rows(task_rows);
    }

    const auto& canonical = canonical_schema_migrations();
    CHECK(!canonical.empty(), "canonical migration registry empty");
    for (const auto& m : canonical) {
        CHECK(m.reversible(), "canonical migration is not reversible: " + m.name);
        CHECK(m.checksum_sha256().size() == 64, "migration checksum not sha256");
    }
    CHECK(latest_schema_version() == canonical.back().version, "latest version mismatch");

    const auto& api = cyber::sqlite::Api::get();
    sqlite3* raw = nullptr;
    CHECK(api.open_v2(db_path.string().c_str(), &raw,
                      SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, nullptr) == SQLITE_OK &&
              raw != nullptr,
          "raw sqlite open failed");

    auto check_rows_unchanged = [&](const char* stage) -> bool {
        ReadOnlyConnection reader(db_path.string());
        std::vector<std::vector<std::string>> event_rows;
        std::vector<std::vector<std::string>> task_rows;
        if (reader.query_rows(
                "SELECT event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns "
                "FROM events ORDER BY rowid;",
                event_rows) != SQLITE_OK) {
            std::cerr << "[FAIL] " << stage << ": events query failed\n";
            return false;
        }
        if (reader.query_rows(
                "SELECT task_id, dedup_key, phase, granularity, status, pillar, target_path "
                "FROM tasks ORDER BY task_id;",
                task_rows) != SQLITE_OK) {
            std::cerr << "[FAIL] " << stage << ": tasks query failed\n";
            return false;
        }
        if (event_rows.size() != static_cast<size_t>(original_events) ||
            hash_rows(event_rows) != original_events_hash) {
            std::cerr << "[FAIL] " << stage << ": events rows changed/lost\n";
            return false;
        }
        if (task_rows.size() != static_cast<size_t>(original_tasks) ||
            hash_rows(task_rows) != original_tasks_hash) {
            std::cerr << "[FAIL] " << stage << ": tasks rows changed/lost\n";
            return false;
        }
        return true;
    };

    CHECK(schema_user_version(raw) == latest_schema_version(),
          "user_version not at latest after init");
    auto verify = schema_verify(raw);
    CHECK(verify.ok, "schema_verify at init failed: " + verify.error);
    std::string detail;
    CHECK(storage_integrity_check(raw, detail) && detail == "OK",
          "integrity check at init failed: " + detail);

    /* Verify the recorded schema_migrations row checksum/reversible fields. */
    {
        sqlite3_stmt* stmt = nullptr;
        CHECK(api.prepare_v2(raw,
                  "SELECT checksum_sha256, reversible FROM schema_migrations WHERE version=1;",
                  -1, &stmt, nullptr) == SQLITE_OK,
              "schema_migrations select prepare failed");
        CHECK(api.step(stmt) == SQLITE_ROW, "schema_migrations row missing for v1");
        const unsigned char* txt = api.column_text(stmt, 0);
        const int len = api.column_bytes(stmt, 0);
        const std::string checksum = txt ? std::string(reinterpret_cast<const char*>(txt),
                                                       static_cast<size_t>(len)) : std::string();
        CHECK(checksum == canonical.front().checksum_sha256(),
              "recorded migration checksum mismatch");
        CHECK(api.column_int(stmt, 1) == 1, "reversible flag not set");
        api.finalize(stmt);
    }

    /* up -> down -> up (over every canonical migration, not just v1) */
    std::vector<int> expected_down;
    for (auto it = canonical.rbegin(); it != canonical.rend(); ++it) {
        expected_down.push_back(it->version);
    }
    auto down0 = schema_rollback(raw, 0);
    CHECK(down0.ok && down0.user_version_after == 0 &&
              down0.rolled_back_versions == expected_down,
          "rollback to 0 failed: " + down0.error);
    int64_t idx_count = 0;
    {
        ReadOnlyConnection reader(db_path.string());
        CHECK(reader.query_int64(
                  "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_events_ts_ns';",
                  idx_count) == SQLITE_OK && idx_count == 0,
              "down did not drop idx_events_ts_ns");
        CHECK(reader.query_int64("SELECT count(*) FROM schema_migrations;", idx_count) ==
                  SQLITE_OK && idx_count == 0,
              "down did not delete schema_migrations row");
    }
    CHECK(check_rows_unchanged("after down to 0"), "rows changed after down");
    auto down_again = schema_rollback(raw, 0);
    CHECK(down_again.ok && down_again.rolled_back_versions.empty(),
          "rollback at 0 not idempotent: " + down_again.error);

    std::vector<int> expected_up;
    for (const auto& m : canonical) {
        expected_up.push_back(m.version);
    }
    auto up1 = schema_migrate(raw, -1);
    CHECK(up1.ok && up1.user_version_after == latest_schema_version() &&
              up1.applied_versions == expected_up,
          "up after down failed: " + up1.error);
    auto up_idem = schema_migrate(raw, -1);
    CHECK(up_idem.ok && up_idem.applied_versions.empty(),
          "up not idempotent: " + up_idem.error);
    {
        ReadOnlyConnection reader(db_path.string());
        CHECK(reader.query_int64(
                  "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_events_ts_ns';",
                  idx_count) == SQLITE_OK && idx_count == 1,
              "up did not recreate idx_events_ts_ns");
    }
    CHECK(check_rows_unchanged("after up to 1"), "rows changed after up");
    auto downgrade = schema_migrate(raw, 0);
    CHECK(!downgrade.ok &&
              downgrade.error.rfind("NODATA:schema-downgrade-refused", 0) == 0,
          "migrate downgrade not refused: " + downgrade.error);
    auto above = schema_rollback(raw, 5);
    CHECK(!above.ok &&
              above.error.rfind("NODATA:schema-rollback-target-above-current", 0) == 0,
          "rollback above current not refused: " + above.error);

    /* Additive column migration roundtrip on tasks (zero row loss) on top of
     * every canonical migration. */
    const int probe_version = latest_schema_version() + 1;
    std::vector<SchemaMigration> migs = canonical;
    migs.push_back(SchemaMigration{
        probe_version,
        "tasks_probe_column",
        "ALTER TABLE tasks ADD COLUMN migration_probe TEXT NOT NULL DEFAULT '';",
        "ALTER TABLE tasks DROP COLUMN migration_probe;"
    });
    auto up2 = schema_migrate(raw, probe_version, migs);
    CHECK(up2.ok && up2.user_version_after == probe_version &&
              up2.applied_versions.size() == 1 &&
              up2.applied_versions[0] == probe_version,
          "custom up failed: " + up2.error);
    auto down2 = schema_rollback(raw, latest_schema_version(), migs);
    CHECK(down2.ok && down2.user_version_after == latest_schema_version() &&
              down2.rolled_back_versions.size() == 1 &&
              down2.rolled_back_versions[0] == probe_version,
          "custom down failed: " + down2.error);
    CHECK(check_rows_unchanged("after custom down"), "rows changed after custom down");
    auto up2_again = schema_migrate(raw, probe_version, migs);
    CHECK(up2_again.ok && up2_again.user_version_after == probe_version,
          "custom re-up failed: " + up2_again.error);
    auto verify2 = schema_verify(raw, migs);
    CHECK(verify2.ok, "schema_verify at probe version failed: " + verify2.error);
    auto down2_final = schema_rollback(raw, latest_schema_version(), migs);
    CHECK(down2_final.ok && down2_final.user_version_after == latest_schema_version(),
          "final custom rollback failed: " + down2_final.error);

    /* Non-reversible migration is RED and does not mutate user_version. */
    std::vector<SchemaMigration> bad = canonical;
    bad.push_back(SchemaMigration{
        probe_version, "irreversible",
        "CREATE TABLE IF NOT EXISTS irr_probe (x INTEGER);", ""});
    auto bad_res = schema_migrate(raw, probe_version, bad);
    CHECK(!bad_res.ok &&
              bad_res.error.find("RED:non-reversible-migration:" +
                                 std::to_string(probe_version)) != std::string::npos,
          "non-reversible migration not RED: " + bad_res.error);
    CHECK(schema_user_version(raw) == latest_schema_version(),
          "refused migration advanced user_version");
    CHECK(check_rows_unchanged("after refused migration"), "rows changed on refusal");

    /* Checksum tamper is detected (RED) and can be restored. */
    auto exec_raw = [&](const std::string& sql) -> bool {
        char* emsg = nullptr;
        const int rc = api.exec(raw, sql.c_str(), nullptr, nullptr, &emsg);
        if (emsg) api.free(emsg);
        return rc == SQLITE_OK;
    };
    const std::string good_checksum = canonical.front().checksum_sha256();
    CHECK(exec_raw("UPDATE schema_migrations SET checksum_sha256='" + std::string(64, '0') +
                   "' WHERE version=1;"),
          "failed to tamper checksum");
    auto tampered = schema_verify(raw);
    CHECK(!tampered.ok &&
              tampered.error.rfind("RED:schema-migration-checksum-mismatch:1", 0) == 0,
          "tampered checksum not detected: " + tampered.error);
    CHECK(exec_raw("UPDATE schema_migrations SET checksum_sha256='" + good_checksum +
                   "' WHERE version=1;"),
          "failed to restore checksum");
    CHECK(schema_verify(raw).ok, "schema_verify failed after checksum restore");

    /* Missing row for applied version is detected (RED). */
    CHECK(exec_raw("DELETE FROM schema_migrations WHERE version=1;"),
          "failed to delete migration row");
    auto missing = schema_verify(raw);
    CHECK(!missing.ok &&
              missing.error.rfind("RED:schema-migration-row-missing:1", 0) == 0,
          "missing migration row not detected: " + missing.error);
    CHECK(exec_raw("INSERT INTO schema_migrations(version, applied_ns, checksum_sha256, reversible) "
                   "VALUES(1, 1, '" + good_checksum + "', 1);"),
          "failed to restore migration row");
    CHECK(schema_verify(raw).ok, "schema_verify failed after row restore");

    /* Newer user_version fails closed on verify, AsyncWalWriter, and reader. */
    CHECK(exec_raw("PRAGMA user_version = 999;"), "failed to set newer user_version");
    auto too_new = schema_verify(raw);
    CHECK(!too_new.ok &&
              too_new.error.rfind("NODATA:schema-version-too-new:current=999", 0) == 0,
          "future user_version not refused: " + too_new.error);
    bool writer_threw = false;
    try {
        AsyncWalWriter refused(db_path.string(), true);
    } catch (const std::exception& e) {
        writer_threw = std::string(e.what()).find("NODATA:schema-version-too-new") !=
                       std::string::npos;
    }
    CHECK(writer_threw, "AsyncWalWriter did not fail closed on newer schema");
    bool reader_threw = false;
    try {
        ReadOnlyConnection refused_ro(db_path.string());
    } catch (const std::exception& e) {
        reader_threw = std::string(e.what()).find("schema-version-too-new") != std::string::npos;
    }
    CHECK(reader_threw, "ReadOnlyConnection did not fail closed on newer schema");
    CHECK(exec_raw("PRAGMA user_version = " + std::to_string(latest_schema_version()) + ";"),
          "failed to restore user_version");
    CHECK(schema_verify(raw).ok, "schema_verify failed after restoring user_version");

    api.close_v2(raw);
    raw = nullptr;

    /* Reopen production path: replay hash and rows must be identical. */
    {
        AsyncWalWriter reopened(db_path.string(), false);
        auto verified = reopened.verify_ledger();
        CHECK(verified.ok && verified.root == original_root,
              "Merkle replay root changed across migrations: " + verified.error);
        auto reader = reopened.open_reader();
        int64_t events_after = 0;
        int64_t tasks_after = 0;
        CHECK(reader.query_int64("SELECT count(*) FROM events;", events_after) == SQLITE_OK &&
                  events_after == original_events,
              "event count changed after reopen");
        CHECK(reader.query_int64("SELECT count(*) FROM tasks;", tasks_after) == SQLITE_OK &&
                  tasks_after == original_tasks,
              "task count changed after reopen");
        CHECK(check_rows_unchanged("after reopen"), "rows changed after reopen");
    }

    std::cout << "[PASS] SCHEMA_MIGRATIONS (up->down->up, replay root="
              << original_root.substr(0, 12) << "..., additive column roundtrip, checksum/missing "
                 "RED, newer version fail-closed)\n";
    return true;
}

/* Plan 12 CP2 + Plan 11 §2: the canonical registry owns the cvr_state promoted
 * ledger and the receipt.v3 persistence table. Proves up/down round-trip on a
 * clean copy with 0 row loss and an identical state/Merkle replay hash, that
 * the governor's production persistence path uses the promoted schema, that
 * reopen is idempotent, that an unknown newer version is refused, that a
 * failing down migration is a typed RED with an honest partial version, and
 * that a runtime below the SQLite pin is a typed refusal. */
bool test_plan12_canonical_migrations(const fs::path& work_dir) {
    using namespace cyber::storage;
    using namespace cyber::control;

    fs::path db_path = work_dir / "plan12_canonical_migrations.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);

    std::string merkle_root;
    const std::string task_id = "t_plan12_migr";

    {
        AsyncWalWriter wal(db_path.string(), true);
        auto seed = wal.exec_sync(
            "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, target_path, created_ns, updated_ns) "
            "VALUES ('" + task_id + "', 'dk_plan12_migr', 'P1', 'FILE', 'READY', 'control', "
            "'src/control/governor.cpp', " + std::to_string(cyber::core::now_ns()) + ", " +
            std::to_string(cyber::core::now_ns()) + ");");
        CHECK(seed.ok(), "task seed failed: " + seed.error);
        auto cvr = wal.exec_sync(
            "INSERT INTO cvr_state (cvr_id, task_id, cycle_index, state, residual_f64, updated_ns) "
            "VALUES ('wip_cap', '" + task_id + "', 2, 'CONVERGING', 1.5, 42);");
        CHECK(cvr.ok(), "legacy cvr_state seed failed: " + cvr.error);
        for (int i = 0; i < 3; ++i) {
            EventAppend ev;
            ev.event_id = "ev_plan12_migr_" + std::to_string(i);
            ev.lamport_seq = static_cast<uint64_t>(i + 1);
            ev.event_kind = "PLAN12_MIGRATION";
            ev.payload_json = "{\"i\":" + std::to_string(i) + "}";
            ev.ts_ns = cyber::core::now_ns();
            auto wr = wal.append_event(ev);
            CHECK(wr.ok(), "append_event failed: " + wr.error);
        }
        auto verified = wal.verify_ledger();
        CHECK(verified.ok && verified.root.size() == 64,
              "ledger verify failed: " + verified.error);
        merkle_root = verified.root;
    }

    /* Registry shape: cvr_state and receipt.v3 migrations are canonical,
     * reversible and checksummed; the 28-table core is untouched. */
    const auto& canonical = canonical_schema_migrations();
    CHECK(canonical.size() >= 3, "canonical registry missing the plan migrations");
    const SchemaMigration* cvr_mig = nullptr;
    const SchemaMigration* receipt_mig = nullptr;
    for (const auto& m : canonical) {
        CHECK(m.reversible(), "canonical migration is not reversible: " + m.name);
        CHECK(m.checksum_sha256().size() == 64, "migration checksum not sha256");
        if (m.name == "cvr_state_setpoint_ledger") cvr_mig = &m;
        if (m.name == "receipts_v3_persistence") receipt_mig = &m;
    }
    CHECK(cvr_mig != nullptr, "cvr_state migration not registered canonically");
    CHECK(receipt_mig != nullptr, "receipt.v3 persistence migration not registered");
    CHECK(cvr_mig->up_sql == cvr_state_migration_up_sql(),
          "cvr_state up SQL drifted from setpoint_registry");
    CHECK(cvr_mig->down_sql == cvr_state_migration_down_sql(),
          "cvr_state down SQL drifted from setpoint_registry");
    CHECK(latest_schema_version() == canonical.back().version, "latest version mismatch");
    CHECK(AsyncWalWriter::canonical_table_names().size() == 28,
          "core table inventory changed");
    const auto& aux = AsyncWalWriter::canonical_auxiliary_table_names();
    CHECK(std::find(aux.begin(), aux.end(), std::string("receipts_v3")) != aux.end(),
          "receipts_v3 not declared an auxiliary table");

    std::vector<int> expected_down;
    for (auto it = canonical.rbegin(); it != canonical.rend(); ++it) {
        expected_down.push_back(it->version);
    }
    std::vector<int> expected_up;
    for (const auto& m : canonical) expected_up.push_back(m.version);

    /* Work on a clean copy: the source ledger is never mutated. */
    fs::path copy_path = work_dir / "plan12_canonical_migrations_copy.db";
    fs::remove(copy_path, ec);
    fs::remove(copy_path.string() + "-wal", ec);
    fs::remove(copy_path.string() + "-shm", ec);
    fs::copy_file(db_path, copy_path, fs::copy_options::overwrite_existing, ec);
    CHECK(!ec, "clean copy failed: " + ec.message());

    const auto& api = cyber::sqlite::Api::get();
    sqlite3* raw = nullptr;
    CHECK(api.open_v2(copy_path.string().c_str(), &raw,
                      SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, nullptr) == SQLITE_OK &&
              raw != nullptr,
          "raw copy open failed");

    auto exec_raw = [&](const std::string& sql) -> bool {
        char* emsg = nullptr;
        const int rc = api.exec(raw, sql.c_str(), nullptr, nullptr, &emsg);
        if (emsg) api.free(emsg);
        return rc == SQLITE_OK;
    };
    auto count_raw = [&](const std::string& sql) -> int64_t {
        sqlite3_stmt* stmt = nullptr;
        int64_t out = -1;
        if (api.prepare_v2(raw, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return -1;
        if (api.step(stmt) == SQLITE_ROW) out = api.column_int64(stmt, 0);
        api.finalize(stmt);
        return out;
    };
    /* Content hash over pre-existing tables only; cvr_state is hashed over its
     * legacy six columns so the hash is comparable across the migration. */
    auto state_hash = [&](const fs::path& path) -> std::string {
        ReadOnlyConnection reader(path.string());
        std::string material;
        const char* queries[] = {
            "SELECT task_id, dedup_key, phase, granularity, status, pillar, target_path FROM tasks ORDER BY task_id;",
            "SELECT event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns FROM events ORDER BY event_id;",
            "SELECT cvr_id, task_id, cycle_index, state, residual_f64, updated_ns FROM cvr_state ORDER BY cvr_id;",
            "SELECT key, value, lamport_seq, updated_ns FROM daemon_state ORDER BY key;",
        };
        for (const char* q : queries) {
            std::vector<std::vector<std::string>> rows;
            if (reader.query_rows(q, rows) != SQLITE_OK) return std::string("RED:query");
            for (const auto& row : rows) {
                for (const auto& cell : row) {
                    material += cell;
                    material.push_back('\x1f');
                }
                material.push_back('\n');
            }
        }
        return cyber::core::sha256_hex(material);
    };

    const std::string hash_before = state_hash(copy_path);
    CHECK(hash_before.size() == 64 && hash_before != "RED:query", "state hash before failed");
    const int64_t cvr_rows_before = count_raw("SELECT count(*) FROM cvr_state;");
    CHECK(cvr_rows_before == 1, "expected exactly one seeded cvr_state row");
    CHECK(inspect_cvr_state_schema(raw).version == 2,
          "canonical init did not promote cvr_state");

    /* Down to 0: schema reverted, rows and state hash unchanged. */
    auto down = schema_rollback(raw, 0);
    CHECK(down.ok && down.user_version_after == 0,
          "rollback to 0 failed: " + down.error);
    CHECK(down.rolled_back_versions == expected_down, "rollback version order wrong");
    CHECK(inspect_cvr_state_schema(raw).version == 1, "cvr_state not legacy after down");
    CHECK(count_raw("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='receipts_v3';") == 0,
          "receipts_v3 survived down");
    CHECK(count_raw("SELECT count(*) FROM schema_migrations;") == 0,
          "schema_migrations rows survived down");
    CHECK(count_raw("SELECT count(*) FROM cvr_state;") == cvr_rows_before,
          "cvr_state row lost by down");
    CHECK(state_hash(copy_path) == hash_before, "state hash changed by down");

    /* Up to latest: same rows, same hash, promoted schema back. */
    auto up = schema_migrate(raw, -1);
    CHECK(up.ok && up.user_version_after == latest_schema_version(),
          "re-up failed: " + up.error);
    CHECK(up.applied_versions == expected_up, "re-up version order wrong");
    CHECK(inspect_cvr_state_schema(raw).version == 2, "cvr_state not promoted after up");
    CHECK(count_raw("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='receipts_v3';") == 1,
          "receipts_v3 missing after up");
    CHECK(state_hash(copy_path) == hash_before, "state hash changed by up");
    auto up_idem = schema_migrate(raw, -1);
    CHECK(up_idem.ok && up_idem.applied_versions.empty(),
          "re-migrate not idempotent: " + up_idem.error);
    CHECK(schema_verify(raw).ok, "schema_verify after round-trip failed");

    /* Unknown newer version is refused on both up and down. */
    CHECK(exec_raw("PRAGMA user_version = 999;"), "failed to set future user_version");
    auto too_new = schema_migrate(raw, -1);
    CHECK(!too_new.ok &&
              too_new.error.rfind("NODATA:schema-version-too-new:current=999", 0) == 0,
          "future user_version not refused by migrate: " + too_new.error);
    auto too_new_down = schema_rollback(raw, 0);
    CHECK(!too_new_down.ok &&
              too_new_down.error.rfind("NODATA:schema-version-too-new:current=999", 0) == 0,
          "future user_version not refused by rollback: " + too_new_down.error);
    CHECK(exec_raw("PRAGMA user_version = " + std::to_string(latest_schema_version()) + ";"),
          "failed to restore user_version");

    /* A failing down step is a typed RED: v3 rolls back, v2 fails on an index
     * that depends on a column it must drop, and the reported version is the
     * real one, never the pre-attempt value. */
    CHECK(exec_raw("CREATE INDEX idx_cvr_probe ON cvr_state(spec_sha256);"),
          "failed to create probe index");
    auto failed_down = schema_rollback(raw, 1);
    CHECK(!failed_down.ok &&
              failed_down.error.rfind("RED:schema-rollback-failed:2:", 0) == 0,
          "rollback failure not typed: " + failed_down.error);
    CHECK(schema_user_version(raw) == 2, "partial rollback left an unexpected user_version");
    CHECK(failed_down.user_version_after == 2,
          "rollback result did not report the actual version after partial rollback");
    CHECK(failed_down.rolled_back_versions == std::vector<int>{3},
          "partial rollback did not record the committed v3 rollback");
    CHECK(exec_raw("DROP INDEX idx_cvr_probe;"), "failed to drop probe index");
    auto finish_down = schema_rollback(raw, 1);
    CHECK(finish_down.ok && finish_down.user_version_after == 1,
          "rollback to 1 failed: " + finish_down.error);
    auto reup = schema_migrate(raw, -1);
    CHECK(reup.ok && reup.user_version_after == latest_schema_version(),
          "final re-up failed: " + reup.error);
    CHECK(state_hash(copy_path) == hash_before, "state hash changed by failure drill");

    /* Runtime below the pin is a typed refusal (pure seam); this host passes. */
    std::string version_err = "unset";
    CHECK(!schema_sqlite_version_supported(3051002, version_err) &&
              version_err.rfind("NODATA:sqlite-too-old:3.51.2", 0) == 0,
          "3.51.2 not refused: " + version_err);
    CHECK(schema_sqlite_version_supported(3051003, version_err) && version_err.empty(),
          "3.51.3 refused: " + version_err);
    CHECK(schema_sqlite_version_supported(AsyncWalWriter::sqlite_version_number(), version_err),
          "host runtime refused: " + version_err);

    api.close_v2(raw);
    raw = nullptr;

    /* Reopen: Merkle replay hash identical, governor persistence promoted,
     * receipt.v3 ledger enforces its schema constraints. */
    {
        AsyncWalWriter reopened(copy_path.string(), false);
        auto verified = reopened.verify_ledger();
        CHECK(verified.ok && verified.root == merkle_root,
              "Merkle replay root changed across canonical migrations: " + verified.error);
        {
            auto reader = reopened.open_reader();
            const CvrStateSchema schema = inspect_cvr_state_schema(reader.raw());
            CHECK(schema.version == 2 && schema.missing_promoted.empty(),
                  "promoted cvr_state schema missing after reopen: " + schema.status);
        }
        CvrStateRow row;
        row.id = CvrId::kWipCap;
        row.task_id = task_id;
        row.band = Band::T2_SESSION;
        row.state = CvrLedgerState::kConverging;
        row.owner = 7;
        row.residual_f64 = 1.5;
        row.setpoint_f64 = 9.5;
        row.mde_f64 = 0.5;
        row.deadband_f64 = 0.25;
        row.hysteresis_f64 = 0.5;
        row.estimate_f64 = 8.0;
        row.cov_f64 = 0.125;
        row.regime = 3;
        row.spec_sha256 = std::string(64, 'b');
        row.updated_ns = 123456789;
        const CvrStatePersist persisted = persist_cvr_state(reopened, row);
        CHECK(persisted.wrote_legacy_row && persisted.wrote_full_ledger,
              "governor persistence did not use the promoted ledger: " + persisted.error +
                  " " + persisted.nodata);
        const CvrStateLoad loaded = load_cvr_state(reopened, CvrId::kWipCap);
        CHECK(loaded.row.has_value(), "promoted cvr_state row not readable: " +
                                          loaded.error + " " + loaded.nodata);
        CHECK(loaded.row->owner == 7 && loaded.row->setpoint_f64 == 9.5 &&
                  loaded.row->regime == 3 &&
                  loaded.row->spec_sha256 == std::string(64, 'b'),
              "promoted cvr_state row content wrong");

        const std::string sha0(64, '0');
        const std::string sha1(64, '1');
        const std::string sha2(64, '2');
        const std::string sha3(64, '3');
        const std::string receipt_cols =
            "(receipt_id, lamport_seq, prev_receipt_sha, receipt_sha256, hmac_sha256_hex, "
            "task_id, workflow_id, producer_plane, judge_plane, verdict, reason_code, wall_ms, "
            "head_git_sha, artifact_json, created_at_ns) VALUES ";
        auto good_receipt = reopened.exec_sync(
            "INSERT INTO receipts_v3 " + receipt_cols +
            "('RCP-0000000000000001', 1, '" + sha0 + "', '" + sha1 + "', '" + sha2 + "', '" +
            task_id + "', 'wf1', 'harness', 'metrology', 'SEALED', 'OK', 5, 'deadbeef', '{}', 1);");
        CHECK(good_receipt.ok(), "valid receipts_v3 insert failed: " + good_receipt.error);
        auto self_graded = reopened.exec_sync(
            "INSERT INTO receipts_v3 " + receipt_cols +
            "('RCP-0000000000000002', 2, '" + sha1 + "', '" + sha2 + "', '" + sha3 + "', '" +
            task_id + "', 'wf1', 'harness', 'harness', 'SEALED', 'OK', 5, 'deadbeef', '{}', 2);");
        CHECK(!self_graded.ok(), "receipts_v3 accepted producer == judge");
        auto bad_verdict = reopened.exec_sync(
            "INSERT INTO receipts_v3 " + receipt_cols +
            "('RCP-0000000000000003', 3, '" + sha1 + "', '" + sha3 + "', '" + sha1 + "', '" +
            task_id + "', 'wf1', 'harness', 'metrology', 'GREEN', 'OK', 5, 'deadbeef', '{}', 3);");
        CHECK(!bad_verdict.ok(), "receipts_v3 accepted a non-canonical verdict");
    }

    std::cout << "[PASS] PLAN12_CANONICAL_MIGRATIONS (up->down->up over "
              << canonical.size() << " migrations, state hash "
              << hash_before.substr(0, 12) << "..., replay root "
              << merkle_root.substr(0, 12)
              << "..., typed rollback RED, future version refused)\n";
    return true;
}

/* §1.4 per-table coverage: every table the storage layer can create has one
 * disposition; the registry cannot drop a table it does not own; a managed
 * table is bound to exactly one reversible migration; malformed registries and
 * manifests are typed RED, never silently accepted. */
bool test_schema_coverage_manifest() {
    using namespace cyber::storage;
    const auto& registry = canonical_schema_migrations();
    const auto& coverage = canonical_table_coverage();

    CHECK(schema_registry_validate(registry).empty(),
          "canonical registry invalid: " + schema_registry_validate(registry));
    CHECK(schema_coverage_validate(registry, coverage).empty(),
          "canonical coverage invalid: " + schema_coverage_validate(registry, coverage));

    for (size_t i = 0; i < coverage.size(); ++i) {
        for (size_t j = i + 1; j < coverage.size(); ++j) {
            CHECK(coverage[i].table != coverage[j].table,
                  "duplicate coverage entry: " + coverage[i].table);
        }
    }

    /* The 28-table core is baseline-irreversible with a documented reason. */
    for (const auto& table : AsyncWalWriter::canonical_table_names()) {
        const SchemaTableCoverage* entry = schema_coverage_find(table, coverage);
        CHECK(entry != nullptr, "core table not covered: " + table);
        CHECK(entry->disposition == SchemaTableDisposition::IrreversibleBaseline,
              "core table is not baseline: " + table);
        CHECK(!entry->reason.empty(), "baseline table has no documented reason: " + table);
        CHECK(entry->migration_version == 0, "baseline table claims a migration: " + table);
    }
    const SchemaTableCoverage* infra = schema_coverage_find("schema_migrations", coverage);
    CHECK(infra != nullptr &&
              infra->disposition == SchemaTableDisposition::RegistryInfrastructure,
          "schema_migrations not registry infrastructure");
    const SchemaTableCoverage* receipts = schema_coverage_find("receipts_v3", coverage);
    CHECK(receipts != nullptr &&
              receipts->disposition == SchemaTableDisposition::ManagedReversible &&
              receipts->migration_version == 3,
          "receipts_v3 is not bound to migration 3");
    const SchemaMigration* m3 = nullptr;
    for (const auto& m : registry) {
        if (m.version == 3) m3 = &m;
    }
    CHECK(m3 != nullptr && m3->tables == std::vector<std::string>{"receipts_v3"},
          "migration 3 does not declare receipts_v3");
    CHECK(std::string(schema_table_disposition_name(
              SchemaTableDisposition::IrreversibleBaseline)) == "IrreversibleBaseline",
          "disposition name drifted");

    const int probe_version = latest_schema_version() + 1;

    /* Cut-wire: a down that drops a protected table is refused, whatever the
     * case or the IF EXISTS form. */
    {
        std::vector<SchemaMigration> bad = registry;
        bad.push_back(SchemaMigration{probe_version, "drop_events", "SELECT 1;",
                                      "DROP TABLE events;"});
        const std::string err = schema_registry_validate(bad);
        CHECK(err.rfind("RED:migration-drops-protected-table:" +
                            std::to_string(probe_version) + ":events",
                        0) == 0,
              "DROP TABLE events not refused: " + err);
    }
    {
        std::vector<SchemaMigration> bad = registry;
        bad.push_back(SchemaMigration{probe_version, "drop_mission",
                                      "SELECT 1;",
                                      "drop table if exists Mission_Clauses;"});
        const std::string err = schema_registry_validate(bad);
        CHECK(err.rfind("RED:migration-drops-protected-table:", 0) == 0,
              "case-insensitive protected drop not refused: " + err);
    }
    /* A table the migration owns is droppable: the guard is about ownership,
     * not about banning DROP TABLE. */
    {
        std::vector<SchemaMigration> good = registry;
        good.push_back(SchemaMigration{
            probe_version, "probe_owned", "CREATE TABLE IF NOT EXISTS probe_t(x INTEGER);",
            "DROP TABLE IF EXISTS probe_t;", {"probe_t"}});
        CHECK(schema_registry_validate(good).empty(),
              "owned-table drop refused: " + schema_registry_validate(good));
        CHECK(schema_coverage_validate(good, coverage).rfind(
                  "RED:coverage-unregistered-table:probe_t", 0) == 0,
              "unregistered managed table not refused");
    }
    /* Empty down without a marker is RED, never NODATA. */
    {
        std::vector<SchemaMigration> bad = registry;
        bad.push_back(SchemaMigration{probe_version, "no_down", "SELECT 1;", ""});
        CHECK(schema_registry_validate(bad).rfind("RED:non-reversible-migration:", 0) == 0,
              "empty down without a marker not refused");
    }
    /* A marker with a down (or an undocumented reason) is contradictory. */
    {
        std::vector<SchemaMigration> bad = registry;
        bad.push_back(SchemaMigration{probe_version, "contradiction", "SELECT 1;",
                                      "SELECT 2;", {}, "documented reason here"});
        CHECK(schema_registry_validate(bad).rfind(
                  "RED:schema-migration-irreversible-with-down:", 0) == 0,
              "marker with a down not refused");
    }
    {
        std::vector<SchemaMigration> bad = registry;
        bad.push_back(SchemaMigration{probe_version, "short_reason", "SELECT 1;", "", {},
                                      "oops"});
        CHECK(schema_registry_validate(bad).rfind(
                  "RED:schema-migration-irreversible-reason-undocumented:", 0) == 0,
              "undocumented marker not refused");
    }
    /* Duplicate/out-of-order versions are refused. */
    {
        std::vector<SchemaMigration> bad = registry;
        bad.push_back(SchemaMigration{1, "duplicate", "SELECT 1;", "SELECT 2;"});
        CHECK(schema_registry_validate(bad).rfind(
                  "RED:schema-migration-registry-invalid:", 0) == 0,
              "duplicate version not refused");
    }
    /* Coverage cut-wires. */
    {
        std::vector<SchemaTableCoverage> bad = coverage;
        bad.erase(std::remove_if(bad.begin(), bad.end(),
                                 [](const SchemaTableCoverage& e) {
                                     return e.table == "events";
                                 }),
                  bad.end());
        CHECK(schema_coverage_validate(registry, bad).rfind(
                  "RED:coverage-missing-core-table:events", 0) == 0,
              "missing core coverage not refused");
    }
    {
        std::vector<SchemaTableCoverage> bad = coverage;
        bad.push_back(SchemaTableCoverage{"events",
                                          SchemaTableDisposition::IrreversibleBaseline, 0,
                                          "duplicate"});
        CHECK(schema_coverage_validate(registry, bad).rfind(
                  "RED:coverage-duplicate-table:events", 0) == 0,
              "duplicate coverage not refused");
    }
    {
        std::vector<SchemaTableCoverage> bad = coverage;
        for (auto& entry : bad) {
            if (entry.table == "receipts_v3") entry.migration_version = 2;
        }
        CHECK(schema_coverage_validate(registry, bad).rfind(
                  "RED:coverage-table-not-owned-by-migration:receipts_v3:2", 0) == 0,
              "wrong managed version not refused");
    }
    {
        std::vector<SchemaTableCoverage> bad = coverage;
        for (auto& entry : bad) {
            if (entry.table == "tasks") entry.reason.clear();
        }
        CHECK(schema_coverage_validate(registry, bad).rfind(
                  "RED:coverage-missing-reason:tasks", 0) == 0,
              "reasonless baseline not refused");
    }
    {
        std::vector<SchemaTableCoverage> bad = coverage;
        bad.push_back(SchemaTableCoverage{"ghost_table",
                                          SchemaTableDisposition::ManagedReversible, 3, ""});
        CHECK(schema_coverage_validate(registry, bad).rfind(
                  "RED:coverage-table-not-owned-by-migration:ghost_table:3", 0) == 0,
              "ghost managed table not refused");
    }

    std::cout << "[PASS] SCHEMA_COVERAGE_MANIFEST (" << coverage.size()
              << " tables: 28 baseline-irreversible + infrastructure + lazy aux + "
                 "1 managed; protected-drop and malformed-registry cut-wires RED)\n";
    return true;
}

/* §1.4 drift detection: the live schema is diffed against a reference built by
 * the same open path at the live user_version. Missing/altered tables, indexes
 * and triggers are RED; foreign tables and indexes are reported, not failed. */
bool test_schema_drift_detection(const fs::path& work_dir) {
    using namespace cyber::storage;
    const fs::path db_path = work_dir / "schema_drift.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);
    {
        AsyncWalWriter wal(db_path.string(), true);
        EventAppend ev;
        ev.event_id = "ev_drift_0";
        ev.lamport_seq = 1;
        ev.event_kind = "DRIFT";
        ev.payload_json = "{}";
        ev.ts_ns = 1;
        auto wr = wal.append_event(ev);
        CHECK(wr.ok(), "drift seed append failed: " + wr.error);
    }

    sqlite3* raw = nullptr;
    CHECK(open_raw_db(db_path, raw), "raw open failed");

    auto fresh = schema_drift_check(raw);
    CHECK(fresh.ok, "fresh DB has drift: " + fresh.detail);
    CHECK(fresh.uncovered_tables.empty(),
          "fresh DB has uncovered tables: " + fresh.detail);
    CHECK(fresh.user_version == latest_schema_version(), "fresh DB version wrong");

    const fs::path backup = work_dir / "schema_drift_snapshot.db";
    fs::remove(backup, ec);
    auto snapshot = schema_backup(raw, backup.string());
    CHECK(snapshot.ok, "drift snapshot failed: " + snapshot.error);

    /* A foreign table is reported but does not fail the check. */
    CHECK(exec_raw_sql(raw, "CREATE TABLE rogue_table(x INTEGER);"), "rogue create failed");
    auto extra = schema_drift_check(raw);
    CHECK(extra.ok, "foreign table failed drift: " + extra.detail);
    CHECK(contains_value(extra.uncovered_tables, "rogue_table"),
          "foreign table not reported");
    CHECK(exec_raw_sql(raw, "DROP TABLE rogue_table;"), "rogue drop failed");

    /* A dropped core table is RED. */
    CHECK(exec_raw_sql(raw, "DROP TABLE chat_history;"), "chat_history drop failed");
    auto missing = schema_drift_check(raw);
    CHECK(!missing.ok, "dropped table not detected");
    CHECK(contains_value(missing.missing_tables, "chat_history"),
          "chat_history not in missing: " + missing.detail);
    CHECK(missing.detail.rfind("RED:schema-drift:missing=", 0) == 0,
          "drift detail not typed: " + missing.detail);

    /* An added column is RED. */
    CHECK(exec_raw_sql(raw, "ALTER TABLE tasks ADD COLUMN drift_probe TEXT;"),
          "column add failed");
    auto altered = schema_drift_check(raw);
    CHECK(!altered.ok && contains_value(altered.altered_tables, "tasks"),
          "altered column not detected: " + altered.detail);

    /* A dropped index is RED; an extra index is reported only. */
    CHECK(exec_raw_sql(raw, "DROP INDEX idx_events_ts_ns;"), "index drop failed");
    CHECK(exec_raw_sql(raw, "CREATE INDEX idx_drift_probe ON tasks(target_path);"),
          "extra index create failed");
    auto indexes = schema_drift_check(raw);
    CHECK(!indexes.ok && contains_value(indexes.missing_indexes, "idx_events_ts_ns"),
          "missing index not detected: " + indexes.detail);
    CHECK(contains_value(indexes.extra_indexes, "idx_drift_probe"),
          "extra index not reported: " + indexes.detail);

    /* A dropped trigger is RED. */
    CHECK(exec_raw_sql(raw, "DROP TRIGGER trg_sabotage_blocks_repeat_fp;"),
          "trigger drop failed");
    auto triggers = schema_drift_check(raw);
    CHECK(!triggers.ok && contains_value(triggers.missing_triggers,
                                         "trg_sabotage_blocks_repeat_fp"),
          "missing trigger not detected: " + triggers.detail);

    const auto& api = cyber::sqlite::Api::get();
    api.close_v2(raw);
    raw = nullptr;

    /* The snapshot restores a clean schema: every drift category clears. */
    const fs::path restored = work_dir / "schema_drift_restored.db";
    fs::remove(restored, ec);
    std::string detail;
    CHECK(schema_restore(backup.string(), snapshot.cid_sha256, restored.string(), false,
                         detail),
          "drift snapshot restore failed: " + detail);
    sqlite3* recovered = nullptr;
    CHECK(open_raw_db(restored, recovered), "restored open failed");
    auto clean = schema_drift_check(recovered);
    CHECK(clean.ok && clean.missing_tables.empty() && clean.altered_tables.empty() &&
              clean.missing_indexes.empty() && clean.missing_triggers.empty(),
          "restored DB still drifts: " + clean.detail);
    api.close_v2(recovered);

    std::cout << "[PASS] SCHEMA_DRIFT (fresh OK; foreign table reported; dropped table/"
                 "column/index/trigger RED; snapshot restore clean)\n";
    return true;
}

/* §1.4 backup/restore safety: a VACUUM INTO snapshot is content-addressed,
 * never overwritten, verified by quick_check and restored only after CID and
 * copied-byte verification. Tamper and target-exists are fail-closed. */
bool test_schema_backup_restore(const fs::path& work_dir) {
    using namespace cyber::storage;
    const fs::path db_path = work_dir / "schema_backup.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);
    {
        AsyncWalWriter wal(db_path.string(), true);
        auto task = wal.exec_sync(
            "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, "
            "target_path, created_ns, updated_ns) VALUES ('t_backup', 'dk_backup', 'P1', "
            "'FILE', 'READY', 'core', 'src/backup.cpp', 1, 2);");
        CHECK(task.ok(), "backup seed task failed: " + task.error);
        EventAppend ev;
        ev.event_id = "ev_backup_0";
        ev.lamport_seq = 1;
        ev.event_kind = "BACKUP";
        ev.payload_json = "{\"k\":1}";
        ev.ts_ns = 2;
        auto wr = wal.append_event(ev);
        CHECK(wr.ok(), "backup seed append failed: " + wr.error);
    }

    sqlite3* raw = nullptr;
    CHECK(open_raw_db(db_path, raw), "raw open failed");
    const fs::path backup_path = work_dir / "schema_backup_snapshot.db";
    fs::remove(backup_path, ec);

    auto backup = schema_backup(raw, backup_path.string());
    CHECK(backup.ok, "backup failed: " + backup.error);
    CHECK(backup.cid_sha256.size() == 64 && backup.bytes > 0 &&
              backup.user_version == latest_schema_version(),
          "backup metadata wrong");
    CHECK(backup.path == backup_path.string(), "backup path not reported");
    const std::string cid = backup.cid_sha256;

    /* No overwrite: a second snapshot at the same path is refused. */
    auto again = schema_backup(raw, backup_path.string());
    CHECK(!again.ok && again.error.rfind("NODATA:backup-exists:", 0) == 0,
          "existing backup overwritten: " + again.error);

    auto verified = schema_backup_verify(backup_path.string());
    CHECK(verified.ok && verified.cid_sha256 == cid && verified.bytes == backup.bytes,
          "backup verify unstable: " + verified.error);

    auto null_db = schema_backup(nullptr, (work_dir / "never.db").string());
    CHECK(!null_db.ok && null_db.error == "NODATA:schema-null-db",
          "null DB backup not refused");
    auto empty_path = schema_backup(raw, "");
    CHECK(!empty_path.ok && empty_path.error.rfind("NODATA:backup-path-empty", 0) == 0,
          "empty backup path not refused");

    /* Mutate the live DB; the snapshot still holds the pre-mutation state. */
    CHECK(exec_raw_sql(raw, "DELETE FROM tasks;"), "live delete failed");

    const fs::path restored = work_dir / "schema_backup_restored.db";
    fs::remove(restored, ec);
    std::string detail;
    CHECK(schema_restore(backup_path.string(), cid, restored.string(), false, detail),
          "restore failed: " + detail);
    CHECK(detail.rfind("OK:", 0) == 0, "restore detail not OK: " + detail);
    CHECK(!schema_restore(backup_path.string(), cid, restored.string(), false, detail) &&
              detail.rfind("NODATA:restore-target-exists:", 0) == 0,
          "existing target not refused: " + detail);
    CHECK(schema_restore(backup_path.string(), cid, restored.string(), true, detail),
          "overwrite restore failed: " + detail);
    CHECK(!schema_restore(backup_path.string(), std::string(64, '0'), restored.string(),
                          true, detail) &&
              detail.rfind("RED:restore-cid-mismatch:", 0) == 0,
          "wrong expected CID not refused: " + detail);

    {
        ReadOnlyConnection reader(restored.string());
        int64_t tasks = 0;
        int64_t events = 0;
        int64_t applied = 0;
        CHECK(reader.query_int64("SELECT count(*) FROM tasks;", tasks) == SQLITE_OK &&
                  tasks == 1,
              "restored task missing");
        CHECK(reader.query_int64("SELECT count(*) FROM events;", events) == SQLITE_OK &&
                  events == 1,
              "restored event missing");
        CHECK(reader.query_int64("SELECT count(*) FROM schema_migrations;", applied) ==
                      SQLITE_OK &&
                  applied == static_cast<int64_t>(canonical_schema_migrations().size()),
              "restored migration record wrong");
    }
    sqlite3* recovered = nullptr;
    CHECK(open_raw_db(restored, recovered), "restored open failed");
    auto restored_drift = schema_drift_check(recovered);
    CHECK(restored_drift.ok, "restored DB drifts: " + restored_drift.detail);
    cyber::sqlite::Api::get().close_v2(recovered);

    /* Tamper: the recorded CID no longer matches, so restore fails closed. */
    const fs::path tampered = work_dir / "schema_backup_tampered.db";
    fs::copy_file(backup_path, tampered, fs::copy_options::overwrite_existing, ec);
    CHECK(!ec, "tamper copy failed: " + ec.message());
    {
        std::fstream f(tampered.string(),
                       std::ios::in | std::ios::out | std::ios::binary);
        CHECK(f.good(), "tamper open failed");
        f.seekg(-1, std::ios::end);
        char byte = 0;
        f.read(&byte, 1);
        CHECK(f.good(), "tamper read failed");
        byte = static_cast<char>(byte ^ 0x5a);
        f.seekp(-1, std::ios::end);
        f.write(&byte, 1);
        CHECK(f.good(), "tamper write failed");
    }
    const auto tampered_verify = schema_backup_verify(tampered.string());
    CHECK(!tampered_verify.ok || tampered_verify.cid_sha256 != cid,
          "tampered snapshot kept its CID");
    const fs::path tampered_target = work_dir / "schema_backup_tampered_target.db";
    fs::remove(tampered_target, ec);
    CHECK(!schema_restore(tampered.string(), cid, tampered_target.string(), false, detail),
          "tampered restore accepted");
    CHECK(detail.rfind("RED:restore-cid-mismatch:", 0) == 0 ||
              detail.rfind("RED:backup-integrity-check-failed:", 0) == 0,
          "tampered restore not typed RED: " + detail);
    CHECK(!fs::exists(tampered_target), "tampered restore created the target");

    /* A non-database file is never a snapshot. */
    const fs::path junk = work_dir / "schema_backup_junk.db";
    {
        std::ofstream out(junk);
        out << "not a sqlite database";
    }
    const auto junk_verify = schema_backup_verify(junk.string());
    CHECK(!junk_verify.ok && junk_verify.error.rfind("RED:", 0) == 0,
          "junk file accepted as a snapshot: " + junk_verify.error);

    cyber::sqlite::Api::get().close_v2(raw);

    std::cout << "[PASS] SCHEMA_BACKUP_RESTORE (CID=" << cid.substr(0, 12)
              << "..., no overwrite, quick_check verified, restore data-preserving, "
                 "tamper/target-exists fail-closed)\n";
    return true;
}

/* §1.4 backup-before-migrate integration: the restore point is taken before
 * any DDL, reported even when the migration fails, and can be restored. */
bool test_schema_migrate_with_backup(const fs::path& work_dir) {
    using namespace cyber::storage;
    const fs::path db_path = work_dir / "schema_backup_migrate.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);
    {
        AsyncWalWriter wal(db_path.string(), true);
        auto task = wal.exec_sync(
            "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, "
            "target_path, created_ns, updated_ns) VALUES ('t_bm', 'dk_bm', 'P1', 'FILE', "
            "'READY', 'core', 'src/bm.cpp', 1, 2);");
        CHECK(task.ok(), "migrate-with-backup seed failed: " + task.error);
    }
    sqlite3* raw = nullptr;
    CHECK(open_raw_db(db_path, raw), "raw open failed");

    const fs::path pre_rollback = work_dir / "pre_rollback.db";
    fs::remove(pre_rollback, ec);
    auto down = schema_rollback_with_backup(raw, 0, pre_rollback.string());
    CHECK(down.ok && down.user_version_after == 0, "backup rollback failed: " + down.error);
    CHECK(down.backup_path == pre_rollback.string() && down.backup_cid.size() == 64,
          "backup metadata missing on rollback");
    auto pre_verify = schema_backup_verify(pre_rollback.string());
    CHECK(pre_verify.ok && pre_verify.user_version == latest_schema_version(),
          "pre-rollback snapshot version wrong: " + pre_verify.error);

    /* Rows written after the snapshot are not in it: restore is the real
     * rollback, not a best-effort undo. */
    CHECK(exec_raw_sql(raw,
                       "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, "
                       "pillar, target_path, created_ns, updated_ns) VALUES ('t_after', "
                       "'dk_after', 'P1', 'FILE', 'READY', 'core', 'src/after.cpp', 3, 4);"),
          "post-snapshot insert failed");

    const fs::path pre_migrate = work_dir / "pre_migrate.db";
    fs::remove(pre_migrate, ec);
    auto up = schema_migrate_with_backup(raw, -1, pre_migrate.string());
    CHECK(up.ok && up.user_version_after == latest_schema_version(),
          "backup migrate failed: " + up.error);
    CHECK(up.backup_cid.size() == 64 && up.backup_path == pre_migrate.string(),
          "backup metadata missing on migrate");
    auto up_again_path = work_dir / "pre_migrate_again.db";
    fs::remove(up_again_path, ec);
    auto up_again = schema_migrate_with_backup(raw, -1, up_again_path.string());
    CHECK(up_again.ok && up_again.applied_versions.empty(),
          "backup migrate not idempotent: " + up_again.error);

    /* Restore the pre-rollback snapshot: only the original row is present. */
    const fs::path restored = work_dir / "restored_pre_rollback.db";
    fs::remove(restored, ec);
    std::string detail;
    CHECK(schema_restore(pre_rollback.string(), down.backup_cid, restored.string(), false,
                         detail),
          "pre-rollback restore failed: " + detail);
    {
        ReadOnlyConnection reader(restored.string());
        int64_t tasks = 0;
        CHECK(reader.query_int64("SELECT count(*) FROM tasks;", tasks) == SQLITE_OK &&
                  tasks == 1,
              "restored pre-rollback snapshot lost the original row");
    }

    /* Failure path: a dependent index makes the v2 down fail after v3 was
     * rolled back. The restore point is still reported and usable. */
    CHECK(exec_raw_sql(raw, "CREATE INDEX idx_cvr_probe_restore ON cvr_state(spec_sha256);"),
          "probe index create failed");
    const fs::path pre_failure = work_dir / "pre_failed_rollback.db";
    fs::remove(pre_failure, ec);
    auto failed = schema_rollback_with_backup(raw, 1, pre_failure.string());
    CHECK(!failed.ok &&
              failed.error.rfind("RED:schema-rollback-failed:2:", 0) == 0,
          "failing down not typed: " + failed.error);
    CHECK(failed.backup_cid.size() == 64 && failed.backup_path == pre_failure.string(),
          "failed migration lost its restore point");
    CHECK(fs::exists(pre_failure), "failed migration left no snapshot on disk");
    CHECK(exec_raw_sql(raw, "DROP INDEX idx_cvr_probe_restore;"), "probe index drop failed");

    const fs::path recovered = work_dir / "recovered_from_failure.db";
    fs::remove(recovered, ec);
    CHECK(schema_restore(pre_failure.string(), failed.backup_cid, recovered.string(), false,
                         detail),
          "failure snapshot restore failed: " + detail);
    sqlite3* recovered_db = nullptr;
    CHECK(open_raw_db(recovered, recovered_db), "recovered open failed");
    CHECK(schema_user_version(recovered_db) == latest_schema_version(),
          "failure snapshot is not at the pre-failure version");
    CHECK(scalar_raw(recovered_db,
                     "SELECT count(*) FROM sqlite_master WHERE type='table' AND "
                     "name='receipts_v3';") == 1,
          "failure snapshot lost receipts_v3");
    cyber::sqlite::Api::get().close_v2(recovered_db);

    /* A refused snapshot means no DDL runs at all. */
    const fs::path occupied = work_dir / "already_there.db";
    {
        std::ofstream out(occupied);
        out << "occupied";
    }
    const int before_version = schema_user_version(raw);
    auto refused = schema_rollback_with_backup(raw, 0, occupied.string());
    CHECK(!refused.ok &&
              refused.error.rfind(
                  "NODATA:schema-backup-required:NODATA:backup-exists:", 0) == 0,
          "occupied backup path not refused: " + refused.error);
    CHECK(schema_user_version(raw) == before_version,
          "refused backup still mutated the schema");

    cyber::sqlite::Api::get().close_v2(raw);

    std::cout << "[PASS] SCHEMA_MIGRATE_WITH_BACKUP (snapshot before DDL, CID "
              << down.backup_cid.substr(0, 12)
              << "..., restore data-preserving, failed down keeps its restore point)\n";
    return true;
}

/* §1.4 legacy DB compatibility: a pre-registry database (user_version 0, no
 * schema_migrations row/table, legacy cvr_state, no receipts_v3, no index) is
 * adopted by the production open, idempotently, with rows intact. */
bool test_legacy_db_adoption(const fs::path& work_dir) {
    using namespace cyber::storage;
    const fs::path db_path = work_dir / "legacy_adoption.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);
    {
        AsyncWalWriter wal(db_path.string(), true);
        auto task = wal.exec_sync(
            "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, "
            "target_path, created_ns, updated_ns) VALUES ('t_legacy', 'dk_legacy', 'P1', "
            "'FILE', 'READY', 'core', 'src/legacy.cpp', 1, 2);");
        CHECK(task.ok(), "legacy seed task failed: " + task.error);
        EventAppend ev;
        ev.event_id = "ev_legacy_0";
        ev.lamport_seq = 1;
        ev.event_kind = "LEGACY";
        ev.payload_json = "{}";
        ev.ts_ns = 5;
        auto wr = wal.append_event(ev);
        CHECK(wr.ok(), "legacy seed append failed: " + wr.error);
    }

    sqlite3* raw = nullptr;
    CHECK(open_raw_db(db_path, raw), "raw open failed");
    auto down = schema_rollback(raw, 0);
    CHECK(down.ok && down.user_version_after == 0, "legacy rollback failed: " + down.error);
    CHECK(schema_user_version(raw) == 0, "legacy user_version not 0");
    /* A pre-registry database has no schema_migrations table at all. */
    CHECK(exec_raw_sql(raw, "DROP TABLE schema_migrations;"),
          "schema_migrations drop failed");
    /* ...but it may already carry a receipts_v3 table from control_v3.sql:
     * the idempotent up must adopt it, not fail on it. */
    const SchemaMigration* receipts_migration = nullptr;
    for (const auto& m : canonical_schema_migrations()) {
        if (m.version == 3) receipts_migration = &m;
    }
    CHECK(receipts_migration != nullptr, "receipts_v3 migration missing");
    CHECK(exec_raw_sql(raw, receipts_migration->up_sql), "legacy receipts_v3 create failed");
    const int64_t legacy_tables = scalar_raw(
        raw, "SELECT count(*) FROM sqlite_master WHERE type='table';");
    CHECK(legacy_tables > 0, "legacy DB has no tables");
    cyber::sqlite::Api::get().close_v2(raw);
    raw = nullptr;

    {
        AsyncWalWriter adopted(db_path.string(), true);
        auto reader = adopted.open_reader();
        CHECK(schema_user_version(reader.raw()) == latest_schema_version(),
              "legacy DB was not adopted to the latest version");
        int64_t tasks = 0;
        CHECK(reader.query_int64("SELECT count(*) FROM tasks;", tasks) == SQLITE_OK &&
                  tasks == 1,
              "legacy task lost during adoption");
        auto verified = adopted.verify_ledger();
        CHECK(verified.ok, "legacy ledger verify failed: " + verified.error);
        auto drift = schema_drift_check(reader.raw());
        CHECK(drift.ok, "adopted legacy DB drifts: " + drift.detail);
        auto verify = schema_verify(reader.raw());
        CHECK(verify.ok, "adopted legacy DB fails schema_verify: " + verify.error);
    }
    /* Reopen is idempotent: no migration rows are re-applied. */
    {
        AsyncWalWriter reopened(db_path.string(), true);
        auto reader = reopened.open_reader();
        int64_t rows = 0;
        CHECK(reader.query_int64("SELECT count(*) FROM schema_migrations;", rows) ==
                      SQLITE_OK &&
                  rows == static_cast<int64_t>(canonical_schema_migrations().size()),
              "legacy adoption duplicated migration rows");
    }

    std::cout << "[PASS] LEGACY_DB_ADOPTION (v0/no registry/pre-created receipts_v3 -> "
                 "latest, rows and ledger intact, reopen idempotent)\n";
    return true;
}

/* §1.4 irreversible marker: applied with reversible=0, accepted by verify, and
 * a rollback across it is refused BEFORE any down executes, with the
 * documented reason in the typed RED. */
bool test_irreversible_marker_fail_closed(const fs::path& work_dir) {
    using namespace cyber::storage;
    const fs::path db_path = work_dir / "irreversible_marker.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);
    {
        AsyncWalWriter wal(db_path.string(), true);
    }
    sqlite3* raw = nullptr;
    CHECK(open_raw_db(db_path, raw), "raw open failed");

    const int probe_version = latest_schema_version() + 1;
    std::vector<SchemaMigration> migs = canonical_schema_migrations();
    migs.push_back(SchemaMigration{
        probe_version, "irreversible_probe",
        "CREATE TABLE IF NOT EXISTS irr_probe(x INTEGER);", {}, {"irr_probe"},
        "probe table is a write-only audit sink; a down would destroy rows"});
    auto up = schema_migrate(raw, probe_version, migs);
    CHECK(up.ok && up.user_version_after == probe_version,
          "irreversible up failed: " + up.error);
    CHECK(scalar_raw(raw,
                     "SELECT reversible FROM schema_migrations WHERE version=" +
                         std::to_string(probe_version) + ";") == 0,
          "irreversible migration recorded as reversible");
    auto verify = schema_verify(raw, migs);
    CHECK(verify.ok, "irreversible migration rejected by verify: " + verify.error);

    auto down = schema_rollback(raw, 0, migs);
    CHECK(!down.ok &&
              down.error.rfind("RED:irreversible-migration:" +
                                   std::to_string(probe_version) +
                                   ":irreversible_probe:",
                               0) == 0,
          "irreversible rollback not refused with its reason: " + down.error);
    CHECK(down.rolled_back_versions.empty(),
          "rollback executed a down before refusing the irreversible marker");
    CHECK(schema_user_version(raw) == probe_version,
          "refused rollback mutated user_version");
    CHECK(scalar_raw(raw,
                     "SELECT count(*) FROM sqlite_master WHERE type='table' AND "
                     "name='irr_probe';") == 1,
          "refused rollback dropped the irreversible table");
    auto noop = schema_rollback(raw, probe_version, migs);
    CHECK(noop.ok && noop.rolled_back_versions.empty(),
          "no-op rollback at the irreversible version failed: " + noop.error);

    cyber::sqlite::Api::get().close_v2(raw);

    std::cout << "[PASS] IRREVERSIBLE_MARKER (reversible=0 recorded, verify accepts, "
                 "rollback refused before DDL with the documented reason)\n";
    return true;
}

} // namespace

int main() {
    fs::path work = fs::temp_directory_path() / "e03_storage_migrations";
    std::error_code ec;
    fs::create_directories(work, ec);

    bool ok = true;
    ok = test_sqlite_version_pin() && ok;
    ok = test_mobius_delta_inverse_exhaustive() && ok;
    ok = test_mobius_delta_cache_semantics() && ok;
    ok = test_schema_migrations(work) && ok;
    ok = test_plan12_canonical_migrations(work) && ok;
    ok = test_schema_coverage_manifest() && ok;
    ok = test_schema_drift_detection(work) && ok;
    ok = test_schema_backup_restore(work) && ok;
    ok = test_schema_migrate_with_backup(work) && ok;
    ok = test_legacy_db_adoption(work) && ok;
    ok = test_irreversible_marker_fail_closed(work) && ok;

    std::cout << "\n=== test_storage_migrations summary ===\n"
              << "checks_passed=" << g_passed << " failures=" << g_failed
              << " result=" << (ok && g_failed == 0 ? "PASS" : "RED") << "\n";
    return (ok && g_failed == 0) ? 0 : 1;
}
