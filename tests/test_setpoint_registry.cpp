// tests/test_setpoint_registry.cpp - Plan 12 CP2 (audit task 2).
//
// Groups:
//   1. declaration/ownership: one owner per CvrId; a second owner is a typed
//      SETPOINT_DUAL_OWNER and a second band is SETPOINT_BAND_CONFLICT.
//   2. band + deadband + hysteresis computation, including clamp.
//   3. determinism: declaration order does not change the digest and a fixed
//      input sequence produces identical applied values.
//   4. mutation receipts: target changes require a 64-hex receipt.
//   5. cvr_state row SQL: the legacy six-column table takes a real upsert and
//      the promoted ledger columns round-trip after the ALTER TABLE plan.
//   6. reversible migration through the real schema_migrate/schema_rollback
//      machinery over the canonical registry (v1 events index, v2 cvr_state
//      promotion, v3 receipts_v3 persistence).
//
// The AsyncWalWriter leg of persist_cvr_state() is NODATA on a host whose
// SQLite runtime is below the repo pin (3.51.3): the writer constructor
// refuses by design. The SQL builder it calls is exercised directly here.
//
// Build (registration is pending; the Makefile object list is not ours to edit):
//   g++ $CXXFLAGS -Iinclude tests/test_setpoint_registry.cpp
//       src/control/setpoint_registry.cpp src/control/controller_arbiter.cpp
//       -Lbuild -lcyber_harness -Wl,-rpath,$PWD/build
//       -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz
//       -o <scratch>/test_setpoint_registry

#include "cyber/core.hpp"
#include "cyber/setpoint_registry.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/storage.hpp"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

using namespace cyber::control;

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

constexpr const char* kReceiptA =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/* ---- raw SQLite helpers (no AsyncWalWriter: its pinned runtime gate is
 *      independent of the setpoint logic under test) ---------------------- */

struct DbHandle {
    ::sqlite3* db = nullptr;
    DbHandle() = default;
    DbHandle(const DbHandle&) = delete;
    DbHandle& operator=(const DbHandle&) = delete;
    ~DbHandle() {
        if (db != nullptr) {
            cyber::sqlite::Api::get().close_v2(db);
        }
    }
};

bool open_memory(DbHandle& handle) {
    const auto& api = cyber::sqlite::Api::get();
    return api.open_v2(":memory:", &handle.db,
                       SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI,
                       nullptr) == SQLITE_OK &&
           handle.db != nullptr;
}

int sqlite_exec(::sqlite3* db, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    return api.exec(db, sql.c_str(), nullptr, nullptr, nullptr);
}

bool query_row(::sqlite3* db, const std::string& sql, int column_count,
               std::vector<std::string>& out) {
    const auto& api = cyber::sqlite::Api::get();
    ::sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK ||
        stmt == nullptr) {
        return false;
    }
    bool ok = false;
    if (api.step(stmt) == SQLITE_ROW) {
        out.clear();
        for (int i = 0; i < column_count; ++i) {
            const unsigned char* text = api.column_text(stmt, i);
            out.emplace_back(text != nullptr ? reinterpret_cast<const char*>(text)
                                             : "NULL");
        }
        ok = true;
    }
    api.finalize(stmt);
    return ok;
}

int64_t cvr_row_count(::sqlite3* db) {
    const auto& api = cyber::sqlite::Api::get();
    ::sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(db, "SELECT count(*) FROM cvr_state;", -1, &stmt, nullptr) !=
            SQLITE_OK ||
        stmt == nullptr) {
        return -1;
    }
    int64_t count = -1;
    if (api.step(stmt) == SQLITE_ROW) {
        count = api.column_int64(stmt, 0);
    }
    api.finalize(stmt);
    return count;
}

std::string cvr_legacy_digest(::sqlite3* db) {
    const auto& api = cyber::sqlite::Api::get();
    ::sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT cvr_id,task_id,cycle_index,state,residual_f64,updated_ns "
        "FROM cvr_state ORDER BY cvr_id;";
    if (api.prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
        return "NODATA:prepare";
    }
    std::string material;
    int step = api.step(stmt);
    while (step == SQLITE_ROW) {
        for (int col = 0; col < 6; ++col) {
            const unsigned char* text = api.column_text(stmt, col);
            material += text != nullptr ? reinterpret_cast<const char*>(text) : "NULL";
            material.push_back('|');
        }
        material.push_back('\n');
        step = api.step(stmt);
    }
    api.finalize(stmt);
    return cyber::core::sha256_hex(material);
}

bool seed_task(::sqlite3* db) {
    return sqlite_exec(
               db,
               "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, "
               "pillar, target_path, created_ns, updated_ns) VALUES "
               "('task-e12','dedup-e12','P0','SYMBOL','READY','p12','x.cpp',1,1);") ==
           SQLITE_OK;
}

SetpointSpec spec(CvrId id, Band band, uint32_t owner, double target, double deadband,
                  double hysteresis, double min, double max) {
    SetpointSpec s;
    s.id = id;
    s.band = band;
    s.owner = owner;
    s.target = target;
    s.mde = 0.5;
    s.deadband = deadband;
    s.hysteresis = hysteresis;
    s.min = min;
    s.max = max;
    return s;
}

CvrStateRow sample_row() {
    CvrStateRow row;
    row.id = CvrId::kWipCap;
    row.task_id = "task-e12";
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
    return row;
}

// ---------------------------------------------------------------- group 1 --

bool test_declare_single_owner() {
    SetpointRegistry registry;
    const auto ok = registry.declare(
        spec(CvrId::kWipCap, Band::T2_SESSION, 7, 8.0, 0.5, 0.5, 1.0, 16.0));
    CHECK(ok.accepted && ok.code == SetpointCode::kOk, "first declaration accepted");
    CHECK(registry.size() == 1, "one entry");

    const SetpointSpec* stored = registry.get(CvrId::kWipCap);
    CHECK(stored != nullptr && stored->owner == 7, "stored owner");
    CHECK(stored->spec_sha256.size() == 64, "spec digest is 64 hex");
    CHECK(registry.get("wip_cap") == stored, "lookup by name");

    // Same owner and band: idempotent refresh.
    const auto again = registry.declare(
        spec(CvrId::kWipCap, Band::T2_SESSION, 7, 9.0, 0.5, 0.5, 1.0, 16.0));
    CHECK(again.accepted, "same owner re-declares");
    CHECK(registry.get(CvrId::kWipCap)->target == 9.0, "refresh updated target");

    // A second owner is refused, and the original entry survives.
    const auto dual = registry.declare(
        spec(CvrId::kWipCap, Band::T2_SESSION, 8, 4.0, 0.5, 0.5, 1.0, 16.0));
    CHECK(!dual.accepted && dual.code == SetpointCode::kDualOwner, "dual owner refused");
    CHECK(dual.reason.rfind("SETPOINT_DUAL_OWNER:wip_cap:", 0) == 0, "typed reason");
    CHECK(registry.get(CvrId::kWipCap)->owner == 7, "owner unchanged");

    // Same owner, different band: band conflict.
    const auto band = registry.declare(
        spec(CvrId::kWipCap, Band::T3_PROJECT, 7, 4.0, 0.5, 0.5, 1.0, 16.0));
    CHECK(!band.accepted && band.code == SetpointCode::kBandConflict, "band conflict");
    CHECK(band.reason.rfind("SETPOINT_BAND_CONFLICT:", 0) == 0, "typed band reason");
    return true;
}

bool test_invalid_declarations() {
    SetpointRegistry registry;
    CHECK(registry.declare(spec(CvrId::kMaxCvr, Band::T0_TOKEN, 1, 1.0, 0.0, 0.0, 0.0, 2.0)).code ==
              SetpointCode::kUnknownCvr,
          "sentinel id refused");
    CHECK(registry.declare(spec(CvrId::kWipCap, Band::T0_TOKEN, 0, 1.0, 0.0, 0.0, 0.0, 2.0)).code ==
              SetpointCode::kInvalidSpec,
          "owner zero refused");
    CHECK(registry.declare(spec(CvrId::kWipCap, Band::T0_TOKEN, 1, 5.0, 0.0, 0.0, 0.0, 2.0)).code ==
              SetpointCode::kInvalidSpec,
          "target outside band refused");
    CHECK(registry.declare(spec(CvrId::kWipCap, Band::T0_TOKEN, 1, 1.0, -1.0, 0.0, 0.0, 2.0)).code ==
              SetpointCode::kInvalidSpec,
          "negative deadband refused");
    CHECK(registry.size() == 0, "nothing stored");
    return true;
}

// ---------------------------------------------------------------- group 2 --

bool test_band_deadband_hysteresis() {
    SetpointRegistry registry;
    CHECK(registry.declare(
              spec(CvrId::kWipCap, Band::T2_SESSION, 7, 10.0, 2.0, 3.0, 0.0, 100.0))
              .accepted,
          "declared");

    // Initial value is the clamped first sample.
    CHECK(registry.compute(CvrId::kWipCap, 10.0).applied == 10.0, "initial");
    // Inside the deadband: hold.
    auto c = registry.compute(CvrId::kWipCap, 11.5);
    CHECK(c.ok && c.held && c.applied == 10.0, "deadband holds");
    // Past the deadband but below deadband + hysteresis: still hold.
    c = registry.compute(CvrId::kWipCap, 14.0);
    CHECK(c.held && c.applied == 10.0, "hysteresis gap holds");
    // At the release point: move.
    c = registry.compute(CvrId::kWipCap, 15.5);
    CHECK(!c.held && c.applied == 15.5, "release upward");
    // Downward: deadband holds.
    c = registry.compute(CvrId::kWipCap, 14.0);
    CHECK(c.held && c.applied == 15.5, "downward deadband holds");
    // Downward release.
    c = registry.compute(CvrId::kWipCap, 9.0);
    CHECK(!c.held && c.applied == 9.0, "release downward");

    // Clamp to the declared band.
    c = registry.compute(CvrId::kWipCap, 250.0);
    CHECK(c.clamped && c.clamped_desired == 100.0, "clamped high");
    c = registry.compute(CvrId::kWipCap, -5.0);
    CHECK(c.clamped && c.clamped_desired == 0.0, "clamped low");

    // A dithering input never flaps the held value.
    const double before = *registry.applied(CvrId::kWipCap);
    for (int i = 0; i < 100; ++i) {
        (void)registry.compute(CvrId::kWipCap, before + ((i % 2) ? 1.0 : -1.0));
    }
    CHECK(*registry.applied(CvrId::kWipCap) == before, "dither does not flap");
    return true;
}

// ---------------------------------------------------------------- group 3 --

bool test_determinism() {
    SetpointRegistry a;
    SetpointRegistry b;
    const std::vector<SetpointSpec> specs = {
        spec(CvrId::kWipCap, Band::T2_SESSION, 7, 8.0, 0.5, 0.5, 1.0, 16.0),
        spec(CvrId::kPlasmaQ, Band::T2_SESSION, 3, 0.5, 0.05, 0.1, 0.0, 1.0),
        spec(CvrId::kRssMib, Band::T0_TOKEN, 1, 180.0, 5.0, 10.0, 0.0, 250.0),
    };
    for (const auto& s : specs) {
        CHECK(a.declare(s).accepted, "a declares");
    }
    for (auto it = specs.rbegin(); it != specs.rend(); ++it) {
        CHECK(b.declare(*it).accepted, "b declares in reverse");
    }
    CHECK(a.digest() == b.digest(), "declaration order does not change the digest");
    CHECK(a.ids() == b.ids(), "ids are sorted");
    const std::string declared_digest = a.digest();

    const std::vector<double> sequence = {10.0, 12.0, 9.0, 30.0, 4.0, 16.0};
    for (const double value : sequence) {
        const auto ca = a.compute(CvrId::kWipCap, value);
        const auto cb = b.compute(CvrId::kWipCap, value);
        CHECK(ca.applied == cb.applied && ca.held == cb.held, "same sequence, same result");
    }
    CHECK(a.digest() == b.digest(), "digest after computation is identical");

    SetpointRegistry c;
    for (const auto& s : specs) {
        (void)c.declare(s);
    }
    CHECK(c.digest() == declared_digest, "fresh registry reproduces the declaration digest");
    return true;
}

// ---------------------------------------------------------------- group 4 --

bool test_mutation_receipt() {
    SetpointRegistry registry;
    CHECK(registry.declare(
              spec(CvrId::kWipCap, Band::T2_SESSION, 7, 8.0, 0.5, 0.5, 1.0, 16.0))
              .accepted,
          "declared");
    std::string err;
    CHECK(!registry.update(CvrId::kWipCap, 12.0, "", &err), "empty receipt refused");
    CHECK(err.rfind("SETPOINT_MUTATION_UNSIGNED:", 0) == 0, "typed refusal");
    CHECK(!registry.update(CvrId::kWipCap, 12.0, "deadbeef", &err), "short receipt refused");
    CHECK(!registry.update(CvrId::kWipCap, 12.0, std::string(64, 'A'), &err),
          "uppercase receipt refused");
    CHECK(registry.update(CvrId::kWipCap, 12.0, kReceiptA, &err), "64-hex receipt accepted");
    CHECK(registry.get(CvrId::kWipCap)->target == 12.0, "target updated");
    CHECK(registry.update(CvrId::kWipCap, 99.0, kReceiptA, &err), "clamped update accepted");
    CHECK(registry.get(CvrId::kWipCap)->target == 16.0, "target clamped to max");
    return true;
}

// ---------------------------------------------------------------- group 5 --

bool test_cvr_state_legacy_write() {
    DbHandle db;
    CHECK(open_memory(db), "in-memory db opens");
    CHECK(sqlite_exec(db.db, cyber::storage::AsyncWalWriter::canonical_schema_sql()) ==
              SQLITE_OK,
          "canonical schema applies");
    CHECK(seed_task(db.db), "task row seeded");

    const CvrStateSchema schema = inspect_cvr_state_schema(db.db);
    CHECK(schema.version == 1, "legacy schema detected");
    CHECK(schema.missing_promoted.size() == cvr_state_promoted_columns().size(),
          "all promoted columns are missing");
    CHECK(schema.status.rfind("NODATA:cvr-state-columns-missing:", 0) == 0,
          "honest NODATA status");

    std::string err;
    const auto built = build_cvr_state_upsert_sql(schema, sample_row(), &err);
    CHECK(built.has_value(), "legacy SQL builds: " + err);
    CHECK(built->columns.size() == 6, "six legacy columns");
    CHECK(sqlite_exec(db.db, built->sql) == SQLITE_OK, "legacy upsert executes");

    std::vector<std::string> row;
    CHECK(query_row(db.db,
                    "SELECT cvr_id,task_id,cycle_index,state,residual_f64,updated_ns "
                    "FROM cvr_state;",
                    6, row),
          "row reads back");
    CHECK(row[0] == "wip_cap" && row[1] == "task-e12", "identity round-trips");
    CHECK(row[2] == "2" && row[3] == "CONVERGING", "band and state round-trip");
    CHECK(row[4] == "1.5" && row[5] == "123456789", "residual and timestamp round-trip");

    // Upsert on the same primary key replaces, never duplicates.
    CvrStateRow second = sample_row();
    second.state = CvrLedgerState::kConverged;
    second.residual_f64 = 0.0;
    const auto rebuilt = build_cvr_state_upsert_sql(schema, second, &err);
    CHECK(rebuilt.has_value(), "second SQL builds");
    CHECK(sqlite_exec(db.db, rebuilt->sql) == SQLITE_OK, "second upsert executes");
    CHECK(cvr_row_count(db.db) == 1, "one row after upsert");
    CHECK(query_row(db.db, "SELECT state FROM cvr_state;", 1, row) &&
              row[0] == "CONVERGED",
          "upsert replaced the state");
    return true;
}

bool test_cvr_state_promoted_write() {
    DbHandle db;
    CHECK(open_memory(db), "in-memory db opens");
    CHECK(sqlite_exec(db.db, cyber::storage::AsyncWalWriter::canonical_schema_sql()) ==
              SQLITE_OK,
          "canonical schema applies");
    CHECK(seed_task(db.db), "task row seeded");
    CHECK(sqlite_exec(db.db, cvr_state_migration_up_sql()) == SQLITE_OK,
          "promotion DDL applies");

    const CvrStateSchema schema = inspect_cvr_state_schema(db.db);
    CHECK(schema.version == 2 && schema.missing_promoted.empty(), "promoted schema");

    std::string err;
    const auto built = build_cvr_state_upsert_sql(schema, sample_row(), &err);
    CHECK(built.has_value(), "promoted SQL builds: " + err);
    CHECK(built->columns.size() == 6 + cvr_state_promoted_columns().size(),
          "legacy + promoted columns");
    CHECK(sqlite_exec(db.db, built->sql) == SQLITE_OK, "promoted upsert executes");

    std::vector<std::string> row;
    CHECK(query_row(db.db,
                    "SELECT owner,setpoint_f64,mde_f64,deadband_f64,hysteresis_f64,"
                    "estimate_f64,cov_f64,regime,spec_sha256 FROM cvr_state;",
                    9, row),
          "promoted row reads back");
    CHECK(row[0] == "7" && row[1] == "9.5" && row[2] == "0.5", "owner/setpoint/mde");
    CHECK(row[3] == "0.25" && row[4] == "0.5" && row[5] == "8.0", "deadband/hyst/estimate");
    CHECK(row[6] == "0.125" && row[7] == "3", "cov/regime");
    CHECK(row[8] == std::string(64, 'b'), "spec digest");
    return true;
}

// ---------------------------------------------------------------- group 6 --

bool test_migration_reversible() {
    DbHandle db;
    CHECK(open_memory(db), "in-memory db opens");
    CHECK(sqlite_exec(db.db, cyber::storage::AsyncWalWriter::canonical_schema_sql()) ==
              SQLITE_OK,
          "canonical schema applies");
    CHECK(seed_task(db.db), "task row seeded");
    CHECK(sqlite_exec(db.db,
                      "INSERT INTO cvr_state (cvr_id, task_id, cycle_index, state, "
                      "residual_f64, updated_ns) VALUES ('wip_cap','task-e12',2,"
                      "'CONVERGING',1.5,42);") == SQLITE_OK,
          "legacy row seeds");

    CHECK(inspect_cvr_state_schema(db.db).version == 1, "legacy schema detected");
    const int64_t rows_before = cvr_row_count(db.db);
    const std::string digest_before = cvr_legacy_digest(db.db);
    CHECK(rows_before == 1, "one row before");

    const std::vector<cyber::storage::SchemaMigration>& registry =
        cyber::storage::canonical_schema_migrations();
    CHECK(cyber::storage::latest_schema_version() >= 3,
          "canonical registry carries v2 cvr_state and v3 receipts_v3");
    std::vector<int> expected_up;
    for (const auto& migration : registry) {
        if (migration.name == "cvr_state_setpoint_ledger") {
            CHECK(migration.version >= 2 && migration.up_sql == cvr_state_migration_up_sql() &&
                      migration.down_sql == cvr_state_migration_down_sql(),
                  "canonical cvr_state migration matches the setpoint SQL helpers");
        }
        expected_up.push_back(migration.version);
    }

    const auto up = cyber::storage::schema_migrate(db.db, -1, registry);
    CHECK(up.ok, "migration up: " + up.error);
    CHECK(up.user_version_after == cyber::storage::latest_schema_version(),
          "user_version reaches the canonical latest after up");
    CHECK(up.applied_versions == expected_up, "every canonical migration applied in order");
    CHECK(inspect_cvr_state_schema(db.db).version == 2, "promoted schema after up");
    CHECK(cyber::storage::schema_user_version(db.db) ==
              cyber::storage::latest_schema_version(),
          "durable user_version matches the canonical latest");
    {
        std::vector<std::string> table_row;
        CHECK(query_row(db.db,
                        "SELECT count(*) FROM sqlite_master WHERE type='table' "
                        "AND name='receipts_v3';",
                        1, table_row) &&
                  table_row[0] == "1",
              "receipts_v3 table exists after up");
    }
    CHECK(cvr_row_count(db.db) == rows_before, "row count preserved by up");
    CHECK(cvr_legacy_digest(db.db) == digest_before, "legacy columns preserved by up");
    CHECK(cyber::storage::schema_verify(db.db, registry).ok, "schema verifies after up");

    const auto down = cyber::storage::schema_rollback(db.db, 0, registry);
    CHECK(down.ok, "migration down: " + down.error);
    CHECK(down.user_version_after == 0, "user_version returns to baseline after down");
    CHECK(inspect_cvr_state_schema(db.db).version == 1, "legacy schema after down");
    {
        std::vector<std::string> table_row;
        CHECK(query_row(db.db,
                        "SELECT count(*) FROM sqlite_master WHERE type='table' "
                        "AND name='receipts_v3';",
                        1, table_row) &&
                  table_row[0] == "0",
              "receipts_v3 table dropped after down");
    }
    CHECK(cvr_row_count(db.db) == rows_before, "row count preserved by down");
    CHECK(cvr_legacy_digest(db.db) == digest_before, "digest identical after down");
    CHECK(cyber::storage::schema_verify(db.db, registry).ok, "schema verifies after down");
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"declare_single_owner", test_declare_single_owner},
        {"invalid_declarations", test_invalid_declarations},
        {"band_deadband_hysteresis", test_band_deadband_hysteresis},
        {"determinism", test_determinism},
        {"mutation_receipt", test_mutation_receipt},
        {"cvr_state_legacy_write", test_cvr_state_legacy_write},
        {"cvr_state_promoted_write", test_cvr_state_promoted_write},
        {"migration_reversible", test_migration_reversible},
    };
    for (const Case& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) {
            ++g_passed;
        }
    }
    std::cout << "tests_passed=" << g_passed << " tests_failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
