// tests/test_plan12_control_loop.cpp - Plan 12 wired production control path.
//
// Exercises the production path exposed by CyberneticGovernor::control_loop()
// and src/control/governor.cpp:
//   1. SetpointRegistry: one owner per CvrId, clamp/deadband/hysteresis, and
//      cvr_state ledger writes through the production row builder + the exact
//      SQL builder persist_cvr_state() uses against real SQLite (legacy and
//      promoted schemas; typed NODATA when the AsyncWalWriter is unbound).
//      The AsyncWalWriter constructor refuses on a host below the SQLite
//      3.51.3 pin by design, so its SQL seam is exercised directly here.
//   2. ControllerArbiter: deterministic proposal permutation, control receipt
//      block on every actuator write, fail-closed on missing/tampered receipt.
//   3. Lyapunov witness + per-invariant e-process: disjoint alpha budget,
//      null false-alarm <= alpha (observing every step), typed NODATA for
//      I5-I8, and a breach/alarm latching the Lyapunov fallback.
//   4. Band-1 production evaluate_band1 reads the wired WIP setpoint.
//
// Build (registration pending; owned files cannot edit Makefile/CMakeLists):
//   g++ $CXXFLAGS -Iinclude -c tests/test_plan12_control_loop.cpp -o <build>/test_plan12_control_loop.o
//   g++ ... test_plan12_control_loop.o governor.o setpoint_registry.o ...
//       -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz

#include "cyber/control.hpp"
#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/setpoint_registry.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/storage.hpp"
#include "scratch_root.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <numeric>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

/* The production daemon control-loop helper lives in cyberd.cpp (owned by the
 * daemon surface). Include the TU with main renamed so the test exercises the
 * exact helper the shipped binary calls, not a copy. */
#define main cyberd_entry_point_for_plan12_test
#include "../src/surfaces/cyberd.cpp"
#undef main

using namespace cyber::control;

namespace {

int g_passed = 0;
int g_failed = 0;

/* ASan's shadow mapping puts the daemon process RSS far above the production
 * default ViabilityEnvelope (250 MiB ceiling / 200 MiB trim), so a spawned
 * battered `cyberd --once` truthfully observes an out-of-K plant trajectory
 * and latches the Lyapunov fallback (measured v_before=254.96 from RSS ~998
 * MiB).  That is the sanitizer instrumenting the process, not a control-loop
 * regression; native keeps the strict CONTROL_OK expectations, while under
 * ASan the two subprocess cases assert the typed fail-closed trajectory. */
#if defined(__SANITIZE_ADDRESS__)
constexpr bool kPlan12AddressSanitizer = true;
#else
constexpr bool kPlan12AddressSanitizer = false;
#endif

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_failed;                                                               \
            return false;                                                             \
        }                                                                             \
    } while (0)

constexpr const char* kReleaseReceipt =
    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

SetpointSpec make_spec(CvrId id, Band band, uint32_t owner, double target,
                       double deadband, double hysteresis, double min, double max) {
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

bool seed_task(::sqlite3* db) {
    return sqlite_exec(
               db,
               "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, "
               "pillar, target_path, created_ns, updated_ns) VALUES "
               "('task-r62','dedup-r62','P0','SYMBOL','READY','p12','x.cpp',1,1);") ==
           SQLITE_OK;
}

ViabilityState safe_state() {
    ViabilityState s;
    s.rss_mib = 100.0;
    s.vram_mib = 1000.0;
    s.queue_depth = 5.0;
    s.error_rate = 0.0;
    s.wip = 2.0;
    s.temp_c = 40.0;
    return s;
}

ControllerProposal prop(CvrId actuator, ProposalKind kind, double value,
                        int32_t priority, uint32_t controller) {
    ControllerProposal p;
    p.actuator = actuator;
    p.kind = kind;
    p.value = value;
    p.priority_q16 = priority;
    p.controller_id = controller;
    return p;
}

bool same_action(const FinalAction& a, const FinalAction& b) {
    return a.valid == b.valid && a.actuator == b.actuator && a.value == b.value &&
           a.winning_kind == b.winning_kind &&
           a.winning_controller == b.winning_controller &&
           a.contributing_controllers == b.contributing_controllers &&
           a.code == b.code && a.reason == b.reason &&
           a.proposals_sha256 == b.proposals_sha256 &&
           a.control_receipt_json == b.control_receipt_json &&
           a.control_receipt_sha256 == b.control_receipt_sha256;
}

uint64_t splitmix64(uint64_t& state) {
    state += 0x9E3779B97F4A7C15ULL;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double next_unit(uint64_t& state) {
    return static_cast<double>(splitmix64(state) >> 11) *
           (1.0 / 9007199254740992.0);
}

// ---------------------------------------------------------------- group 1 --

bool test_production_setpoint_cvr_state_path() {
    DbHandle db;
    CHECK(open_memory(db), "in-memory db opens");
    CHECK(sqlite_exec(db.db, cyber::storage::AsyncWalWriter::canonical_schema_sql()) ==
              SQLITE_OK,
          "canonical schema applies");
    CHECK(seed_task(db.db), "task row seeded");

    CyberneticGovernor governor;
    AdaptiveControlLoop& loop = governor.control_loop();
    CHECK(loop.declare_setpoint(
                     make_spec(CvrId::kWipCap, Band::T2_SESSION, 7, 10.0,
                               2.0, 3.0, 0.0, 100.0))
              .accepted,
          "setpoint declared through production loop");

    ControlSetpointRequest req;
    req.id = CvrId::kWipCap;
    req.task_id = "task-r62";
    req.ledger_state = CvrLedgerState::kConverging;
    req.estimate_f64 = 9.0;
    req.cov_f64 = 0.25;
    req.regime = 2;
    req.updated_ns = 100;
    req.desired = 10.0;

    const CvrStateSchema legacy_schema = inspect_cvr_state_schema(db.db);
    CHECK(legacy_schema.version == 1 &&
              legacy_schema.status.rfind("NODATA:cvr-state-columns-missing:", 0) == 0,
          "legacy schema detected with typed NODATA");

    ControlSetpointResult first = loop.write_setpoint(req);
    CHECK(first.computation.ok && first.computation.applied == 10.0,
          "initial setpoint applied");
    CHECK(first.row_built, "production result exposes the cvr_state row");
    CHECK(first.nodata == "NODATA:cvr-state-writer-absent",
          "unbound WAL writer is typed NODATA, not a silent drop");
    CHECK(!first.persist.wrote_legacy_row && !first.persist.wrote_full_ledger,
          "nothing claimed written without a writer");

    std::string err;
    const auto legacy_sql =
        build_cvr_state_upsert_sql(legacy_schema, first.row, &err);
    CHECK(legacy_sql.has_value(), "legacy SQL builds: " + err);
    CHECK(legacy_sql->columns.size() == 6, "legacy columns only");
    CHECK(sqlite_exec(db.db, legacy_sql->sql) == SQLITE_OK,
          "production row writes to legacy cvr_state");
    std::vector<std::string> cols;
    CHECK(query_row(db.db,
                    "SELECT cvr_id,task_id,cycle_index,state,residual_f64,updated_ns "
                    "FROM cvr_state;",
                    6, cols),
          "legacy row observed");
    CHECK(cols[0] == "wip_cap" && cols[1] == "task-r62" && cols[2] == "2" &&
              cols[3] == "CONVERGING" && cols[4] == "0.0" && cols[5] == "100",
          "legacy row values match the production computation");

    CHECK(sqlite_exec(db.db, cvr_state_migration_up_sql()) == SQLITE_OK,
          "promoted cvr_state columns applied");
    const CvrStateSchema promoted_schema = inspect_cvr_state_schema(db.db);
    CHECK(promoted_schema.version == 2 && promoted_schema.missing_promoted.empty(),
          "promoted schema detected");

    const auto persist_row = [&](const ControlSetpointResult& result, uint64_t ts) -> bool {
        CHECK(result.row_built && result.row.updated_ns == ts,
              "result carries the current row");
        std::string build_err;
        const auto built =
            build_cvr_state_upsert_sql(promoted_schema, result.row, &build_err);
        CHECK(built.has_value(), "promoted SQL builds: " + build_err);
        CHECK(built->columns.size() == 6 + cvr_state_promoted_columns().size(),
              "legacy + promoted columns written");
        CHECK(sqlite_exec(db.db, built->sql) == SQLITE_OK,
              "production row executes on cvr_state");
        return true;
    };

    CHECK(persist_row(first, 100), "first row persisted");
    CHECK(query_row(db.db,
                    "SELECT owner,band,setpoint_f64,residual_f64,mde_f64,"
                    "deadband_f64,hysteresis_f64,estimate_f64,cov_f64,regime,"
                    "spec_sha256,updated_ns FROM cvr_state;",
                    12, cols),
          "promoted row observed");
    CHECK(cols[0] == "7" && cols[1] == "2", "owner and band persisted");
    CHECK(cols[2] == "10.0" && cols[3] == "0.0" && cols[4] == "0.5",
          "setpoint/residual/mde persisted");
    CHECK(cols[5] == "2.0" && cols[6] == "3.0", "deadband/hysteresis persisted");
    CHECK(cols[7] == "9.0" && cols[8] == "0.25" && cols[9] == "2",
          "belief columns persisted");
    CHECK(cols[10].size() == 64 && cols[11] == "100", "spec digest and ts persisted");

    // 14.0 is past deadband but inside deadband+hysteresis: hold at 10.0.
    req.desired = 14.0;
    req.updated_ns = 200;
    ControlSetpointResult held = loop.write_setpoint(req);
    CHECK(held.computation.ok && held.computation.held &&
              held.computation.applied == 10.0,
          "hysteresis holds the applied value");
    CHECK(persist_row(held, 200), "held row persisted");
    CHECK(query_row(db.db,
                    "SELECT setpoint_f64,residual_f64,updated_ns FROM cvr_state;",
                    3, cols),
          "held row observed");
    CHECK(cols[0] == "10.0" && cols[1] == "4.0" && cols[2] == "200",
          "held setpoint and residual persisted");

    // 15.5 releases upward.
    req.desired = 15.5;
    req.updated_ns = 300;
    req.ledger_state = CvrLedgerState::kConverged;
    ControlSetpointResult moved = loop.write_setpoint(req);
    CHECK(moved.computation.ok && !moved.computation.held &&
              moved.computation.applied == 15.5,
          "hysteresis release applies 15.5");
    CHECK(persist_row(moved, 300), "moved row persisted");
    CHECK(query_row(db.db,
                    "SELECT setpoint_f64,residual_f64,state,updated_ns FROM cvr_state;",
                    4, cols),
          "moved row observed");
    CHECK(cols[0] == "15.5" && cols[1] == "0.0" && cols[2] == "CONVERGED" &&
              cols[3] == "300",
          "moved setpoint observed in cvr_state");

    const cyber::storage::SqliteVersionCheck version =
        cyber::storage::check_sqlite_version();
    if (!version.ok) {
        CHECK(version.error.rfind("NODATA:sqlite-too-old:", 0) == 0,
              "unpinned host reports typed NODATA for AsyncWalWriter");
    }
    return true;
}

bool test_setpoint_dual_owner_and_nodata() {
    CyberneticGovernor governor;
    AdaptiveControlLoop& loop = governor.control_loop();
    CHECK(loop.declare_setpoint(
                     make_spec(CvrId::kWipCap, Band::T2_SESSION, 7, 10.0,
                               2.0, 3.0, 0.0, 100.0))
              .accepted,
          "first owner accepted");

    const SetpointDeclaration dual = loop.declare_setpoint(
        make_spec(CvrId::kWipCap, Band::T2_SESSION, 8, 4.0, 0.5, 0.5, 0.0, 16.0));
    CHECK(!dual.accepted && dual.code == SetpointCode::kDualOwner,
          "second owner rejected");
    CHECK(dual.reason.rfind("SETPOINT_DUAL_OWNER:wip_cap:", 0) == 0,
          "dual-owner rejection is typed");

    const SetpointDeclaration band = loop.declare_setpoint(
        make_spec(CvrId::kWipCap, Band::T3_PROJECT, 7, 4.0, 0.5, 0.5, 0.0, 16.0));
    CHECK(!band.accepted && band.code == SetpointCode::kBandConflict,
          "same owner in another band rejected");
    CHECK(loop.setpoints().get(CvrId::kWipCap)->owner == 7 &&
              loop.setpoints().get(CvrId::kWipCap)->band == Band::T2_SESSION,
          "original declaration survives both rejections");

    ControlSetpointRequest req;
    req.id = CvrId::kWipCap;
    req.task_id = "task-r62";
    req.desired = 10.0;
    req.updated_ns = 10;
    const ControlSetpointResult unbound = loop.write_setpoint(req);
    CHECK(unbound.computation.ok && unbound.computation.applied == 10.0,
          "unbound setpoint still computes");
    CHECK(unbound.nodata == "NODATA:cvr-state-writer-absent",
          "unbound writer is typed NODATA");

    req.id = CvrId::kPlasmaQ;
    const ControlSetpointResult undeclared = loop.write_setpoint(req);
    CHECK(!undeclared.computation.ok &&
              undeclared.computation.code == SetpointCode::kNotDeclared &&
              undeclared.nodata.rfind("NODATA:setpoint-not-declared:", 0) == 0,
          "undeclared setpoint is typed NODATA");
    CHECK(!undeclared.row_built, "no row is built for an undeclared setpoint");
    return true;
}

// ---------------------------------------------------------------- group 2 --

bool test_production_band1_setpoint_path() {
    CyberneticGovernor governor;
    AdaptiveControlLoop& loop = governor.control_loop();
    CHECK(loop.declare_setpoint(
                     make_spec(CvrId::kWipCap, Band::T2_SESSION, 7, 8.0,
                               1.5, 1.0, 1.0, 16.0))
              .accepted,
          "WIP setpoint declared");

    FastReflexSample sample{};
    sample.rss_mib = 100.0;
    sample.vram_mib = 100.0;
    sample.temp_c = 40.0;
    QueueingSample q;
    q.measured = true;
    q.lambda_seal_per_hour = 8.0;
    q.mean_sojourn_hours = 1.0;
    q.wip = 8.0;

    const FastReflexDecision first = governor.evaluate_band1(sample, q);
    CHECK(first.queueing_measured && first.wip_cap == 8, "band1 cap 8 applied");

    q.lambda_seal_per_hour = 7.0;
    q.wip = 7.0;
    const FastReflexDecision held = governor.evaluate_band1(sample, q);
    CHECK(held.wip_cap == 8, "evaluate_band1 honors registry deadband/hysteresis");

    q.lambda_seal_per_hour = 5.0;
    q.wip = 5.0;
    const FastReflexDecision moved = governor.evaluate_band1(sample, q);
    CHECK(moved.wip_cap == 5, "evaluate_band1 applies released setpoint");
    return true;
}

// ---------------------------------------------------------------- group 3 --

bool test_arbiter_determinism_and_receipt_gating() {
    CyberneticGovernor governor;
    AdaptiveControlLoop& loop = governor.control_loop();
    const CvrId actuator = CvrId::kWipCap;
    const std::vector<ControllerProposal> base = {
        prop(actuator, ProposalKind::kSetpoint, 12.0, 10, 1),
        prop(actuator, ProposalKind::kCap, 9.0, 5, 2),
        prop(actuator, ProposalKind::kCap, 11.0, 7, 3),
        prop(actuator, ProposalKind::kSetpoint, 6.0, 20, 4),
    };
    std::vector<size_t> order(base.size());
    std::iota(order.begin(), order.end(), 0);

    ControlArbiterResult reference;
    size_t permutations = 0;
    do {
        std::vector<ControllerProposal> permuted;
        permuted.reserve(order.size());
        for (const size_t index : order) {
            permuted.push_back(base[index]);
        }
        const ControlArbiterResult result = loop.resolve_and_actuate(permuted);
        CHECK(result.action.valid && result.write.allowed,
              "valid proposals resolve and write");
        if (permutations == 0) {
            reference = result;
        } else {
            CHECK(same_action(result.action, reference.action),
                  "proposal permutation changed the final action/receipt");
        }
        ++permutations;
    } while (std::next_permutation(order.begin(), order.end()));
    CHECK(permutations == 24, "all 4! permutations checked");
    CHECK(reference.action.value == 6.0 &&
              reference.action.winning_controller == 4,
          "setpoint clamped by cap");

    const std::string& receipt_json = reference.action.control_receipt_json;
    CHECK(!receipt_json.empty(), "control receipt block emitted");
    CHECK(cyber::core::sha256_hex(receipt_json) ==
              reference.action.control_receipt_sha256,
          "receipt SHA covers the canonical block bytes");
    const cyber::json::ParseResult parsed = cyber::json::parse(receipt_json);
    CHECK(parsed.ok, "receipt block is valid JSON");
    std::string producer;
    std::string judge;
    CHECK(cyber::json::read_string(parsed.value, "producer_plane", &producer) &&
              cyber::json::read_string(parsed.value, "judge_plane", &judge),
          "producer/judge planes present");
    CHECK(!producer.empty() && !judge.empty() && producer != judge,
          "producer is not judge");
    std::string err;
    CHECK(ControllerArbiter::verify_control_receipt(reference.action, &err),
          "canonical receipt re-verifies: " + err);

    CHECK(loop.actuator_bus().write_count() == permutations,
          "one recorded write per valid arbitration");
    for (const ActuatorWrite& write : loop.actuator_bus().writes()) {
        CHECK(write.control_receipt_sha256 ==
                  reference.action.control_receipt_sha256,
              "every actuator write carries the control receipt");
        CHECK(write.actuator == actuator && write.value == 6.0,
              "recorded write matches certified action");
    }

    const size_t before = loop.actuator_bus().write_count();
    ActuatorWrite orphan;
    orphan.actuator = actuator;
    orphan.value = reference.action.value;
    WriteVerdict verdict = loop.actuate(reference.action, orphan);
    CHECK(!verdict.allowed && verdict.code == "ARBITER_RECEIPT_MISSING",
          "missing receipt refused");
    CHECK(loop.actuator_bus().write_count() == before,
          "refused write not recorded");

    orphan.control_receipt_sha256 = std::string(64, 'a');
    verdict = loop.actuate(reference.action, orphan);
    CHECK(!verdict.allowed && verdict.code == "ARBITER_RECEIPT_MISMATCH",
          "forged receipt refused");
    orphan.control_receipt_sha256 = reference.action.control_receipt_sha256;
    orphan.value = 7.0;
    verdict = loop.actuate(reference.action, orphan);
    CHECK(!verdict.allowed && verdict.code == "ARBITER_VALUE_MISMATCH",
          "value tamper refused");
    CHECK(loop.actuator_bus().write_count() == before,
          "no tampered write recorded");

    const std::vector<ControllerProposal> veto = {
        prop(actuator, ProposalKind::kVeto, 0.0, 1, 5)};
    const ControlArbiterResult rejected = loop.resolve_and_actuate(veto);
    CHECK(!rejected.action.valid && rejected.action.code == "ARBITER_VETO",
          "veto rejects");
    CHECK(!rejected.write.allowed &&
              rejected.nodata == "NODATA:arbiter:ARBITER_VETO",
          "veto produces typed no-write reason");
    CHECK(loop.actuator_bus().write_count() == before, "veto recorded no write");
    return true;
}

// ---------------------------------------------------------------- group 4 --

bool test_lyapunov_eprocess_fallback_latch() {
    CyberneticGovernor governor;
    AdaptiveControlLoop& loop = governor.control_loop();

    double alpha_sum = 0.0;
    for (size_t i = 0; i < kInvariantCount; ++i) {
        const InvariantId id = static_cast<InvariantId>(i);
        CHECK(std::abs(loop.monitor().alpha(id) - 0.05 / 8.0) < 1e-15,
              "disjoint alpha per invariant");
        alpha_sum += loop.monitor().alpha(id);
    }
    CHECK(std::abs(alpha_sum - 0.05) < 1e-12, "alpha budgets sum to total");

    const ViabilityState safe = safe_state();
    const ControlCertifyResult ok = loop.certify_and_monitor(safe, safe, 0.1, 0.0);
    CHECK(ok.lyap.witness.certified && !ok.fallback_latched,
          "safe step certifies without latch");
    CHECK(ok.nodata_invariants.find("i5_project_quota") != std::string::npos &&
              ok.nodata_invariants.find("i8_judge") != std::string::npos,
          "I5-I8 reported as typed NODATA");
    CHECK(std::isnan(ok.lyap.witness
                         .invariants[static_cast<size_t>(InvariantId::kI7Budget)]
                         .contribution),
          "unmeasured invariant is NaN, never zero");
    CHECK(loop.monitor().nodata_count(InvariantId::kI5ProjectQuota) == 1 &&
              loop.monitor().observations(InvariantId::kI5ProjectQuota) == 0,
          "NODATA counted but never observed as health");
    CHECK(ok.status.rfind("LYAPUNOV_OK:", 0) == 0, "typed OK status");

    // E-process breach latch: rss 400 -> 260 is a certified ISS decrease (the
    // risk falls enough) but 260 MiB is still above the 250 MiB hard ceiling,
    // so I1 observes a HARD breach every tick; the e-process alarms and latches
    // the Lyapunov fallback even though each individual step is certified.
    ViabilityState current = safe;
    current.rss_mib = 400.0;
    ViabilityState proposed = safe;
    proposed.rss_mib = 260.0;
    ControlCertifyResult alarm_result;
    int ticks = 0;
    while (!loop.monitor().latched(InvariantId::kI1Memory) && ticks < 64) {
        alarm_result = loop.certify_and_monitor(current, proposed, 0.1, 0.0);
        CHECK(alarm_result.lyap.witness.certified,
              "each individual step is ISS-certified");
        ++ticks;
    }
    CHECK(ticks < 64, "e-process alarm fires promptly");
    CHECK(loop.monitor().latched(InvariantId::kI1Memory), "I1 alarm latched");
    CHECK(alarm_result.monitor_alarm[static_cast<size_t>(InvariantId::kI1Memory)],
          "production result reports the alarm");
    CHECK(alarm_result.fallback_latched && loop.lyapunov().fallback_latched(),
          "e-process breach latches the Lyapunov fallback");
    CHECK(alarm_result.status.rfind("LYAPUNOV_BREACH:", 0) == 0,
          "latched status is typed LYAPUNOV_BREACH");
    CHECK(alarm_result.fallback_reason.rfind("LYAPUNOV_BREACH:i1_memory:", 0) == 0,
          "fallback reason names the invariant");
    CHECK(!loop.monitor().alarm(InvariantId::kI4Thermal),
          "disjoint invariant process not alarmed");

    const ControlCertifyResult after = loop.certify_and_monitor(safe, safe, 0.1, 0.0);
    CHECK(after.fallback_latched && loop.lyapunov().fallback_latched(),
          "fallback latch survives a safe step");
    CHECK(!loop.lyapunov().release_fallback("short"), "short release receipt refused");
    CHECK(loop.lyapunov().release_fallback(kReleaseReceipt),
          "64-hex release receipt clears the latch");
    CHECK(!loop.lyapunov().fallback_latched(), "latch cleared");

    // Direct witness breach: leaving K fails ISS and latches immediately.
    CyberneticGovernor breach_gov;
    ViabilityState outside = safe;
    outside.rss_mib = 260.0;
    const ControlCertifyResult breach =
        breach_gov.control_loop().certify_and_monitor(safe, outside, 0.1, 0.0);
    CHECK(!breach.lyap.witness.certified && !breach.lyap.witness.iss_decrease,
          "outside-K step fails ISS decrease");
    CHECK(breach.fallback_latched &&
              breach_gov.control_loop().lyapunov().fallback_latched(),
          "witness breach latches fallback");
    CHECK(breach.status.rfind("LYAPUNOV_BREACH:", 0) == 0,
          "witness breach is typed");
    return true;
}

// ---------------------------------------------------------------- group 4b --

bool test_thermal_reference_control_loop() {
    CyberneticGovernor governor;
    AdaptiveControlLoop& loop = governor.control_loop();
    const ViabilityState safe = safe_state();
    ViabilityState warm = safe;
    warm.temp_c = 77.0;

    // Default 76 C ceiling: a 77 C reading leaves K and latches the fallback.
    const ControlCertifyResult default_out =
        loop.certify_and_monitor(safe, warm, 0.1, 0.0);
    CHECK(!default_out.lyap.witness.certified,
          "default 76 C ceiling: 77 C is not certified");
    CHECK(default_out.fallback_latched && loop.lyapunov().fallback_latched(),
          "default 76 C ceiling: 77 C latches fallback");
    CHECK(loop.lyapunov().release_fallback(kReleaseReceipt),
          "64-hex receipt clears the latch");

    // Adapt the reference to the measured hardware limits: 90 C / 80 C.
    CHECK(loop.lyapunov().set_thermal_reference(90.0, 80.0),
          "90 C ceiling / 80 C safe accepted by control loop");
    const ControlCertifyResult warm_out =
        loop.certify_and_monitor(safe, warm, 0.1, 0.0);
    CHECK(warm_out.lyap.witness.certified,
          "updated reference: 77 C is certified");
    CHECK(!warm_out.fallback_latched && !loop.lyapunov().fallback_latched(),
          "updated reference: 77 C does not latch the fallback");
    CHECK(!loop.monitor().latched(InvariantId::kI4Thermal),
          "updated reference: 77 C is not a hard thermal breach");

    ViabilityState hot = safe;
    hot.temp_c = 91.0;
    const ControlCertifyResult hot_out =
        loop.certify_and_monitor(safe, hot, 0.1, 0.0);
    CHECK(!hot_out.lyap.witness.certified,
          "updated reference: 91 C is not certified");
    CHECK(hot_out.fallback_latched && loop.lyapunov().fallback_latched(),
          "updated reference: 91 C latches the fallback");
    CHECK(hot_out.status.rfind("LYAPUNOV_BREACH:", 0) == 0,
          "updated reference: 91 C reports typed LYAPUNOV_BREACH");

    // Invalid update is rejected and leaves the active reference unchanged.
    CHECK(!loop.lyapunov().set_thermal_reference(80.0, 80.0),
          "equal safe/ceiling rejected by control loop");
    CHECK(loop.lyapunov().thermal_ceiling_c() == 90.0 &&
              loop.lyapunov().thermal_safe_c() == 80.0,
          "rejected update leaves 90/80 reference intact");

    // Deterministic adapted-reference status across two fresh loops.
    const auto adapted_witness = [](uint64_t& digest) {
        CyberneticGovernor g;
        AdaptiveControlLoop& l = g.control_loop();
        if (!l.lyapunov().set_thermal_reference(90.0, 80.0)) return false;
        ViabilityState s = safe_state();
        s.temp_c = 85.0;
        const ControlCertifyResult r =
            l.certify_and_monitor(safe_state(), s, 0.1, 0.0);
        digest = r.lyap.witness.witness_sha256_lo;
        return digest != 0;
    };
    uint64_t d0 = 0;
    uint64_t d1 = 0;
    CHECK(adapted_witness(d0) && adapted_witness(d1),
          "adapted-reference witness digest populated");
    CHECK(d0 == d1, "adapted-reference witness digest deterministic");
    return true;
}

// ---------------------------------------------------------------- group 5 --

bool test_eprocess_null_false_alarm() {
    CyberneticGovernor governor;
    InvariantEProcessMonitor& monitor = governor.control_loop().monitor();

    constexpr int kTrials = 400;
    constexpr int kSteps = 2000;
    size_t total_alarms = 0;
    for (size_t i = 0; i < kInvariantCount; ++i) {
        const InvariantId id = static_cast<InvariantId>(i);
        const double null_p = monitor.null_probability(id);
        const double threshold = 1.0 / monitor.alpha(id);
        int alarms = 0;
        for (int trial = 0; trial < kTrials; ++trial) {
            monitor.reset();
            uint64_t seed = 0x123456789ABCDEFULL + i * 100003ULL +
                            static_cast<uint64_t>(trial) * 7919ULL;
            for (int step = 0; step < kSteps; ++step) {
                const bool breach = next_unit(seed) < null_p;
                monitor.observe(id, breach);
                if (monitor.alarm(id)) {
                    CHECK(monitor.e_value(id) >= threshold,
                          "alarm only above the Ville threshold");
                    ++alarms;
                    break;
                }
            }
        }
        const int bound = static_cast<int>(std::ceil(monitor.alpha(id) * kTrials));
        CHECK(alarms <= bound, "per-invariant false alarms <= alpha_i");
        total_alarms += static_cast<size_t>(alarms);
    }
    CHECK(total_alarms <= static_cast<size_t>(std::ceil(0.05 * kTrials)),
          "total false alarms <= alpha");
    return true;
}

// ---------------------------------------------------------------- group 6 --

bool test_control_tick_determinism() {
    ControlTickRequest request;
    request.include_setpoint = true;
    request.setpoint.id = CvrId::kWipCap;
    request.setpoint.desired = 9.0;
    request.setpoint.task_id = "task-r62";
    request.setpoint.updated_ns = 55;
    request.include_certify = true;
    request.current = safe_state();
    request.proposed = safe_state();
    request.proposed.wip = 3.0;
    request.proposals = {
        prop(CvrId::kWipCap, ProposalKind::kSetpoint, 9.0, 10, 1),
        prop(CvrId::kWipCap, ProposalKind::kCap, 12.0, 5, 2),
    };

    ControlTickResult results[2];
    for (int i = 0; i < 2; ++i) {
        CyberneticGovernor governor;
        AdaptiveControlLoop& loop = governor.control_loop();
        CHECK(loop.declare_setpoint(
                         make_spec(CvrId::kWipCap, Band::T2_SESSION, 7, 8.0,
                                   0.5, 0.5, 1.0, 16.0))
                  .accepted,
              "setpoint declared");
        results[i] = loop.tick(request);
        CHECK(results[i].ok, "tick ok");
        CHECK(results[i].setpoint.computation.applied == 9.0, "tick applied setpoint");
        CHECK(results[i].setpoint.nodata == "NODATA:cvr-state-writer-absent",
              "tick surfaces unbound writer NODATA");
        CHECK(results[i].arbitration.write.allowed, "tick applies arbitration");
        CHECK(results[i].certify.lyap.witness.certified, "tick certifies");
    }
    CHECK(results[0].certify.lyap.witness.witness_sha256_lo ==
              results[1].certify.lyap.witness.witness_sha256_lo,
          "witness digest deterministic");
    CHECK(results[0].arbitration.action.control_receipt_sha256 ==
              results[1].arbitration.action.control_receipt_sha256,
          "control receipt deterministic");
    CHECK(results[0].status == results[1].status, "status deterministic");

    request.proposed = safe_state();
    request.proposed.rss_mib = 260.0;
    CyberneticGovernor breach_gov;
    AdaptiveControlLoop& loop = breach_gov.control_loop();
    CHECK(loop.declare_setpoint(
                     make_spec(CvrId::kWipCap, Band::T2_SESSION, 7, 8.0,
                               0.5, 0.5, 1.0, 16.0))
              .accepted,
          "setpoint declared for breach tick");
    const ControlTickResult failed = loop.tick(request);
    CHECK(!failed.ok && failed.status.rfind("LYAPUNOV_BREACH:", 0) == 0,
          "failing tick reports typed LYAPUNOV_BREACH");
    CHECK(loop.actuator_bus().write_count() == 0,
          "no actuator write after a Lyapunov breach");
    return true;
}

// ---------------------------------------------------------------- group 7 --
// Production daemon wiring (Plan 12 control loop in cyberd tick / --once).

std::string plan12_find_cyberd_binary() {
    if (const char* env = std::getenv("CYBERD_BIN"); env != nullptr && *env != '\0') {
        return env;
    }
    if (const char* env = std::getenv("CYBER_BIN_DIR"); env != nullptr && *env != '\0') {
        return std::string(env) + "/cyberd";
    }
    char buffer[4096];
    const ssize_t n = ::readlink("/proc/self/exe", buffer, sizeof(buffer) - 1);
    if (n <= 0) {
        return {};
    }
    buffer[n] = '\0';
    const std::filesystem::path sibling =
        std::filesystem::path(buffer).parent_path() / "cyberd";
    std::error_code ec;
    if (std::filesystem::is_regular_file(sibling, ec)) {
        return sibling.string();
    }
    return {};
}

std::string plan12_read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::string out;
    if (!in) {
        return out;
    }
    out.assign((std::istreambuf_iterator<char>(in)),
               std::istreambuf_iterator<char>());
    return out;
}

bool plan12_is_hex64(const std::string& value) {
    if (value.size() != 64) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

ViabilityState safe_viability_state() {
    ViabilityState state;
    state.rss_mib = 100.0;
    state.vram_mib = 512.0;
    state.queue_depth = 4.0;
    state.error_rate = 0.0;
    state.wip = 6.0;
    state.temp_c = 40.0;
    return state;
}

/* Minimal DRM sysfs fixture. The daemon reads GPU temperature and VRAM through
 * cyber::platform::sysfs_root(), so a test can pin the control envelope's
 * inputs deterministically instead of depending on the host GPU state. A
 * negative temp_milli_c omits the thermal sensor (typed NODATA path). */
bool write_drm_fixture(const std::filesystem::path& root, long temp_milli_c,
                       uint64_t vram_used_bytes) {
    std::error_code ec;
    const auto device = root / "class" / "drm" / "card0" / "device";
    const auto hwmon = device / "hwmon" / "hwmon0";
    std::filesystem::create_directories(hwmon, ec);
    if (ec) {
        return false;
    }
    if (temp_milli_c >= 0) {
        std::ofstream temp(hwmon / "temp1_input");
        if (!temp) {
            return false;
        }
        temp << temp_milli_c << "\n";
    }
    std::ofstream vram(device / "mem_info_vram_used");
    if (!vram) {
        return false;
    }
    vram << vram_used_bytes << "\n";
    return true;
}

QueueingSample measured_queue() {
    QueueingSample q;
    q.measured = true;
    q.lambda_seal_per_hour = 6.0;
    q.mean_sojourn_hours = 1.0;
    q.queue_depth = 4.0;
    q.wip = 6.0;
    return q;
}

bool test_daemon_control_tick_persists_receipt_and_fails_closed() {
    test_support::ScratchRoot scratch;
    const std::string db_path = (scratch / "control_loop.db").string();
    {
        cyber::storage::AsyncWalWriter wal(db_path, true);
        CyberneticGovernor governor;
        CHECK(configure_daemon_control_loop(governor).accepted,
              "daemon control setpoint declared");
        uint64_t ticks = 0;
        const ViabilityState state = safe_viability_state();
        const QueueingSample queue = measured_queue();
        const DaemonControlTickOutcome out = run_cyberd_control_tick(
            governor, &wal, state, state, 6.0, queue, "unit", 12345, &ticks);
        CHECK(out.wal_bound, "configured WAL is bound");
        CHECK(out.persisted, "cvr_state row persisted");
        CHECK(out.ok, "control tick ok with WAL configured");
        CHECK(out.status == "CONTROL_OK",
              "control tick status is CONTROL_OK: " + out.status);
        CHECK(out.result.setpoint.row_built, "setpoint row built");
        CHECK(out.result.setpoint.computation.ok &&
                  out.result.setpoint.computation.applied == 6.0,
              "setpoint computation applied");
        CHECK(out.result.arbitration.action.valid &&
                  out.result.arbitration.write.allowed,
              "arbiter produced an allowed control action");
        CHECK(plan12_is_hex64(out.result.arbitration.action.control_receipt_sha256),
              "control receipt sha is 64-hex");
        CHECK(ControllerArbiter::verify_control_receipt(
                  out.result.arbitration.action),
              "control receipt re-verifies");
        CHECK(out.result.certify.lyap.witness.certified,
              "Lyapunov witness certified");
        CHECK(out.result.certify.status.rfind("LYAPUNOV_OK", 0) == 0,
              "Lyapunov status typed OK");
        CHECK(out.log_line.find("control_loop site=unit") != std::string::npos &&
                  out.log_line.find("status=CONTROL_OK") != std::string::npos &&
                  out.log_line.find("persisted=1") != std::string::npos,
              "control tick emits an observable receipt line");
        CHECK(ticks == 1, "tick counter advanced");

        auto reader = wal.open_reader();
        std::string value;
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_status';",
                  value) == SQLITE_OK &&
                  value == "CONTROL_OK",
              "daemon_state control_loop_status persisted");
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_tick_status';",
                  value) == SQLITE_OK &&
                  value == "CONTROL_OK",
              "daemon_state control_loop_tick_status persisted");
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_ticks';",
                  value) == SQLITE_OK &&
                  value == "1",
              "daemon_state control_loop_ticks persisted");
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_persisted';",
                  value) == SQLITE_OK &&
                  value == "1",
              "daemon_state control_loop_persisted=1");
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_control_receipt_sha256';",
                  value) == SQLITE_OK &&
                  value == out.result.arbitration.action.control_receipt_sha256,
              "daemon_state control receipt sha matches the action");
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_lyapunov_status';",
                  value) == SQLITE_OK &&
                  value.rfind("LYAPUNOV_OK", 0) == 0,
              "daemon_state Lyapunov status persisted");
        std::vector<std::vector<std::string>> rows;
        CHECK(reader.query_rows(
                  "SELECT task_id,band,owner,setpoint_f64,state,spec_sha256 "
                  "FROM cvr_state WHERE cvr_id='wip_cap';",
                  rows) == SQLITE_OK &&
                  rows.size() == 1 && rows[0].size() == 6,
              "cvr_state row persisted for wip_cap");
        if (rows.size() == 1 && rows[0].size() == 6) {
            CHECK(rows[0][0] == kDaemonControlCarrierTaskId,
                  "cvr_state row uses daemon carrier task");
            CHECK(rows[0][1] == "2" && rows[0][2] == "12",
                  "cvr_state row carries band/owner");
            CHECK(std::abs(std::stod(rows[0][3]) - 6.0) < 1e-9,
                  "cvr_state setpoint_f64 persisted");
            CHECK(rows[0][4] == "CONVERGING", "cvr_state state persisted");
            CHECK(plan12_is_hex64(rows[0][5]),
                  "cvr_state spec_sha256 persisted");
        }
    }
    {
        /* Fail-closed: writer unavailable (unbound / WAL absent). The
         * computation may build the row, but it must report typed NODATA and
         * must not claim a persisted write or ok. */
        CyberneticGovernor governor;
        uint64_t ticks = 0;
        const ViabilityState state = safe_viability_state();
        QueueingSample queue;
        queue.measured = false;
        queue.nodata_reason = "NODATA:queueing-input-absent";
        const DaemonControlTickOutcome out = run_cyberd_control_tick(
            governor, nullptr, state, state, 6.0, queue, "unit", 12346, &ticks);
        CHECK(!out.wal_bound, "absent WAL is not bound");
        CHECK(!out.persisted, "absent WAL never claims persistence");
        CHECK(!out.ok, "absent WAL fails closed");
        CHECK(out.status.rfind("NODATA:cvr-state-writer-absent", 0) == 0,
              "absent WAL status is typed NODATA: " + out.status);
        CHECK(ticks == 1, "unbound tick counter still advanced");
        CHECK(out.result.setpoint.row_built,
              "setpoint computation still builds the row");
        CHECK(!out.result.setpoint.persist.wrote_legacy_row &&
                  !out.result.setpoint.persist.wrote_full_ledger,
              "no persisted write claimed without a writer");
        CHECK(out.result.setpoint.nodata == "NODATA:cvr-state-writer-absent",
              "setpoint result carries typed NODATA");
        CHECK(out.log_line.find("persisted=0") != std::string::npos &&
                  out.log_line.find("wal_bound=0") != std::string::npos,
              "fail-closed tick line is observable");
    }
    {
        /* Cut-wire: a second owner already owns wip_cap. The daemon's
         * declaration is refused, so the tick is a typed RED and no setpoint,
         * cvr_state row or actuator write happens. */
        CyberneticGovernor governor;
        AdaptiveControlLoop& loop = governor.control_loop();
        CHECK(loop
                  .declare_setpoint(make_spec(CvrId::kWipCap, Band::T2_SESSION, 99,
                                              6.0, 1.0, 1.0, 1.0, 16.0))
                  .accepted,
              "foreign owner declares wip_cap first");
        uint64_t ticks = 0;
        const ViabilityState state = safe_viability_state();
        const QueueingSample queue = measured_queue();
        const DaemonControlTickOutcome out = run_cyberd_control_tick(
            governor, nullptr, state, state, 6.0, queue, "unit", 12347, &ticks);
        CHECK(!out.declaration.accepted &&
                  out.declaration.code == SetpointCode::kDualOwner,
              "daemon declaration is refused as dual owner");
        CHECK(!out.ok && out.status.rfind("RED:setpoint-declaration:", 0) == 0,
              "dual owner is a typed RED: " + out.status);
        CHECK(!out.persisted, "no cvr_state write under a refused declaration");
        CHECK(!out.result.arbitration.write.allowed &&
                  loop.actuator_bus().write_count() == 0,
              "no actuator write under a refused declaration");
    }
    return true;
}

bool test_cyberd_once_invokes_control_loop() {
    const std::string cyberd = plan12_find_cyberd_binary();
    CHECK(!cyberd.empty(), "cyberd binary resolvable");
    test_support::ScratchRoot scratch;
    const std::string root = (scratch / "daemon_once").string();
    std::error_code ec;
    std::filesystem::create_directories(root, ec);
    const std::string sysfs = root + "/sysfs";
    CHECK(write_drm_fixture(sysfs, 55000, 1ull << 30),
          "cool DRM fixture written (55 C, 1 GiB VRAM)");
    const std::string db = root + "/cyberd.db";
    const std::string shm = root + "/cyberd.shm";
    const std::string out = root + "/once.out";
    const std::string cmd =
        "cd '" + root + "' && HOME='" + root + "' XDG_CONFIG_HOME='" + root +
        "/config' XDG_DATA_HOME='" + root + "/data' CYBER_SYSFS_ROOT='" + sysfs +
        "' timeout 90 '" + cyberd +
        "' --once --db '" + db + "' --shm '" + shm +
        "' --no-research-phase > '" + out + "' 2>&1";
    const int rc = std::system(cmd.c_str());
    CHECK(rc >= 0 && WIFEXITED(rc) && WEXITSTATUS(rc) == 0,
          "cyberd --once exited 0");
    const std::string text = plan12_read_file(out);
    const size_t line_pos = text.find("control_loop site=once");
    CHECK(line_pos != std::string::npos,
          "cyberd --once printed the production control_loop tick");
    if (line_pos != std::string::npos) {
        const size_t end = text.find('\n', line_pos);
        const std::string row = text.substr(line_pos, end - line_pos);
        if (kPlan12AddressSanitizer) {
            /* Instrumented RSS is outside K: the tick must fail closed with a
             * typed Lyapunov breach, latch fallback, and claim no write. */
            CHECK(row.find("status=LYAPUNOV_BREACH") != std::string::npos,
                  "ASan RSS ceiling is a typed Lyapunov breach: " + row);
            CHECK(row.find("persisted=1") != std::string::npos,
                  "ASan breach tick persisted=1: " + row);
            CHECK(row.find("writes=0") != std::string::npos,
                  "ASan breach tick records no actuator write: " + row);
            CHECK(row.find("fallback=1") != std::string::npos &&
                      row.find("certified=0") != std::string::npos,
                  "ASan breach tick latches fallback uncertified: " + row);
            CHECK(row.find("receipt=NODATA") != std::string::npos,
                  "ASan breach tick has no control receipt: " + row);
        } else {
            CHECK(row.find("status=CONTROL_OK") != std::string::npos,
                  "control_loop line status=CONTROL_OK: " + row);
            CHECK(row.find("persisted=1") != std::string::npos,
                  "control_loop line persisted=1: " + row);
            CHECK(row.find("writes=1") != std::string::npos,
                  "control_loop line recorded one validated actuator write: " + row);
            CHECK(row.find("iss=1") != std::string::npos ||
                      row.find("basin=1") != std::string::npos,
                  "control_loop line carries a certified Lyapunov disjunct: " + row);
            CHECK(row.find("receipt=") != std::string::npos &&
                      row.find("receipt=NODATA") == std::string::npos,
                  "control_loop line carries a receipt digest: " + row);
            CHECK(row.find("lyapunov=") != std::string::npos &&
                      row.find("certified=1") != std::string::npos,
                  "control_loop line carries Lyapunov result: " + row);
        }
    }
    /* R51 admission line and the normal --once boot cycle are preserved. */
    CHECK(text.find("resource_admission site=once") != std::string::npos,
          "R51 resource_admission tick still emitted");
    CHECK(text.find("cycle_ok") != std::string::npos,
          "cyberd --once boot cycle still succeeds");

    try {
        cyber::storage::ReadOnlyConnection reader(db);
        std::string value;
        if (kPlan12AddressSanitizer) {
            CHECK(reader.query_string(
                      "SELECT value FROM daemon_state WHERE key='control_loop_status';",
                      value) == SQLITE_OK && value.rfind("LYAPUNOV_BREACH", 0) == 0,
                  "persisted ASan control_loop_status is typed LYAPUNOV_BREACH: " + value);
        } else {
            CHECK(reader.query_string(
                      "SELECT value FROM daemon_state WHERE key='control_loop_status';",
                      value) == SQLITE_OK &&
                      value == "CONTROL_OK",
                  "persisted control_loop_status is CONTROL_OK");
        }
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_ticks';",
                  value) == SQLITE_OK &&
                  std::stoull(value) >= 1,
              "persisted control_loop_ticks >= 1");
        if (kPlan12AddressSanitizer) {
            CHECK(reader.query_string(
                      "SELECT value FROM daemon_state WHERE key='control_loop_control_receipt_sha256';",
                      value) == SQLITE_OK && value == "NODATA",
                  "persisted ASan control receipt sha is typed NODATA: " + value);
        } else {
            CHECK(reader.query_string(
                      "SELECT value FROM daemon_state WHERE key='control_loop_control_receipt_sha256';",
                      value) == SQLITE_OK && plan12_is_hex64(value),
                  "persisted control receipt sha is 64-hex");
        }
        std::vector<std::vector<std::string>> rows;
        CHECK(reader.query_rows(
                  "SELECT task_id,setpoint_f64,spec_sha256 FROM cvr_state "
                  "WHERE cvr_id='wip_cap';",
                  rows) == SQLITE_OK &&
                  rows.size() == 1 && rows[0].size() == 3,
              "cvr_state row persisted by cyberd --once");
        if (rows.size() == 1 && rows[0].size() == 3) {
            CHECK(rows[0][0] == kDaemonControlCarrierTaskId &&
                      plan12_is_hex64(rows[0][2]),
                  "cvr_state row has carrier task and spec digest");
        }
    } catch (const std::exception& e) {
        CHECK(false, std::string("daemon_state read failed: ") + e.what());
    }
    return true;
}

/* Matched control for the cool fixture: a sensor above the thermal ceiling
 * must latch the Lyapunov fallback and block the actuator write. The cut-wire
 * is the receipt: no control receipt, zero validated writes, typed BREACH. */
bool test_cyberd_once_hot_sensor_fails_closed() {
    const std::string cyberd = plan12_find_cyberd_binary();
    CHECK(!cyberd.empty(), "cyberd binary resolvable (hot)");
    test_support::ScratchRoot scratch;
    const std::string root = (scratch / "daemon_hot").string();
    std::error_code ec;
    std::filesystem::create_directories(root, ec);
    const std::string sysfs = root + "/sysfs";
    CHECK(write_drm_fixture(sysfs, 85000, 1ull << 30),
          "hot DRM fixture written (85 C > 76 C ceiling)");
    const std::string db = root + "/cyberd.db";
    const std::string shm = root + "/cyberd.shm";
    const std::string out = root + "/hot.out";
    const std::string cmd =
        "cd '" + root + "' && HOME='" + root + "' XDG_CONFIG_HOME='" + root +
        "/config' XDG_DATA_HOME='" + root + "/data' CYBER_SYSFS_ROOT='" + sysfs +
        "' timeout 90 '" + cyberd +
        "' --once --db '" + db + "' --shm '" + shm +
        "' --no-research-phase > '" + out + "' 2>&1";
    const int rc = std::system(cmd.c_str());
    CHECK(rc >= 0 && WIFEXITED(rc) && WEXITSTATUS(rc) == 0,
          "hot cyberd --once exited 0");
    const std::string text = plan12_read_file(out);
    const size_t line_pos = text.find("control_loop site=once");
    CHECK(line_pos != std::string::npos,
          "hot run printed the production control_loop tick");
    if (line_pos != std::string::npos) {
        const size_t end = text.find('\n', line_pos);
        const std::string row = text.substr(line_pos, end - line_pos);
        CHECK(row.find("status=LYAPUNOV_BREACH") != std::string::npos,
              "hot ceiling is a typed Lyapunov breach: " + row);
        CHECK(row.find("certified=0") != std::string::npos,
              "hot ceiling is not certified: " + row);
        CHECK(row.find("fallback=1") != std::string::npos,
              "hot ceiling latches the safe fallback: " + row);
        CHECK(row.find("receipt=NODATA") != std::string::npos,
              "no control receipt for a blocked action: " + row);
        CHECK(row.find("writes=0") != std::string::npos,
              "no actuator write for a blocked action: " + row);
    }
    try {
        cyber::storage::ReadOnlyConnection reader(db);
        std::string value;
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_lyapunov_fallback_latched';",
                  value) == SQLITE_OK &&
                  value == "1",
              "persisted fallback latch is 1");
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_control_receipt_sha256';",
                  value) == SQLITE_OK &&
                  value == "NODATA",
              "persisted control receipt is typed NODATA");
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_actuator_writes';",
                  value) == SQLITE_OK &&
                  value == "0",
              "persisted actuator write count is 0");
    } catch (const std::exception& e) {
        CHECK(false, std::string("hot daemon_state read failed: ") + e.what());
    }
    return true;
}

bool test_cyberd_daemon_tick_invokes_control_loop() {
    const std::string cyberd = plan12_find_cyberd_binary();
    CHECK(!cyberd.empty(), "cyberd binary resolvable");
    test_support::ScratchRoot scratch;
    const std::string root = (scratch / "daemon_tick").string();
    std::error_code ec;
    std::filesystem::create_directories(root, ec);
    const std::string sysfs = root + "/sysfs";
    CHECK(write_drm_fixture(sysfs, 55000, 1ull << 30),
          "cool DRM fixture written for the daemon tick");
    const std::string db = root + "/cyberd.db";
    const std::string shm = root + "/cyberd.shm";
    const std::string out = root + "/tick.out";
    const std::string cmd =
        "cd '" + root + "' && HOME='" + root + "' XDG_CONFIG_HOME='" + root +
        "/config' XDG_DATA_HOME='" + root + "/data' CYBER_SYSFS_ROOT='" + sysfs +
        "' timeout 60 '" + cyberd +
        "' --max-ticks 4 --no-research-phase --db '" + db + "' --shm '" + shm +
        "' > '" + out + "' 2>&1";
    const int rc = std::system(cmd.c_str());
    CHECK(rc >= 0 && WIFEXITED(rc) && WEXITSTATUS(rc) == 0,
          "cyberd --max-ticks 4 exited 0");
    const std::string text = plan12_read_file(out);
    CHECK(text.find("control_loop site=daemon_tick") != std::string::npos,
          "daemon tick callback invoked the control loop");
    CHECK(text.find("daemon_exit rc=0") != std::string::npos,
          "daemon exit code unchanged");
    CHECK(text.find("resource_admission site=daemon_tick") != std::string::npos,
          "R51 admission tick still emitted on daemon tick");
    try {
        cyber::storage::ReadOnlyConnection reader(db);
        std::string value;
        CHECK(reader.query_string(
                  "SELECT value FROM daemon_state WHERE key='control_loop_ticks';",
                  value) == SQLITE_OK && std::stoull(value) >= 1,
              "daemon tick persisted control_loop_ticks >= 1");
        if (kPlan12AddressSanitizer) {
            CHECK(reader.query_string(
                      "SELECT value FROM daemon_state WHERE key='control_loop_status';",
                      value) == SQLITE_OK && value.rfind("LYAPUNOV_BREACH", 0) == 0,
                  "ASan daemon tick persisted typed control_loop_status: " + value);
        } else {
            CHECK(reader.query_string(
                      "SELECT value FROM daemon_state WHERE key='control_loop_status';",
                      value) == SQLITE_OK && value.rfind("CONTROL_OK", 0) == 0,
                  "daemon tick persisted control_loop_status");
        }
    } catch (const std::exception& e) {
        CHECK(false, std::string("daemon_state read failed: ") + e.what());
    }
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"production_setpoint_cvr_state_path",
         test_production_setpoint_cvr_state_path},
        {"setpoint_dual_owner_and_nodata", test_setpoint_dual_owner_and_nodata},
        {"production_band1_setpoint_path", test_production_band1_setpoint_path},
        {"arbiter_determinism_and_receipt_gating",
         test_arbiter_determinism_and_receipt_gating},
        {"lyapunov_eprocess_fallback_latch", test_lyapunov_eprocess_fallback_latch},
        {"thermal_reference_control_loop", test_thermal_reference_control_loop},
        {"eprocess_null_false_alarm", test_eprocess_null_false_alarm},
        {"control_tick_determinism", test_control_tick_determinism},
        {"daemon_control_tick_persists_receipt_and_fails_closed",
         test_daemon_control_tick_persists_receipt_and_fails_closed},
        {"cyberd_once_invokes_control_loop", test_cyberd_once_invokes_control_loop},
        {"cyberd_once_hot_sensor_fails_closed",
         test_cyberd_once_hot_sensor_fails_closed},
        {"cyberd_daemon_tick_invokes_control_loop",
         test_cyberd_daemon_tick_invokes_control_loop},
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
