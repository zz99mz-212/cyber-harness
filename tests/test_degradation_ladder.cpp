// tests/test_degradation_ladder.cpp - Plan 30 U17 (CW_30_38).
//
// The 5-rung degradation ladder is classified from measured inputs, never a
// mood, and Rung3 is a zero-LLM maintenance mode by construction:
//   1. NoApiKey (cloud_ok=false) + local hour 23 -> Rung3_DeterministicOps with
//      0 network calls, 0 GPU calls and >= 1 deterministic maintenance receipt;
//   2. normal daytime + key -> Rung0, where the same Network/GPU task classes
//      DO run (positive control: the Rung3 zeros are rung-specific);
//   3. disk reserve breach (or a fatal DB) -> Rung4_SafeQuiesce, writes stopped,
//      with a typed reason - even when cloud and GPU are otherwise healthy;
//   4. every one of the 16 boolean input combinations is asserted against the
//      documented truth table, not against the implementation's own formula;
//   5. the classifier carries no hidden state: a jittery signal sequence
//      produces exactly the changes at genuine threshold crossings and nothing
//      more (there is no undocumented hysteresis to flap around).
//
// Negative controls pin the neighbouring rungs so Rung3 is not reached by
// accident: night+cloud is Rung1, daytime+outage is Rung2, thermal lockout is
// Rung1, and an unreadable clock never authorizes the GPU.
//
// Build: make BUILD_DIR=build/dle build/dle/test_degradation_ladder

#include "cyber/auth_sign.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/pipeline.hpp"

#include "harness_root.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

namespace {

namespace fs = std::filesystem;

using cyber::control::DegradationInputs;
using cyber::control::DegradationLadder;
using cyber::control::DegradationPlan;
using cyber::control::DegradationReceipt;
using cyber::control::DegradationRung;
using cyber::control::MaintenanceTaskClass;

int g_passed = 0;
int g_failed = 0;

// The G06 lockout evidence, recorded by the scenario that actually observes
// it (never asserted from a constant).  -1 means "not measured": the artifact
// then carries a typed NODATA reason, never a fabricated false/0.
int g_rung3_network_calls        = -1;
int g_rung3_gpu_calls            = -1;
int g_rung3_maintenance_runs     = -1;
int g_sleep_zone_blocks_gpu      = -1;
int g_thermal_lockout_drains_gpu = -1;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

std::string rung_name(DegradationRung rung) {
    return std::string(cyber::control::degradation_rung_name(rung));
}

DegradationInputs make_inputs(bool cloud, bool gpu, bool disk, bool db, int hour) {
    DegradationInputs in;
    in.cloud_ok          = cloud;
    in.local_gpu_allowed = gpu;
    in.disk_ok           = disk;
    in.db_ok             = db;
    in.local_hour_24     = hour;
    return in;
}

// The documented decision rule, written down independently of the
// implementation: losing the disk or the ledger outranks everything; then
// cloud availability picks the upper pair and the local GPU the lower.
DegradationRung documented_rung(bool cloud, bool gpu, bool disk, bool db) {
    if (!disk || !db) return DegradationRung::Rung4_SafeQuiesce;
    if (cloud) return gpu ? DegradationRung::Rung0_FullFrontier
                         : DegradationRung::Rung1_CloudSleepMode;
    return gpu ? DegradationRung::Rung2_LocalAirGapped
               : DegradationRung::Rung3_DeterministicOps;
}

// What every rung must permit/forbid, independent of which inputs produced it.
void check_plan_invariants(const DegradationPlan& plan, const std::string& tag) {
    const bool quiesce = plan.rung == DegradationRung::Rung4_SafeQuiesce;
    const bool cloud_rung = plan.rung == DegradationRung::Rung0_FullFrontier ||
                           plan.rung == DegradationRung::Rung1_CloudSleepMode ||
                           plan.rung == DegradationRung::Rung2_LocalAirGapped;
    const bool gpu_rung = plan.rung == DegradationRung::Rung0_FullFrontier ||
                          plan.rung == DegradationRung::Rung2_LocalAirGapped;
    check(plan.writes_allowed == !quiesce, tag + ": writes allowed iff not quiesced");
    check(plan.llm_dispatch_allowed == cloud_rung, tag + ": LLM dispatch matches the rung");
    check(plan.local_gpu_allowed == gpu_rung, tag + ": local GPU matches the rung");
    check(plan.deterministic_maintenance ==
              (plan.rung == DegradationRung::Rung3_DeterministicOps),
          tag + ": maintenance mode is exactly Rung3");
    check(!plan.reason.empty(), tag + ": every plan carries a reason");
}

/* ------------------------------------------------------------------------- */
/* 1. Full 16-row truth table                                                */
/* ------------------------------------------------------------------------- */

void truth_table_all_16_inputs() {
    // Bit order: cloud=1, gpu=2, disk=4, db=8. Expected column written from the
    // documented semantics above; eval failed if it disagrees on any row.
    static constexpr std::array<DegradationRung, 16> kExpected = {
        DegradationRung::Rung4_SafeQuiesce, //  0 c0 g0 d0 b0
        DegradationRung::Rung4_SafeQuiesce, //  1 c1 g0 d0 b0
        DegradationRung::Rung4_SafeQuiesce, //  2 c0 g1 d0 b0
        DegradationRung::Rung4_SafeQuiesce, //  3 c1 g1 d0 b0
        DegradationRung::Rung4_SafeQuiesce, //  4 c0 g0 d1 b0
        DegradationRung::Rung4_SafeQuiesce, //  5 c1 g0 d1 b0
        DegradationRung::Rung4_SafeQuiesce, //  6 c0 g1 d1 b0
        DegradationRung::Rung4_SafeQuiesce, //  7 c1 g1 d1 b0
        DegradationRung::Rung4_SafeQuiesce,      //  8 c0 g0 d0 b1
        DegradationRung::Rung4_SafeQuiesce,      //  9 c1 g0 d0 b1
        DegradationRung::Rung4_SafeQuiesce,      // 10 c0 g1 d0 b1
        DegradationRung::Rung4_SafeQuiesce,      // 11 c1 g1 d0 b1
        DegradationRung::Rung3_DeterministicOps, // 12 c0 g0 d1 b1
        DegradationRung::Rung1_CloudSleepMode,   // 13 c1 g0 d1 b1
        DegradationRung::Rung2_LocalAirGapped,   // 14 c0 g1 d1 b1
        DegradationRung::Rung0_FullFrontier,     // 15 c1 g1 d1 b1
    };

    std::array<int, 5> seen{};
    for (std::size_t mask = 0; mask < kExpected.size(); ++mask) {
        const bool cloud = (mask & 1u) != 0;
        const bool gpu   = (mask & 2u) != 0;
        const bool disk  = (mask & 4u) != 0;
        const bool db    = (mask & 8u) != 0;
        const DegradationPlan plan =
            cyber::control::evaluate_degradation_rung(make_inputs(cloud, gpu, disk, db, 14));
        const std::string tag = "truth-table[mask=" + std::to_string(mask) + " cloud=" +
                                std::to_string(cloud) + " gpu=" + std::to_string(gpu) +
                                " disk=" + std::to_string(disk) + " db=" +
                                std::to_string(db) + "]";
        check(plan.rung == kExpected[mask],
              tag + " expected " + rung_name(kExpected[mask]) + " got " + rung_name(plan.rung));
        check(plan.rung == documented_rung(cloud, gpu, disk, db),
              tag + " agrees with the documented decision rule");
        check_plan_invariants(plan, tag);
        ++seen[static_cast<std::size_t>(plan.rung)];
    }
    // 16 rows: Rung0 x1, Rung1 x1, Rung2 x1, Rung3 x1, Rung4 x12.
    check(seen[0] == 1 && seen[1] == 1 && seen[2] == 1 && seen[3] == 1 && seen[4] == 12,
          "truth table covers all 16 combinations with the documented rung histogram");
}

/* ------------------------------------------------------------------------- */
/* 2. Rung3: zero network / GPU, real deterministic work, signed receipt      */
/* ------------------------------------------------------------------------- */

struct TaskCounters {
    int network_calls = 0;   // counting transport
    int gpu_calls = 0;       // counting GPU probe
    int deterministic_runs = 0;
    std::uint64_t checksum = 0;
};

void fold(TaskCounters& c, std::uint64_t value) {
    c.checksum = (c.checksum << 7) ^ (c.checksum >> 3) ^ value;
    ++c.deterministic_runs;
}

// Registers the exact task names the Rung3 plan schedules. The two forbidden
// classes are registered under those names, so the refusal is exercised
// through the plan rather than trusted from the caller.
void register_maintenance_set(DegradationLadder& ladder, TaskCounters& c) {
    ladder.register_task("w13.lsp", MaintenanceTaskClass::Network,
                         [&c](std::string*) {
                             ++c.network_calls;
                             return true;
                         });
    ladder.register_task("mem05.gc", MaintenanceTaskClass::Gpu,
                         [&c](std::string*) {
                             ++c.gpu_calls;
                             return true;
                         });
    ladder.register_task("w4.fuzz", MaintenanceTaskClass::Deterministic,
                         [&c](std::string*) {
                             std::uint32_t state = 0x9e3779b9u;
                             for (int i = 0; i < 256; ++i) {
                                 state = state * 1664525u + 1013904223u;
                             }
                             fold(c, state);
                             return true;
                         });
    ladder.register_task("w6.z3", MaintenanceTaskClass::Deterministic,
                         [&c](std::string*) {
                             bool found = false;
                             for (int x = -50; x <= 50; ++x) {
                                 if (3 * x + 7 == 100) found = true;
                             }
                             fold(c, found ? 1u : 0u);
                             return found;
                         });
    ladder.register_task("w7.gaps", MaintenanceTaskClass::Deterministic,
                         [&c](std::string*) {
                             const std::vector<int> sorted = {1, 2, 4, 5, 7, 8};
                             int gaps = 0;
                             for (int v = 1; v <= 8; ++v) {
                                 bool present = false;
                                 for (int s : sorted) present = present || s == v;
                                 if (!present) ++gaps;
                             }
                             fold(c, static_cast<std::uint64_t>(gaps));
                             return gaps == 2;
                         });
    ladder.register_task("u12.backup", MaintenanceTaskClass::Deterministic,
                         [&c](std::string*) {
                             const std::vector<std::uint64_t> ledger = {11, 22, 33, 44};
                             std::uint64_t sum = 0;
                             for (std::uint64_t e : ledger) sum += e;
                             fold(c, sum);
                             return sum == 110;
                         });
}

// A scoped operator key so the receipt digest can be HMAC-signed exactly as
// U22 signs any canonical payload. The key lives in the approved scratch dir
// with mode 0600 and never enters the repository.
class ScopedOperatorKey {
public:
    ScopedOperatorKey() {
        std::error_code ec;
        fs::path base("/tmp/opencode/dle");
        fs::create_directories(base, ec);
        if (ec) {
            ec.clear();
            base = fs::temp_directory_path(ec);
        }
        path_ = base / ("u17_operator_" + std::to_string(::getpid()) + ".key");
        {
            std::ofstream out(path_, std::ios::binary | std::ios::trunc);
            const std::string key(32, 'K');
            out.write(key.data(), static_cast<std::streamsize>(key.size()));
        }
        fs::permissions(path_, fs::perms::owner_read | fs::perms::owner_write,
                        fs::perm_options::replace, ec);
        if (const char* prev = std::getenv("CYBER_OPERATOR_KEY_FILE"); prev != nullptr) {
            had_prev_ = true;
            prev_    = prev;
        }
        ::setenv("CYBER_OPERATOR_KEY_FILE", path_.c_str(), 1);
    }
    ~ScopedOperatorKey() {
        if (had_prev_) {
            ::setenv("CYBER_OPERATOR_KEY_FILE", prev_.c_str(), 1);
        } else {
            ::unsetenv("CYBER_OPERATOR_KEY_FILE");
        }
        std::error_code ec;
        fs::remove(path_, ec);
    }
    ScopedOperatorKey(const ScopedOperatorKey&) = delete;
    ScopedOperatorKey& operator=(const ScopedOperatorKey&) = delete;

private:
    fs::path    path_;
    std::string prev_;
    bool        had_prev_ = false;
};

void sign_and_verify_receipt(const DegradationReceipt& receipt, const std::string& tag) {
    ScopedOperatorKey key;
    const std::string payload = "u17.degradation_receipt.v1|" + receipt.receipt_sha256;
    const auto signed_env = cyber::auth::sign_envelope(payload, 1);
    check(signed_env.has_value(), tag + ": the receipt digest is HMAC-signed");
    if (!signed_env) return;
    check(cyber::auth::verify_envelope(*signed_env) == cyber::auth::VerifyOutcome::Verified,
          tag + ": the signed receipt verifies");
    cyber::auth::SignedEnvelope tampered = *signed_env;
    tampered.canonical_payload.push_back('X');
    check(cyber::auth::verify_envelope(tampered) == cyber::auth::VerifyOutcome::Tampered,
          tag + ": a tampered receipt is rejected");
}

void rung3_zero_net_zero_gpu_maintenance() {
    // NoApiKey (cloud_ok=false) + 23:00 local.
    const DegradationInputs in = cyber::control::probe_degradation_inputs(
        /*cloud_ok=*/false, /*local_hour_24=*/23);
    check(!in.local_gpu_allowed, "23:00 sleep zone blocks the local GPU");
    check(!in.cloud_ok, "NoApiKey keeps the cloud unavailable");

    DegradationLadder ladder;
    const DegradationPlan plan = ladder.evaluate(in);
    check(plan.rung == DegradationRung::Rung3_DeterministicOps, "enters Rung3");
    check(!plan.llm_dispatch_allowed, "Rung3 forbids LLM dispatch");
    check(!plan.local_gpu_allowed, "Rung3 forbids the GPU");
    check(plan.writes_allowed, "Rung3 still writes maintenance receipts");
    check(plan.deterministic_maintenance, "Rung3 is maintenance mode");
    check(!plan.deterministic_tasks.empty(), "Rung3 schedules maintenance tasks");

    TaskCounters counters;
    register_maintenance_set(ladder, counters);

    const DegradationReceipt receipt = ladder.run(plan, 12345);
    check(receipt.rung == DegradationRung::Rung3_DeterministicOps, "receipt records Rung3");
    check(receipt.counters.network_calls == 0, "0 network calls at Rung3");
    check(receipt.counters.gpu_calls == 0, "0 GPU calls at Rung3");
    // Record what this run observed for the G06 lockout artifact.
    g_rung3_network_calls    = static_cast<int>(receipt.counters.network_calls);
    g_rung3_gpu_calls        = static_cast<int>(receipt.counters.gpu_calls);
    g_rung3_maintenance_runs = static_cast<int>(receipt.counters.maintenance_tasks_run);
    g_sleep_zone_blocks_gpu  = in.local_gpu_allowed ? 0 : 1;
    check(counters.network_calls == 0, "the counting transport was never invoked");
    check(counters.gpu_calls == 0, "the counting GPU probe was never invoked");
    check(receipt.counters.maintenance_tasks_run >= 1, "at least one maintenance task ran");
    check(counters.deterministic_runs == 4, "all four deterministic bodies ran");
    check(counters.checksum != 0, "the deterministic bodies did real work");
    check(receipt.counters.maintenance_tasks_run ==
              static_cast<std::uint32_t>(counters.deterministic_runs),
          "the maintenance receipt counts exactly the deterministic runs");
    check(receipt.counters.maintenance_tasks_skipped == 2, "network + GPU were skipped");
    check(receipt.completed.size() == 4, "receipt names four completed maintenance tasks");
    check(!receipt.receipt_sha256.empty(), "receipt is hashed");
    check(receipt.nodata_reason == "NODATA:u17-tasks-skipped:2",
          "skips are reported as typed NODATA");
    check(ladder.last_receipt_sha256() == receipt.receipt_sha256, "ladder retains the receipt");
    check(ladder.last_rung() == DegradationRung::Rung3_DeterministicOps, "ladder records Rung3");

    bool forbids_net = false;
    bool forbids_gpu = false;
    for (const auto& skip : receipt.skipped) {
        forbids_net = forbids_net || skip == "w13.lsp:U17-forbids-network";
        forbids_gpu = forbids_gpu || skip == "mem05.gc:U17-forbids-gpu";
    }
    check(forbids_net, "network task refused with the typed reason");
    check(forbids_gpu, "GPU task refused with the typed reason");

    const DegradationReceipt again = ladder.run(plan, 12345);
    check(again.receipt_sha256 == receipt.receipt_sha256, "receipt is deterministic");
    const DegradationReceipt later = ladder.run(plan, 12346);
    check(later.receipt_sha256 != receipt.receipt_sha256,
          "receipt binds its timestamp (tamper-evident)");

    sign_and_verify_receipt(receipt, "rung3");

    std::cout << "[scenario] rung3_night_no_cloud hour=23 cloud=0 gpu=0 -> "
              << rung_name(plan.rung) << " net=" << receipt.counters.network_calls
              << " gpu=" << receipt.counters.gpu_calls
              << " run=" << receipt.counters.maintenance_tasks_run
              << " skip=" << receipt.counters.maintenance_tasks_skipped
              << " receipt=" << receipt.receipt_sha256.substr(0, 16) << "\n";
}

/* ------------------------------------------------------------------------- */
/* 2b. CW_30_38 fixture-driven case                                           */
/*    tests/fixtures/outage_plus_2300_local.json: cloud outage + 23:00 local  */
/* ------------------------------------------------------------------------- */

struct OutageFixture {
    bool        cloud_ok          = true;  /* fail-safe default: not an outage */
    int         local_hour_24     = -1;
    bool        thermal_lockout   = false;
    bool        disk_ok           = false;
    bool        db_ok             = false;
    std::string expected_rung;
    int         expected_network_calls     = -1;
    int         expected_gpu_calls         = -1;
    int         expected_maintenance_min  = -1;
};

fs::path outage_fixture_path() {
    if (const char* env = std::getenv("CYBER_DEGRADATION_FIXTURE");
        env != nullptr && env[0] != '\0') {
        return fs::path(env);
    }
    return fs::path(test_support::harness_root()) /
           "tests/fixtures/outage_plus_2300_local.json";
}

/* Strict: every field is typed and required; a missing or mistyped field is a
 * load failure, never a default that would quietly make the scenario easier. */
bool load_outage_fixture(const fs::path& path, OutageFixture* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        std::cerr << "[FAIL] fixture JSON: " << cyber::json::parse_error_name(parsed.error)
                  << " at byte " << parsed.offset << "\n";
        return false;
    }
    const cyber::json::Value* inputs = parsed.value.find("inputs");
    const cyber::json::Value* expect = parsed.value.find("expect");
    if (inputs == nullptr || expect == nullptr) return false;
    double hour = 0.0;
    double net = 0.0;
    double gpu = 0.0;
    double maint = 0.0;
    if (!cyber::json::read_bool(*inputs, "cloud_ok", &out->cloud_ok)) return false;
    if (!cyber::json::read_number(*inputs, "local_hour_24", &hour)) return false;
    if (!cyber::json::read_bool(*inputs, "thermal_lockout", &out->thermal_lockout)) return false;
    if (!cyber::json::read_bool(*inputs, "disk_ok", &out->disk_ok)) return false;
    if (!cyber::json::read_bool(*inputs, "db_ok", &out->db_ok)) return false;
    if (!cyber::json::read_string(*expect, "rung", &out->expected_rung)) return false;
    if (!cyber::json::read_number(*expect, "network_calls", &net)) return false;
    if (!cyber::json::read_number(*expect, "gpu_calls", &gpu)) return false;
    if (!cyber::json::read_number(*expect, "maintenance_tasks_min", &maint)) return false;
    out->local_hour_24            = static_cast<int>(hour);
    out->expected_network_calls  = static_cast<int>(net);
    out->expected_gpu_calls      = static_cast<int>(gpu);
    out->expected_maintenance_min = static_cast<int>(maint);
    return true;
}

void case_rung3_zero_net_zero_gpu_maintenance() {
    OutageFixture fx;
    const fs::path fixture = outage_fixture_path();
    check(fs::exists(fixture), "fixture exists: " + fixture.string());
    check(load_outage_fixture(fixture, &fx), "fixture parses strictly with json_lite");
    if (fx.expected_rung.empty()) return;

    const DegradationInputs in = cyber::control::probe_degradation_inputs(
        fx.cloud_ok, fx.local_hour_24, fx.thermal_lockout, fx.disk_ok, fx.db_ok);
    check(!in.cloud_ok, "fixture: cloud is unavailable");
    check(!in.local_gpu_allowed, "fixture: the 23:00 sleep zone blocks the local GPU");

    DegradationLadder ladder;
    const DegradationPlan plan = ladder.evaluate(in);
    check(rung_name(plan.rung) == fx.expected_rung,
          "fixture expected rung " + fx.expected_rung + " selected (got " +
              rung_name(plan.rung) + ")");
    check(plan.rung == DegradationRung::Rung3_DeterministicOps, "enters Rung3");
    check(!plan.llm_dispatch_allowed && !plan.local_gpu_allowed, "Rung3 forbids LLM and GPU");
    check(plan.writes_allowed && plan.deterministic_maintenance,
          "Rung3 writes maintenance receipts");

    TaskCounters counters;
    register_maintenance_set(ladder, counters);
    const DegradationReceipt receipt = ladder.run(plan, 12345);
    check(static_cast<int>(receipt.counters.network_calls) == fx.expected_network_calls,
          "fixture: network calls match the expected count");
    check(static_cast<int>(receipt.counters.gpu_calls) == fx.expected_gpu_calls,
          "fixture: GPU calls match the expected count");
    check(receipt.counters.maintenance_tasks_run >=
              static_cast<std::uint32_t>(fx.expected_maintenance_min),
          "fixture: at least one deterministic maintenance receipt completed");
    check(counters.network_calls == 0 && counters.gpu_calls == 0,
          "the counting transport and GPU probe were never invoked");
    check(counters.deterministic_runs == 4 && counters.checksum != 0,
          "the deterministic bodies did real work");
    check(receipt.counters.maintenance_tasks_skipped == 2, "network + GPU were refused");
    check(!receipt.receipt_sha256.empty(), "the maintenance receipt is hashed");

    /* Non-vacuity: the same registered tasks DO open the network and the GPU
     * at Rung0, so the Rung3 zeros are rung-specific, not unregistered tasks. */
    DegradationPlan rung0 = ladder.evaluate(
        cyber::control::probe_degradation_inputs(/*cloud_ok=*/true, /*local_hour_24=*/14));
    check(rung0.rung == DegradationRung::Rung0_FullFrontier, "Rung0 control: daytime + cloud");
    rung0.deterministic_tasks = {"w13.lsp", "mem05.gc", "w4.fuzz",
                                 "w6.z3",  "w7.gaps",  "u12.backup"};
    TaskCounters control;
    register_maintenance_set(ladder, control); /* same names, fresh counters */
    const DegradationReceipt control_receipt = ladder.run(rung0, 0);
    check(control.network_calls == 1, "Rung0 control runs the network task exactly once");
    check(control.gpu_calls == 1, "Rung0 control runs the GPU task exactly once");
    check(control_receipt.counters.network_calls == 1 &&
              control_receipt.counters.gpu_calls == 1,
          "Rung0 control counters are net=1 gpu=1");

    std::cout << "[scenario] fixture hour=" << fx.local_hour_24
              << " cloud=" << fx.cloud_ok << " -> " << rung_name(plan.rung)
              << " net=" << receipt.counters.network_calls
              << " gpu=" << receipt.counters.gpu_calls
              << " run=" << receipt.counters.maintenance_tasks_run << "\n";
}

/* ------------------------------------------------------------------------- */
/* 3. Positive controls: the same task set DOES call the provider at Rung0    */
/* ------------------------------------------------------------------------- */

void rung0_normal_daytime_with_key() {
    const DegradationInputs in = cyber::control::probe_degradation_inputs(
        /*cloud_ok=*/true, /*local_hour_24=*/14);
    check(in.local_gpu_allowed, "daytime allows the local GPU");

    DegradationLadder ladder;
    const DegradationPlan plan = ladder.evaluate(in);
    check(plan.rung == DegradationRung::Rung0_FullFrontier, "daytime + key is Rung0");
    check(plan.llm_dispatch_allowed && plan.local_gpu_allowed && plan.writes_allowed,
          "Rung0 permits LLM, GPU and writes");

    // Positive control: the same counting transport / GPU probe and the same
    // deterministic bodies run here, so the Rung3 zeros above are a property
    // of the rung, not of a broken registration.
    DegradationPlan with_tasks = plan;
    with_tasks.deterministic_tasks = {"w13.lsp", "mem05.gc", "w4.fuzz",
                                      "w6.z3",  "w7.gaps",  "u12.backup"};
    TaskCounters counters;
    register_maintenance_set(ladder, counters);
    const DegradationReceipt receipt = ladder.run(with_tasks, 0);
    check(counters.network_calls == 1, "Rung0 runs the network task exactly once");
    check(counters.gpu_calls == 1, "Rung0 runs the GPU task exactly once");
    check(receipt.counters.network_calls == 1 && receipt.counters.gpu_calls == 1,
          "Rung0 counters record the calls");
    check(counters.deterministic_runs == 4, "Rung0 also runs the deterministic bodies");
    check(receipt.counters.maintenance_tasks_skipped == 0, "Rung0 skips nothing");

    std::cout << "[scenario] rung0_positive_control hour=14 cloud=1 gpu=1 -> "
              << rung_name(plan.rung) << " net=" << receipt.counters.network_calls
              << " gpu=" << receipt.counters.gpu_calls
              << " run=" << receipt.counters.maintenance_tasks_run
              << " skip=" << receipt.counters.maintenance_tasks_skipped << "\n";
}

// Night + cloud is Rung1: the network stays legal, only the GPU is drained.
void rung1_network_but_no_gpu() {
    const DegradationInputs in = cyber::control::probe_degradation_inputs(
        /*cloud_ok=*/true, /*local_hour_24=*/23);
    DegradationLadder ladder;
    const DegradationPlan plan = ladder.evaluate(in);
    check(plan.rung == DegradationRung::Rung1_CloudSleepMode, "night + cloud is Rung1");
    check(plan.llm_dispatch_allowed && !plan.local_gpu_allowed,
          "Rung1 keeps the cloud and drains the GPU");

    DegradationPlan with_tasks = plan;
    with_tasks.deterministic_tasks = {"w13.lsp", "mem05.gc", "w4.fuzz",
                                      "w6.z3",  "w7.gaps",  "u12.backup"};
    TaskCounters counters;
    register_maintenance_set(ladder, counters);
    const DegradationReceipt receipt = ladder.run(with_tasks, 0);
    check(counters.network_calls == 1, "Rung1 still calls the provider");
    check(counters.gpu_calls == 0, "Rung1 refuses the GPU");
    check(receipt.counters.gpu_calls == 0 && receipt.counters.network_calls == 1,
          "Rung1 counters are net=1 gpu=0");

    std::cout << "[scenario] rung1_night_cloud hour=23 cloud=1 gpu=0 -> "
              << rung_name(plan.rung) << " net=" << receipt.counters.network_calls
              << " gpu=" << receipt.counters.gpu_calls
              << " run=" << receipt.counters.maintenance_tasks_run
              << " skip=" << receipt.counters.maintenance_tasks_skipped << "\n";
}

/* ------------------------------------------------------------------------- */
/* 4. Typed NODATA: an unreadable sensor is Rung4, never Rung0                */
/* ------------------------------------------------------------------------- */

void typed_nodata_unreadable_sensor() {
    // A failed disk / DB probe is reported as false in the boolean envelope:
    // the plan must quiesce with a typed reason even when cloud and GPU are up.
    const DegradationPlan disk_bad = cyber::control::evaluate_degradation_rung(
        make_inputs(/*cloud=*/true, /*gpu=*/true, /*disk=*/false, /*db=*/true,
                    /*hour=*/-1));
    check(disk_bad.rung == DegradationRung::Rung4_SafeQuiesce,
          "unreadable disk sensor is Rung4");
    check(disk_bad.rung != DegradationRung::Rung0_FullFrontier,
          "unreadable disk sensor is never Rung0");
    check(disk_bad.reason.find("disk-reserve-breach") != std::string::npos,
          "disk failure carries the typed reason");
    check(disk_bad.reason.find("NODATA:local-hour-unreadable") != std::string::npos,
          "an unreadable clock is reported as typed NODATA");
    check(!disk_bad.writes_allowed, "Rung4 stops writes");
    check(!disk_bad.llm_dispatch_allowed && !disk_bad.local_gpu_allowed,
          "Rung4 stops LLM and GPU dispatch");
    check(!disk_bad.deterministic_tasks.empty(),
          "Rung4 flushes receipts / pages the operator");

    const DegradationPlan db_bad = cyber::control::evaluate_degradation_rung(
        make_inputs(true, true, true, false, 14));
    check(db_bad.rung == DegradationRung::Rung4_SafeQuiesce, "fatal DB is Rung4");
    check(db_bad.reason.find("db-write-fatal") != std::string::npos,
          "DB failure carries the typed reason");

    const DegradationPlan both_bad = cyber::control::evaluate_degradation_rung(
        make_inputs(true, true, false, false, 14));
    check(both_bad.reason.find("disk-reserve-breach") != std::string::npos,
          "disk precedence is explicit when both sensors fail");

    // Exhaustive: no disk/db failure at any hour or cloud/GPU state promotes.
    int rows = 0;
    for (const bool cloud : {false, true}) {
        for (const bool gpu : {false, true}) {
            for (const int hour : {-1, 14, 23}) {
                check(cyber::control::evaluate_degradation_rung(
                          make_inputs(cloud, gpu, false, true, hour))
                          .rung == DegradationRung::Rung4_SafeQuiesce,
                      "disk failure outranks cloud/gpu/hour");
                check(cyber::control::evaluate_degradation_rung(
                          make_inputs(cloud, gpu, true, false, hour))
                          .rung == DegradationRung::Rung4_SafeQuiesce,
                      "db failure outranks cloud/gpu/hour");
                ++rows;
            }
        }
    }
    check(rows == 12, "sensor-failure sweep covered every surrounding state");

    // An unreadable clock is typed NODATA and can never authorize the GPU.
    const DegradationPlan unknown = cyber::control::evaluate_degradation_rung(
        make_inputs(/*cloud=*/false, /*gpu=*/false, true, true, /*hour=*/-1));
    check(unknown.rung == DegradationRung::Rung3_DeterministicOps,
          "unreadable clock stays Rung3 (never promoted to a safe window)");
    check(unknown.reason.find("NODATA:local-hour-unreadable") != std::string::npos,
          "unreadable clock is typed NODATA");
    check(unknown.rung != DegradationRung::Rung0_FullFrontier,
          "unreadable clock is never Rung0");

    std::cout << "[scenario] disk-probe-error -> " << rung_name(disk_bad.rung)
              << " reason=" << disk_bad.reason << "\n";
    std::cout << "[scenario] db-probe-error -> " << rung_name(db_bad.rung)
              << " reason=" << db_bad.reason << "\n";
}

/* ------------------------------------------------------------------------- */
/* 5. Non-flapping: no rung changes beyond the documented hysteresis          */
/* ------------------------------------------------------------------------- */

void transitions_do_not_flap() {
    // The ladder is a pure classifier with no internal hysteresis band (the
    // asymmetric hysteresis in this system belongs to HystereticMemoryGovernor
    // and the plasma Schmitt trigger, not to U17). Documented hysteresis is
    // therefore zero: every observed rung change must sit exactly on a genuine
    // input threshold crossing, and a constant input must never drift.
    struct Step {
        bool cloud;
        bool gpu;
        bool disk;
        bool db;
        int  hour;
    };
    // Jitter across day/night, cloud up/down and a disk blip, then back.
    const std::vector<Step> jitter = {
        {true, true, true, true, 14},  {true, true, true, true, 14},
        {true, false, true, true, 23}, {true, true, true, true, 14},
        {false, true, true, true, 14}, {false, false, true, true, 23},
        {true, true, true, true, 14},  {true, true, false, true, 14},
        {true, true, true, true, 14},  {true, true, true, false, 14},
        {true, true, true, true, 14},  {false, false, true, true, 23},
        {false, false, true, true, 23}, {true, true, true, true, 14},
    };

    DegradationRung prev_actual = DegradationRung::Rung4_SafeQuiesce;
    DegradationRung prev_expected = DegradationRung::Rung4_SafeQuiesce;
    bool have_prev = false;
    int changes = 0;
    int expected_changes = 0;
    for (const Step& s : jitter) {
        const DegradationRung got = cyber::control::evaluate_degradation_rung(
                                        make_inputs(s.cloud, s.gpu, s.disk, s.db, s.hour))
                                        .rung;
        const DegradationRung want = documented_rung(s.cloud, s.gpu, s.disk, s.db);
        check(got == want, "jitter step classifies exactly as documented");
        if (have_prev) {
            if (got != prev_actual) ++changes;
            if (want != prev_expected) ++expected_changes;
            check(changes == expected_changes,
                  "no rung change beyond the genuine input crossings");
        }
        prev_actual = got;
        prev_expected = want;
        have_prev = true;
    }
    check(changes == 11, "the jitter sequence produced exactly its 11 genuine changes");
    check(changes == expected_changes, "observed changes equal documented changes");

    // Hour jitter wholly inside one band must not flap: every hour in the
    // 21:00-09:00 sleep window is the same Rung3 under a cloud outage.
    int sleep_changes = 0;
    DegradationRung sleep_prev = DegradationRung::Rung0_FullFrontier;
    bool sleep_have_prev = false;
    for (const int hour : {21, 22, 23, 0, 1, 5, 8, 9, 10, 14, 20, 21, 23}) {
        const DegradationInputs in =
            cyber::control::probe_degradation_inputs(/*cloud_ok=*/false, hour);
        const DegradationRung got = cyber::control::evaluate_degradation_rung(in).rung;
        if (sleep_have_prev && got != sleep_prev) ++sleep_changes;
        sleep_prev = got;
        sleep_have_prev = true;
    }
    // 21..8 is quiet (Rung3); 9..20 are awake (Rung2): out at 9, back in at 21.
    check(sleep_changes == 2, "hour jitter crosses the sleep boundary exactly twice");

    // A constant input never drifts, no matter how often it is sampled.
    const DegradationInputs stable = make_inputs(false, false, true, true, 23);
    const DegradationRung first = cyber::control::evaluate_degradation_rung(stable).rung;
    int drift = 0;
    for (int i = 0; i < 64; ++i) {
        if (cyber::control::evaluate_degradation_rung(stable).rung != first) ++drift;
    }
    check(drift == 0, "64 evaluations of one input never change the rung");

    std::cout << "[scenario] jitter changes=" << changes
              << " documented_changes=" << expected_changes
              << " sleep_boundary_crossings=" << sleep_changes
              << " constant_input_drift=" << drift << "\n";
}

/* ------------------------------------------------------------------------- */
/* 6. Named rung controls (hour-based, not just boolean combinations)         */
/* ------------------------------------------------------------------------- */

void rung_negative_controls() {
    check(cyber::control::evaluate_degradation_rung(
              cyber::control::probe_degradation_inputs(true, 23))
              .rung == DegradationRung::Rung1_CloudSleepMode,
          "night + cloud is Rung1, not Rung3");
    check(cyber::control::evaluate_degradation_rung(
              cyber::control::probe_degradation_inputs(false, 14))
              .rung == DegradationRung::Rung2_LocalAirGapped,
          "day + outage is Rung2");
    // Thermal lockout is honored: the flagged input drains the GPU (Rung1)
    // even at midday with the cloud up.  Recorded for the G06 artifact.
    const DegradationPlan thermal = cyber::control::evaluate_degradation_rung(
        cyber::control::probe_degradation_inputs(/*cloud_ok=*/true, /*local_hour_24=*/14,
                                                /*thermal_lockout=*/true));
    g_thermal_lockout_drains_gpu =
        (thermal.rung == DegradationRung::Rung1_CloudSleepMode && !thermal.local_gpu_allowed)
            ? 1
            : 0;
    check(thermal.rung == DegradationRung::Rung1_CloudSleepMode,
          "thermal lockout drains the GPU -> Rung1");
    check(cyber::control::evaluate_degradation_rung(
              cyber::control::probe_degradation_inputs(true, 14))
              .rung == DegradationRung::Rung0_FullFrontier,
          "day + cloud + GPU is Rung0");
    check(cyber::control::evaluate_degradation_rung(
              cyber::control::probe_degradation_inputs(false, 23))
              .rung == DegradationRung::Rung3_DeterministicOps,
          "night + outage is Rung3");
}

} // namespace

/* ---------------------------------------------------------- artifact emit --
 * `--emit-json <dir>` writes the G06 lockout artifact (lockouts.json) from
 * values this run actually observed:
 *   sleep_zone_lockout_verified - the 23:00 sleep zone blocked the local GPU;
 *   thermal_lockout_76c_verified - a thermal lockout drained the GPU (Rung1);
 *   rung3_zero_llm_ops_verified - the Rung3 receipt ran 0 network + 0 GPU ops
 *     while completing at least one deterministic maintenance task;
 *   rung3_* - the receipt's own counters (audit context, not a target).
 * A field whose scenario did not run is written as a typed NODATA string, so a
 * missing sensor is never mistaken for a measured false/0. Nothing is written
 * when an assertion failed, so a failed run can never be classified PASS. */
bool write_g06_lockouts_artifact(const fs::path& dir) {
    if (g_failed != 0) {
        std::cerr << "test_degradation_ladder: not emitting lockouts.json ("
                  << g_failed << " failed checks)\n";
        return false;
    }
    // A tri-state measurement renders as a real boolean only when the scenario
    // that observes it ran; otherwise it is typed absence, never false.
    const auto jmeasured = [](int state, const char* reason) {
        if (state < 0) return std::string("\"NODATA:") + reason + "\"";
        return std::string(state != 0 ? "true" : "false");
    };
    const auto jcount = [](int value, const char* reason) {
        if (value < 0) return std::string("\"NODATA:") + reason + "\"";
        return std::to_string(value);
    };
    std::string rung3_zero_llm_ops;
    if (g_rung3_network_calls < 0 || g_rung3_gpu_calls < 0 || g_rung3_maintenance_runs < 0) {
        rung3_zero_llm_ops = "\"NODATA:rung3-counters-not-measured\"";
    } else {
        rung3_zero_llm_ops =
            (g_rung3_network_calls == 0 && g_rung3_gpu_calls == 0 &&
             g_rung3_maintenance_runs >= 1)
                ? "true"
                : "false";
    }
    std::string body = "{";
    body += "\"sleep_zone_lockout_verified\":" +
            jmeasured(g_sleep_zone_blocks_gpu, "sleep-zone-not-measured");
    body += ",\"thermal_lockout_76c_verified\":" +
            jmeasured(g_thermal_lockout_drains_gpu, "thermal-lockout-not-measured");
    body += ",\"rung3_zero_llm_ops_verified\":" + rung3_zero_llm_ops;
    body += ",\"rung3_network_calls\":" +
            jcount(g_rung3_network_calls, "rung3-network-calls-not-measured");
    body += ",\"rung3_gpu_calls\":" +
            jcount(g_rung3_gpu_calls, "rung3-gpu-calls-not-measured");
    body += ",\"rung3_maintenance_tasks_run\":" +
            jcount(g_rung3_maintenance_runs, "rung3-maintenance-runs-not-measured");
    body += ",\"checks_passed\":" + std::to_string(g_passed);
    body += ",\"checks_failed\":" + std::to_string(g_failed);
    body += "}";

    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path path = dir / "lockouts.json";
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "test_degradation_ladder: cannot write " << path << "\n";
        return false;
    }
    out << body << "\n";
    std::cout << "G06 artifacts: " << path << "\n";
    return static_cast<bool>(out);
}

int main(int argc, char** argv) {
    std::string case_name;
    std::string emit_dir;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else if (arg == "--emit-json" && i + 1 < argc) {
            emit_dir = argv[++i];
        } else {
            std::cerr << "usage: " << argv[0]
                      << " [--case <name>] [--emit-json <dir>]\n";
            return 2;
        }
    }
    const std::vector<std::string> known = {
        "rung3_zero_net_zero_gpu_maintenance",
        "rung0_normal_daytime_with_key",
        "rung1_network_but_no_gpu",
        "rung4_disk_breach",
        "typed_nodata_unreadable_sensor",
        "truth_table_all_16_inputs",
        "transitions_do_not_flap",
        "rung_negative_controls",
    };
    if (!case_name.empty()) {
        bool found = false;
        for (const auto& k : known) found = found || k == case_name;
        if (!found) {
            std::cerr << "[FAIL] unknown --case " << case_name << "\n";
            return 2;
        }
        // The G06 artifact is emitted only after the whole suite (every field
        // it carries is measured by one of the scenarios), so a --case run
        // that must emit falls through to the full suite below.
        if (case_name == "rung3_zero_net_zero_gpu_maintenance" && emit_dir.empty()) {
            case_rung3_zero_net_zero_gpu_maintenance();
            if (g_failed != 0) {
                std::cerr << "RED:degrade:rung3-network-or-gpu-call-during-outage\n";
                return 1;
            }
            std::cout << "PASS:rung3_zero_net_zero_gpu_maintenance\n";
            return 0;
        }
        std::cout << "case " << case_name << " (full suite runs as a superset)\n";
    }

    truth_table_all_16_inputs();
    rung3_zero_net_zero_gpu_maintenance();
    rung0_normal_daytime_with_key();
    rung1_network_but_no_gpu();
    typed_nodata_unreadable_sensor();
    transitions_do_not_flap();
    rung_negative_controls();

    std::cout << "degradation_ladder: " << g_passed << " passed, " << g_failed
              << " failed\n";
    if (!emit_dir.empty() && !write_g06_lockouts_artifact(emit_dir)) return 1;
    return g_failed == 0 ? 0 : 1;
}
