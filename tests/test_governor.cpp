// tests/test_governor.cpp - Plan 30 (CW_30_19 / CW_30_38), U17 + viability.
//
// Four groups, each with its own negative control:
//   1. derived viability: on a simulated 8 GiB host a 400 MiB RSS state is
//      admissible under the derived envelope, while the historical 250 MiB
//      kernel (the control) rejects the same state.  An unmeasurable host
//      falls back to the historical envelope with a typed NODATA basis.
//   2. hysteretic memory governor: a sustained high RSS ratio (or PSI full)
//      demotes to EMERGENCY, where lane admission refuses with the typed
//      "EMERGENCY:zero-alloc" reason.  A single-tick spike and a jittering
//      target cause no extra transitions; sustained recovery waits out the
//      restore hold and then promotes.
//   3. U17 Rung3 under no key + 23:00 local: zero network and zero GPU calls,
//      with at least one deterministic maintenance receipt.  Rung0 is the
//      positive control where the same task classes do run.
//
// Build: make BUILD_DIR=build/ctc build/ctc/test_governor

#include "cyber/control.hpp"
#include "cyber/governor.hpp"
#include "cyber/hardware.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/pipeline.hpp"
#include "cyber/resources.hpp"

#include "harness_root.hpp"
#include "scratch_root.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#include <unistd.h>

namespace {

namespace fs = std::filesystem;

test_support::ScratchRoot g_scratch;

using cyber::control::DegradationInputs;
using cyber::control::DegradationLadder;
using cyber::control::DegradationPlan;
using cyber::control::DegradationRung;
using cyber::control::HystereticDegradationLadder;
using cyber::control::LyapunovGovernor;
using cyber::control::MaintenanceTaskClass;
using cyber::control::RungHysteresisPolicy;
using cyber::control::ViabilityEnvelope;
using cyber::control::ViabilityKernel;
using cyber::control::ViabilityState;
using cyber::hardware::HardwareCaps;
using cyber::resources::GovernorProbeSnapshot;
using cyber::resources::HystereticMemoryGovernor;
using cyber::resources::MemoryBand;

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

constexpr uint64_t kMib = 1024ull * 1024ull;
constexpr uint64_t kGib = 1024ull * kMib;

// Fixtures live in tests/fixtures; $CYBER_FIXTURE_DIR overrides the directory
// so the cut-wire's non-vacuity can be proved with a violating fixture.
std::string fixture_dir() {
    if (const char* env = std::getenv("CYBER_FIXTURE_DIR"); env != nullptr && *env != '\0') {
        return env;
    }
    return test_support::harness_root() + "/tests/fixtures";
}

// The simulated host is a real file fixture, so the numbers come from disk
// rather than a literal buried in the test body.
bool read_host_fixture(cyber::json::Value* out) {
    const fs::path path = fs::path(fixture_dir()) / "rss_400mib_on_8gib_host.json";
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::cerr << "[FAIL] cannot open host fixture " << path << "\n";
        return false;
    }
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        std::cerr << "[FAIL] host fixture is not valid JSON: "
                  << cyber::json::parse_error_name(parsed.error) << "\n";
        return false;
    }
    *out = parsed.value;
    return true;
}

HardwareCaps simulated_host(uint64_t total_ram_bytes) {
    HardwareCaps caps;
    caps.total_ram_bytes = total_ram_bytes;
    caps.available_ram_bytes = total_ram_bytes;
    return caps;
}

// ---------------------------------------------------------------- group 1 --

void derived_viability_and_tess_hysteresis() {
    cyber::json::Value fixture;
    check(read_host_fixture(&fixture), "host fixture loads");
    double total_gib = 0.0;
    double rss = -1.0;
    check(cyber::json::read_number(fixture, "total_ram_gib", &total_gib),
          "fixture declares total_ram_gib");
    check(cyber::json::read_number(fixture, "rss_mib", &rss), "fixture declares rss_mib");
    const uint64_t total = static_cast<uint64_t>(total_gib * static_cast<double>(kGib));

    const HardwareCaps caps = simulated_host(total);
    const ViabilityEnvelope env = cyber::control::derive_viability_envelope(caps, 0.0);
    check(env.basis.rfind("NODATA:", 0) != 0, "8 GiB host yields a measured envelope");
    check(env.rss_ceiling_mib > rss,
          "derived RSS ceiling is above the 400 MiB working set");
    check(env.rss_trim_mib < env.rss_ceiling_mib,
          "trim point sits below the hard stop");

    ViabilityState state;
    state.rss_mib = rss;

    ViabilityKernel derived(env);
    const auto admitted = derived.check(state);
    check(admitted.admissible, "derived kernel admits 400 MiB on an 8 GiB host");

    // Control: the historical hardcoded kernel rejects the same state.
    ViabilityKernel historical;
    const auto rejected = historical.check(state);
    check(!rejected.admissible, "historical 250 MiB kernel rejects 400 MiB");
    check(rejected.violated_constraint == "RSS_CEILING",
          "historical rejection names RSS_CEILING");

    // The Lyapunov filter follows the same envelope, not a separate constant.
    LyapunovGovernor derived_lyap(env);
    LyapunovGovernor historical_lyap;
    ViabilityState from;
    from.rss_mib = 1.0;
    check(derived_lyap.admits(from, state), "derived Lyapunov governor admits the step");
    std::string why;
    check(!historical_lyap.admits(from, state, &why),
          "historical Lyapunov governor rejects the same step");
    check(why.find("LYAPUNOV_INCREASE") != std::string::npos,
          "historical refusal is typed, not a bare false");

    // Negative control: the derived kernel still refuses a state over its stop.
    ViabilityState over;
    over.rss_mib = env.rss_ceiling_mib + 1.0;
    const auto over_decision = derived.check(over);
    check(!over_decision.admissible && over_decision.violated_constraint == "RSS_CEILING",
          "derived kernel still refuses a state above its ceiling");

    // Unmeasurable host: conservative historical default, typed basis.
    HardwareCaps blind;
    blind.mark_nodata(cyber::hardware::HwField::TotalRam);
    const ViabilityEnvelope fallback = cyber::control::derive_viability_envelope(blind, 0.0);
    check(fallback.basis == "NODATA:hardware-unmeasurable:conservative-default",
          "unmeasurable host reports the typed conservative basis");
    check(fallback.rss_ceiling_mib == cyber::control::kRssCeilingMib,
          "unmeasurable host keeps the historical stop");
}

// ---------------------------------------------------------------- group 2 --

GovernorProbeSnapshot probe(uint64_t rss_bytes, double psi = 0.0) {
    GovernorProbeSnapshot raw;
    raw.m1_measured = true;
    raw.m2_measured = true;
    raw.rss_anon_bytes = rss_bytes;
    raw.mem_total_bytes = 8 * kGib;
    raw.mem_available_bytes = 8 * kGib;
    raw.swap_total_bytes = 0;
    raw.cgroup_max_bytes = 0;
    raw.psi_full_avg10 = psi;
    return raw;
}

void hysteretic_emergency_and_recovery() {
    HystereticMemoryGovernor gov(simulated_host(8 * kGib), 0.0);
    const uint64_t p_emg = 2 * kGib;  // quarter of the simulated 8 GiB host
    const uint64_t low = p_emg / 2;
    const uint64_t mid = p_emg * 85 / 100;   // HOT
    const uint64_t high = p_emg * 95 / 100;  // EMERGENCY

    auto step = [&](uint64_t rss, double psi = 0.0) {
        return gov.step_from_probe(probe(rss, psi), 0);
    };

    step(low);
    check(gov.band() == MemoryBand::NORMAL, "starts NORMAL under low RSS");
    check(gov.p_emg_bytes() == p_emg, "emergency ceiling is a quarter of the host");
    check(gov.transition_count() == 0, "no transition yet");

    // A single high tick is a spike, not a regime: the demotion needs 2 ticks.
    step(high);
    check(gov.band() == MemoryBand::NORMAL, "one high tick does not demote");
    step(low);
    check(gov.band() == MemoryBand::NORMAL && gov.transition_count() == 0,
          "jitter back to low causes no transition");

    step(high);
    step(high);
    check(gov.band() == MemoryBand::EMERGENCY, "sustained high ratio demotes to EMERGENCY");
    check(gov.transition_count() == 1, "exactly one demotion");
    check(gov.restore_hold_ticks() > 0, "demotion arms the restore hold");

    std::string refusal;
    check(!gov.admit_lane(1 * kMib, 0, 8, 0, &refusal),
          "EMERGENCY refuses lane admission");
    check(refusal == "EMERGENCY:zero-alloc", "refusal is EMERGENCY:zero-alloc");

    // Jitter between HOT and EMERGENCY must not move the band again.
    for (int i = 0; i < 32; ++i) {
        step(mid);
        step(high);
    }
    check(gov.band() == MemoryBand::EMERGENCY, "jitter stays in EMERGENCY");
    check(gov.transition_count() == 1, "jitter adds no transitions");

    // Sustained recovery: hold expiry then 16 promotion ticks out of EMERGENCY.
    int ticks = 0;
    while (gov.band() != MemoryBand::NORMAL && ticks < 200) {
        step(low);
        ++ticks;
    }
    check(gov.band() == MemoryBand::NORMAL, "sustained recovery returns to NORMAL");
    check(gov.transition_count() == 2, "exactly one promotion");
    check(gov.restore_hold_ticks() == 0, "restore hold expired");
    check(ticks >= 16, "promotion out of EMERGENCY needs at least 16 ticks");

    check(gov.admit_lane(1 * kMib, 0, 8, 0, &refusal), "NORMAL admits a small lane");
    check(!gov.admit_lane(1 * kGib, 0, 8, 0, &refusal) && refusal == "budget:headroom",
          "a lane that would cross 92 % is refused with budget:headroom");

    // PSI path: pressure demotes even when RSS is low.
    HystereticMemoryGovernor psi_gov(simulated_host(8 * kGib), 0.0);
    psi_gov.step_from_probe(probe(low), 0);
    psi_gov.step_from_probe(probe(low, 5.0), 0);
    check(psi_gov.band() == MemoryBand::NORMAL, "one PSI tick does not demote");
    psi_gov.step_from_probe(probe(low, 5.0), 0);
    check(psi_gov.band() == MemoryBand::EMERGENCY, "sustained PSI demotes to EMERGENCY");
    std::string psi_refusal;
    check(!psi_gov.admit_lane(1 * kMib, 0, 8, 0, &psi_refusal) &&
              psi_refusal == "EMERGENCY:zero-alloc",
          "PSI-driven EMERGENCY refuses allocation");

    // Unreadable envelope fails closed, never open.
    HystereticMemoryGovernor blind(simulated_host(8 * kGib), 0.0);
    GovernorProbeSnapshot nodata;
    nodata.m1_measured = false;
    blind.step_from_probe(nodata, 0);
    check(blind.band() == MemoryBand::EMERGENCY, "unreadable probe is EMERGENCY");
    std::string blind_refusal;
    check(!blind.admit_lane(1 * kMib, 0, 8, 0, &blind_refusal) &&
              blind_refusal == "NODATA:envelope-unreadable",
          "unreadable probe refuses with the typed NODATA reason");
}

// ---------------------------------------------------------------- group 3 --

void rung3_zero_net_zero_gpu() {
    const auto in = cyber::control::probe_degradation_inputs(
        /*cloud_ok=*/false, /*local_hour_24=*/23);
    check(!in.local_gpu_allowed, "23:00 sleep zone blocks the local GPU");

    DegradationLadder ladder;
    const DegradationPlan plan = ladder.evaluate(in);
    check(plan.rung == DegradationRung::Rung3_DeterministicOps, "no key + night is Rung3");
    check(!plan.llm_dispatch_allowed && !plan.local_gpu_allowed,
          "Rung3 forbids LLM and GPU dispatch");
    check(plan.writes_allowed && plan.deterministic_maintenance,
          "Rung3 still writes maintenance receipts");

    bool net_body = false;
    bool gpu_body = false;
    int deterministic_runs = 0;
    ladder.register_task("w13.lsp", MaintenanceTaskClass::Network,
                         [&](std::string*) { net_body = true; return true; });
    ladder.register_task("mem05.gc", MaintenanceTaskClass::Gpu,
                         [&](std::string*) { gpu_body = true; return true; });
    for (const char* name : {"w4.fuzz", "w6.z3", "w7.gaps", "u12.backup"}) {
        ladder.register_task(name, MaintenanceTaskClass::Deterministic,
                             [&](std::string*) { ++deterministic_runs; return true; });
    }

    const auto receipt = ladder.run(plan, 2300);
    check(receipt.counters.network_calls == 0, "0 network calls at Rung3");
    check(receipt.counters.gpu_calls == 0, "0 GPU calls at Rung3");
    check(!net_body && !gpu_body, "network/GPU task bodies never ran");
    check(deterministic_runs >= 1, "at least one deterministic task ran");
    check(receipt.counters.maintenance_tasks_run ==
              static_cast<uint32_t>(deterministic_runs),
          "receipt counts exactly the deterministic runs");
    check(!receipt.receipt_sha256.empty(), "maintenance receipt is hashed");

    // Positive control: the same task classes run at Rung0.
    const auto day = cyber::control::probe_degradation_inputs(
        /*cloud_ok=*/true, /*local_hour_24=*/14);
    DegradationLadder day_ladder;
    DegradationPlan day_plan = day_ladder.evaluate(day);
    check(day_plan.rung == DegradationRung::Rung0_FullFrontier, "day + key is Rung0");
    day_plan.deterministic_tasks = {"net.probe", "gpu.probe"};
    bool day_net = false;
    bool day_gpu = false;
    day_ladder.register_task("net.probe", MaintenanceTaskClass::Network,
                             [&](std::string*) { day_net = true; return true; });
    day_ladder.register_task("gpu.probe", MaintenanceTaskClass::Gpu,
                             [&](std::string*) { day_gpu = true; return true; });
    const auto day_receipt = day_ladder.run(day_plan, 0);
    check(day_net && day_gpu, "Rung0 runs the same task classes");
    check(day_receipt.counters.network_calls == 1 && day_receipt.counters.gpu_calls == 1,
          "Rung0 counters record both calls");
}

// ---------------------------------------------------------------- group 4 --
// U17 truth table: all 16 combinations of (cloud_ok, local_gpu_allowed,
// disk_ok, db_ok), written out explicitly so it is an oracle and not a copy of
// the classifier.

DegradationInputs rung_inputs(bool cloud, bool gpu, bool disk, bool db) {
    DegradationInputs in;
    in.cloud_ok          = cloud;
    in.local_gpu_allowed = gpu;
    in.disk_ok           = disk;
    in.db_ok             = db;
    in.local_hour_24     = 14;
    return in;
}

void rung_truth_table_all_16() {
    struct RungCase {
        bool cloud, gpu, disk, db;
        DegradationRung expected;
    };
    // Rung4 whenever disk or db is not ok, regardless of the other three.
    const RungCase table[] = {
        {true,  true,  true,  true,  DegradationRung::Rung0_FullFrontier},
        {true,  false, true,  true,  DegradationRung::Rung1_CloudSleepMode},
        {false, true,  true,  true,  DegradationRung::Rung2_LocalAirGapped},
        {false, false, true,  true,  DegradationRung::Rung3_DeterministicOps},
        {true,  true,  false, true,  DegradationRung::Rung4_SafeQuiesce},
        {true,  false, false, true,  DegradationRung::Rung4_SafeQuiesce},
        {false, true,  false, true,  DegradationRung::Rung4_SafeQuiesce},
        {false, false, false, true,  DegradationRung::Rung4_SafeQuiesce},
        {true,  true,  true,  false, DegradationRung::Rung4_SafeQuiesce},
        {true,  false, true,  false, DegradationRung::Rung4_SafeQuiesce},
        {false, true,  true,  false, DegradationRung::Rung4_SafeQuiesce},
        {false, false, true,  false, DegradationRung::Rung4_SafeQuiesce},
        {true,  true,  false, false, DegradationRung::Rung4_SafeQuiesce},
        {true,  false, false, false, DegradationRung::Rung4_SafeQuiesce},
        {false, true,  false, false, DegradationRung::Rung4_SafeQuiesce},
        {false, false, false, false, DegradationRung::Rung4_SafeQuiesce},
    };
    check(std::size(table) == 16, "the table enumerates all 16 combinations");

    // Every (cloud, gpu, disk, db) combination appears exactly once: a 16-bit
    // occupancy mask must end fully set with no bit claimed twice.
    uint32_t seen = 0;
    for (const RungCase& c : table) {
        const uint32_t bit = 1u << ((c.cloud ? 8u : 0u) | (c.gpu ? 4u : 0u) |
                                   (c.disk ? 2u : 0u) | (c.db ? 1u : 0u));
        check((seen & bit) == 0, "combination is not duplicated");
        seen |= bit;
    }
    check(seen == 0xFFFFu, "all 16 combinations are present");

    for (const RungCase& c : table) {
        const DegradationInputs in = rung_inputs(c.cloud, c.gpu, c.disk, c.db);
        const DegradationPlan plan = cyber::control::evaluate_degradation_rung(in);
        const std::string label = std::string("cloud=") + (c.cloud ? "1" : "0") +
                                  " gpu=" + (c.gpu ? "1" : "0") +
                                  " disk=" + (c.disk ? "1" : "0") +
                                  " db=" + (c.db ? "1" : "0");
        check(plan.rung == c.expected, "rung matches the truth table: " + label);
        switch (c.expected) {
            case DegradationRung::Rung0_FullFrontier:
                check(plan.llm_dispatch_allowed && plan.local_gpu_allowed && plan.writes_allowed,
                      "Rung0 permits LLM+GPU+writes: " + label);
                break;
            case DegradationRung::Rung1_CloudSleepMode:
                check(plan.llm_dispatch_allowed && !plan.local_gpu_allowed && plan.writes_allowed,
                      "Rung1 permits LLM+writes but not the GPU: " + label);
                break;
            case DegradationRung::Rung2_LocalAirGapped:
                check(plan.llm_dispatch_allowed && plan.local_gpu_allowed && plan.writes_allowed,
                      "Rung2 permits LLM+GPU+writes: " + label);
                break;
            case DegradationRung::Rung3_DeterministicOps:
                check(!plan.llm_dispatch_allowed && !plan.local_gpu_allowed &&
                          plan.writes_allowed && plan.deterministic_maintenance,
                      "Rung3 is zero-LLM maintenance with receipt writes: " + label);
                break;
            case DegradationRung::Rung4_SafeQuiesce:
                check(!plan.llm_dispatch_allowed && !plan.local_gpu_allowed && !plan.writes_allowed,
                      "Rung4 stops LLM+GPU+writes: " + label);
                break;
        }
    }
}

// ---------------------------------------------------------------- group 5 --
// Asymmetric hysteresis: one-tick flaps never move the stable rung, a stable
// worsening applies after demote_ticks, a stable improvement after the longer
// promote_ticks.
void rung_hysteresis_one_tick_flap() {
    HystereticDegradationLadder ladder;
    const RungHysteresisPolicy& policy = ladder.policy();
    check(policy.demote_ticks < policy.promote_ticks,
          "thresholds are asymmetric: degrade fast, recover slow");

    const auto r0 = rung_inputs(true, true, true, true);
    const auto r3 = rung_inputs(false, false, true, true);

    DegradationPlan plan = ladder.evaluate(r0);
    check(plan.rung == DegradationRung::Rung0_FullFrontier &&
              ladder.stable_rung() == DegradationRung::Rung0_FullFrontier,
          "cold start adopts the first observation");
    check(ladder.transition_count() == 0, "cold start is not a transition");

    // One Rung3 tick and straight back: a flap, not a regime.
    plan = ladder.evaluate(r3);
    check(plan.rung == DegradationRung::Rung0_FullFrontier,
          "one Rung3 tick does not move the stable rung");
    check(ladder.observed_rung() == DegradationRung::Rung3_DeterministicOps,
          "the raw observation is still visible");
    check(ladder.pending_ticks() == 1, "one pending demotion tick");
    plan = ladder.evaluate(r0);
    check(ladder.stable_rung() == DegradationRung::Rung0_FullFrontier &&
              ladder.pending_ticks() == 0,
          "flap back cancels the candidate");
    check(ladder.transition_count() == 0, "the flap caused no transition");

    // Stable change: two consecutive Rung3 ticks apply.
    ladder.evaluate(r3);
    plan = ladder.evaluate(r3);
    check(plan.rung == DegradationRung::Rung3_DeterministicOps &&
              ladder.stable_rung() == DegradationRung::Rung3_DeterministicOps,
          "two consecutive ticks apply the demotion");
    check(ladder.transition_count() == 1, "exactly one demotion");
    check(!plan.llm_dispatch_allowed && !plan.local_gpu_allowed &&
              plan.deterministic_maintenance,
          "the applied plan is the Rung3 plan, not the stale Rung0 plan");

    // One good tick is not enough to promote, and a flap resets the candidate.
    ladder.evaluate(r0);
    check(ladder.stable_rung() == DegradationRung::Rung3_DeterministicOps,
          "one good tick does not promote");
    ladder.evaluate(r3);
    check(ladder.stable_rung() == DegradationRung::Rung3_DeterministicOps,
          "flap back keeps the stable rung");

    int ticks = 0;
    while (ladder.stable_rung() != DegradationRung::Rung0_FullFrontier && ticks < 32) {
        plan = ladder.evaluate(r0);
        ++ticks;
        if (ladder.stable_rung() != DegradationRung::Rung0_FullFrontier) {
            check(plan.rung == DegradationRung::Rung3_DeterministicOps,
                  "the plan stays Rung3 while promotion is pending");
        }
    }
    check(ladder.stable_rung() == DegradationRung::Rung0_FullFrontier,
          "a stable improvement applies");
    check(ticks == static_cast<int>(policy.promote_ticks),
          "promotion needed exactly promote_ticks ticks");
    check(ladder.transition_count() == 2, "exactly one promotion");
    check(plan.llm_dispatch_allowed && plan.local_gpu_allowed,
          "the applied plan is the Rung0 plan again");

    // Rung4 follows the same filter, and once applied it is fail-safe.
    HystereticDegradationLadder disk;
    disk.evaluate(r0);
    disk.evaluate(rung_inputs(true, true, false, true));
    check(disk.stable_rung() == DegradationRung::Rung0_FullFrontier,
          "one disk tick does not quiesce");
    plan = disk.evaluate(rung_inputs(true, true, false, true));
    check(plan.rung == DegradationRung::Rung4_SafeQuiesce && !plan.writes_allowed,
          "two disk ticks quiesce writes");
}

// ---------------------------------------------------------------- cut-wire --
// Hysteresis is only real if removing the band makes the same input flap.
// R0,R3,R0,R3,... is the canonical one-tick alternating sequence: with the
// shipped asymmetric policy the stable rung never leaves R0, while a zero band
// applies every observation and oscillates on every tick.  This is the
// cut-wire for the hysteresis: if the thresholds were both 0 the second check
// below would fail.
std::string rung_sequence_text(const std::vector<DegradationRung>& seq) {
    std::string out;
    for (DegradationRung rung : seq) {
        if (!out.empty()) out += ',';
        out += cyber::control::degradation_rung_name(rung);
    }
    return out;
}

void hysteresis_band_zero_oscillates() {
    const auto r0 = rung_inputs(true, true, true, true);
    const auto r3 = rung_inputs(false, false, true, true);

    // $CYBER_HYSTERESIS_ZERO_BAND forces the shipped ladder onto a zero band so
    // the cut-wire can be demonstrated red without editing the product default.
    const RungHysteresisPolicy shipped_policy =
        std::getenv("CYBER_HYSTERESIS_ZERO_BAND") != nullptr ? RungHysteresisPolicy{0, 0}
                                                             : RungHysteresisPolicy{};
    HystereticDegradationLadder shipped(shipped_policy);
    HystereticDegradationLadder zero_band(RungHysteresisPolicy{0, 0});

    std::vector<DegradationRung> shipped_seq;
    std::vector<DegradationRung> zero_seq;
    shipped_seq.push_back(shipped.evaluate(r0).rung);   // cold start adopts R0
    zero_seq.push_back(zero_band.evaluate(r0).rung);
    for (int i = 0; i < 6; ++i) {
        const DegradationInputs& in = (i % 2 == 0) ? r3 : r0;
        shipped_seq.push_back(shipped.evaluate(in).rung);
        zero_seq.push_back(zero_band.evaluate(in).rung);
    }

    const std::vector<DegradationRung> expected_zero = {
        DegradationRung::Rung0_FullFrontier,     DegradationRung::Rung3_DeterministicOps,
        DegradationRung::Rung0_FullFrontier,     DegradationRung::Rung3_DeterministicOps,
        DegradationRung::Rung0_FullFrontier,     DegradationRung::Rung3_DeterministicOps,
        DegradationRung::Rung0_FullFrontier,
    };
    const std::vector<DegradationRung> expected_shipped(7, DegradationRung::Rung0_FullFrontier);

    check(shipped_seq == expected_shipped,
          "shipped band keeps the alternating sequence stable at Rung0: seq=" +
              rung_sequence_text(shipped_seq));
    check(zero_seq == expected_zero,
          "cut-wire: a zero band oscillates on the same sequence: seq=" +
              rung_sequence_text(zero_seq));
    check(shipped.transition_count() == 0,
          "stable sequence causes no rung transitions");
    check(zero_band.transition_count() == 6,
          "zero-band sequence transitions on every tick");
}

// ---------------------------------------------------------------- group 6 --
// The viability stop is derived from hardware/declared ceiling, never the
// historical 250/200 pair when a real envelope is available.
void declared_ceiling_envelope() {
    using cyber::hardware::HardwareCaps;
    using cyber::hardware::HwField;

    HardwareCaps blind;
    blind.mark_nodata(HwField::TotalRam);

    const ViabilityEnvelope env = cyber::control::derive_viability_envelope(blind, 8.0);
    check(env.basis.rfind("NODATA:", 0) != 0,
          "a declared 8 GiB ceiling yields a measured envelope");
    check(std::fabs(env.rss_ceiling_mib - 4096.0) < 1e-9,
          "8 GiB declared => 4096 MiB stop (half of the declared ceiling)");
    check(std::fabs(env.rss_trim_mib - 0.8 * 4096.0) < 1e-6,
          "trim is 80 % of the derived stop");

    ViabilityState probe;
    probe.rss_mib = 400.0;
    check(ViabilityKernel(env).check(probe).admissible,
          "400 MiB is admitted under the declared-ceiling envelope");

    // Control: the historical hardcoded kernel, exactly as it shipped.
    ViabilityKernel historical;
    const auto rejected = historical.check(probe);
    check(!rejected.admissible && rejected.violated_constraint == "RSS_CEILING",
          "the old hardcoded 250 MiB kernel refuses the same 400 MiB probe");

    // The absolute floor still wins on a machine smaller than it.
    const ViabilityEnvelope tiny = cyber::control::derive_viability_envelope(blind, 0.25);
    check(tiny.rss_ceiling_mib == cyber::control::kMinRssCeilingMib,
          "the 250 MiB floor wins below it");
    check(!ViabilityKernel(tiny).check(probe).admissible,
          "a tiny envelope still refuses 400 MiB");

    // Real hardware + the declared ceiling: the stop follows the documented
    // derivation, so it is not the hardcoded pair on any normal host.
    const HardwareCaps real = cyber::hardware::detect_hardware();
    const ViabilityEnvelope real_env =
        cyber::control::derive_viability_envelope(real, 8.0);
    if (real.field_measured(HwField::TotalRam) && real.total_ram_bytes > 0) {
        const double total_mib =
            static_cast<double>(real.total_ram_bytes) / (1024.0 * 1024.0);
        const double expected =
            std::max(cyber::control::kMinRssCeilingMib,
                     std::min(0.5 * total_mib * (1.0 - 0.10), 8192.0));
        check(std::fabs(real_env.rss_ceiling_mib - expected) < 1e-6,
              "real hardware + declared ceiling matches the documented derivation");
        if (expected > cyber::control::kRssCeilingMib) {
            check(real_env.rss_ceiling_mib != cyber::control::kRssCeilingMib,
                  "the derived stop is not the hardcoded 250 MiB");
            check(real_env.rss_trim_mib != cyber::control::kRssTrimMib,
                  "the derived trim is not the hardcoded 200 MiB");
        }
    } else {
        check(real_env.basis.rfind("NODATA:", 0) == 0,
              "an unmeasurable real host reports a NODATA basis");
    }
}

// ---------------------------------------------------------------- group 7 --
// Unreadable /proc metrics fail closed: EMERGENCY band and a typed NODATA
// refusal, never a default ceiling that admits work.
void unreadable_proc_fail_closed() {
    HystereticMemoryGovernor gov(simulated_host(8 * kGib), 0.0);

    GovernorProbeSnapshot good;
    good.m1_measured = true;
    good.m2_measured = true;
    good.rss_anon_bytes = 1 * kMib;
    good.mem_total_bytes = 8 * kGib;
    good.mem_available_bytes = 8 * kGib;
    gov.step_from_probe(good, 0);

    std::string refusal;
    check(gov.admit_lane(1 * kMib, 0, 8, 0, &refusal),
          "a measured probe admits a small lane");
    check(gov.p_emg_bytes() > 0, "a measured probe establishes P_emg");

    // /proc/self/status unreadable: no RSS measurement.
    GovernorProbeSnapshot no_m1 = good;
    no_m1.m1_measured = false;
    const GovernorProbeSnapshot out1 = gov.step_from_probe(no_m1, 0);
    check(out1.band == MemoryBand::EMERGENCY && gov.band() == MemoryBand::EMERGENCY,
          "unreadable /proc/self/status is EMERGENCY");
    check(!gov.admit_lane(1 * kMib, 0, 8, 0, &refusal) &&
              refusal == "NODATA:envelope-unreadable",
          "an unreadable m1 refuses with NODATA:envelope-unreadable even with a stale P_emg");
    check(gov.p_emg_bytes() > 0,
          "the last measured P_emg is kept for telemetry, not trusted for admission");

    // /proc/meminfo unreadable on a fresh governor: no ceiling is invented.
    HystereticMemoryGovernor fresh(simulated_host(8 * kGib), 0.0);
    GovernorProbeSnapshot no_m2;
    no_m2.m1_measured = true;
    no_m2.m2_measured = false;
    no_m2.mem_total_bytes = 8 * kGib;
    const GovernorProbeSnapshot out2 = fresh.step_from_probe(no_m2, 0);
    check(out2.band == MemoryBand::EMERGENCY, "unreadable /proc/meminfo is EMERGENCY");
    check(fresh.p_emg_bytes() == 0, "no ceiling is invented from an unreadable probe");
    check(!fresh.admit_lane(1 * kMib, 0, 8, 0, &refusal) &&
              refusal == "NODATA:envelope-unreadable",
          "an unreadable m2 refuses admission rather than assuming a ceiling");
}

// ---------------------------------------------------------------- group 8 --
// U14 wiring: the governor consumes an injected sysfs tree and the local
// concurrency cap is a function of the measured temperature - full at 62 C,
// stepdown at 74 C, GPU withdrawn at the 76 C hard lockout.
void thermal_governor_concurrency_differential() {
    using cyber::control::CyberneticGovernor;
    using cyber::control::FastReflexSample;

    const std::string base = (g_scratch.path() / "u14_gov_sysfs").string();
    std::error_code ec;
    fs::remove_all(base, ec);
    const auto make_tree = [&](const char* name, const char* milli_c) {
        const std::string root = base + "/" + name;
        const fs::path path =
            fs::path(root) / "class/drm/card0/device/hwmon/hwmon0/temp1_input";
        fs::create_directories(path.parent_path(), ec);
        std::ofstream out(path);
        out << milli_c << "\n";
        return root;
    };
    const std::string root62 = make_tree("t62", "62000");
    const std::string root74 = make_tree("t74", "74000");
    const std::string root76 = make_tree("t76", "76000");

    CyberneticGovernor gov;
    FastReflexSample s;
    s.lambda_seal_per_hour = 4.0;
    s.l_target_hours       = 2.0; // floor(4 * 2) = 8

    const auto eval_at = [&](const std::string& root) {
        setenv("CYBER_SYSFS_ROOT", root.c_str(), 1);
        cyber::hardware::reset_thermal_energy_state();
        return gov.evaluate_band1(s);
    };

    const auto d62 = eval_at(root62);
    check(d62.wip_cap == 8, "62 C keeps the full WIP cap (8)");
    const auto d74 = eval_at(root74);
    check(d74.wip_cap == 4, "74 C proactive stepdown drops the WIP cap to 4");
    check(d74.wip_cap < d62.wip_cap, "the 74 C cap is strictly below the 62 C cap");
    const auto d76 = eval_at(root76);
    check(d76.engage_quiet_hours_offload, "76 C hard lockout withdraws local GPU work");
    unsetenv("CYBER_SYSFS_ROOT");

    std::printf("  governor thermal: 62C cap=%u  74C cap=%u  76C gpu_off=%d\n",
                d62.wip_cap, d74.wip_cap, d76.engage_quiet_hours_offload ? 1 : 0);
}

// CW_30_19 cut-wire: the viability envelope is derived from the host, and the
// hysteresis both demotes fast and promotes slow.
void case_derived_viability_and_tess_hysteresis() {
    derived_viability_and_tess_hysteresis();
    hysteretic_emergency_and_recovery();
    hysteresis_band_zero_oscillates();
}

// U17 quiet-hours drain executor: Rung1 plans lmstudio.unload_local.  With no
// executor registered that task is a TYPED gap (NODATA:task-unwired), never a
// silent success; a registered Network executor runs exactly once at Rung1 and
// is cut-wired at Rung3.  This is the dispatch contract the daemon's real
// executor is registered into.
void u17_unload_local_executor() {
    const auto quiet = cyber::control::probe_degradation_inputs(/*cloud_ok=*/true, 22);
    check(!quiet.local_gpu_allowed, "22:00 blocks the local GPU");

    DegradationLadder unwired;
    const DegradationPlan plan = unwired.evaluate(quiet);
    check(plan.rung == DegradationRung::Rung1_CloudSleepMode, "22:00 + cloud is Rung1");
    bool planned = false;
    for (const auto& task : plan.deterministic_tasks) {
        if (task == "lmstudio.unload_local") planned = true;
    }
    check(planned, "Rung1 plans lmstudio.unload_local");

    const auto gap = unwired.run(plan, 1);
    check(gap.counters.maintenance_tasks_run == 0, "an unwired unload runs nothing");
    bool typed_gap = false;
    for (const auto& skipped : gap.skipped) {
        if (skipped.rfind("lmstudio.unload_local:NODATA:task-unwired", 0) == 0) typed_gap = true;
    }
    check(typed_gap, "an unwired unload is a typed NODATA gap, not a pass");

    DegradationLadder wired;
    int unloads = 0;
    wired.register_task("lmstudio.unload_local", MaintenanceTaskClass::Network,
                        [&](std::string*) {
                            ++unloads;
                            return true;
                        });
    const auto receipt = wired.run(plan, 2);
    check(unloads == 1, "Rung1 runs the registered unload exactly once");
    check(receipt.counters.network_calls == 1, "the unload is one network call");
    check(receipt.counters.maintenance_tasks_run == 1, "the unload is counted as run");

    // Same hour, cloud down: Rung3 forbids network dispatch, so the executor
    // must not run even if a plan names it.
    const auto night = cyber::control::probe_degradation_inputs(/*cloud_ok=*/false, 22);
    DegradationPlan r3 = wired.evaluate(night);
    check(r3.rung == DegradationRung::Rung3_DeterministicOps, "22:00 without cloud is Rung3");
    r3.deterministic_tasks = {"lmstudio.unload_local"};
    const auto cut = wired.run(r3, 3);
    check(unloads == 1, "Rung3 never dispatches the unload");
    bool cut_wired = false;
    for (const auto& skipped : cut.skipped) {
        if (skipped.rfind("lmstudio.unload_local:U17-forbids-network", 0) == 0) cut_wired = true;
    }
    check(cut_wired, "Rung3 cut-wires the unload as a network task");
}

struct NamedTest {
    const char* name;
    void (*run)();
};

const NamedTest kTests[] = {
    {"derived_viability_and_tess_hysteresis", case_derived_viability_and_tess_hysteresis},
    {"hysteretic_emergency_and_recovery", hysteretic_emergency_and_recovery},
    {"rung3_zero_net_zero_gpu", rung3_zero_net_zero_gpu},
    {"rung_truth_table_all_16", rung_truth_table_all_16},
    {"rung_hysteresis_one_tick_flap", rung_hysteresis_one_tick_flap},
    {"hysteresis_band_zero_oscillates", hysteresis_band_zero_oscillates},
    {"declared_ceiling_envelope", declared_ceiling_envelope},
    {"unreadable_proc_fail_closed", unreadable_proc_fail_closed},
    {"thermal_governor_concurrency_differential", thermal_governor_concurrency_differential},
    {"u17_unload_local_executor", u17_unload_local_executor},
};

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--case") case_name = argv[i + 1];
    }

    if (!case_name.empty()) {
        for (const NamedTest& t : kTests) {
            if (case_name != t.name) continue;
            g_passed = 0;
            g_failed = 0;
            t.run();
            if (g_failed == 0) {
                std::cout << "PASS:" << case_name << "\n";
                return 0;
            }
            std::cerr << "RED:governor:" << case_name << "\n";
            return 1;
        }
        std::cerr << "[FAIL] unknown --case " << case_name << "\n";
        return 2;
    }

    derived_viability_and_tess_hysteresis();
    hysteretic_emergency_and_recovery();
    rung3_zero_net_zero_gpu();
    rung_truth_table_all_16();
    rung_hysteresis_one_tick_flap();
    hysteresis_band_zero_oscillates();
    declared_ceiling_envelope();
    unreadable_proc_fail_closed();
    thermal_governor_concurrency_differential();
    u17_unload_local_executor();

    std::cout << "governor: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
