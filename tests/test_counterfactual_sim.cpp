/* U38 Counterfactual Tape Simulator cut-wire tests (Plan 31, CW_31_16).
 *
 * Cases:
 *   replay_parity_and_outage : the same tape replayed twice is bit-identical
 *                              (and a `threads` hint changes nothing); a
 *                              cloud outage selects Rung3, lowers
 *                              usd_per_seal and keeps 0 deadlocks.
 *   tape_sensitivity         : a one-field tape change and a one-bit double
 *                              change each change outcome_sha256.
 *   rss_bound_long_tape      : a 200k-event tape stays under the 64 MiB
 *                              envelope and is admissible, while a fixed-cap
 *                              broken scheduler deadlocks and is rejected and
 *                              the RSS metric is not a constant.
 *   thermal_spike_reduces_lanes : a thermal spike strictly lowers the
 *                              admitted lane budget and never raises speed.
 *   rung_contract            : outage/cloud tunable force Rung3; names are stable.
 *   u11_tape_replay          : the same tape recorded once through the real U11
 *                              zstd replay tape and replayed twice yields
 *                              bit-identical outcome_sha256 (and the same
 *                              receipt as the in-memory tape).
 */

#include "cyber/counterfactual_sim.hpp"

#include "cyber/replay_tape.hpp"

#include "scratch_root.hpp"

#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace {

test_support::ScratchRoot g_scratch;

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                                \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)      \
                      << "\n";                                                          \
            ++g_failed;                                                                 \
            return false;                                                               \
        }                                                                               \
    } while (0)

using cyber::sim::DegradationRung;
using cyber::sim::SimEvent;
using cyber::sim::SimEventKind;
using cyber::sim::SimScenario;
using cyber::sim::SimTape;
using cyber::sim::admitted_lane_budget;
using cyber::sim::make_synthetic_tape;
using cyber::sim::run_counterfactual_sim;
using cyber::sim::rung_name;
using cyber::sim::select_rung;
using cyber::sim::sim_admissible;

bool test_replay_parity_and_outage() {
    SimScenario base;
    base.tape            = make_synthetic_tape(4000, 11);
    base.simulated_lanes = 4;

    const auto first  = run_counterfactual_sim(base);
    const auto second = run_counterfactual_sim(base);
    CHECK(first.outcome_sha256.size() == 64, "outcome_sha256 is not a 64-hex receipt");
    CHECK(first.outcome_sha256 == second.outcome_sha256,
          "two replays of the same tape diverged (RED:sim-nondeterministic)");
    CHECK(first.deadlocks == 0, "adaptive plan deadlocked");
    CHECK(sim_admissible(first), "adaptive plan is not admissible");

    /* The thread count is a hint, not an arithmetic input. */
    SimScenario threaded = base;
    threaded.candidate_tunables["threads"] = 8.0;
    const auto parallel = run_counterfactual_sim(threaded);
    CHECK(parallel.outcome_sha256 == first.outcome_sha256,
          "outcome depends on the thread count hint");

    /* Rung-3 shift under a cloud outage. */
    SimScenario outage = base;
    outage.inject_cloud_outage = true;
    const auto out = run_counterfactual_sim(outage);

    CHECK(select_rung(outage) == DegradationRung::Rung3_DeterministicOps,
          "outage did not select Rung3");
    CHECK(std::string_view(rung_name(select_rung(outage))) == "Rung3_DeterministicOps",
          "Rung3 name is not stable");
    CHECK(out.deadlocks == 0, "outage introduced a deadlock");
    CHECK(sim_admissible(out), "outage outcome is not admissible");
    CHECK(std::isfinite(first.predicted_pareto.usd_per_seal),
          "baseline usd_per_seal is NODATA (tape has no seals)");
    CHECK(out.predicted_pareto.usd_per_seal < first.predicted_pareto.usd_per_seal,
          "outage did not lower usd_per_seal");
    CHECK(out.outcome_sha256 != first.outcome_sha256,
          "outage scenario did not change the receipt");

    /* Rung3 is elastic by construction: even a candidate plan that asks for a
     * partial spill (or a tiny backlog cap) cannot deadlock an outage. */
    SimScenario hostile = outage;
    hostile.candidate_tunables["spill_rate"]  = 0.0;
    hostile.candidate_tunables["backlog_cap"] = 64.0;
    const auto hostile_out = run_counterfactual_sim(hostile);
    CHECK(hostile_out.deadlocks == 0, "outage deadlocked under a partial-spill plan");
    CHECK(sim_admissible(hostile_out), "outage outcome is not admissible under hostile tunables");

    std::cout << "  baseline usd/seal=" << first.predicted_pareto.usd_per_seal
              << " outage usd/seal=" << out.predicted_pareto.usd_per_seal
              << " rung=" << rung_name(select_rung(outage))
              << " deadlocks=" << out.deadlocks << "\n";

    ++g_passed;
    return true;
}

bool test_tape_sensitivity() {
    SimScenario sc;
    sc.tape            = make_synthetic_tape(512, 3);
    sc.simulated_lanes = 4;

    const auto before = run_counterfactual_sim(sc);

    /* Literally one byte: flip the low byte of one event's latency field. */
    {
        const std::array<uint8_t, 4> bytes =
            std::bit_cast<std::array<uint8_t, 4>>(sc.tape.events[7].latency_us);
        std::array<uint8_t, 4> flipped = bytes;
        flipped[0] ^= 0x01u;
        sc.tape.events[7].latency_us = std::bit_cast<uint32_t>(flipped);
        CHECK((std::bit_cast<std::array<uint8_t, 4>>(sc.tape.events[7].latency_us) !=
               bytes),
              "one-byte mutation did not change the field");
    }
    const auto after_work = run_counterfactual_sim(sc);
    CHECK(before.outcome_sha256 != after_work.outcome_sha256,
          "a one-byte tape change did not change outcome_sha256");

    /* One-bit change in a floating-point field. */
    const double q = sc.tape.events[9].quality;
    sc.tape.events[9].quality = std::nextafter(q, 1.0);
    const auto after_bit = run_counterfactual_sim(sc);
    CHECK(after_bit.outcome_sha256 != after_work.outcome_sha256,
          "a one-bit double change did not change outcome_sha256");

    /* Re-running the mutated tape is still deterministic. */
    const auto again = run_counterfactual_sim(sc);
    CHECK(again.outcome_sha256 == after_bit.outcome_sha256,
          "mutated tape replay diverged");

    ++g_passed;
    return true;
}

bool test_rss_bound_long_tape() {
    SimScenario sc;
    sc.tape            = make_synthetic_tape(200000, 7);
    sc.simulated_lanes = 4;

    const auto ok = run_counterfactual_sim(sc);
    CHECK(ok.peak_rss_mib <= 64, "long tape exceeded the 64 MiB modeled envelope");
    CHECK(ok.deadlocks == 0, "adaptive long tape deadlocked");
    CHECK(sim_admissible(ok), "adaptive long tape is not admissible");

    /* Non-vacuity: a fixed-admission scheduler with a small cap stalls, and
     * the simulator must reject it rather than report a clean pass. */
    SimScenario broken = sc;
    broken.candidate_tunables["admission_adaptive"] = 0.0;
    broken.candidate_tunables["backlog_cap"]        = 512.0;
    const auto bad = run_counterfactual_sim(broken);
    CHECK(bad.deadlocks > 0, "broken fixed-cap scheduler produced no deadlocks");
    CHECK(!sim_admissible(bad), "broken fixed-cap scheduler was not rejected");

    /* The RSS axis is sensitive, not a hard-coded constant. */
    SimScenario huge = sc;
    huge.candidate_tunables["backlog_cap"] = 1000000.0;
    const auto big = run_counterfactual_sim(huge);
    CHECK(big.peak_rss_mib > 64, "RSS metric is insensitive to the backlog cap");

    std::cout << "  rss ok=" << ok.peak_rss_mib << " MiB  broken=" << bad.peak_rss_mib
              << " MiB deadlocks=" << bad.deadlocks << "  huge=" << big.peak_rss_mib
              << " MiB\n";

    ++g_passed;
    return true;
}

bool test_thermal_spike_reduces_lanes() {
    SimScenario base;
    base.tape            = make_synthetic_tape(3000, 5);
    base.simulated_lanes = 8;

    SimScenario hot = base;
    hot.inject_thermal_spike = true;

    CHECK(admitted_lane_budget(hot) < admitted_lane_budget(base),
          "thermal spike did not reduce the admitted lane budget");
    CHECK(admitted_lane_budget(base) == 8, "baseline lane budget is wrong");
    CHECK(admitted_lane_budget(hot) == 4, "thermal lane budget is not half");

    const auto cool_out = run_counterfactual_sim(base);
    const auto hot_out  = run_counterfactual_sim(hot);
    CHECK(hot_out.deadlocks == 0, "thermal spike introduced a deadlock");
    CHECK(hot_out.predicted_pareto.seals_per_hour <=
              cool_out.predicted_pareto.seals_per_hour,
          "thermal spike did not lower or hold throughput");

    std::cout << "  cool lanes=" << admitted_lane_budget(base)
              << " speed=" << cool_out.predicted_pareto.seals_per_hour
              << "  hot lanes=" << admitted_lane_budget(hot)
              << " speed=" << hot_out.predicted_pareto.seals_per_hour << "\n";

    ++g_passed;
    return true;
}

bool test_rung_contract() {
    SimScenario sc;
    sc.tape            = make_synthetic_tape(64, 9);
    sc.simulated_lanes = 4;

    CHECK(select_rung(sc) == DegradationRung::Rung0_FullCloud, "default is not Rung0");

    sc.candidate_tunables["cloud"] = 0.0;
    CHECK(select_rung(sc) == DegradationRung::Rung3_DeterministicOps,
          "cloud=0 did not select Rung3");

    sc.candidate_tunables["cloud"] = 1.0;
    sc.inject_cloud_outage         = true;
    CHECK(select_rung(sc) == DegradationRung::Rung3_DeterministicOps,
          "outage did not override cloud=1");

    /* An empty tape has no seals: the per-seal axes are NODATA (NaN), not a
     * fabricated zero, and that is not a pass. */
    SimScenario empty;
    empty.tape            = make_synthetic_tape(0, 1);
    empty.simulated_lanes = 4;
    const auto empty_out = run_counterfactual_sim(empty);
    CHECK(std::isnan(empty_out.predicted_pareto.usd_per_seal),
          "empty tape fabricated a usd_per_seal instead of NODATA");
    CHECK(!sim_admissible(empty_out), "empty tape was accepted as a pass");

    ++g_passed;
    return true;
}

/* Field-wise little-endian codec for SimEvent: no padding bytes, so the
 * recorded payload is fully determined by the event's fields. */
void put_u64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xffu));
}
void put_u32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xffu));
}
void put_f64(std::vector<uint8_t>& out, double v) { put_u64(out, std::bit_cast<uint64_t>(v)); }

std::vector<uint8_t> encode_sim_event(const SimEvent& e) {
    std::vector<uint8_t> out;
    out.reserve(45);
    put_u64(out, e.at_ns);
    out.push_back(static_cast<uint8_t>(e.kind));
    put_u32(out, e.work);
    put_u32(out, e.lanes);
    put_u32(out, e.latency_us);
    put_f64(out, e.usd);
    put_f64(out, e.joules);
    put_f64(out, e.quality);
    return out;
}

bool decode_sim_event(const std::vector<uint8_t>& bytes, SimEvent& e) {
    if (bytes.size() != 45) return false;
    std::size_t p = 0;
    auto u64 = [&]() {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(bytes[p++]) << (8 * i);
        return v;
    };
    auto u32 = [&]() {
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(bytes[p++]) << (8 * i);
        return v;
    };
    e.at_ns      = u64();
    e.kind       = static_cast<SimEventKind>(bytes[p++]);
    e.work       = u32();
    e.lanes      = u32();
    e.latency_us = u32();
    e.usd        = std::bit_cast<double>(u64());
    e.joules     = std::bit_cast<double>(u64());
    e.quality    = std::bit_cast<double>(u64());
    return true;
}

bool test_u11_tape_replay() {
    using cyber::replay::ReplayTape;
    using cyber::replay::TapeEventKind;

    if (!ReplayTape::zstd_available()) {
        std::cout << "  NODATA:zstd-unavailable (U11 tape leg skipped)\n";
        ++g_passed;
        return true;
    }

    SimScenario base;
    base.tape            = make_synthetic_tape(2000, 21);
    base.simulated_lanes = 4;
    const auto direct    = run_counterfactual_sim(base);

    const std::filesystem::path path = g_scratch.path() / "u38_counterfactual_tape.zst";
    std::string err;
    {
        ReplayTape out;
        CHECK(out.open_record(path, &err), ("open_record failed: " + err).c_str());
        for (const SimEvent& e : base.tape.events) {
            const std::vector<uint8_t> bytes = encode_sim_event(e);
            CHECK(out.write_event(TapeEventKind::ClockRead, bytes, &err),
                  ("write_event failed: " + err).c_str());
        }
        CHECK(out.close(&err), ("tape close failed: " + err).c_str());
    }

    auto replay_into = [&](SimTape& tape) -> bool {
        ReplayTape in;
        if (!in.open_replay(path, UINT64_MAX, &err)) {
            std::cerr << "[FAIL] open_replay: " << err << "\n";
            return false;
        }
        while (true) {
            auto got = in.next_event(TapeEventKind::ClockRead);
            if (!got) break; /* NODATA:tape-exhausted */
            SimEvent e;
            if (!decode_sim_event(*got, e)) return false;
            tape.events.push_back(e);
        }
        return true;
    };

    /* The tape digest binds the tape name, so both replays carry the original. */
    SimTape first;
    SimTape second;
    first.name  = base.tape.name;
    second.name = base.tape.name;
    CHECK(replay_into(first), "first U11 tape replay failed");
    CHECK(replay_into(second), "second U11 tape replay failed");
    CHECK(first.events.size() == base.tape.events.size(), "U11 tape replay lost events");

    SimScenario r1 = base;
    SimScenario r2 = base;
    r1.tape        = first;
    r2.tape        = second;
    const auto o1  = run_counterfactual_sim(r1);
    const auto o2  = run_counterfactual_sim(r2);
    CHECK(o1.outcome_sha256 == o2.outcome_sha256,
          "two U11 tape replays are not bit-identical");
    CHECK(o1.outcome_sha256 == direct.outcome_sha256,
          "the U11 tape replay changed the outcome receipt");

    std::cout << "  u11 tape events=" << first.events.size()
              << " outcome=" << o1.outcome_sha256.substr(0, 16) << "\n";
    ++g_passed;
    return true;
}

} // namespace

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--case") {
            only = argv[i + 1];
            break;
        }
    }

    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"replay_parity_and_outage", test_replay_parity_and_outage},
        {"tape_sensitivity", test_tape_sensitivity},
        {"rss_bound_long_tape", test_rss_bound_long_tape},
        {"thermal_spike_reduces_lanes", test_thermal_spike_reduces_lanes},
        {"rung_contract", test_rung_contract},
        {"u11_tape_replay", test_u11_tape_replay},
    };

    std::cout << "=== U38 Counterfactual Tape Simulator (CW_31_16) ===\n";
    bool ran = false;
    for (const auto& c : cases) {
        if (!only.empty() && only != c.name) continue;
        c.fn();
        ran = true;
    }
    if (!only.empty() && !ran) {
        std::cout << "NODATA:unknown-case " << only << "\n";
        return 2;
    }

    std::cout << "\nTest groups passed: " << g_passed << " / " << (g_passed + g_failed)
              << "\n";
    return g_failed == 0 ? 0 : 1;
}
