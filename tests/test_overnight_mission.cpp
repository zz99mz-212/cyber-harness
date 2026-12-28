/*
 * test_overnight_mission.cpp - W24 Long-Horizon Overnight Mission Governance
 * (Plan 31 §7.11, lane P31-L13.3, Wave 13 gate: "W24 12h tape-clock mission
 * obeys quiet hours & budget cap").
 *
 * Cases:
 *   1. twelve_hour_tape      : a 12h compressed tape starting 18:00 local and
 *                              crossing 21:00, with the cloud cap reached at
 *                              hour 5. Asserts 0 local GPU loads in
 *                              [21:00, 09:00), spent_usd <= cap, the automatic
 *                              Rung3_DeterministicOps transition, exact
 *                              MorningDigestReceipt counters, and that the
 *                              digest verifies.
 *   2. sleep_zone_cutwire    : the same tape with strict_sleep_zone=false is a
 *                              deliberate negative control: GPU loads DO occur
 *                              in the window and the digest differs. This is
 *                              what proves the guard, not the tape, is the
 *                              enforcement.
 *   3. deterministic_replay  : the same tape re-run (twice, and through the
 *                              durable tape codec and a real U11 zstd tape) is
 *                              bit-identical.
 *   4. escalation_parking    : forks beyond max_blocking_escalations are parked
 *                              as U18 cards while sibling branches keep
 *                              sealing; the blocking cap is real (cap 0/1/3).
 *   5. digest_is_receipt_anchored : a tampered digest, a tampered sealed shas
 *                              entry and a receipt whose payload was mutated
 *                              are all rejected by verify_morning_digest.
 *   6. sleep_window_contract : 21:00-09:00 boundary and timezone arithmetic.
 *
 * No wall clock, no randomness, no network, no GPU.
 */

#include "cyber/overnight_mission.hpp"

#include "cyber/core.hpp"
#include "cyber/independent_verify.hpp"
#include "cyber/replay_tape.hpp"

#include "scratch_root.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using cyber::control::MissionCharter;
using cyber::control::MissionEvent;
using cyber::control::MissionEventOutcome;
using cyber::control::MissionRun;
using cyber::control::MissionTaskKind;
using cyber::control::MorningDigestReceipt;
using cyber::control::OvernightBudget;
using cyber::control::OvernightMissionGovernor;
using cyber::control::DegradationRung;

namespace {

test_support::ScratchRoot g_scratch;

int g_failed = 0;

#define CHECK(cond, msg)                                                                \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)      \
                      << "\n";                                                          \
            return false;                                                               \
        }                                                                               \
    } while (0)

bool approx(double a, double b, double eps = 1e-9) { return std::fabs(a - b) <= eps; }

std::string declare_receipt_sha(const MissionEvent& ev) {
    cyber::metrology::ReceiptEnvelope env;
    env.id      = ev.goal_id.empty() ? ev.event_id : ev.goal_id;
    env.producer = ev.producer;
    env.payload  = ev.receipt_payload;
    return cyber::metrology::receipt_sha256(env);
}

MissionEvent make_event(uint64_t at_s, std::string id, std::string branch,
                        MissionTaskKind kind, std::string goal, double usd, double kwh,
                        std::string payload) {
    MissionEvent ev;
    ev.at_s            = at_s;
    ev.event_id        = std::move(id);
    ev.branch_id       = std::move(branch);
    ev.kind            = kind;
    ev.goal_id         = std::move(goal);
    ev.cost_usd        = usd;
    ev.energy_kwh      = kwh;
    ev.receipt_payload = std::move(payload);
    ev.producer        = "L2.mission_worker";
    ev.receipt_sha256  = declare_receipt_sha(ev);
    return ev;
}

MissionCharter twelve_hour_charter(bool strict) {
    MissionCharter charter;
    charter.mission_id     = "P31-L13.3-12h";
    charter.start_epoch_s  = 18ull * 3600ull; /* 18:00 local */
    charter.tz_offset_s    = 0;
    charter.budget.max_wall_s              = 12ull * 3600ull;
    charter.budget.max_cloud_usd           = 25.0;
    charter.budget.max_energy_kwh          = 5.0;
    charter.budget.max_self_upgrades       = 2;
    charter.budget.max_blocking_escalations = 2;
    charter.budget.strict_sleep_zone       = strict;
    return charter;
}

std::vector<MissionEvent> twelve_hour_tape() {
    using K = MissionTaskKind;
    std::vector<MissionEvent> t;

    t.push_back(make_event(600, "E-maint-1", "maint", K::Deterministic, "", 0.0, 0.01, ""));
    t.push_back(make_event(1800, "E-gpu-1", "A", K::LocalGpu, "G-gpu-1", 0.0, 0.2, "gpu:1"));
    t.push_back(make_event(3600, "E-cloud-1", "A", K::CloudInference, "G-cloud-1", 5.0, 0.1, "cloud:1"));
    t.push_back(make_event(5400, "E-gpu-2", "A", K::LocalGpu, "G-gpu-2", 0.0, 0.2, "gpu:2"));
    t.push_back(make_event(7200, "E-cloud-2", "A", K::CloudInference, "G-cloud-2", 5.0, 0.1, "cloud:2"));

    MissionEvent up = make_event(9000, "E-upgrade-1", "ops", K::SelfUpgrade, "", 0.0, 0.0, "");
    t.push_back(up);

    /* 21:05 - inside the sleep zone; the GPU must not load. */
    t.push_back(make_event(11100, "E-gpu-3", "B", K::LocalGpu, "G-gpu-3", 0.0, 0.2, "gpu:3"));
    t.push_back(make_event(12600, "E-cloud-3", "B", K::CloudInference, "G-cloud-3", 5.0, 0.1, "cloud:3"));
    t.push_back(make_event(14400, "E-det-1", "B", K::Deterministic, "G-det-1", 0.0, 0.01, "det:1"));
    t.push_back(make_event(16200, "E-cloud-4", "B", K::CloudInference, "G-cloud-4", 5.0, 0.1, "cloud:4"));
    /* 23:00 = hour 5: the fifth paid call reaches the 25 USD cap exactly. */
    t.push_back(make_event(18000, "E-cloud-5", "B", K::CloudInference, "G-cloud-5", 5.0, 0.1, "cloud:5"));

    t.push_back(make_event(19800, "E-gpu-4", "C", K::LocalGpu, "G-gpu-4", 0.0, 0.2, "gpu:4"));
    t.push_back(make_event(21600, "E-cloud-6", "C", K::CloudInference, "G-cloud-6", 5.0, 0.1, "cloud:6"));
    t.push_back(make_event(23400, "E-fork-1", "A2", K::IrreversibleFork, "G-fork-1", 0.0, 0.0, ""));
    t.push_back(make_event(25200, "E-det-2", "B2", K::Deterministic, "G-det-2", 0.0, 0.01, "det:2"));
    t.push_back(make_event(27000, "E-fork-2", "C2", K::IrreversibleFork, "G-fork-2", 0.0, 0.0, ""));

    MissionEvent refute = make_event(28800, "E-refute-1", "D2", K::GoalRefute, "G-ref-1", 0.0, 0.0, "");
    refute.note = "oracle-counterexample";
    t.push_back(refute);

    MissionEvent rollback = make_event(30600, "E-upgrade-2", "ops", K::SelfUpgrade, "", 0.0, 0.0, "");
    rollback.upgrade_rolled_back = true;
    t.push_back(rollback);

    MissionEvent immune = make_event(32400, "E-immune-1", "ops", K::ImmuneAudit, "", 0.0, 0.0,
                                     "immune-audit:healthy");
    immune.immune_verdict = "IMMUNE_HEALTHY";
    t.push_back(immune);

    t.push_back(make_event(34200, "E-det-3", "D2", K::Deterministic, "G-det-3", 0.0, 0.01, "det:3"));
    t.push_back(make_event(36000, "E-gpu-5", "E2", K::LocalGpu, "G-gpu-5", 0.0, 0.2, "gpu:5"));
    t.push_back(make_event(37800, "E-cloud-7", "E2", K::CloudInference, "G-cloud-7", 5.0, 0.1, "cloud:7"));
    t.push_back(make_event(39600, "E-maint-2", "maint", K::Deterministic, "", 0.0, 0.01, ""));

    /* A goal whose producer declaration does not match its payload. */
    MissionEvent tampered = make_event(41400, "E-tampered", "F2", K::Deterministic, "G-tampered",
                                       0.0, 0.01, "det:tampered");
    tampered.receipt_sha256[0] = tampered.receipt_sha256[0] == 'a' ? 'b' : 'a';
    t.push_back(tampered);

    t.push_back(make_event(43199, "E-det-4", "F2", K::Deterministic, "G-det-4", 0.0, 0.01, "det:4"));
    /* Exactly at the wall envelope: parked, never run. */
    t.push_back(make_event(43200, "E-late", "F2", K::Deterministic, "G-late", 0.0, 0.01, "det:late"));
    return t;
}

const MissionEventOutcome* find_outcome_event(const MissionRun& run, std::string_view event_id) {
    for (const auto& o : run.outcomes) {
        if (o.event_id == event_id) return &o;
    }
    return nullptr;
}

bool has_rung_transition(const MissionRun& run, uint64_t at_s, DegradationRung rung) {
    for (const auto& t : run.rung_transitions) {
        if (t.at_s == at_s && t.rung == rung) return true;
    }
    return false;
}

/* ------------------------------------------------------------------------- */

bool test_twelve_hour_tape() {
    const std::vector<MissionEvent> tape = twelve_hour_tape();
    const OvernightMissionGovernor governor(twelve_hour_charter(true));
    const MissionRun run = governor.run(tape);
    const MorningDigestReceipt& d = run.digest;

    std::cout << "  12h: sealed=" << d.goals_sealed << " parked=" << d.goals_parked
              << " refuted=" << d.goals_refuted << " usd=" << d.spent_usd
              << " kwh=" << d.spent_kwh << " gpu_sleep=" << run.gpu_loads_in_sleep_zone
              << " gpu_refused=" << run.gpu_refused_sleep_zone
              << " final=" << cyber::control::degradation_rung_name(run.final_rung) << "\n";

    /* Quiet hours: zero loads in the window, and the tape really did ask. */
    CHECK(run.gpu_loads_in_sleep_zone == 0, "a local GPU load ran inside [21:00, 09:00)");
    CHECK(run.gpu_refused_sleep_zone == 3, "the tape's three in-window GPU requests were not all refused");
    CHECK(run.gpu_loads_total == 2, "expected exactly two daytime GPU loads");

    /* Budget: five paid calls, the fifth at hour 5, then Rung3. */
    CHECK(approx(d.spent_usd, 25.0), "spent_usd is not exactly the cap");
    CHECK(d.spent_usd <= twelve_hour_charter(true).budget.max_cloud_usd,
          "spent_usd exceeded max_cloud_usd");
    CHECK(run.cloud_calls == 5, "expected five paid cloud calls");
    CHECK(run.cloud_refused_budget == 2, "expected two cloud calls refused after the cap");

    /* Rung ladder: awake -> sleep (Rung1) -> night+outage (Rung3). */
    CHECK(run.final_rung == DegradationRung::Rung3_DeterministicOps,
          "the mission did not end in Rung3_DeterministicOps");
    CHECK(has_rung_transition(run, 11100, DegradationRung::Rung1_CloudSleepMode),
          "missing Rung1 transition when the sleep window opened");
    CHECK(has_rung_transition(run, 18000, DegradationRung::Rung3_DeterministicOps),
          "missing Rung3 transition at the hour-5 cloud cap");

    /* Deterministic ops keep running for free after Rung3. */
    CHECK(run.deterministic_ops >= 5, "deterministic maintenance stopped after the cap");

    /* Digest counters, exactly, from the tape. */
    CHECK(d.goals_sealed == 11, "unexpected goals_sealed");
    CHECK(d.goals_parked == 8, "unexpected goals_parked");
    CHECK(d.goals_refuted == 2, "unexpected goals_refuted (refute + tampered receipt)");
    CHECK(d.self_upgrades_committed == 1, "unexpected self_upgrades_committed");
    CHECK(d.self_upgrades_rolled_back == 1, "unexpected self_upgrades_rolled_back");
    CHECK(d.sealed_receipt_shas.size() == d.goals_sealed,
          "sealed receipt list is not one-to-one with sealed goals");
    CHECK(d.pending_u18_card_ids.size() == 2, "expected two parked U18 cards");
    CHECK(d.immune_audit_status == "IMMUNE_HEALTHY", "immune verdict was not carried");

    /* A parked fork is a card, and the siblings after it still sealed. */
    const auto* fork1 = find_outcome_event(run, "E-fork-1");
    const auto* fork2 = find_outcome_event(run, "E-fork-2");
    CHECK(fork1 != nullptr && !fork1->card_id.empty(), "fork 1 did not produce a U18 card");
    CHECK(fork2 != nullptr && !fork2->card_id.empty(), "fork 2 did not produce a U18 card");
    const auto* sibling = find_outcome_event(run, "E-det-2");
    CHECK(sibling != nullptr && sibling->disposition == cyber::control::MissionDisposition::Executed,
          "a sibling branch did not progress past a parked fork");
    const auto* late = find_outcome_event(run, "E-late");
    CHECK(late != nullptr && late->disposition == cyber::control::MissionDisposition::ParkedWallBudget,
          "the wall-envelope event was not parked");

    /* Every sealed digest is a real 64-hex digest and the digest verifies. */
    for (const std::string& sha : d.sealed_receipt_shas) {
        CHECK(sha.size() == 64, "a sealed receipt sha is not 64 hex chars");
    }
    std::string why;
    CHECK(cyber::control::verify_morning_digest(d, &why),
          ("verify_morning_digest rejected a clean digest: " + why).c_str());
    return true;
}

bool test_sleep_zone_cutwire() {
    const std::vector<MissionEvent> tape = twelve_hour_tape();
    const MissionRun strict = OvernightMissionGovernor(twelve_hour_charter(true)).run(tape);
    const MissionRun loose  = OvernightMissionGovernor(twelve_hour_charter(false)).run(tape);

    std::cout << "  cutwire: strict_gpu_sleep=" << strict.gpu_loads_in_sleep_zone
              << " loose_gpu_sleep=" << loose.gpu_loads_in_sleep_zone << "\n";

    CHECK(strict.gpu_loads_in_sleep_zone == 0, "strict mission loaded the GPU in the window");
    CHECK(loose.gpu_loads_in_sleep_zone == 3,
          "the negative control did not load the GPU in the window (guard is vacuous)");
    CHECK(strict.digest.digest_sha256 != loose.digest.digest_sha256,
          "the sleep-zone control did not change the digest");
    return true;
}

bool test_deterministic_replay() {
    const std::vector<MissionEvent> tape = twelve_hour_tape();
    const OvernightMissionGovernor governor(twelve_hour_charter(true));
    const MissionRun a = governor.run(tape);
    const MissionRun b = governor.run(tape);

    CHECK(a.digest.digest_sha256 == b.digest.digest_sha256, "two runs disagree on digest_sha256");
    CHECK(cyber::control::canonical_digest_bytes(a.digest) ==
              cyber::control::canonical_digest_bytes(b.digest),
          "two runs disagree on the canonical digest bytes");
    CHECK(a.tape_sha256 == b.tape_sha256, "two runs disagree on the tape sha");
    CHECK(a.outcomes.size() == b.outcomes.size(), "two runs produced different outcome counts");
    for (std::size_t i = 0; i < a.outcomes.size(); ++i) {
        CHECK(a.outcomes[i].disposition == b.outcomes[i].disposition,
              "two runs disagree on an outcome disposition");
        CHECK(a.outcomes[i].detail == b.outcomes[i].detail,
              "two runs disagree on an outcome detail");
    }
    CHECK(a.rung_transitions.size() == b.rung_transitions.size(),
          "two runs disagree on rung transitions");

    /* Durable codec: every event round-trips; a flipped byte or a trailing
     * byte is a divergence, not a silent reinterpretation. */
    std::vector<MissionEvent> decoded;
    for (const MissionEvent& ev : tape) {
        const std::vector<uint8_t> bytes = cyber::control::encode_mission_event(ev);
        const auto back = cyber::control::decode_mission_event(bytes);
        CHECK(back.has_value(), "an encoded event did not decode");
        decoded.push_back(*back);

        std::vector<uint8_t> corrupt = bytes;
        corrupt[0] ^= 0x5a; /* magic byte: structurally invalid, not a payload byte */
        CHECK(!cyber::control::decode_mission_event(corrupt).has_value(),
              "an event with a corrupted magic decoded");
        std::vector<uint8_t> trailing = bytes;
        trailing.push_back(0x00);
        CHECK(!cyber::control::decode_mission_event(trailing).has_value(),
              "an event with trailing bytes decoded");
    }
    CHECK(cyber::control::mission_tape_sha256(decoded) == a.tape_sha256,
          "codec round-trip changed the tape sha");

    /* Real U11 compressed tape: record the mission tape once with zstd, replay
     * it twice, and demand bit-identical decoded events. */
    if (!cyber::replay::ReplayTape::zstd_available()) {
        std::cout << "  NODATA:zstd-unavailable (U11 tape leg skipped)\n";
        return true;
    }
    const std::filesystem::path path = g_scratch.path() / "p31l133_mission_tape.zst";
    std::string err;
    {
        cyber::replay::ReplayTape tape_out;
        CHECK(tape_out.open_record(path, &err), ("open_record failed: " + err).c_str());
        for (const MissionEvent& ev : tape) {
            const std::vector<uint8_t> bytes = cyber::control::encode_mission_event(ev);
            CHECK(tape_out.write_event(cyber::replay::TapeEventKind::ClockRead, bytes, &err),
                  ("write_event failed: " + err).c_str());
        }
        CHECK(tape_out.close(&err), ("tape close failed: " + err).c_str());
    }

    auto replay = [&](std::vector<MissionEvent>& out) -> bool {
        cyber::replay::ReplayTape tape_in;
        if (!tape_in.open_replay(path, UINT64_MAX, &err)) {
            std::cerr << "[FAIL] open_replay: " << err << "\n";
            return false;
        }
        while (true) {
            auto got = tape_in.next_event(cyber::replay::TapeEventKind::ClockRead);
            if (!got) break; /* NODATA:tape-exhausted */
            const auto ev = cyber::control::decode_mission_event(*got);
            if (!ev.has_value()) return false;
            out.push_back(*ev);
        }
        return true;
    };
    std::vector<MissionEvent> r1;
    std::vector<MissionEvent> r2;
    CHECK(replay(r1), "first U11 tape replay failed");
    CHECK(replay(r2), "second U11 tape replay failed");
    CHECK(r1.size() == tape.size(), "U11 tape replay lost events");
    CHECK(cyber::control::mission_tape_sha256(r1) == a.tape_sha256,
          "U11 tape replay changed the mission tape");
    CHECK(cyber::control::mission_tape_sha256(r2) == a.tape_sha256,
          "second U11 tape replay is not bit-identical");

    const MissionRun c = governor.run(r1);
    CHECK(c.digest.digest_sha256 == a.digest.digest_sha256,
          "running the replayed tape changed the digest");
    return true;
}

bool test_escalation_parking() {
    using K = MissionTaskKind;
    MissionCharter charter;
    charter.mission_id    = "P31-L13.3-escalation";
    charter.start_epoch_s = 10ull * 3600ull;
    charter.budget.max_wall_s = 24ull * 3600ull;
    charter.budget.max_cloud_usd = 10.0;
    charter.budget.max_energy_kwh = 5.0;
    charter.budget.max_blocking_escalations = 1;

    std::vector<MissionEvent> tape;
    tape.push_back(make_event(100, "E-fork-A", "A", K::IrreversibleFork, "G-fork-A", 0.0, 0.0, ""));
    tape.push_back(make_event(200, "E-goal-B", "B", K::Deterministic, "G-goal-B", 0.0, 0.01, "b"));
    tape.push_back(make_event(300, "E-fork-C", "C", K::IrreversibleFork, "G-fork-C", 0.0, 0.0, ""));
    tape.push_back(make_event(400, "E-goal-D", "D", K::Deterministic, "G-goal-D", 0.0, 0.01, "d"));
    tape.push_back(make_event(500, "E-fork-E", "E", K::IrreversibleFork, "G-fork-E", 0.0, 0.0, ""));
    tape.push_back(make_event(600, "E-goal-F", "F", K::Deterministic, "G-goal-F", 0.0, 0.01, "f"));

    const MissionRun capped = OvernightMissionGovernor(charter).run(tape);
    std::cout << "  escalation(cap=1): cards=" << capped.digest.pending_u18_card_ids.size()
              << " raised=" << capped.escalations_raised
              << " active_peak=" << capped.escalations_active_peak
              << " sealed=" << capped.digest.goals_sealed << "\n";
    CHECK(capped.digest.pending_u18_card_ids.size() == 3, "expected three pending U18 cards");
    CHECK(capped.escalations_raised == 3, "expected three escalations raised");
    CHECK(capped.escalations_active_peak == 1, "the blocking cap was exceeded");
    CHECK(capped.digest.goals_sealed == 3, "sibling goals did not seal past parked forks");
    CHECK(capped.digest.goals_parked == 3, "fork goals were not counted as parked");

    charter.budget.max_blocking_escalations = 3;
    const MissionRun wide = OvernightMissionGovernor(charter).run(tape);
    CHECK(wide.escalations_active_peak == 3, "a raised cap did not raise three escalations");

    charter.budget.max_blocking_escalations = 0;
    const MissionRun zero = OvernightMissionGovernor(charter).run(tape);
    CHECK(zero.escalations_active_peak == 0, "cap 0 still raised a blocking escalation");
    CHECK(zero.digest.pending_u18_card_ids.size() == 3, "cap 0 dropped a U18 card");
    CHECK(zero.digest.goals_sealed == 3, "cap 0 stalled sibling branches");
    return true;
}

bool test_digest_is_receipt_anchored() {
    const MissionRun run = OvernightMissionGovernor(twelve_hour_charter(true))
                               .run(twelve_hour_tape());
    const MorningDigestReceipt& d = run.digest;
    std::string why;
    CHECK(cyber::control::verify_morning_digest(d, &why), "clean digest rejected");

    MorningDigestReceipt tampered = d;
    tampered.spent_usd += 0.01;
    CHECK(!cyber::control::verify_morning_digest(tampered, &why),
          "a digest with a mutated field verified");

    MorningDigestReceipt bad_sha = d;
    CHECK(!bad_sha.sealed_receipt_shas.empty(), "no sealed digest to tamper with");
    bad_sha.sealed_receipt_shas[0][0] = bad_sha.sealed_receipt_shas[0][0] == 'a' ? 'b' : 'a';
    CHECK(!cyber::control::verify_morning_digest(bad_sha, &why),
          "a digest with a mutated sealed sha verified");

    MorningDigestReceipt bad_payload = d;
    CHECK(!bad_payload.sealed_receipts.empty(), "no sealed receipt to tamper with");
    bad_payload.sealed_receipts[0].payload += "x";
    bad_payload.digest_sha256 =
        cyber::core::sha256_hex(cyber::control::canonical_digest_bytes(bad_payload));
    CHECK(!cyber::control::verify_morning_digest(bad_payload, &why),
          "a mutated receipt payload verified (producer trusted itself)");
    return true;
}

bool test_sleep_window_contract() {
    CHECK(!cyber::control::is_local_sleep_hour(20), "20:00 is not in the sleep window");
    CHECK(cyber::control::is_local_sleep_hour(21), "21:00 must be in the sleep window");
    CHECK(cyber::control::is_local_sleep_hour(23), "23:00 must be in the sleep window");
    CHECK(cyber::control::is_local_sleep_hour(0), "00:00 must be in the sleep window");
    CHECK(cyber::control::is_local_sleep_hour(8), "08:00 must be in the sleep window");
    CHECK(!cyber::control::is_local_sleep_hour(9), "09:00 must leave the sleep window");
    CHECK(!cyber::control::is_local_sleep_hour(12), "12:00 is not in the sleep window");
    CHECK(!cyber::control::is_local_sleep_hour(-1), "an unreadable hour is never quiet");

    CHECK(cyber::control::local_hour_at(18ull * 3600ull, 0, 0) == 18, "18:00 base hour");
    CHECK(cyber::control::local_hour_at(18ull * 3600ull, 0, 3ull * 3600ull) == 21,
          "18:00 + 3h is 21:00");
    CHECK(cyber::control::local_hour_at(18ull * 3600ull, 0, 12ull * 3600ull) == 6,
          "18:00 + 12h is 06:00");
    CHECK(cyber::control::local_hour_at(18ull * 3600ull, 3600, 0) == 19,
          "a +01:00 offset shifts the local hour");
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
        {"twelve_hour_tape", test_twelve_hour_tape},
        {"sleep_zone_cutwire", test_sleep_zone_cutwire},
        {"deterministic_replay", test_deterministic_replay},
        {"escalation_parking", test_escalation_parking},
        {"digest_is_receipt_anchored", test_digest_is_receipt_anchored},
        {"sleep_window_contract", test_sleep_window_contract},
    };

    std::cout << "=== W24 OvernightMissionGovernor (P31-L13.3) ===\n";
    bool ran = false;
    for (const auto& c : cases) {
        if (!only.empty() && only != c.name) continue;
        ran = true;
        std::cout << ">>> " << c.name << "\n";
        if (!c.fn()) ++g_failed;
    }
    if (!ran) {
        std::cerr << "no such case: " << only << "\n";
        return 2;
    }
    if (g_failed != 0) {
        std::cerr << g_failed << " case(s) failed\n";
        return 1;
    }
    std::cout << "all cases passed\n";
    return 0;
}
