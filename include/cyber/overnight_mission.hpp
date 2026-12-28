#pragma once

/*
 * W24 - Long-Horizon Overnight Unattended Mission Governance with VoI Escalation
 * (Plan 31 §7.11, lane P31-L13.3, `L2/L8 -> L5`, Wave 13).
 *
 * A mission is a charter (wall/dollar/energy/upgrade/escalation envelopes) plus
 * a tape of synthetic-clock events.  The governor is a pure function of that
 * pair: no wall clock, no randomness, no network, no GPU, no filesystem.  Every
 * decision is a typed disposition and every sealed claim is anchored to a
 * receipt the governor independently re-verifies (producer != judge).
 *
 * Invariants enforced here, not by caller discipline:
 *
 *   - Sleep zone. Between 21:00 and 09:00 local, a local-GPU task never runs.
 *     The window is defined once, by `cyber::fleet::quiet_hours_at`, shared with
 *     the U17 degradation ladder.  `strict_sleep_zone=false` exists only as a
 *     negative control so a test can prove the guard is what prevents the load.
 *   - Budgets are hard. `spent_usd <= max_cloud_usd` and
 *     `spent_kwh <= max_energy_kwh` hold for every run; a task that would cross
 *     a line is refused, never partially charged.
 *   - Cloud money gone -> the U17 ladder is queried with `cloud_ok=false`; in
 *     the sleep window that is `Rung3_DeterministicOps` (zero LLM calls), and
 *     deterministic maintenance keeps running for free.
 *   - Irreversible forks park into U18 cards. Parking a branch never stops
 *     iteration, so sibling branches on the same tape still progress.  At most
 *     `max_blocking_escalations` cards are active at once; beyond that a card is
 *     still recorded (pending) but not raised as a blocking escalation.
 *   - The MorningDigestReceipt cites only receipts that verified.  A goal whose
 *     declared digest does not match its payload is refuted, never sealed, and
 *     never appears in `sealed_receipt_shas`.
 *
 * Everything a receipt claims is reproducible: re-running the same tape (in
 * any process) yields the same dispositions, the same rung transitions and a
 * bit-identical `digest_sha256`.
 */

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/independent_verify.hpp"
#include "cyber/pipeline.hpp" /* cyber::control::DegradationRung (U17 ladder) */

namespace cyber::control {

/* Hard envelopes for one unattended mission.  Defaults are the Plan 31 §7.11
 * shape: an 8h night, 25 USD of cloud, 2 kWh, 3 self-upgrades and 2 blocking
 * escalations. */
struct OvernightBudget {
    uint64_t max_wall_s{28800};            /* e.g. 8h-72h */
    double   max_cloud_usd{25.0};
    double   max_energy_kwh{2.0};
    uint32_t max_self_upgrades{3};
    uint32_t max_blocking_escalations{2};  /* U18 hard interrupt cap */
    bool     strict_sleep_zone{true};      /* 21:00-09:00 zero local GPU */
};

/* The signed mission charter.  `start_epoch_s` is a synthetic Unix time and
 * `tz_offset_s` the local offset, so the sleep window is a pure function of
 * (charter, elapsed seconds) - no host clock is ever read. */
struct MissionCharter {
    std::string     mission_id;
    uint64_t        start_epoch_s{0};
    int32_t         tz_offset_s{0};
    OvernightBudget budget;
};

enum class MissionTaskKind : uint8_t {
    Deterministic = 0,   /* CPU-only, no socket, no GPU: legal at every rung */
    CloudInference = 1,  /* network + dollars */
    LocalGpu = 2,        /* local GPU: forbidden in the sleep window */
    SelfUpgrade = 3,     /* commit or roll back one self-upgrade */
    IrreversibleFork = 4,/* U18 VoI escalation: always parked, never blocks */
    ImmuneAudit = 5,     /* U34 verdict (anchored when a receipt is supplied) */
    GoalRefute = 6,      /* an oracle/operator refutation of a goal */
};

const char* mission_task_kind_name(MissionTaskKind kind) noexcept;

enum class MissionDisposition : uint8_t {
    Executed = 0,          /* ran and its receipt (if any) verified */
    ParkedSleepZone = 1,   /* local GPU refused inside [21:00, 09:00) */
    ParkedBudget = 2,      /* dollar / energy / upgrade envelope exhausted */
    ParkedRung = 3,        /* U17 rung forbids this class (e.g. Rung3 network) */
    ParkedEscalation = 4,  /* U18 card raised as an active blocking escalation */
    ParkedEscalationCap=5, /* U18 card recorded, but the blocking cap is full */
    ParkedWallBudget = 6,  /* event lies outside max_wall_s */
    ReceiptRejected = 7,   /* ran (or claimed) but the receipt did not verify */
    RolledBack = 8,        /* self-upgrade rolled back */
};

const char* mission_disposition_name(MissionDisposition disposition) noexcept;

/* One entry of the mission tape.  A goal-bearing event (`goal_id` non-empty or
 * a fork) is one unit of the MorningDigest goal counters.  `receipt_sha256` is
 * the producer's declaration; the governor recomputes it from `receipt_payload`
 * and never trusts the declaration. */
struct MissionEvent {
    uint64_t         at_s{0};       /* elapsed seconds since mission start */
    std::string      event_id;
    std::string      branch_id;     /* sibling DAG branch */
    MissionTaskKind  kind{MissionTaskKind::Deterministic};
    std::string      goal_id;
    double           cost_usd{0.0}; /* cloud dollars (cloud events only) */
    double           energy_kwh{0.0};
    std::string      receipt_payload;
    std::string      receipt_sha256; /* declared by the producer */
    std::string      producer;       /* receipt producer identity */
    bool             upgrade_rolled_back{false};
    std::string      immune_verdict; /* U34 verdict for ImmuneAudit events */
    std::string      note;           /* typed refutation / operator reason */
};

struct MissionEventOutcome {
    std::string         event_id;
    std::string         branch_id;
    MissionTaskKind     kind{MissionTaskKind::Deterministic};
    MissionDisposition  disposition{MissionDisposition::Executed};
    std::string         detail;         /* typed token, never prose-only */
    std::string         card_id;        /* U18 card for parked forks */
    std::string         receipt_sha256; /* accepted (independently recomputed) */
};

struct RungTransition {
    uint64_t         at_s{0};
    DegradationRung  rung{DegradationRung::Rung0_FullFrontier};
    std::string      reason;
};

/* The Morning Executive Digest.  It is receipt-anchored: `sealed_receipt_shas`
 * is exactly the set of independently recomputed digests of `sealed_receipts`,
 * and `digest_sha256` is a canonical hash over every field below (except
 * itself). */
struct MorningDigestReceipt {
    std::string mission_id;
    uint32_t    goals_sealed{0};
    uint32_t    goals_parked{0};
    uint32_t    goals_refuted{0};
    uint32_t    self_upgrades_committed{0};
    uint32_t    self_upgrades_rolled_back{0};
    double      spent_usd{0.0};
    double      spent_kwh{0.0};
    std::vector<std::string> sealed_receipt_shas;
    std::vector<std::string> pending_u18_card_ids;
    std::string immune_audit_status; /* U34 verdict (or NODATA:<reason>) */
    std::string digest_sha256;

    /* Extension: the envelopes behind sealed_receipt_shas, so a verifier can
     * replay them instead of trusting the list.  Not part of digest_sha256. */
    std::vector<cyber::metrology::ReceiptEnvelope> sealed_receipts;
};

/* Everything one run produced: the digest plus the auditable trace. */
struct MissionRun {
    MorningDigestReceipt            digest;
    std::vector<MissionEventOutcome> outcomes;
    std::vector<RungTransition>     rung_transitions;
    DegradationRung                 final_rung{DegradationRung::Rung0_FullFrontier};

    std::string tape_sha256;
    uint32_t    gpu_loads_total{0};
    uint32_t    gpu_loads_in_sleep_zone{0}; /* must be 0 with strict_sleep_zone */
    uint32_t    gpu_refused_sleep_zone{0};
    uint32_t    cloud_calls{0};
    uint32_t    cloud_refused_budget{0};
    uint32_t    deterministic_ops{0};
    uint32_t    escalations_raised{0};
    uint32_t    escalations_active_peak{0};
    uint32_t    parked_forks{0};
    bool        strict_sleep_zone{true};
};

/* Deterministic mission governor.  One instance may run many tapes; it keeps no
 * mutable state between runs. */
class OvernightMissionGovernor {
public:
    explicit OvernightMissionGovernor(MissionCharter charter);

    MissionRun run(std::span<const MissionEvent> tape) const;

    const MissionCharter& charter() const noexcept { return charter_; }

private:
    MissionCharter charter_;
};

/* The sleep window is [21:00, 09:00) local: true for hours 21..23 and 0..8. */
bool is_local_sleep_hour(int local_hour_24) noexcept;

/* Local hour for a synthetic instant: ((start + tz + elapsed) mod 86400) / 3600. */
int local_hour_at(uint64_t start_epoch_s, int32_t tz_offset_s, uint64_t at_s) noexcept;

/* Canonical, length-prefixed encoding hashed by digest_sha256. */
std::string canonical_digest_bytes(const MorningDigestReceipt& digest);

/* Stable one-line-per-field JSON for operator surfaces (not hashed). */
std::string morning_digest_json(const MorningDigestReceipt& digest);

/* True only when digest_sha256 matches the canonical bytes AND every sealed
 * receipt replays as Valid under the independent L5 judge identity AND the
 * sealed digest list is exactly the envelopes' recomputed digests.  `why` (when
 * non-null) receives the first typed failure reason. */
bool verify_morning_digest(const MorningDigestReceipt& digest, std::string* why = nullptr);

/* Durable tape codec (W24 checkpoints): one event <-> length-prefixed bytes. */
std::vector<uint8_t> encode_mission_event(const MissionEvent& event);
std::optional<MissionEvent> decode_mission_event(std::span<const uint8_t> bytes);

/* SHA-256 over the canonical encoding of every event, in tape order. */
std::string mission_tape_sha256(std::span<const MissionEvent> tape);

} // namespace cyber::control
