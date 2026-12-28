#pragma once

/*
 * U38 - Live speculative counterfactual tape simulator (Plan 31, CW_31_16).
 * Lane P31-L12.7, Appendix R.
 * ======================================================================
 *
 * Replays a recorded event tape against a candidate plan (tunables, lane
 * budget, injected failures) without touching hardware, cloud quota, the GPU
 * or the disk.  It is a deterministic discrete-event model:
 *
 *   0 LLM tokens   - no model, provider or network call is made.
 *   0 disk writes  - the tape is an in-memory value; nothing is opened.
 *   deterministic  - the outcome depends only on the scenario value, never
 *                    on wall-clock time, thread count, hash iteration order
 *                    or floating-point contraction (-ffp-contract=off).
 *
 * Time and work:
 *   - `SimEvent::at_ns` is the arrival time on the synthetic timeline, in
 *     nanoseconds, and must be read as monotone (a tape that goes backwards
 *     is clamped to `now`, never reordered).
 *   - one work unit is one lane-microsecond.  `lanes` lanes serve
 *     `lanes * dt_ns / 1000` work units during `dt_ns`.
 *
 * Queue model:
 *   - arrivals append work to a FCFS backlog;
 *   - when the backlog exceeds `backlog_cap` (tunable, default 8192 work
 *     units) an adaptive plan (default) delegates the overflow to Rung-3
 *     deterministic ops, which is elastic and therefore deadlock-free;
 *   - a fixed-admission plan (`admission_adaptive = 0`) stalls at the cap and
 *     counts a deadlock per overflowing arrival.  That is the cut-wire's
 *     non-vacuity control: a broken scheduler must be rejected, not passed.
 *
 * Injection semantics:
 *   - `inject_cloud_outage` selects `DegradationRung::Rung3_DeterministicOps`:
 *     provider calls cost zero dollars (local deterministic ops) while still
 *     consuming local joules, and the backlog spill is always elastic, so the
 *     deadlock count stays 0.
 *   - `inject_thermal_spike` halves the admitted lane budget (floor 1), which
 *     lowers served throughput and raises energy per served work unit.
 *
 * `SimOutcome::outcome_sha256` is a receipt over the exact scenario (every
 * field of every tape event, the semantic tunables, the injections) and the
 * computed 5-axis point plus counters.  Two replays of one tape are
 * bit-identical; a one-field tape change changes the receipt.
 *
 * `peak_rss_mib` is the modeled live-set high-water mark:
 * `peak_backlog * work_bytes / MiB`, where `work_bytes` (tunable, default
 * 4096) is the resident footprint of one queued work unit.  It is a model of
 * the simulator's memory demand, not a measurement of this process's RSS.
 *
 * The U11 `.zst` tape decoder is a producer-side adapter (replay_tape.hpp);
 * this lane takes the already-decoded in-memory tape, so no file is read.
 */

#include "cyber/pareto_governor.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::sim {

enum class SimEventKind : uint8_t {
    Tick = 1,
    Seal = 2,
    ProviderCall = 3,
    LaneAdmit = 4,
    ThermalSample = 5,
};

const char* sim_event_kind_name(SimEventKind kind) noexcept;

/* One decoded tape record.  Unused fields stay at their defaults and are
 * still part of the scenario receipt. */
struct SimEvent {
    uint64_t      at_ns{0};       // arrival time on the synthetic timeline
    SimEventKind  kind{SimEventKind::Tick};
    uint32_t      work{1};        // lane-microseconds demanded
    uint32_t      lanes{0};       // lane hint for LaneAdmit (0 = no change)
    uint32_t      latency_us{0};  // observed provider latency (SLA input)
    double        usd{0.0};       // cloud dollars charged by this event
    double        joules{0.0};    // local energy attributed to this event
    double        quality{0.0};   // seal quality in [0, 1]
};

/* In-memory tape.  `name` is provenance only; it is bound into the receipt. */
struct SimTape {
    std::string           name;
    std::vector<SimEvent> events;
};

enum class DegradationRung : uint8_t {
    Rung0_FullCloud = 0,
    Rung1_CachedCloud = 1,
    Rung2_LocalGpu = 2,
    Rung3_DeterministicOps = 3,
};

const char* rung_name(DegradationRung rung) noexcept;

struct SimScenario {
    SimTape                      tape;
    std::map<std::string, double> candidate_tunables;
    uint32_t                     simulated_lanes{4};
    bool                         inject_cloud_outage{false};
    bool                         inject_thermal_spike{false};
};

struct SimOutcome {
    control::FiveAxisPoint predicted_pareto;
    uint32_t               sla_misses{0};
    uint32_t               peak_rss_mib{0};
    uint32_t               deadlocks{0};
    std::string            outcome_sha256;  // 64 lowercase hex
};

/* Rung the plan runs on.  An outage (or `cloud <= 0`) forces Rung 3. */
DegradationRung select_rung(const SimScenario& sc) noexcept;

/* Lane budget admitted before the tape is replayed.  A thermal spike halves
 * the requested budget (floor 1), never exceeding the hardware envelope. */
uint32_t admitted_lane_budget(const SimScenario& sc) noexcept;

/* Replay `sc` deterministically.  Pure: no I/O, no allocation beyond the
 * returned value, O(events) time and O(1) working state. */
SimOutcome run_counterfactual_sim(const SimScenario& sc);

/* True iff the outcome has no deadlocks and every axis is a real number.
 * A NaN axis is NODATA (for example an empty tape has no seals) and is not a
 * pass. */
bool sim_admissible(const SimOutcome& outcome) noexcept;

/* Deterministic synthetic tape for tests and tools (xorshift64* stream).
 * Same (events, seed) always yields the same tape. */
SimTape make_synthetic_tape(uint64_t events = 2000, uint64_t seed = 1);

} // namespace cyber::sim
