#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/*
 * First-class Runtime Fleet Control Plane (Plan 31 §8 L8.1, Appendix E.1).
 *
 * Cures the Dec 14-15 multi-agent failure modes:
 *   FM01 Blind Parent        -> fleet_list() enumerates every lane record.
 *   FM02 Ghost-Slots         -> Reserved -> Live only through confirm_launch()
 *                               with a non-empty session_id; sweep() reaps a
 *                               Reserved slot that never got a launch receipt.
 *   FM03 Stale-Running       -> part-level heartbeats + hang_ttl sweep.
 *   FM11 Zero-Diff Telemetry -> per-lane diff_files/added/deleted accounting.
 *   FM05 ODR collisions      -> check_header_promotion() cross-TU gate.
 *
 * Persistence: the default constructor is the in-memory implementation.
 * The (max_slots, db_path) constructor attaches the durable SQLite WAL store
 * from sql/migrations/fleet_supervisor_v1.sql (Plan 31 Appendix I.1): every
 * mutation is committed through that single writer and a restart reattaches
 * the lanes an earlier process committed.
 */

namespace cyber::fleet {

/* Opaque durable backend; defined in src/control/fleet_supervisor.cpp. */
class FleetStore;

enum class LaneState : uint8_t {
    Reserved    = 0, // Slot reserved before spawn; expires in 10s without a launch receipt.
    LiveTool    = 1, // Active tool/build execution.
    LiveModel   = 2, // Waiting on an LLM stream.
    TextDone    = 3, // Ended on final assistant text part (ready to reap, NOT hung).
    Interrupted = 4, // ECONNRESET / upstream_error / cancelled -> eligible for auto-resume.
    Merged      = 5, // Verified by the parent and committed through the merge queue.
    Reaped      = 6, // Terminated and worktree cleaned.
};

const char* lane_state_name(LaneState state) noexcept;

/* A lane is live while it is spawned (or reserved) and not terminal. */
bool lane_state_is_live(LaneState state) noexcept;

struct LaneRecord {
    std::string              lane_id;
    std::string              session_id; // Mandatory launch receipt (kills Ghost-Slots).
    int32_t                  pid{-1};
    std::string              worktree_path;
    std::vector<std::string> owned_files;
    LaneState                state{LaneState::Reserved};
    uint64_t                 started_at_ns{0};
    uint64_t                 last_part_at_ns{0};
    uint32_t                 resume_attempts{0};
    uint32_t                 diff_files{0};
    uint32_t                 diff_added{0};
    uint32_t                 diff_deleted{0};
    uint64_t                 peak_rss_bytes{0};
    std::string              last_error;
};

struct FleetSweepReport {
    uint32_t live_count{0};
    uint32_t ghost_slots_reaped{0};
    uint32_t completed_reaped{0};
    uint32_t interrupted_relaunched{0};
    uint32_t hung_killed{0};
};

/* ---------------------------------------------------------------------------
 * ODR pre-merge gate (CW_31_49 / FM05).
 *
 * A promoted header is checked against the reverse-dependent TUs that include
 * it. A symbol with an external (strong) definition in more than one TU, or
 * strong in one TU and inline/template in another, violates the ODR and blocks
 * the merge. Inline/template definitions repeated across TUs are legal.
 * ------------------------------------------------------------------------- */

struct OdrTuSymbols {
    std::string              tu_path;
    std::vector<std::string> defined_symbols; // External (strong) definitions.
    std::vector<std::string> inline_symbols;  // inline/template/vague-linkage definitions.
};

struct OdrCollision {
    std::string              symbol;
    std::vector<std::string> tus; // TUs defining the symbol incompatibly.
};

enum class OdrVerdict : uint8_t {
    Pass      = 0,
    Collision = 1,
    NoData    = 2,
};

struct OdrCheckResult {
    OdrVerdict               verdict{OdrVerdict::Pass};
    std::string              header_path;
    /* "PASS" | "RED:odr-collision" | "NODATA:parse-error" */
    std::string              reason{"PASS"};
    std::vector<OdrCollision> collisions;

    bool ok() const noexcept { return verdict == OdrVerdict::Pass; }
};

class FleetSupervisor {
public:
    explicit FleetSupervisor(uint32_t max_slots = 24) noexcept;

    /* Durable variant: attach the SQLite WAL store at db_path, apply the
     * idempotent fleet_supervisor_v1 migration and reattach every lane an
     * earlier process committed. */
    FleetSupervisor(uint32_t max_slots, std::string db_path);
    ~FleetSupervisor();
    FleetSupervisor(const FleetSupervisor&) = delete;
    FleetSupervisor& operator=(const FleetSupervisor&) = delete;
    FleetSupervisor(FleetSupervisor&&) noexcept;
    FleetSupervisor& operator=(FleetSupervisor&&) noexcept;

    /* Reserve a slot. File ownership must be disjoint from every non-terminal
     * lane unless ast_crdt_enabled (U25 proves commutativity instead).
     * err_out receives a typed reason on refusal. */
    std::optional<std::string> reserve_lane(std::string_view lane_id,
                                           const std::vector<std::string>& owned_files,
                                           uint64_t now_ns,
                                           bool ast_crdt_enabled,
                                           std::string* err_out = nullptr);

    /* Atomic launch receipt: Reserved -> LiveModel. An empty session_id is a
     * hard refusal (no session_id => no live launch). */
    bool confirm_launch(std::string_view lane_id, std::string_view session_id,
                        int32_t pid, std::string_view worktree_path, uint64_t now_ns);

    /* Part-level heartbeat. Distinguishes active tool vs completed text vs
     * interruption. Refused for unknown or terminal lanes. */
    bool record_part_heartbeat(std::string_view lane_id, LaneState new_state,
                               uint64_t now_ns, uint64_t rss_bytes,
                               std::string_view err_msg = "");

    /* Reap ghost slots (> ghost_ttl Reserved), reap TextDone, auto-resume
     * Interrupted up to max_resumes, then reap with a typed reason, and turn
     * silent live lanes into Interrupted after hang_ttl. */
    FleetSweepReport sweep(uint64_t now_ns,
                           uint64_t ghost_ttl_ns = 10'000'000'000ULL,
                           uint64_t hang_ttl_ns  = 900'000'000'000ULL,
                           uint32_t max_resumes = 3);

    /* Live runtime enumeration (Blind Parent cure). With a WAL store attached
     * this reads fleet_lanes from SQLite; otherwise it returns the in-memory
     * lane records. */
    std::vector<LaneRecord> fleet_list() const;

    /* Free slots; 0 means at capacity. */
    uint32_t open_slot_count() const noexcept;

    /* Per-lane `git diff --numstat` accounting (REQ-31-14). */
    bool record_diff_accounting(std::string_view lane_id, uint32_t files,
                                uint32_t added, uint32_t deleted);

    /* Cross-TU ODR gate for a promoted header. */
    static OdrCheckResult check_header_promotion(
        std::string_view header_path, const std::vector<OdrTuSymbols>& reverse_tus);

    /* Lane-scoped variant: the same verdict, recorded in fleet_odr_checks when
     * a WAL store is attached. */
    OdrCheckResult check_header_promotion(std::string_view lane_id,
                                          std::string_view header_path,
                                          const std::vector<OdrTuSymbols>& reverse_tus,
                                          uint64_t now_ns);

private:
    uint32_t                   max_slots_{24};
    std::vector<LaneRecord>    lanes_;
    std::unique_ptr<FleetStore> store_;
};

} // namespace cyber::fleet
