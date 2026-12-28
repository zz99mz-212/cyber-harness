#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cyber/control.hpp"
#include "cyber/core.hpp"
#include "cyber/harness_abi.h"
#include "cyber/storage.hpp"
#include "cyber/upgrade.hpp"

namespace cyber::runtime {

/* ============================================================================
 * 1. 5-Mode AST Scope Lease Manager & Stale Lease Reaper
 * ============================================================================ */

enum class LeaseMode : uint8_t {
    READ_SHARED     = 0,
    INTENT_READ     = 1,
    INTENT_WRITE    = 2,
    AST_SYMBOL_EXCL = 3,
    WHOLE_FILE_EXCL = 4
};

std::string_view lease_mode_name(LeaseMode mode) noexcept;
std::string_view lease_mode_sql_class(LeaseMode mode) noexcept; /* "SHARED" or "EXCLUSIVE" */

struct ScopeLease {
    std::string lease_id;
    std::string task_id;
    std::string scope_path;
    std::string holder_id;
    LeaseMode   mode        = LeaseMode::READ_SHARED;
    uint64_t    fence_token = 0;
    uint64_t    acquired_ns = 0;
    uint64_t    expires_ns  = 0;
};

struct LeaseAcquireResult {
    bool                      granted = false;
    ScopeLease                lease;
    std::vector<std::string>  conflicting_holders;
    std::string               reason;
};

struct ReapReport {
    uint32_t                 reaped_count = 0;
    std::vector<std::string> reaped_lease_ids;
    std::vector<std::string> reaped_task_ids;
};

class ASTScopeLeaseManager {
public:
    explicit ASTScopeLeaseManager(cyber::storage::AsyncWalWriter* wal = nullptr) noexcept;

    /* 5x5 lock mode compatibility matrix on the same scope */
    static bool modes_compatible(LeaseMode held, LeaseMode requested) noexcept;

    /* Hierarchical scope relation check (e.g., "src/a.cpp" is ancestor of "src/a.cpp::fn") */
    static bool scopes_overlap(std::string_view held_scope,
                               LeaseMode held_mode,
                               std::string_view req_scope,
                               LeaseMode req_mode) noexcept;

    LeaseAcquireResult acquire(const std::string& task_id,
                               const std::string& scope_path,
                               const std::string& holder_id,
                               LeaseMode mode,
                               uint64_t ttl_ns,
                               uint64_t now_ns = 0);

    bool renew(std::string_view lease_id, uint64_t ttl_ns, uint64_t now_ns = 0);
    bool release(std::string_view lease_id);
    uint32_t release_holder(std::string_view holder_id);

    /* Wait-for graph cycle detection across blocked holders */
    std::vector<std::vector<std::string>> detect_wait_for_cycles() const;
    bool has_wait_for_cycle() const;
    void clear_wait_edges(std::string_view holder_id);

    /* Reap expired leases from memory and SQLite scope_leases */
    ReapReport reap_expired(uint64_t now_ns = 0);

    std::optional<ScopeLease> get_lease(std::string_view lease_id) const;
    size_t   active_lease_count() const;
    uint64_t current_fence_token() const noexcept {
        return fence_counter_.load(std::memory_order_acquire);
    }

private:
    bool persist_lease_locked(const ScopeLease& lease);
    bool update_lease_expiry_locked(const ScopeLease& lease);
    bool delete_lease_locked(std::string_view lease_id);

    cyber::storage::AsyncWalWriter* wal_ = nullptr;
    mutable std::mutex              mu_;
    std::atomic<uint64_t>           fence_counter_{0};

    std::unordered_map<std::string, ScopeLease>                       leases_;
    std::unordered_map<std::string, std::unordered_set<std::string>>  wait_for_;
};

class StaleLeaseReaper {
public:
    explicit StaleLeaseReaper(ASTScopeLeaseManager& manager) noexcept
        : manager_(manager) {}

    ReapReport reap_expired(uint64_t now_ns = 0);
    uint64_t   total_reaped() const noexcept { return total_reaped_.load(std::memory_order_acquire); }

private:
    ASTScopeLeaseManager& manager_;
    std::atomic<uint64_t> total_reaped_{0};
};

/* ============================================================================
 * 2. Real Git CommitCoordinator, NCR_FILED Blocker,
 *    DisagreementAdjudicator & ReverseAnnealingReplanner
 * ============================================================================ */

struct CommitRequest {
    std::string                  commit_message;
    std::vector<std::string>     stage_paths; /* Empty => stage all changes */
    std::function<bool()>        gate_fn;     /* Optional live verification gate */
    bool                         gate_passed = true;
    bool                         clean_untracked_on_rollback = true;
};

struct CommitResult {
    bool                     committed = false;
    bool                     rolled_back = false;
    bool                     self_upgrade_touched = false;
    std::string              pre_head_sha;
    std::string              pre_tree_sha;
    std::string              post_head_sha;
    std::string              post_tree_sha;
    std::vector<std::string> touched_paths;
    std::string              error;
};

class CommitCoordinator {
public:
    explicit CommitCoordinator(std::string repo_dir,
                               cyber::storage::AsyncWalWriter* wal = nullptr,
                               cyber::core::LamportClock* clock = nullptr);

    std::string head_sha() const;
    std::string tree_sha() const;

    static bool is_self_upgrade_path(std::string_view rel_path) noexcept;

    CommitResult commit_or_rollback(const CommitRequest& req);
    bool rollback_to(std::string_view pre_head_sha, bool clean_untracked = true) const;

    const std::string& repo_dir() const noexcept { return repo_dir_; }

private:
    struct CmdOutput {
        int         exit_code = -1;
        std::string stdout_str;
        std::string stderr_str;
    };

    CmdOutput run_git(const std::vector<std::string>& args) const;
    bool      mark_pending_restart();

    std::string                     repo_dir_;
    cyber::storage::AsyncWalWriter* wal_ = nullptr;
    cyber::core::LamportClock*      clock_ = nullptr;
    cyber::core::LamportClock       fallback_clock_;
};

struct NcrBlockStatus {
    bool                     blocked = false;
    uint32_t                 open_count = 0;
    std::vector<std::string> ncr_task_ids;
};

class NcrBlocker {
public:
    explicit NcrBlocker(cyber::storage::AsyncWalWriter& wal) noexcept : wal_(wal) {}

    NcrBlockStatus check_open_ncrs() const;
    bool           blocks_transition(cyber::control::CpnTransition tr) const;

private:
    cyber::storage::AsyncWalWriter& wal_;
};

/* Deterministic DisagreementAdjudicator */
enum class AdjudicationRole : uint8_t {
    CANDIDATE = 0,
    VERIFIER  = 1,
    ARBITER   = 2
};

enum class AdjudicationOutcome : uint8_t {
    APPROVE_UNANIMOUS = 0,
    APPROVE_ADJUDICATED,
    REJECT_SELF_GRADING,
    REJECT_SAFETY_VETO,
    REJECT_VERIFIER_DISSENT,
    ESCALATE_ENGINE_A
};

std::string_view adjudication_outcome_name(AdjudicationOutcome outcome) noexcept;

struct VerdictVote {
    std::string      plane_id;
    AdjudicationRole role               = AdjudicationRole::VERIFIER;
    bool             approved           = false;
    int32_t          confidence_q16     = 65536; /* 1.0 in Q16 */
    uint32_t         crit_high_findings = 0;
    std::string      evidence_sha256;
};

struct AdjudicationResult {
    AdjudicationOutcome outcome = AdjudicationOutcome::ESCALATE_ENGINE_A;
    bool                approved = false;
    int64_t             weighted_score_q16 = 0;
    std::string         adjudication_sha256;
    std::string         reason;
};

class DisagreementAdjudicator {
public:
    static AdjudicationResult adjudicate(const std::vector<VerdictVote>& votes);
};

/* ReverseAnnealingReplanner: B4 / B5 / B6 control primitives */
enum class ReplanStrategy : uint8_t {
    AST_REDECOMPOSE = 0,
    HYPOTHESIS_PIVOT,
    SEARCH_WIDEN
};

struct B4ReplanInput {
    std::string              plan_id;
    std::string              invariant_digest;
    uint32_t                 stagnation_count = 0;
    double                   current_temp     = 0.25;
    std::vector<std::string> stalled_task_ids;
};

struct B4ReplanResult {
    bool                     triggered = false;
    double                   annealed_temp = 0.25;
    ReplanStrategy           strategy = ReplanStrategy::AST_REDECOMPOSE;
    std::vector<std::string> replan_task_ids;
    std::string              plan_sha256;
};

enum class BreakerState : uint8_t {
    CLOSED    = 0,
    OPEN      = 1,
    HALF_OPEN = 2
};

struct B5ReconnectInput {
    std::string  provider_id;
    BreakerState current_state       = BreakerState::OPEN;
    uint32_t     consecutive_errors  = 0;
    uint32_t     half_open_successes = 0;
    uint64_t     elapsed_since_trip_ms = 0;
    uint64_t     base_cooldown_ms      = 5000;
    bool         probe_ok              = false;
};

struct B5ReconnectResult {
    BreakerState next_state      = BreakerState::OPEN;
    bool         allow_traffic   = false;
    uint64_t     next_cooldown_ms = 0;
    std::string  db_state_label; /* HEALTHY | DEGRADED | CIRCUIT_OPEN */
};

struct SpeculativeBranch {
    std::string branch_id;
    bool        passed = false;
    int64_t     score_q16 = 0;
    std::string evidence_sha256;
};

struct B6BarrierInput {
    std::vector<SpeculativeBranch> branches;
    uint32_t                       min_quorum = 1;
};

struct B6BarrierResult {
    bool                     quorum_met = false;
    std::string              winner_branch_id;
    int64_t                  winner_score_q16 = 0;
    std::vector<std::string> cancelled_branch_ids;
    std::string              barrier_sha256;
};

class ReverseAnnealingReplanner {
public:
    explicit ReverseAnnealingReplanner(cyber::storage::AsyncWalWriter* wal = nullptr) noexcept
        : wal_(wal) {}

    B4ReplanResult    b4_reverse_anneal_replan(const B4ReplanInput& in) const;
    B5ReconnectResult b5_circuit_breaker_reconnect(const B5ReconnectInput& in) const;
    B6BarrierResult   b6_speculative_fanout_barrier(const B6BarrierInput& in) const;

private:
    cyber::storage::AsyncWalWriter* wal_ = nullptr;
};

/* ============================================================================
 * 3. EngineHandoffBus, TaskTriageRouter & Persistent DualEngineSupervisor
 * ============================================================================ */

struct HandoffEnvelope {
    std::string           handoff_id;
    cyber::control::Phase from_phase   = cyber::control::Phase::P3_PLAN;
    cyber::control::Phase to_phase     = cyber::control::Phase::P4_SYNTH;
    std::string           task_id;
    std::string           payload_json = "{}";
    int32_t               priority_q16 = 32768;
    uint64_t              created_ns   = 0;
};

class EngineHandoffBus {
public:
    explicit EngineHandoffBus(cyber::storage::AsyncWalWriter& wal) noexcept : wal_(wal) {}

    static std::string_view phase_sql_code(cyber::control::Phase p) noexcept;
    static cyber::control::Phase phase_from_sql_code(std::string_view code) noexcept;

    std::string publish(const HandoffEnvelope& env);

    /* Atomically claims up to max_items PENDING rows ordered by priority_q16 DESC, created_ns ASC */
    std::vector<HandoffEnvelope> drain_batch(
        uint32_t max_items,
        std::optional<cyber::control::Phase> target_phase = std::nullopt);

    bool     mark_done(std::string_view handoff_id);
    bool     mark_dead(std::string_view handoff_id);
    uint32_t pending_count() const;

private:
    cyber::storage::AsyncWalWriter& wal_;
};

enum class TriageLane : uint8_t {
    CORE_LANE    = 0,
    HARNESS_LANE = 1,
    MAINT_LANE   = 2
};

enum class BackpressureState : uint8_t {
    NORMAL    = 0,
    THROTTLED = 1,
    SHEDDING  = 2
};

struct TriageConfig {
    uint32_t soft_watermark   = 64;
    uint32_t resume_watermark = 32;
    uint32_t hard_ceiling     = 128;
    int32_t  core_weight      = 60;
    int32_t  harness_weight   = 25;
    int32_t  maint_weight     = 15;
};

struct TriageDecision {
    bool              admitted = true;
    BackpressureState pressure = BackpressureState::NORMAL;
    TriageLane        lane     = TriageLane::CORE_LANE;
    std::string       reason;
};

class TaskTriageRouter {
public:
    static constexpr uint32_t SOFT_WATERMARK   = 64;
    static constexpr uint32_t RESUME_WATERMARK = 32;
    static constexpr uint32_t HARD_CEILING     = 128;

    explicit TaskTriageRouter(TriageConfig cfg = {}) noexcept;

    TriageDecision            evaluate_admission(TriageLane lane, uint32_t current_queue_depth);
    std::optional<TriageLane> select_next_lane(bool core_ready, bool harness_ready, bool maint_ready);
    BackpressureState         pressure_state() const noexcept { return pressure_; }

private:
    TriageConfig      cfg_;
    BackpressureState pressure_ = BackpressureState::NORMAL;
    int32_t           cur_weights_[3] = {0, 0, 0};
};

/* ============================================================================
 * Quiet hours (local wall clock) and the model-provider preference chain
 * ============================================================================ */

/* Quiet hours are the half-open local window [start_hour, end_hour).
 * start > end wraps midnight (the operator's sleep zone is 21..9).
 * start == end disables the window. */
struct QuietHoursResult {
    bool quiet     = true;  /* fail-closed when the timezone cannot be resolved */
    bool resolved  = false; /* true when the tz was located and the hour computed */
    int  local_hour = -1;   /* 0..23 local hour, -1 when unresolved */
};

/* Pure: evaluates `now` in `tz` (IANA name; empty => system zone) and decides
 * whether it falls in the quiet window. No global clock is read. */
QuietHoursResult quiet_hours_at(std::chrono::system_clock::time_point now,
                                uint32_t start_hour, uint32_t end_hour,
                                std::string_view tz);

enum class ProviderKind : uint8_t {
    SubqSavant           = 0, /* SubQ Savant, cloud - allowed at all hours */
    FreeProvider         = 1, /* another configured free cloud provider */
    LmStudioLocal        = 2, /* LM Studio, local - forbidden in quiet hours */
    OfflineDeterministic = 3  /* last resort */
};

const char* provider_kind_name(ProviderKind kind) noexcept;

struct ProviderDecision {
    ProviderKind provider = ProviderKind::OfflineDeterministic;
    bool         quiet_hours = false;
    bool         local_model_allowed = false;
    /* "NODATA:local-model-forbidden-quiet-hours" when a local model was
     * requested during quiet hours; empty otherwise. */
    std::string  local_refusal_reason;
};

/* One pure decision for every model-using path. Preference order:
 *   1. SubQ Savant (cloud) when a key is available - allowed in quiet hours.
 *   2. Another configured free provider (cloud) - allowed in quiet hours.
 *   3. LM Studio (local) only OUTSIDE quiet hours and when reachable.
 *   4. Offline deterministic.
 * A local model requested during quiet hours is refused with the typed
 * reason above and never selected. Deterministic in all inputs. */
ProviderDecision resolve_provider(std::chrono::system_clock::time_point now,
                                  bool has_subq_key,
                                  bool has_free_provider,
                                  bool lmstudio_reachable,
                                  bool local_model_requested,
                                  uint32_t quiet_start_hour,
                                  uint32_t quiet_end_hour,
                                  std::string_view tz);

struct MasterOrchestratorPulse {
    uint64_t pulse_seq          = 0;
    uint64_t ts_ns              = 0;
    uint32_t active_objectives  = 0;
    uint32_t pending_handoffs   = 0;
    uint32_t reaped_leases      = 0;
    bool     quiet_hours_active = false;
    bool     pending_restart    = false;
};

struct SupervisorConfig {
    uint32_t tick_interval_ms      = 250;
    uint32_t pulse_every_ticks     = 4;
    uint32_t engine_b_batch_limit  = 8;
    /* Local-time quiet window [start, end); 21..9 wraps midnight and is the
     * operator's sleep zone. start == end disables the clock window. */
    uint32_t    quiet_hour_start_local = 21;
    uint32_t    quiet_hour_end_local   = 9;
    std::string quiet_hours_tz         = "America/Boise";
    /* Inputs to the provider preference chain (populated by the caller). */
    bool subq_key_available      = false;
    bool free_provider_available = false;
    bool lmstudio_reachable      = false;
    bool local_model_requested   = false;
    /* Injectable wall clock for deterministic tests; empty => system_clock. */
    std::function<std::chrono::system_clock::time_point()> wall_clock;
};

struct SupervisorStats {
    uint64_t ticks_executed        = 0;
    uint64_t engine_a_cycles       = 0;
    uint64_t engine_b_cycles       = 0;
    uint64_t pulses_emitted        = 0;
    uint64_t quiet_unloads         = 0;
    uint64_t heartbeats_pushed     = 0;
    uint64_t leases_reaped         = 0;
    /* Bounded RSS sampler over the daemon loop (0 = NODATA: not sampled). */
    uint64_t rss_min_kib           = 0;
    uint64_t rss_steady_kib        = 0; /* median of the samples */
    uint64_t rss_peak_kib          = 0;
    uint64_t rss_samples           = 0;
    int      last_exit_code        = 0;
};

class DualEngineSupervisor {
public:
    using EngineACallback      = std::function<void(uint64_t tick, EngineHandoffBus& bus)>;
    using EngineBCallback      = std::function<void(uint64_t tick, EngineHandoffBus& bus)>;
    using PulseCallback        = std::function<void(const MasterOrchestratorPulse& pulse)>;
    using QuietHoursPredicate  = std::function<bool(uint64_t tick)>;
    using QuietUnloadCallback  = std::function<void(uint64_t tick)>;

    DualEngineSupervisor(cyber::storage::AsyncWalWriter& wal,
                         ASTScopeLeaseManager& lease_mgr,
                         SupervisorConfig cfg = {},
                         CyberSpscRing* telemetry_ring = nullptr,
                         cyber::core::LamportClock* clock = nullptr);

    void set_engine_a_callback(EngineACallback cb) { engine_a_cb_ = std::move(cb); }
    void set_engine_b_callback(EngineBCallback cb) { engine_b_cb_ = std::move(cb); }
    void set_pulse_callback(PulseCallback cb) { pulse_cb_ = std::move(cb); }
    void set_quiet_hours_predicate(QuietHoursPredicate pred) { quiet_pred_ = std::move(pred); }
    void set_quiet_unload_callback(QuietUnloadCallback cb) { quiet_unload_cb_ = std::move(cb); }

    EngineHandoffBus& handoff_bus() noexcept { return bus_; }
    TaskTriageRouter& triage_router() noexcept { return router_; }

    /* Provider preference chain for the configured availability inputs, at
     * the injected (or system) wall clock. Deterministic. */
    ProviderDecision select_provider(bool local_model_requested) const;

    /* Persistent multi-threaded reactor loop. Returns HARNESS_RESTART_RC (42) on pending_restart=1. */
    int run_forever(std::atomic<bool>& stop_flag, uint64_t max_ticks = 0);

    SupervisorStats stats() const;

    /* Helper for setting/reading daemon_state.pending_restart */
    static bool set_pending_restart(cyber::storage::AsyncWalWriter& wal,
                                    bool pending,
                                    uint64_t lamport_seq = 0);
    static bool is_pending_restart(const cyber::storage::AsyncWalWriter& wal);

private:
    bool push_heartbeat_frame(uint32_t event_kind, uint32_t flags, int64_t metric_q16);
    bool check_quiet_hours(uint64_t tick) const;
    MasterOrchestratorPulse run_master_pulse(uint64_t pulse_seq, bool quiet_active, bool pending_restart);

    cyber::storage::AsyncWalWriter& wal_;
    ASTScopeLeaseManager&           lease_mgr_;
    StaleLeaseReaper                reaper_;
    EngineHandoffBus                bus_;
    TaskTriageRouter                router_;
    SupervisorConfig                cfg_;
    CyberSpscRing*                  ring_ = nullptr;
    cyber::core::LamportClock*      clock_ = nullptr;
    cyber::core::LamportClock       fallback_clock_;

    EngineACallback     engine_a_cb_;
    EngineBCallback     engine_b_cb_;
    PulseCallback       pulse_cb_;
    QuietHoursPredicate quiet_pred_;
    QuietUnloadCallback quiet_unload_cb_;

    mutable std::mutex stats_mu_;
    SupervisorStats    stats_{};
};

} // namespace cyber::runtime
