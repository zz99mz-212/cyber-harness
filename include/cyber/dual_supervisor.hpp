#pragma once
/*
 * Dual-engine handoff ledger, explicit 6-state Daemon Supervisor FSM, and
 * MemoryCoResidencyGovernor (Plan 30 Law 7 / F05 engine split, Plan 35 §6B).
 *
 * Engine A (research/planning) publishes tasks; Engine B (engineering) claims,
 * executes and acknowledges them over the durable EngineHandoffBus. This
 * ledger adds:
 *   - exactly-once for acknowledged work;
 *   - crash recovery (requeue_unacked());
 *   - a monotone epoch (advance_epoch()).
 *
 * SupervisorStateMachine ports the explicit 6-state FSM from
 * opencode-New-Horizons/crates/nh-daemon-supervisor/src/lib.rs with an
 * exhaustive allowed-edge table and AnyToHalted invariant.
 *
 * MemoryCoResidencyGovernor tracks local LLM residency and dynamically
 * demotes/restores daemon cache cap so combined RSS stays within budget.
 *
 * Implementation: src/control/dual_supervisor.cpp.
 */
#include "cyber/runtime.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::runtime {

/* ============================================================================
 * 1. Explicit 6-state Daemon Supervisor FSM
 *    Ported from opencode-New-Horizons/crates/nh-daemon-supervisor/src/lib.rs.
 * ============================================================================ */

enum class SupervisorState : uint8_t {
    Idle = 0,
    Attaching,
    Active,
    Draining,
    Halted,
    Indexing,
};

enum class SupervisorTransition : uint8_t {
    IdleToAttaching = 0,
    AttachingToActive,
    AttachingToIndexing,
    IndexingToActive,
    ActiveToDraining,
    DrainingToIdle,
    AnyToHalted,
};

const char* supervisor_state_name(SupervisorState state) noexcept;
const char* supervisor_transition_name(SupervisorTransition t) noexcept;

struct SupervisorTransitionError {
    SupervisorState from{SupervisorState::Idle};
    SupervisorState to{SupervisorState::Idle};
    std::string     reason; /* "RED:illegal-supervisor-transition:<from>-><to>" */
};

struct SupervisorTransitionResult {
    bool                                     ok{false};
    SupervisorState                          state{SupervisorState::Idle};
    SupervisorTransition                     transition{SupervisorTransition::AnyToHalted};
    std::optional<SupervisorTransitionError> error;
};

/* Exhaustive allowed edges matching nh-daemon-supervisor/src/lib.rs:
 *   Idle->Attaching, Attaching->Active, Attaching->Indexing,
 *   Indexing->Active, Active->Draining, Draining->Idle, Idle->Halted,
 *   plus AnyToHalted (any state -> Halted). */
const std::array<std::pair<SupervisorState, SupervisorState>, 7>&
supervisor_allowed_edges() noexcept;

bool is_valid_supervisor_transition(SupervisorState from, SupervisorState to) noexcept;

std::optional<SupervisorTransition> classify_supervisor_transition(
    SupervisorState from, SupervisorState to) noexcept;

class SupervisorStateMachine {
public:
    explicit SupervisorStateMachine(SupervisorState initial = SupervisorState::Idle) noexcept;

    SupervisorState            state() const noexcept;
    SupervisorTransitionResult transition_to(SupervisorState target);
    SupervisorTransitionResult halt(); /* AnyToHalted invariant */
    uint64_t                   transition_count() const noexcept;
    std::string                status_json() const;

private:
    mutable std::mutex mu_;
    SupervisorState    state_{SupervisorState::Idle};
    uint64_t           transitions_{0};
};

/* ============================================================================
 * 2. MemoryCoResidencyGovernor
 *    Tracks local LLM residency state and dynamically demotes/restores the
 *    daemon cache cap so combined RSS stays within budget (<= 250 MiB daemon
 *    budget by default).
 * ============================================================================ */

enum class LlmResidencyState : uint8_t {
    Unloaded = 0,
    Loading,
    Resident,
    Unloading,
};

const char* llm_residency_state_name(LlmResidencyState state) noexcept;

struct CoResidencyConfig {
    uint64_t daemon_budget_bytes{250ULL * 1024ULL * 1024ULL};          /* 250 MiB */
    uint64_t total_budget_bytes{16ULL * 1024ULL * 1024ULL * 1024ULL};  /* 16 GiB */
    uint64_t normal_cache_cap_bytes{192ULL * 1024ULL * 1024ULL};       /* 192 MiB */
    uint64_t demoted_cache_cap_bytes{32ULL * 1024ULL * 1024ULL};       /* 32 MiB */
    uint64_t daemon_base_overhead_bytes{48ULL * 1024ULL * 1024ULL};    /* 48 MiB */
    uint64_t safety_margin_bytes{512ULL * 1024ULL * 1024ULL};          /* 512 MiB */
};

struct CoResidencyDecision {
    LlmResidencyState llm_state{LlmResidencyState::Unloaded};
    uint64_t          daemon_rss_bytes{0};
    uint64_t          llm_rss_bytes{0};
    uint64_t          effective_cache_cap_bytes{0};
    bool              demoted{false};
    bool              allow_llm_load{true};
    bool              over_budget{false};
    const char*       reason{"OK:normal-cap"};
};

class MemoryCoResidencyGovernor {
public:
    explicit MemoryCoResidencyGovernor(CoResidencyConfig cfg = CoResidencyConfig{}) noexcept;

    CoResidencyDecision update(LlmResidencyState llm_state,
                               uint64_t daemon_rss_bytes,
                               uint64_t llm_rss_bytes) noexcept;

    CoResidencyDecision can_load_llm(uint64_t estimated_llm_bytes,
                                     uint64_t current_daemon_rss_bytes) const noexcept;

    uint64_t                 current_cache_cap_bytes() const noexcept;
    LlmResidencyState        llm_state() const noexcept;
    bool                     is_demoted() const noexcept;
    uint64_t                 demote_count() const noexcept;
    uint64_t                 restore_count() const noexcept;
    const CoResidencyConfig& config() const noexcept { return cfg_; }

private:
    uint64_t max_daemon_cache_cap() const noexcept;

    mutable std::mutex mu_;
    CoResidencyConfig  cfg_{};
    LlmResidencyState  llm_state_{LlmResidencyState::Unloaded};
    uint64_t           current_cache_cap_bytes_{0};
    bool               demoted_{false};
    uint64_t           demote_count_{0};
    uint64_t           restore_count_{0};
};

/* ============================================================================
 * 3. HandoffLedger (existing API preserved verbatim)
 * ============================================================================ */

enum class HandoffExecStatus : uint8_t {
    Executed = 0,
    DuplicateSuppressed,
    RefusedNoData,
};

const char* handoff_exec_status_name(HandoffExecStatus status) noexcept;

struct HandoffLedgerStats {
    uint64_t published            = 0;
    uint64_t claimed              = 0;
    uint64_t executed             = 0;
    uint64_t duplicates_suppressed = 0;
    uint64_t acked                = 0;
    uint64_t requeued             = 0;
};

class HandoffLedger {
public:
    HandoffLedger(cyber::storage::AsyncWalWriter& wal, EngineHandoffBus& bus);
    ~HandoffLedger();

    HandoffLedger(const HandoffLedger&)            = delete;
    HandoffLedger& operator=(const HandoffLedger&) = delete;

    /* Engine A -> bus. Returns the handoff_id (empty on refusal). */
    std::string publish(std::string_view task_id,
                        int32_t          priority_q16 = 32768,
                        cyber::control::Phase from_phase = cyber::control::Phase::P3_PLAN,
                        cyber::control::Phase to_phase   = cyber::control::Phase::P4_SYNTH);

    /* Engine B <- bus: atomically claim up to max_items PENDING handoffs. */
    std::vector<HandoffEnvelope> claim(uint32_t max_items);

    /* Run `effect` at most once per task identity and acknowledge the handoff.
     * A re-delivery of an acked task returns DuplicateSuppressed without
     * invoking the effect. */
    HandoffExecStatus execute_once(const HandoffEnvelope& env,
                                   const std::function<void(const HandoffEnvelope&)>& effect);

    /* Crash recovery: CLAIMED -> PENDING for every un-acked handoff. */
    uint32_t requeue_unacked();

    bool is_acked(std::string_view task_id) const;

    /* Durable monotone epoch. advance_epoch(candidate) returns the effective
     * (never regressed) epoch. */
    uint64_t epoch() const;
    uint64_t advance_epoch(uint64_t candidate);

    HandoffLedgerStats stats() const;

private:
    cyber::storage::AsyncWalWriter& wal_;
    EngineHandoffBus&               bus_;
    mutable std::mutex              mu_;
    mutable HandoffLedgerStats      stats_{};
};

} // namespace cyber::runtime
