#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "cyber/controller_arbiter.hpp"
#include "cyber/core.hpp"
#include "cyber/harness_abi.h"
#include "cyber/setpoint_registry.hpp"

/* Forward declaration: the envelope is derived from the hardware probe, but
 * control.hpp does not need the whole hardware header to declare it. */
namespace cyber::hardware {
struct HardwareCaps;
}

/* Forward declaration: Plan 02 §9 admission frontier. CpnFsm holds it by
 * shared_ptr so control.hpp does not force every consumer to include the
 * admission header. */
namespace cyber::admission {
struct AdmissionHeads;
struct AdmissionJournal;
struct AdmissionReceipt;
} // namespace cyber::admission

namespace cyber::storage {
class AsyncWalWriter;
}

namespace cyber::control {

/* ============================================================================
 * 1. Canonical Dual-Engine + 7-Phase Colored Petri Net (CPN) FSM
 * ============================================================================ */

enum class EngineId : uint8_t {
    ENGINE_A = 0, /* Macro R&D, Discovery, Adversarial Planning & Evolution (P0..P3, P6) */
    ENGINE_B = 1  /* Granular AST-Scoped Synthesis & Hermetic Verification (P4, P5) */
};

enum class Phase : uint8_t {
    P0_RECON       = 0,
    P1_RESEARCH    = 1,
    P2_ADV_SPEC    = 2,
    P3_PLAN        = 3,
    P4_SYNTH       = 4,
    P5_VERIFY      = 5,
    P6_SEAL_EVOLVE = 6
};

enum class CpnPlace : uint8_t {
    BOOT = 0,
    P1_RESEARCH,
    P2_ADV_SPEC,
    P3_PLAN,
    READY_QUEUE,
    VERIFYING_Q,
    SEAL_Q,
    REPAIR_Q,
    ESCALATE_A,
    SEALED,
    STOPPED
};

enum class CpnTransition : uint8_t {
    T0_RECON = 0,
    T1_RESEARCH,
    T2_SPEC,
    T3_PLAN,
    T4_CLAIM_SYNTH,
    T5_VERIFY,
    T6_SEAL_EVOLVE
};

enum class WorkOrderStage : uint8_t {
    W0_CONTRACT = 0,
    W1_IMPL,
    W2_WIRE,
    W3_TEST_MUT,
    W4_REVIEW,
    W5_TELEMETRY
};

EngineId owner_engine(Phase phase) noexcept;
bool     is_exploration_phase(Phase phase) noexcept;
std::string_view phase_name(Phase phase) noexcept;
std::string_view place_name(CpnPlace place) noexcept;
std::string_view transition_name(CpnTransition tr) noexcept;
std::string_view stage_name(WorkOrderStage stage) noexcept;

struct EscalationTicket {
    std::string           task_id;
    std::string           root_cause_class;
    std::vector<uint32_t> blocking_cids;
    std::string           trace_sha;
    uint32_t              structural_failures = 0;
    CpnPlace              target_place = CpnPlace::P1_RESEARCH; /* P1_RESEARCH or P3_PLAN */
};

struct WorkOrderNode {
    std::string              id;
    WorkOrderStage           stage = WorkOrderStage::W0_CONTRACT;
    std::vector<std::string> depends_on;
    std::string              dedup_key;
};

struct KahnResult {
    bool                     acyclic = false;
    std::vector<std::string> order;
    std::string              error;
};

KahnResult kahn_topo_sort(const std::vector<WorkOrderNode>& nodes);
std::vector<WorkOrderNode> fan_out_macro_plan(std::string_view plan_id,
                                              std::string_view file_path,
                                              std::string_view symbol_usr);

struct T0ReconInput {
    bool        build_green = false;
    bool        tests_green = false;
    uint32_t    stale_leases = 0;
    bool        pcsr_synced = false;
    bool        hw_probed = false;
    std::string head_sha;
};

struct T1ResearchInput {
    bool     cognitive_packet_non_empty = false;
    uint32_t cited_sources = 0;
    uint32_t toy_fixtures = 0;
};

struct T2SpecInput {
    bool has_mechanism = false;
    bool has_matched_control = false;
    bool has_mde = false;
    bool has_numeric_kill_line = false;
    bool z3_property_bound = false;
    bool protected_oracles_locked = false;
};

struct T3PlanInput {
    std::vector<WorkOrderNode> dag_nodes;
    bool                       mit_8layer_v49_pass = false;
};

struct T4ClaimSynthInput {
    uint32_t    active_slots = 0;
    uint32_t    wip_cap = 1;
    bool        mvcc_lease_acquired = false;
    std::string hns_session_id;
    bool        ast_hole_splice_valid = false;
    /* Plan 02 §9 admission precondition (REQ-A02-07). The command must pass
     * the fixed admission conjunction before T4 may fire. Empty issuer_id
     * selects the FSM's deterministic auto ticket; an explicit
     * issuer_id/issuer_seq presents a replayable command identity (a
     * duplicate or stale pair is refused, never fired twice). */
    std::string issuer_id;
    uint64_t    issuer_seq = 0;
    uint64_t    target_tick = 0;
    uint64_t    topology_epoch = 0; /* 0 = use the frontier's epoch */
    uint64_t    cooldown_deadline_ns = 0;
};

struct T5VerifyInput {
    std::string           producer_plane;
    std::string           judge_plane;
    bool                  sandbox_ok = false;
    bool                  werror_sanitizers_green = false;
    double                mull_mutation_kill_rate = 0.0; /* Hard seal bar >= 0.85 */
    bool                  z3_pmu_roofline_pass = false;
    uint32_t              crit_high_sabotage_count = 0;
    uint32_t              structural_failures = 0;
    std::string           task_id;
    std::string           root_cause_class;
    std::vector<uint32_t> blocking_cids;
    std::string           trace_sha;
    bool                  escalate_to_plan = false; /* false -> P1_RESEARCH, true -> P3_PLAN */
    /* Plan 02 §9 admission precondition; same contract as T4. */
    std::string issuer_id;
    uint64_t    issuer_seq = 0;
    uint64_t    target_tick = 0;
    uint64_t    topology_epoch = 0;
    uint64_t    cooldown_deadline_ns = 0;
};

struct T6SealEvolveInput {
    std::string result_sha256;
    bool        git_commit_ok = false;
    bool        pcsr_gnn_updated = false;
    bool        eye_tost_ratchet_ok = false;
    bool        map_elites_updated = false;
    bool        should_stop = false;
};

struct TransitionResult {
    bool                            fired = false;
    CpnTransition                   transition = CpnTransition::T0_RECON;
    CpnPlace                        from_place = CpnPlace::BOOT;
    CpnPlace                        to_place = CpnPlace::BOOT;
    std::string                     receipt_type;
    std::string                     receipt_sha256;
    std::string                     reject_reason;
    std::optional<EscalationTicket> escalation;
    /* Plan 02 §9 admission outcome: the wire-stable reject discriminant
     * (0 = admitted/not evaluated) and the sealed admission receipt digest.
     * A refused admission never moves the FSM place. */
    uint16_t                        admission_reject = 0;
    std::string                     admission_receipt_sha256;
};

class CpnFsm {
public:
    explicit CpnFsm(CpnPlace initial = CpnPlace::BOOT);

    CpnPlace current_place() const noexcept { return place_; }
    void     reset(CpnPlace place = CpnPlace::BOOT) noexcept { place_ = place; }

    TransitionResult fire_t0_recon(const T0ReconInput& in);
    TransitionResult fire_t1_research(const T1ResearchInput& in);
    TransitionResult fire_t2_spec(const T2SpecInput& in);
    TransitionResult fire_t3_plan(const T3PlanInput& in);
    TransitionResult fire_t4_claim_synth(const T4ClaimSynthInput& in);
    TransitionResult fire_t5_verify(const T5VerifyInput& in);
    TransitionResult fire_t6_seal_evolve(const T6SealEvolveInput& in);

    /* Consume an EscalationTicket back on Engine A (P5 -> P1/P3) */
    bool accept_escalation(const EscalationTicket& ticket) noexcept;

    /* Plan 02 §9 admission frontier.
     *
     * Admission is enabled by default: every T4/T5 command crosses the one
     * admission boundary before the transition may fire. Copies of the FSM
     * SHARE the frontier handle, so an issuer sequence is never reused by a
     * copy. The frontier is process-local unless a journal is attached; with
     * a journal, a transition commits only after the post-admission frontier
     * is durably saved at the phase boundary (a failed save refuses the
     * transition and leaves the in-memory frontier untouched). */
    void enable_admission(bool enabled) noexcept;
    bool admission_enabled() const noexcept;
    std::shared_ptr<cyber::admission::AdmissionHeads> admission_heads() const noexcept;
    void attach_admission_heads(std::shared_ptr<cyber::admission::AdmissionHeads> heads);
    /* Opens `db_path` as the WAL-backed frontier journal and loads any prior
     * frontier and receipt chain. Returns false with err on an unreadable,
     * tampered or unreceipted journal; once attach has been attempted the
     * transition path fails closed (typed NODATA) until a journal is attached,
     * rather than admitting on memory alone. */
    bool attach_admission_journal(const std::string& db_path, std::string* err = nullptr);
    bool admission_journal_attached() const noexcept;
    std::string admission_journal_error() const noexcept;
    std::string last_admission_receipt_sha256() const noexcept {
        return last_admission_receipt_sha256_;
    }

private:
    /* Runs the Plan 02 §9 conjunction for a T4/T5 command and commits the
     * frontier at the phase boundary. Returns std::nullopt when admission
     * passed; otherwise a fully typed refusal (RED/NODATA) with the FSM place
     * unchanged. */
    std::optional<TransitionResult> admission_gate(CpnTransition transition,
                                                   uint8_t kind,
                                                   std::string_view issuer_id,
                                                   uint64_t issuer_seq,
                                                   uint64_t target_tick,
                                                   uint64_t topology_epoch,
                                                   uint64_t cooldown_deadline_ns,
                                                   std::string_view session_id,
                                                   std::string_view content_id);

    /* Shared with copies: the frontier is the one admission boundary. */
    struct AdmissionState;
    std::shared_ptr<AdmissionState> admission_state_;
    std::string                    last_admission_receipt_sha256_;
    CpnPlace                       place_ = CpnPlace::BOOT;
};

/* Customizable Phase DAGs & 6 Built-In Workflow Templates */
struct PhaseDagStage {
    std::string              name;
    std::vector<std::string> depends_on;
    bool                     enabled = true;
};

struct PhaseDagConfig {
    Phase                      phase = Phase::P0_RECON;
    bool                       enabled = true;
    uint32_t                   loop_depth = 1; /* 1..6 */
    std::string                semver = "1.0.0";
    std::vector<PhaseDagStage> stages;
};

struct WorkflowTemplate {
    std::string                 id;
    std::string                 description;
    std::vector<PhaseDagConfig> phase_dags;
};

class PhaseDagRegistry {
public:
    PhaseDagRegistry();

    std::vector<std::string>            list_template_ids() const;
    std::optional<WorkflowTemplate>     get_template(std::string_view id) const;
    bool                                activate_template(std::string_view id);
    bool                                set_phase_dag(const PhaseDagConfig& cfg, std::string* err_out = nullptr);
    std::optional<PhaseDagConfig>       get_phase_dag(Phase phase) const;
    static bool                         validate_phase_dag(const PhaseDagConfig& cfg, std::string* err_out = nullptr);

private:
    std::unordered_map<std::string, WorkflowTemplate> templates_;
    std::unordered_map<uint8_t, PhaseDagConfig>       active_dags_;
};

/* ============================================================================
 * 2. Three-Band Cybernetic Governor & Second-Order MetaGovernor
 * ============================================================================ */

constexpr double   kRssTrimMib       = 200.0;
constexpr double   kRssCeilingMib    = 250.0;
/* Absolute RSS stop. Even when the machine is too small (or too unknown) to
 * derive a larger envelope, the kernel keeps this ceiling so the stop is never
 * lost. */
constexpr double   kMinRssCeilingMib = kRssCeilingMib;
constexpr double   kVramCeilingMib   = 7680.0;
constexpr double   kThermalCeilingC  = 76.0;
constexpr double   kThermalSafeC     = 70.0;
constexpr double   kThermalCeilingMaxC = 150.0;
constexpr uint32_t kWipMin           = 1u;
constexpr uint32_t kWipMax           = 16u;
constexpr double   kPlasmaQuenchQ    = 0.35; /* enter quench below this */
constexpr double   kPlasmaReleaseQ   = 0.55; /* leave quench only above this (Schmitt) */
constexpr uint32_t kByzantineThresh  = 3u;
constexpr uint64_t kByzantineWinNs   = 600ULL * 1000ULL * 1000ULL * 1000ULL; /* 10 min */

struct FastReflexSample {
    double rss_mib = 0.0;
    double vram_mib = 0.0;
    double temp_c = 0.0;
    /* Queueing inputs. A non-positive or non-finite value means the datum was
     * NOT measured; evaluate_band1 then reports NODATA:queueing-input-absent
     * and keeps the fail-safe WIP floor instead of silently guessing a cap. */
    double lambda_seal_per_hour = -1.0;
    double l_target_hours = -1.0;
};

struct FastReflexDecision {
    bool        trigger_arena_reset_trim = false;
    bool        rss_ceiling_breached = false;
    bool        engage_quiet_hours_offload = false;
    uint32_t    wip_cap = 1;
    std::string nodata_reason; /* non-empty => wip_cap is a floor, not a measurement */
    /* Band-1 queueing estimate that produced wip_cap (0 when unmeasured). */
    bool        queueing_measured = false;
    double      lambda_seal_per_hour = 0.0;
    double      mean_sojourn_hours = 0.0;
    double      estimated_wip = 0.0;
};

/* ============================================================================
 * Band-1 queueing estimator (Plan 12 §17)
 *
 * Observes only real counters: cumulative seals, instantaneous queue depth and
 * the mean sojourn of the sealed batch. A missing datum is reported, never
 * replaced by a constant.
 *
 * Filter. Seal rate lambda (seals/hour) and sojourn W (hours) are EWMA with a
 * documented 30 s half-life. For an interval dt since the previous observation,
 *     alpha  = 1 - 2^(-dt / half-life)
 *     lambda <- lambda + alpha * (seals/dt_hours - lambda)
 *     W      <- W      + alpha * (sojourn_hours  - W)
 * The first completed interval initializes both filters.
 *
 * Little + cross-check. L = lambda * W. A sample whose L is below the measured
 * mean queue depth is rejected as inconsistent
 * (NODATA:queueing-little-inconsistent), because the number in the system
 * cannot be smaller than the number waiting.
 *
 * Change point. Two-sided CUSUM on z = (instant_rate - ref)/ref with slack 0.5
 * and alarm 5.0. On alarm the filters restart at the current observation and
 * the reference is re-based, so the estimate re-converges in the new regime.
 *
 * Minimum n. 3 completed intervals (the first observation is a timestamp
 * baseline). Until then measured=false with an explicit NODATA reason.
 * ============================================================================ */

struct QueueingSample {
    double      lambda_seal_per_hour = 0.0;
    double      mean_sojourn_hours = 0.0;
    double      queue_depth = 0.0;
    double      wip = 0.0;
    bool        measured = false;
    std::string nodata_reason;
};

class QueueingEstimator {
public:
    /* EWMA half-life. At the 25 ms Band-1 tick this is ~1200 ticks. */
    static constexpr uint64_t kEwmaHalfLifeNs = 30'000'000'000ULL;
    /* Completed intervals required before a sample is MEASURED. */
    static constexpr uint32_t kMinObservations = 3;
    /* CUSUM tuning: slack in normalized-rate units and alarm threshold. */
    static constexpr double kCusumSlack = 0.5;
    static constexpr double kCusumAlarm = 5.0;

    void           observe(uint64_t seals, uint64_t queue_depth, double sojourn_hours,
                           uint64_t now_ns);
    QueueingSample sample() const;
    void           reset();

    uint32_t observation_count() const noexcept { return observations_; }
    uint32_t change_points() const noexcept { return change_points_; }

private:
    bool     have_last_ = false;
    bool     have_queue_ = false;
    uint64_t last_seals_ = 0;
    uint64_t last_ns_ = 0;
    double   lambda_ = 0.0;
    double   sojourn_ = 0.0;
    double   queue_ = 0.0;
    double   ref_lambda_ = 0.0;
    double   cusum_pos_ = 0.0;
    double   cusum_neg_ = 0.0;
    uint32_t observations_ = 0;
    uint32_t change_points_ = 0;
};

/* ============================================================================
 * Viability kernel & kappa-decrease Lyapunov governor (Plan 12 §3)
 * ============================================================================ */

/* RSS envelope derived from the machine instead of a fixed guess.
 *
 * Derivation (all fractions exact):
 *   declared_mib = declared_ram_ceiling_gib * 1024
 *   total_mib    = measured total RAM (HardwareCaps::total_ram_bytes), if measured
 *   usable_mib   = total_mib * (1 - kViabilityKernelReserve)  when total is measured
 *                = declared_mib                              otherwise
 *   ceiling_mib  = clamp(kViabilityCeilingFraction * usable_mib,
 *                        kMinRssCeilingMib, declared_mib)
 *   trim_mib     = kViabilityTrimFraction * ceiling_mib
 *
 * kViabilityKernelReserve = 0.10 derates the measured total for the kernel and
 * other processes; it is a safety margin, not a measurement of free RAM.
 * kViabilityCeilingFraction = 0.50 leaves half of the usable RAM unclaimed, and
 * kViabilityTrimFraction = 0.80 puts the trim/arena-reset point 20 % below the
 * hard stop. The lower clamp is absolute: a small machine keeps the 250 MiB
 * stop even when half its RAM is smaller, and even when the declared ceiling is
 * smaller than the stop.
 *
 * With no measurable total RAM and no declared ceiling the result is exactly
 * the historical 250/200 default and the typed basis
 * "NODATA:hardware-unmeasurable:conservative-default".
 *
 * `basis` records the inputs and the fractions used, so the limit is
 * explainable rather than a bare number. */
constexpr double kViabilityKernelReserve   = 0.10;
constexpr double kViabilityCeilingFraction = 0.50;
constexpr double kViabilityTrimFraction    = 0.80;

struct ViabilityEnvelope {
    double      rss_trim_mib    = kRssTrimMib;
    double      rss_ceiling_mib = kRssCeilingMib;
    /* Thermal envelope. Defaults preserve the historical 76 C hard stop and
     * 70 C Lyapunov safe reference. Both are validated together (finite,
     * nonnegative, safe < ceiling, ceiling <= 150 C); an invalid pair falls
     * back to the conservative defaults rather than inventing a looser stop. */
    double      thermal_ceiling_c = kThermalCeilingC;
    double      thermal_safe_c    = kThermalSafeC;
    std::string basis;
};

ViabilityEnvelope derive_viability_envelope(const cyber::hardware::HardwareCaps& caps,
                                            double declared_ram_ceiling_gib);

/* Measured plant state used by the admissibility filter. Units: MiB for
 * memory, count for queue/WIP, probability for error rate, Celsius for temp. */
struct ViabilityState {
    double rss_mib = 0.0;
    double vram_mib = 0.0;
    double queue_depth = 0.0;
    double error_rate = 0.0;
    double wip = 0.0;
    double temp_c = 0.0;
};

struct ViabilityDecision {
    bool        admissible = true;
    std::string violated_constraint; /* typed: RSS_CEILING, VRAM_CEILING, WIP_CAP, ... */
};

/* Hard-constraint set K. The estimate may shrink K (via set_limit) but the
 * defaults are exactly the documented control envelope. A kernel built from a
 * ViabilityEnvelope takes its RSS ceiling (and therefore its stop) from that
 * envelope; the default constructor keeps the historical 250 MiB ceiling. */
class ViabilityKernel {
public:
    ViabilityKernel();
    explicit ViabilityKernel(const ViabilityEnvelope& envelope);

    ViabilityDecision check(const ViabilityState& state) const;
    void               set_limit(std::string name, double value);
    double             limit(std::string_view name) const;

    /* Atomically update the thermal hard ceiling and Lyapunov safe reference
     * (both the kernel limit and the envelope). Returns false on invalid input
     * without partially changing either value. */
    static bool validate_thermal_reference(double ceiling_c, double safe_c) noexcept;
    bool        set_thermal_reference(double ceiling_c, double safe_c);
    double      thermal_ceiling_c() const { return limit("temp_c"); }
    double      thermal_safe_c() const noexcept { return envelope_.thermal_safe_c; }
    /* "OK" when the envelope carried a valid thermal reference, otherwise a
     * typed NODATA string describing the conservative-default fallback. */
    const std::string& thermal_status() const noexcept { return thermal_status_; }

    /* The envelope this kernel was built from (default: 250/200). */
    const ViabilityEnvelope& envelope() const noexcept { return envelope_; }

private:
    ViabilityEnvelope                      envelope_;
    std::unordered_map<std::string, double> limits_;
    std::string                            thermal_status_ = "OK";
};

/* Risk functional V(x) and discrete decrease test.
 *
 * kappa(x) = sum_i w_i * max(0, (x_i - x_i^safe)/s_i)^2 + 4*[x violates K]
 * where s_i = limit_i - x_i^safe (a hard limit normalizes to 1.0),
 * weights w = {rss:1, vram:1, wip:1, queue:0.5, error:2, temp:1}, and the safe
 * box is rss<=envelope trim (default 200 MiB), vram<=6528 MiB, wip<=8, queue<=32,
 * error<=0.05, temp<=envelope thermal_safe_c (default 70 C). The RSS safe reference is the envelope's trim value,
 * so it follows a hardware-derived stop instead of a separate constant.
 * It is nonnegative, zero inside the safe box and grows radially.
 * A transition is admitted iff
 *   kappa(proposed) <= kappa(current) - epsilon
 * OR proposed lies in the documented safe basin: every hard constraint holds
 * and kappa(proposed) <= 1.0. */
/* LyapDecision is defined with the per-invariant witness section below; the
 * governor only needs its name in this declaration. */
struct LyapDecision;

/* Forward declaration: the invariant vocabulary is defined with the CP4
 * witness below; LyapunovGovernor only needs the type for attribution. */
enum class InvariantId : uint8_t;

class LyapunovGovernor {
public:
    LyapunovGovernor() = default;
    explicit LyapunovGovernor(const ViabilityEnvelope& envelope) : kernel_(envelope) {}

    double kappa(const ViabilityState& state) const;
    bool   admits(const ViabilityState& current, const ViabilityState& proposed,
                  std::string* why = nullptr) const;
    void   set_epsilon(double epsilon) noexcept { epsilon_ = epsilon; }

    /* Forwarded to the kernel: updates both the hard thermal limit and the
     * safe reference used by kappa()/certify(). Invalid input is rejected with
     * no state change. */
    bool   set_thermal_reference(double ceiling_c, double safe_c) {
        return kernel_.set_thermal_reference(ceiling_c, safe_c);
    }
    /* Replace the kernel/envelope (e.g. with a hardware-derived RSS envelope
     * read at daemon startup). Callers that also adapt thermal limits should
     * apply the thermal reference AFTER this call. */
    void   set_viability_envelope(const ViabilityEnvelope& envelope) {
        kernel_ = ViabilityKernel(envelope);
    }
    double thermal_ceiling_c() const { return kernel_.thermal_ceiling_c(); }
    double thermal_safe_c() const noexcept { return kernel_.thermal_safe_c(); }
    const std::string& thermal_status() const noexcept {
        return kernel_.thermal_status();
    }

    /* CP4 witness and fallback latch (Plan 12 §3.2). Additive: kappa() and
     * admits() keep their documented behaviour. certify() tests the ISS
     * decrease V' <= (1-kappa)V + nu and latches the fallback on failure. The
     * per-invariant vector reports contributions for I1-I4; I5-I8 have no
     * sensor in ViabilityState and are typed NODATA, never zero. */
    LyapDecision certify(const ViabilityState& current, const ViabilityState& proposed,
                         double kappa = 0.1, double nu = 0.0);
    /* True only when the invariant's HARD constraint is violated
     * (value > kernel limit), which is the breach indicator the per-invariant
     * e-process tests under its null. A soft-margin excursion (value above the
     * safe reference but inside the limit) raises the Lyapunov risk and is NOT
     * a breach. Unmeasured coordinates are never a breach. */
    bool         invariant_breached(InvariantId id, const ViabilityState& state) const;
    bool         fallback_latched() const noexcept { return fallback_latched_; }
    const std::string& fallback_reason() const noexcept { return fallback_reason_; }
    /* Latch the safe fallback from an external certified monitor (for example
     * an invariant e-process alarm). Sticky until release_fallback(). */
    bool latch_fallback(std::string_view reason);
    /* Operator release. Requires a 64-hex receipt; its signature is not
     * checked here (Plan 07/11 own signing). */
    bool release_fallback(std::string_view operator_receipt_sha256);

private:
    bool in_safe_basin(const ViabilityState& state) const;

    ViabilityKernel kernel_;
    double          epsilon_ = 1e-9;
    bool            fallback_latched_ = false;
    std::string     fallback_reason_;
};

/* ============================================================================
 * Per-invariant Lyapunov witness and e-process monitor (Plan 12 CP4, §23, §27)
 * ============================================================================
 *
 * Invariants I1-I8 of Plan 12 §23. I1-I4 are represented by ViabilityState;
 * I5 (project quota), I6 (disk reserve), I7 (session/DAG budget) and I8
 * (producer != judge) have no sensor in this kernel and are reported NODATA.
 */

enum class InvariantId : uint8_t {
    kI1Memory = 0,
    kI2Wip,
    kI3Error,
    kI4Thermal,
    kI5ProjectQuota,
    kI6DiskReserve,
    kI7Budget,
    kI8Judge,
    kCount
};

inline constexpr size_t kInvariantCount = static_cast<size_t>(InvariantId::kCount);

std::string_view invariant_name(InvariantId id) noexcept;

struct LyapInvariantTerm {
    InvariantId id = InvariantId::kI1Memory;
    bool        measured = false;
    /* NaN exactly when !measured; never a fabricated zero. */
    double      contribution = 0.0;
};

struct LyapWitness {
    double v_before = 0.0;
    double v_pred = 0.0;
    double kappa = 0.0; /* decrease-rate parameter, not the risk value */
    double nu = 0.0;
    bool   certified = false;
    bool   iss_decrease = false;
    bool   safe_basin = false;
    std::string reason; /* typed: LYAPUNOV_OK:... or LYAPUNOV_BREACH:... */
    std::string nodata_invariants; /* comma-separated names, "" when complete */
    std::array<LyapInvariantTerm, kInvariantCount> invariants{};
    uint64_t witness_sha256_lo = 0;
};

struct LyapDecision {
    LyapWitness witness;
    bool        fallback_latched = false;
    bool        fallback_engaged = false; /* latched on this call */
    std::string fallback_reason;
};

enum class EProcessMode : uint8_t {
    kBetting = 0,  /* product of (1 + lambda * (X_t - p0)) */
    kHoeffding     /* exp(lambda*S_n - n*lambda*p0 - n*lambda^2/8) */
};

struct EProcessConfig {
    double total_alpha = 0.05;
    /* Per-invariant null breach probability; < 0 means "use alpha_i". */
    double null_breach_prob = -1.0;
    double lambda = 1.0;
    EProcessMode mode = EProcessMode::kBetting;
};

/* Anytime-valid monitor, one e-process per invariant with a disjoint alpha
 * budget (alpha_i = total_alpha / kInvariantCount). Under the null "breach
 * probability <= p0" each process is a nonnegative supermartingale with
 * E[e] <= 1, so by Ville's inequality P(sup e >= 1/alpha_i) <= alpha_i. An
 * alarm latches: it is never cleared by a later quiet observation.
 *
 * observe_nodata() is not an observation: a missing sensor increments the
 * NODATA counter and leaves e unchanged - absence is never evidence of health.
 */
class InvariantEProcessMonitor {
public:
    explicit InvariantEProcessMonitor(EProcessConfig config = {});

    void observe(InvariantId id, bool breach);
    void observe_nodata(InvariantId id);

    double      e_value(InvariantId id) const noexcept;
    double      alpha(InvariantId id) const noexcept;
    double      null_probability(InvariantId id) const noexcept;
    bool        alarm(InvariantId id) const noexcept;
    bool        latched(InvariantId id) const noexcept;
    std::string reason(InvariantId id) const; /* "" when no alarm */
    uint32_t    observations(InvariantId id) const noexcept;
    uint32_t    nodata_count(InvariantId id) const noexcept;

    const EProcessConfig& config() const noexcept { return config_; }
    const std::string&    config_status() const noexcept { return config_status_; }
    double                lambda() const noexcept { return lambda_; }
    void                  reset();

private:
    struct Process {
        double   e_value = 1.0;
        double   breach_sum = 0.0;
        uint64_t observations = 0;
        uint32_t nodata = 0;
        bool     latched = false;
    };

    EProcessConfig                       config_;
    std::string                          config_status_;
    std::array<Process, kInvariantCount>  processes_{};
    std::array<double, kInvariantCount>   alpha_{};
    std::array<double, kInvariantCount>   null_p_{};
    double                               lambda_ = 1.0;
};

/* ============================================================================
 * Wired production control loop (Plan 12 CP2/CP4/CP7)
 * ============================================================================
 *
 * AdaptiveControlLoop is the single owner that wires the shipped primitives in
 * the production call path exposed by CyberneticGovernor:
 *
 *   declare_setpoint -> SetpointRegistry (one owner per CvrId)
 *   write_setpoint   -> compute (clamp + deadband + hysteresis) -> cvr_state
 *                       through AsyncWalWriter (or typed
 *                       NODATA:cvr-state-writer-absent when unbound)
 *   resolve_and_actuate -> ControllerArbiter::resolve -> attached control
 *                       receipt -> ActuatorBus::apply (fail-closed on a
 *                       missing/tampered receipt; rejected actions never write)
 *   certify_and_monitor -> LyapunovGovernor::certify + per-invariant
 *                       InvariantEProcessMonitor (I5-I8 NODATA); an e-process
 *                       alarm latches the Lyapunov fallback.
 *   tick             -> runs the requested phases in the fixed order above.
 */

struct ControlSetpointRequest {
    CvrId           id{};
    double          desired = 0.0;
    std::string     task_id;
    CvrLedgerState  ledger_state = CvrLedgerState::kConverging;
    double          estimate_f64 = 0.0;
    double          cov_f64 = 0.0;
    uint32_t        regime = 0;
    uint64_t        updated_ns = 0;
};

struct ControlSetpointResult {
    SetpointComputation computation;
    CvrStatePersist     persist;
    /* Row handed to perspective persistence (present whenever compute ok).
     * Exposed so a test can execute the same SQL builder persist_cvr_state()
     * uses on a host whose pinned AsyncWalWriter runtime gate is unavailable. */
    CvrStateRow         row;
    bool                row_built = false;
    std::string         status; /* SETPOINT_OK... | OK:cvr-state-written | NODATA:... | RED:... */
    std::string         nodata;
};

struct ControlArbiterResult {
    FinalAction action;
    WriteVerdict write;
    std::string nodata; /* typed reason when no actuator write was recorded */
};

struct ControlCertifyResult {
    LyapDecision                         lyap;
    bool                                 fallback_latched = false;
    std::string                          fallback_reason;
    std::array<bool, kInvariantCount>    monitor_alarm{};
    std::string                          nodata_invariants;
    std::string                          status; /* LYAPUNOV_OK... | LYAPUNOV_BREACH:... */
};

struct ControlTickRequest {
    bool                        include_setpoint = false;
    ControlSetpointRequest      setpoint;
    bool                        include_certify = false;
    ViabilityState              current;
    ViabilityState              proposed;
    double                      kappa = 0.1;
    double                      nu = 0.0;
    std::vector<ControllerProposal> proposals;
};

struct ControlTickResult {
    ControlSetpointResult setpoint;
    ControlCertifyResult  certify;
    ControlArbiterResult  arbitration;
    bool                  ok = false;
    std::string           status;
    std::string           nodata;
};

class AdaptiveControlLoop {
public:
    AdaptiveControlLoop() = default;
    explicit AdaptiveControlLoop(EProcessConfig eprocess) : monitor_(eprocess) {}

    void bind_wal(cyber::storage::AsyncWalWriter* writer) noexcept { writer_ = writer; }
    cyber::storage::AsyncWalWriter* wal() const noexcept { return writer_; }

    SetpointRegistry&                setpoints() noexcept { return setpoints_; }
    const SetpointRegistry&          setpoints() const noexcept { return setpoints_; }
    ControllerArbiter&               arbiter() noexcept { return arbiter_; }
    const ControllerArbiter&         arbiter() const noexcept { return arbiter_; }
    ActuatorBus&                     actuator_bus() noexcept { return bus_; }
    const ActuatorBus&               actuator_bus() const noexcept { return bus_; }
    LyapunovGovernor&                lyapunov() noexcept { return lyapunov_; }
    const LyapunovGovernor&          lyapunov() const noexcept { return lyapunov_; }
    InvariantEProcessMonitor&        monitor() noexcept { return monitor_; }
    const InvariantEProcessMonitor&  monitor() const noexcept { return monitor_; }

    SetpointDeclaration declare_setpoint(const SetpointSpec& spec);

    /* Compute the setpoint (clamp/deadband/hysteresis) and persist the ledger
     * row. With no bound writer the computation still runs and the persist
     * half is typed NODATA:cvr-state-writer-absent. */
    ControlSetpointResult write_setpoint(const ControlSetpointRequest& request);

    /* Resolve, attach the action's control receipt to the write, and apply
     * through the ActuatorBus. Invalid/vetoed actions never write. */
    ControlArbiterResult resolve_and_actuate(std::span<const ControllerProposal> proposals);

    /* Explicit validated write path; fail-closed on a missing/mismatched
     * receipt, value or actuator. */
    WriteVerdict actuate(const FinalAction& action, const ActuatorWrite& write);

    /* Certify the ISS step, update every invariant e-process (I5-I8 count as
     * NODATA, never as healthy observations), and latch the Lyapunov fallback
     * when any invariant alarm fires. Next-state contribution > 0 is the
     * invariant breach signal. */
    ControlCertifyResult certify_and_monitor(const ViabilityState& current,
                                             const ViabilityState& proposed,
                                             double kappa = 0.1, double nu = 0.0);

    ControlTickResult tick(const ControlTickRequest& request);

private:
    SetpointRegistry         setpoints_;
    ControllerArbiter        arbiter_;
    ActuatorBus              bus_;
    LyapunovGovernor         lyapunov_;
    InvariantEProcessMonitor monitor_;
    cyber::storage::AsyncWalWriter* writer_ = nullptr;
};

struct PillarQuota {
    std::string name;
    double      min_share = 0.0;
    double      max_share = 1.0;
};

enum class NonExecutedReason : uint8_t {
    SLOT_BUSY = 0,
    SCOPE_CONFLICT,
    MISSING_PREREQ,
    INVALID_SCOPE
};

struct QuarantineDecision {
    NonExecutedReason reason = NonExecutedReason::SLOT_BUSY;
    uint32_t          attempts = 0;
    uint64_t          backoff_seconds = 0; /* 5 -> 30 -> 120 -> escalate */
    bool              escalate_engine_a = false;
};

struct CircuitBreakerDecision {
    bool        tripped = false;
    uint32_t    count_in_window = 0;
    std::string failure_reason;
    std::string immunization_task_id;
};

struct PlasmaStatus {
    double                           q_stability = 1.0;
    bool                             quenched = false;
    uint32_t                         effective_wip_cap = 1;
    bool                             suspend_greenfield_fanout = false;
    bool                             dispatch_p0_stabilization = false;
    std::optional<CyberTelemetryFrame> quench_frame;
};

enum class StopAuthorityState : uint8_t {
    STOPPED_OPERATOR_LATCHED = 0,
    CONVERGED_BEST_ACHIEVABLE,
    REPLAN_REVERSE_ANNEAL,
    STOPPED_FIXED_POINT,
    CONTINUE_NODATA_OPEN,
    CONTINUE_BARS_OPEN
};

std::string_view stop_authority_name(StopAuthorityState s) noexcept;

struct StopAuthorityInput {
    std::string git_head;
    std::string kg_digest;
    std::string reward_digest;
    std::string open_gan_digest;
    bool        operator_latched = false;
    uint32_t    consecutive_t3_green = 0;
    uint32_t    open_crit_high = 0;
    uint32_t    unscheduled_nodata = 0;
    bool        all_gates_green = false;
};

struct StopAuthorityDecision {
    StopAuthorityState state = StopAuthorityState::CONTINUE_BARS_OPEN;
    std::string        invariant_digest;
    uint32_t           digest_repeat_count = 1;
};

class CyberneticGovernor {
public:
    explicit CyberneticGovernor(cyber::core::LamportClock* clock = nullptr) noexcept
        : clock_(clock) {}

    /* Band 1: Fast Reflex. The QueueingSample overload is the measured path;
     * the legacy FastReflexSample-only overload maps its lambda/L fields into
     * one and is retained for existing callers. */
    static uint32_t compute_wip_cap(double lambda_seal, double l_target) noexcept;
    FastReflexDecision evaluate_band1(const FastReflexSample& sample);
    FastReflexDecision evaluate_band1(const FastReflexSample& sample,
                                      const QueueingSample& queueing);

    /* Band 2: Medium Tactical */
    static double compute_plasma_q(uint32_t n_sealed,
                                   uint32_t n_rollbacks,
                                   uint32_t n_lease_conflicts) noexcept;
    PlasmaStatus evaluate_plasma(uint32_t n_sealed,
                                 uint32_t n_rollbacks,
                                 uint32_t n_lease_conflicts,
                                 uint64_t ts_ns = 0);

    static std::unordered_map<std::string, uint32_t>
    allocate_pillar_slots(uint32_t total_slots, const std::vector<PillarQuota>& pillars);

    CircuitBreakerDecision record_failure_reason(std::string_view failure_reason, uint64_t ts_ns);
    QuarantineDecision     record_non_executed(std::string_view task_id, NonExecutedReason reason);
    void                   clear_quarantine(std::string_view task_id);

    /* Band 2 quench latch (Schmitt: enter q<0.35, release q>0.55). */
    bool     quench_active() const noexcept { return plasma_quenched_; }
    void     note_lease_conflict() noexcept { ++lease_conflict_count_; }
    uint32_t lease_conflict_count() const noexcept { return lease_conflict_count_; }

    /* WIP Roping slot control */
    uint32_t effective_wip_cap() const noexcept;
    void     enqueue_ready(std::string task_id);
    std::vector<std::string> dispatch_available();
    bool     complete_active(std::string_view task_id);
    uint32_t active_slot_count() const noexcept { return static_cast<uint32_t>(active_tasks_.size()); }
    uint32_t ready_queue_size() const noexcept { return static_cast<uint32_t>(ready_queue_.size()); }

    /* Band 3: Slow Strategic (Second-Order MetaGovernor) */
    StopAuthorityDecision evaluate_stop_authority(const StopAuthorityInput& in);

    /* Band-1 estimator owned by the governor so callers that already hold a
     * governor (pipeline, daemon) can feed it without extra plumbing. */
    QueueingEstimator&       queueing_estimator() noexcept { return queueing_; }
    const QueueingEstimator& queueing_estimator() const noexcept { return queueing_; }

    /* Wired CP2/CP4/CP7 production path. Existing callers can bind the WAL,
     * declare setpoints, run Lyapunov/e-process certification and resolve
     * actuator proposals through this single object. */
    AdaptiveControlLoop&       control_loop() noexcept { return control_loop_; }
    const AdaptiveControlLoop& control_loop() const noexcept { return control_loop_; }

private:
    cyber::core::LamportClock* clock_ = nullptr;
    cyber::core::LamportClock  fallback_clock_;

    QueueingEstimator queueing_;
    AdaptiveControlLoop control_loop_;
    uint32_t band1_wip_cap_ = 8;
    bool     plasma_quenched_ = false;
    uint32_t lease_conflict_count_ = 0;

    std::unordered_map<std::string, std::vector<uint64_t>> failure_timestamps_;
    std::unordered_map<std::string, uint32_t>              quarantine_attempts_;

    std::vector<std::string> ready_queue_;
    std::vector<std::string> active_tasks_;

    std::string last_invariant_digest_;
    uint32_t    digest_repeat_count_ = 0;
};

/* ============================================================================
 * 3. Lifecycle Split, EntropyLoopGuard & Hash-Chained Lamport Replay
 * ============================================================================ */

enum class TaskLifecycleState : uint8_t {
    READY = 0,
    EXECUTING,
    VERIFYING,
    COMMITTING,
    SEALED,
    REAPED_STALE_PID,
    FAILED
};

struct ManagedTask {
    std::string        task_id;
    TaskLifecycleState state = TaskLifecycleState::READY;
    int32_t            worker_pid = -1;
    uint64_t           verifier_tid = 0;
    uint64_t           last_verifier_heartbeat_ns = 0;
    std::string        result_sha256;
};

class TaskLifecycleManager {
public:
    explicit TaskLifecycleManager(uint64_t verifier_heartbeat_timeout_ns = 5ULL * 1000ULL * 1000ULL * 1000ULL) noexcept
        : verifier_timeout_ns_(verifier_heartbeat_timeout_ns) {}

    bool start_executing(std::string task_id, int32_t worker_pid);
    bool transition_to_verifying(std::string_view task_id, uint64_t verifier_tid, uint64_t now_ns);
    bool heartbeat_verifier(std::string_view task_id, uint64_t verifier_tid, uint64_t now_ns);
    bool transition_to_committing(std::string_view task_id, uint64_t now_ns);
    bool transition_to_sealed(std::string_view task_id, std::string result_sha256, uint64_t now_ns);

    /* Checks EXECUTING worker PIDs only; NEVER checks worker_pid during VERIFYING or COMMITTING */
    uint32_t poll_watchdogs(uint64_t now_ns, const std::function<bool(int32_t)>& is_pid_alive);

    std::optional<ManagedTask> get_task(std::string_view task_id) const;
    uint64_t                   stale_pid_reaps() const noexcept { return stale_pid_reaps_; }
    uint64_t                   verifier_timeouts() const noexcept { return verifier_timeouts_; }

private:
    uint64_t                                     verifier_timeout_ns_;
    std::unordered_map<std::string, ManagedTask> tasks_;
    uint64_t                                     stale_pid_reaps_ = 0;
    uint64_t                                     verifier_timeouts_ = 0;
};

/* EntropyLoopGuard: triggers on >=12 repeated blocks at <=1.25 bits/token */
class EntropyLoopGuard {
public:
    explicit EntropyLoopGuard(uint32_t repeat_threshold = 12u, double max_bits_per_token = 1.25) noexcept
        : repeat_threshold_(repeat_threshold), max_bits_per_token_(max_bits_per_token) {}

    static double shannon_bits_per_token(std::string_view block) noexcept;

    /* Returns true if repetition collapse is detected */
    bool observe_block(std::string_view block);
    void reset() noexcept;

    uint32_t consecutive_low_entropy_repeats() const noexcept { return repeat_count_; }
    bool     collapsed() const noexcept { return collapsed_; }

private:
    uint32_t    repeat_threshold_;
    double      max_bits_per_token_;
    std::string last_block_sha_;
    uint32_t    repeat_count_ = 0;
    bool        collapsed_ = false;
};

/* Hash-Chained Lamport Event Log & Deterministic Replay */
struct LamportEvent {
    uint64_t    lamport_seq = 0;
    uint64_t    ts_ns = 0;
    std::string prev_sha256;
    std::string event_sha256;
    std::string actor;
    std::string verb;
    std::string payload;
};

enum class ReplayStatus : uint8_t {
    OK = 0,
    RESUME_DIVERGED,
    INVALID_RANGE
};

struct ReplayResult {
    ReplayStatus              status = ReplayStatus::OK;
    std::string               status_code; /* "OK" | "RESUME_DIVERGED" | "INVALID_RANGE" */
    uint64_t                  replayed_count = 0;
    uint64_t                  diverged_seq = 0;
    std::string               final_checkpoint_sha;
    std::string               diagnostic;
    std::vector<LamportEvent> replayed_events;
};

class LamportEventLog {
public:
    static std::string genesis_sha256();
    static std::string compute_event_sha256(uint64_t lamport_seq,
                                            uint64_t ts_ns,
                                            std::string_view prev_sha256,
                                            std::string_view actor,
                                            std::string_view verb,
                                            std::string_view payload);

    LamportEvent append(std::string actor,
                        std::string verb,
                        std::string payload,
                        uint64_t ts_ns = 0);

    ReplayResult replay(uint64_t from_seq,
                        uint64_t to_seq,
                        std::string_view expected_checkpoint_sha = {}) const;

    size_t                           size() const noexcept { return events_.size(); }
    const std::vector<LamportEvent>& events() const noexcept { return events_; }
    std::vector<LamportEvent>&       mutable_events_for_test() noexcept { return events_; }
    std::string                      head_sha256() const;

private:
    cyber::core::LamportClock clock_;
    std::vector<LamportEvent> events_;
};

} // namespace cyber::control
