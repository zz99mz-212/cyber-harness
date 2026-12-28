#pragma once

/*
 * controller_arbiter.hpp - Plan 12 CP7: one deterministic write path for
 * competing controller proposals.
 *
 * Total order (Plan 12 §4): SAFETY > FREEZE > VETO > CAP(min) > SETPOINT.
 * Within a class the order is priority_q16 descending, controller_id
 * ascending, value bit pattern ascending, why-receipt ascending. The order is
 * a strict weak order over every field, so resolve() is invariant under input
 * permutation. CAP proposals compose by min; a CAP also clamps a SETPOINT.
 *
 * Dual authority. Two controllers submitting the same class with the same
 * priority but different values is not a tie to be broken silently: the action
 * is rejected with ARBITER_DUAL_AUTHORITY (controller ids sorted in the
 * reason, so the rejection is permutation-invariant too).
 *
 * Receipt. Every resolve() emits the Plan-12 `control` block as canonical
 * JSON with producer_plane != judge_plane and a SHA-256 over exactly that
 * canonical byte string. validate_actuator_write() refuses any actuator write
 * whose value or receipt does not match the certified action; ActuatorBus is
 * the only write path and records only validated writes.
 *
 * Honest limits. The judge is a deterministic re-derivation inside the same
 * binary (verify_control_receipt), not a second implementation or process.
 * This is the receipt.v1 control block; the canonical receipt.v3 schema is not
 * shipped in this tree.
 */

#include "cyber/setpoint_registry.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::control {

/* ============================================================================
 * 1. Proposals and total order
 * ============================================================================ */

enum class ProposalKind : uint8_t {
    kSetpoint = 0,
    kCap,
    kVeto,
    kFreeze,
    kSafety,
    kCount
};

std::string_view proposal_kind_name(ProposalKind kind) noexcept;
/* SAFETY=5, FREEZE=4, VETO=3, CAP=2, SETPOINT=1, invalid=0. */
uint8_t proposal_kind_rank(ProposalKind kind) noexcept;

struct ControllerProposal {
    CvrId        actuator{};
    ProposalKind kind = ProposalKind::kSetpoint;
    double       value = 0.0;
    int32_t      priority_q16 = 0;
    uint32_t     controller_id = 0; /* 0 is anonymous and is refused */
    std::string  why_receipt;       /* optional; when set it must be 64-hex */
};

struct FinalAction {
    bool                 valid = false;
    bool                 held = false; /* set by ArbiterDwellGuard only */
    CvrId                actuator{};
    double               value = 0.0;
    ProposalKind         winning_kind = ProposalKind::kSetpoint;
    uint32_t             winning_controller = 0;
    std::vector<uint32_t> contributing_controllers; /* ascending, unique */
    std::string          code;   /* ARBITER_OK / ARBITER_VETO / ... */
    std::string          reason; /* typed detail */
    std::string          proposals_sha256;
    uint64_t             proposal_count = 0;
    std::string          control_receipt_json;
    std::string          control_receipt_sha256;
};

/* ============================================================================
 * 2. Control receipt block (Plan 12 §5, receipt.v1 control block)
 * ============================================================================ */

struct ControlReceipt {
    std::string          schema = "cyber.control.receipt.v1";
    std::string          receipt_id;
    std::string          producer_plane = "control.arbiter";
    std::string          judge_plane = "control.arbiter.verify";
    std::string          actuator;
    std::string          winning_kind;
    uint32_t             winning_controller = 0;
    std::vector<uint32_t> contributing_controllers;
    std::string          verdict;
    double               value = 0.0;
    uint64_t             proposal_count = 0;
    std::string          proposals_sha256;
};

std::string canonical_control_receipt_json(const ControlReceipt& receipt);
std::string compute_control_receipt_sha256(const ControlReceipt& receipt);

/* Canonical digest of the proposal multiset (order-independent). */
std::string proposals_digest(std::span<const ControllerProposal> proposals);

/* ============================================================================
 * 3. Arbiter
 * ============================================================================ */

class ControllerArbiter {
public:
    /* Resolve one actuator. All proposals must name the same actuator; a span
     * covering several is ARBITER_MULTIPLE_ACTUATORS (use resolve_all). */
    FinalAction resolve(std::span<const ControllerProposal> proposals) const;

    /* One FinalAction per actuator, ascending actuator order, each resolved
     * independently from the subset for that actuator. */
    std::vector<FinalAction> resolve_all(std::span<const ControllerProposal> proposals) const;

    /* Re-derive the receipt from the action fields and compare the canonical
     * JSON and SHA. A receipt that does not verify is never accepted. */
    static bool verify_control_receipt(const FinalAction& action, std::string* err = nullptr);
};

/* ============================================================================
 * 4. Actuator write guard
 * ============================================================================ */

struct ActuatorWrite {
    CvrId       actuator{};
    double      value = 0.0;
    std::string control_receipt_sha256;
};

struct WriteVerdict {
    bool        allowed = false;
    std::string code;
    std::string reason;
};

WriteVerdict validate_actuator_write(const FinalAction& action, const ActuatorWrite& write);

/* The single write path: validates first, records only accepted writes. */
class ActuatorBus {
public:
    WriteVerdict                      apply(const FinalAction& action, const ActuatorWrite& write);
    size_t                            write_count() const noexcept { return writes_.size(); }
    const std::vector<ActuatorWrite>&  writes() const noexcept { return writes_; }

private:
    std::vector<ActuatorWrite> writes_;
};

/* ============================================================================
 * 5. No-flap dwell guard (optional, after the arbiter)
 * ============================================================================ */

struct ArbiterDwellConfig {
    uint64_t min_dwell_ns = 0;
    double   deadband = 0.0;
};

/* Holds the previous valid action while the new one is inside the deadband of
 * the same class, or before min_dwell_ns has elapsed. A rejection is never
 * held: safety actions and typed refusals pass through immediately. */
class ArbiterDwellGuard {
public:
    explicit ArbiterDwellGuard(ArbiterDwellConfig config = {});

    FinalAction apply(const FinalAction& next, uint64_t now_ns);
    void        reset();
    bool        holding() const noexcept { return holding_; }

private:
    struct Held {
        FinalAction action;
        uint64_t    since_ns = 0;
    };

    ArbiterDwellConfig                              config_;
    std::array<std::optional<Held>, kCvrCount>       held_{};
    bool                                            holding_ = false;
};

} // namespace cyber::control
