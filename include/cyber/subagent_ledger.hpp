#pragma once

/*
 * Wave 3: subagent ledger.
 *
 * One row per spawned subagent, stored in SQLite through the dynamic loader
 * wrapper (cyber/sqlite_dyn.hpp). The ledger is the harness's memory around a
 * verifier: it records who spawned a child, why, which brief produced it, the
 * child's report, and the parent's decision to consume or reject that report.
 *
 * Lifecycle (the `state` column):
 *
 *   spawned --report--> reported --consume--> consumed
 *                              \--reject----> rejected
 *   spawned --fail----------------------------> failed
 *
 * A `reported` child whose report was never consumed or rejected is an ORPHAN:
 * work was done and its result is sitting unread. orphaned() returns exactly
 * those rows so a parent can drain or reject them.
 *
 * Dedupe: a spawn is keyed by (parent_session, brief_sha). Spawning the same
 * brief twice under the same parent returns the existing child id and writes
 * nothing. When the caller leaves brief_sha empty it is derived from the
 * parent session and the description, so identical briefs still dedupe.
 *
 * Every row can be rendered as a canonical, self-hashed receipt (sorted JSON
 * keys, no timestamps beyond the recorded ones, SHA-256 over the canonical
 * form). Producer != judge: the ledger stores the parent's decision, it never
 * invents one.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct sqlite3;

namespace cyber::control {

struct SubagentRecord {
    std::string id;
    std::string parent_session;
    std::string description;
    std::string brief_sha;
    std::string state; /* spawned|reported|consumed|failed|rejected */
    std::string result_summary;
    uint64_t    spawned_ns = 0;
    uint64_t    ended_ns   = 0;
};

struct SubagentReceipt {
    std::string id;
    std::string parent_session;
    std::string description;
    std::string brief_sha;
    std::string state;
    std::string decision; /* pending|consume|reject|fail */
    std::string reason;   /* parent's rejection reason, empty otherwise */
    std::string result_summary;
    uint64_t    spawned_ns = 0;
    uint64_t    ended_ns   = 0;
    std::string sha256; /* SHA-256 of the canonical receipt (excludes this field) */
};

/* True for one of the five documented states. */
bool valid_subagent_state(const std::string& state) noexcept;

class SubagentLedger {
public:
    SubagentLedger() = default;
    ~SubagentLedger();

    SubagentLedger(const SubagentLedger&)            = delete;
    SubagentLedger& operator=(const SubagentLedger&) = delete;

    /* Opens (creating if needed) a writable ledger and ensures the schema. */
    bool open(const std::string& path, std::string& err);

    /* Opens an existing ledger read-only. Mutating calls refuse in this mode. */
    bool open_readonly(const std::string& path, std::string& err);

    bool is_open() const noexcept { return db_ != nullptr; }
    bool is_readonly() const noexcept { return readonly_; }
    void close() noexcept;

    /* Records a spawn. The returned id is the stored child id; a duplicate
     * (parent_session, brief_sha) returns the existing id and writes nothing.
     * An empty id is generated from the brief sha, an empty brief_sha from the
     * parent session + description, and a zero spawned_ns from the clock.
     * Empty string on error. */
    std::string spawn(SubagentRecord rec, std::string& err);

    /* Attaches the child's report. Allowed only from `spawned`; a zero
     * ended_ns is filled from the clock. Summary is stored verbatim. */
    bool report(const std::string& id, const std::string& summary, uint64_t ended_ns,
                std::string& err);

    /* Marks a child as failed with a reason. Allowed from `spawned`. */
    bool fail(const std::string& id, const std::string& reason, uint64_t ended_ns,
              std::string& err);

    /* The parent's verdict on a `reported` child: consume it, or reject it
     * with a non-empty reason. A second decision is refused. */
    bool parent_decision(const std::string& id, bool consume, const std::string& reason,
                         std::string& err);

    /* Reads one row. False when the id is unknown. */
    bool get(const std::string& id, SubagentRecord& out) const;

    /* Children whose reports were never consumed or rejected (state
     * `reported`), oldest first. */
    std::vector<SubagentRecord> orphaned() const;

    /* Every row, oldest first. */
    std::vector<SubagentRecord> all() const;

    /* Canonical receipt for one row. sha256 covers the canonical JSON without
     * the sha field. Unknown id -> zeroed receipt and a typed err. */
    SubagentReceipt receipt(const std::string& id, std::string& err) const;

    /* Row count, 0 when not open. */
    std::size_t size() const;

private:
    sqlite3* db_       = nullptr;
    bool     readonly_ = false;
};

/* ------------------------------------------------------------------------- */
/* Exhaustive 6-gate delegation record                                        */
/*                                                                           */
/* A delegation receipt is a fixed std::array<DelegationGate, 6>: the shape    */
/* makes it structurally impossible to omit a gate. Each gate is one of        */
/* Enforced | Unavailable | Refused. A gate that was never evaluated is        */
/* Unavailable with a literal NODATA reason - never a silent pass. A receipt   */
/* is valid only when all six gates are Enforced.                              */
/* ------------------------------------------------------------------------- */

enum class GateVerdict : std::uint8_t { Enforced = 0, Unavailable = 1, Refused = 2 };

inline constexpr std::size_t kDelegationGateCount = 6;
inline constexpr std::uint8_t NEST_MAX_DEPTH_HARD_CAP = 2;

struct DelegationGate {
    std::string gate_name;
    GateVerdict state = GateVerdict::Unavailable;
    std::string reason;
};

struct SubagentDelegationRequest {
    std::string   parent_session_id;
    std::string   child_session_id;
    std::uint8_t  nesting_depth = 1;
    std::uint32_t active_children = 0;
    std::uint32_t max_children = 0;
    std::vector<std::string> parent_owned_paths;
    std::vector<std::string> child_owned_paths;
    std::uint64_t parent_budget = 0;
    std::uint64_t child_budget = 0;
    std::uint64_t parent_lease_expiry_ns = 0;
    std::uint64_t child_lease_expiry_ns = 0;
    std::string   parent_cell_fence;
    std::string   child_cell_fence;
};

struct SubagentDelegationReceipt {
    std::string parent_session_id;
    std::string child_session_id;
    std::uint8_t nesting_depth = 1;
    std::array<DelegationGate, kDelegationGateCount> gates{};
    std::string receipt_sha256;
};

/* "depth" | "ceiling" | "owned_paths" | "budget" | "lease" | "cell_fence". */
const char* delegation_gate_name(std::size_t index) noexcept;

/* Six Unavailable gates with NODATA:gate-not-evaluated:<name> reasons. */
std::array<DelegationGate, kDelegationGateCount> unevaluated_delegation_gates();

bool delegation_gate_passed(const DelegationGate& gate) noexcept;

/* SHA-256 over the canonical length-prefixed receipt fields. */
std::string delegation_receipt_sha256(const SubagentDelegationReceipt& receipt);

/* Evaluates all six gates; every gate is always filled in. */
SubagentDelegationReceipt evaluate_subagent_delegation(
    const SubagentDelegationRequest& request);

/* True only when depth is 1..2, all six gates are Enforced and the receipt
 * hash matches. `why` (when non-null) receives the first refusal reason. */
bool valid_delegation_receipt(const SubagentDelegationReceipt& receipt,
                              std::string* why = nullptr);

/* "depth=Enforced;ceiling=Enforced;...;cell_fence=Unavailable" - one stable
 * line that records every gate's verdict. */
std::string delegation_gate_summary(const SubagentDelegationReceipt& receipt);

} // namespace cyber::control
