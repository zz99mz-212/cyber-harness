#pragma once
/*
 * LeaseCommitLog - exclusive lease + one-shot commit receipts
 * (Plan 30 Law 7 / F05 engine split).
 *
 * Semantics:
 *   - acquire() grants a lease id to exactly one holder. The lease is
 *     exclusive until release() or expiry; a second holder is refused while
 *     it is live.
 *   - commit() serializes per lease. Exactly one attempt records a receipt;
 *     every other attempt gets a typed LeaseCommitStatus refusal (never a
 *     silent success). A commit on an expired lease is refused.
 *   - A receipt is the 4-tuple (before_sha, after_sha, gate_sha, control_sha)
 *     sealed by a SHA-256 digest. verify() recomputes the digest, so a 1-bit
 *     tamper of any receipt field is detected.
 *   - Leases and receipts live in SQLite (WAL) and are durable across reopen.
 *   - Dual-control (Plan 02 REQ-A02-08 / Plan 09 REQ-A09-02): when a commit
 *     sets `dual_control = true`, it must carry two DISTINCT issuer approvals
 *     at the lease's current epoch. Same-issuer pairs are refused, stale
 *     epochs are refused, a half-redeemed approval pair leaves no state
 *     (refused atomically), and replaying a committed lease is refused.
 *     The legacy single-holder path (`dual_control = false`, `epoch = 0`) is
 *     unchanged; every lease still carries a monotonic epoch that advances on
 *     each (re)acquire/renew and is recorded on dual/epoch-fenced receipts.
 *
 * Implementation: src/control/leases_commit.cpp.
 */
#include "cyber/storage.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::runtime {

enum class LeaseCommitStatus : uint8_t {
    Committed = 0,
    RefusedLeaseExpired,
    RefusedLeaseAlreadyCommitted,
    RefusedLeaseNotHeld,
    RefusedGate,
    RefusedControl,
    NoDataStorage,
    /* Dual-control / epoch-fence refusals (REQ-A02-08 / REQ-A09-02). */
    RefusedSameIssuer,
    RefusedStaleEpoch,
    RefusedHalfRedeem,
    RefusedReplay,
    RefusedMissingIssuer,
};

const char* lease_commit_status_name(LeaseCommitStatus status) noexcept;

/* One issuer's approval of a commit/clause. `issuer_id` (or, when absent,
 * `issuer_key_sha256`) identifies the issuer; two approvals are distinct only
 * when both their issuer ids and their non-empty key fingerprints differ. */
struct IssuerApproval {
    std::string issuer_id;
    std::string issuer_key_sha256;
    std::string approval_sha256;
    bool        approved = false;
};

/* Typed verdict for the pure dual-issuer/epoch validation rule. */
enum class DualControlVerdict : uint8_t {
    Accepted = 0,
    SameIssuer,
    StaleEpoch,
    HalfRedeem,
    Replay,
    MissingIssuer,
};

const char* dual_control_verdict_name(DualControlVerdict verdict) noexcept;

/* Pure validator shared by the lease commit log and the upgrade promotion
 * gate. Exactly two approved, distinct issuers must approve at the current
 * epoch; an already-redeemed lease is a replay. Any absent/partial approval is
 * refused, never defaulted to a pass. An approved entry with no issuer identity
 * is `MissingIssuer`; an approved entry with no `approval_sha256` signature is
 * an incomplete redemption (`HalfRedeem`). */
DualControlVerdict validate_dual_issuer_approvals(
    const std::vector<IssuerApproval>& approvals,
    uint64_t request_epoch,
    uint64_t current_epoch,
    bool already_redeemed = false) noexcept;

struct LeaseGrant {
    bool        granted    = false;
    std::string reason;
    uint64_t    expires_ns = 0;
    /* Monotonic lease epoch: starts at 1 and increments on every (re)acquire
     * or renew, so a copy taken at an older epoch is stale. */
    uint64_t    epoch      = 0;
};

struct LeaseCommitReceipt {
    std::string lease_id;
    std::string before_sha;
    std::string after_sha;
    std::string gate_sha;
    std::string control_sha;
    uint64_t    seq          = 0;
    uint64_t    committed_ns = 0;
    /* Dual-control / epoch-fence fields. Zero/empty for legacy receipts. */
    uint64_t    epoch        = 0;
    bool        dual_control = false;
    std::string issuer_a;
    std::string issuer_b;
    /* SHA-256 over the canonical encoding of every field above. */
    std::string digest_hex;
};

struct LeaseCommitRequest {
    std::string lease_id;
    std::string holder_id;
    std::string before_sha;
    std::string after_sha;
    std::string gate_sha;
    std::string control_sha;
    bool        gate_passed    = true;
    bool        control_passed = true;
    /* Injectable clock for deterministic tests; 0 => cyber::core::now_ns(). */
    uint64_t    now_ns         = 0;
    /* Explicit dual-control mode. Default false preserves the legacy
     * single-holder behaviour. When true, `approvals` must carry two distinct
     * approved issuers at `epoch`; `epoch` must equal the lease's current
     * epoch. A non-zero `epoch` on a single-holder commit is also fenced. */
    bool                        dual_control = false;
    uint64_t                    epoch        = 0;
    std::vector<IssuerApproval> approvals;
};

struct LeaseCommitOutcome {
    LeaseCommitStatus  status = LeaseCommitStatus::NoDataStorage;
    LeaseCommitReceipt receipt;
    std::string        reason;

    bool committed() const noexcept { return status == LeaseCommitStatus::Committed; }
};

class LeaseCommitLog {
public:
    explicit LeaseCommitLog(std::string db_path, bool init_schema = true);
    ~LeaseCommitLog();

    LeaseCommitLog(const LeaseCommitLog&)            = delete;
    LeaseCommitLog& operator=(const LeaseCommitLog&) = delete;

    /* Grant (or renew, for the same holder) an exclusive lease. */
    LeaseGrant acquire(std::string_view lease_id,
                       std::string_view holder_id,
                       uint64_t         ttl_ns,
                       uint64_t         now_ns = 0);

    /* Release only if holder_id still owns the lease. */
    bool release(std::string_view lease_id, std::string_view holder_id);

    /* Serialized, one-shot commit on a held, unexpired lease. */
    LeaseCommitOutcome commit(const LeaseCommitRequest& req);

    std::optional<LeaseCommitReceipt> receipt_for(std::string_view lease_id) const;

    /* Current monotonic epoch of a lease, or nullopt when the lease is unknown. */
    std::optional<uint64_t> current_epoch(std::string_view lease_id) const;

    static std::string compute_digest(const LeaseCommitReceipt& receipt);
    static bool        verify(const LeaseCommitReceipt& receipt);

    uint64_t           committed_count() const;
    uint64_t           refused_count() const noexcept {
        return refused_.load(std::memory_order_acquire);
    }
    const std::string& db_path() const noexcept;

private:
    std::unique_ptr<cyber::storage::AsyncWalWriter> wal_;
    mutable std::mutex                             mu_;
    mutable std::atomic<uint64_t>                   refused_{0};
};

} // namespace cyber::runtime
