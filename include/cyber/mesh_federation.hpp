#pragma once

/*
 * cyber::mesh - single-authority federated multi-node mesh primitives
 * (Plan 31 W25, REQ-31-63, CW_31_43).
 *
 * Law 7 (One Authority) is the whole design:
 *   - the primary cyberd is the sole WAL writer, MergeQueue, key custodian and
 *     L5 seal authority;
 *   - a remote worker is an untrusted stateless leaf executor. It may run a
 *     leased slice and return an artifact, but it can NEVER seal a result.
 *     MeshSliceResult::primary_l5_verified is written only by primary L5 code
 *     after it independently re-derives the artifact digest. A worker's own
 *     "PASS" claim is advisory input, never a verdict.
 *
 * Lifecycle: WorkerEnrolled -> SliceLeased -> RemoteSandboxedExec ->
 * ArtifactReturned -> PrimaryL5IndependentVerify -> LocalMergeQueue |
 * WorkerQuarantined.
 *
 * Enrollment is mutual: the worker proves possession of the per-node shared
 * key (HMAC over mesh_enrollment_payload) and the primary returns a proof
 * (mesh_primary_ack) the worker can verify with the same key. The key is
 * never placed in a descriptor, receipt, result or error string; the primary
 * keeps it only in its in-process keyring so it can verify later worker
 * attestations.
 *
 * Rights default-deny: MeshNodeDescriptor::allows_operator_private_code is
 * false unless explicitly granted. A private/quarantined repo slice is refused
 * at lease time and again at admission time with RED:mesh-rights-denied, so
 * such a slice never leaves the host.
 *
 * Byzantine handling: a returned artifact whose claimed SHA-256 differs from
 * the primary's independently recomputed SHA-256 (or whose primary oracle
 * failed) earns a strike and immediate quarantine
 * (RED:mesh-byzantine-artifact). Strikes live in the primary's ledger and
 * survive re-enrollment. Quarantine is liftable only while
 * byzantine_strikes < kByzantineStrikeLimit; the third strike is permanent
 * (RED:mesh-strike-limit-reached). Absence of the primary verification is
 * NODATA, never a strike and never a pass.
 */

#include "cyber/auth_sign.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::mesh {

enum class WorkerCapability : std::uint32_t {
    CpuBuild      = 1u << 0,
    Avx2Compute   = 1u << 1,
    GpuLocalLlm   = 1u << 2,
    FuzzSanitizer = 1u << 3,
    SixLangLsp    = 1u << 4
};

inline constexpr std::uint32_t kAllWorkerCapabilities = 0x1Fu;

/* Three byzantine artifacts retire a worker permanently. */
inline constexpr std::uint32_t kByzantineStrikeLimit = 3;

/* A lease may not outlive this horizon (24 h) even if the caller asks. */
inline constexpr std::uint64_t kMaxLeaseTtlNs = 24ull * 60ull * 60ull * 1000000000ull;

/* One enrolled remote executor. `key_id` names the per-node key; the key
 * material itself is never stored here. `quarantined` is primary-owned state:
 * a worker cannot clear it by re-enrolling or by claiming a PASS. */
struct MeshNodeDescriptor {
    std::string node_id;
    std::string key_id;
    std::string hw_fingerprint;                 /* CPUID + RAM + GPU VRAM + thermal cap */
    std::uint32_t capability_mask{0};
    std::uint64_t last_heartbeat_ns{0};
    bool quarantined{false};
    bool allows_operator_private_code{false};   /* Default-deny rights fence */
};

/* Primary-issued work lease. `repo_private_or_quarantined` is
 * primary-owned and is bound into the signed lease payload, so admission can
 * enforce the rights fence from the lease itself instead of trusting a caller
 * boolean. */
struct MeshSliceLease {
    std::string slice_id;
    std::string node_id;
    std::string worktree_bundle_sha256;
    std::string env_snapshot_sha256;            /* U31 hermetic env pin */
    std::uint64_t expires_ns{0};
    bool repo_private_or_quarantined{false};    /* Rights fence, signed */
    auth::SignedEnvelope primary_grant;
};

/* What a worker returns. `primary_l5_verified` is the ONLY seal bit and is
 * set exclusively by primary L5 after independent verification; a remote
 * worker never sets it (see make_remote_worker_result). `nodata_reason`
 * carries "MESH_VERIFIED_BY_PRIMARY_L5" on success or a RED:/NODATA: reason. */
struct MeshSliceResult {
    std::string slice_id;
    std::string artifact_sha256;
    auth::SignedEnvelope worker_attestation;
    bool primary_l5_verified{false};
    std::string nodata_reason;
    /* True when a rejected Byzantine artifact put the slice back on the
     * primary's local execution queue (never back on the offending worker). */
    bool redispatched_locally{false};
};

/* Deterministic circuit breaker for a worker. No clock reads and no RNG:
 * the caller supplies now_ns, so the same (failure, time) sequence always
 * yields the same open/close decisions and the same exponential backoff. */
enum class MeshCircuitState : std::uint8_t { Closed = 0, Open = 1, HalfOpen = 2 };

struct MeshCircuitBreaker {
    std::uint32_t failure_threshold{1};
    std::uint64_t base_backoff_ns{1000000000ull};
    std::uint64_t max_backoff_ns{60000000000ull};

    /* True when the circuit permits work at now_ns. An open circuit becomes
     * a half-open probe once its backoff horizon has elapsed. */
    bool allow(std::uint64_t now_ns) const noexcept {
        return !open_ || now_ns >= open_until_ns_;
    }

    MeshCircuitState state(std::uint64_t now_ns) const noexcept {
        if (!open_) return MeshCircuitState::Closed;
        return now_ns < open_until_ns_ ? MeshCircuitState::Open
                                      : MeshCircuitState::HalfOpen;
    }

    std::uint32_t consecutive_failures() const noexcept { return failures_; }
    std::uint64_t open_until_ns() const noexcept { return open_until_ns_; }

    /* Exponential from base_backoff_ns, capped at max_backoff_ns. */
    std::uint64_t backoff_ns() const noexcept {
        if (base_backoff_ns == 0 || max_backoff_ns == 0) return 0;
        const std::uint32_t threshold = failure_threshold == 0 ? 1 : failure_threshold;
        const std::uint32_t exponent = failures_ > threshold ? failures_ - threshold : 0;
        std::uint64_t delay = base_backoff_ns;
        for (std::uint32_t i = 0; i < exponent && delay < max_backoff_ns; ++i) {
            if (delay > max_backoff_ns / 2) {
                delay = max_backoff_ns;
                break;
            }
            delay *= 2;
        }
        return delay > max_backoff_ns ? max_backoff_ns : delay;
    }

    void record_success() noexcept {
        failures_ = 0;
        open_ = false;
        open_until_ns_ = 0;
    }

    void record_failure(std::uint64_t now_ns) noexcept {
        ++failures_;
        const std::uint32_t threshold = failure_threshold == 0 ? 1 : failure_threshold;
        if (failures_ < threshold) return;
        open_ = true;
        const std::uint64_t delay = backoff_ns();
        open_until_ns_ =
            now_ns > std::numeric_limits<std::uint64_t>::max() - delay
                ? std::numeric_limits<std::uint64_t>::max()
                : now_ns + delay;
    }

private:
    std::uint32_t failures_{0};
    bool open_{false};
    std::uint64_t open_until_ns_{0};
};

/* Primary-owned strike ledger for one node. */
struct MeshNodeHealth {
    std::uint32_t byzantine_strikes{0};
    bool permanent_quarantine{false};
    MeshCircuitBreaker circuit;
};

/* Worker -> primary enrollment request. `node_shared_key` is consumed for
 * proof checking and keyring storage, never echoed. `pinned_hw_fingerprint`
 * is optional TOFU pin (empty = accept the attested fingerprint). */
struct MeshEnrollRequest {
    MeshNodeDescriptor node;
    std::string presented_key_id;
    std::string presented_hw_fingerprint;
    std::string pinned_hw_fingerprint;
    std::string node_shared_key;
    std::string worker_proof_hmac_hex;
};

/* Primary -> worker enrollment acknowledgement. `primary_proof_hmac_hex`
 * lets the worker verify that the primary also holds the shared key. */
struct MeshEnrollmentReceipt {
    MeshNodeDescriptor node;
    std::string primary_proof_hmac_hex;
};

/* Request for a work slice. `repo_private_or_quarantined` triggers the rights
 * fence; `required_capabilities` is checked against the node's mask. */
struct MeshSliceRequest {
    std::string slice_id;
    std::string worktree_bundle_sha256;
    std::string env_snapshot_sha256;
    std::uint64_t ttl_ns{0};
    bool repo_private_or_quarantined{false};
    std::uint32_t required_capabilities{0};
};

/* A worker's returned artifact claim. `worker_claimed_pass` is recorded for
 * the audit trail only: no admission decision reads it as truth. */
struct MeshArtifactClaim {
    std::string slice_id;
    std::string claimed_artifact_sha256;
    auth::SignedEnvelope worker_attestation;
    bool worker_claimed_pass{false};
};

/* The primary's independent re-derivation. Both fields are produced by
 * primary L5, never by the worker. An empty digest means the primary has not
 * verified yet (NODATA), not that the artifact is empty. */
struct MeshPrimaryVerification {
    std::string recomputed_artifact_sha256;
    bool oracle_passed{false};
};

/* Canonical, length-framed payloads. Signer and verifier share them. */
std::string mesh_enrollment_payload(const MeshNodeDescriptor& node,
                                    std::string_view presented_key_id);
std::string mesh_worker_proof(std::string_view node_shared_key,
                              const MeshNodeDescriptor& node,
                              std::string_view presented_key_id);
std::string mesh_primary_ack(std::string_view node_shared_key, std::string_view node_id);
std::string mesh_lease_payload(const MeshSliceLease& lease);
std::string mesh_worker_attestation_payload(std::string_view slice_id,
                                           std::string_view artifact_sha256);

/* Primary L5 oracle over the actual artifact bytes. `context` is opaque
 * caller state; the oracle must not be the worker (producer != judge). */
using MeshOracleFn = bool (*)(std::string_view artifact_bytes, void* context);

/* Primary-side independent re-derivation: SHA-256 over the bytes the primary
 * received, plus the primary oracle verdict. This is the only producer of a
 * MeshPrimaryVerification, and it never reads a worker claim. */
MeshPrimaryVerification primary_l5_verify(std::string_view artifact_bytes,
                                          MeshOracleFn oracle,
                                          void* oracle_context = nullptr);

/* True iff the primary sealed this result. */
bool mesh_slice_verified(const MeshSliceResult& result) noexcept;

/* A slice rejected as Byzantine and re-queued for local primary execution. */
struct MeshLocalRedispatch {
    std::string slice_id;
    std::string reason;
    std::uint64_t sequence{0};
};

/* Build a worker-side result. Regardless of what the worker believes, the
 * seal bit is forced false: only primary L5 can set it. */
MeshSliceResult make_remote_worker_result(std::string slice_id,
                                          std::string artifact_sha256,
                                          auth::SignedEnvelope worker_attestation);

/*
 * Primary-side admission of one returned artifact.
 *
 * Preconditions are checked in authority order:
 *   1. rights fence   -> RED:mesh-rights-denied
 *   2. quarantine     -> RED:mesh-worker-quarantined | RED:mesh-worker-banned
 *   3. lease binding  -> RED:mesh-lease-node-mismatch | RED:mesh-lease-slice-mismatch
 *   4. lease expiry   -> RED:mesh-lease-expired
 *   5. grant signature-> NODATA:mesh-lease-key-unavailable | RED:mesh-lease-grant-invalid
 *                        RED:mesh-lease-grant-payload-mismatch
 *   6. worker attest. -> NODATA:mesh-attestation-key-absent |
 *                        RED:mesh-worker-attestation-invalid
 *   7. presence       -> NODATA:mesh-artifact-absent | NODATA:mesh-primary-verify-absent
 *   8. primary L5     -> MESH_VERIFIED_BY_PRIMARY_L5 |
 *                        RED:mesh-byzantine-artifact (strike + quarantine)
 *
 * The worker's claimed PASS is never consulted for the verdict.
 */
MeshSliceResult admit_mesh_worker_artifact(MeshNodeDescriptor& worker,
                                           MeshNodeHealth& health,
                                           const MeshSliceLease& lease,
                                           std::string_view node_verification_key,
                                           bool repo_private_or_quarantined,
                                           std::uint64_t now_ns,
                                           const MeshArtifactClaim& claim,
                                           const MeshPrimaryVerification& primary);

/*
 * Primary registry: the single authority's in-process view of enrolled nodes,
 * their strike ledgers, and the leases it has issued. Not thread-safe by
 * itself; the control plane serializes it.
 */
class MeshFederation {
public:
    std::expected<MeshEnrollmentReceipt, std::string> enroll(const MeshEnrollRequest& request);

    /* Signs a lease with the operator key (U22 custody). Refuses private
     * slices for nodes without the explicit private-code grant. */
    std::expected<MeshSliceLease, std::string> lease(std::string_view node_id,
                                                    const MeshSliceRequest& request,
                                                    std::uint64_t now_ns);

    /* Looks up the enrolled node and the lease the primary issued, then calls
     * admit_mesh_worker_artifact(). */
    MeshSliceResult admit_worker_artifact(std::string_view node_id,
                                          std::string_view slice_id,
                                          const MeshArtifactClaim& claim,
                                          const MeshPrimaryVerification& primary,
                                          bool repo_private_or_quarantined,
                                          std::uint64_t now_ns);

    /* Same admission, but the primary derives MeshPrimaryVerification itself
     * from the received bytes and its own oracle. The worker cannot supply
     * the verification struct, so a self-declared PASS/seal is unrepresentable
     * on this path. */
    MeshSliceResult admit_worker_artifact_verified(std::string_view node_id,
                                                   std::string_view slice_id,
                                                   const MeshArtifactClaim& claim,
                                                   std::string_view artifact_bytes,
                                                   MeshOracleFn oracle,
                                                   void* oracle_context,
                                                   bool repo_private_or_quarantined,
                                                   std::uint64_t now_ns);

    const MeshNodeDescriptor* find_node(std::string_view node_id) const noexcept;
    MeshNodeHealth health(std::string_view node_id) const noexcept;

    /* Byzantinely rejected slices queued for local execution, FIFO. */
    const std::vector<MeshLocalRedispatch>& local_redispatches() const noexcept;
    std::size_t redispatch_count() const noexcept;
    std::expected<MeshLocalRedispatch, std::string> take_local_redispatch();

    /* Clears a non-permanent quarantine. Returns false when the node was not
     * quarantined. Refuses at/after kByzantineStrikeLimit. */
    std::expected<bool, std::string> lift_quarantine(std::string_view node_id);

    std::size_t node_count() const noexcept;
    std::size_t leases_issued() const noexcept;

private:
    struct Entry {
        MeshNodeDescriptor node;
        MeshNodeHealth health;
        std::string verification_key; /* primary keyring; never exposed */
    };

    Entry* find_entry(std::string_view node_id) noexcept;
    const Entry* find_entry(std::string_view node_id) const noexcept;
    const MeshSliceLease* find_lease(std::string_view slice_id) const noexcept;

    std::vector<Entry> nodes_;
    std::vector<MeshSliceLease> leases_;
    std::vector<MeshLocalRedispatch> redispatches_;
    std::uint64_t lamport_seq_{0};
    std::uint64_t redispatch_seq_{0};
};

} // namespace cyber::mesh
