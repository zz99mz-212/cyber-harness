/*
 * cyber::mesh - single-authority federated mesh primitives (Plan 31 W25,
 * REQ-31-63, CW_31_43).
 *
 * Deterministic: no RNG, no clock reads, no unordered iteration. Time and the
 * operator key are caller/environment inputs. The remote worker is untrusted;
 * the primary L5 re-derivation is the only thing that can seal a result.
 */

#include "cyber/mesh_federation.hpp"

#include "cyber/core.hpp"

#include <limits>
#include <utility>

namespace cyber::mesh {
namespace {

constexpr std::string_view kEnrollTag = "cyber.mesh.enroll.v1\n";
constexpr std::string_view kAckTag    = "cyber.mesh.primary-ack.v1\n";
constexpr std::string_view kLeaseTag  = "cyber.mesh.lease.v1\n";
constexpr std::string_view kAttestTag = "cyber.mesh.worker-attest.v1\n";

void append_field(std::string& out, std::string_view name, std::string_view value) {
    out.append(name);
    out.push_back('=');
    out.append(std::to_string(value.size()));
    out.push_back(':');
    out.append(value.data(), value.size());
    out.push_back('\n');
}

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool is_hex64(std::string_view text) noexcept {
    if (text.size() != 64) return false;
    for (const char c : text) {
        if (hex_nibble(c) < 0) return false;
    }
    return true;
}

/* Length-independent-early-exit-free comparison for MACs. */
bool constant_time_eq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

bool valid_node_id(std::string_view id) noexcept {
    if (id.empty() || id.size() > 128) return false;
    for (const char c : id) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u <= 0x20u || u == 0x7Fu || c == '|' || c == '/' || c == '\\') return false;
    }
    return true;
}

bool has_capabilities(std::uint32_t available, std::uint32_t required) noexcept {
    return (required & ~available) == 0;
}

} // namespace

/* ------------------------------------------------------------------ */
/* Canonical payloads                                                   */
/* ------------------------------------------------------------------ */

std::string mesh_enrollment_payload(const MeshNodeDescriptor& node,
                                    std::string_view presented_key_id) {
    std::string out(kEnrollTag);
    append_field(out, "node_id", node.node_id);
    append_field(out, "key_id", node.key_id);
    append_field(out, "presented_key_id", presented_key_id);
    append_field(out, "hw_fingerprint", node.hw_fingerprint);
    append_field(out, "capability_mask", std::to_string(node.capability_mask));
    append_field(out, "allows_operator_private_code",
                 node.allows_operator_private_code ? "1" : "0");
    return out;
}

std::string mesh_worker_proof(std::string_view node_shared_key,
                              const MeshNodeDescriptor& node,
                              std::string_view presented_key_id) {
    return cyber::core::hmac_sha256_hex(node_shared_key,
                                       mesh_enrollment_payload(node, presented_key_id));
}

std::string mesh_primary_ack(std::string_view node_shared_key, std::string_view node_id) {
    std::string payload(kAckTag);
    append_field(payload, "node_id", node_id);
    return cyber::core::hmac_sha256_hex(node_shared_key, payload);
}

std::string mesh_lease_payload(const MeshSliceLease& lease) {
    std::string out(kLeaseTag);
    append_field(out, "slice_id", lease.slice_id);
    append_field(out, "node_id", lease.node_id);
    append_field(out, "worktree_bundle_sha256", lease.worktree_bundle_sha256);
    append_field(out, "env_snapshot_sha256", lease.env_snapshot_sha256);
    append_field(out, "expires_ns", std::to_string(lease.expires_ns));
    append_field(out, "repo_private_or_quarantined",
                 lease.repo_private_or_quarantined ? "1" : "0");
    return out;
}

std::string mesh_worker_attestation_payload(std::string_view slice_id,
                                           std::string_view artifact_sha256) {
    std::string out(kAttestTag);
    append_field(out, "slice_id", slice_id);
    append_field(out, "artifact_sha256", artifact_sha256);
    return out;
}

/* ------------------------------------------------------------------ */
/* Primary L5 independent verification                                  */
/* ------------------------------------------------------------------ */

MeshPrimaryVerification primary_l5_verify(std::string_view artifact_bytes,
                                          MeshOracleFn oracle,
                                          void* oracle_context) {
    MeshPrimaryVerification verification;
    /* The primary hashes the bytes it actually received. It never copies a
     * digest out of the worker's claim. */
    verification.recomputed_artifact_sha256 = cyber::core::sha256_hex(artifact_bytes);
    verification.oracle_passed =
        oracle != nullptr && oracle(artifact_bytes, oracle_context);
    return verification;
}

/* ------------------------------------------------------------------ */
/* Result helpers                                                       */
/* ------------------------------------------------------------------ */

bool mesh_slice_verified(const MeshSliceResult& result) noexcept {
    return result.primary_l5_verified;
}

MeshSliceResult make_remote_worker_result(std::string slice_id,
                                          std::string artifact_sha256,
                                          auth::SignedEnvelope worker_attestation) {
    MeshSliceResult result;
    result.slice_id = std::move(slice_id);
    result.artifact_sha256 = std::move(artifact_sha256);
    result.worker_attestation = std::move(worker_attestation);
    /* A remote worker NEVER sets sealed=true, whatever it claims. */
    result.primary_l5_verified = false;
    return result;
}

/* ------------------------------------------------------------------ */
/* Primary admission                                                    */
/* ------------------------------------------------------------------ */

MeshSliceResult admit_mesh_worker_artifact(MeshNodeDescriptor& worker,
                                           MeshNodeHealth& health,
                                           const MeshSliceLease& lease,
                                           std::string_view node_verification_key,
                                           bool repo_private_or_quarantined,
                                           std::uint64_t now_ns,
                                           const MeshArtifactClaim& claim,
                                           const MeshPrimaryVerification& primary) {
    MeshSliceResult result;
    result.slice_id = claim.slice_id;
    result.artifact_sha256 = claim.claimed_artifact_sha256;
    result.worker_attestation = claim.worker_attestation;
    result.primary_l5_verified = false; /* only primary L5 may seal */

    const auto refuse = [&result](std::string_view reason) -> MeshSliceResult {
        result.nodata_reason = std::string(reason);
        result.primary_l5_verified = false;
        return result;
    };

    /* 1. Rights fence outranks everything: a private/quarantined slice must
     *    not be processed for a node without the explicit private-code grant.
     *    The signed lease carries the primary's classification, so a caller
     *    cannot downgrade a private slice by passing false here. */
    const bool private_slice = repo_private_or_quarantined ||
                               lease.repo_private_or_quarantined;
    if (private_slice && !worker.allows_operator_private_code) {
        return refuse("RED:mesh-rights-denied");
    }

    /* 2. A quarantined worker gets no verdict on its artifact. */
    if (worker.quarantined) {
        return refuse(health.permanent_quarantine ? "RED:mesh-worker-banned"
                                                  : "RED:mesh-worker-quarantined");
    }

    /* 3. The lease must be for this node and this slice. */
    if (lease.node_id != worker.node_id) return refuse("RED:mesh-lease-node-mismatch");
    if (lease.slice_id != claim.slice_id) return refuse("RED:mesh-lease-slice-mismatch");

    /* 4. TTL. */
    if (now_ns >= lease.expires_ns) return refuse("RED:mesh-lease-expired");

    /* 5. The primary grant must be a real operator-key signature over exactly
     *    these lease fields. */
    std::string grant_detail;
    const auth::VerifyOutcome grant_outcome =
        auth::verify_envelope(lease.primary_grant, &grant_detail);
    if (grant_outcome == auth::VerifyOutcome::KeyUnavailable) {
        return refuse("NODATA:mesh-lease-key-unavailable");
    }
    if (grant_outcome != auth::VerifyOutcome::Verified) {
        return refuse("RED:mesh-lease-grant-invalid");
    }
    if (lease.primary_grant.canonical_payload != mesh_lease_payload(lease)) {
        return refuse("RED:mesh-lease-grant-payload-mismatch");
    }

    /* 6. Worker attestation: identity + binding to this slice/artifact, MAC
     *    checked with the per-node key the primary holds in its keyring. */
    if (node_verification_key.empty()) return refuse("NODATA:mesh-attestation-key-absent");
    if (claim.worker_attestation.key_id != worker.key_id ||
        claim.worker_attestation.hw_fingerprint != worker.hw_fingerprint ||
        !is_hex64(claim.worker_attestation.hmac_sha256_hex)) {
        return refuse("RED:mesh-worker-attestation-invalid");
    }
    const std::string expected_attestation = cyber::core::hmac_sha256_hex(
        node_verification_key,
        mesh_worker_attestation_payload(claim.slice_id, claim.claimed_artifact_sha256));
    if (!constant_time_eq(expected_attestation, claim.worker_attestation.hmac_sha256_hex)) {
        return refuse("RED:mesh-worker-attestation-invalid");
    }

    /* 7. Typed absence: no artifact or no primary verification is NODATA. It is
     *    never a strike and never a pass. */
    if (claim.claimed_artifact_sha256.empty()) return refuse("NODATA:mesh-artifact-absent");
    if (primary.recomputed_artifact_sha256.empty()) {
        return refuse("NODATA:mesh-primary-verify-absent");
    }

    /* 8. Independent primary L5 verification is the sole authority. The
     *    worker's PASS claim is not read here. */
    if (claim.claimed_artifact_sha256 != primary.recomputed_artifact_sha256 ||
        !primary.oracle_passed) {
        ++health.byzantine_strikes;
        health.circuit.record_failure(now_ns);
        worker.quarantined = true;
        if (health.byzantine_strikes >= kByzantineStrikeLimit) {
            health.permanent_quarantine = true;
        }
        return refuse("RED:mesh-byzantine-artifact");
    }

    health.circuit.record_success();
    result.primary_l5_verified = true;
    result.nodata_reason = "MESH_VERIFIED_BY_PRIMARY_L5";
    return result;
}

/* ------------------------------------------------------------------ */
/* Primary registry                                                     */
/* ------------------------------------------------------------------ */

MeshFederation::Entry* MeshFederation::find_entry(std::string_view node_id) noexcept {
    for (auto& entry : nodes_) {
        if (entry.node.node_id == node_id) return &entry;
    }
    return nullptr;
}

const MeshFederation::Entry* MeshFederation::find_entry(std::string_view node_id) const noexcept {
    for (const auto& entry : nodes_) {
        if (entry.node.node_id == node_id) return &entry;
    }
    return nullptr;
}

const MeshSliceLease* MeshFederation::find_lease(std::string_view slice_id) const noexcept {
    for (const auto& lease : leases_) {
        if (lease.slice_id == slice_id) return &lease;
    }
    return nullptr;
}

std::expected<MeshEnrollmentReceipt, std::string>
MeshFederation::enroll(const MeshEnrollRequest& request) {
    const MeshNodeDescriptor& node = request.node;

    if (!valid_node_id(node.node_id)) {
        return std::unexpected(std::string("RED:mesh-enroll-invalid-node-id"));
    }
    if (node.key_id.empty() || request.presented_key_id != node.key_id) {
        return std::unexpected(std::string("RED:mesh-enroll-key-mismatch"));
    }
    if (node.hw_fingerprint.empty() ||
        request.presented_hw_fingerprint != node.hw_fingerprint) {
        return std::unexpected(std::string("RED:mesh-enroll-fingerprint-mismatch"));
    }
    if (!request.pinned_hw_fingerprint.empty() &&
        request.pinned_hw_fingerprint != request.presented_hw_fingerprint) {
        return std::unexpected(std::string("RED:mesh-enroll-fingerprint-pin-mismatch"));
    }
    if (node.capability_mask == 0 ||
        (node.capability_mask & ~kAllWorkerCapabilities) != 0) {
        return std::unexpected(std::string("NODATA:mesh-capability-unsupported"));
    }
    if (request.node_shared_key.size() < 16) {
        return std::unexpected(std::string("EREJECT:mesh-enroll-weak-key"));
    }
    if (!is_hex64(request.worker_proof_hmac_hex)) {
        return std::unexpected(std::string("RED:mesh-enroll-proof-malformed"));
    }
    const std::string expected_proof =
        mesh_worker_proof(request.node_shared_key, node, request.presented_key_id);
    if (!constant_time_eq(expected_proof, request.worker_proof_hmac_hex)) {
        return std::unexpected(std::string("RED:mesh-enroll-proof-invalid"));
    }

    Entry* existing = find_entry(node.node_id);
    if (existing != nullptr) {
        if (existing->node.key_id != node.key_id ||
            existing->node.hw_fingerprint != node.hw_fingerprint) {
            return std::unexpected(std::string("RED:mesh-enroll-node-conflict"));
        }
        /* Re-enrollment never launders the strike ledger or a quarantine, and
         * it cannot change the primary-owned private-code grant. */
        MeshNodeDescriptor merged = node;
        merged.quarantined = existing->node.quarantined || node.quarantined;
        merged.allows_operator_private_code =
            existing->node.allows_operator_private_code;
        existing->node = std::move(merged);
        existing->verification_key = request.node_shared_key;
    } else {
        Entry entry;
        entry.node = node;
        entry.verification_key = request.node_shared_key;
        nodes_.push_back(std::move(entry));
    }

    const Entry* stored = find_entry(node.node_id);
    MeshEnrollmentReceipt receipt;
    receipt.node = stored->node;
    receipt.primary_proof_hmac_hex =
        mesh_primary_ack(request.node_shared_key, stored->node.node_id);
    return receipt;
}

std::expected<MeshSliceLease, std::string>
MeshFederation::lease(std::string_view node_id,
                      const MeshSliceRequest& request,
                      std::uint64_t now_ns) {
    Entry* entry = find_entry(node_id);
    if (entry == nullptr) return std::unexpected(std::string("NODATA:mesh-node-unknown"));

    if (entry->node.quarantined) {
        return std::unexpected(std::string(entry->health.permanent_quarantine
                                               ? "RED:mesh-worker-banned"
                                               : "RED:mesh-worker-quarantined"));
    }
    /* A lifted quarantine does not bypass the breaker's remaining backoff. */
    if (!entry->health.circuit.allow(now_ns)) {
        return std::unexpected(std::string("RED:mesh-circuit-open"));
    }
    if (request.slice_id.empty()) {
        return std::unexpected(std::string("RED:mesh-lease-slice-absent"));
    }
    if (!is_hex64(request.worktree_bundle_sha256)) {
        return std::unexpected(std::string("RED:mesh-lease-worktree-sha-invalid"));
    }
    if (!is_hex64(request.env_snapshot_sha256)) {
        return std::unexpected(std::string("RED:mesh-lease-env-sha-invalid"));
    }
    if (request.ttl_ns == 0 || request.ttl_ns > kMaxLeaseTtlNs) {
        return std::unexpected(std::string("RED:mesh-lease-ttl-invalid"));
    }
    if (request.repo_private_or_quarantined &&
        !entry->node.allows_operator_private_code) {
        return std::unexpected(std::string("RED:mesh-rights-denied"));
    }
    if (!has_capabilities(entry->node.capability_mask, request.required_capabilities)) {
        return std::unexpected(std::string("NODATA:mesh-capability-missing"));
    }
    if (now_ns > std::numeric_limits<std::uint64_t>::max() - request.ttl_ns) {
        return std::unexpected(std::string("RED:mesh-lease-clock-overflow"));
    }
    if (find_lease(request.slice_id) != nullptr) {
        return std::unexpected(std::string("RED:mesh-lease-duplicate-slice"));
    }

    MeshSliceLease new_lease;
    new_lease.slice_id = request.slice_id;
    new_lease.node_id = std::string(node_id);
    new_lease.worktree_bundle_sha256 = request.worktree_bundle_sha256;
    new_lease.env_snapshot_sha256 = request.env_snapshot_sha256;
    new_lease.expires_ns = now_ns + request.ttl_ns;
    new_lease.repo_private_or_quarantined = request.repo_private_or_quarantined;

    ++lamport_seq_;
    auto grant = auth::sign_envelope(mesh_lease_payload(new_lease), lamport_seq_);
    if (!grant) return std::unexpected(grant.error());
    new_lease.primary_grant = std::move(*grant);

    leases_.push_back(new_lease);
    return new_lease;
}

MeshSliceResult MeshFederation::admit_worker_artifact(std::string_view node_id,
                                                      std::string_view slice_id,
                                                      const MeshArtifactClaim& claim,
                                                      const MeshPrimaryVerification& primary,
                                                      bool repo_private_or_quarantined,
                                                      std::uint64_t now_ns) {
    MeshSliceResult result;
    result.slice_id = std::string(slice_id);

    Entry* entry = find_entry(node_id);
    if (entry == nullptr) {
        result.nodata_reason = "NODATA:mesh-node-unknown";
        return result;
    }
    const MeshSliceLease* lease = find_lease(slice_id);
    if (lease == nullptr) {
        result.nodata_reason = "NODATA:mesh-lease-absent";
        return result;
    }
    result = admit_mesh_worker_artifact(entry->node, entry->health, *lease,
                                        entry->verification_key,
                                        repo_private_or_quarantined, now_ns, claim, primary);

    /* A Byzantine artifact is never retried on the offending worker: it is
     * quarantined and the slice goes onto the primary's local queue exactly
     * once. */
    if (result.nodata_reason == "RED:mesh-byzantine-artifact") {
        bool already_queued = false;
        for (const MeshLocalRedispatch& queued : redispatches_) {
            if (queued.slice_id == slice_id) {
                already_queued = true;
                break;
            }
        }
        if (!already_queued) {
            MeshLocalRedispatch redispatch;
            redispatch.slice_id = std::string(slice_id);
            redispatch.reason = result.nodata_reason;
            redispatch.sequence = ++redispatch_seq_;
            redispatches_.push_back(std::move(redispatch));
        }
        result.redispatched_locally = true;
    }
    return result;
}

MeshSliceResult MeshFederation::admit_worker_artifact_verified(
    std::string_view node_id,
    std::string_view slice_id,
    const MeshArtifactClaim& claim,
    std::string_view artifact_bytes,
    MeshOracleFn oracle,
    void* oracle_context,
    bool repo_private_or_quarantined,
    std::uint64_t now_ns) {
    const MeshPrimaryVerification primary =
        primary_l5_verify(artifact_bytes, oracle, oracle_context);
    return admit_worker_artifact(node_id, slice_id, claim, primary,
                                 repo_private_or_quarantined, now_ns);
}

const MeshNodeDescriptor* MeshFederation::find_node(std::string_view node_id) const noexcept {
    const Entry* entry = find_entry(node_id);
    return entry == nullptr ? nullptr : &entry->node;
}

MeshNodeHealth MeshFederation::health(std::string_view node_id) const noexcept {
    const Entry* entry = find_entry(node_id);
    return entry == nullptr ? MeshNodeHealth{} : entry->health;
}

std::expected<bool, std::string>
MeshFederation::lift_quarantine(std::string_view node_id) {
    Entry* entry = find_entry(node_id);
    if (entry == nullptr) return std::unexpected(std::string("NODATA:mesh-node-unknown"));
    if (entry->health.permanent_quarantine ||
        entry->health.byzantine_strikes >= kByzantineStrikeLimit) {
        return std::unexpected(std::string("RED:mesh-strike-limit-reached"));
    }
    if (!entry->node.quarantined) return false;
    entry->node.quarantined = false;
    return true;
}

const std::vector<MeshLocalRedispatch>& MeshFederation::local_redispatches() const noexcept {
    return redispatches_;
}

std::size_t MeshFederation::redispatch_count() const noexcept { return redispatches_.size(); }

std::expected<MeshLocalRedispatch, std::string> MeshFederation::take_local_redispatch() {
    if (redispatches_.empty()) {
        return std::unexpected(std::string("NODATA:mesh-redispatch-empty"));
    }
    MeshLocalRedispatch front = std::move(redispatches_.front());
    redispatches_.erase(redispatches_.begin());
    return front;
}

std::size_t MeshFederation::node_count() const noexcept { return nodes_.size(); }
std::size_t MeshFederation::leases_issued() const noexcept { return leases_.size(); }

} // namespace cyber::mesh
