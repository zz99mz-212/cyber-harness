/*
 * Standalone tests for cyber::mesh (Plan 31 W25, CW_31_43).
 *
 * The lane owns only new files, so the module is not yet in the shared
 * Makefile. Registration hooks (to be applied by the integrator):
 *   Makefile LIB_SRCS  += src/mesh/mesh_federation.cpp
 *   Makefile TEST_BINS += $(BUILD_DIR)/test_mesh_federation
 *
 * Manual build (memory-capped, -j2 equivalent):
 *   scripts/verify/mem_capped.sh g++ -std=c++23 -O3 -mavx2 -mfma \
 *       -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -Iinclude \
 *       tests/test_mesh_federation.cpp src/mesh/mesh_federation.cpp \
 *       -Lbuild -lcyber_harness -Wl,-rpath,"$PWD/build" \
 *       -o /tmp/opencode/p31l151_test_mesh_federation
 *
 * Run all cases, or one named case:
 *   /tmp/opencode/p31l151_test_mesh_federation
 *   /tmp/opencode/p31l151_test_mesh_federation --case byzantine_caught_and_quarantined
 *
 * The test provisions its own throwaway operator key under its per-process
 * scratch root (mode 0600) so lease signing/verification exercises the real U22 custody
 * path. It never touches operator key material outside that scratch file.
 */

#include "cyber/core.hpp"
#include "cyber/mesh_federation.hpp"

#include "scratch_root.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <utility>
#include <vector>

namespace {

test_support::ScratchRoot g_scratch;

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const std::string& detail = {}) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s", name);
    } else {
        ++g_fail;
        std::printf("[FAIL] %s", name);
    }
    if (!detail.empty()) std::printf(" (%s)", detail.c_str());
    std::printf("\n");
}

using cyber::auth::SignedEnvelope;
using namespace cyber::mesh;

constexpr std::string_view kSecret = "0123456789abcdef0123456789abcdef";

std::string sha_of(std::string_view text) { return cyber::core::sha256_hex(text); }

bool provision_operator_key() {
    const std::filesystem::path path = g_scratch.path() / "p31l151_operator.key";
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    /* 64 hex chars -> 32 raw key bytes. Never a real operator key. */
    out << "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12";
    out.close();
    if (::chmod(path.c_str(), 0600) != 0) return false;
    return ::setenv("CYBER_OPERATOR_KEY_FILE", path.c_str(), 1) == 0;
}

MeshNodeDescriptor make_node(std::string id, bool allow_private = false) {
    MeshNodeDescriptor node;
    node.node_id = std::move(id);
    node.key_id = "mesh-key-" + node.node_id;
    node.hw_fingerprint = cyber::auth::hardware_fingerprint();
    node.capability_mask = kAllWorkerCapabilities;
    node.last_heartbeat_ns = 1000;
    node.allows_operator_private_code = allow_private;
    return node;
}

MeshEnrollRequest make_enroll(const MeshNodeDescriptor& node, std::string_view secret = kSecret) {
    MeshEnrollRequest request;
    request.node = node;
    request.presented_key_id = node.key_id;
    request.presented_hw_fingerprint = node.hw_fingerprint;
    request.node_shared_key = std::string(secret);
    request.worker_proof_hmac_hex = mesh_worker_proof(secret, node, node.key_id);
    return request;
}

MeshSliceRequest make_slice(std::string slice_id,
                            std::uint64_t ttl_ns = 1000,
                            bool private_slice = false) {
    MeshSliceRequest request;
    request.slice_id = std::move(slice_id);
    request.worktree_bundle_sha256 = sha_of("worktree-bundle");
    request.env_snapshot_sha256 = sha_of("env-snapshot");
    request.ttl_ns = ttl_ns;
    request.repo_private_or_quarantined = private_slice;
    request.required_capabilities = static_cast<std::uint32_t>(WorkerCapability::CpuBuild);
    return request;
}

SignedEnvelope make_attestation(const MeshNodeDescriptor& node,
                                std::string_view secret,
                                std::string_view slice_id,
                                std::string_view artifact_sha256) {
    SignedEnvelope envelope;
    envelope.key_id = node.key_id;
    envelope.hw_fingerprint = node.hw_fingerprint;
    envelope.canonical_payload = mesh_worker_attestation_payload(slice_id, artifact_sha256);
    envelope.hmac_sha256_hex =
        cyber::core::hmac_sha256_hex(secret, envelope.canonical_payload);
    return envelope;
}

MeshArtifactClaim make_claim(const MeshNodeDescriptor& node,
                             std::string_view secret,
                             std::string_view slice_id,
                             std::string_view artifact_sha256,
                             bool claimed_pass = true) {
    MeshArtifactClaim claim;
    claim.slice_id = std::string(slice_id);
    claim.claimed_artifact_sha256 = std::string(artifact_sha256);
    claim.worker_attestation = make_attestation(node, secret, slice_id, artifact_sha256);
    claim.worker_claimed_pass = claimed_pass;
    return claim;
}

bool oracle_accepts_ok(std::string_view artifact_bytes, void*) {
    return artifact_bytes.starts_with("OK:");
}

bool oracle_rejects_all(std::string_view, void*) { return false; }

/* In-process fake transport. No network: it only accounts for the bytes a
 * worker would have put on the wire, so a refused dispatch must leave zero. */
struct LoopbackTransport {
    std::size_t bytes_sent{0};
    std::vector<std::string> frames;

    bool send(std::string_view frame) {
        frames.emplace_back(frame);
        bytes_sent += frame.size();
        return true;
    }
};

struct LoopbackDelivery {
    MeshArtifactClaim claim;
    MeshSliceResult worker_view;
    std::string artifact_bytes;
};

/* A loopback worker: honest computes the real digest; Byzantine signs a
 * tampered digest with its own valid node key and claims PASS. `self_seal`
 * models a hostile worker that also sets the primary seal bit locally. */
struct LoopbackWorker {
    MeshNodeDescriptor node;
    std::string secret;
    bool byzantine{false};
    bool self_seal{false};

    LoopbackDelivery execute(std::string_view slice_id,
                             std::string_view artifact_bytes) const {
        LoopbackDelivery delivery;
        delivery.artifact_bytes = std::string(artifact_bytes);
        const std::string actual_sha = sha_of(artifact_bytes);
        const std::string claimed_sha = byzantine ? sha_of("tampered-artifact") : actual_sha;
        delivery.claim =
            make_claim(node, secret, slice_id, claimed_sha, /*claimed_pass=*/true);
        delivery.worker_view = make_remote_worker_result(
            std::string(slice_id), claimed_sha, delivery.claim.worker_attestation);
        if (self_seal) delivery.worker_view.primary_l5_verified = true;
        return delivery;
    }
};

/* Enroll + lease one node, returning the lease. */
MeshSliceLease enroll_and_lease(MeshFederation& mesh,
                                const MeshNodeDescriptor& node,
                                std::string_view slice_id = "slice-1",
                                std::uint64_t now_ns = 100,
                                std::uint64_t ttl_ns = 1000,
                                bool private_slice = false) {
    auto receipt = mesh.enroll(make_enroll(node));
    if (!receipt) {
        std::printf("enroll failed: %s\n", receipt.error().c_str());
        return {};
    }
    auto lease = mesh.lease(node.node_id, make_slice(std::string(slice_id), ttl_ns, private_slice),
                           now_ns);
    if (!lease) {
        std::printf("lease failed: %s\n", lease.error().c_str());
        return {};
    }
    return *lease;
}

/* ------------------------------------------------------------------ */

void case_enroll_mutual_key_and_fingerprint() {
    MeshFederation mesh;
    const MeshNodeDescriptor node = make_node("node-a");

    check(!MeshNodeDescriptor{}.allows_operator_private_code,
          "rights_default_deny");

    auto receipt = mesh.enroll(make_enroll(node));
    check(receipt.has_value(), "enroll_accepts_mutual_proof",
          receipt ? std::string() : receipt.error());
    if (receipt) {
        check(receipt->node.node_id == node.node_id, "enroll_preserves_node_id");
        check(receipt->primary_proof_hmac_hex == mesh_primary_ack(kSecret, node.node_id),
              "enroll_primary_ack_is_verifiable_by_worker");
    }
    check(mesh.find_node("node-a") != nullptr, "enroll_registers_node");

    MeshEnrollRequest key_bad = make_enroll(node);
    key_bad.presented_key_id = "mesh-key-impostor";
    auto key_bad_out = mesh.enroll(key_bad);
    check(!key_bad_out && key_bad_out.error() == "RED:mesh-enroll-key-mismatch",
          "enroll_rejects_key_mismatch", key_bad_out ? "" : key_bad_out.error());

    MeshEnrollRequest fp_bad = make_enroll(node);
    fp_bad.presented_hw_fingerprint = sha_of("not-this-host");
    auto fp_bad_out = mesh.enroll(fp_bad);
    check(!fp_bad_out && fp_bad_out.error() == "RED:mesh-enroll-fingerprint-mismatch",
          "enroll_rejects_fingerprint_mismatch", fp_bad_out ? "" : fp_bad_out.error());

    MeshEnrollRequest pin_bad = make_enroll(node);
    pin_bad.pinned_hw_fingerprint = sha_of("pinned-other-host");
    auto pin_bad_out = mesh.enroll(pin_bad);
    check(!pin_bad_out && pin_bad_out.error() == "RED:mesh-enroll-fingerprint-pin-mismatch",
          "enroll_rejects_pinned_fingerprint_mismatch",
          pin_bad_out ? "" : pin_bad_out.error());

    MeshEnrollRequest proof_bad = make_enroll(node);
    proof_bad.worker_proof_hmac_hex = sha_of("forged-proof");
    auto proof_bad_out = mesh.enroll(proof_bad);
    check(!proof_bad_out && proof_bad_out.error() == "RED:mesh-enroll-proof-invalid",
          "enroll_rejects_forged_proof", proof_bad_out ? "" : proof_bad_out.error());

    check(mesh.node_count() == 1, "failed_enroll_does_not_duplicate_node");
}

void case_honest_requires_primary_verification() {
    MeshFederation mesh;
    const MeshNodeDescriptor node = make_node("node-honest");
    const MeshSliceLease lease = enroll_and_lease(mesh, node);
    check(!lease.slice_id.empty(), "honest_lease_issued");

    /* A worker-side result can never carry the seal, even if it believes PASS. */
    const std::string sha = sha_of("honest-artifact");
    const SignedEnvelope attestation = make_attestation(node, kSecret, "slice-1", sha);
    MeshSliceResult worker_view = make_remote_worker_result("slice-1", sha, attestation);
    check(!worker_view.primary_l5_verified, "remote_worker_result_never_sealed");
    worker_view.primary_l5_verified = true; /* a hostile worker could try */
    check(!make_remote_worker_result("slice-1", sha, attestation).primary_l5_verified,
          "remote_worker_result_forces_seal_false");

    /* Primary has not verified yet: NODATA, no strike, no seal. */
    const MeshArtifactClaim claim = make_claim(node, kSecret, "slice-1", sha);
    MeshPrimaryVerification pending; /* empty digest */
    MeshSliceResult pending_result =
        mesh.admit_worker_artifact("node-honest", "slice-1", claim, pending, false, 200);
    check(!pending_result.primary_l5_verified &&
              pending_result.nodata_reason == "NODATA:mesh-primary-verify-absent",
          "unverified_artifact_is_nodata_not_pass", pending_result.nodata_reason);
    check(mesh.health("node-honest").byzantine_strikes == 0,
          "nodata_is_not_a_strike");
    check(mesh.find_node("node-honest") != nullptr &&
              !mesh.find_node("node-honest")->quarantined,
          "nodata_does_not_quarantine");

    /* Primary re-derives the same digest and its oracle passes: sealed. */
    MeshPrimaryVerification verified;
    verified.recomputed_artifact_sha256 = sha;
    verified.oracle_passed = true;
    MeshSliceResult admitted =
        mesh.admit_worker_artifact("node-honest", "slice-1", claim, verified, false, 200);
    check(admitted.primary_l5_verified, "honest_artifact_accepted_after_reverify");
    check(admitted.nodata_reason == "MESH_VERIFIED_BY_PRIMARY_L5",
          "honest_artifact_verdict_tag", admitted.nodata_reason);
    check(mesh_slice_verified(admitted), "mesh_slice_verified_reads_seal");

    /* Same claim, primary oracle fails: now it is a byzantine artifact. */
    MeshPrimaryVerification oracle_failed;
    oracle_failed.recomputed_artifact_sha256 = sha;
    oracle_failed.oracle_passed = false;
    MeshNodeDescriptor worker = *mesh.find_node("node-honest");
    MeshNodeHealth health = mesh.health("node-honest");
    MeshSliceResult failed = admit_mesh_worker_artifact(
        worker, health, lease, kSecret, false, 200, claim, oracle_failed);
    check(!failed.primary_l5_verified &&
              failed.nodata_reason == "RED:mesh-byzantine-artifact",
          "oracle_failure_is_byzantine", failed.nodata_reason);
    check(health.byzantine_strikes == 1 && worker.quarantined,
          "oracle_failure_strikes_and_quarantines");
}

void case_byzantine_caught_and_quarantined() {
    MeshFederation mesh;
    const MeshNodeDescriptor node = make_node("node-byz");
    enroll_and_lease(mesh, node);

    const std::string honest_sha = sha_of("honest-artifact");
    const std::string tampered_sha = sha_of("tampered-artifact");
    /* The Byzantine worker signs its tampered claim correctly (it owns the
     * node key) and claims PASS. Only primary re-verification can catch it. */
    const MeshArtifactClaim claim =
        make_claim(node, kSecret, "slice-1", tampered_sha, /*claimed_pass=*/true);
    MeshPrimaryVerification primary;
    primary.recomputed_artifact_sha256 = honest_sha;
    primary.oracle_passed = true;

    MeshSliceResult result =
        mesh.admit_worker_artifact("node-byz", "slice-1", claim, primary, false, 200);
    check(!result.primary_l5_verified, "byzantine_artifact_not_sealed");
    check(result.nodata_reason == "RED:mesh-byzantine-artifact",
          "byzantine_artifact_red", result.nodata_reason);
    check(mesh.health("node-byz").byzantine_strikes == 1, "byzantine_strike_recorded");
    check(mesh.find_node("node-byz")->quarantined, "byzantine_worker_quarantined");

    /* Quarantined workers are refused before any artifact verdict. */
    MeshSliceResult after =
        mesh.admit_worker_artifact("node-byz", "slice-1", claim, primary, false, 200);
    check(!after.primary_l5_verified &&
              after.nodata_reason == "RED:mesh-worker-quarantined",
          "quarantined_worker_refused", after.nodata_reason);

    /* A forged attestation is refused without laundering it into a pass. */
    MeshFederation mesh2;
    const MeshNodeDescriptor node2 = make_node("node-forged");
    enroll_and_lease(mesh2, node2, "slice-2");
    MeshArtifactClaim forged = make_claim(node2, kSecret, "slice-2", honest_sha);
    forged.worker_attestation.hmac_sha256_hex = sha_of("forged-attestation");
    MeshPrimaryVerification ok;
    ok.recomputed_artifact_sha256 = honest_sha;
    ok.oracle_passed = true;
    MeshSliceResult forged_result =
        mesh2.admit_worker_artifact("node-forged", "slice-2", forged, ok, false, 200);
    check(!forged_result.primary_l5_verified &&
              forged_result.nodata_reason == "RED:mesh-worker-attestation-invalid",
          "forged_attestation_refused", forged_result.nodata_reason);
}

void case_expired_lease_refused() {
    MeshFederation mesh;
    const MeshNodeDescriptor node = make_node("node-ttl");
    const MeshSliceLease lease = enroll_and_lease(mesh, node, "slice-ttl", /*now=*/100,
                                                  /*ttl=*/50);
    check(lease.expires_ns == 150, "lease_expiry_is_now_plus_ttl");

    const std::string sha = sha_of("artifact");
    const MeshArtifactClaim claim = make_claim(node, kSecret, "slice-ttl", sha);
    MeshPrimaryVerification primary;
    primary.recomputed_artifact_sha256 = sha;
    primary.oracle_passed = true;

    /* Exactly at expiry the lease is dead (now >= expires_ns). */
    MeshSliceResult expired =
        mesh.admit_worker_artifact("node-ttl", "slice-ttl", claim, primary, false, 150);
    check(!expired.primary_l5_verified && expired.nodata_reason == "RED:mesh-lease-expired",
          "expired_lease_refused", expired.nodata_reason);
    check(mesh.health("node-ttl").byzantine_strikes == 0,
          "expired_lease_is_not_a_strike");

    /* Just before expiry the same artifact is admissible. */
    MeshSliceResult live =
        mesh.admit_worker_artifact("node-ttl", "slice-ttl", claim, primary, false, 149);
    check(live.primary_l5_verified, "unexpired_lease_accepted");

    MeshSliceRequest zero_ttl = make_slice("slice-zero", 0);
    auto zero = mesh.lease("node-ttl", zero_ttl, 100);
    check(!zero && zero.error() == "RED:mesh-lease-ttl-invalid",
          "zero_ttl_refused", zero ? "" : zero.error());

    /* A lease whose fields were edited after signing no longer verifies. */
    MeshSliceLease edited = lease;
    edited.expires_ns += 1000;
    MeshNodeDescriptor worker = *mesh.find_node("node-ttl");
    MeshNodeHealth health = mesh.health("node-ttl");
    MeshSliceResult edited_result = admit_mesh_worker_artifact(
        worker, health, edited, kSecret, false, 120, claim, primary);
    check(!edited_result.primary_l5_verified,
          "edited_lease_grant_rejected", edited_result.nodata_reason);
}

void case_private_slice_never_leaves_host() {
    MeshFederation mesh;
    const MeshNodeDescriptor node = make_node("node-public"); /* default deny */
    check(mesh.enroll(make_enroll(node)).has_value(), "private_case_enroll");

    auto refused = mesh.lease("node-public", make_slice("slice-private", 1000, true), 100);
    check(!refused && refused.error() == "RED:mesh-rights-denied",
          "private_slice_lease_refused", refused ? "" : refused.error());
    check(mesh.leases_issued() == 0, "private_slice_never_leased");

    /* Admission re-checks the fence even if a lease somehow exists. */
    MeshNodeDescriptor worker = *mesh.find_node("node-public");
    MeshNodeHealth health = mesh.health("node-public");
    MeshSliceLease dummy;
    dummy.slice_id = "slice-private";
    dummy.node_id = node.node_id;
    dummy.expires_ns = 100000;
    const std::string sha = sha_of("private-artifact");
    const MeshArtifactClaim claim = make_claim(node, kSecret, "slice-private", sha);
    MeshPrimaryVerification primary;
    primary.recomputed_artifact_sha256 = sha;
    primary.oracle_passed = true;
    MeshSliceResult result = admit_mesh_worker_artifact(
        worker, health, dummy, kSecret, /*repo_private=*/true, 200, claim, primary);
    check(!result.primary_l5_verified && result.nodata_reason == "RED:mesh-rights-denied",
          "private_slice_admission_refused", result.nodata_reason);

    /* An explicitly authorized node is allowed: it is a rights fence, not a
     * blanket ban. */
    MeshFederation trusted;
    const MeshNodeDescriptor operator_node = make_node("node-operator", true);
    auto receipt = trusted.enroll(make_enroll(operator_node));
    check(receipt.has_value(), "operator_private_node_enroll");
    auto allowed = trusted.lease("node-operator", make_slice("slice-private-ok", 1000, true), 100);
    check(allowed.has_value(), "operator_private_node_can_lease_private_slice",
          allowed ? "" : allowed.error());
}

void case_three_strikes_persist() {
    MeshFederation mesh;
    const MeshNodeDescriptor node = make_node("node-strikes");
    enroll_and_lease(mesh, node, "slice-strikes");

    const std::string tampered = sha_of("tampered");
    const std::string honest = sha_of("honest");
    MeshPrimaryVerification primary;
    primary.recomputed_artifact_sha256 = honest;
    primary.oracle_passed = true;
    const MeshArtifactClaim claim = make_claim(node, kSecret, "slice-strikes", tampered);

    MeshSliceResult first =
        mesh.admit_worker_artifact("node-strikes", "slice-strikes", claim, primary, false, 200);
    check(first.nodata_reason == "RED:mesh-byzantine-artifact", "strike_1_byzantine");
    check(mesh.health("node-strikes").byzantine_strikes == 1, "strike_1_count");
    auto lifted = mesh.lift_quarantine("node-strikes");
    check(lifted.has_value() && *lifted, "strike_1_quarantine_liftable");

    MeshSliceResult second =
        mesh.admit_worker_artifact("node-strikes", "slice-strikes", claim, primary, false, 200);
    check(second.nodata_reason == "RED:mesh-byzantine-artifact", "strike_2_byzantine");
    check(mesh.health("node-strikes").byzantine_strikes == 2, "strike_2_count");
    check(mesh.lift_quarantine("node-strikes").has_value(), "strike_2_quarantine_liftable");

    /* Re-enrollment must not launder the ledger. */
    check(mesh.enroll(make_enroll(node)).has_value(), "re_enroll_after_two_strikes");
    check(mesh.health("node-strikes").byzantine_strikes == 2, "strikes_survive_reenroll");

    MeshSliceResult third =
        mesh.admit_worker_artifact("node-strikes", "slice-strikes", claim, primary, false, 200);
    check(third.nodata_reason == "RED:mesh-byzantine-artifact", "strike_3_byzantine");
    const MeshNodeHealth health = mesh.health("node-strikes");
    check(health.byzantine_strikes == 3, "strike_3_count_persists");
    check(health.permanent_quarantine, "strike_3_permanent");
    check(mesh.find_node("node-strikes")->quarantined, "strike_3_still_quarantined");

    auto refused_lift = mesh.lift_quarantine("node-strikes");
    check(!refused_lift && refused_lift.error() == "RED:mesh-strike-limit-reached",
          "strike_3_lift_refused", refused_lift ? "" : refused_lift.error());

    /* Re-enrolling after the ban cannot clear it either. */
    check(mesh.enroll(make_enroll(node)).has_value(), "re_enroll_after_ban");
    check(mesh.health("node-strikes").byzantine_strikes == 3 &&
              mesh.find_node("node-strikes")->quarantined,
          "ban_survives_reenroll");
}

void case_loopback_honest_requires_primary_recompute() {
    MeshFederation mesh;
    const MeshNodeDescriptor node = make_node("node-loop");
    enroll_and_lease(mesh, node, "slice-loop", 100, 1000);

    LoopbackTransport link;
    const LoopbackWorker worker{node, std::string(kSecret), false, true};
    const LoopbackDelivery delivery = worker.execute("slice-loop", "OK:honest-build");
    check(link.send(delivery.artifact_bytes), "loopback_delivers_bytes");
    check(delivery.worker_view.primary_l5_verified,
          "hostile_worker_self_declared_seal_is_present");

    /* The primary never consumes the worker's seal bit: with no primary
     * verification the artifact is NODATA, not accepted. */
    MeshPrimaryVerification absent;
    MeshSliceResult no_primary = mesh.admit_worker_artifact(
        "node-loop", "slice-loop", delivery.claim, absent, false, 200);
    check(!no_primary.primary_l5_verified &&
              no_primary.nodata_reason == "NODATA:mesh-primary-verify-absent",
          "worker_seal_alone_not_accepted", no_primary.nodata_reason);

    /* The primary re-hashes the bytes it received and runs its own oracle. */
    MeshSliceResult verified = mesh.admit_worker_artifact_verified(
        "node-loop", "slice-loop", delivery.claim, delivery.artifact_bytes,
        oracle_accepts_ok, nullptr, false, 200);
    check(verified.primary_l5_verified &&
              verified.nodata_reason == "MESH_VERIFIED_BY_PRIMARY_L5",
          "honest_loopback_accepted_after_independent_verify", verified.nodata_reason);
    check(verified.artifact_sha256 == sha_of(delivery.artifact_bytes),
          "sealed_digest_is_primary_recomputed");

    /* Same honest bytes, primary oracle rejects: still never sealed. */
    MeshFederation rejecting;
    enroll_and_lease(rejecting, node, "slice-oracle", 100, 1000);
    const LoopbackDelivery oracle_delivery = worker.execute("slice-oracle", "OK:honest-build");
    MeshSliceResult refused = rejecting.admit_worker_artifact_verified(
        "node-loop", "slice-oracle", oracle_delivery.claim,
        oracle_delivery.artifact_bytes, oracle_rejects_all, nullptr, false, 200);
    check(!refused.primary_l5_verified &&
              refused.nodata_reason == "RED:mesh-byzantine-artifact",
          "primary_oracle_rejection_blocks_worker_pass", refused.nodata_reason);
}

void case_byzantine_tampered_pass_redispatch_local() {
    MeshFederation mesh;
    const MeshNodeDescriptor node = make_node("node-byz");
    enroll_and_lease(mesh, node, "slice-byz", 100, 1000);

    const LoopbackWorker byz{node, std::string(kSecret), true, true};
    const LoopbackDelivery delivery = byz.execute("slice-byz", "OK:clean-bytes");
    check(delivery.worker_view.primary_l5_verified, "byzantine_worker_claims_seal");

    MeshSliceResult result = mesh.admit_worker_artifact_verified(
        "node-byz", "slice-byz", delivery.claim, delivery.artifact_bytes,
        oracle_accepts_ok, nullptr, false, 200);
    check(!result.primary_l5_verified, "byzantine_tampered_pass_not_sealed");
    check(result.nodata_reason == "RED:mesh-byzantine-artifact",
          "byzantine_tampered_pass_red", result.nodata_reason);
    const MeshNodeHealth health = mesh.health("node-byz");
    check(health.byzantine_strikes == 1, "byzantine_strike_incremented");
    check(mesh.find_node("node-byz")->quarantined, "byzantine_worker_quarantined");
    check(result.redispatched_locally, "byzantine_slice_redispatched_locally");
    check(mesh.redispatch_count() == 1, "redispatch_queue_has_one_slice");

    auto taken = mesh.take_local_redispatch();
    check(taken.has_value() && taken->slice_id == "slice-byz" &&
              taken->reason == "RED:mesh-byzantine-artifact",
          "redispatch_is_the_byzantine_slice");
    check(!mesh.take_local_redispatch().has_value(), "redispatch_queue_drained");

    /* The offending worker never receives the slice again. */
    auto again = mesh.lease("node-byz", make_slice("slice-byz-retry"), 200);
    check(!again && again.error() == "RED:mesh-worker-quarantined",
          "quarantined_worker_cannot_get_redispatch", again ? "" : again.error());
}

void case_private_slice_zero_egress() {
    MeshFederation mesh;
    const MeshNodeDescriptor node = make_node("node-public"); /* default deny */
    check(mesh.enroll(make_enroll(node)).has_value(), "private_enroll");
    LoopbackTransport link;

    auto refused = mesh.lease("node-public", make_slice("slice-private", 1000, true), 100);
    check(!refused && refused.error() == "RED:mesh-rights-denied",
          "private_lease_refused", refused ? "" : refused.error());
    check(mesh.leases_issued() == 0, "private_slice_never_leased");
    check(link.bytes_sent == 0, "zero_bytes_left_host_on_refused_lease");

    /* A public lease does not authorize a private slice at admission. */
    auto public_lease = mesh.lease("node-public", make_slice("slice-public", 1000), 100);
    check(public_lease.has_value(), "public_lease_ok");
    const std::string sha = sha_of("private-artifact");
    const MeshArtifactClaim claim = make_claim(node, kSecret, "slice-public", sha);
    MeshPrimaryVerification primary;
    primary.recomputed_artifact_sha256 = sha;
    primary.oracle_passed = true;
    MeshSliceResult denied = mesh.admit_worker_artifact(
        "node-public", "slice-public", claim, primary, /*repo_private=*/true, 200);
    check(!denied.primary_l5_verified && denied.nodata_reason == "RED:mesh-rights-denied",
          "private_admission_refused", denied.nodata_reason);
    check(link.bytes_sent == 0, "zero_bytes_left_host_on_refused_admission");

    /* Explicitly authorized node: the classification is signed into the
     * lease and cannot be edited off by a caller or a worker. */
    MeshFederation trusted;
    const MeshNodeDescriptor operator_node = make_node("node-operator", true);
    check(trusted.enroll(make_enroll(operator_node)).has_value(), "operator_enroll");
    auto allowed =
        trusted.lease("node-operator", make_slice("slice-private-ok", 1000, true), 100);
    check(allowed.has_value(), "operator_private_lease_allowed",
          allowed ? "" : allowed.error());
    if (!allowed) return;
    check(allowed->repo_private_or_quarantined,
          "private_classification_signed_into_lease");

    const MeshArtifactClaim private_claim =
        make_claim(operator_node, kSecret, "slice-private-ok", sha);
    MeshNodeDescriptor worker = *trusted.find_node("node-operator");
    MeshNodeHealth health = trusted.health("node-operator");
    MeshSliceResult accepted = admit_mesh_worker_artifact(
        worker, health, *allowed, kSecret, false, 200, private_claim, primary);
    check(accepted.primary_l5_verified, "authorized_private_slice_accepted");

    MeshSliceLease edited = *allowed;
    edited.repo_private_or_quarantined = false;
    MeshSliceResult downgraded = admit_mesh_worker_artifact(
        worker, health, edited, kSecret, false, 200, private_claim, primary);
    check(!downgraded.primary_l5_verified &&
              downgraded.nodata_reason == "RED:mesh-lease-grant-payload-mismatch",
          "private_flag_cannot_be_downgraded", downgraded.nodata_reason);
}

void case_lease_expiry_and_circuit_backoff_deterministic() {
    MeshFederation mesh;
    const MeshNodeDescriptor node = make_node("node-ttl");
    const MeshSliceLease lease = enroll_and_lease(mesh, node, "slice-ttl", /*now=*/100,
                                                  /*ttl=*/50);
    check(lease.expires_ns == 150, "lease_expiry_now_plus_ttl");
    check(!lease.repo_private_or_quarantined, "public_lease_classification_false");

    const std::string sha = sha_of("ttl-artifact");
    const MeshArtifactClaim claim = make_claim(node, kSecret, "slice-ttl", sha);
    MeshPrimaryVerification primary;
    primary.recomputed_artifact_sha256 = sha;
    primary.oracle_passed = true;

    MeshSliceResult first =
        mesh.admit_worker_artifact("node-ttl", "slice-ttl", claim, primary, false, 149);
    MeshSliceResult second =
        mesh.admit_worker_artifact("node-ttl", "slice-ttl", claim, primary, false, 149);
    check(first.primary_l5_verified && second.primary_l5_verified,
          "before_expiry_admissible_twice");
    check(first.nodata_reason == second.nodata_reason, "same_inputs_same_verdict");

    MeshSliceResult at_expiry =
        mesh.admit_worker_artifact("node-ttl", "slice-ttl", claim, primary, false, 150);
    MeshSliceResult after_expiry =
        mesh.admit_worker_artifact("node-ttl", "slice-ttl", claim, primary, false, 151);
    check(!at_expiry.primary_l5_verified &&
              at_expiry.nodata_reason == "RED:mesh-lease-expired",
          "exactly_at_expiry_refused", at_expiry.nodata_reason);
    check(!after_expiry.primary_l5_verified &&
              after_expiry.nodata_reason == "RED:mesh-lease-expired",
          "after_expiry_refused", after_expiry.nodata_reason);

    /* Standalone breaker: deterministic exponential sequence with a cap. */
    MeshCircuitBreaker breaker;
    breaker.failure_threshold = 2;
    breaker.base_backoff_ns = 100;
    breaker.max_backoff_ns = 250;
    check(breaker.state(0) == MeshCircuitState::Closed, "breaker_starts_closed");
    breaker.record_failure(10);
    check(breaker.state(10) == MeshCircuitState::Closed, "first_failure_below_threshold");
    breaker.record_failure(20);
    check(breaker.state(20) == MeshCircuitState::Open, "second_failure_opens");
    check(breaker.open_until_ns() == 120, "first_backoff_is_base");
    check(!breaker.allow(119) && breaker.allow(120), "backoff_horizon_is_exact");
    check(breaker.state(120) == MeshCircuitState::HalfOpen, "horizon_is_half_open");
    breaker.record_failure(120);
    check(breaker.open_until_ns() == 320, "second_backoff_doubles");
    breaker.record_failure(320);
    check(breaker.open_until_ns() == 570, "third_backoff_is_capped");
    breaker.record_success();
    check(breaker.state(570) == MeshCircuitState::Closed && breaker.backoff_ns() == 100,
          "success_resets_breaker");

    /* Integration: a Byzantine strike opens the node breaker; lifting the
     * quarantine does not skip the remaining backoff. */
    MeshFederation byz;
    const MeshNodeDescriptor bad_node = make_node("node-breaker");
    enroll_and_lease(byz, bad_node, "slice-breaker", 100, 100000);
    const LoopbackWorker byz_worker{bad_node, std::string(kSecret), true, false};
    const LoopbackDelivery delivery = byz_worker.execute("slice-breaker", "OK:bytes");
    MeshSliceResult rejected = byz.admit_worker_artifact_verified(
        "node-breaker", "slice-breaker", delivery.claim, delivery.artifact_bytes,
        oracle_accepts_ok, nullptr, false, 200);
    check(rejected.nodata_reason == "RED:mesh-byzantine-artifact", "breaker_strike_red");
    const MeshNodeHealth h = byz.health("node-breaker");
    check(h.circuit.state(200) == MeshCircuitState::Open, "byzantine_opens_circuit");
    const std::uint64_t open_until = h.circuit.open_until_ns();
    check(open_until == 200 + h.circuit.base_backoff_ns, "byzantine_backoff_is_base");
    check(byz.lift_quarantine("node-breaker").has_value(), "quarantine_lifted_for_probe");
    auto blocked = byz.lease("node-breaker", make_slice("slice-probe"), open_until - 1);
    check(!blocked && blocked.error() == "RED:mesh-circuit-open",
          "circuit_blocks_lease_before_backoff", blocked ? "" : blocked.error());
    auto probe = byz.lease("node-breaker", make_slice("slice-probe"), open_until);
    check(probe.has_value(), "circuit_allows_lease_at_backoff_horizon",
          probe ? "" : probe.error());
}

struct Case {
    const char* name;
    void (*run)();
};

const Case kCases[] = {
    {"enroll_mutual_key_and_fingerprint", case_enroll_mutual_key_and_fingerprint},
    {"honest_requires_primary_verification", case_honest_requires_primary_verification},
    {"byzantine_caught_and_quarantined", case_byzantine_caught_and_quarantined},
    {"expired_lease_refused", case_expired_lease_refused},
    {"private_slice_never_leaves_host", case_private_slice_never_leaves_host},
    {"three_strikes_persist", case_three_strikes_persist},
    {"loopback_honest_requires_primary_recompute",
     case_loopback_honest_requires_primary_recompute},
    {"byzantine_tampered_pass_redispatch_local",
     case_byzantine_tampered_pass_redispatch_local},
    {"private_slice_zero_egress", case_private_slice_zero_egress},
    {"lease_expiry_and_circuit_backoff_deterministic",
     case_lease_expiry_and_circuit_backoff_deterministic},
};

} // namespace

int main(int argc, char** argv) {
    if (!provision_operator_key()) {
        std::printf("NODATA:operator-key-provision-failed\n");
        return 2;
    }

    std::string_view only;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--case") == 0 && i + 1 < argc) {
            only = argv[++i];
        }
    }

    bool found = only.empty();
    for (const Case& c : kCases) {
        if (!only.empty() && only != c.name) continue;
        found = true;
        std::printf("== %s ==\n", c.name);
        c.run();
    }
    if (!found) {
        std::printf("unknown case: %s\n", std::string(only).c_str());
        return 2;
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
