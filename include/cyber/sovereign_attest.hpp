#pragma once

/* ============================================================================
 * U40 - Sovereign Cryptographic Release Attestation (Plan 31 §8, CW_31_18).
 *
 * One release is bound to seven SHA-256 roots plus a version tag and an
 * operator signature:
 *
 *   git tree, U31 toolchain env, U16 binary reproducibility, U12 ABI manifest,
 *   R19 ELF audit, U34 immune audit, receipt-chain head.
 *
 * R19: SHA-256 only. The digest is cyber::core::sha256_hex over a
 * length-framed canonical payload; this header introduces no cryptographic
 * primitive of its own.
 *
 * Key custody is deliberately NOT owned here. The operator signature is
 * checked through an injected function-pointer seam (EnvelopeVerifier) owned
 * by the key-custody lane, so an absent/unreadable key fails closed with
 * EREJECT:key-unavailable - it can never fabricate ACCEPTED.
 * ========================================================================== */

#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>

namespace cyber::attest {

enum class VerifyOutcome : uint8_t {
    Verified = 0,
    Tampered = 1,
    KeyUnavailable = 2,
    MalformedEnvelope = 3
};

const char* to_string(VerifyOutcome outcome) noexcept;

/* Minimal local signature seam. It intentionally does not include a sibling
 * lane's auth_sign.hpp: this lane owns only its three files. */
struct SignedEnvelope {
    std::string key_id;
    std::string canonical_payload;
    std::string hmac_sha256_hex;
};

/* Injected by the key-custody owner. Must return KeyUnavailable when the
 * operator key is absent or unreadable, and may only return Verified after it
 * has actually checked the MAC. `detail` receives a typed reason, never key
 * material. */
using EnvelopeVerifier = VerifyOutcome (*)(const SignedEnvelope& env, std::string* detail);

/* Injected by the signer. Returns EREJECT:key-unavailable when it cannot sign. */
using EnvelopeSigner = std::expected<SignedEnvelope, std::string> (*)(
    std::string_view canonical_payload);

struct SovereignReleaseBundle {
    std::string version_tag;
    std::string git_tree_sha256;
    std::string toolchain_env_sha256;     /* U31 */
    std::string binary_repro_sha256;      /* U16: repro_a == repro_b */
    std::string abi_manifest_sha256;      /* U12 */
    std::string r19_elf_audit_sha256;     /* U16: zero banned crypto symbols */
    std::string immune_audit_sha256;      /* U34 */
    std::string receipt_chain_head_sha256;
    std::string canonical_bundle_sha256;  /* sha256(canonical_bundle_payload()) */
    SignedEnvelope operator_sig;         /* U22 */
};

/* Length-framed canonical payload over the version tag and the seven roots:
 *
 *   CYBER_SOVEREIGN_V2\n
 *   version_tag=<n>:<bytes>\n
 *   git_tree_sha256=<n>:<bytes>\n
 *   ... one line per bound field ...
 *
 * The decimal byte length makes a shifted field boundary non-colliding
 * ("ab"|"c" and "a"|"bc" hash differently). */
std::string canonical_bundle_payload(const SovereignReleaseBundle& bundle);

/* SHA-256 (R19) of canonical_bundle_payload(). */
std::string canonical_bundle_sha256(const SovereignReleaseBundle& bundle);

/* Recompute and store canonical_bundle_sha256 from the bound fields. */
void seal_bundle_digest(SovereignReleaseBundle& bundle);

/* Mint a bundle from <repo_root>/.cyber/attest/roots.json (the seven roots and
 * version tag produced by their owning lanes), sealing the digest and signing
 * it through the injected signer.
 *
 * Fail closed:
 *   - no signer                   -> EREJECT:key-unavailable
 *   - manifest absent/invalid     -> NODATA:release-roots-unavailable
 *   - a root missing or empty     -> NODATA:release-roots-incomplete:<field>
 *   - signer returns another payload -> RED:signer-payload-mismatch
 */
std::expected<SovereignReleaseBundle, std::string> mint_release_attestation(
    const std::filesystem::path& repo_root, EnvelopeSigner signer);

/* Offline verification, no network and no clock.
 *
 * A 1-bit change in ANY bound field - or in the stored digest or the signed
 * payload - is VerifyOutcome::Tampered. An absent operator key (empty key id
 * or MAC, or a null verifier) is VerifyOutcome::KeyUnavailable with detail
 * EREJECT:key-unavailable; it is never Verified. */
VerifyOutcome verify_release_attestation(const SovereignReleaseBundle& bundle,
                                         EnvelopeVerifier verifier = nullptr,
                                         std::string* detail = nullptr);

/* Deterministic canonical JSON: fixed field order, no insignificant space. */
std::string serialize_bundle(const SovereignReleaseBundle& bundle);

/* Strict structural parse of serialize_bundle() output. Semantic checks
 * (digest, signature) stay in verify_release_attestation. */
std::expected<SovereignReleaseBundle, std::string> deserialize_bundle(
    std::string_view json);

} // namespace cyber::attest
