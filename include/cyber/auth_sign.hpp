#pragma once

/* ============================================================================
 * U22 - R19-compliant operator key custody and HMAC-SHA256 envelope signing.
 *
 * The MAC is HMAC-SHA256 built strictly on the already-approved SHA-256 in
 * src/core/core.cpp (cyber::core::hmac_sha256 / hmac_sha256_hex). This header
 * and its translation unit add ZERO new cryptographic primitives: no NIST or
 * NSA curve, cipher or hash is introduced (R19).
 *
 * Key custody is strictly outside the repository:
 *   - CYBER_OPERATOR_KEY_FILE when set, else
 *   - $HOME/.config/cyber-harness/operator.key
 * The file must be mode 0600 (no group/other bits) and hold at least 32 bytes
 * (a 64-hex-character text key is accepted and decoded to 32 bytes). It is
 * never logged, copied into a receipt or returned in an error string.
 *
 * Fail-closed discipline: an absent/unreadable key refuses mutation with
 * EREJECT:key-unavailable and labels verification NODATA:operator-key-absent;
 * it never fabricates SIGNED/ACCEPTED.
 * ========================================================================== */

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>

namespace cyber::auth {

enum class VerifyOutcome : uint8_t {
    Verified = 0,
    Tampered = 1,
    KeyUnavailable = 2,
    MalformedEnvelope = 3
};

const char* to_string(VerifyOutcome outcome) noexcept;

/* Default key identifier bound into every signing input. */
inline constexpr std::string_view kDefaultKeyId = "op-hmac-v1";

struct SignedEnvelope {
    std::string key_id;
    std::string hw_fingerprint;     /* bound to the host hardware attestation */
    uint64_t    lamport_seq{0};
    std::string canonical_payload;
    std::string hmac_sha256_hex;    /* HMAC-SHA256 over signing_input() */
};

/* Canonical, unambiguous signing input:
 *   key_id|hw_fingerprint|lamport_seq|canonical_payload
 * Length-prefixing is deliberately avoided here because key_id and the
 * fingerprint are fixed-shape hex/identifier strings and lamport_seq is a
 * decimal integer terminated by '|'; canonical_payload is last so it consumes
 * the remainder unambiguously. */
std::string signing_input(const SignedEnvelope& env);

/* Canonical payload for a control command, shared by signer and verifier:
 *   cyber.control.v1\ncommand=<n>:<command>\nsigner=<n>:<signer>\n
 * The byte-length framing makes a shifted field boundary non-colliding. */
std::string canonical_control_payload(std::string_view command, std::string_view signer);

/* Deterministic hardware attestation fingerprint (SHA-256 of CPU identity
 * measured with CPUID plus the host machine-id when readable). Not a secret. */
std::string hardware_fingerprint();

/* Sign a canonical payload at a Lamport sequence. Returns
 * EREJECT:key-unavailable / EREJECT:key-permissions-too-open /
 * EREJECT:key-too-short when the operator key cannot be used. */
std::expected<SignedEnvelope, std::string> sign_envelope(std::string_view canonical_payload,
                                                         uint64_t lamport_seq);

/* Constant-time verify of a signed envelope. On failure `detail` (when
 * non-null) receives a typed reason, never key material:
 *   NODATA:operator-key-absent, RED:hmac-mismatch-tampered, malformed-envelope. */
VerifyOutcome verify_envelope(const SignedEnvelope& env, std::string* detail = nullptr);

} // namespace cyber::auth
