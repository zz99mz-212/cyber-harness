#pragma once

/* ============================================================================
 * Plan 44 P44-CANARY-CANON: deterministic canonicalization of the classical
 * frontier canary bundle.
 *
 * The Plan 44 receipt carries a `canary_bundle` object whose hash must be
 * independently recomputable by a judge from the parsed object, never from an
 * ad-hoc concatenation order or an undeclared byte stream. This module defines
 * the canonicalization explicitly and fails closed with a typed NODATA error
 * on anything it cannot validate:
 *
 *   Canonicalization id: cyber.plan44.canary_bundle.canonical.v1
 *   Supported schema:    cyber.plan44.frontier_canary_bundle.v1
 *
 * Rules:
 *   1. Input is a single UTF-8 RFC 8259 JSON document <= 4 MiB, nesting depth
 *      <= 128. Duplicate keys at any depth, non-finite numbers, trailing data,
 *      invalid UTF-8 and malformed escapes are rejected by the strict parser.
 *   2. The root must be an object matching the declared Plan 44 canary-bundle
 *      v1 schema: required scalar fields are checked for exact type and the
 *      pinned plan/execution_class/quantum_claim/status-prefix values; the
 *      required canary sections are validated field-by-field (types, unknown
 *      fields rejected). `mps_kv_abi_probe` and the ABI-v8 extension fields are
 *      the only optional v1 additions so both the legacy and ABI-v8 bundles
 *      canonicalize. Unknown schema versions fail closed.
 *   3. Object fields are emitted sorted byte-wise ascending by key at every
 *      depth; array order is preserved; no insignificant whitespace; strings
 *      use minimal RFC 8259 escaping with raw valid UTF-8 otherwise.
 *   4. Numbers are emitted from their exact source lexeme (the strict parser
 *      stores it) - no lossy double round-trip, so >2^53 integers and the
 *      shortest-form floats emitted by the C++ producer round-trip exactly.
 *      Callers must therefore emit one deterministic number spelling; this is
 *      part of the declared v1 preimage, not an implicit numeric equality
 *      claim.
 *   5. The digest is lowercase hex SHA-256 over the canonical UTF-8 bytes.
 *      On any validation/serialization failure the canonical JSON and hash are
 *      empty (never a guessed value).
 * ========================================================================== */

#include <cstddef>
#include <string>
#include <string_view>

namespace cyber::plan44 {

inline constexpr const char* kPlan44CanaryBundleSchemaV1 =
    "cyber.plan44.frontier_canary_bundle.v1";
inline constexpr const char* kPlan44CanaryBundleCanonicalizationV1 =
    "cyber.plan44.canary_bundle.canonical.v1";
inline constexpr std::size_t kPlan44CanaryBundleMaxBytes =
    4u * 1024u * 1024u;
inline constexpr std::size_t kPlan44CanaryBundleMaxDepth = 128u;
inline constexpr std::size_t kPlan44CanaryBundleMaxCanonicalBytes =
    8u * 1024u * 1024u;

struct CanaryCanonicalizationResult {
    bool        ok{false};
    /* Empty on success; otherwise `NODATA:canary-canon:<typed-reason>`. */
    std::string error;
    /* Parsed schema string when available (even if unsupported). */
    std::string schema;
    std::string canonicalization{kPlan44CanaryBundleCanonicalizationV1};
    /* Empty on failure. */
    std::string canonical_json;
    /* Empty on failure; 64 lowercase hex chars on success. */
    std::string sha256;
};

/* Parse, validate the declared schema/types/version, canonicalize and hash. */
CanaryCanonicalizationResult canonicalize_plan44_canary_bundle(
    std::string_view raw_json);

/* Convenience wrappers: empty string when canonicalization fails. */
std::string canonical_plan44_canary_bundle_json(std::string_view raw_json);
std::string plan44_canary_bundle_sha256(std::string_view raw_json);

} // namespace cyber::plan44
