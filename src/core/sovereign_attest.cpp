/* ============================================================================
 * U40 - Sovereign Cryptographic Release Attestation (Plan 31 §8, CW_31_18).
 *
 * R19: SHA-256 only. Every digest comes from cyber::core::sha256_hex; the
 * operator MAC is checked by an injected verifier, never invented here.
 * ========================================================================== */

#include "cyber/sovereign_attest.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <cstdio>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

namespace cyber::attest {

namespace {

/* Constant-time equality for digests and MACs (no early exit on a byte). */
bool constant_time_equal(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

/* One length-framed field: "<name>=<decimal byte length>:<bytes>\n". */
void append_framed(std::string& out, std::string_view name, std::string_view value) {
    out.append(name);
    out.push_back('=');
    out.append(std::to_string(value.size()));
    out.push_back(':');
    out.append(value);
    out.push_back('\n');
}

void append_json_string(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x",
                                  static_cast<unsigned>(c));
                    out += buffer;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

void append_json_field(std::string& out, bool& first, std::string_view name,
                       std::string_view value) {
    if (!first) out.push_back(',');
    first = false;
    append_json_string(out, name);
    out.push_back(':');
    append_json_string(out, value);
}

/* Every expected key exactly once, and no unknown key: a duplicate or an
 * extra field is an envelope error, not a silently-ignored value. */
bool has_exact_fields(const cyber::json::Value& object,
                      std::initializer_list<std::string_view> expected,
                      std::string* error) {
    for (const auto& [key, value] : object.fields) {
        (void)value;
        bool known = false;
        for (const std::string_view name : expected) {
            if (key == name) {
                known = true;
                break;
            }
        }
        if (!known) {
            if (error != nullptr) *error = "unknown-field:" + key;
            return false;
        }
    }
    for (const std::string_view name : expected) {
        std::size_t count = 0;
        for (const auto& [key, value] : object.fields) {
            (void)value;
            if (key == name) ++count;
        }
        if (count != 1) {
            if (error != nullptr) {
                *error = std::string(count == 0 ? "missing-field:" : "duplicate-field:") +
                         std::string(name);
            }
            return false;
        }
    }
    return true;
}

} // namespace

const char* to_string(VerifyOutcome outcome) noexcept {
    switch (outcome) {
        case VerifyOutcome::Verified: return "Verified";
        case VerifyOutcome::Tampered: return "Tampered";
        case VerifyOutcome::KeyUnavailable: return "KeyUnavailable";
        case VerifyOutcome::MalformedEnvelope: return "MalformedEnvelope";
    }
    return "Unknown";
}

std::string canonical_bundle_payload(const SovereignReleaseBundle& bundle) {
    std::string out = "CYBER_SOVEREIGN_V2\n";
    out.reserve(512);
    append_framed(out, "version_tag", bundle.version_tag);
    append_framed(out, "git_tree_sha256", bundle.git_tree_sha256);
    append_framed(out, "toolchain_env_sha256", bundle.toolchain_env_sha256);
    append_framed(out, "binary_repro_sha256", bundle.binary_repro_sha256);
    append_framed(out, "abi_manifest_sha256", bundle.abi_manifest_sha256);
    append_framed(out, "r19_elf_audit_sha256", bundle.r19_elf_audit_sha256);
    append_framed(out, "immune_audit_sha256", bundle.immune_audit_sha256);
    append_framed(out, "receipt_chain_head_sha256", bundle.receipt_chain_head_sha256);
    return out;
}

std::string canonical_bundle_sha256(const SovereignReleaseBundle& bundle) {
    return cyber::core::sha256_hex(canonical_bundle_payload(bundle));
}

void seal_bundle_digest(SovereignReleaseBundle& bundle) {
    bundle.canonical_bundle_sha256 = canonical_bundle_sha256(bundle);
}

std::expected<SovereignReleaseBundle, std::string> mint_release_attestation(
    const std::filesystem::path& repo_root, EnvelopeSigner signer) {
    if (signer == nullptr) return std::unexpected("EREJECT:key-unavailable");

    std::ifstream in(repo_root / ".cyber" / "attest" / "roots.json",
                     std::ios::binary);
    if (!in) return std::unexpected("NODATA:release-roots-unavailable");

    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    const cyber::json::ParseResult parsed = cyber::json::parse(text, 8);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        return std::unexpected("NODATA:release-roots-unavailable");
    }

    SovereignReleaseBundle bundle;
    const std::pair<const char*, std::string*> fields[] = {
        {"version_tag", &bundle.version_tag},
        {"git_tree_sha256", &bundle.git_tree_sha256},
        {"toolchain_env_sha256", &bundle.toolchain_env_sha256},
        {"binary_repro_sha256", &bundle.binary_repro_sha256},
        {"abi_manifest_sha256", &bundle.abi_manifest_sha256},
        {"r19_elf_audit_sha256", &bundle.r19_elf_audit_sha256},
        {"immune_audit_sha256", &bundle.immune_audit_sha256},
        {"receipt_chain_head_sha256", &bundle.receipt_chain_head_sha256},
    };
    for (const auto& [name, slot] : fields) {
        if (!cyber::json::read_string(parsed.value, name, slot) || slot->empty()) {
            return std::unexpected("NODATA:release-roots-incomplete:" +
                                   std::string(name));
        }
    }

    seal_bundle_digest(bundle);
    const std::string payload = canonical_bundle_payload(bundle);

    std::expected<SignedEnvelope, std::string> signed_envelope = signer(payload);
    if (!signed_envelope) return std::unexpected(signed_envelope.error());
    if (signed_envelope->canonical_payload != payload) {
        return std::unexpected("RED:signer-payload-mismatch");
    }
    if (signed_envelope->key_id.empty() ||
        signed_envelope->hmac_sha256_hex.empty()) {
        return std::unexpected("EREJECT:key-unavailable");
    }
    bundle.operator_sig = std::move(*signed_envelope);
    return bundle;
}

VerifyOutcome verify_release_attestation(const SovereignReleaseBundle& bundle,
                                         EnvelopeVerifier verifier,
                                         std::string* detail) {
    const auto reject = [detail](VerifyOutcome outcome, std::string_view reason) {
        if (detail != nullptr) *detail = std::string(reason);
        return outcome;
    };

    const std::string payload = canonical_bundle_payload(bundle);
    const std::string expected_digest = cyber::core::sha256_hex(payload);

    /* 1-bit change in any bound field => payload changed => digest mismatch. */
    if (bundle.canonical_bundle_sha256.empty() ||
        !constant_time_equal(bundle.canonical_bundle_sha256, expected_digest)) {
        return reject(VerifyOutcome::Tampered, "RED:bundle-digest-mismatch");
    }
    /* The signature must cover exactly the bundle we just hashed. */
    if (!constant_time_equal(bundle.operator_sig.canonical_payload, payload)) {
        return reject(VerifyOutcome::Tampered, "RED:signed-payload-mismatch");
    }

    /* Fail closed before touching a key we do not have. */
    if (bundle.operator_sig.key_id.empty() ||
        bundle.operator_sig.hmac_sha256_hex.empty() || verifier == nullptr) {
        return reject(VerifyOutcome::KeyUnavailable, "EREJECT:key-unavailable");
    }

    std::string inner_detail;
    const VerifyOutcome outcome = verifier(bundle.operator_sig, &inner_detail);
    switch (outcome) {
        case VerifyOutcome::Verified:
            if (detail != nullptr) detail->clear();
            return VerifyOutcome::Verified;
        case VerifyOutcome::KeyUnavailable:
            return reject(VerifyOutcome::KeyUnavailable,
                          inner_detail.empty() ? "EREJECT:key-unavailable"
                                               : inner_detail);
        case VerifyOutcome::MalformedEnvelope:
            return reject(VerifyOutcome::MalformedEnvelope,
                          inner_detail.empty() ? "malformed-envelope"
                                               : inner_detail);
        case VerifyOutcome::Tampered:
            break;
    }
    return reject(VerifyOutcome::Tampered,
                  inner_detail.empty() ? "RED:hmac-mismatch-tampered"
                                       : inner_detail);
}

std::string serialize_bundle(const SovereignReleaseBundle& bundle) {
    std::string out;
    out.reserve(1024);
    out.push_back('{');
    bool first = true;
    append_json_field(out, first, "version_tag", bundle.version_tag);
    append_json_field(out, first, "git_tree_sha256", bundle.git_tree_sha256);
    append_json_field(out, first, "toolchain_env_sha256",
                      bundle.toolchain_env_sha256);
    append_json_field(out, first, "binary_repro_sha256",
                      bundle.binary_repro_sha256);
    append_json_field(out, first, "abi_manifest_sha256",
                      bundle.abi_manifest_sha256);
    append_json_field(out, first, "r19_elf_audit_sha256",
                      bundle.r19_elf_audit_sha256);
    append_json_field(out, first, "immune_audit_sha256",
                      bundle.immune_audit_sha256);
    append_json_field(out, first, "receipt_chain_head_sha256",
                      bundle.receipt_chain_head_sha256);
    append_json_field(out, first, "canonical_bundle_sha256",
                      bundle.canonical_bundle_sha256);

    if (!first) out.push_back(',');
    out += "\"operator_sig\":{";
    bool sig_first = true;
    append_json_field(out, sig_first, "key_id", bundle.operator_sig.key_id);
    append_json_field(out, sig_first, "canonical_payload",
                      bundle.operator_sig.canonical_payload);
    append_json_field(out, sig_first, "hmac_sha256_hex",
                      bundle.operator_sig.hmac_sha256_hex);
    out.push_back('}');

    out.push_back('}');
    return out;
}

std::expected<SovereignReleaseBundle, std::string> deserialize_bundle(
    std::string_view json) {
    const cyber::json::ParseResult parsed = cyber::json::parse(json, 8);
    if (!parsed.ok) {
        return std::unexpected(
            "malformed-json:" +
            std::string(cyber::json::parse_error_name(parsed.error)) + "@" +
            std::to_string(parsed.offset));
    }
    const cyber::json::Value& root = parsed.value;
    if (root.kind != cyber::json::Value::Kind::Object) {
        return std::unexpected("malformed-envelope:root-not-object");
    }

    std::string error;
    if (!has_exact_fields(root,
                          {"version_tag", "git_tree_sha256",
                           "toolchain_env_sha256", "binary_repro_sha256",
                           "abi_manifest_sha256", "r19_elf_audit_sha256",
                           "immune_audit_sha256", "receipt_chain_head_sha256",
                           "canonical_bundle_sha256", "operator_sig"},
                          &error)) {
        return std::unexpected("malformed-envelope:" + error);
    }

    SovereignReleaseBundle bundle;
    const std::pair<const char*, std::string*> fields[] = {
        {"version_tag", &bundle.version_tag},
        {"git_tree_sha256", &bundle.git_tree_sha256},
        {"toolchain_env_sha256", &bundle.toolchain_env_sha256},
        {"binary_repro_sha256", &bundle.binary_repro_sha256},
        {"abi_manifest_sha256", &bundle.abi_manifest_sha256},
        {"r19_elf_audit_sha256", &bundle.r19_elf_audit_sha256},
        {"immune_audit_sha256", &bundle.immune_audit_sha256},
        {"receipt_chain_head_sha256", &bundle.receipt_chain_head_sha256},
        {"canonical_bundle_sha256", &bundle.canonical_bundle_sha256},
    };
    for (const auto& [name, slot] : fields) {
        if (!cyber::json::read_string(root, name, slot)) {
            return std::unexpected("malformed-envelope:not-a-string:" +
                                   std::string(name));
        }
    }

    const cyber::json::Value* signature = root.find("operator_sig");
    if (signature == nullptr ||
        signature->kind != cyber::json::Value::Kind::Object) {
        return std::unexpected("malformed-envelope:operator_sig-not-object");
    }
    if (!has_exact_fields(*signature,
                          {"key_id", "canonical_payload", "hmac_sha256_hex"},
                          &error)) {
        return std::unexpected("malformed-envelope:operator_sig:" + error);
    }
    if (!cyber::json::read_string(*signature, "key_id",
                                  &bundle.operator_sig.key_id) ||
        !cyber::json::read_string(*signature, "canonical_payload",
                                  &bundle.operator_sig.canonical_payload) ||
        !cyber::json::read_string(*signature, "hmac_sha256_hex",
                                  &bundle.operator_sig.hmac_sha256_hex)) {
        return std::unexpected(
            "malformed-envelope:operator_sig-field-not-a-string");
    }

    return bundle;
}

} // namespace cyber::attest
