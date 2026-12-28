/*
 * test_sovereign_attest.cpp - U40 sovereign release attestation (CW_31_18).
 *
 * Every acceptance is paired with a negative control:
 *
 *   1. a valid bundle verifies offline;
 *   2. a 1-bit flip in EACH of the 7 pinned SHA roots -> Tampered, even with a
 *      permissive key verifier (the binding, not the key check, rejects it);
 *   3. tampered+resealed (stale signature) -> Tampered, then re-signed -> Verified
 *      (proves the rejection was the binding and not an unrelated failure);
 *   4. absent operator key -> KeyUnavailable / EREJECT:key-unavailable and the
 *      key verifier is never called (never Verified);
 *   5. serialize -> deserialize -> serialize is byte-identical, including a
 *      value needing JSON escapes;
 *   6. length framing: "ab"|"c" and "a"|"bc" hash differently;
 *   7. mint binds a roots manifest and fails closed without roots or key.
 *
 * No clock, no randomness, no network. Scratch: /tmp/opencode/p31l144_work.
 */

#include "cyber/core.hpp"
#include "cyber/sovereign_attest.hpp"

#include "scratch_root.hpp"

#include <cstddef>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

using cyber::attest::SovereignReleaseBundle;
using cyber::attest::SignedEnvelope;
using cyber::attest::VerifyOutcome;

namespace {

test_support::ScratchRoot g_scratch;

const fs::path kWork = g_scratch / "p31l144_work";
constexpr std::string_view kKey = "operator-test-key-0123456789abcdef";

int checks = 0;
int failures = 0;

void expect(bool ok, const char* what, int line, std::string detail = {}) {
    ++checks;
    if (ok) return;
    ++failures;
    std::fprintf(stderr, "FAIL %s:%d: %s", __FILE__, line, what);
    if (!detail.empty()) std::fprintf(stderr, " [%s]", detail.c_str());
    std::fputc('\n', stderr);
}

#define EXPECT(cond) expect((cond), #cond, __LINE__)
#define EXPECT_D(cond, detail) expect((cond), #cond, __LINE__, (detail))

bool constant_time_equal(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

std::string root_sha(std::string_view label) {
    return cyber::core::sha256_hex(label);
}

SovereignReleaseBundle make_roots() {
    SovereignReleaseBundle bundle;
    bundle.version_tag = "v2.0.0-p31.14.4";
    bundle.git_tree_sha256 = root_sha("git-tree");
    bundle.toolchain_env_sha256 = root_sha("toolchain-env");
    bundle.binary_repro_sha256 = root_sha("binary-repro");
    bundle.abi_manifest_sha256 = root_sha("abi-manifest");
    bundle.r19_elf_audit_sha256 = root_sha("r19-elf-audit");
    bundle.immune_audit_sha256 = root_sha("immune-audit");
    bundle.receipt_chain_head_sha256 = root_sha("receipt-chain-head");
    return bundle;
}

SignedEnvelope sign_payload(std::string_view payload) {
    SignedEnvelope envelope;
    envelope.key_id = "op-hmac-v1";
    envelope.canonical_payload = std::string(payload);
    envelope.hmac_sha256_hex = cyber::core::hmac_sha256_hex(kKey, payload);
    return envelope;
}

SovereignReleaseBundle make_bundle() {
    SovereignReleaseBundle bundle = make_roots();
    cyber::attest::seal_bundle_digest(bundle);
    bundle.operator_sig = sign_payload(cyber::attest::canonical_bundle_payload(bundle));
    return bundle;
}

int verifier_calls = 0;

VerifyOutcome hmac_verifier(const SignedEnvelope& envelope, std::string* detail) {
    ++verifier_calls;
    if (envelope.key_id.empty() || envelope.hmac_sha256_hex.empty()) {
        if (detail != nullptr) *detail = "EREJECT:key-unavailable";
        return VerifyOutcome::KeyUnavailable;
    }
    const std::string mac =
        cyber::core::hmac_sha256_hex(kKey, envelope.canonical_payload);
    if (!constant_time_equal(mac, envelope.hmac_sha256_hex)) {
        if (detail != nullptr) *detail = "RED:hmac-mismatch-tampered";
        return VerifyOutcome::Tampered;
    }
    return VerifyOutcome::Verified;
}

VerifyOutcome permissive_verifier(const SignedEnvelope&, std::string*) {
    return VerifyOutcome::Verified;
}

/* A verifier holding the WRONG operator key: the MAC cannot match, so the
 * bundle must be Tampered - never Verified. */
VerifyOutcome wrong_key_verifier(const SignedEnvelope& envelope, std::string* detail) {
    constexpr std::string_view kWrongKey = "wrong-operator-key-0123456789abcd";
    const std::string mac =
        cyber::core::hmac_sha256_hex(kWrongKey, envelope.canonical_payload);
    if (!constant_time_equal(mac, envelope.hmac_sha256_hex)) {
        if (detail != nullptr) *detail = "RED:hmac-mismatch-tampered";
        return VerifyOutcome::Tampered;
    }
    return VerifyOutcome::Verified;
}

VerifyOutcome unavailable_verifier(const SignedEnvelope&, std::string*) {
    return VerifyOutcome::KeyUnavailable;
}

std::expected<SignedEnvelope, std::string> test_signer(std::string_view payload) {
    return sign_payload(payload);
}

std::expected<SignedEnvelope, std::string> unavailable_signer(std::string_view) {
    return std::unexpected("EREJECT:key-unavailable");
}

std::expected<SignedEnvelope, std::string> wrong_payload_signer(std::string_view) {
    return sign_payload("not-the-bundle-payload");
}

std::string flip_bit(std::string value, std::size_t index) {
    value[index] = static_cast<char>(value[index] ^ 0x01);
    return value;
}

/* ------------------------------------------------------------ 1. valid --- */

void test_valid_bundle_verifies() {
    const SovereignReleaseBundle bundle = make_bundle();
    std::string detail = "stale";
    const VerifyOutcome outcome =
        cyber::attest::verify_release_attestation(bundle, hmac_verifier, &detail);
    EXPECT_D(outcome == VerifyOutcome::Verified,
             std::string(cyber::attest::to_string(outcome)) + ":" + detail);
    EXPECT_D(detail.empty(), detail);

    /* Control: the permissive verifier accepts the untampered bundle. */
    EXPECT(cyber::attest::verify_release_attestation(bundle, permissive_verifier) ==
           VerifyOutcome::Verified);

    /* Wrong operator key: the MAC cannot match -> Tampered, never Verified. */
    std::string wrong_detail;
    const VerifyOutcome wrong =
        cyber::attest::verify_release_attestation(bundle, wrong_key_verifier, &wrong_detail);
    EXPECT_D(wrong == VerifyOutcome::Tampered,
             std::string(cyber::attest::to_string(wrong)) + ":" + wrong_detail);
    EXPECT(wrong != VerifyOutcome::Verified);
    EXPECT_D(wrong_detail == "RED:hmac-mismatch-tampered", wrong_detail);
}

/* ------------------------------------------- 2. each of the 7 roots --- */

struct RootMember {
    const char* name;
    std::string SovereignReleaseBundle::*member;
};

void test_each_root_is_tamper_rejected() {
    const RootMember roots[] = {
        {"git_tree_sha256", &SovereignReleaseBundle::git_tree_sha256},
        {"toolchain_env_sha256", &SovereignReleaseBundle::toolchain_env_sha256},
        {"binary_repro_sha256", &SovereignReleaseBundle::binary_repro_sha256},
        {"abi_manifest_sha256", &SovereignReleaseBundle::abi_manifest_sha256},
        {"r19_elf_audit_sha256", &SovereignReleaseBundle::r19_elf_audit_sha256},
        {"immune_audit_sha256", &SovereignReleaseBundle::immune_audit_sha256},
        {"receipt_chain_head_sha256", &SovereignReleaseBundle::receipt_chain_head_sha256},
    };
    EXPECT(sizeof(roots) / sizeof(roots[0]) == 7);

    for (const RootMember& root : roots) {
        SovereignReleaseBundle bundle = make_bundle();
        bundle.*(root.member) = flip_bit(bundle.*(root.member), 0);

        std::string detail;
        const VerifyOutcome with_key =
            cyber::attest::verify_release_attestation(bundle, hmac_verifier, &detail);
        EXPECT_D(with_key == VerifyOutcome::Tampered,
                 std::string(root.name) + ":" +
                     cyber::attest::to_string(with_key) + ":" + detail);

        /* The same flip is rejected even when the key verifier says Verified. */
        const VerifyOutcome without_key =
            cyber::attest::verify_release_attestation(bundle, permissive_verifier);
        EXPECT_D(without_key == VerifyOutcome::Tampered, root.name);
    }
}

/* --------------------------------- 3. version, digest, signature flips --- */

void test_version_digest_and_signature_tamper() {
    {
        SovereignReleaseBundle bundle = make_bundle();
        bundle.version_tag = flip_bit(bundle.version_tag, 0);
        EXPECT(cyber::attest::verify_release_attestation(bundle, hmac_verifier) ==
               VerifyOutcome::Tampered);
    }
    {
        SovereignReleaseBundle bundle = make_bundle();
        bundle.canonical_bundle_sha256 = flip_bit(bundle.canonical_bundle_sha256, 3);
        EXPECT(cyber::attest::verify_release_attestation(bundle, hmac_verifier) ==
               VerifyOutcome::Tampered);
    }
    {
        SovereignReleaseBundle bundle = make_bundle();
        bundle.operator_sig.hmac_sha256_hex =
            flip_bit(bundle.operator_sig.hmac_sha256_hex, 3);
        std::string detail;
        EXPECT(cyber::attest::verify_release_attestation(bundle, hmac_verifier,
                                                        &detail) ==
               VerifyOutcome::Tampered);
        EXPECT_D(detail == "RED:hmac-mismatch-tampered", detail);
    }
    {
        SovereignReleaseBundle bundle = make_bundle();
        bundle.operator_sig.canonical_payload =
            flip_bit(bundle.operator_sig.canonical_payload, 5);
        EXPECT(cyber::attest::verify_release_attestation(bundle, hmac_verifier) ==
               VerifyOutcome::Tampered);
    }

    /* Tampered + resealed digest (stale signature) is still rejected; once the
     * signer re-signs the new payload it verifies. The earlier rejection was
     * the binding, not an unrelated failure. */
    SovereignReleaseBundle resealed = make_bundle();
    resealed.git_tree_sha256 = flip_bit(resealed.git_tree_sha256, 0);
    cyber::attest::seal_bundle_digest(resealed);
    EXPECT(cyber::attest::verify_release_attestation(resealed, hmac_verifier) ==
           VerifyOutcome::Tampered);
    resealed.operator_sig =
        sign_payload(cyber::attest::canonical_bundle_payload(resealed));
    EXPECT(cyber::attest::verify_release_attestation(resealed, hmac_verifier) ==
           VerifyOutcome::Verified);
}

/* ------------------------------------------------- 4. absent key --- */

void test_absent_key_fails_closed() {
    {
        SovereignReleaseBundle bundle = make_bundle();
        bundle.operator_sig.key_id.clear();
        verifier_calls = 0;
        std::string detail;
        const VerifyOutcome outcome =
            cyber::attest::verify_release_attestation(bundle, hmac_verifier, &detail);
        EXPECT(outcome == VerifyOutcome::KeyUnavailable);
        EXPECT(outcome != VerifyOutcome::Verified);
        EXPECT_D(detail == "EREJECT:key-unavailable", detail);
        EXPECT_D(verifier_calls == 0, "the key verifier must not be called");
    }
    {
        SovereignReleaseBundle bundle = make_bundle();
        bundle.operator_sig.hmac_sha256_hex.clear();
        std::string detail;
        EXPECT(cyber::attest::verify_release_attestation(bundle, hmac_verifier,
                                                        &detail) ==
               VerifyOutcome::KeyUnavailable);
        EXPECT_D(detail == "EREJECT:key-unavailable", detail);
    }
    {
        const SovereignReleaseBundle bundle = make_bundle();
        std::string detail;
        EXPECT(cyber::attest::verify_release_attestation(bundle, nullptr, &detail) ==
               VerifyOutcome::KeyUnavailable);
        EXPECT_D(detail == "EREJECT:key-unavailable", detail);
    }
    {
        const SovereignReleaseBundle bundle = make_bundle();
        std::string detail;
        EXPECT(cyber::attest::verify_release_attestation(bundle, unavailable_verifier,
                                                        &detail) ==
               VerifyOutcome::KeyUnavailable);
        EXPECT_D(detail == "EREJECT:key-unavailable", detail);
    }
}

/* ---------------------------------------------- 5. serialize round trip --- */

void test_round_trip_is_byte_identical() {
    {
        const SovereignReleaseBundle bundle = make_bundle();
        const std::string json1 = cyber::attest::serialize_bundle(bundle);
        const auto parsed = cyber::attest::deserialize_bundle(json1);
        EXPECT(parsed.has_value());
        if (!parsed) {
            EXPECT_D(false, parsed.error());
            return;
        }
        const std::string json2 = cyber::attest::serialize_bundle(*parsed);
        EXPECT_D(json1 == json2, "serialize(deserialize(serialize(b))) != serialize(b)");
        EXPECT(cyber::attest::verify_release_attestation(*parsed, hmac_verifier) ==
               VerifyOutcome::Verified);
        EXPECT(parsed->version_tag == bundle.version_tag);
        EXPECT(parsed->receipt_chain_head_sha256 ==
               bundle.receipt_chain_head_sha256);
        EXPECT(parsed->operator_sig.hmac_sha256_hex ==
               bundle.operator_sig.hmac_sha256_hex);
    }
    {
        /* Escapes survive: quote, backslash, newline, tab, control byte. */
        SovereignReleaseBundle bundle = make_bundle();
        bundle.version_tag = "v\"2\\x\n\t\x01";
        const std::string json1 = cyber::attest::serialize_bundle(bundle);
        const auto parsed = cyber::attest::deserialize_bundle(json1);
        EXPECT(parsed.has_value());
        if (!parsed) {
            EXPECT_D(false, parsed.error());
            return;
        }
        EXPECT(parsed->version_tag == bundle.version_tag);
        EXPECT(cyber::attest::serialize_bundle(*parsed) == json1);
    }
}

/* ------------------------------------------------ 6. strict parsing --- */

void test_deserialize_rejects_malformed() {
    const std::string valid = cyber::attest::serialize_bundle(make_bundle());

    const auto rejected = [](const std::string& json) {
        return !cyber::attest::deserialize_bundle(json).has_value();
    };
    EXPECT(rejected(""));
    EXPECT(rejected("[]"));
    EXPECT(rejected("{}"));
    EXPECT(rejected(valid.substr(0, valid.size() - 1)));

    EXPECT(rejected("{\"extra\":1," + valid.substr(1)));
    EXPECT(rejected("{\"version_tag\":\"dup\"," + valid.substr(1)));

    const std::size_t version_key = valid.find("\"version_tag\":");
    const std::size_t open = valid.find('"', version_key + 14);
    const std::size_t close = valid.find('"', open + 1);
    std::string wrong_type = valid;
    wrong_type.replace(open, close - open + 1, "5");
    EXPECT(rejected(wrong_type));

    const std::size_t sig = valid.find("\"operator_sig\":{");
    EXPECT(sig != std::string::npos);
    EXPECT(rejected(valid.substr(0, sig) + "\"operator_sig\":5}"));

    const std::size_t key_id = valid.find("\"key_id\":");
    const std::size_t next_field = valid.find(",\"canonical_payload\":", key_id);
    EXPECT(key_id != std::string::npos);
    EXPECT(next_field != std::string::npos);
    std::string missing_key = valid;
    missing_key.erase(key_id, next_field - key_id + 1);
    EXPECT(rejected(missing_key));
}

/* ------------------------------------------------ 7. length framing --- */

void test_length_framing_prevents_collision() {
    SovereignReleaseBundle a = make_roots();
    SovereignReleaseBundle b = make_roots();
    a.version_tag = "ab";
    a.git_tree_sha256 = "c";
    b.version_tag = "a";
    b.git_tree_sha256 = "bc";

    EXPECT(cyber::attest::canonical_bundle_payload(a) !=
           cyber::attest::canonical_bundle_payload(b));
    EXPECT(cyber::attest::canonical_bundle_sha256(a) !=
           cyber::attest::canonical_bundle_sha256(b));
}

/* --------------------------------------------------------- 8. mint --- */

bool write_roots_manifest(const fs::path& repo_root, const SovereignReleaseBundle& roots,
                          bool omit_abi = false) {
    const fs::path dir = repo_root / ".cyber" / "attest";
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) return false;
    std::ofstream out(dir / "roots.json", std::ios::binary);
    if (!out) return false;
    out << "{\"version_tag\":\"" << roots.version_tag << "\""
        << ",\"git_tree_sha256\":\"" << roots.git_tree_sha256 << "\""
        << ",\"toolchain_env_sha256\":\"" << roots.toolchain_env_sha256 << "\""
        << ",\"binary_repro_sha256\":\"" << roots.binary_repro_sha256 << "\"";
    if (!omit_abi) {
        out << ",\"abi_manifest_sha256\":\"" << roots.abi_manifest_sha256 << "\"";
    }
    out << ",\"r19_elf_audit_sha256\":\"" << roots.r19_elf_audit_sha256 << "\""
        << ",\"immune_audit_sha256\":\"" << roots.immune_audit_sha256 << "\""
        << ",\"receipt_chain_head_sha256\":\"" << roots.receipt_chain_head_sha256 << "\""
        << "}";
    return static_cast<bool>(out);
}

void test_mint() {
    const fs::path repo = kWork / "repo";
    const SovereignReleaseBundle roots = make_roots();

    {
        /* No signer: fail closed even when the manifest exists. */
        const auto minted =
            cyber::attest::mint_release_attestation(repo, nullptr);
        EXPECT(!minted.has_value());
        if (!minted) EXPECT_D(minted.error() == "EREJECT:key-unavailable", minted.error());
    }

    {
        /* No manifest yet: typed NODATA, never a fabricated bundle. */
        const auto minted =
            cyber::attest::mint_release_attestation(repo, test_signer);
        EXPECT(!minted.has_value());
        if (!minted) {
            EXPECT_D(minted.error() == "NODATA:release-roots-unavailable", minted.error());
        }
    }

    EXPECT(write_roots_manifest(repo, roots));

    {
        const auto minted =
            cyber::attest::mint_release_attestation(repo, test_signer);
        EXPECT(minted.has_value());
        if (!minted) {
            EXPECT_D(false, minted.error());
            return;
        }
        EXPECT(minted->version_tag == roots.version_tag);
        EXPECT(minted->git_tree_sha256 == roots.git_tree_sha256);
        /* All seven bound roots come through the manifest unchanged. */
        EXPECT(minted->toolchain_env_sha256 == roots.toolchain_env_sha256);
        EXPECT(minted->binary_repro_sha256 == roots.binary_repro_sha256);
        EXPECT(minted->abi_manifest_sha256 == roots.abi_manifest_sha256);
        EXPECT(minted->r19_elf_audit_sha256 == roots.r19_elf_audit_sha256);
        EXPECT(minted->immune_audit_sha256 == roots.immune_audit_sha256);
        EXPECT(minted->receipt_chain_head_sha256 == roots.receipt_chain_head_sha256);
        EXPECT(minted->canonical_bundle_sha256 ==
               cyber::attest::canonical_bundle_sha256(*minted));
        EXPECT(cyber::attest::verify_release_attestation(*minted, hmac_verifier) ==
               VerifyOutcome::Verified);

        /* The minted bundle round-trips through JSON unchanged. */
        const std::string json = cyber::attest::serialize_bundle(*minted);
        const auto parsed = cyber::attest::deserialize_bundle(json);
        EXPECT(parsed.has_value());
        if (parsed) {
            EXPECT(cyber::attest::serialize_bundle(*parsed) == json);
            EXPECT(cyber::attest::verify_release_attestation(*parsed, hmac_verifier) ==
                   VerifyOutcome::Verified);
        }
    }

    {
        const auto minted =
            cyber::attest::mint_release_attestation(repo, unavailable_signer);
        EXPECT(!minted.has_value());
        if (!minted) EXPECT_D(minted.error() == "EREJECT:key-unavailable", minted.error());
    }
    {
        const auto minted =
            cyber::attest::mint_release_attestation(repo, wrong_payload_signer);
        EXPECT(!minted.has_value());
        if (!minted) {
            EXPECT_D(minted.error() == "RED:signer-payload-mismatch", minted.error());
        }
    }

    EXPECT(write_roots_manifest(repo, roots, /*omit_abi=*/true));
    {
        const auto minted =
            cyber::attest::mint_release_attestation(repo, test_signer);
        EXPECT(!minted.has_value());
        if (!minted) {
            EXPECT_D(minted.error() == "NODATA:release-roots-incomplete:abi_manifest_sha256",
                     minted.error());
        }
    }
}

} // namespace

int main(int argc, char** argv) {
    /* No --case dispatcher: the whole binary is the probe.  An unknown
     * argument is a hard error, never silently ignored. */
    if (argc > 1) {
        std::fprintf(stderr, "test_sovereign_attest: unknown argument '%s' (this binary takes no arguments)\n",
                     argv[1]);
        return 1;
    }

    std::error_code ec;
    fs::remove_all(kWork, ec);
    fs::create_directories(kWork, ec);
    if (ec) {
        std::fprintf(stderr, "cannot create %s: %s\n", kWork.string().c_str(),
                     ec.message().c_str());
        return 1;
    }

    test_valid_bundle_verifies();
    test_each_root_is_tamper_rejected();
    test_version_digest_and_signature_tamper();
    test_absent_key_fails_closed();
    test_round_trip_is_byte_identical();
    test_deserialize_rejects_malformed();
    test_length_framing_prevents_collision();
    test_mint();

    std::printf("TEST_SOVEREIGN_ATTEST checks=%d failures=%d\n", checks, failures);
    if (failures != 0) return 1;
    fs::remove_all(kWork, ec);
    return 0;
}
