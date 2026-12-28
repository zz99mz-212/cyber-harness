/* Plan 44 P44-CANARY-CANON: deterministic canary-bundle canonicalization tests.
 *
 * Covers:
 *   1. Positive canonicalization of the sealed Plan 44 ABI-v8 production
 *      receipt's canary_bundle (matches its recorded canary_bundle_sha256) and
 *      the legacy seam receipt bundle (optional mps_kv_abi_probe absent).
 *   2. Canonical form rules: recursive key sorting, whitespace insensitivity,
 *      idempotence, compact output, exact number lexemes (>2^53 preserved).
 *   3. Fail-closed schema/version/type/parser validation with typed NODATA
 *      errors: empty/oversized input, invalid UTF-8/NUL, malformed/trailing
 *      JSON, duplicate keys, depth limit, root type, unsupported schema and
 *      version, missing/unknown fields, wrong types, pinned invariants,
 *      untyped status, non-finite number.
 *   4. Cut-wire/tamper controls: raw unsorted/byte hash differs from the
 *      canonical hash (so disabling canonicalization breaks the seal), and a
 *      one-token mutation of the bundle changes the canonical digest.
 */

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/plan44_canary_canonicalization.hpp"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(cond)) {                                                            \
            const bool ok__ = static_cast<bool>(cond);                            \
            if (!ok__) {                                                          \
                std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);       \
                ++g_failures;                                                     \
            }                                                                     \
        }                                                                         \
    } while (0)

namespace {

using cyber::json::Value;
using cyber::plan44::CanaryCanonicalizationResult;
using cyber::plan44::canonicalize_plan44_canary_bundle;
using cyber::plan44::kPlan44CanaryBundleCanonicalizationV1;
using cyber::plan44::kPlan44CanaryBundleMaxBytes;
using cyber::plan44::kPlan44CanaryBundleSchemaV1;

bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool read_file(const std::string& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    *out = ss.str();
    return true;
}

bool replace_once(std::string* text, const std::string& from,
                  const std::string& to) {
    const std::size_t pos = text->find(from);
    if (pos == std::string::npos) return false;
    text->replace(pos, from.size(), to);
    return true;
}

struct ReceiptBundle {
    bool        ok{false};
    std::string raw_bundle;
    std::string claimed_sha256;
    std::string receipt_sha256;
};

ReceiptBundle load_receipt_bundle(const std::string& path) {
    ReceiptBundle out;
    std::string text;
    if (!read_file(path, &text)) return out;
    const cyber::json::ParseResult parsed = cyber::json::parse(text, 128);
    if (!parsed.ok) return out;
    const Value* bundle = parsed.value.find("canary_bundle");
    if (bundle == nullptr ||
        bundle->kind != Value::Kind::Object) {
        return out;
    }
    if (!cyber::json::serialize(*bundle, &out.raw_bundle)) return out;
    if (!cyber::json::read_string(parsed.value, "canary_bundle_sha256",
                                  &out.claimed_sha256)) {
        return out;
    }
    (void)cyber::json::read_string(parsed.value, "payload_sha256",
                                   &out.receipt_sha256);
    out.ok = !out.raw_bundle.empty();
    return out;
}

Value reverse_object_fields(const Value& in) {
    Value out = in;
    if (in.kind == Value::Kind::Object) {
        out.fields.clear();
        out.fields.reserve(in.fields.size());
        for (auto it = in.fields.rbegin(); it != in.fields.rend(); ++it) {
            out.fields.emplace_back(it->first,
                                    reverse_object_fields(it->second));
        }
    } else if (in.kind == Value::Kind::Array) {
        out.items.clear();
        out.items.reserve(in.items.size());
        for (const Value& item : in.items) {
            out.items.push_back(reverse_object_fields(item));
        }
    }
    return out;
}

std::string reverse_bundle_keys(const std::string& raw_bundle) {
    const cyber::json::ParseResult parsed = cyber::json::parse(raw_bundle, 128);
    if (!parsed.ok) return {};
    std::string out;
    if (!cyber::json::serialize(reverse_object_fields(parsed.value), &out)) {
        return {};
    }
    return out;
}

void expect_error(const std::string& label, const std::string& input,
                  const std::string& expected_error) {
    const CanaryCanonicalizationResult r =
        canonicalize_plan44_canary_bundle(input);
    const bool ok = !r.ok && r.error == expected_error &&
                    r.canonical_json.empty() && r.sha256.empty() &&
                    r.canonicalization == kPlan44CanaryBundleCanonicalizationV1;
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::printf("FAIL %s: expected %s, got ok=%d error=%s canon_len=%zu "
                    "sha=%zu\n",
                    label.c_str(), expected_error.c_str(),
                    static_cast<int>(r.ok), r.error.c_str(),
                    r.canonical_json.size(), r.sha256.size());
    }
}

void test_production_bundle() {
    const char* env = std::getenv("CYBER_PLAN44_PRODUCTION_RECEIPT");
    const std::string path =
        env != nullptr && *env != '\0'
            ? std::string(env)
            : std::string("reports/receipts/plan44_mps_kv_abi_v8_production.json");
    const ReceiptBundle rb = load_receipt_bundle(path);
    CHECK(rb.ok);
    if (!rb.ok) return;
    CHECK(is_hex64(rb.claimed_sha256));

    const CanaryCanonicalizationResult r =
        canonicalize_plan44_canary_bundle(rb.raw_bundle);
    CHECK(r.ok);
    CHECK(r.error.empty());
    CHECK(r.schema == kPlan44CanaryBundleSchemaV1);
    CHECK(r.canonicalization == kPlan44CanaryBundleCanonicalizationV1);
    CHECK(is_hex64(r.sha256));
    CHECK(r.sha256 == rb.claimed_sha256);
    CHECK(r.sha256 == cyber::core::sha256_hex(
                          std::string_view(r.canonical_json)));
    CHECK(!r.canonical_json.empty());
    CHECK(r.canonical_json.find('\n') == std::string::npos);
    CHECK(r.canonical_json.rfind("{\"adaptive_intelligence_tuner\":", 0) == 0);
    CHECK(r.canonical_json.find(", ") == std::string::npos);
    CHECK(r.canonical_json.find(": ") == std::string::npos);

    /* Idempotence: canonical document canonicalizes to itself byte-for-byte. */
    const CanaryCanonicalizationResult again =
        canonicalize_plan44_canary_bundle(r.canonical_json);
    CHECK(again.ok);
    CHECK(again.canonical_json == r.canonical_json);
    CHECK(again.sha256 == r.sha256);

    /* Whitespace and object-key order must not affect the canonical hash. */
    const CanaryCanonicalizationResult spaced =
        canonicalize_plan44_canary_bundle("\n\t " + rb.raw_bundle + " \r\n");
    CHECK(spaced.ok);
    CHECK(spaced.canonical_json == r.canonical_json);
    CHECK(spaced.sha256 == r.sha256);

    const std::string reversed = reverse_bundle_keys(rb.raw_bundle);
    CHECK(!reversed.empty());
    CHECK(reversed != r.canonical_json);
    const CanaryCanonicalizationResult rev =
        canonicalize_plan44_canary_bundle(reversed);
    CHECK(rev.ok);
    CHECK(rev.canonical_json == r.canonical_json);
    CHECK(rev.sha256 == r.sha256);

    /* Cut-wire: hashing raw key-order bytes instead of canonical bytes is
     * observably a different digest, so disabling canonicalization breaks the
     * receipt seal. */
    const std::string raw_hash =
        cyber::core::sha256_hex(std::string_view(reversed));
    CHECK(raw_hash != rev.sha256);
    CHECK(raw_hash != rb.claimed_sha256);

    std::printf("production bundle: sha=%.16s canonical_bytes=%zu "
                "idempotent=1 reorder_invariant=1 cutwire_raw_sha_diff=1\n",
                r.sha256.c_str(), r.canonical_json.size());

    /* Tamper one character in a sealed field -> digest changes (or reject). */
    std::string tampered = rb.raw_bundle;
    CHECK(replace_once(&tampered, "\"k\":2,\"matched_control_ok\":",
                       "\"k\":3,\"matched_control_ok\":"));
    const CanaryCanonicalizationResult t =
        canonicalize_plan44_canary_bundle(tampered);
    CHECK(t.ok);
    CHECK(t.sha256 != r.sha256);
    CHECK(t.canonical_json != r.canonical_json);

    /* Exact-lexeme number policy: 0.0010 is accepted as a valid finite number
     * but is part of the preimage, so its digest differs from 0.001. */
    std::string num_lex = rb.raw_bundle;
    CHECK(replace_once(&num_lex, "\"target_eps\":0.001",
                       "\"target_eps\":0.0010"));
    const CanaryCanonicalizationResult nl =
        canonicalize_plan44_canary_bundle(num_lex);
    CHECK(nl.ok);
    CHECK(nl.canonical_json.find("\"target_eps\":0.0010") != std::string::npos);
    CHECK(nl.sha256 != r.sha256);

    /* >2^53 integer literal is preserved exactly, not double-rounded. */
    std::string big = rb.raw_bundle;
    CHECK(replace_once(&big, "\"tokens\":32,\"treatment_abs_error\":",
                       "\"tokens\":9007199254740993,"
                       "\"treatment_abs_error\":"));
    const CanaryCanonicalizationResult b =
        canonicalize_plan44_canary_bundle(big);
    CHECK(b.ok);
    CHECK(b.canonical_json.find("\"tokens\":9007199254740993") !=
          std::string::npos);
    CHECK(b.sha256 != r.sha256);
}

void test_legacy_bundle() {
    const char* env = std::getenv("CYBER_PLAN44_LEGACY_RECEIPT");
    const std::string path =
        env != nullptr && *env != '\0'
            ? std::string(env)
            : std::string("reports/receipts/plan44_frontier_seam_verification.json");
    const ReceiptBundle rb = load_receipt_bundle(path);
    CHECK(rb.ok);
    if (!rb.ok) return;
    /* Optional mps_kv_abi_probe section is absent in the legacy v1 bundle;
     * optional ABI-v8 fields are also absent. It must still validate. */
    CHECK(rb.raw_bundle.find("\"mps_kv_abi_probe\"") == std::string::npos);
    const CanaryCanonicalizationResult r =
        canonicalize_plan44_canary_bundle(rb.raw_bundle);
    CHECK(r.ok);
    CHECK(r.schema == kPlan44CanaryBundleSchemaV1);
    CHECK(is_hex64(r.sha256));
    /* Independently computed canonical digest of the legacy bundle. */
    CHECK(r.sha256 ==
          "9bbdb1d4badf281824a84fd00c57fb6795866482cf36c24b63c52ccbb9b42696");
    /* The legacy receipt stored the pre-canonicalization raw artifact hash
     * (fb1bcc45...): it does not match the declared canonicalization. Report
     * honestly, never rewrite the sealed legacy receipt. */
    CHECK(rb.claimed_sha256 ==
          "fb1bcc457301cc06a177630c4a800c6cd49f250f3ae532bb098cc2592fa80f06");
    CHECK(r.sha256 != rb.claimed_sha256);
    std::printf("legacy bundle: canonical_sha=%.16s legacy_claim=%.16s "
                "status=NODATA:legacy-raw-artifact-hash-not-canonical\n",
                r.sha256.c_str(), rb.claimed_sha256.c_str());
}

void test_schema_fail_closed(const std::string& base) {
    /* Parser / input guards. */
    expect_error("empty", "", "NODATA:canary-canon:empty-input");
    expect_error("too-large", std::string(kPlan44CanaryBundleMaxBytes + 1, ' '),
                 "NODATA:canary-canon:too-large");
    expect_error("nul", base + std::string("\0", 1),
                 "NODATA:canary-canon:nul-byte-in-input");
    expect_error("malformed", "{\"schema\":",
                 "NODATA:canary-canon:json-parse:eof");
    expect_error("root-array", "[]", "NODATA:canary-canon:root-not-object");
    expect_error("root-string", "\"x\"",
                 "NODATA:canary-canon:root-not-object");
    expect_error("trailing", base + " x",
                 "NODATA:canary-canon:json-parse:trailing-data");

    std::string depth(130, '[');
    depth.append(130, ']');
    expect_error("depth", depth,
                 "NODATA:canary-canon:json-parse:depth-limit");

    std::string bad_utf8 = base;
    CHECK(replace_once(&bad_utf8, "\"model_id\":\"canary/treatment\"",
                       std::string("\"model_id\":\"canary/treat\xFFment\"")));
    expect_error("invalid-utf8", bad_utf8,
                 "NODATA:canary-canon:invalid-utf8");

    std::string dup = base;
    CHECK(replace_once(&dup, "\"plan\":\"44\",",
                       "\"plan\":\"44\",\"plan\":\"44\","));
    expect_error("duplicate-key", dup,
                 "NODATA:canary-canon:json-parse:duplicate-key");

    std::string nonfinite = base;
    CHECK(replace_once(&nonfinite, "\"target_eps\":0.001",
                       "\"target_eps\":1e999"));
    expect_error("nonfinite", nonfinite,
                 "NODATA:canary-canon:json-parse:number");

    /* Schema/version. */
    std::string schema_v2 = base;
    CHECK(replace_once(&schema_v2,
                       "\"schema\":\"cyber.plan44.frontier_canary_bundle.v1\"",
                       "\"schema\":\"cyber.plan44.frontier_canary_bundle.v2\""));
    expect_error("unsupported-version", schema_v2,
                 "NODATA:canary-canon:unsupported-version:"
                 "cyber.plan44.frontier_canary_bundle.v2");

    std::string schema_other = base;
    CHECK(replace_once(&schema_other,
                       "\"schema\":\"cyber.plan44.frontier_canary_bundle.v1\"",
                       "\"schema\":\"cyber.other.bundle.v1\""));
    expect_error("unsupported-schema", schema_other,
                 "NODATA:canary-canon:unsupported-schema:cyber.other.bundle.v1");

    /* Missing / unknown / wrong-type fields. */
    std::string missing_plan = base;
    CHECK(replace_once(&missing_plan, "\"plan\":\"44\",", ""));
    expect_error("missing-plan", missing_plan,
                 "NODATA:canary-canon:missing-field:$.plan");

    std::string unknown_root = base;
    CHECK(replace_once(&unknown_root, "{", "{\"zzz_extra\":true,"));
    expect_error("unknown-root", unknown_root,
                 "NODATA:canary-canon:unknown-field:$.zzz_extra");

    std::string unknown_section = base;
    CHECK(replace_once(&unknown_section,
                       "\"module\":\"frontier_superposition\",",
                       "\"module\":\"frontier_superposition\","
                       "\"zzz_extra\":1,"));
    expect_error("unknown-section", unknown_section,
                 "NODATA:canary-canon:unknown-field:"
                 "$.superposition.zzz_extra");

    std::string plan_type = base;
    CHECK(replace_once(&plan_type, "\"plan\":\"44\"", "\"plan\":44"));
    expect_error("plan-type", plan_type,
                 "NODATA:canary-canon:type-mismatch:$.plan:expected-string");

    std::string bool_type = base;
    CHECK(replace_once(&bool_type, "\"persistence_roundtrip_ok\":true",
                       "\"persistence_roundtrip_ok\":\"yes\""));
    expect_error("bool-type", bool_type,
                 "NODATA:canary-canon:type-mismatch:"
                 "$.adaptive_intelligence_tuner.persistence_roundtrip_ok:"
                 "expected-bool");

    std::string int_type = base;
    CHECK(replace_once(&int_type, "\"k\":2,\"matched_control_ok\":",
                       "\"k\":2.5,\"matched_control_ok\":"));
    expect_error("int-type", int_type,
                 "NODATA:canary-canon:type-mismatch:$.superposition.k:"
                 "expected-int");

    std::string number_type = base;
    CHECK(replace_once(&number_type, "\"target_eps\":0.001",
                       "\"target_eps\":\"0.001\""));
    expect_error("number-type", number_type,
                 "NODATA:canary-canon:type-mismatch:"
                 "$.mps_kv_tt_probe.target_eps:expected-number");

    /* Pinned invariants and status typing. */
    std::string plan_value = base;
    CHECK(replace_once(&plan_value, "\"plan\":\"44\"", "\"plan\":\"45\""));
    expect_error("plan-value", plan_value,
                 "NODATA:canary-canon:invariant-mismatch:$.plan");

    std::string class_value = base;
    CHECK(replace_once(&class_value,
                       "\"execution_class\":\"CLASSICAL-ANALOG:tt-svd-kv\","
                       "\"mi_coupling\"",
                       "\"execution_class\":\"QUANTUM:tt-svd-kv\","
                       "\"mi_coupling\""));
    expect_error("execution-class", class_value,
                 "NODATA:canary-canon:invariant-mismatch:$.execution_class");

    std::string quantum_value = base;
    CHECK(replace_once(&quantum_value,
                       "\"plan\":\"44\",\"quantum_claim\":"
                       "\"no_quantum_speedup_claimed\"",
                       "\"plan\":\"44\",\"quantum_claim\":"
                       "\"quantum_speedup_claimed\""));
    expect_error("quantum-claim", quantum_value,
                 "NODATA:canary-canon:invariant-mismatch:$.quantum_claim");

    std::string status_value = base;
    CHECK(replace_once(&status_value,
                       "\"status\":\"PASS:HARNESS_CANARIES;",
                       "\"status\":\"GREEN:HARNESS_CANARIES;"));
    expect_error("status-typed", status_value,
                 "NODATA:canary-canon:status-not-typed");
}

} // namespace

int main() {
    const char* env = std::getenv("CYBER_PLAN44_PRODUCTION_RECEIPT");
    const std::string prod_path =
        env != nullptr && *env != '\0'
            ? std::string(env)
            : std::string("reports/receipts/plan44_mps_kv_abi_v8_production.json");
    const ReceiptBundle prod = load_receipt_bundle(prod_path);
    CHECK(prod.ok);

    test_production_bundle();
    test_legacy_bundle();
    if (prod.ok) {
        test_schema_fail_closed(prod.raw_bundle);
    } else {
        CHECK(false);
    }

    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        std::printf("PASS plan44_canary_canonicalization\n");
        return 0;
    }
    std::printf("FAIL plan44_canary_canonicalization\n");
    return 1;
}
