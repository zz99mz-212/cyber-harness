// tests/test_abi_version_negotiation.cpp
//
// Plan 10 REQ-A10-03 / CW_A10_ABI_VERSION:
//   deterministic ABI major/minor negotiation gate.
//
// Legs:
//   (a) direct API: same major/minor accepted; older/newer major refused with
//       CYBER_ABI_EMAJOR + "NODATA:abi-major-mismatch"; unsupported minor
//       refused with CYBER_ABI_EMINOR; negotiation window always reported;
//   (b) JSON descriptor API: numeric fields, aliases, version string and
//       packed hex form accepted; malformed version and missing fields fail
//       closed with typed NODATA tokens (never a silent accept).
//
// Exit code 0 = every check passed; 1 = RED/NODATA failure.
// Optional `--emit-receipt <path>` writes the measured results as JSON.

#include "cyber/harness_abi.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

struct CheckResult {
    std::string name;
    bool        ok = false;
};

int g_failures = 0;
std::vector<CheckResult> g_results;

void check(bool ok, const std::string& name) {
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name.c_str());
    g_results.push_back({name, ok});
    if (!ok) ++g_failures;
}

int32_t negotiate_json(const std::string& json, CyberAbiNegotiation* neg, char* status,
                       uint32_t status_cap) {
    return cyber_negotiate_abi_json(json.data(), static_cast<uint32_t>(json.size()), neg,
                                    status, status_cap);
}

void write_receipt(const std::string& path) {
    int passed = 0;
    for (const auto& r : g_results) {
        if (r.ok) ++passed;
    }
    const int failed = static_cast<int>(g_results.size()) - passed;
    const int32_t major = static_cast<int32_t>(CYBER_HARNESS_ABI_MAJOR);
    const int32_t minor = static_cast<int32_t>(CYBER_HARNESS_ABI_MINOR);
    CyberAbiNegotiation neg{};
    const int32_t same_rc = cyber_negotiate_abi(major, minor, &neg);
    CyberAbiNegotiation bad_neg{};
    const int32_t major_rc =
        cyber_negotiate_abi(major + 1, minor, &bad_neg);
    const char* major_token = cyber_abi_status_token(major_rc);
    char json_status[96]{};
    CyberAbiNegotiation json_neg{};
    const int32_t json_rc = negotiate_json(
        "{\"major\":" + std::to_string(major) + ",\"minor\":" +
            std::to_string(minor) + "}",
        &json_neg, json_status, static_cast<uint32_t>(sizeof json_status));
    char malformed_status[96]{};
    const int32_t malformed_rc =
        negotiate_json("{\"version\":\"x.y\"}", &json_neg, malformed_status,
                       static_cast<uint32_t>(sizeof malformed_status));
    char missing_status[96]{};
    const int32_t missing_rc =
        negotiate_json("{\"major\":" + std::to_string(major) + "}", &json_neg,
                       missing_status, static_cast<uint32_t>(sizeof missing_status));
    char version_hex[16]{};
    std::snprintf(version_hex, sizeof version_hex, "0x%08x", CYBER_HARNESS_ABI_VERSION);

    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return;
    out << "{\n"
        << "  \"schema\": \"cyber.abi_negotiation.receipt.v1\",\n"
        << "  \"producer_plane\": \"tests.test_abi_version_negotiation\",\n"
        << "  \"judge_plane\": \"cyber.control.operator\",\n"
        << "  \"server_abi_version\": \"" << version_hex << "\",\n"
        << "  \"server_major\": " << CYBER_HARNESS_ABI_MAJOR << ",\n"
        << "  \"server_minor\": " << CYBER_HARNESS_ABI_MINOR << ",\n"
        << "  \"min_supported_minor\": " << CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR << ",\n"
        << "  \"max_supported_minor\": " << CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR << ",\n"
        << "  \"checks_total\": " << g_results.size() << ",\n"
        << "  \"checks_passed\": " << passed << ",\n"
        << "  \"checks_failed\": " << failed << ",\n"
        << "  \"same_major_minor_rc\": " << same_rc << ",\n"
        << "  \"same_major_minor_token\": \"" << cyber_abi_status_token(same_rc) << "\",\n"
        << "  \"major_mismatch_rc\": " << major_rc << ",\n"
        << "  \"major_mismatch_token\": \"" << (major_token ? major_token : "") << "\",\n"
        << "  \"refused_negotiation_reported_window\": "
        << ((bad_neg.server_major == CYBER_HARNESS_ABI_MAJOR &&
             bad_neg.max_supported_minor == CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR)
                ? "true"
                : "false")
        << ",\n"
        << "  \"json_descriptor_rc\": " << json_rc << ",\n"
        << "  \"json_descriptor_token\": \"" << json_status << "\",\n"
        << "  \"json_descriptor_window_reported\": "
        << ((json_neg.server_major == CYBER_HARNESS_ABI_MAJOR &&
             json_neg.server_minor == CYBER_HARNESS_ABI_MINOR)
                ? "true"
                : "false")
        << ",\n"
        << "  \"malformed_version_rc\": " << malformed_rc << ",\n"
        << "  \"malformed_version_token\": \"" << malformed_status << "\",\n"
        << "  \"missing_field_rc\": " << missing_rc << ",\n"
        << "  \"missing_field_token\": \"" << missing_status << "\",\n"
        << "  \"verdict\": \""
        << (failed == 0 ? "MEASURED:all-checks-pass" : "RED:abi-negotiation-checks-failed")
        << "\"\n"
        << "}\n";
}

} // namespace

int main(int argc, char** argv) {
    std::string receipt_path;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--emit-receipt") receipt_path = argv[++i];
    }

    const int32_t major = static_cast<int32_t>(CYBER_HARNESS_ABI_MAJOR);
    const int32_t minor = static_cast<int32_t>(CYBER_HARNESS_ABI_MINOR);

    check(cyber_abi_version() == CYBER_HARNESS_ABI_VERSION,
          "abi_version_returns_packed_0x00020000");
    check((CYBER_HARNESS_ABI_VERSION >> 16) == CYBER_HARNESS_ABI_MAJOR &&
              (CYBER_HARNESS_ABI_VERSION & 0xFFFFu) == CYBER_HARNESS_ABI_MINOR,
          "packed_version_major_minor_split");

    // --- direct API -------------------------------------------------------
    CyberAbiNegotiation neg{};
    const int32_t same = cyber_negotiate_abi(major, minor, &neg);
    check(same == CYBER_ABI_OK, "same_major_minor_accepted");
    check(std::strcmp(cyber_abi_status_token(same), "OK") == 0,
          "same_major_minor_token_is_OK");
    check(neg.server_major == CYBER_HARNESS_ABI_MAJOR &&
              neg.server_minor == CYBER_HARNESS_ABI_MINOR &&
              neg.min_supported_minor == CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR &&
              neg.max_supported_minor == CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR,
          "accepted_negotiation_reports_server_window");

    CyberAbiNegotiation refused{};
    const int32_t older = cyber_negotiate_abi(major - 1, minor, &refused);
    check(older == CYBER_ABI_EMAJOR, "older_major_refused");
    check(std::strcmp(cyber_abi_status_token(older), "NODATA:abi-major-mismatch") == 0,
          "older_major_typed_nodata_mismatch");
    check(refused.server_major == CYBER_HARNESS_ABI_MAJOR &&
              refused.max_supported_minor == CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR,
          "older_major_refusal_reports_window");

    refused = {};
    const int32_t newer = cyber_negotiate_abi(major + 1, minor, &refused);
    check(newer == CYBER_ABI_EMAJOR, "newer_major_refused");
    check(std::strcmp(cyber_abi_status_token(newer), "NODATA:abi-major-mismatch") == 0,
          "newer_major_typed_nodata_mismatch");
    check(refused.server_major == CYBER_HARNESS_ABI_MAJOR, "newer_major_refusal_reports_window");

    const int32_t newer_minor = cyber_negotiate_abi(
        major, static_cast<int32_t>(CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR + 1u), &neg);
    check(newer_minor == CYBER_ABI_EMINOR, "newer_minor_refused");
    check(std::strcmp(cyber_abi_status_token(newer_minor),
                      "NODATA:abi-minor-unsupported") == 0,
          "newer_minor_typed_nodata_unsupported");
    if (CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR > 0u) {
        const int32_t older_minor = cyber_negotiate_abi(
            major, static_cast<int32_t>(CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR - 1u), &neg);
        check(older_minor == CYBER_ABI_EMINOR, "older_minor_below_window_refused");
    } else {
        check(cyber_negotiate_abi(major, minor - 1, &neg) == CYBER_ABI_EINVAL,
              "negative_minor_invalid");
    }
    check(cyber_negotiate_abi(-1, minor, &neg) == CYBER_ABI_EINVAL,
          "negative_major_invalid");
    check(std::strcmp(cyber_abi_status_token(CYBER_ABI_EINVAL),
                      "RED:abi-version-invalid") == 0,
          "invalid_status_token_is_RED");

    // --- JSON descriptor API ---------------------------------------------
    char status[96]{};
    CyberAbiNegotiation jneg{};
    const std::string major_s = std::to_string(major);
    const std::string minor_s = std::to_string(minor);

    check(negotiate_json("{\"major\":" + major_s + ",\"minor\":" + minor_s + "}",
                         &jneg, status, static_cast<uint32_t>(sizeof status)) == CYBER_ABI_OK &&
              std::strcmp(status, "OK") == 0,
          "json_numeric_same_major_minor_accepted");
    check(jneg.server_major == CYBER_HARNESS_ABI_MAJOR &&
              jneg.server_minor == CYBER_HARNESS_ABI_MINOR,
          "json_accepted_reports_window");

    check(negotiate_json("{\"abi_major\":" + major_s + ",\"abi_minor\":" + minor_s + "}",
                         &jneg, status, static_cast<uint32_t>(sizeof status)) == CYBER_ABI_OK,
          "json_alias_fields_accepted");
    check(negotiate_json("{\"version\":\"" + major_s + "." + minor_s + "\"}",
                         &jneg, status, static_cast<uint32_t>(sizeof status)) == CYBER_ABI_OK,
          "json_version_string_accepted");
    check(negotiate_json("{\"version\":\"0x00020000\"}", &jneg, status,
                         static_cast<uint32_t>(sizeof status)) == CYBER_ABI_OK,
          "json_packed_hex_version_accepted");

    status[0] = '\0';
    const int32_t j_old = negotiate_json("{\"major\":" + std::to_string(major - 1) +
                                            ",\"minor\":" + minor_s + "}",
                                         &jneg, status,
                                         static_cast<uint32_t>(sizeof status));
    check(j_old == CYBER_ABI_EMAJOR &&
              std::strcmp(status, "NODATA:abi-major-mismatch") == 0,
          "json_older_major_typed_nodata_mismatch");

    status[0] = '\0';
    const int32_t j_new = negotiate_json("{\"major\":" + std::to_string(major + 1) +
                                            ",\"minor\":" + minor_s + "}",
                                         &jneg, status,
                                         static_cast<uint32_t>(sizeof status));
    check(j_new == CYBER_ABI_EMAJOR &&
              std::strcmp(status, "NODATA:abi-major-mismatch") == 0,
          "json_newer_major_typed_nodata_mismatch");

    status[0] = '\0';
    const int32_t j_new_minor = negotiate_json(
        "{\"major\":" + major_s + ",\"minor\":" +
            std::to_string(CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR + 1u) + "}",
        &jneg, status, static_cast<uint32_t>(sizeof status));
    check(j_new_minor == CYBER_ABI_EMINOR &&
              std::strcmp(status, "NODATA:abi-minor-unsupported") == 0,
          "json_newer_minor_typed_nodata_unsupported");

    // Malformed version / descriptor: typed NODATA, never accepted.
    status[0] = '\0';
    check(negotiate_json("{\"version\":\"x.y\"}", &jneg, status,
                         static_cast<uint32_t>(sizeof status)) == CYBER_ABI_EMALFORMED &&
              std::strcmp(status, "NODATA:abi-version-malformed") == 0,
          "json_malformed_version_typed_nodata");
    status[0] = '\0';
    check(negotiate_json("not-json", &jneg, status,
                         static_cast<uint32_t>(sizeof status)) == CYBER_ABI_EMALFORMED &&
              std::strcmp(status, "NODATA:abi-version-malformed") == 0,
          "json_malformed_document_typed_nodata");
    status[0] = '\0';
    check(negotiate_json("[]", &jneg, status,
                         static_cast<uint32_t>(sizeof status)) == CYBER_ABI_EMALFORMED &&
              std::strcmp(status, "NODATA:abi-version-malformed") == 0,
          "json_non_object_typed_nodata");
    status[0] = '\0';
    check(negotiate_json("{\"major\":2,\"minor\":-1}", &jneg, status,
                         static_cast<uint32_t>(sizeof status)) == CYBER_ABI_EMALFORMED &&
              std::strcmp(status, "NODATA:abi-version-malformed") == 0,
          "json_negative_minor_typed_nodata_malformed");

    // Missing field: typed NODATA and window still reported.
    jneg = {};
    status[0] = '\0';
    check(negotiate_json("{\"major\":" + major_s + "}", &jneg, status,
                         static_cast<uint32_t>(sizeof status)) == CYBER_ABI_EINVAL &&
              std::strcmp(status, "NODATA:abi-version-field-missing") == 0,
          "json_missing_minor_typed_nodata");
    check(jneg.server_major == CYBER_HARNESS_ABI_MAJOR &&
              jneg.max_supported_minor == CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR,
          "missing_field_reports_window");
    status[0] = '\0';
    check(negotiate_json("{\"minor\":" + minor_s + "}", &jneg, status,
                         static_cast<uint32_t>(sizeof status)) == CYBER_ABI_EINVAL &&
              std::strcmp(status, "NODATA:abi-version-field-missing") == 0,
          "json_missing_major_typed_nodata");
    status[0] = '\0';
    check(negotiate_json("{}", &jneg, status,
                         static_cast<uint32_t>(sizeof status)) == CYBER_ABI_EINVAL &&
              std::strcmp(status, "NODATA:abi-version-field-missing") == 0,
          "json_empty_object_typed_nodata_missing");
    status[0] = '\0';
    check(cyber_negotiate_abi_json(nullptr, 0, &jneg, status,
                                   static_cast<uint32_t>(sizeof status)) ==
                  CYBER_ABI_EINVAL &&
              std::strcmp(status, "RED:abi-version-invalid-args") == 0,
          "null_descriptor_invalid_args");

    if (!receipt_path.empty()) write_receipt(receipt_path);

    std::printf("\n%s (%d failure(s))\n", g_failures == 0 ? "ALL PASS" : "FAILURES",
                g_failures);
    return g_failures == 0 ? 0 : 1;
}
