/*
 * test_license_spinout.cpp - SUP-09 release & spinout rights manifest gate
 * (Plan 30 REQ-30-51 / CW_30_11).
 *
 * Exercises cyber::license::export_private_product end to end:
 *
 *   (a) a bundle with one UnknownQuarantine file is refused and the sidecar
 *       receipt reports allowed=false with the path in `quarantined` and a
 *       RED:quarantine-export reason;
 *   (b) a synthetic sk- token (and a Bearer token) is refused with a typed
 *       secret reason that names the file and pattern class - the value is
 *       never echoed into the report or the receipt;
 *   (c) CopyleftGpl code is refused when the v2 target licence is closed;
 *   (d) a v2 PermissiveOss input without source_uri/sha256 is refused;
 *   (e) a clean operator-owned bundle succeeds, emits the required receipt
 *       fields and a stable bundle SHA across a re-export.
 *
 * Receipts are read from the sidecar `<out>.receipt.json` on refusal and from
 * the in-bundle `.cyber/SPINOUT_RECEIPT.json` on success.
 */

#include "cyber/license.hpp"

#include "scratch_root.hpp"

#include <array>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <unistd.h>

namespace fs = std::filesystem;

namespace {

int g_fail = 0;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #cond);                     \
            ++g_fail;                                                                  \
        }                                                                              \
    } while (0)

void write_file(const fs::path& p, std::string_view text) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary);
    ofs << text;
}

std::string read_file(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
}

bool contains(const std::string& haystack, std::string_view needle) {
    return haystack.find(needle) != std::string::npos;
}

/* One per-process root; each case owns a unique (work, name) subdirectory. */
const fs::path& scratch_root() {
    static const test_support::ScratchRoot root;
    return root.path();
}

struct Case {
    fs::path                      src;
    fs::path                      out;
    cyber::license::SpinoutReport report;
};

Case run_case(const fs::path& work, const std::string& name,
              const std::string& manifest_json,
              const std::vector<std::pair<std::string, std::string>>& files) {
    Case c;
    c.src = work / name / "src";
    c.out = work / name / "out";
    std::error_code ec;
    fs::remove_all(work / name, ec);
    for (const auto& [rel, content] : files) write_file(c.src / rel, content);
    if (!manifest_json.empty()) {
        write_file(c.src / ".cyber" / "rights_manifest.json", manifest_json);
    }
    cyber::license::SpinoutConfig cfg;
    cfg.enforce_private_only = true;
    c.report = cyber::license::export_private_product(c.src.string(), c.out.string(), cfg);
    return c;
}

/* The sidecar receipt written outside out_dir on every refusal. */
std::string refusal_receipt(const Case& c) {
    return read_file(fs::path(c.out.string() + ".receipt.json"));
}

std::string success_receipt(const Case& c) {
    return read_file(c.out / ".cyber" / "SPINOUT_RECEIPT.json");
}

const char* kFixedSha =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

void test_quarantine_denied() {
    const auto c = run_case(
        scratch_root(),
        "quarantine",
        R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/bad.cpp","rights":"UnknownQuarantine"}]})",
        {{"include/clean.cpp", "int clean(){return 1;}\n"},
         {"include/bad.cpp", "int bad(){return 2;}\n"}});
    CHECK(!c.report.success);
    CHECK(c.report.error_code == "SUP09_QUARANTINE_DENY");
    CHECK(!fs::exists(c.out));
    const std::string receipt = refusal_receipt(c);
    CHECK(contains(receipt, "\"allowed\":false"));
    CHECK(contains(receipt, "\"quarantined\":[\"include/bad.cpp\"]"));
    CHECK(contains(receipt, "RED:quarantine-export"));
}

void test_secret_denied() {
    const std::string sk = "sk-Ab3xK9mQ2pL7vN4rT8wY1zC6bF0hJ5dS2gE9uK3nR7t";
    const auto c = run_case(scratch_root(), "secret_sk", "",
                            {{"include/leak.cpp",
                              "const char* api_key = \"" + sk + "\";\n"}});
    CHECK(!c.report.success);
    CHECK(c.report.error_code == "SUP09_SECRET_SCAN_HIT");
    CHECK(!contains(c.report.detail, sk));
    CHECK(contains(c.report.detail, "SECRET:"));
    const std::string receipt = refusal_receipt(c);
    CHECK(contains(receipt, "\"allowed\":false"));
    CHECK(contains(receipt, "\"file\":\"include/leak.cpp\""));
    CHECK(contains(receipt, "\"class\":\"api_key\""));
    CHECK(contains(receipt, "RED:secret-scan:file=include/leak.cpp:class=api_key"));
    CHECK(!contains(receipt, sk));

    const std::string bearer = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lm";
    const auto b = run_case(scratch_root(), "secret_bearer", "",
                            {{"include/auth.cpp",
                              "Authorization: Bearer " + bearer + "\n"}});
    CHECK(!b.report.success);
    CHECK(b.report.error_code == "SUP09_SECRET_SCAN_HIT");
    const std::string breceipt = refusal_receipt(b);
    CHECK(contains(breceipt, "\"class\":\"bearer_token\""));
    CHECK(!contains(breceipt, bearer));
}

void test_secret_family_matrix() {
    /* One row per provider family in include/cyber/secret_families.hpp: the
     * export scanner and the V58 auditor share that table, so every family
     * must refuse here.  The benign look-alike keeps the prefix but a short
     * word-like tail. */
    struct FamilyCase {
        const char* name;
        const char* prefix;
        const char* benign_body;
    };
    static constexpr FamilyCase kFamilies[] = {
        {"OpenAiProj", "sk-proj-", "x"},      {"OpenAi", "sk-", "learn"},
        {"Anthropic", "sk-ant-", "x"},        {"StripeLive", "sk_live_", "env"},
        {"StripeTest", "sk_test_", "env"},    {"Aws", "AKIA", "notes"},
        {"GithubPat", "ghp_", "lookup"},      {"GithubOauth", "gho_", "lookup"},
        {"GithubFine", "github_pat_", "docs"}, {"SlackBot", "xoxb-", "docs"},
        {"SlackUser", "xoxp-", "docs"},       {"SlackApp", "xoxa-", "docs"},
        {"SlackRefresh", "xoxr-", "docs"},    {"SlackSecret", "xoxs-", "docs"},
        {"Gitlab", "glpat-", "notes"},        {"Google", "AIza", "notes"},
        {"Subq", "subq_", "docs"},
    };
    static constexpr const char* kBody =
        "Ab3xK9mQ2pL7vN4rT8wY1zC6bF0hJ5dS2gE9uK3nR7t";
    for (const FamilyCase& f : kFamilies) {
        const auto hit = run_case(
            scratch_root(), std::string("secret_family_") + f.name, "",
            {{"include/leak.cpp",
              std::string("const char* v = \"") + f.prefix + kBody + "\";\n"}});
        CHECK(!hit.report.success);
        CHECK(hit.report.error_code == "SUP09_SECRET_SCAN_HIT");
        const std::string receipt = refusal_receipt(hit);
        CHECK(contains(receipt, "\"allowed\":false"));
        CHECK(!contains(receipt, kBody));

        const auto benign = run_case(
            scratch_root(), std::string("benign_family_") + f.name, "",
            {{"include/clean.cpp",
              std::string("const char* v = \"") + f.prefix + f.benign_body + "\";\n"}});
        CHECK(benign.report.success);
        CHECK(benign.report.error_code == "OK");
    }
}

void test_secret_multiline_assignment() {
    /* A high-entropy value on the line after `token =` is refused.  Before the
     * bounded lookahead this file exported clean because the assignment scan
     * was line-local. */
    const std::string value = "Ab3xK9mQ2pL7vN4rT8wY1zC6";
    const auto open = run_case(scratch_root(), "secret_multiline", "",
                               {{"include/leak.cpp",
                                 "const char* token =\n    \"" + value + "\";\n"}});
    CHECK(!open.report.success);
    CHECK(open.report.error_code == "SUP09_SECRET_SCAN_HIT");
    CHECK(!contains(open.report.detail, value));
    const std::string open_receipt = refusal_receipt(open);
    CHECK(contains(open_receipt, "\"class\":\"credential\""));
    CHECK(contains(open_receipt,
                   "RED:secret-scan:file=include/leak.cpp:class=credential"));
    CHECK(!contains(open_receipt, value));

    /* The opening quote may sit on the assignment line itself. */
    const auto quote = run_case(
        scratch_root(), "secret_multiline_quote", "",
        {{"include/leak.cpp", "const char* api_key = \"\n    " + value + "\";\n"}});
    CHECK(!quote.report.success);
    CHECK(quote.report.error_code == "SUP09_SECRET_SCAN_HIT");

    /* Two-line gap is still inside the bound (V58 allows two newlines). */
    const auto two = run_case(scratch_root(), "secret_multiline_two", "",
                              {{"include/leak.cpp",
                                "const char* token =\n\n    \"" + value + "\";\n"}});
    CHECK(!two.report.success);
    CHECK(two.report.error_code == "SUP09_SECRET_SCAN_HIT");

    /* Negative control: the assignment line alone carries no value, so the old
     * line-local scan had nothing to flag.  A refusal here would mean the
     * positive above was not actually driven by the continuation. */
    const auto bare = run_case(scratch_root(), "secret_multiline_bare", "",
                               {{"include/leak.cpp", "const char* token =\n"}});
    CHECK(bare.report.success);
    CHECK(bare.report.error_code == "OK");

    /* Benign continuations: a long path (no digit/alpha mix), a printf format
     * string (low entropy) and a value three lines below the assignment. */
    const std::array<std::pair<const char*, std::string>, 3> benign{{
        {"secret_multiline_path",
         "const char* token =\n    \"/home/mike/Documents/Github/cyber-harness/src/"
         "license/very/long/path/to/a/file.cpp\";\n"},
        {"secret_multiline_format",
         "const char* token =\n    \"%s-%s-%s-%s-%s-%s-%s-%s-%s-%s\";\n"},
        {"secret_multiline_gap3",
         "const char* token =\n\n\n    \"" + value + "\";\n"},
    }};
    for (const auto& [name, text] : benign) {
        const auto c = run_case(scratch_root(), name, "", {{"include/clean.cpp", text}});
        CHECK(c.report.success);
        CHECK(c.report.error_code == "OK");
    }
}

void test_secret_name_boundaries() {
    /* A secret name must be a whole identifier component.  The old substring
     * match flagged `kv_per_token` (TOKEN inside it), saw `=` and consumed the
     * next line's identifier as a value.  Benign identifiers stay clean now. */
    const std::string value = "Ab3xK9mQ2pL7vN4rT8wY1zC6";
    static constexpr const char* kBenign[] = {
        "tokenizer", "token_count", "tokens_per_second",
        "kv_per_token", "per_token", "token_budget",
    };
    for (const char* name : kBenign) {
        const auto c = run_case(
            scratch_root(), std::string("boundary_benign_") + name, "",
            {{"include/clean.cpp",
              std::string("std::size_t ") + name + " = \"" + value + "\";\n"}});
        CHECK(c.report.success);
        CHECK(c.report.error_code == "OK");
    }

    /* The exact reported false positive: an incomplete `kv_per_token =`
     * followed by a high-entropy identifier on the next line. */
    const auto fp = run_case(
        scratch_root(), "boundary_false_positive", "",
        {{"include/clean.cpp",
          "std::size_t kv_per_token =\n    " + value + ";\n"}});
    CHECK(fp.report.success);
    CHECK(fp.report.error_code == "OK");

    /* Real positives still refuse: single-word names as the whole identifier,
     * and multi-word names beside qualifiers. */
    static constexpr const char* kReal[] = {
        "token", "api_key", "client_secret", "access_token",
    };
    for (const char* name : kReal) {
        const auto c = run_case(
            scratch_root(), std::string("boundary_real_") + name, "",
            {{"include/leak.cpp",
              std::string("const char* ") + name + " = \"" + value + "\";\n"}});
        CHECK(!c.report.success);
        CHECK(c.report.error_code == "SUP09_SECRET_SCAN_HIT");
    }

    /* Multiline form of a genuine compound secret is still caught. */
    const auto multi = run_case(
        scratch_root(), "boundary_multiline_client_secret", "",
        {{"include/leak.cpp",
          "const char* client_secret =\n    \"" + value + "\";\n"}});
    CHECK(!multi.report.success);
    CHECK(multi.report.error_code == "SUP09_SECRET_SCAN_HIT");
}

void test_copyleft_closed_target() {
    const auto c = run_case(
        scratch_root(), "copyleft_closed",
        std::string(R"({"schema":"sup09-rights-manifest.v2","default_rights":"OwnerAuthorized",
 "target_license":"proprietary",
 "entries":[{"path":"include/gpl","rights":"CopyleftGpl","license":"GPL-3.0",
             "source_uri":"https://example.invalid/gpl","sha256":")") + kFixedSha +
            R"(","attribution":"Example GPL component"}]})",
        {{"include/closed.cpp", "int closed(){return 4;}\n"},
         {"include/gpl/thing.cpp", "int gpl(){return 5;}\n"}});
    CHECK(!c.report.success);
    CHECK(c.report.error_code == "SUP09_COPYLEFT_BOUNDARY");
    const std::string receipt = refusal_receipt(c);
    CHECK(contains(receipt, "RED:rights-denied:copyleft-into-non-gpl-target"));
    CHECK(contains(receipt, "\"allowed\":false"));
}

void test_incomplete_attribution() {
    const auto c = run_case(
        scratch_root(), "attrib_incomplete",
        R"({"schema":"sup09-rights-manifest.v2","default_rights":"OwnerAuthorized",
 "target_license":"proprietary",
 "entries":[{"path":"include/vendor","rights":"PermissiveOss","license":"MIT",
             "attribution":"Vendor X, MIT"}]})",
        {{"include/vendor/lib.cpp", "int vendor(){return 3;}\n"}});
    CHECK(!c.report.success);
    CHECK(c.report.error_code == "SUP09_ATTRIBUTION_INCOMPLETE");
    const std::string receipt = refusal_receipt(c);
    CHECK(contains(receipt, "\"attribution_complete\":false"));
    CHECK(contains(receipt, "RED:rights-denied:attribution-incomplete"));
}

void test_clean_bundle_passes() {
    const auto c = run_case(scratch_root(), "clean_owner", "",
                            {{"include/a.cpp", "int a(){return 1;}\n"},
                             {"src/b.cpp", "int b(){return 2;}\n"}});
    CHECK(c.report.success);
    CHECK(c.report.error_code == "OK");
    CHECK(c.report.files_copied == 2);
    CHECK(!c.report.bundle_sha256.empty());
    const std::string receipt = success_receipt(c);
    CHECK(contains(receipt, "\"allowed\":true"));
    CHECK(contains(receipt, "\"verdict\":\"OK\""));
    CHECK(contains(receipt, "\"attribution_complete\":true"));
    CHECK(contains(receipt, "\"files_checked\":2"));
    CHECK(contains(receipt, "\"quarantined\":[]"));
    CHECK(contains(receipt, "\"secrets\":[]"));
    CHECK(contains(receipt, "\"bundle_sha256\":\"" + c.report.bundle_sha256 + "\""));

    /* Re-export of identical bytes yields an identical bundle digest. */
    cyber::license::SpinoutConfig cfg;
    cfg.enforce_private_only = true;
    const auto again =
        cyber::license::export_private_product(c.src.string(), c.out.string(), cfg);
    CHECK(again.success);
    CHECK(again.bundle_sha256 == c.report.bundle_sha256);
}

void test_permissive_v2_passes() {
    const auto c = run_case(
        scratch_root(), "permissive_ok",
        std::string(R"({"schema":"sup09-rights-manifest.v2","default_rights":"OwnerAuthorized",
 "target_license":"proprietary",
 "entries":[{"path":"include/vendor","rights":"PermissiveOss","license":"MIT",
             "component":"vendor-x","source_uri":"https://example.invalid/vendor-x",
             "sha256":")") + kFixedSha + R"(","attribution":"Vendor X, MIT, Copyright 2026"}]})",
        {{"include/vendor/lib.cpp", "int vendor(){return 3;}\n"}});
    CHECK(c.report.success);
    CHECK(contains(success_receipt(c), "\"attribution_complete\":true"));
    CHECK(contains(read_file(c.out / ".cyber" / "THIRD_PARTY_ATTRIBUTION.json"),
                   "\"source_uri\":\"https://example.invalid/vendor-x\""));
}

void test_third_party_v2_passes() {
    const auto c = run_case(
        scratch_root(), "thirdparty_ok",
        std::string(R"({"schema":"sup09-rights-manifest.v2","default_rights":"OwnerAuthorized",
 "target_license":"proprietary",
 "entries":[{"path":"include/tp","rights":"ThirdParty","license":"BSD-3-Clause",
             "component":"tp-x","source_uri":"https://example.invalid/tp-x",
             "sha256":")") + kFixedSha + R"(","attribution":"TP X, BSD-3-Clause"}]})",
        {{"include/tp/lib.cpp", "int tp(){return 8;}\n"}});
    CHECK(c.report.success);
    CHECK(contains(success_receipt(c), "\"ThirdParty\":1"));
    CHECK(contains(success_receipt(c), "\"attribution_complete\":true"));
}

void test_unclassified_entry_denied() {
    /* An entry with no rights field is unclassified, never permission. */
    const auto c = run_case(
        scratch_root(), "unclassified",
        R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/odd.cpp"}]})",
        {{"include/odd.cpp", "int odd(){return 9;}\n"}});
    CHECK(!c.report.success);
    CHECK(c.report.error_code == "SUP09_QUARANTINE_DENY");
    CHECK(contains(refusal_receipt(c), "\"quarantined\":[\"include/odd.cpp\"]"));
}

} // namespace

int main() {
    test_quarantine_denied();
    test_secret_denied();
    test_secret_family_matrix();
    test_secret_multiline_assignment();
    test_secret_name_boundaries();
    test_copyleft_closed_target();
    test_incomplete_attribution();
    test_clean_bundle_passes();
    test_permissive_v2_passes();
    test_third_party_v2_passes();
    test_unclassified_entry_denied();

    if (g_fail != 0) {
        std::fprintf(stderr, "test_license_spinout: %d failure(s)\n", g_fail);
        return 1;
    }
    std::printf("test_license_spinout: PASS\n");
    return 0;
}
