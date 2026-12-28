/*
 * test_receipt_v3.cpp - Plan 11 §2 canonical `cyber.receipt.v3` conformance.
 *
 * Standalone CHECK-style test for the strict validator and canonical
 * serializer/sealer in src/metrology/receipt_v3.cpp:
 *   - a complete v3 document validates;
 *   - a v2 schema relabel is refused, never silently accepted;
 *   - missing required blocks/fields are refused;
 *   - bare GREEN labels and bare NODATA (no reason) are refused;
 *   - producer_plane == judge_plane is refused;
 *   - tampered/malformed receipt_sha256 and invalid hashes are refused;
 *   - canonical serialization is deterministic across key order/whitespace and
 *     receipt_sha256 binds the canonical body;
 *   - parse -> serialize -> validate round-trips byte-for-byte;
 *   - HMAC material outside the signature block is refused.
 */

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/receipt_v3.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>

namespace {

int g_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

std::string hex64(char c) { return std::string(64, c); }
std::string hex40(char c) { return std::string(40, c); }

std::string valid_body(const std::string& verdict = "MEASURED:mull-verified",
                       bool include_energy = true,
                       const std::string& producer_plane = "engine_b_synth",
                       const std::string& judge_plane = "fortress_mull_verifier",
                       const std::string& producer_sha256 = hex64('b'),
                       const std::string& analysis_script_digest =
                           "NODATA:no-analysis-script") {
    const std::string hns = "hns_01ARZ3NDEKTSV4RRFFQ69G5FAV";
    std::string s;
    s += "{";
    s += "\"schema\":\"cyber.receipt.v3\",";
    s += "\"receipt_id\":\"RCP-0123456789abcdef\",";
    s += "\"lamport_seq\":7,";
    s += "\"project_id\":\"cyber-harness\",";
    s += "\"git_rev\":\"" + hex40('a') + "\",";
    s += "\"hns_id\":\"" + hns + "\",";
    s += "\"phase\":\"P5\",";
    s += "\"producer_plane\":\"" + producer_plane + "\",";
    s += "\"judge_plane\":\"" + judge_plane + "\",";
    s += "\"producer_sha256\":\"" + producer_sha256 + "\",";
    s += "\"analysis_script_digest\":\"" + analysis_script_digest + "\",";
    s += "\"verdict\":\"" + verdict + "\",";
    s += "\"metrics\":[{\"metric\":\"verify.mull_kill_rate\",\"unit\":\"ratio\","
         "\"stat\":0.99,\"n\":4,\"ci_lo\":0.98,\"ci_hi\":1.0,\"mde\":0.02,"
         "\"state\":\"MEASURED\"}],";
    s += "\"control\":{\"band\":\"T2\",\"loop_id\":\"wip_pi\","
         "\"setpoint\":{\"L_target_h\":2.0,\"deadband_h\":0.1},"
         "\"error\":{\"lead_time_h\":0.35},"
         "\"actuator\":{\"name\":\"wip_cap\",\"value\":6,\"rate_limited\":true},"
         "\"saturation\":{\"clamped\":false,\"min\":1,\"max\":16},"
         "\"stability_margin\":{\"loop_gain\":0.42,\"phase_margin_deg\":61.0,"
         "\"lyapunov_kappa\":0.20,\"certified\":false},"
         "\"predicted\":1.9,\"realized\":2.05,"
         "\"attribution_sha256\":\"" + hex64('c') + "\"},";
    if (include_energy) {
        s += "\"energy\":{\"joules\":null,"
             "\"joules_source\":\"NODATA:rapl-unprivileged\","
             "\"cpu_seconds\":null,"
             "\"thermal\":{\"max_c\":null,\"throttle_pct\":null,"
             "\"state\":\"NODATA:no-hwmon\"}},";
    }
    s += "\"rights\":{\"rights_tag\":\"NODATA:not-tagged\",\"license\":\"\","
         "\"provenance\":[],\"export_eligible\":false},";
    s += "\"statistics\":{\"n\":4,\"ci_lo\":0.98,\"ci_hi\":1.0,"
         "\"ci_method\":\"clopper-pearson\",\"mde\":0.02,\"test\":\"tost\","
         "\"e_value\":12.5,\"power\":0.8},";
    s += "\"transfer\":{\"transfer_id\":\"TXN-0000000000000001\","
         "\"source_repo\":\"repo_local\",\"source_commit\":\"" + hex40('e') + "\","
         "\"source_sha256\":\"" + hex64('f') + "\","
         "\"source_license\":\"MIT\",\"rights_class\":\"RIGHTS:permissive\","
         "\"longest_copied_run\":0,\"clearance_sha256\":\"" + hex64('1') + "\","
         "\"operator_authorization\":\"owner-authorization:ok\","
         "\"reviewer_plane\":\"fortress_mull_verifier\","
         "\"tost_verdict\":\"ADOPTED\",\"verdict\":\"authorized-copy\"},";
    s += "\"signature\":{\"alg\":\"HMAC-SHA256\",\"key_id\":\"operator-default\","
         "\"sig_hmac\":\"" + hex64('2') + "\","
         "\"signed_fields\":[\"schema\",\"receipt_id\",\"lamport_seq\","
         "\"producer_plane\",\"judge_plane\",\"verdict\","
         "\"prev_receipt_sha256\"]},";
    s += "\"cutwire_proofs\":[\"CW_MULL_85PCT\"],";
    s += "\"prev_receipt_sha256\":\"" + hex64('0') + "\"";
    s += "}";
    return s;
}

std::string sealed_valid(std::string* err_out = nullptr) {
    std::string sealed;
    std::string err;
    CHECK(cyber::metrology::build_receipt_v3(valid_body(), &sealed, &err));
    if (!err.empty()) std::fprintf(stderr, "valid body build error: %s\n", err.c_str());
    if (err_out != nullptr) *err_out = err;
    return sealed;
}

bool replace_once(std::string* text, const std::string& from, const std::string& to) {
    const std::size_t pos = text->find(from);
    if (pos == std::string::npos) return false;
    text->replace(pos, from.size(), to);
    return true;
}

void test_valid_v3_passes() {
    std::string sealed;
    std::string sha;
    std::string err;
    CHECK(cyber::metrology::seal_receipt_v3(valid_body(), &sealed, &sha, &err));
    CHECK(err.empty());
    CHECK(!sealed.empty());
    CHECK(sha.size() == 64 && cyber::metrology::is_receipt_hex64(sha));
    CHECK(sealed.rfind("{\"schema\":\"cyber.receipt.v3\"", 0) == 0);
    CHECK(sealed.find("\"control\":{") != std::string::npos);
    CHECK(sealed.find("\"energy\":{") != std::string::npos);
    CHECK(sealed.find("\"rights\":{") != std::string::npos);
    CHECK(sealed.find("\"statistics\":{") != std::string::npos);
    CHECK(sealed.find("\"transfer\":{") != std::string::npos);
    CHECK(sealed.find("\"signature\":{") != std::string::npos);
    CHECK(sealed.find("\"receipt_sha256\":\"" + sha + "\"") != std::string::npos);

    CHECK(cyber::metrology::validate_receipt_v3(sealed, &err));
    CHECK(err.empty());
}

void test_deterministic_canonical_and_hash() {
    std::string sealed1;
    std::string sealed2;
    std::string sha1;
    std::string sha2;
    std::string err;
    CHECK(cyber::metrology::build_receipt_v3(valid_body(), &sealed1, &err));
    CHECK(cyber::metrology::build_receipt_v3(valid_body(), &sealed2, &err));
    CHECK(sealed1 == sealed2);
    CHECK(cyber::metrology::seal_receipt_v3(valid_body(), &sealed1, &sha1, &err));
    CHECK(cyber::metrology::seal_receipt_v3(valid_body(), &sealed2, &sha2, &err));
    CHECK(sha1 == sha2);
    CHECK(sha1.size() == 64);

    /* Reorder top-level fields and add insignificant whitespace: the canonical
     * body and digest must be byte-identical. */
    std::string scrambled = valid_body();
    const std::string schema_field = "\"schema\":\"cyber.receipt.v3\",";
    const std::size_t schema_pos = scrambled.find(schema_field);
    CHECK(schema_pos != std::string::npos);
    if (schema_pos != std::string::npos) {
        scrambled.erase(schema_pos, schema_field.size());
        const std::size_t close = scrambled.rfind('}');
        CHECK(close != std::string::npos);
        scrambled.insert(close, ",\"schema\":\"cyber.receipt.v3\"");
    }
    std::string spaced;
    for (char c : scrambled) {
        spaced.push_back(c);
        if (c == ',' || c == '{') spaced.push_back('\n');
    }
    std::string sealed3;
    std::string sha3;
    CHECK(cyber::metrology::seal_receipt_v3(spaced, &sealed3, &sha3, &err));
    CHECK(sealed3 == sealed1);
    CHECK(sha3 == sha1);

    std::string body1;
    std::string body2;
    CHECK(cyber::metrology::canonical_receipt_v3_body(sealed1, &body1, &err));
    CHECK(cyber::metrology::canonical_receipt_v3_body(spaced, &body2, &err));
    CHECK(body1 == body2);
    CHECK(cyber::core::sha256_hex(body1) == sha1);

    std::string body_sha;
    CHECK(cyber::metrology::receipt_v3_body_sha256(valid_body(), &body_sha, &err));
    CHECK(body_sha == sha1);
}

void test_v2_relabel_rejected() {
    std::string sealed = sealed_valid();
    CHECK(replace_once(&sealed, "cyber.receipt.v3", "cyber.receipt.v2"));
    std::string err;
    CHECK(!cyber::metrology::validate_receipt_v3(sealed, &err));
    CHECK(err.find("RELABEL") != std::string::npos ||
          err.find("cyber.receipt.v2") != std::string::npos);
}

void test_missing_block_rejected() {
    std::string body = valid_body("MEASURED:mull-verified", /*include_energy=*/false);
    body.pop_back();
    body += ",\"receipt_sha256\":\"" + hex64('0') + "\"}";
    std::string err;
    CHECK(!cyber::metrology::validate_receipt_v3(body, &err));
    CHECK(err.find("NODATA:missing-block:energy") != std::string::npos);

    std::string err2;
    std::string out;
    CHECK(!cyber::metrology::build_receipt_v3(
        valid_body("MEASURED:mull-verified", false), &out, &err2));
    CHECK(err2.find("NODATA:missing-block:energy") != std::string::npos);

    /* A missing signature block is equally refused (required or NODATA). */
    std::string sealed = sealed_valid();
    const std::string signature =
        "\"signature\":{\"alg\":\"HMAC-SHA256\",\"key_id\":\"operator-default\","
        "\"sig_hmac\":\"" + hex64('2') + "\",\"signed_fields\":[\"schema\","
        "\"receipt_id\",\"lamport_seq\",\"producer_plane\",\"judge_plane\","
        "\"verdict\",\"prev_receipt_sha256\"]},";
    CHECK(replace_once(&sealed, signature, ""));
    err.clear();
    CHECK(!cyber::metrology::validate_receipt_v3(sealed, &err));
    CHECK(err.find("NODATA:missing-block:signature") != std::string::npos);
}

void test_bare_green_and_bare_nodata_rejected() {
    std::string sealed = sealed_valid();
    CHECK(replace_once(&sealed, "\"verdict\":\"MEASURED:mull-verified\"",
                       "\"verdict\":\"GREEN\""));
    std::string err;
    CHECK(!cyber::metrology::validate_receipt_v3(sealed, &err));
    CHECK(err.find("BARE_GREEN") != std::string::npos);

    std::string metric_green = sealed_valid();
    CHECK(replace_once(&metric_green, "\"state\":\"MEASURED\"",
                       "\"state\":\"GREEN\""));
    err.clear();
    CHECK(!cyber::metrology::validate_receipt_v3(metric_green, &err));
    CHECK(err.find("BARE_GREEN") != std::string::npos);

    std::string bare_nodata = sealed_valid();
    CHECK(replace_once(&bare_nodata, "\"verdict\":\"MEASURED:mull-verified\"",
                       "\"verdict\":\"NODATA\""));
    err.clear();
    CHECK(!cyber::metrology::validate_receipt_v3(bare_nodata, &err));
    CHECK(err.find("NODATA_REASON_REQUIRED") != std::string::npos);

    std::string empty_reason = valid_body("NODATA:   ");
    std::string out;
    err.clear();
    CHECK(!cyber::metrology::build_receipt_v3(empty_reason, &out, &err));
    CHECK(err.find("NODATA_REASON_REQUIRED") != std::string::npos);

    /* A block may be a typed absence, but a bare NODATA block is refused. */
    std::string body = valid_body();
    const std::size_t control_start = body.find("\"control\":");
    CHECK(control_start != std::string::npos);
    std::size_t control_end = body.find(",\"energy\":", control_start);
    CHECK(control_end != std::string::npos);
    if (control_start != std::string::npos && control_end != std::string::npos) {
        body.replace(control_start, control_end - control_start,
                     "\"control\":\"NODATA\"");
    }
    err.clear();
    CHECK(!cyber::metrology::seal_receipt_v3(body, &out, &err));
    CHECK(err.find("NODATA_REASON_REQUIRED") != std::string::npos);
}

void test_producer_equals_judge_rejected() {
    std::string sealed = sealed_valid();
    CHECK(replace_once(&sealed, "\"judge_plane\":\"fortress_mull_verifier\"",
                       "\"judge_plane\":\"engine_b_synth\""));
    std::string err;
    CHECK(!cyber::metrology::validate_receipt_v3(sealed, &err));
    CHECK(err.find("PRODUCER_IS_JUDGE") != std::string::npos);
    CHECK(err.find("SELF_GRADING") != std::string::npos);
    CHECK(err.find("RED:judge-producer-collision") != std::string::npos);

    std::string out;
    err.clear();
    CHECK(!cyber::metrology::build_receipt_v3(
        valid_body("MEASURED:mull-verified", true, "same_plane", "same_plane"),
        &out, &err));
    CHECK(err.find("PRODUCER_IS_JUDGE") != std::string::npos);
    CHECK(err.find("RED:judge-producer-collision") != std::string::npos);
}

void test_tampered_and_invalid_hashes_rejected() {
    std::string sealed = sealed_valid();
    const std::string marker = "\"receipt_sha256\":\"";
    const std::size_t pos = sealed.find(marker);
    CHECK(pos != std::string::npos);
    if (pos != std::string::npos) {
        const std::size_t digit = pos + marker.size();
        sealed[digit] = (sealed[digit] == '0') ? '1' : '0';
    }
    std::string err;
    CHECK(!cyber::metrology::validate_receipt_v3(sealed, &err));
    CHECK(err.find("RECEIPT_HASH_TAMPERED") != std::string::npos);

    std::string bad_digest = sealed_valid();
    const std::size_t p2 = bad_digest.rfind("\"receipt_sha256\":\"");
    if (p2 != std::string::npos) {
        const std::size_t start = p2 + std::string("\"receipt_sha256\":\"").size();
        bad_digest.replace(start, 64, std::string(63, 'x'));
    }
    err.clear();
    CHECK(!cyber::metrology::validate_receipt_v3(bad_digest, &err));
    CHECK(err.find("INVALID_HASH") != std::string::npos ||
          err.find("receipt_sha256") != std::string::npos);

    std::string bad_producer = sealed_valid();
    CHECK(replace_once(&bad_producer, "\"" + hex64('b') + "\"", "\"short_sha\""));
    err.clear();
    CHECK(!cyber::metrology::validate_receipt_v3(bad_producer, &err));
    CHECK(err.find("PRODUCER_SHA256") != std::string::npos ||
          err.find("INVALID_HASH") != std::string::npos);

    std::string bad_git = sealed_valid();
    CHECK(replace_once(&bad_git, "\"" + hex40('a') + "\"", "\"" + hex40('z') + "\""));
    err.clear();
    CHECK(!cyber::metrology::validate_receipt_v3(bad_git, &err));
    CHECK(err.find("GIT_REV") != std::string::npos);

    std::string bad_analysis = valid_body("MEASURED:mull-verified", true,
                                          "engine_b_synth", "fortress_mull_verifier",
                                          hex64('b'), "not-a-digest");
    std::string out;
    err.clear();
    CHECK(!cyber::metrology::seal_receipt_v3(bad_analysis, &out, &err));
    CHECK(err.find("INVALID_HASH") != std::string::npos);
}

void test_nodata_blocks_accepted_and_reason_required() {
    std::string body = valid_body("NODATA:not-yet-executed");
    CHECK(replace_once(&body, "\"git_rev\":\"" + hex40('a') + "\"",
                       "\"git_rev\":\"NODATA:no-git\""));
    CHECK(replace_once(&body, "\"producer_sha256\":\"" + hex64('b') + "\"",
                       "\"producer_sha256\":\"NODATA:producer-sha-unavailable\""));
    CHECK(replace_once(&body, "\"analysis_script_digest\":\"NODATA:no-analysis-script\"",
                       "\"analysis_script_digest\":\"NODATA:no-analysis-script\""));
    std::string sealed;
    std::string err;
    CHECK(cyber::metrology::build_receipt_v3(body, &sealed, &err));
    err.clear();
    CHECK(cyber::metrology::validate_receipt_v3(sealed, &err));

    std::string missing_reason = sealed;
    CHECK(replace_once(&missing_reason, "\"NODATA:no-analysis-script\"",
                       "\"NODATA\""));
    err.clear();
    CHECK(!cyber::metrology::validate_receipt_v3(missing_reason, &err));
    CHECK(err.find("NODATA_REASON_REQUIRED") != std::string::npos);
}

void test_round_trip_and_unknown_fields() {
    const std::string sealed = sealed_valid();
    const auto parsed = cyber::json::parse(sealed);
    CHECK(parsed.ok);
    if (parsed.ok) {
        std::string serialized;
        CHECK(cyber::json::serialize(parsed.value, &serialized));
        CHECK(serialized == sealed);
        std::string err;
        CHECK(cyber::metrology::validate_receipt_v3(serialized, &err));
    }

    std::string unknown = sealed_valid();
    CHECK(unknown.rfind("{\"schema\"", 0) == 0);
    if (unknown.rfind("{\"schema\"", 0) == 0) {
        unknown.insert(1, "\"hmac_sha256_hex\":\"" + hex64('9') + "\",");
    }
    std::string err;
    CHECK(!cyber::metrology::validate_receipt_v3(unknown, &err));
    CHECK(err.find("HMAC_OUTSIDE_SIGNATURE") != std::string::npos);

    std::string out;
    err.clear();
    CHECK(!cyber::metrology::build_receipt_v3("not json", &out, &err));
    CHECK(err.find("INVALID_JSON") != std::string::npos);

    /* Plans 22/23 extensions live in metrics[] payloads; canonical ordering
     * covers them deterministically and they do not become top-level fields. */
    std::string with_payload = valid_body();
    CHECK(replace_once(&with_payload, "\"state\":\"MEASURED\"}",
                       "\"state\":\"MEASURED\",\"payload\":{\"z\":1,\"a\":\"x\"}}"));
    std::string sealed_payload;
    err.clear();
    CHECK(cyber::metrology::seal_receipt_v3(with_payload, &sealed_payload, &err));
    err.clear();
    CHECK(cyber::metrology::validate_receipt_v3(sealed_payload, &err));
    CHECK(sealed_payload.find("\"payload\":{\"a\":\"x\",\"z\":1}") != std::string::npos);
}


std::string read_text_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::filesystem::path find_repo_root() {
    std::error_code ec;
    std::filesystem::path p = std::filesystem::current_path(ec);
    for (int i = 0; i < 10 && !p.empty(); ++i) {
        if (std::filesystem::exists(p / "verification" / "receipt.v3.json", ec)) {
            return p;
        }
        const std::filesystem::path parent = p.parent_path();
        if (parent == p) break;
        p = parent;
    }
    return {};
}

std::string legacy_v2_body() {
    std::string s;
    s += "{";
    s += "\"schema\":\"cyber.receipt.v2\",";
    s += "\"receipt_id\":\"RCP-fedcba9876543210\",";
    s += "\"lamport_seq\":3,";
    s += "\"project_id\":\"cyber-harness\",";
    s += "\"git_rev\":\"" + hex40('d') + "\",";
    s += "\"hns_id\":\"hns_01ARZ3NDEKTSV4RRFFQ69G5FAV\",";
    s += "\"phase\":\"P5\",";
    s += "\"producer_plane\":\"engine_b_synth\",";
    s += "\"judge_plane\":\"fortress_mull_verifier\",";
    s += "\"producer_sha256\":\"" + hex64('b') + "\",";
    s += "\"verdict\":\"NODATA:not-yet-executed\",";
    s += "\"metrics\":[{\"metric\":\"verify.mull_kill_rate\",\"unit\":\"ratio\","
         "\"stat\":null,\"n\":2,\"ci_lo\":null,\"ci_hi\":null,\"mde\":0.02,"
         "\"state\":\"NODATA:unbuilt\",\"payload\":{\"z\":1,\"a\":\"x\"}}],";
    s += "\"cutwire_proofs\":[\"CW_MULL_85PCT\"],";
    s += "\"prev_receipt_sha256\":\"" + hex64('1') + "\",";
    s += "\"receipt_sha256\":\"" + hex64('2') + "\"";
    s += "}";
    return s;
}

void test_schema_artifact_and_required_types() {
    const std::filesystem::path root = find_repo_root();
    CHECK(!root.empty());
    if (!root.empty()) {
        const std::string schema_text =
            read_text_file(root / "verification" / "receipt.v3.json");
        CHECK(!schema_text.empty());
        std::string err;
        CHECK(cyber::metrology::validate_receipt_v3_schema_json(schema_text, &err));
        CHECK(err.empty());

        std::string missing_energy = schema_text;
        CHECK(replace_once(&missing_energy, "\"energy\",", ""));
        err.clear();
        CHECK(!cyber::metrology::validate_receipt_v3_schema_json(missing_energy, &err));
        CHECK(err.find("RED:SCHEMA_MISMATCH") != std::string::npos);

        std::string missing_prop = schema_text;
        CHECK(replace_once(&missing_prop, "\"control\": {", "\"control_x\": {"));
        err.clear();
        CHECK(!cyber::metrology::validate_receipt_v3_schema_json(missing_prop, &err));
        CHECK(err.find("RED:SCHEMA_MISMATCH") != std::string::npos);

        err.clear();
        CHECK(!cyber::metrology::validate_receipt_v3_schema_json("{not json", &err));
        CHECK(err.find("INVALID_JSON") != std::string::npos);
    }

    /* Required top-level blocks/fields: absence is typed NODATA:missing-*. */
    const auto expect_missing = [](const std::string& field, const std::string& token) {
        std::string body = valid_body();
        std::size_t start = body.find("\"" + field + "\"");
        CHECK(start != std::string::npos);
        if (start == std::string::npos) return;
        std::size_t end = start;
        int depth = 0;
        bool in_str = false;
        for (std::size_t i = body.find(':', start); i < body.size(); ++i) {
            const char c = body[i];
            if (c == '"' && (i == 0 || body[i - 1] != '\\')) in_str = !in_str;
            if (in_str) continue;
            if (c == '{' || c == '[') ++depth;
            if (c == '}' || c == ']') --depth;
            if (c == ',' && depth == 0) {
                end = i + 1;
                break;
            }
        }
        if (end == start) {
            end = body.rfind('}');
            if (start > 0 && body[start - 1] == ',') {
                start -= 1;
            }
        }
        body.erase(start, end - start);
        std::string out;
        std::string err;
        CHECK(!cyber::metrology::build_receipt_v3(body, &out, &err));
        if (err.find(token) == std::string::npos) {
            std::fprintf(stderr, "missing %s token=%s err=%s\n", field.c_str(),
                         token.c_str(), err.c_str());
        }
        CHECK(err.find(token) != std::string::npos);
    };
    expect_missing("control", "NODATA:missing-block:control");
    expect_missing("rights", "NODATA:missing-block:rights");
    expect_missing("statistics", "NODATA:missing-block:statistics");
    expect_missing("cutwire_proofs", "NODATA:missing-block:cutwire_proofs");
    expect_missing("producer_plane", "NODATA:missing-field:producer_plane");
    expect_missing("judge_plane", "NODATA:missing-field:judge_plane");
    {
        std::string body = valid_body();
        CHECK(replace_once(&body,
                           ",\"prev_receipt_sha256\":\"" + hex64('0') + "\"",
                           ""));
        std::string out;
        std::string err;
        CHECK(!cyber::metrology::build_receipt_v3(body, &out, &err));
        CHECK(err.find("NODATA:missing-field:prev_receipt_sha256") !=
              std::string::npos);
    }

    /* Strict field types inside blocks. */
    auto expect_type_error = [](const std::string& from, const std::string& to,
                                const std::string& token) {
        std::string body = valid_body();
        CHECK(replace_once(&body, from, to));
        std::string out;
        std::string err;
        CHECK(!cyber::metrology::build_receipt_v3(body, &out, &err));
        if (err.find(token) == std::string::npos) {
            std::fprintf(stderr, "type from=%s token=%s err=%s\n", from.c_str(),
                         token.c_str(), err.c_str());
        }
        CHECK(err.find(token) != std::string::npos);
    };
    expect_type_error("\"band\":\"T2\"", "\"band\":2", "INVALID_TYPE:control.band");
    expect_type_error("\"lead_time_h\":0.35", "\"lead_time_h\":\"nope\"",
                      "INVALID_TYPE:control.error.lead_time_h");
    expect_type_error("\"export_eligible\":false", "\"export_eligible\":\"no\"",
                      "INVALID_TYPE:rights.export_eligible");
    expect_type_error("\"statistics\":{\"n\":4,\"ci_lo\"",
                      "\"statistics\":{\"n\":\"4\",\"ci_lo\"",
                      "INVALID_TYPE:statistics.n");
    expect_type_error("\"alg\":\"HMAC-SHA256\"", "\"alg\":\"NONE\"",
                      "INVALID_SIGNATURE_ALG");
    expect_type_error("\"cutwire_proofs\":[\"CW_MULL_85PCT\"]",
                      "\"cutwire_proofs\":[7]", "INVALID_TYPE:cutwire_proofs[0]");

    /* v2-shaped document relabelled as v3: missing blocks must be NODATA. */
    std::string relabel = legacy_v2_body();
    CHECK(replace_once(&relabel, "cyber.receipt.v2", "cyber.receipt.v3"));
    std::string err;
    CHECK(!cyber::metrology::validate_receipt_v3(relabel, &err));
    CHECK(err.find("NODATA:missing-field:analysis_script_digest") !=
          std::string::npos);
}

void test_identity_collision_and_optional_provenance() {
    auto add_identity = [](const std::string& body, const std::string& extra) {
        std::string out = body;
        const std::string anchor = "\"producer_sha256\":\"" + hex64('b') + "\",";
        CHECK(replace_once(&out, anchor, anchor + extra));
        return out;
    };
    const std::string distinct =
        "\"judge_sha256\":\"" + hex64('d') + "\","
        "\"producer_binary_sha256\":\"" + hex64('3') + "\","
        "\"judge_binary_sha256\":\"" + hex64('4') + "\","
        "\"producer_agent_sha256\":\"" + hex64('5') + "\","
        "\"judge_agent_sha256\":\"" + hex64('6') + "\",";
    std::string ok_body = add_identity(valid_body(), distinct);
    std::string sealed;
    std::string err;
    CHECK(cyber::metrology::seal_receipt_v3(ok_body, &sealed, &err));
    err.clear();
    CHECK(cyber::metrology::validate_receipt_v3(sealed, &err));
    CHECK(sealed.find("\"judge_sha256\":\"" + hex64('d') + "\"") !=
          std::string::npos);
    const auto parsed = cyber::json::parse(sealed);
    CHECK(parsed.ok);
    if (parsed.ok) {
        std::string reserialized;
        CHECK(cyber::json::serialize(parsed.value, &reserialized));
        CHECK(reserialized == sealed);
    }

    auto expect_collision = [&](const std::string& extra) {
        std::string out;
        std::string local_err;
        CHECK(!cyber::metrology::build_receipt_v3(add_identity(valid_body(), extra),
                                                 &out, &local_err));
        CHECK(local_err.find("RED:judge-producer-collision") != std::string::npos);
    };
    expect_collision("\"judge_sha256\":\"" + hex64('b') + "\",");
    expect_collision("\"judge_sha256\":\"" + std::string(64, 'B') + "\",");
    expect_collision("\"producer_agent_sha256\":\"" + hex64('e') + "\","
                     "\"judge_agent_sha256\":\"" + hex64('e') + "\",");
    expect_collision("\"producer_binary_sha256\":\"" + hex64('e') + "\","
                     "\"judge_binary_sha256\":\"" + hex64('E') + "\",");

    /* A typed NODATA judge identity is absence, not a collision, and a
     * one-sided optional identity is preserved without inventing a pair. */
    std::string nodata_body = add_identity(
        valid_body(), "\"judge_sha256\":\"NODATA:judge-sha-unavailable\",");
    std::string nodata_sealed;
    err.clear();
    CHECK(cyber::metrology::seal_receipt_v3(nodata_body, &nodata_sealed, &err));
    err.clear();
    CHECK(cyber::metrology::validate_receipt_v3(nodata_sealed, &err));
}

void test_v2_migration_zero_field_loss_and_tamper() {
    const std::string legacy = legacy_v2_body();
    std::string err;
    CHECK(!cyber::metrology::validate_receipt_v3(legacy, &err));
    CHECK(err.find("RED:RECEIPT_V2_RELABEL_REFUSED") != std::string::npos);
    CHECK(err.find("cyber.receipt.v2") != std::string::npos);

    std::string migrated;
    err.clear();
    CHECK(cyber::metrology::migrate_receipt_v2_to_v3(legacy, &migrated, &err));
    CHECK(err.empty());
    err.clear();
    CHECK(cyber::metrology::validate_receipt_v3(migrated, &err));

    /* Every v2 field is preserved (digest is recomputed over canonical v3). */
    const auto original = cyber::json::parse(legacy);
    const auto doc = cyber::json::parse(migrated);
    CHECK(original.ok && doc.ok);
    if (original.ok && doc.ok) {
        CHECK(doc.value.find("schema") != nullptr &&
              doc.value.find("schema")->text == "cyber.receipt.v3");
        for (const auto key : {"receipt_id", "project_id", "git_rev", "hns_id",
                               "phase", "producer_plane", "judge_plane",
                               "producer_sha256", "verdict",
                               "prev_receipt_sha256"}) {
            const auto* a = original.value.find(key);
            const auto* b = doc.value.find(key);
            CHECK(a != nullptr && b != nullptr && a->text == b->text);
        }
        const auto* seq = doc.value.find("lamport_seq");
        CHECK(seq != nullptr && seq->kind == cyber::json::Value::Kind::Number &&
              seq->literal == "3");
        const auto* proofs = doc.value.find("cutwire_proofs");
        CHECK(proofs != nullptr &&
              proofs->kind == cyber::json::Value::Kind::Array &&
              proofs->items.size() == 1 &&
              proofs->items[0].text == "CW_MULL_85PCT");
        const auto* metrics = doc.value.find("metrics");
        CHECK(metrics != nullptr &&
              metrics->kind == cyber::json::Value::Kind::Array &&
              metrics->items.size() == 1);
        if (metrics != nullptr && metrics->kind == cyber::json::Value::Kind::Array &&
            metrics->items.size() == 1) {
            const auto& m = metrics->items[0];
            const auto* name = m.find("metric");
            const auto* state = m.find("state");
            const auto* payload = m.find("payload");
            CHECK(name != nullptr && name->text == "verify.mull_kill_rate");
            CHECK(state != nullptr && state->text == "NODATA:unbuilt");
            CHECK(payload != nullptr &&
                  payload->kind == cyber::json::Value::Kind::Object &&
                  payload->find("a") != nullptr && payload->find("z") != nullptr);
        }
        const auto* new_digest = doc.value.find("receipt_sha256");
        CHECK(new_digest != nullptr && new_digest->kind == cyber::json::Value::Kind::String &&
              cyber::metrology::is_receipt_hex64(new_digest->text) &&
              new_digest->text != hex64('2'));
    }

    /* Added v3 blocks are typed Plan 11 NODATA defaults, never inferred. */
    CHECK(migrated.find("\"schema\":\"cyber.receipt.v3\"") != std::string::npos);
    CHECK(migrated.find("\"analysis_script_digest\":\"NODATA:no-analysis-script\"") !=
          std::string::npos);
    CHECK(migrated.find("\"control\":\"NODATA:no-control-block\"") !=
          std::string::npos);
    CHECK(migrated.find("\"joules_source\":\"NODATA:energy-not-measured\"") !=
          std::string::npos);
    CHECK(migrated.find("\"state\":\"NODATA:thermal-not-measured\"") !=
          std::string::npos);
    CHECK(migrated.find("\"rights_tag\":\"NODATA:not-tagged\"") !=
          std::string::npos);
    CHECK(migrated.find("\"test\":\"NODATA:statistics-not-populated\"") !=
          std::string::npos);
    CHECK(migrated.find("\"transfer\":\"NODATA:no-transfer-block\"") !=
          std::string::npos);
    CHECK(migrated.find("\"signature\":\"NODATA:unsigned\"") != std::string::npos);

    /* Tampering a migrated field is detected by the canonical digest. */
    std::string tampered = migrated;
    CHECK(replace_once(&tampered, "\"project_id\":\"cyber-harness\"",
                       "\"project_id\":\"other-project\""));
    err.clear();
    CHECK(!cyber::metrology::validate_receipt_v3(tampered, &err));
    CHECK(err.find("RED:RECEIPT_HASH_TAMPERED") != std::string::npos);

    /* Migration refuses already-v3 input and collisions; malformed input is typed. */
    std::string out;
    err.clear();
    CHECK(!cyber::metrology::migrate_receipt_v2_to_v3(migrated, &out, &err));
    CHECK(err.find("RED:INVALID_SCHEMA:migration-requires-v2") != std::string::npos);
    err.clear();
    CHECK(!cyber::metrology::migrate_receipt_v2_to_v3("{bad", &out, &err));
    CHECK(err.find("INVALID_JSON") != std::string::npos);
    std::string colliding = legacy;
    CHECK(replace_once(&colliding, "\"judge_plane\":\"fortress_mull_verifier\"",
                       "\"judge_plane\":\"engine_b_synth\""));
    err.clear();
    CHECK(!cyber::metrology::migrate_receipt_v2_to_v3(colliding, &out, &err));
    CHECK(err.find("RED:judge-producer-collision") != std::string::npos);
    std::string missing_verdict = legacy;
    CHECK(replace_once(&missing_verdict,
                       "\"verdict\":\"NODATA:not-yet-executed\",", ""));
    err.clear();
    CHECK(!cyber::metrology::migrate_receipt_v2_to_v3(missing_verdict, &out, &err));
    CHECK(err.find("NODATA:missing-field:verdict") != std::string::npos);
}

}  // namespace

int main() {
    test_valid_v3_passes();
    test_deterministic_canonical_and_hash();
    test_v2_relabel_rejected();
    test_missing_block_rejected();
    test_bare_green_and_bare_nodata_rejected();
    test_producer_equals_judge_rejected();
    test_tampered_and_invalid_hashes_rejected();
    test_nodata_blocks_accepted_and_reason_required();
    test_round_trip_and_unknown_fields();
    test_schema_artifact_and_required_types();
    test_identity_collision_and_optional_provenance();
    test_v2_migration_zero_field_loss_and_tamper();

    if (g_failures != 0) {
        std::fprintf(stderr, "receipt_v3 tests: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("receipt_v3 tests: PASS\n");
    return 0;
}
