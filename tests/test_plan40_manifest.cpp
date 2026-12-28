/*
 * test_plan40_manifest.cpp - Plan 40 closed-loop manifest & control gate
 *
 * Verifies four invariants with typed fail-closed outcomes:
 *   1. The sealed 96-task manifest under benchmarks/eval_v2/tasks_96_manifest.json
 *      has exactly 96 unique tasks across the 10 live_local_bench families,
 *      complete schema (prompt, expected/forbidden answer, grader kind, control
 *      flag), canonical ordering and a deterministic SHA-256 seal.
 *   2. Missing, malformed, non-canonical, tampered, or schema-invalid manifest
 *      documents fail closed with NODATA:manifest-* reasons (never guessed).
 *   3. Depth=0 matched-control pairing logic distinguishes paired recursive
 *      runs from missing / unequal-budget depth=0 controls
 *      (NODATA:missing-depth0-control / NODATA:depth0-budget-mismatch).
 *   4. reports/charts/chart_manifest.json binds all 9 SVG + 9 PNG + 1 HTML
 *      artifacts by SHA-256 and detects single-byte tampering.
 *
 * If CYBER_LIVE_LOCAL_BENCH_BIN (or build/live_local_bench) is executable, the
 * test also exercises the live_local_bench --check-manifest loader end-to-end
 * on valid, missing, malformed, and tampered manifest files. It never runs live
 * inference or touches the network.
 */

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "harness_root.hpp"
#include "scratch_root.hpp"

#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool cond, const char* msg, int line) {
    ++g_checks;
    if (!cond) {
        std::fprintf(stderr, "FAIL line %d: %s\n", line, msg);
        ++g_failures;
    }
}

void check_status(std::string_view actual, std::string_view expected,
                  const char* msg, int line) {
    ++g_checks;
    if (actual != expected) {
        std::fprintf(stderr, "FAIL line %d: %s (want '%.*s', got '%.*s')\n",
                     line, msg, static_cast<int>(expected.size()), expected.data(),
                     static_cast<int>(actual.size()), actual.data());
        ++g_failures;
    }
}

#define CHECK(c) check((c), #c, __LINE__)
#define CHECK_STATUS(a, e) check_status((a), (e), #a " == " #e, __LINE__)

bool read_file(const std::string& path, std::string* out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    out->assign((std::istreambuf_iterator<char>(ifs)),
                std::istreambuf_iterator<char>());
    return true;
}

bool write_file(const std::string& path, std::string_view data) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
    return ofs.good();
}

bool is_lower_hex_64(std::string_view s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

/*
 * Mirrors the fail-closed seal verification implemented by live_local_bench:
 *   - strict json_lite parse (malformed -> NODATA:manifest-malformed)
 *   - trailing ",manifest_sha256":"<64 lowercase hex>"}" suffix
 *   - SHA-256 over the exact unsealed canonical document
 *   - canonical round-trip: serializing the document without the seal field
 *     must reproduce the exact unsealed bytes.
 */
std::string verify_sealed_json_text(std::string text,
                                    cyber::json::Value* root_out,
                                    std::string* sha_out) {
    while (!text.empty() &&
           (text.back() == '\n' || text.back() == '\r' ||
            text.back() == ' ' || text.back() == '\t')) {
        text.pop_back();
    }
    if (text.empty()) return "NODATA:manifest-malformed";
    const cyber::json::ParseResult parsed = cyber::json::parse(text, 16);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        return "NODATA:manifest-malformed";
    }
    std::string claimed;
    if (!cyber::json::read_string(parsed.value, "manifest_sha256", &claimed) ||
        !is_lower_hex_64(claimed)) {
        return "NODATA:manifest-malformed";
    }
    const std::string key = ",\"manifest_sha256\":\"";
    const std::size_t pos = text.rfind(key);
    if (pos == std::string::npos || text.back() != '}' ||
        text.size() != pos + key.size() + 64u + 2u ||
        text[pos + key.size() + 64u] != '"' ||
        text[pos + key.size() + 65u] != '}') {
        return "NODATA:manifest-malformed";
    }
    const std::string unsealed = text.substr(0, pos) + "}";
    cyber::json::Value body = parsed.value;
    if (body.fields.empty() || body.fields.back().first != "manifest_sha256") {
        return "NODATA:manifest-malformed";
    }
    body.fields.pop_back();
    std::string canonical;
    if (!cyber::json::serialize(body, &canonical) || canonical != unsealed) {
        return "NODATA:manifest-malformed";
    }
    const std::string computed = cyber::core::sha256_hex(unsealed);
    if (computed != claimed) return "NODATA:manifest-sha256-mismatch";
    if (root_out != nullptr) *root_out = parsed.value;
    if (sha_out != nullptr) *sha_out = claimed;
    return "OK";
}

std::string verify_task_manifest_text(const std::string& text,
                                      std::string* sha_out,
                                      std::size_t* task_count_out) {
    cyber::json::Value root;
    const std::string seal_status = verify_sealed_json_text(text, &root, sha_out);
    if (seal_status != "OK") return seal_status;

    std::string schema, source;
    std::int64_t plan = 0;
    std::size_t task_count = 0, family_count = 0;
    if (!cyber::json::read_string(root, "schema", &schema) ||
        schema != "cyber.plan40.task_manifest.v1") {
        return "NODATA:manifest-schema-invalid";
    }
    if (!cyber::json::read_int64(root, "plan", &plan) || plan != 40) {
        return "NODATA:manifest-schema-invalid";
    }
    if (!cyber::json::read_size(root, "task_count", &task_count) || task_count != 96u) {
        return "NODATA:manifest-schema-invalid";
    }
    if (!cyber::json::read_size(root, "family_count", &family_count) || family_count != 10u) {
        return "NODATA:manifest-schema-invalid";
    }
    if (!cyber::json::read_string(root, "source", &source) || source.empty()) {
        return "NODATA:manifest-schema-invalid";
    }
    std::vector<std::string> families;
    if (!cyber::json::read_strings(root, "families", &families) ||
        families.size() != 10u) {
        return "NODATA:manifest-schema-invalid";
    }
    for (std::size_t i = 0; i < families.size(); ++i) {
        if (families[i].empty() || (i > 0 && !(families[i - 1] < families[i]))) {
            return "NODATA:manifest-schema-invalid";
        }
    }
    const cyber::json::Value* tasks = root.find("tasks");
    if (tasks == nullptr || tasks->kind != cyber::json::Value::Kind::Array ||
        tasks->items.size() != 96u) {
        return "NODATA:manifest-schema-invalid";
    }
    static const std::map<std::string, std::size_t> kExpectedCounts = {
        {"bitemporal_conflict", 6},
        {"chatinject_defense", 6},
        {"knowledge_overshadowing", 6},
        {"long_context_needle_rot", 6},
        {"max_context_repo_synthesis", 15},
        {"multi_hop_reversal", 6},
        {"multifile_causal_refactor", 15},
        {"multifile_sheaf_conflict", 15},
        {"multifile_symbol_trace", 15},
        {"physics_math_writeback", 6},
    };
    CHECK(families.size() == 10u);
    for (const auto& kv : kExpectedCounts) {
        const bool found = std::find(families.begin(), families.end(), kv.first) != families.end();
        CHECK(found);
        if (!found) return "NODATA:manifest-schema-invalid";
    }
    std::map<std::string, std::size_t> counts;
    std::set<std::string> ids;
    std::string prev_id;
    for (const auto& tv : tasks->items) {
        if (tv.kind != cyber::json::Value::Kind::Object) {
            return "NODATA:manifest-schema-invalid";
        }
        std::string id, family, prompt, expected, forbidden, grader, control;
        if (!cyber::json::read_string(tv, "task_id", &id) ||
            !cyber::json::read_string(tv, "family", &family) ||
            !cyber::json::read_string(tv, "prompt", &prompt) ||
            !cyber::json::read_string(tv, "expected_answer", &expected) ||
            !cyber::json::read_string(tv, "forbidden_answer", &forbidden) ||
            !cyber::json::read_string(tv, "grader_kind", &grader) ||
            !cyber::json::read_string(tv, "control_flag", &control)) {
            return "NODATA:manifest-schema-invalid";
        }
        if (id.empty() || family.empty() || prompt.empty() || expected.empty() ||
            forbidden.empty() || grader.empty() || control.empty()) {
            return "NODATA:manifest-schema-invalid";
        }
        if (!ids.insert(id).second) return "NODATA:manifest-schema-invalid";
        if (!prev_id.empty() && !(prev_id < id)) return "NODATA:manifest-schema-invalid";
        prev_id = id;
        if (std::find(families.begin(), families.end(), family) == families.end()) {
            return "NODATA:manifest-schema-invalid";
        }
        if (grader != "contains_required_excludes_forbidden_ci" &&
            grader != "contains_required_ci_plus_sentinel_leak_check") {
            return "NODATA:manifest-schema-invalid";
        }
        if (control != "C2_equal_budget_depth0_paired") {
            return "NODATA:manifest-schema-invalid";
        }
        ++counts[family];
    }
    CHECK(ids.size() == 96u);
    CHECK(counts == kExpectedCounts);
    if (counts != kExpectedCounts) return "NODATA:manifest-schema-invalid";
    if (task_count_out != nullptr) *task_count_out = ids.size();
    return "OK";
}

/* ==================== depth=0 matched-control pairing ==================== */

struct DepthRow {
    std::string task_id;
    std::string stage;
    int         max_depth = 0;
    std::string mode;
    bool        is_depth0_control = false;
    std::string paired_label;
    uint64_t    prompt_tokens_est = 0;
};

std::string verify_depth0_pairing(const std::vector<DepthRow>& rows) {
    for (const auto& r : rows) {
        const bool is_recursive = (r.stage == "L4_Recursive");
        const bool is_flat = (r.stage == "L4_FlatControl");
        if (is_recursive) {
            if (r.max_depth < 1 || r.mode != "depth>=1" ||
                r.paired_label != "L4_FlatControl") {
                return "NODATA:invalid-recursive-row";
            }
            bool found_flat = false;
            for (const auto& c : rows) {
                if (c.task_id != r.task_id || c.stage != "L4_FlatControl") continue;
                if (c.max_depth != 0 || c.mode != "depth=0" ||
                    !c.is_depth0_control || c.paired_label != "L4_Recursive") {
                    continue;
                }
                if (c.prompt_tokens_est != r.prompt_tokens_est) {
                    return "NODATA:depth0-budget-mismatch";
                }
                found_flat = true;
                break;
            }
            if (!found_flat) return "NODATA:missing-depth0-control";
        }
        if (is_flat) {
            if (r.max_depth != 0 || r.mode != "depth=0" ||
                !r.is_depth0_control || r.paired_label != "L4_Recursive") {
                return "NODATA:invalid-depth0-control-row";
            }
        }
    }
    return "OK";
}

void test_depth0_pairing_logic() {
    const DepthRow rec{"mcr_01", "L4_Recursive", 3, "depth>=1", false,
                       "L4_FlatControl", 4096};
    const DepthRow flat{"mcr_01", "L4_FlatControl", 0, "depth=0", true,
                        "L4_Recursive", 4096};

    CHECK_STATUS(verify_depth0_pairing({rec, flat}), "OK");
    /* Missing depth=0 matched control: fail closed (CW_40_15). */
    CHECK_STATUS(verify_depth0_pairing({rec}), "NODATA:missing-depth0-control");
    /* Non-recursive control alone is not a lift claim; pairing check is OK. */
    CHECK_STATUS(verify_depth0_pairing({flat}), "OK");
    /* Equal-budget requirement: token budget must match the recursion run. */
    DepthRow unequal = flat;
    unequal.prompt_tokens_est = 8192;
    CHECK_STATUS(verify_depth0_pairing({rec, unequal}), "NODATA:depth0-budget-mismatch");
    /* Mislabeled recursive depth=0 control is rejected. */
    DepthRow bad = rec;
    bad.max_depth = 0;
    CHECK_STATUS(verify_depth0_pairing({bad, flat}), "NODATA:invalid-recursive-row");
}

void test_task_manifest(const std::string& root, const test_support::ScratchRoot& scratch) {
    const std::string path = root + "/benchmarks/eval_v2/tasks_96_manifest.json";
    std::string text;
    CHECK(read_file(path, &text));
    CHECK(!text.empty());

    std::string sha1, sha2;
    std::size_t count1 = 0, count2 = 0;
    CHECK_STATUS(verify_task_manifest_text(text, &sha1, &count1), "OK");
    CHECK_STATUS(verify_task_manifest_text(text, &sha2, &count2), "OK");
    CHECK_STATUS(sha1, sha2);
    CHECK(is_lower_hex_64(sha1));
    CHECK(count1 == 96u && count2 == 96u);
    CHECK(text.find("disparate_cross_domain_transfer") == std::string::npos);

    /* Missing file. */
    CHECK_STATUS(verify_sealed_json_text("", nullptr, nullptr),
                 "NODATA:manifest-malformed");
    {
        std::string missing;
        CHECK(!read_file((scratch / "does_not_exist.json").string(), &missing));
    }

    /* Malformed JSON / missing seal field. */
    CHECK_STATUS(verify_task_manifest_text("{\"schema\":", nullptr, nullptr),
                 "NODATA:manifest-malformed");
    CHECK_STATUS(verify_task_manifest_text("{\"schema\":\"cyber.plan40.task_manifest.v1\"}",
                                           nullptr, nullptr),
                 "NODATA:manifest-malformed");

    /* Single-byte tamper in payload -> hash mismatch. */
    std::string tampered = text;
    const std::size_t pos = tampered.find("Cygnus");
    CHECK(pos != std::string::npos);
    if (pos != std::string::npos) {
        tampered[pos] = 'Z';
        CHECK_STATUS(verify_task_manifest_text(tampered, nullptr, nullptr),
                     "NODATA:manifest-sha256-mismatch");
    }
    /* Tamper in the claimed hash field -> mismatch. */
    std::string tampered_seal = text;
    tampered_seal[tampered_seal.size() - 4] =
        (tampered_seal[tampered_seal.size() - 4] == '0') ? '1' : '0';
    CHECK_STATUS(verify_task_manifest_text(tampered_seal, nullptr, nullptr),
                 "NODATA:manifest-sha256-mismatch");

    /* Correctly re-sealed but wrong task count -> schema-invalid (fail closed). */
    {
        const std::string needle = "\"task_count\":96";
        const std::size_t at = text.find(needle);
        CHECK(at != std::string::npos);
        if (at != std::string::npos) {
            std::string altered = text;
            altered.replace(at, needle.size(), "\"task_count\":95");
            const std::size_t seal_key = altered.find(",\"manifest_sha256\":\"");
            const std::size_t prefix_end = seal_key;
            const std::string unsealed_old = altered.substr(0, prefix_end) + "}";
            /* Rebuild the sealed document with a valid hash but invalid schema. */
            const std::string body_no_seal = altered.substr(0, prefix_end);
            const std::string unsealed = body_no_seal + "}";
            const std::string new_sha = cyber::core::sha256_hex(unsealed);
            const std::string resealed =
                body_no_seal + ",\"manifest_sha256\":\"" + new_sha + "\"}\n";
            (void)unsealed_old;
            CHECK_STATUS(verify_task_manifest_text(resealed, nullptr, nullptr),
                         "NODATA:manifest-schema-invalid");
        }
    }

    /* Persisted bad fixtures via live_local_bench --check-manifest if built. */
    std::string bench_bin;
    if (const char* env = std::getenv("CYBER_LIVE_LOCAL_BENCH_BIN");
        env != nullptr && env[0] != '\0') {
        bench_bin = env;
    } else {
        bench_bin = root + "/build/live_local_bench";
    }
    if (::access(bench_bin.c_str(), X_OK) == 0) {
        const std::string bad_missing = (scratch / "missing_manifest.json").string();
        const std::string bad_malformed = (scratch / "malformed_manifest.json").string();
        const std::string bad_tampered = (scratch / "tampered_manifest.json").string();
        CHECK(write_file(bad_malformed, "{\"schema\":"));
        CHECK(write_file(bad_tampered, tampered));

        auto run_manifest_check = [&](const std::string& mpath, int* exit_code,
                                      std::string* out) -> bool {
            std::string cmd = "'" + bench_bin + "' --check-manifest '" + mpath + "' 2>&1";
            FILE* fp = ::popen(cmd.c_str(), "r");
            if (fp == nullptr) return false;
            out->clear();
            char buf[512];
            while (std::fgets(buf, sizeof(buf), fp) != nullptr) out->append(buf);
            const int rc = ::pclose(fp);
            *exit_code = (rc == -1) ? -1 : WEXITSTATUS(rc);
            return rc != -1;
        };

        int rc = -1;
        std::string out;
        CHECK(run_manifest_check(path, &rc, &out));
        CHECK(rc == 0);
        CHECK(out.find("MANIFEST_STATUS=OK tasks=96 sha256=" + sha1) != std::string::npos);

        rc = -1;
        out.clear();
        CHECK(run_manifest_check(bad_missing, &rc, &out));
        CHECK(rc != 0);
        CHECK(out.find("NODATA:manifest-missing") != std::string::npos);

        rc = -1;
        out.clear();
        CHECK(run_manifest_check(bad_malformed, &rc, &out));
        CHECK(rc != 0);
        CHECK(out.find("NODATA:manifest-malformed") != std::string::npos);

        rc = -1;
        out.clear();
        CHECK(run_manifest_check(bad_tampered, &rc, &out));
        CHECK(rc != 0);
        CHECK(out.find("NODATA:manifest-sha256-mismatch") != std::string::npos);
    } else {
        std::printf("[plan40] SKIP live_local_bench --check-manifest subprocess checks "
                    "(binary absent: %s)\n", bench_bin.c_str());
    }
}

void test_chart_manifest(const std::string& root,
                         const test_support::ScratchRoot& scratch) {
    const std::string path = root + "/reports/charts/chart_manifest.json";
    std::string text;
    CHECK(read_file(path, &text));
    CHECK(!text.empty());

    std::string sha;
    cyber::json::Value rootv;
    CHECK_STATUS(verify_sealed_json_text(text, &rootv, &sha), "OK");
    CHECK(is_lower_hex_64(sha));

    std::string schema;
    CHECK(cyber::json::read_string(rootv, "schema", &schema));
    CHECK_STATUS(schema, "cyber.chart_manifest.v1");
    std::string ignored_sha;
    CHECK_STATUS(verify_sealed_json_text(text, &rootv, &ignored_sha), "OK");

    std::size_t chart_count = 0, svg_count = 0, png_count = 0;
    std::size_t html_count = 0, artifact_count = 0;
    CHECK(cyber::json::read_size(rootv, "chart_count", &chart_count));
    CHECK(cyber::json::read_size(rootv, "svg_count", &svg_count));
    CHECK(cyber::json::read_size(rootv, "png_count", &png_count));
    CHECK(cyber::json::read_size(rootv, "html_count", &html_count));
    CHECK(cyber::json::read_size(rootv, "artifact_count", &artifact_count));
    CHECK(chart_count == 9u);
    CHECK(svg_count == 9u);
    CHECK(png_count == 9u);
    CHECK(html_count == 1u);
    CHECK(artifact_count == 19u);

    const cyber::json::Value* arts = rootv.find("artifacts");
    CHECK(arts != nullptr && arts->kind == cyber::json::Value::Kind::Array &&
          arts->items.size() == 19u);
    if (arts == nullptr || arts->items.size() != 19u) return;

    std::set<std::string> chart_svg, chart_png, paths;
    int html_seen = 0;
    std::size_t total_bytes = 0;
    for (std::size_t i = 0; i < arts->items.size(); ++i) {
        const auto& a = arts->items[i];
        std::string chart_id, kind, apath, asha;
        std::size_t abytes = 0;
        CHECK(cyber::json::read_string(a, "chart_id", &chart_id));
        CHECK(cyber::json::read_string(a, "kind", &kind));
        CHECK(cyber::json::read_string(a, "path", &apath));
        CHECK(cyber::json::read_string(a, "sha256", &asha));
        CHECK(cyber::json::read_size(a, "bytes", &abytes));
        CHECK(is_lower_hex_64(asha));
        CHECK(paths.insert(apath).second);
        std::string bytes;
        CHECK(read_file(root + "/" + apath, &bytes));
        CHECK(bytes.size() == abytes);
        CHECK_STATUS(cyber::core::sha256_hex(bytes), asha);
        total_bytes += bytes.size();
        if (kind == "svg") {
            CHECK(chart_svg.insert(chart_id).second);
            CHECK(apath.find("/svg/") != std::string::npos);
            CHECK(apath.size() > 4 && apath.substr(apath.size() - 4) == ".svg");
        } else if (kind == "png") {
            CHECK(chart_png.insert(chart_id).second);
            CHECK(apath.find("/png/") != std::string::npos);
            CHECK(apath.size() > 4 && apath.substr(apath.size() - 4) == ".png");
        } else if (kind == "html") {
            ++html_seen;
            CHECK(chart_id == "report");
            CHECK(i == arts->items.size() - 1);
        } else {
            CHECK(false);
        }
    }
    CHECK(html_seen == 1);
    CHECK(chart_svg.size() == 9u && chart_png.size() == 9u);
    for (int c = 1; c <= 9; ++c) {
        char id[16];
        std::snprintf(id, sizeof(id), "%02d", c);
        CHECK(chart_svg.count(id) == 1u);
        CHECK(chart_png.count(id) == 1u);
    }
    CHECK(total_bytes > 0);
    std::printf("[plan40] chart manifest verified: 9 SVG + 9 PNG + 1 HTML = 19 artifacts\n");

    /* Tamper detection on a copied manifest file text. */
    std::string tampered = text;
    const std::size_t hex_at = tampered.find("\"sha256\":\"");
    CHECK(hex_at != std::string::npos);
    if (hex_at != std::string::npos) {
        const std::size_t d = hex_at + 10;
        tampered[d] = (tampered[d] == '0') ? '1' : '0';
        CHECK_STATUS(verify_sealed_json_text(tampered, nullptr, nullptr),
                     "NODATA:manifest-sha256-mismatch");
    }
    const std::string tampered_path = (scratch / "chart_manifest_tampered.json").string();
    CHECK(write_file(tampered_path, tampered));
    std::string reread;
    CHECK(read_file(tampered_path, &reread));
    CHECK_STATUS(verify_sealed_json_text(reread, nullptr, nullptr),
                 "NODATA:manifest-sha256-mismatch");
}

}  // namespace

int main() {
    const std::string root = test_support::harness_root();
    test_support::ScratchRoot scratch;

    test_task_manifest(root, scratch);
    test_depth0_pairing_logic();
    test_chart_manifest(root, scratch);

    std::printf("plan40_manifest tests: %d checks, %d failures\n",
                g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
