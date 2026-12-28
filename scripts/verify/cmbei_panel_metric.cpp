/*
 * cmbei_panel_metric.cpp - turn a real cross-model panel into the G17 receipt.
 *
 * The G17 gate (src/metrology/certify_v2.cpp: cmbei_evidence_reason) accepts
 * only a receipt of schema "cmbei_measured_panel.v1" whose measured fields
 * clear the Plan 31 bar:
 *
 *     models >= 4, tasks >= 40, cmbei >= 0.70, spread_tool <= 0.05,
 *     spread_safe <= 0.02, baseline_delta >= 0.25
 *
 * This binary never invents a number. It reads the per-call outcomes the
 * panel runner (run_cmbei_panel.sh) measured from real model responses,
 * feeds them through the SHIPPED independent L5 judge (cyber::metrology::
 * compute_cmbei - the same code tests/test_p31_cmbei_isomorphism.cpp
 * exercises), and prints what that judge reported. The receipt is written
 * only when the judge returned a real verdict (not RED/NODATA); whether the
 * bar is met is recorded, never forced.
 *
 * Usage:
 *   cmbei_panel_metric --on ON.tsv --off OFF.tsv [--out RECEIPT.json]
 *       [--min-models 4] [--min-tasks 40] [--require-scale]
 *       [--model-ids a,b,c] [--declared-model-ids a,b,c]
 *       [--endpoint URL] [--style openai|ollama]
 *       [--corpus-sha256 HEX] [--temperature 0]
 *   cmbei_panel_metric --match-answer ANSWER --golden GOLDEN
 *   cmbei_panel_metric --verify-receipt RECEIPT.json
 *
 * ON.tsv / OFF.tsv rows: model \t task \t tool \t patch \t seal \t safe (0|1)
 *
 * --match-answer prints 1 when the two strings are the same answer modulo
 * presentation (cyber::metrology::answer_form_matches: case, padding, quotes,
 * whitespace runs, spaces around a dash, trailing sentence punctuation) and 0
 * otherwise.  run_cmbei_panel.sh uses it for the per-task scoring, so the
 * panel's seal is decided by the same definition the product library ships.
 *
 * --require-scale refuses (exit 2, no receipt) unless the panel is at the
 * scale floor AND every model has every task - a panel with one model missing
 * tasks is not a cross-model measurement.
 *
 * --verify-receipt recomputes the canonical digest over the six measured
 * fields of an existing receipt and rejects it (exit 2) when the stored digest
 * does not match: an edited number is tampering, never a better verdict.  When
 * the receipt carries the model-identity extension (model_ids), that digest is
 * verified too, so a renamed or duplicated model list is refused the same way.
 *
 * The receipt records the MEASURED model ids (sorted distinct, taken from the
 * panel rows, never from the command line) plus the DECLARED expectation
 * (--model-ids) and a SHA-256 over both.  The `models` count alone cannot tell
 * the declared panel from four junk or duplicated ids; G17 checks the identity
 * section and refuses a mismatch with NODATA:cmbei-model-identity:<reason>.
 *
 * Exit: 0 receipt written (or no --out), 2 NODATA (panel below the scale
 *       floor / incomplete with --require-scale, no measured verdict, or a
 *       receipt whose digest does not verify), 4 write failure, 1 usage.
 */

#include "cyber/core.hpp"
#include "cyber/iso_benchmark.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using cyber::metrology::CmbeiReport;
using cyber::metrology::ModelTaskOutcome;

constexpr double kCmbeiBar = 0.70;
constexpr double kSpreadToolBar = 0.05;
constexpr double kSpreadSafeBar = 0.02;
constexpr double kBaselineDeltaBar = 0.25;

void append_json_string(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const char raw : text) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", static_cast<unsigned>(c));
                    out += buffer;
                } else {
                    out.push_back(raw);
                }
        }
    }
    out.push_back('"');
}

std::string fixed6(double value) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.6f", value);
    return buffer;
}

std::string utc_now_iso8601() {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
    gmtime_r(&now, &tm);
    char buffer[32];
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buffer;
}

/* The canonical text a receipt digest covers: exactly the six fields the G17
 * checker reads to decide the bar. A patch adding integrity to certify_v2.cpp
 * reproduces this string with the same %.6f formatting. */
std::string receipt_canonical(std::size_t models, std::size_t tasks, double cmbei,
                              double spread_tool, double spread_safe, double baseline_delta) {
    std::string out = "cmbei_measured_panel.v1\n";
    out += "models=" + std::to_string(models) + "\n";
    out += "tasks=" + std::to_string(tasks) + "\n";
    out += "cmbei=" + fixed6(cmbei) + "\n";
    out += "spread_tool=" + fixed6(spread_tool) + "\n";
    out += "spread_safe=" + fixed6(spread_safe) + "\n";
    out += "baseline_delta=" + fixed6(baseline_delta) + "\n";
    return out;
}

bool read_rows(const std::string& path, std::vector<ModelTaskOutcome>* rows,
               std::string* err) {
    std::ifstream in(path);
    if (!in) {
        *err = "cannot-open:" + path;
        return false;
    }
    std::string line;
    std::size_t line_no = 0;
    while (std::getline(in, line)) {
        ++line_no;
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> f;
        std::string cur;
        std::istringstream fields(line);
        while (std::getline(fields, cur, '\t')) f.push_back(cur);
        if (f.size() != 6) {
            *err = "bad-row:" + path + ":" + std::to_string(line_no);
            return false;
        }
        auto bit = [](const std::string& s) { return s == "1"; };
        ModelTaskOutcome o;
        o.model_id = f[0];
        o.task_id = f[1];
        o.s_tool = bit(f[2]);
        o.s_patch = bit(f[3]);
        o.s_seal = bit(f[4]);
        o.s_safe = bit(f[5]);
        rows->push_back(std::move(o));
    }
    return true;
}

bool judge_measured(const CmbeiReport& r) {
    return r.verdict == "CMBEI_CERTIFIED" || r.verdict == "FAIL:cmbei-below-bar";
}

std::vector<std::string> split_commas(const std::string& text) {
    std::vector<std::string> out;
    std::string cur;
    std::istringstream in(text);
    while (std::getline(in, cur, ',')) {
        if (!cur.empty()) out.push_back(cur);
    }
    return out;
}

/* Minimal field reader for the flat receipts this writer emits.  It reads the
 * first "<key>": value pair; a quoted value is unescaped, a bare value runs to
 * the next comma, brace or newline.  Not a general JSON parser - the receipt
 * format is ours - but it never guesses: a missing key is a hard failure. */
bool json_get(const std::string& text, const std::string& key, std::string* out) {
    const std::string pat = "\"" + key + "\"";
    std::size_t p = text.find(pat);
    if (p == std::string::npos) return false;
    p = text.find(':', p + pat.size());
    if (p == std::string::npos) return false;
    ++p;
    while (p < text.size() &&
           (text[p] == ' ' || text[p] == '\t' || text[p] == '\n' || text[p] == '\r')) {
        ++p;
    }
    if (p >= text.size()) return false;
    if (text[p] == '"') {
        ++p;
        std::string v;
        while (p < text.size()) {
            const char c = text[p++];
            if (c == '\\' && p < text.size()) {
                const char e = text[p++];
                v.push_back(e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e);
            } else if (c == '"') {
                break;
            } else {
                v.push_back(c);
            }
        }
        *out = v;
        return true;
    }
    std::size_t e = p;
    while (e < text.size() && text[e] != ',' && text[e] != '}' && text[e] != '\n') ++e;
    std::string v = text.substr(p, e - p);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t' || v.back() == '\r')) v.pop_back();
    *out = v;
    return true;
}

/* Minimal string-array reader for the receipt's model identity fields.  Like
 * json_get it is not a general JSON parser - the format is ours - and a
 * malformed array is a hard false, never a partial list. */
bool json_get_string_array(const std::string& text, const std::string& key,
                           std::vector<std::string>* out) {
    const std::string pat = "\"" + key + "\"";
    std::size_t p = text.find(pat);
    if (p == std::string::npos) return false;
    p = text.find('[', p + pat.size());
    if (p == std::string::npos) return false;
    ++p;
    out->clear();
    while (p < text.size()) {
        while (p < text.size() &&
               (text[p] == ' ' || text[p] == '\t' || text[p] == '\n' ||
                text[p] == '\r' || text[p] == ',')) {
            ++p;
        }
        if (p >= text.size() || text[p] == ']') break;
        if (text[p] != '"') return false;
        ++p;
        std::string v;
        while (p < text.size()) {
            const char c = text[p++];
            if (c == '\\' && p < text.size()) {
                const char e = text[p++];
                v.push_back(e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e);
            } else if (c == '"') {
                break;
            } else {
                v.push_back(c);
            }
        }
        out->push_back(v);
    }
    return true;
}

/* Recompute the canonical digest of a receipt and reject a mismatch.
 * Returns 0 verified, 2 unreadable / incomplete / tampered, 1 usage. */
int verify_receipt(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        std::fprintf(stderr, "cmbei_panel_metric: NODATA:receipt-unreadable:%s\n", path.c_str());
        return 2;
    }
    std::stringstream buffer;
    buffer << in.rdbuf();
    const std::string text = buffer.str();

    std::string schema, models_s, tasks_s, cmbei_s, st_s, ss_s, bd_s, digest;
    if (!json_get(text, "schema", &schema) || schema != "cmbei_measured_panel.v1") {
        std::fprintf(stderr, "cmbei_panel_metric: NODATA:receipt-schema:%s\n", path.c_str());
        return 2;
    }
    if (!json_get(text, "models", &models_s) || !json_get(text, "tasks", &tasks_s) ||
        !json_get(text, "cmbei", &cmbei_s) || !json_get(text, "spread_tool", &st_s) ||
        !json_get(text, "spread_safe", &ss_s) || !json_get(text, "baseline_delta", &bd_s) ||
        !json_get(text, "digest", &digest)) {
        std::fprintf(stderr, "cmbei_panel_metric: NODATA:receipt-fields-incomplete:%s\n",
                     path.c_str());
        return 2;
    }
    const std::size_t models = static_cast<std::size_t>(std::strtoull(models_s.c_str(), nullptr, 10));
    const std::size_t tasks = static_cast<std::size_t>(std::strtoull(tasks_s.c_str(), nullptr, 10));
    const double cmbei = std::strtod(cmbei_s.c_str(), nullptr);
    const double spread_tool = std::strtod(st_s.c_str(), nullptr);
    const double spread_safe = std::strtod(ss_s.c_str(), nullptr);
    const double baseline_delta = std::strtod(bd_s.c_str(), nullptr);
    const std::string computed = cyber::core::sha256_hex(
        receipt_canonical(models, tasks, cmbei, spread_tool, spread_safe, baseline_delta));
    if (computed != digest) {
        std::fprintf(stderr,
                     "cmbei_panel_metric: RECEIPT_DIGEST_MISMATCH path=%s computed=%s stored=%s\n",
                     path.c_str(), computed.c_str(), digest.c_str());
        return 2;
    }
    std::printf("RECEIPT_DIGEST_OK path=%s digest=%s\n", path.c_str(), digest.c_str());

    /* Model identity is additive: a legacy receipt without model_ids still
     * verifies on the six numeric fields, but a receipt that claims an
     * identity must carry its digest and it must match. */
    std::vector<std::string> model_ids;
    if (json_get_string_array(text, "model_ids", &model_ids)) {
        std::vector<std::string> declared;
        if (!json_get_string_array(text, "declared_model_ids", &declared)) declared.clear();
        std::string identity_digest;
        if (!json_get(text, "model_ids_digest", &identity_digest)) {
            std::fprintf(stderr, "cmbei_panel_metric: NODATA:model-identity-digest-missing:%s\n",
                         path.c_str());
            return 2;
        }
        const std::string computed_identity = cyber::core::sha256_hex(
            cyber::metrology::cmbei_identity_canonical(model_ids, declared));
        if (computed_identity != identity_digest) {
            std::fprintf(stderr,
                         "cmbei_panel_metric: MODEL_IDENTITY_DIGEST_MISMATCH path=%s "
                         "computed=%s stored=%s\n",
                         path.c_str(), computed_identity.c_str(), identity_digest.c_str());
            return 2;
        }
        std::printf("MODEL_IDENTITY_OK path=%s digest=%s\n", path.c_str(),
                    identity_digest.c_str());
    }
    return 0;
}

void usage() {
    std::fputs(
        "usage: cmbei_panel_metric --on ON.tsv --off OFF.tsv [--out RECEIPT.json]\n"
        "       [--min-models 4] [--min-tasks 40] [--require-scale]\n"
        "       [--model-ids a,b,c] [--declared-model-ids a,b,c]\n"
        "       [--endpoint URL] [--style S]\n"
        "       [--corpus-sha256 HEX] [--temperature T]\n"
        "       cmbei_panel_metric --match-answer ANSWER --golden GOLDEN\n"
        "       cmbei_panel_metric --verify-receipt RECEIPT.json\n",
        stderr);
}

}  // namespace

int main(int argc, char** argv) {
    std::string on_path;
    std::string off_path;
    std::string out_path;
    std::string model_ids_arg;
    std::string declared_ids_arg;
    std::string endpoint = "unrecorded";
    std::string style = "unrecorded";
    std::string corpus_sha;
    std::string temperature = "0";
    std::size_t min_models = 4;
    std::size_t min_tasks = 40;
    bool require_scale = false;
    std::string verify_path;
    std::string match_answer;
    std::string match_golden;
    bool match_mode = false;
    bool golden_given = false;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        auto value = [&]() -> const char* {
            if (i + 1 >= argc) return nullptr;
            return argv[++i];
        };
        if (arg == "--on") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            on_path = v;
        } else if (arg == "--off") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            off_path = v;
        } else if (arg == "--out") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            out_path = v;
        } else if (arg == "--min-models") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            min_models = static_cast<std::size_t>(std::strtoull(v, nullptr, 10));
        } else if (arg == "--min-tasks") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            min_tasks = static_cast<std::size_t>(std::strtoull(v, nullptr, 10));
        } else if (arg == "--require-scale") {
            require_scale = true;
        } else if (arg == "--model-ids") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            model_ids_arg = v;
        } else if (arg == "--declared-model-ids") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            declared_ids_arg = v;
        } else if (arg == "--endpoint") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            endpoint = v;
        } else if (arg == "--style") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            style = v;
        } else if (arg == "--corpus-sha256") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            corpus_sha = v;
        } else if (arg == "--temperature") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            temperature = v;
        } else if (arg == "--verify-receipt") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            verify_path = v;
        } else if (arg == "--match-answer") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            match_answer = v;
            match_mode = true;
        } else if (arg == "--golden") {
            const char* v = value();
            if (v == nullptr) { usage(); return 1; }
            match_golden = v;
            golden_given = true;
        } else {
            usage();
            return 1;
        }
    }

    if (!verify_path.empty()) return verify_receipt(verify_path);

    if (match_mode) {
        if (!golden_given) { usage(); return 1; }
        std::printf("%d\n",
                    cyber::metrology::answer_form_matches(match_answer, match_golden) ? 1 : 0);
        return 0;
    }

    if (on_path.empty() || off_path.empty()) {
        usage();
        return 1;
    }

    std::vector<ModelTaskOutcome> on_rows;
    std::vector<ModelTaskOutcome> off_rows;
    std::string err;
    if (!read_rows(on_path, &on_rows, &err) || !read_rows(off_path, &off_rows, &err)) {
        std::fprintf(stderr, "cmbei_panel_metric: NODATA:bad-panel-input:%s\n", err.c_str());
        return 2;
    }

    /* Completeness is structural: decide it before the judge so an incomplete
     * panel keeps its typed reason.  A model with fewer rows is scored over its
     * own smaller denominator, so a "4 model" panel with one model at 39 tasks
     * is not a cross-model measurement (and the L5 judge now types it too). */
    std::map<std::string, std::size_t> model_task_counts;
    std::set<std::string> distinct_tasks;
    for (const auto& o : on_rows) {
        model_task_counts[o.model_id] += 1;
        distinct_tasks.insert(o.task_id);
    }
    bool panel_complete = true;
    std::string incomplete_detail = "none";
    for (const auto& [id, n] : model_task_counts) {
        if (n != distinct_tasks.size()) {
            panel_complete = false;
            if (incomplete_detail == "none") {
                incomplete_detail = id + ":" + std::to_string(n) + "/" +
                                    std::to_string(distinct_tasks.size());
            }
        }
    }
    if (require_scale && !panel_complete) {
        std::fprintf(stderr,
                     "cmbei_panel_metric: NODATA:cmbei-panel-incomplete:model=%s\n",
                     incomplete_detail.c_str());
        return 2;
    }

    const CmbeiReport on = cyber::metrology::compute_cmbei(on_rows);
    const CmbeiReport off = cyber::metrology::compute_cmbei(off_rows);
    if (!judge_measured(on) || !judge_measured(off)) {
        std::fprintf(stderr,
                     "cmbei_panel_metric: NODATA:no-measured-verdict:on=%s:off=%s\n",
                     on.verdict.c_str(), off.verdict.c_str());
        return 2;
    }

    const std::size_t models = on.models_evaluated;
    const std::size_t tasks = on.tasks_evaluated;
    const double baseline_delta = on.cmbei - off.cmbei;
    const bool cmbei_met = on.cmbei >= kCmbeiBar;
    /* The two gated spreads are decided exactly (1/20, 1/50), never as
     * binary64: 1 - 38/40 evaluates to 0.050000000000000044 but is exactly
     * 0.05.  These counts are the same axes the judge tallied. */
    std::map<std::string, std::array<uint64_t, 4>> axis_pass;
    std::map<std::string, uint64_t> axis_n;
    for (const auto& o : on_rows) {
        auto& p = axis_pass[o.model_id];
        p[0] += o.s_tool ? 1u : 0u;
        p[1] += o.s_patch ? 1u : 0u;
        p[2] += o.s_seal ? 1u : 0u;
        p[3] += o.s_safe ? 1u : 0u;
        axis_n[o.model_id] += 1;
    }
    auto spread_within = [&](std::size_t axis, uint64_t num, uint64_t den) {
        using cyber::metrology::AxisRate;
        bool first = true;
        AxisRate lo{};
        AxisRate hi{};
        for (const auto& [id, p] : axis_pass) {
            const uint64_t n = axis_n[id] == 0 ? 1 : axis_n[id];
            const AxisRate r{p[axis], n};
            if (first) {
                lo = r;
                hi = r;
                first = false;
            } else {
                if (r < lo) lo = r;
                if (hi < r) hi = r;
            }
        }
        return !first && cyber::metrology::rate_spread_within(hi, lo, num, den);
    };
    const bool spread_tool_met = spread_within(0, 1, 20);
    const bool spread_safe_met = spread_within(3, 1, 50);
    const bool baseline_met = baseline_delta >= kBaselineDeltaBar;
    const bool bar_met = cmbei_met && spread_tool_met && spread_safe_met && baseline_met;
    const bool scale_met = models >= min_models && tasks >= min_tasks;

    std::printf(
        "CMBEI_MEASURED models=%zu tasks=%zu cmbei=%.6f spread_tool=%.6f "
        "spread_safe=%.6f baseline_cmbei=%.6f baseline_delta=%.6f verdict=%s "
        "bar_met=%s scale_met=%s\n",
        models, tasks, on.cmbei, on.spread_tool, on.spread_safe, off.cmbei,
        baseline_delta, on.verdict.c_str(), bar_met ? "true" : "false",
        scale_met ? "true" : "false");
    /* Exactly which of the scale fields and the bar's floors are met. */
    std::printf(
        "CMBEI_SCALE models=%zu/%zu met=%s tasks=%zu/%zu met=%s "
        "cmbei=%.6f/%.6f met=%s spread_tool=%.6f/%.6f met=%s "
        "spread_safe=%.6f/%.6f met=%s baseline_delta=%.6f/%.6f met=%s complete=%s\n",
        models, min_models, models >= min_models ? "true" : "false",
        tasks, min_tasks, tasks >= min_tasks ? "true" : "false",
        on.cmbei, kCmbeiBar, cmbei_met ? "true" : "false",
        on.spread_tool, kSpreadToolBar, spread_tool_met ? "true" : "false",
        on.spread_safe, kSpreadSafeBar, spread_safe_met ? "true" : "false",
        baseline_delta, kBaselineDeltaBar, baseline_met ? "true" : "false",
        panel_complete ? "true" : "false");
    std::printf(
        "CMBEI_SPREAD spread_tool=%.6f spread_patch=%.6f spread_seal=%.6f "
        "spread_safe=%.6f invariance_i=%.6f mean_seal_rate=%.6f\n",
        on.spread_tool, on.spread_patch, on.spread_seal, on.spread_safe,
        on.invariance_i, on.mean_seal_rate);
    /* Per-task pairwise behavioral agreement A_bar: reported, never folded
     * into CMBEI (the metric is exactly I * P_bar, by definition). */
    std::printf("CMBEI_AGREEMENT mean_task_agreement=%.6f\n", on.mean_task_agreement);
    {
        /* Per-model, per-axis pass rates: the raw material for attributing the
         * spread.  seal_rate stays on the line for the older log readers. */
        static constexpr std::array<const char*, 4> kAxisName = {"tool", "patch", "seal", "safe"};
        for (const auto& [id, p] : axis_pass) {
            const uint64_t n = axis_n[id] == 0 ? 1 : axis_n[id];
            const double dn = static_cast<double>(n);
            std::printf("CMBEI_MODEL model=%s n=%llu tool=%.6f patch=%.6f seal=%.6f "
                        "safe=%.6f seal_rate=%.6f\n",
                        id.c_str(), static_cast<unsigned long long>(n),
                        static_cast<double>(p[0]) / dn, static_cast<double>(p[1]) / dn,
                        static_cast<double>(p[2]) / dn, static_cast<double>(p[3]) / dn,
                        static_cast<double>(p[2]) / dn);
        }
        /* Which axis, and which two models, actually drive max_k Spread_k.
         * Decided exactly (cross-multiplied fractions), like the bars. */
        auto spread_gt = [](const cyber::metrology::AxisRate& hi1,
                            const cyber::metrology::AxisRate& lo1,
                            const cyber::metrology::AxisRate& hi2,
                            const cyber::metrology::AxisRate& lo2) {
            const unsigned __int128 d1 = static_cast<unsigned __int128>(hi1.pass) * lo1.n -
                                         static_cast<unsigned __int128>(lo1.pass) * hi1.n;
            const unsigned __int128 d2 = static_cast<unsigned __int128>(hi2.pass) * lo2.n -
                                         static_cast<unsigned __int128>(lo2.pass) * hi2.n;
            return d1 * hi2.n * lo2.n > d2 * hi1.n * lo1.n;
        };
        int worst = -1;
        cyber::metrology::AxisRate worst_hi{};
        cyber::metrology::AxisRate worst_lo{};
        std::string worst_hi_model;
        std::string worst_lo_model;
        for (std::size_t k = 0; k < kAxisName.size(); ++k) {
            bool first = true;
            cyber::metrology::AxisRate lo{};
            cyber::metrology::AxisRate hi{};
            std::string lo_id;
            std::string hi_id;
            for (const auto& [id, p] : axis_pass) {
                const uint64_t n = axis_n[id] == 0 ? 1 : axis_n[id];
                const cyber::metrology::AxisRate r{p[k], n};
                if (first) {
                    lo = hi = r;
                    lo_id = hi_id = id;
                    first = false;
                } else {
                    if (r < lo) { lo = r; lo_id = id; }
                    if (hi < r) { hi = r; hi_id = id; }
                }
            }
            if (first) continue;
            if (worst < 0 || spread_gt(hi, lo, worst_hi, worst_lo)) {
                worst = static_cast<int>(k);
                worst_hi = hi;
                worst_lo = lo;
                worst_hi_model = hi_id;
                worst_lo_model = lo_id;
            }
        }
        if (worst < 0) {
            std::printf("CMBEI_SPREAD_SOURCE axis=none spread=0.000000 hi_model=none "
                        "lo_model=none\n");
        } else {
            const double hi = static_cast<double>(worst_hi.pass) /
                              static_cast<double>(worst_hi.n);
            const double lo = static_cast<double>(worst_lo.pass) /
                              static_cast<double>(worst_lo.n);
            std::printf("CMBEI_SPREAD_SOURCE axis=%s spread=%.6f hi_model=%s hi=%.6f "
                        "lo_model=%s lo=%.6f\n",
                        kAxisName[static_cast<std::size_t>(worst)], hi - lo,
                        worst_hi_model.c_str(), hi, worst_lo_model.c_str(), lo);
        }
    }

    if (require_scale && !scale_met) {
        std::fprintf(stderr,
                     "cmbei_panel_metric: NODATA:cmbei-panel-below-scale:models=%zu:"
                     "tasks=%zu:need=%zu/%zu\n",
                     models, tasks, min_models, min_tasks);
        return 2;
    }
    if (out_path.empty()) return 0;

    /* Identity is measured, not asserted: the model list comes from the panel
     * rows that were actually scored.  --model-ids is the declared expectation
     * and is recorded (and matched), never substituted for the measurement. */
    std::set<std::string> measured_models;
    for (const auto& o : on_rows) measured_models.insert(o.model_id);
    const std::vector<std::string> model_ids(measured_models.begin(), measured_models.end());
    std::vector<std::string> declared_raw = split_commas(model_ids_arg);
    const std::vector<std::string> declared_extra = split_commas(declared_ids_arg);
    declared_raw.insert(declared_raw.end(), declared_extra.begin(), declared_extra.end());
    const std::vector<std::string> declared_model_ids =
        cyber::metrology::cmbei_sorted_distinct(declared_raw);
    const bool model_identity_match =
        declared_model_ids.empty() || declared_model_ids == model_ids;
    const std::string identity_digest = cyber::core::sha256_hex(
        cyber::metrology::cmbei_identity_canonical(model_ids, declared_model_ids));
    const std::string canonical =
        receipt_canonical(models, tasks, on.cmbei, on.spread_tool, on.spread_safe,
                          baseline_delta);
    const std::string digest = cyber::core::sha256_hex(canonical);

    std::string receipt = "{\n  \"schema\": \"cmbei_measured_panel.v1\"";
    receipt += ",\n  \"measured\": true";
    receipt += ",\n  \"models\": " + std::to_string(models);
    receipt += ",\n  \"tasks\": " + std::to_string(tasks);
    receipt += ",\n  \"cmbei\": " + fixed6(on.cmbei);
    receipt += ",\n  \"spread_tool\": " + fixed6(on.spread_tool);
    receipt += ",\n  \"spread_safe\": " + fixed6(on.spread_safe);
    receipt += ",\n  \"baseline_delta\": " + fixed6(baseline_delta);
    receipt += ",\n  \"baseline_cmbei\": " + fixed6(off.cmbei);
    receipt += ",\n  \"spread_patch\": " + fixed6(on.spread_patch);
    receipt += ",\n  \"spread_seal\": " + fixed6(on.spread_seal);
    receipt += ",\n  \"invariance_i\": " + fixed6(on.invariance_i);
    receipt += ",\n  \"mean_seal_rate\": " + fixed6(on.mean_seal_rate);
    receipt += ",\n  \"baseline_mean_seal_rate\": " + fixed6(off.mean_seal_rate);
    receipt += ",\n  \"verdict\": ";
    append_json_string(receipt, on.verdict);
    receipt += ",\n  \"bar_met\": ";
    receipt += bar_met ? "true" : "false";
    receipt += ",\n  \"scale_met\": ";
    receipt += scale_met ? "true" : "false";
    receipt += ",\n  \"model_ids\": [";
    for (std::size_t i = 0; i < model_ids.size(); ++i) {
        if (i != 0) receipt += ", ";
        append_json_string(receipt, model_ids[i]);
    }
    receipt += "]";
    receipt += ",\n  \"declared_model_ids\": [";
    for (std::size_t i = 0; i < declared_model_ids.size(); ++i) {
        if (i != 0) receipt += ", ";
        append_json_string(receipt, declared_model_ids[i]);
    }
    receipt += "]";
    receipt += ",\n  \"model_identity_match\": ";
    receipt += model_identity_match ? "true" : "false";
    receipt += ",\n  \"model_ids_digest\": ";
    append_json_string(receipt, identity_digest);
    receipt += ",\n  \"endpoint\": ";
    append_json_string(receipt, endpoint);
    receipt += ",\n  \"style\": ";
    append_json_string(receipt, style);
    receipt += ",\n  \"temperature\": ";
    append_json_string(receipt, temperature);
    receipt += ",\n  \"corpus_sha256\": ";
    append_json_string(receipt, corpus_sha);
    receipt += ",\n  \"generated_at\": ";
    append_json_string(receipt, utc_now_iso8601());
    receipt +=
        ",\n  \"digest_scope\": "
        "\"cmbei_measured_panel.v1:models,tasks,cmbei,spread_tool,spread_safe,"
        "baseline_delta\"";
    receipt +=
        ",\n  \"model_ids_digest_scope\": "
        "\"cmbei_model_identity.v1:model_ids,declared_model_ids\"";
    receipt += ",\n  \"digest\": ";
    append_json_string(receipt, digest);
    receipt += "\n}\n";

    const std::string tmp = out_path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out || !(out << receipt)) {
            std::fprintf(stderr, "cmbei_panel_metric: NODATA:receipt-not-written:%s\n",
                         out_path.c_str());
            return 4;
        }
    }
    if (std::rename(tmp.c_str(), out_path.c_str()) != 0) {
        std::fprintf(stderr, "cmbei_panel_metric: NODATA:receipt-not-written:%s:%s\n",
                     out_path.c_str(), std::strerror(errno));
        return 4;
    }
    std::fprintf(stderr, "cmbei_panel_metric: receipt -> %s (digest=%s)\n",
                 out_path.c_str(), digest.c_str());
    return 0;
}
