/*
 * test_certify_v1.cpp - the 14-gate V1 certification aggregator, public API.
 *
 * Each group pairs a positive case with a negative control that must fail if
 * the gate logic is weakened:
 *
 *   1. all 14 sealed receipts            -> CERTIFIED (and the report repeats);
 *   2. delete each receipt (14 cases)    -> exactly one NODATA, NOT-CERTIFIED;
 *   3. tampered payload_sha256          -> FAIL (a re-sealed edit is PASS again);
 *   4. forged PASS with 27/30 admissible -> FAIL (28/30 is PASS);
 *   5. a NODATA metric string           -> NODATA, never PASS (a number is PASS);
 *   6. RSS must be measured            -> 0 FAILs, 256 MiB FAILs (255 MiB + 1
 *                                         byte is PASS), a fake provenance FAILs;
 *   7. Clopper-Pearson                  -> 20/20 accepted, 19/20 refused;
 *   8. G14 contract count               -> registry total accepted, a stale
 *                                          total and (registry-1)/registry
 *                                          refused;
 *   9. G14 seeded mutation              -> 23/23 accepted, 12/12 and 11/12
 *                                          refused by the CP bound, 13/12
 *                                          refused, 0/0 NODATA.
 *
 * Fixtures are written under a per-process scratch root (tests/scratch_root.hpp),
 * rebuilt from scratch on every run: no clock, no randomness, no network.
 */

#include "cyber/certify_v1.hpp"
#include "cyber/certify_receipts.hpp"
#include "cyber/contracts.hpp"
#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include "scratch_root.hpp"

#include <fcntl.h>
#include <sys/stat.h>

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

using cyber::certify::CertifyReport;
using cyber::certify::GateStatus;
using cyber::certify::Options;
using cyber::certify::clopper_pearson_lower;
using cyber::certify::gate_status_name;
using cyber::certify::kGateCount;

namespace {

test_support::ScratchRoot g_scratch;
const fs::path& kWork = g_scratch.path();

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

/* ------------------------------------------------------------ JSON text -- */

std::string quote(std::string_view text) {
    std::string out = "\"";
    for (const char raw : text) {
        const unsigned char c = static_cast<unsigned char>(raw);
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
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", static_cast<unsigned>(c));
                    out += buffer;
                } else {
                    out.push_back(raw);
                }
        }
    }
    out += '"';
    return out;
}

/* Shortest round-trip decimal, exactly like the aggregator's canonical form. */
std::string number(double value) {
    char buffer[64];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), value);
    if (result.ec != std::errc{}) return "0";
    return std::string(buffer, result.ptr);
}

std::string boolean(bool value) { return value ? "true" : "false"; }

using Fields = std::vector<std::pair<std::string, std::string>>;

/* Object with members sorted by key (canonical order), no whitespace. */
std::string object(Fields fields) {
    std::sort(fields.begin(), fields.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    std::string out = "{";
    for (std::size_t i = 0; i < fields.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += quote(fields[i].first);
        out.push_back(':');
        out += fields[i].second;
    }
    out.push_back('}');
    return out;
}

std::string array(const std::vector<std::string>& items) {
    std::string out = "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += items[i];
    }
    out.push_back(']');
    return out;
}

/* --------------------------------------------------------------- file IO -- */

bool write_text(const fs::path& path, std::string_view text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(out);
}

std::string read_text(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

bool copy_tree(const fs::path& from, const fs::path& to) {
    std::error_code ec;
    fs::remove_all(to, ec);
    fs::copy(from, to, fs::copy_options::recursive, ec);
    return !ec;
}

/* The git repository containing the test's working directory, or {} when the
 * test runs outside a checkout (the HEAD equality then degrades to "non-empty
 * head field", never to a silent pass). */
fs::path find_repo_root() {
    std::error_code ec;
    fs::path dir = fs::current_path(ec);
    if (ec) return {};
    while (!dir.empty()) {
        if (fs::exists(dir / ".git", ec)) return dir;
        ec.clear();
        const fs::path parent = dir.parent_path();
        if (parent == dir) break;
        dir = parent;
    }
    return {};
}

/* `git rev-parse HEAD`, independent of the producer. A path carrying shell
 * syntax is refused rather than interpolated. */
std::string git_head_sha(const fs::path& repo) {
    if (repo.empty()) return {};
    const std::string path = repo.string();
    if (path.find_first_of("\"'`$;&|<>()\\\n") != std::string::npos) return {};
    const std::string command = "git -C \"" + path + "\" rev-parse HEAD 2>/dev/null";
    std::FILE* pipe = ::popen(command.c_str(), "r");
    if (pipe == nullptr) return {};
    char buffer[128] = {};
    const char* line = std::fgets(buffer, sizeof(buffer), pipe);
    ::pclose(pipe);
    if (line == nullptr) return {};
    std::string sha(buffer);
    while (!sha.empty() && (sha.back() == '\n' || sha.back() == '\r' || sha.back() == ' ')) {
        sha.pop_back();
    }
    return sha;
}

/* ------------------------------------------------------------- fixtures -- */

constexpr const char* kGateIds[kGateCount] = {
    "G01", "G02", "G03", "G04", "G05", "G06", "G07",
    "G08", "G09", "G10", "G11", "G12", "G13", "G14"};

constexpr const char* kGateTitles[kGateCount] = {
    "Clean Build & Reproducibility",
    "Sanitizer Clean (ASan+UBSan, TSan)",
    "Honest Capability Self-Check",
    "Streaming 3-DB Ingest & FTS5",
    "Closed Research -> Ledger -> Goal Loop",
    "Multi-Provider & LM Studio Governance",
    "Free Multi-File Act & Shadow Worktrees",
    "Real Calibrated Autonomous Seals",
    "Live Self-Upgrade (rc=42) & Rollback Canary",
    "Live Cosmic Cockpit & Real VisionQA",
    "Grounded Chat & Live cyber-mcp",
    "Frontier Science & Formal Proof",
    "6-Lang LSP, Complexity, %ymm & Entropy",
    "Hostile Red-Team & VER-09 Contracts"};

std::string capability(std::string_view id, std::string_view state,
                       std::string_view evidence, std::string_view probe_kind) {
    return object({{"evidence", quote(evidence)},
                   {"id", quote(id)},
                   {"probe", quote("pass")},
                   {"probe_kind", quote(probe_kind)},
                   {"state", quote(state)}});
}

std::string measured_g03(double admissible) {
    return object({
        {"admissible", number(admissible)},
        {"capabilities", array({capability("surface.self_check", "Exercised", "Exercised", "Canary"),
                                capability("surface.mcp_server", "Observed", "Observed",
                                           "Behaviour"),
                                capability("upgrade.self", "Observed", "Observed", "Canary"),
                                capability("kg.transfer_ledger", "Observed", "Observed",
                                           "Canary"),
                                capability("cognitive.generative_discovery", "Exercised",
                                           "Exercised", "Canary"),
                                capability("ctl.autonomous_pipeline.run_cycle", "Observed",
                                           "Observed", "Canary")})},
        {"failures", array({})},
        {"nodata", number(2)},
        {"ok", boolean(true)},
        {"total", number(30)},
    });
}

/* The same honest 28/30 receipt with one persisted-receipt canary removed: the
 * gate must fail closed instead of ignoring a canary it did not prove. */
std::string measured_g03_without(const std::string& dropped) {
    struct Cap {
        const char* id;
        const char* state;
        const char* evidence;
        const char* kind;
    };
    const Cap all[] = {
        {"surface.self_check", "Exercised", "Exercised", "Canary"},
        {"surface.mcp_server", "Observed", "Observed", "Behaviour"},
        {"upgrade.self", "Observed", "Observed", "Canary"},
        {"kg.transfer_ledger", "Observed", "Observed", "Canary"},
        {"cognitive.generative_discovery", "Exercised", "Exercised", "Canary"},
        {"ctl.autonomous_pipeline.run_cycle", "Observed", "Observed", "Canary"},
    };
    std::vector<std::string> caps;
    for (const Cap& cap : all) {
        if (dropped != cap.id) caps.push_back(capability(cap.id, cap.state, cap.evidence, cap.kind));
    }
    return object({
        {"admissible", number(28)},
        {"capabilities", array(caps)},
        {"failures", array({})},
        {"nodata", number(2)},
        {"ok", boolean(true)},
        {"total", number(30)},
    });
}

std::string measured_g04(std::string peak_rss, std::string source = {}) {
    Fields fields = {
        {"peak_rss_bytes", std::move(peak_rss)},
        {"raw_json_blob_rows", number(0)},
        {"year_58000_timestamps", number(0)},
        {"secret_reads", number(0)},
        {"incremental_sync_ms", number(499)},
        {"fts5_query_ok", boolean(true)},
    };
    if (!source.empty()) fields.push_back({"peak_rss_source", quote(source)});
    return object(std::move(fields));
}

/* The compiled cut-wire registry is the authority for G14's contract count. */
const double kRegistryCutwires = static_cast<double>(cyber::metrology::kTotalCutwireCount);

/* Mirrors the seeder's current artifact (12 modelled + 11 real source mutants,
 * all killed). It is a fixture, never a threshold: the gate derives the
 * Clopper-Pearson bound from whatever counts it is given. */
const double kSeededMutationCorpus = 23;

std::string measured_g14(double passed, double total,
                         double mutation_recall = kSeededMutationCorpus,
                         double mutation_total = kSeededMutationCorpus) {
    return object({
        {"hostile_redteam_exit", number(0)},
        {"contracts_passed", number(passed)},
        {"contracts_total", number(total)},
        {"contracts_fresh_sha", boolean(true)},
        {"seeded_mutation_recall", number(mutation_recall)},
        {"seeded_mutation_total", number(mutation_total)},
        {"mutation_false_positives", number(0)},
    });
}

std::string measured_g08(double killed, double reachable, double rate) {
    return object({
        {"p6_sealed_receipts", number(3)},
        {"verifier_power_score", number(0.67)},
        {"mutants_killed", number(killed)},
        {"mutants_reachable", number(reachable)},
        {"adjusted_kill_rate", number(rate)},
        {"hmac_signatures_valid", boolean(true)},
        {"producer_plane_ne_judge_plane", boolean(true)},
    });
}

std::string measured_for(std::size_t index) {
    const std::string repro = quote(cyber::core::sha256_hex("repro-a"));
    switch (index) {
        case 0:
            return object({{"make_exit", number(0)},
                           {"cmake_exit", number(0)},
                           {"repro_a_sha256", repro},
                           {"repro_b_sha256", repro},
                           {"banned_nist_nsa_symbols", number(0)}});
        case 1:
            return object({{"asan_exit", number(0)},
                           {"tsan_exit", number(0)},
                           {"leaks", number(0)},
                           {"ub_reports", number(0)},
                           {"data_races", number(0)},
                           {"ab_ba_negative_control_caught", boolean(true)}});
        case 2: return measured_g03(28);
        case 3: return measured_g04(number(static_cast<double>(256ull * 1024 * 1024 - 1)));
        case 4:
            return object({{"ledger_db_present", boolean(true)},
                           {"llm_first_proposals", number(3)},
                           {"pipe_collisions", number(0)},
                           {"paraphrased_injection_blocked", boolean(true)},
                           {"goals_dispatched", number(2)}});
        case 5:
            return object({{"llm_sites_via_provider_pool", number(7)},
                           {"sibling_retry_verified", boolean(true)},
                           {"resident_lmstudio_models", number(1)},
                           {"sleep_zone_lockout_verified", boolean(true)},
                           {"thermal_lockout_76c_verified", boolean(true)},
                           {"rung3_zero_llm_ops_verified", boolean(true)}});
        case 6:
            return object({{"multi_file_act_verified", boolean(true)},
                           {"shadow_worktree_isolated", boolean(true)},
                           {"ast_lock_s_sig_x_body_concurrent", boolean(true)},
                           {"merge_queue_commits", number(8)},
                           {"git_index_lock_errors", number(0)}});
        case 7: return measured_g08(20, 20, 1);
        case 8:
            return object({{"sovereignty_legs_passed", number(4)},
                           {"abi_torn_wal_fuzz_passed", boolean(true)},
                           {"handoff_checkpoint_present", boolean(true)},
                           {"exit_code", number(42)},
                           {"boot_canary_passed", boolean(true)},
                           {"lkg_restore_byte_identical", boolean(true)}});
        case 9:
            return object({{"spsc_frames_streamed", number(1)},
                           {"avalonia_live_unfocused", boolean(true)},
                           {"headless_visionqa_live_passed", boolean(true)},
                           {"headless_visionqa_empty_negative_failed", boolean(true)},
                           {"cyberui_parity_cases", number(400)},
                           {"cyberui_allocs_per_frame", number(0)}});
        case 10:
            return object({{"model_turn_not_wired_count", number(0)},
                           {"grounded_chat_turns", number(1)},
                           {"conductor_intents_consumed", boolean(true)},
                           {"mcp_live_spsc_ring", boolean(true)},
                           {"mcp_harness_chat_processed", boolean(true)}});
        case 11:
            return object({{"model_lab_holdout_bpb", number(1.5)},
                           {"model_lab_untrained_control_bpb", number(2)},
                           {"z3_valid_identity_proved", boolean(true)},
                           {"z3_n25_refuted", boolean(true)},
                           {"n18_dimensional_mismatch_rejected", boolean(true)},
                           {"effective_dim_2d", number(2)},
                           {"effective_dim_3d", number(3)}});
        case 12:
            return object({{"lsp_langs", number(6)},
                           {"lsp_child_rss_bytes", number(static_cast<double>(1024ull * 1024 * 1024))},
                           {"name_only_main_promotions", number(0)},
                           {"linear_work_gate_passed", boolean(true)},
                           {"scalar_ymm_instructions", number(0)},
                           {"built_only_module_count", number(0)}});
        case 13: return measured_g14(kRegistryCutwires, kRegistryCutwires);
        default: return {};
    }
}

std::string evidence_entry(const fs::path& dir, const std::string& gate_id) {
    const std::string name = gate_id + ".evidence.txt";
    const std::string bytes = "evidence for " + gate_id + "\n";
    if (!write_text(dir / name, bytes)) return {};
    return object({{"path", quote(name)},
                   {"sha256", quote(cyber::core::sha256_hex(bytes))}});
}

/* Canonical receipt: digest over the object with payload_sha256 removed,
 * then the digest member inserted in sorted position. Plane identity is
 * optional: an empty string omits that member. */
std::string seal(std::string_view gate, std::string_view title, std::string_view status,
                 std::string measured, std::string evidence,
                 std::string_view producer_plane = {}, std::string_view judge_plane = {}) {
    Fields base = {{"evidence", std::move(evidence)},
                   {"gate", quote(gate)},
                   {"measured", std::move(measured)},
                   {"schema", quote(cyber::certify::kReceiptSchema)},
                   {"status", quote(status)},
                   {"title", quote(title)}};
    if (!producer_plane.empty()) base.push_back({"producer_plane", quote(producer_plane)});
    if (!judge_plane.empty()) base.push_back({"judge_plane", quote(judge_plane)});
    const std::string digest = cyber::core::sha256_hex(object(base));
    base.push_back({"payload_sha256", quote(digest)});
    return object(std::move(base));
}

bool write_receipt(const fs::path& dir, std::size_t index, std::string_view status,
                   std::string measured, std::string_view producer_plane = {},
                   std::string_view judge_plane = {}) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) return false;
    const std::string id = kGateIds[index];
    const std::string evidence = evidence_entry(dir, id);
    if (evidence.empty()) return false;
    return write_text(dir / (id + ".json"),
                      seal(id, kGateTitles[index], status, std::move(measured),
                           array({evidence}), producer_plane, judge_plane));
}

bool write_fixture(const fs::path& dir) {
    for (std::size_t i = 0; i < kGateCount; ++i) {
        if (!write_receipt(dir, i, "PASS", measured_for(i))) return false;
    }
    return true;
}

/* --------------------------------------------------------------- reports -- */

CertifyReport certify(const fs::path& root) {
    return cyber::certify::run(Options{root, false, {}});
}

CertifyReport certify_with(const fs::path& root, bool require_fresh_sha,
                           std::int64_t head_commit_time) {
    Options options;
    options.root = root;
    options.require_fresh_sha = require_fresh_sha;
    options.head_commit_time = head_commit_time;
    return cyber::certify::run(options);
}

std::string summary(const CertifyReport& report) {
    std::string out = "passed=" + std::to_string(report.passed) +
                      " failed=" + std::to_string(report.failed) +
                      " nodata=" + std::to_string(report.nodata) +
                      " certified_v1=" + (report.certified_v1 ? "true" : "false");
    for (const auto& entry : report.blocking()) out += " " + entry;
    return out;
}

/* Deterministic artifact age: set both atime and mtime to `epoch`. */
bool set_mtime(const fs::path& path, std::int64_t epoch) {
    struct timespec times[2] = {};
    times[0].tv_sec = static_cast<time_t>(epoch);
    times[1].tv_sec = static_cast<time_t>(epoch);
    return ::utimensat(AT_FDCWD, path.c_str(), times, 0) == 0;
}

/* Gate statuses parsed back out of the human report, in file order. */
std::vector<std::pair<std::string, std::string>> text_gate_statuses(const std::string& text) {
    std::vector<std::pair<std::string, std::string>> out;
    std::size_t position = 0;
    while (position < text.size()) {
        const std::size_t end = text.find('\n', position);
        const std::string line =
            text.substr(position, end == std::string::npos ? std::string::npos : end - position);
        if (!line.empty() && line.front() == '[') {
            const std::size_t close = line.find(']');
            if (close != std::string::npos) {
                const std::size_t id_begin = line.find_first_not_of(' ', close + 1);
                if (id_begin != std::string::npos && id_begin + 3 <= line.size()) {
                    out.emplace_back(line.substr(id_begin, 3), line.substr(1, close - 1));
                }
            }
        }
        if (end == std::string::npos) break;
        position = end + 1;
    }
    return out;
}

/* ----------------------------------------------------------------- tests -- */

void test_full_fixture_is_certified(const fs::path& fixture) {
    const CertifyReport report = certify(fixture);
    EXPECT_D(report.gates.size() == kGateCount, summary(report));
    EXPECT_D(report.certified, summary(report));
    EXPECT_D(report.passed == kGateCount, summary(report));
    EXPECT_D(report.failed == 0, summary(report));
    EXPECT_D(report.nodata == 0, summary(report));
    EXPECT(report.blocking().empty());
    EXPECT(report.gates_sha256.size() == 64);
    EXPECT(report.json.find("\"aggregate\":\"CERTIFIED\"") != std::string::npos);
    EXPECT(std::string(gate_status_name(GateStatus::Pass)) == "PASS");
    EXPECT(std::string(gate_status_name(GateStatus::Fail)) == "FAIL");
    EXPECT(std::string(gate_status_name(GateStatus::NoData)) == "NODATA");
    for (std::size_t i = 0; i < kGateCount; ++i) {
        const auto& gate = report.gates[i];
        EXPECT_D(gate.status == GateStatus::Pass, std::string(kGateIds[i]) + " " + summary(report));
        EXPECT(gate.artifact_present);
        EXPECT(gate.artifact_sha256.size() == 64);
        EXPECT(gate.receipt_sha256.size() == 64);
        EXPECT(gate.failed_checks() == 0);
    }

    /* Deterministic: the same tree yields byte-identical reports. */
    const CertifyReport repeat = certify(fixture);
    EXPECT(repeat.json == report.json);
    EXPECT(repeat.text == report.text);
    EXPECT(repeat.gates_sha256 == report.gates_sha256);
}

void test_deletion_is_exactly_one_nodata(const fs::path& fixture) {
    /* Negative control: an intact tree certifies, so the cases below are not
     * passing merely because everything is NODATA. */
    EXPECT_D(certify(fixture).certified, "control");

    for (std::size_t i = 0; i < kGateCount; ++i) {
        const std::string id = kGateIds[i];
        const fs::path dir = kWork / ("delete_" + id);
        EXPECT_D(copy_tree(fixture, dir), id);
        std::error_code ec;
        const bool removed = fs::remove(dir / (id + ".json"), ec);
        EXPECT_D(removed && !ec, id);

        const CertifyReport report = certify(dir);
        const std::string detail = id + " " + summary(report);
        EXPECT_D(report.gates[i].status == GateStatus::NoData, detail);
        EXPECT_D(report.gates[i].reason.rfind("NODATA:artifact-missing:", 0) == 0, detail);
        EXPECT_D(report.gates[i].reason.find(id) != std::string::npos, detail);
        EXPECT_D(!report.gates[i].artifact_present, detail);
        EXPECT_D(report.nodata == 1, detail);
        EXPECT_D(report.passed == kGateCount - 1, detail);
        EXPECT_D(report.failed == 0, detail);
        EXPECT_D(!report.certified, detail);
        EXPECT_D(report.blocking().size() == 1, detail);
        bool others_pass = true;
        for (std::size_t j = 0; j < kGateCount; ++j) {
            if (j != i && report.gates[j].status != GateStatus::Pass) others_pass = false;
        }
        EXPECT_D(others_pass, detail);
    }
}

void test_tampered_payload_sha256_fails(const fs::path& fixture) {
    /* Control: the intact receipt is PASS. */
    const fs::path clean = kWork / "tamper_control";
    EXPECT(copy_tree(fixture, clean));
    EXPECT(certify(clean).gates[2].status == GateStatus::Pass);

    /* A flipped digest nibble is FAIL, not PASS and not NODATA. */
    const fs::path dir = kWork / "tamper_digest";
    EXPECT(copy_tree(fixture, dir));
    const fs::path target = dir / "G03.json";
    std::string text = read_text(target);
    const std::string needle = "\"payload_sha256\":\"";
    const auto at = text.find(needle);
    EXPECT(at != std::string::npos);
    if (at != std::string::npos) {
        const std::size_t digit = at + needle.size();
        text[digit] = text[digit] == '0' ? '1' : '0';
        EXPECT(write_text(target, text));
    }
    {
        const CertifyReport report = certify(dir);
        EXPECT_D(report.gates[2].status == GateStatus::Fail, summary(report));
        EXPECT_D(report.gates[2].reason.find("sha-mismatch") != std::string::npos,
                 report.gates[2].reason);
        EXPECT_D(report.failed == 1, summary(report));
        EXPECT_D(!report.certified, summary(report));
    }

    /* A measured field edited without re-sealing is the same binding failure. */
    const fs::path dir2 = kWork / "tamper_measured";
    EXPECT(copy_tree(fixture, dir2));
    const fs::path target2 = dir2 / "G03.json";
    std::string text2 = read_text(target2);
    const std::string value = "\"admissible\":28";
    const auto at2 = text2.find(value);
    EXPECT(at2 != std::string::npos);
    if (at2 != std::string::npos) {
        text2.replace(at2, value.size(), "\"admissible\":29");
        EXPECT(write_text(target2, text2));
    }
    {
        const CertifyReport report = certify(dir2);
        EXPECT_D(report.gates[2].status == GateStatus::Fail, summary(report));
        EXPECT_D(report.gates[2].reason.find("sha-mismatch") != std::string::npos,
                 report.gates[2].reason);
    }

    /* Control: the same edit, correctly re-sealed, is PASS -> the FAIL above
     * came from the binding, not from the gate criterion. */
    const fs::path dir3 = kWork / "tamper_resealed";
    EXPECT(write_receipt(dir3, 2, "PASS", measured_g03(29)));
    {
        const CertifyReport report = certify(dir3);
        EXPECT_D(report.gates[2].status == GateStatus::Pass, summary(report));
    }
}

void test_forged_pass_is_rejected() {
    /* Control: 28/30 meets the bar. */
    const fs::path control = kWork / "forged_control";
    EXPECT(write_receipt(control, 2, "PASS", measured_g03(28)));
    EXPECT_D(certify(control).gates[2].status == GateStatus::Pass, "control 28/30");

    /* A correctly sealed PASS whose measured proof misses the bar is FAIL. */
    const fs::path dir = kWork / "forged_pass";
    EXPECT(write_receipt(dir, 2, "PASS", measured_g03(27)));
    const CertifyReport report = certify(dir);
    const std::string detail = summary(report);
    EXPECT_D(report.gates[2].status == GateStatus::Fail, detail);
    EXPECT_D(report.gates[2].reason.rfind("FAIL:", 0) == 0, report.gates[2].reason);
    EXPECT_D(report.gates[2].receipt_sha256.size() == 64, "receipt binding verified");
    EXPECT_D(report.gates[2].failed_checks() >= 1, detail);
    bool admissible_failed = false;
    for (const auto& check : report.gates[2].checks) {
        if (check.name == "admissible" && !check.ok) admissible_failed = true;
    }
    EXPECT_D(admissible_failed, "the failing criterion is named");
    EXPECT_D(report.failed == 1, detail);
    EXPECT_D(!report.certified, detail);
}

void test_nodata_is_never_admissible(const fs::path& fixture) {
    /* Control: a numeric metric is PASS. */
    const fs::path control = kWork / "nodata_control";
    EXPECT(write_receipt(control, 3, "PASS", measured_g04(number(268435455))));
    EXPECT_D(certify(control).gates[3].status == GateStatus::Pass, "control numeric rss");

    /* A NODATA metric string aborts the gate as NODATA even under status PASS;
     * every other gate in the same tree still passes. */
    const fs::path dir = kWork / "nodata_metric";
    EXPECT(copy_tree(fixture, dir));
    EXPECT(write_receipt(dir, 3, "PASS", measured_g04(quote("NODATA:rss-unreadable"))));
    const CertifyReport report = certify(dir);
    EXPECT_D(report.gates[3].status == GateStatus::NoData, summary(report));
    EXPECT(report.gates[3].status != GateStatus::Pass);
    EXPECT_D(report.gates[3].reason == "NODATA:rss-unreadable", report.gates[3].reason);
    EXPECT_D(report.nodata == 1, summary(report));
    EXPECT_D(report.passed == kGateCount - 1, summary(report));
    EXPECT_D(!report.certified, summary(report));
    EXPECT_D(report.blocking().size() == 1, summary(report));

    /* A NODATA status is NODATA, never PASS. */
    const fs::path status_dir = kWork / "nodata_status";
    EXPECT(copy_tree(fixture, status_dir));
    EXPECT(write_receipt(status_dir, 12, "NODATA:no-lsp-receipt", object({})));
    const CertifyReport status_report = certify(status_dir);
    EXPECT_D(status_report.gates[12].status == GateStatus::NoData, summary(status_report));
    EXPECT_D(status_report.gates[12].reason == "NODATA:no-lsp-receipt",
             status_report.gates[12].reason);
    EXPECT_D(status_report.passed == kGateCount - 1, summary(status_report));
    EXPECT_D(status_report.nodata == 1, summary(status_report));
    EXPECT_D(!status_report.certified, summary(status_report));
}

void test_rss_boundary_is_strict() {
    /* Exactly 256 MiB is not "< 256 MiB". */
    const fs::path at = kWork / "rss_at_256mib";
    EXPECT(write_receipt(at, 3, "PASS", measured_g04(number(268435456))));
    const CertifyReport at_report = certify(at);
    EXPECT_D(at_report.gates[3].status == GateStatus::Fail, summary(at_report));
    bool rss_failed = false;
    for (const auto& check : at_report.gates[3].checks) {
        if (check.name == "peak_rss_bytes" && !check.ok) rss_failed = true;
    }
    EXPECT_D(rss_failed, "peak_rss_bytes is the failing criterion");

    /* Negative control: one byte under the bound is PASS. */
    const fs::path under = kWork / "rss_under_256mib";
    EXPECT(write_receipt(under, 3, "PASS", measured_g04(number(268435455))));
    EXPECT_D(certify(under).gates[3].status == GateStatus::Pass, "control 255 MiB + 1");
}

/* G04 accepts only a MEASURED RSS: a fabricated 0 satisfies any upper bound,
 * so it must be refused; a real in-budget sample passes; an over-budget one
 * fails; and a declared provenance must name a real measurement source. */
void test_rss_must_be_measured() {
    const fs::path zero = kWork / "rss_zero";
    EXPECT(write_receipt(zero, 3, "PASS", measured_g04(number(0))));
    const CertifyReport zero_report = certify(zero);
    EXPECT_D(zero_report.gates[3].status == GateStatus::Fail, summary(zero_report));
    EXPECT_D(zero_report.gates[3].status != GateStatus::Pass, "zero RSS is never PASS");
    bool zero_typed = false;
    for (const auto& check : zero_report.gates[3].checks) {
        if (check.name == "peak_rss_bytes" && !check.ok &&
            check.required.find("> 0") != std::string::npos) {
            zero_typed = true;
        }
    }
    EXPECT_D(zero_typed, "zero RSS is refused as unmeasured (> 0)");

    const fs::path measured = kWork / "rss_measured";
    EXPECT(write_receipt(measured, 3, "PASS", measured_g04(number(268435455), "measured")));
    const CertifyReport measured_report = certify(measured);
    EXPECT_D(measured_report.gates[3].status == GateStatus::Pass,
             "measured in-budget RSS passes: " + summary(measured_report));

    const fs::path over = kWork / "rss_over_256mib";
    EXPECT(write_receipt(over, 3, "PASS", measured_g04(number(268435457))));
    EXPECT_D(certify(over).gates[3].status == GateStatus::Fail, "over 256 MiB RSS fails");

    const fs::path guessed = kWork / "rss_bad_source";
    EXPECT(write_receipt(guessed, 3, "PASS", measured_g04(number(1048576), "guessed")));
    EXPECT_D(certify(guessed).gates[3].status == GateStatus::Fail,
             "a non-measurement provenance is refused");
}

void test_clopper_pearson_boundary() {
    const double twenty = clopper_pearson_lower(20, 20, 0.95);
    const double nineteen = clopper_pearson_lower(19, 20, 0.95);
    EXPECT_D(twenty >= 0.85, number(twenty));
    EXPECT_D(twenty < 1.0, number(twenty));
    EXPECT_D(nineteen < 0.85, number(nineteen));
    EXPECT_D(nineteen < twenty, number(nineteen));
    EXPECT(clopper_pearson_lower(0, 10, 0.95) == 0.0);
    const double eight = clopper_pearson_lower(8, 10, 0.95);
    EXPECT_D(eight > 0.4930 && eight < 0.4932, number(eight));
    EXPECT(clopper_pearson_lower(5, 10, 0.95) <= 0.5);

    /* Through the gate: 20/20 is accepted, 19/20 is refused. */
    const fs::path accepted = kWork / "cp_20_of_20";
    EXPECT(write_receipt(accepted, 7, "PASS", measured_g08(20, 20, 1)));
    EXPECT_D(certify(accepted).gates[7].status == GateStatus::Pass, "control 20/20");

    const fs::path refused = kWork / "cp_19_of_20";
    EXPECT(write_receipt(refused, 7, "PASS", measured_g08(19, 20, 0.95)));
    const CertifyReport report = certify(refused);
    const std::string detail = summary(report);
    EXPECT_D(report.gates[7].status == GateStatus::Fail, detail);
    bool cp_failed = false;
    bool consistency_ok = false;
    for (const auto& check : report.gates[7].checks) {
        if (check.name.rfind("clopper_pearson(", 0) == 0 && !check.ok) cp_failed = true;
        if (check.name == "consistency:adjusted_kill_rate" && check.ok) consistency_ok = true;
    }
    EXPECT_D(cp_failed, "the exact CP bound is the failing criterion");
    EXPECT_D(consistency_ok, "the claimed rate is consistent: CP alone refuses 19/20");
    EXPECT_D(!report.certified, detail);
}

/* G03 covers the persisted-receipt canaries named by Plan 30 §12.2, not only
 * the two surface probes: dropping any one of them is a FAIL, never PASS. */
void test_g03_persisted_receipt_canaries() {
    const fs::path control = kWork / "g03_canary_control";
    EXPECT(write_receipt(control, 2, "PASS", measured_g03(28)));
    EXPECT_D(certify(control).gates[2].status == GateStatus::Pass, "control all canaries");

    const char* const canaries[] = {"upgrade.self", "kg.transfer_ledger",
                                    "cognitive.generative_discovery",
                                    "ctl.autonomous_pipeline.run_cycle"};
    for (const char* id : canaries) {
        const fs::path dir = kWork / ("g03_missing_" + std::string(id));
        EXPECT(write_receipt(dir, 2, "PASS", measured_g03_without(id)));
        const CertifyReport report = certify(dir);
        const std::string detail = std::string(id) + " " + summary(report);
        EXPECT_D(report.gates[2].status == GateStatus::Fail, detail);
        bool named = false;
        for (const auto& check : report.gates[2].checks) {
            if (check.name == "capability:" + std::string(id) && !check.ok) named = true;
        }
        EXPECT_D(named, "the missing canary is the failing criterion");
        EXPECT_D(!report.certified, detail);
    }
}

/* The G14 contract count comes from cyber::metrology::kTotalCutwireCount, not
 * from a transcribed constant: the full registry passes, a receipt that
 * declares a stale total (with a matching passed count) is refused on the
 * total, and (registry-1)/registry is refused on the passed count. Every
 * fixture value is derived from the compiled registry, so this test cannot
 * go stale when contracts are added. */
void test_g14_cutwire_registry_boundary() {
    const fs::path full = kWork / "g14_full_registry";
    EXPECT(write_receipt(full, 13, "PASS", measured_g14(kRegistryCutwires, kRegistryCutwires)));
    EXPECT_D(certify(full).gates[13].status == GateStatus::Pass,
             "full registry " + number(kRegistryCutwires) + "/" + number(kRegistryCutwires));

    /* passed == total, but total != registry: only contracts_total can catch
     * it, which is exactly the criterion under test. */
    const double stale_total = kRegistryCutwires - 1;
    const fs::path stale = kWork / "g14_stale_total";
    EXPECT(write_receipt(stale, 13, "PASS", measured_g14(stale_total, stale_total)));
    const CertifyReport stale_report = certify(stale);
    EXPECT_D(stale_report.gates[13].status == GateStatus::Fail, summary(stale_report));
    bool total_failed = false;
    for (const auto& check : stale_report.gates[13].checks) {
        if (check.name == "contracts_total" && !check.ok) total_failed = true;
    }
    EXPECT_D(total_failed, number(stale_total) + "/" + number(stale_total) +
                               " fails on contracts_total (registry mismatch)");

    const fs::path short_one = kWork / "g14_short_one";
    EXPECT(write_receipt(short_one, 13, "PASS",
                         measured_g14(kRegistryCutwires - 1, kRegistryCutwires)));
    const CertifyReport short_report = certify(short_one);
    EXPECT_D(short_report.gates[13].status == GateStatus::Fail, summary(short_report));
    bool passed_failed = false;
    for (const auto& check : short_report.gates[13].checks) {
        if (check.name == "contracts_passed" && !check.ok) passed_failed = true;
    }
    EXPECT_D(passed_failed, number(kRegistryCutwires - 1) + "/" +
                                number(kRegistryCutwires) + " fails on contracts_passed");
}

/* G14's seeded-mutation counts are a measurement, never a transcribed
 * constant: the gate re-derives the exact one-sided 95% Clopper-Pearson lower
 * bound from recall/total and requires it to clear the Plan 30 F02 mutation
 * floor (0.85). */
void test_g14_seeded_mutation_bound() {
    constexpr double kBar = 0.85;
    const double real_cp = clopper_pearson_lower(23, 23, 0.95);
    EXPECT_D(real_cp >= kBar && real_cp < 0.9, number(real_cp));

    /* The real 23/23 artifact passes. */
    const fs::path real = kWork / "g14_mutation_real";
    EXPECT(write_receipt(real, 13, "PASS",
                         measured_g14(kRegistryCutwires, kRegistryCutwires, 23, 23)));
    EXPECT_D(certify(real).gates[13].status == GateStatus::Pass,
             "23/23 passes: " + number(real_cp));

    /* Negative control: a stale but self-consistent 12/12 artifact. The
     * artifact carries no corpus size, so a consumer cannot tell it from a
     * legitimate 12-mutant corpus by content; the exact bound is what refuses
     * it (CP95(12/12) = 0.7791 < 0.85). This is the documented cross-check
     * limit: the producer derives the counts from the recall line, and the
     * consumer can only judge the counts it was handed. */
    const fs::path stale = kWork / "g14_mutation_stale_12";
    EXPECT(write_receipt(stale, 13, "PASS",
                         measured_g14(kRegistryCutwires, kRegistryCutwires, 12, 12)));
    const CertifyReport stale_report = certify(stale);
    EXPECT_D(stale_report.gates[13].status == GateStatus::Fail, summary(stale_report));
    bool bound_failed = false;
    for (const auto& check : stale_report.gates[13].checks) {
        if (check.name.rfind("clopper_pearson(", 0) == 0 && !check.ok) bound_failed = true;
    }
    EXPECT_D(bound_failed, "12/12 is refused on the Clopper-Pearson bound, not a pinned count");
    EXPECT(clopper_pearson_lower(12, 12, 0.95) < kBar);

    /* 11/12 also fails the bound. */
    const fs::path worse = kWork / "g14_mutation_11";
    EXPECT(write_receipt(worse, 13, "PASS",
                         measured_g14(kRegistryCutwires, kRegistryCutwires, 11, 12)));
    EXPECT_D(certify(worse).gates[13].status == GateStatus::Fail, "11/12 fails the bound");

    /* recall > total is never accepted, even if the ratio looks like 1. */
    const fs::path over = kWork / "g14_mutation_over";
    EXPECT(write_receipt(over, 13, "PASS",
                         measured_g14(kRegistryCutwires, kRegistryCutwires, 13, 12)));
    EXPECT_D(certify(over).gates[13].status == GateStatus::Fail, "13/12 is refused");

    /* 0/0 is typed absence, not a vacuous pass and not a generic FAIL. */
    const fs::path empty = kWork / "g14_mutation_empty";
    EXPECT(write_receipt(empty, 13, "PASS",
                         measured_g14(kRegistryCutwires, kRegistryCutwires, 0, 0)));
    const CertifyReport empty_report = certify(empty);
    EXPECT_D(empty_report.gates[13].status == GateStatus::NoData, summary(empty_report));
    EXPECT_D(empty_report.gates[13].reason == "NODATA:seeded-mutation-total-zero",
             empty_report.gates[13].reason);

    /* The rule is value-driven, not a pinned corpus size: 19/19 clears the
     * bound, 18/18 does not. */
    EXPECT(clopper_pearson_lower(19, 19, 0.95) >= kBar);
    EXPECT(clopper_pearson_lower(18, 18, 0.95) < kBar);
}

/* (a) certified_v1 is exactly 14/0/0; a partial aggregate is NOT-CERTIFIED. */
void test_aggregate_contract(const fs::path& fixture) {
    const CertifyReport full = certify(fixture);
    EXPECT_D(full.certified_v1, summary(full));
    EXPECT_D(full.certified == full.certified_v1, summary(full));
    EXPECT(full.json.find("\"certified_v1\":true") != std::string::npos);
    EXPECT(full.text.find("certified_v1=true") != std::string::npos);

    const fs::path dir = kWork / "contract_partial";
    EXPECT(copy_tree(fixture, dir));
    std::error_code ec;
    EXPECT_D(fs::remove(dir / "G09.json", ec) && !ec, "delete G09");
    const CertifyReport partial = certify(dir);
    EXPECT_D(!partial.certified_v1, summary(partial));
    EXPECT_D(!partial.certified, summary(partial));
    EXPECT_D(partial.passed == kGateCount - 1 && partial.failed == 0 && partial.nodata == 1,
             summary(partial));
    EXPECT(partial.json.find("\"aggregate\":\"NOT-CERTIFIED\"") != std::string::npos);
    EXPECT(partial.json.find("\"certified_v1\":false") != std::string::npos);
    EXPECT(partial.text.find("certified_v1=false") != std::string::npos);
}

/* (b) --require-fresh-sha is honored: a PASS older than HEAD is downgraded. */
void test_require_fresh_sha(const fs::path& fixture) {
    /* Flag off: the HEAD time is ignored and the same artifacts still PASS. */
    const CertifyReport ignored = certify_with(fixture, false, 4102444800);
    EXPECT_D(ignored.certified_v1, summary(ignored));

    /* Flag on, HEAD in 2100: every fixture artifact is older. */
    const CertifyReport stale = certify_with(fixture, true, 4102444800);
    EXPECT_D(stale.nodata == kGateCount, summary(stale));
    EXPECT_D(stale.passed == 0 && stale.failed == 0, summary(stale));
    EXPECT_D(!stale.certified_v1, summary(stale));
    bool all_stale = true;
    for (const auto& gate : stale.gates) {
        if (gate.status != GateStatus::NoData || gate.reason != "NODATA:stale-artifact") {
            all_stale = false;
        }
    }
    EXPECT_D(all_stale, "every gate is NODATA:stale-artifact");

    /* Flag on, HEAD at epoch 1: everything is newer, so all 14 PASS. */
    const CertifyReport fresh = certify_with(fixture, true, 1);
    EXPECT_D(fresh.certified_v1, summary(fresh));

    /* Exactly the one stale artifact is downgraded; the other 13 stay PASS. */
    const fs::path dir = kWork / "fresh_mixed";
    EXPECT(copy_tree(fixture, dir));
    EXPECT_D(set_mtime(dir / "G07.json", 1000), "age G07");
    const CertifyReport mixed = certify_with(dir, true, 2000);
    EXPECT_D(mixed.gates[6].status == GateStatus::NoData, summary(mixed));
    EXPECT_D(mixed.gates[6].reason == "NODATA:stale-artifact", mixed.gates[6].reason);
    EXPECT_D(mixed.nodata == 1 && mixed.passed == kGateCount - 1 && !mixed.certified_v1,
             summary(mixed));

    /* mtime == HEAD is not "older than HEAD": it stays PASS. */
    EXPECT_D(set_mtime(dir / "G07.json", 2000), "age G07 to HEAD");
    const CertifyReport equal = certify_with(dir, true, 2000);
    EXPECT_D(equal.certified_v1, summary(equal));

    /* Unresolvable HEAD is typed absence, never an implicit "fresh". */
    const CertifyReport unknown = certify_with(dir, true, -1);
    EXPECT_D(unknown.nodata == kGateCount, summary(unknown));
    bool all_unknown = true;
    for (const auto& gate : unknown.gates) {
        if (gate.reason != "NODATA:head-unknown") all_unknown = false;
    }
    EXPECT_D(all_unknown, "unknown HEAD is NODATA:head-unknown");
    EXPECT_D(!unknown.certified_v1, summary(unknown));
}

/* (c) producer_plane == judge_plane is refused, never counted as PASS. */
void test_producer_is_judge() {
    const fs::path control = kWork / "plane_control";
    EXPECT(write_receipt(control, 2, "PASS", measured_g03(28), "L4_INFERENCE", "L5_VERIFY"));
    EXPECT_D(certify(control).gates[2].status == GateStatus::Pass, "distinct planes PASS");

    const fs::path dir = kWork / "plane_same";
    EXPECT(write_receipt(dir, 2, "PASS", measured_g03(28), "L5_VERIFY", "L5_VERIFY"));
    const CertifyReport report = certify(dir);
    EXPECT_D(report.gates[2].status == GateStatus::Fail, summary(report));
    EXPECT_D(report.gates[2].reason.find("producer-is-judge") != std::string::npos,
             report.gates[2].reason);
    EXPECT_D(report.passed == 0 && report.failed == 1 && !report.certified_v1, summary(report));

    /* Half a plane pair is refused too: identity is all or nothing. */
    const fs::path half = kWork / "plane_half";
    EXPECT(write_receipt(half, 2, "PASS", measured_g03(28), "L4_INFERENCE", {}));
    const CertifyReport half_report = certify(half);
    EXPECT_D(half_report.gates[2].status == GateStatus::Fail, summary(half_report));
    EXPECT_D(half_report.gates[2].reason.find("incomplete-plane-identity") !=
                 std::string::npos,
             half_report.gates[2].reason);
}

/* (d) HMAC signature only when certified; a 1-bit tamper is detected. */
void test_signature(const fs::path& fixture, const fs::path& key_path) {
    const CertifyReport report = certify(fixture);
    EXPECT_D(report.certified_v1, summary(report));
    EXPECT_D(report.signature.present, report.signature.status);
    EXPECT_D(report.signature.status == "SIGNED", report.signature.status);
    EXPECT_D(report.signature.payload_sha256.size() == 64, "payload digest emitted");
    EXPECT(report.json.find("\"status\":\"SIGNED\"") != std::string::npos);

    EXPECT_D(cyber::auth::verify_envelope(report.signature.envelope) ==
                 cyber::auth::VerifyOutcome::Verified,
             "intact signature verifies");

    /* One flipped bit in the signed payload is detected. */
    cyber::auth::SignedEnvelope payload_tamper = report.signature.envelope;
    EXPECT_D(!payload_tamper.canonical_payload.empty(), "signed payload present");
    if (!payload_tamper.canonical_payload.empty()) {
        payload_tamper.canonical_payload[0] =
            static_cast<char>(payload_tamper.canonical_payload[0] ^ 0x01);
    }
    EXPECT_D(cyber::auth::verify_envelope(payload_tamper) ==
                 cyber::auth::VerifyOutcome::Tampered,
             "1-bit payload tamper detected");

    /* One flipped bit in the MAC is detected. */
    cyber::auth::SignedEnvelope mac_tamper = report.signature.envelope;
    EXPECT_D(!mac_tamper.hmac_sha256_hex.empty(), "MAC present");
    if (!mac_tamper.hmac_sha256_hex.empty()) {
        mac_tamper.hmac_sha256_hex[0] = mac_tamper.hmac_sha256_hex[0] == '0' ? '1' : '0';
    }
    EXPECT_D(cyber::auth::verify_envelope(mac_tamper) ==
                 cyber::auth::VerifyOutcome::Tampered,
             "1-bit MAC tamper detected");

    /* Partial aggregate: explicitly unsigned, no MAC material at all. */
    const fs::path dir = kWork / "signature_partial";
    EXPECT(copy_tree(fixture, dir));
    std::error_code ec;
    EXPECT_D(fs::remove(dir / "G02.json", ec) && !ec, "delete G02");
    const CertifyReport partial = certify(dir);
    EXPECT_D(!partial.certified_v1, summary(partial));
    EXPECT_D(!partial.signature.present, partial.signature.status);
    EXPECT_D(partial.signature.status == "UNSIGNED:not-certified", partial.signature.status);
    EXPECT(partial.signature.envelope.hmac_sha256_hex.empty());
    EXPECT(partial.signature.payload_sha256.empty());
    EXPECT(partial.json.find("\"present\":false") != std::string::npos);

    /* Certified but no usable key: the verdict stands, the receipt is not
     * silently signed. It says UNSIGNED:<reason> instead. */
    const fs::path absent_key = kWork / "absent.key";
    ::setenv("CYBER_OPERATOR_KEY_FILE", absent_key.c_str(), 1);
    const CertifyReport keyless = certify(fixture);
    ::setenv("CYBER_OPERATOR_KEY_FILE", key_path.c_str(), 1);
    EXPECT_D(keyless.certified_v1, summary(keyless));
    EXPECT_D(!keyless.signature.present, keyless.signature.status);
    EXPECT_D(keyless.signature.status.rfind("UNSIGNED:", 0) == 0, keyless.signature.status);
}

/* (e) JSON and text agree exactly: counts, aggregate and per-gate statuses. */
void expect_json_text_agreement(const CertifyReport& report) {
    const auto parsed = cyber::json::parse(report.json);
    EXPECT_D(parsed.ok, "machine report parses");

    std::string aggregate;
    bool certified_v1 = false;
    double passed = -1;
    double failed = -1;
    double nodata = -1;
    const bool fields =
        parsed.ok &&
        cyber::json::read_string(parsed.value, "aggregate", &aggregate) &&
        cyber::json::read_bool(parsed.value, "certified_v1", &certified_v1) &&
        cyber::json::read_number(parsed.value, "passed", &passed) &&
        cyber::json::read_number(parsed.value, "failed", &failed) &&
        cyber::json::read_number(parsed.value, "nodata", &nodata);
    EXPECT_D(fields, "aggregate fields present");
    EXPECT_D(aggregate == (report.certified_v1 ? "CERTIFIED" : "NOT-CERTIFIED"), aggregate);
    EXPECT_D(certified_v1 == report.certified_v1, aggregate);
    EXPECT_D(passed == static_cast<double>(report.passed), aggregate);
    EXPECT_D(failed == static_cast<double>(report.failed), aggregate);
    EXPECT_D(nodata == static_cast<double>(report.nodata), aggregate);

    const cyber::json::Value* gates = parsed.ok ? parsed.value.find("gates") : nullptr;
    EXPECT_D(gates != nullptr && gates->kind == cyber::json::Value::Kind::Array,
             "gates array present");
    const auto text_statuses = text_gate_statuses(report.text);
    EXPECT_D(text_statuses.size() == report.gates.size(), "one text line per gate");
    if (gates != nullptr && gates->kind == cyber::json::Value::Kind::Array) {
        EXPECT_D(gates->items.size() == report.gates.size(), "one JSON entry per gate");
        for (std::size_t i = 0; i < report.gates.size() && i < gates->items.size(); ++i) {
            std::string id;
            std::string status;
            const bool ok = cyber::json::read_string(gates->items[i], "id", &id) &&
                            cyber::json::read_string(gates->items[i], "status", &status);
            EXPECT_D(ok, "gate entry fields");
            EXPECT_D(id == report.gates[i].id, id);
            EXPECT_D(status == gate_status_name(report.gates[i].status), status);
            EXPECT_D(i < text_statuses.size() && text_statuses[i].first == report.gates[i].id,
                     "text gate order");
            EXPECT_D(i < text_statuses.size() &&
                         text_statuses[i].second == gate_status_name(report.gates[i].status),
                     "text gate status");
        }
    }

    /* The human counts line repeats the JSON counters verbatim. */
    EXPECT(report.text.find("(passed=" + std::to_string(report.passed) +
                            " failed=" + std::to_string(report.failed) +
                            " nodata=" + std::to_string(report.nodata) + ")") !=
           std::string::npos);
}

void test_json_text_agree(const fs::path& fixture) {
    /* All PASS: the aggregate is CERTIFIED. */
    expect_json_text_agreement(certify(fixture));

    /* Mixed PASS/NODATA: one receipt removed. */
    const fs::path partial_dir = kWork / "agree_partial";
    EXPECT(copy_tree(fixture, partial_dir));
    std::error_code ec;
    EXPECT_D(fs::remove(partial_dir / "G01.json", ec) && !ec, "delete G01");
    const CertifyReport partial = certify(partial_dir);
    EXPECT_D(partial.nodata == 1, summary(partial));
    expect_json_text_agreement(partial);

    /* Mixed PASS/FAIL: a sealed PASS whose measured proof misses the bar. */
    const fs::path fail_dir = kWork / "agree_fail";
    EXPECT(copy_tree(fixture, fail_dir));
    EXPECT(write_receipt(fail_dir, 2, "PASS", measured_g03(27)));
    const CertifyReport failed = certify(fail_dir);
    EXPECT_D(failed.failed == 1, summary(failed));
    expect_json_text_agreement(failed);
}

/* REQ-31-13: the HEAD freshness probe is a shell-mediated spawn. Its child
 * must not inherit a parent SKIP_* escape hatch, while a control variable
 * survives. A fake git on PATH records the environment it was given. */
void test_head_probe_is_sanitized(const fs::path& fixture) {
    std::error_code ec;
    fs::create_directories(fixture / ".git", ec);
    const fs::path bin = kWork / "fake_git_bin";
    fs::create_directories(bin, ec);
    const fs::path log = kWork / "head_probe_env.txt";
    fs::remove(log, ec);
    {
        std::ofstream out(bin / "git", std::ios::binary | std::ios::trunc);
        out << "#!/bin/sh\nenv > '" << log.string() << "'\necho 1700000000\nexit 0\n";
    }
    EXPECT(::chmod((bin / "git").c_str(), 0755) == 0);

    const char* old_path = std::getenv("PATH");
    const std::string saved_path = old_path != nullptr ? old_path : "";
    ::setenv("PATH", (bin.string() + ":" + saved_path).c_str(), 1);
    ::setenv("SKIP_FOO", "1", 1);
    ::setenv("W7_CONTROL", "present", 1);

    Options options;
    options.root = fixture;
    options.require_fresh_sha = true;
    (void)run(options);

    ::unsetenv("SKIP_FOO");
    ::unsetenv("W7_CONTROL");
    ::setenv("PATH", saved_path.c_str(), 1);

    std::string child_env;
    {
        std::ifstream in(log);
        child_env.assign(std::istreambuf_iterator<char>(in),
                         std::istreambuf_iterator<char>());
    }
    EXPECT_D(!child_env.empty(), "the fake git child ran");
    EXPECT_D(child_env.rfind("SKIP_FOO=", 0) != 0 &&
                  child_env.find("\nSKIP_FOO=") == std::string::npos,
              "SKIP_FOO is absent from the git child env");
    EXPECT_D(child_env.find("W7_CONTROL=present") != std::string::npos,
              "the control variable survives");
    fs::remove(fixture / ".git", ec);
}

/* The producer's honesty floor, checked from the receipts it writes: a gate it
 * reports as NODATA/FAIL must never carry a PASS status, and every PASS must be
 * bound to the current HEAD and to a real, non-empty primary artifact. One
 * PASS-capable gate (G03) is fed a real artifact; the other thirteen have no
 * artifacts and must stay typed absence. */
void test_producer_never_seals_nodata_as_pass() {
    namespace receipts = cyber::certify::receipts;
    std::error_code ec;
    const fs::path base = kWork / "producer_head";
    fs::remove_all(base, ec);
    const fs::path artifacts = base / "artifacts";
    const fs::path root = base / "root";
    fs::create_directories(artifacts / "G03", ec);
    fs::create_directories(root, ec);
    EXPECT(write_text(artifacts / "G03" / "self_check.json", measured_g03(28)));

    const fs::path repo = find_repo_root();
    receipts::ProduceOptions options;
    options.repo_root = repo.empty() ? base : repo;
    options.artifacts = artifacts;
    options.root = root;
    const receipts::ProduceReport report = receipts::produce(options);
    EXPECT_D(report.produced == kGateCount, report.text);

    const std::string head = git_head_sha(repo);
    bool saw_pass = false;
    for (const receipts::GateOutcome& gate : report.gates) {
        const std::string text = read_text(root / (gate.id + ".json"));
        const auto parsed = cyber::json::parse(text);
        EXPECT_D(parsed.ok, gate.id + " receipt parses");
        if (!parsed.ok) continue;
        std::string status;
        std::string head_sha;
        std::string artifact_path;
        EXPECT_D(cyber::json::read_string(parsed.value, "status", &status),
                 gate.id + " receipt has a status");
        (void)cyber::json::read_string(parsed.value, "head_sha", &head_sha);
        (void)cyber::json::read_string(parsed.value, "artifact_path", &artifact_path);

        if (gate.status == "PASS") {
            saw_pass = true;
            EXPECT_D(status == "PASS", gate.id + " PASS receipt: " + status);
            if (!head.empty()) {
                EXPECT_D(head_sha == head,
                         gate.id + " head_sha=" + head_sha + " HEAD=" + head);
            } else {
                EXPECT_D(!head_sha.empty() && head_sha.rfind("NODATA:", 0) != 0,
                         gate.id + " head_sha is typed, never blank: " + head_sha);
            }
            struct stat st {};
            EXPECT_D(!artifact_path.empty() && ::stat(artifact_path.c_str(), &st) == 0 &&
                         st.st_size > 0,
                     gate.id + " artifact exists and is non-empty: " + artifact_path);
        } else {
            EXPECT_D(status.rfind("NODATA:", 0) == 0 || status.rfind("FAIL:", 0) == 0,
                     gate.id + " non-PASS is typed, not PASS: " + status);
            EXPECT_D(status != "PASS", gate.id + " NODATA gate emitted PASS");
        }
    }
    EXPECT_D(saw_pass, "at least one gate produced a real PASS");
}

}  // namespace

int main() {
    std::error_code ec;
    fs::remove_all(kWork, ec);
    fs::create_directories(kWork, ec);
    if (ec) {
        std::fprintf(stderr, "cannot create %s: %s\n", kWork.string().c_str(),
                     ec.message().c_str());
        return 1;
    }

    /* A fixture operator key outside the repository tree (mode 0600), so the
     * signature path is exercised for real and the key is never committed. */
    const fs::path key_path = kWork / "operator.key";
    const bool key_ok = write_text(key_path, std::string(64, 'a') + "\n") &&
                        ::chmod(key_path.c_str(), 0600) == 0;
    EXPECT_D(key_ok, "fixture operator key written");
    if (key_ok) ::setenv("CYBER_OPERATOR_KEY_FILE", key_path.c_str(), 1);

    const fs::path fixture = kWork / "fixture";
    const bool fixture_ok = write_fixture(fixture);
    EXPECT_D(fixture_ok, "14 receipts written");

    if (fixture_ok) {
        test_full_fixture_is_certified(fixture);
        test_deletion_is_exactly_one_nodata(fixture);
        test_tampered_payload_sha256_fails(fixture);
        test_aggregate_contract(fixture);
        test_require_fresh_sha(fixture);
        test_head_probe_is_sanitized(fixture);
        test_json_text_agree(fixture);
        if (key_ok) test_signature(fixture, key_path);
    }
    test_forged_pass_is_rejected();
    test_producer_is_judge();
    if (fixture_ok) test_nodata_is_never_admissible(fixture);
    test_rss_boundary_is_strict();
    test_rss_must_be_measured();
    test_clopper_pearson_boundary();
    test_g14_cutwire_registry_boundary();
    test_g14_seeded_mutation_bound();
    test_g03_persisted_receipt_canaries();
    test_producer_never_seals_nodata_as_pass();

    std::printf("TEST_CERTIFY_V1 checks=%d failures=%d\n", checks, failures);
    if (failures != 0) return 1;
    fs::remove_all(kWork, ec);
    return 0;
}
