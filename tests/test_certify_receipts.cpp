/*
 * test_certify_receipts.cpp - the certify_v1 receipt producer, public API.
 *
 * The producer is the honest counterpart of the aggregator: it derives every
 * `measured` field from raw gate artifacts and hands the sealed candidate to
 * certify::run(). Each group pairs a positive case with a negative control:
 *
 *   1. all raw artifacts             -> 14 receipts, aggregator CERTIFIED;
 *   2. delete G07/merge_queue.json   -> exactly G07 NODATA, NOT-CERTIFIED;
 *   3. failing ASan log             -> G02 FAIL, receipt status never PASS;
 *   4. pre-existing fixture receipt -> refused and replaced by NODATA;
 *   4b. fixture handed in as artifact -> refused, never trusted;
 *   5. failing command              -> FAIL overrides the artifact value;
 *   6. missing command              -> NODATA:command-missing, never PASS;
 *   7. producer_cli --produce       -> rc=0 and the aggregate certifies.
 *
 * Fixtures are raw gate artifacts (rc files, sanitizer JSON, self-check JSON,
 * time(1) RSS logs, mutation counts, ...), never sealed receipts with
 * hardcoded measured values. Work happens under a per-pid temp directory,
 * rebuilt from scratch on every run: no clock, no randomness, no network.
 */

#include "cyber/certify_receipts.hpp"
#include "cyber/certify_v1.hpp"
#include "cyber/certify_v2.hpp"
#include "cyber/contracts.hpp"
#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <unistd.h>
#include <utime.h>

namespace fs = std::filesystem;
using cyber::certify::receipts::CommandSpec;
using cyber::certify::receipts::ProduceOptions;
using cyber::certify::receipts::ProduceReport;

namespace {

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

void write_text(const fs::path& path, std::string_view text) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::string fixture_receipt_text(const std::string& gate) {
    const std::string content = "evidence for " + gate + "\n";
    const std::string body =
        "{\"schema\":\"certify_v1_gate.v1\",\"gate\":\"" + gate +
        "\",\"title\":\"fixture\",\"status\":\"PASS\",\"measured\":{},"
        "\"evidence\":[{\"path\":\"" +
        gate + ".evidence.txt\",\"sha256\":\"" +
        cyber::core::sha256_hex(content) + "\"}]}";
    const auto parsed = cyber::json::parse(body);
    if (!parsed.ok) return {};
    return cyber::certify::receipts::seal_gate_receipt(parsed.value);
}

void write_gate_fixture(const fs::path& root, const std::string& gate) {
    write_text(root / (gate + ".evidence.txt"), "evidence for " + gate + "\n");
    write_text(root / (gate + ".json"), fixture_receipt_text(gate));
}

const std::string kHexA(64, 'a');

void write_all_artifacts(const fs::path& root) {
    /* G01 */
    write_text(root / "G01/make.rc", "0\n");
    write_text(root / "G01/cmake.rc", "0\n");
    write_text(root / "G01/repro_a.sha256", kHexA + "\n");
    write_text(root / "G01/repro_b.sha256", kHexA + "\n");
    write_text(root / "G01/elf_gate.json", "{\"banned_nist_nsa_symbols\":0}\n");
    /* G02 */
    write_text(root / "G02/asan.json", "{\"exit\":0,\"leaks\":0,\"ub_reports\":0}\n");
    write_text(root / "G02/tsan.json", "{\"exit\":0,\"data_races\":0}\n");
    write_text(root / "G02/ab_ba.json", "{\"caught\":true}\n");
    /* G03 */
    write_text(root / "G03/self_check.json",
               "{\"ok\":true,\"total\":30,\"admissible\":28,\"nodata\":2,\"failures\":[],"
               "\"capabilities\":["
               "{\"id\":\"surface.self_check\",\"state\":\"Exercised\","
               "\"evidence\":\"Exercised\",\"probe\":\"pass\",\"probe_kind\":\"Canary\"},"
               "{\"id\":\"surface.mcp_server\",\"state\":\"Observed\","
               "\"evidence\":\"Observed\",\"probe\":\"pass\",\"probe_kind\":\"Behaviour\"},"
               "{\"id\":\"upgrade.self\",\"state\":\"Observed\","
               "\"evidence\":\"Observed\",\"probe\":\"pass\",\"probe_kind\":\"Canary\"},"
               "{\"id\":\"kg.transfer_ledger\",\"state\":\"Observed\","
               "\"evidence\":\"Observed\",\"probe\":\"pass\",\"probe_kind\":\"Canary\"},"
               "{\"id\":\"cognitive.generative_discovery\",\"state\":\"Exercised\","
               "\"evidence\":\"Exercised\",\"probe\":\"pass\",\"probe_kind\":\"Canary\"},"
               "{\"id\":\"ctl.autonomous_pipeline.run_cycle\",\"state\":\"Observed\","
               "\"evidence\":\"Observed\",\"probe\":\"pass\",\"probe_kind\":\"Canary\"}]}\n");
    /* G04 */
    write_text(root / "G04/ingest.json",
               "{\"raw_json_blob_rows\":0,\"year_58000_timestamps\":0,\"secret_reads\":0,"
               "\"incremental_sync_ms\":10,\"fts5_query_ok\":true}\n");
    write_text(root / "G04/rss.txt", "Maximum resident set size (kbytes): 1024\n");
    /* G05 */
    write_text(root / "G05/architecture_ledger.db", "SQLite format 3\0ledger");
    write_text(root / "G05/research.json",
               "{\"llm_first_proposals\":3,\"pipe_collisions\":0,\"goals_dispatched\":2}\n");
    write_text(root / "G05/injection.json", "{\"paraphrased_injection_blocked\":true}\n");
    /* G06 */
    write_text(root / "G06/provider.json",
               "{\"llm_sites_via_provider_pool\":7,\"sibling_retry_verified\":true}\n");
    write_text(root / "G06/lmstudio.json", "{\"resident_lmstudio_models\":1}\n");
    write_text(root / "G06/lockouts.json",
               "{\"sleep_zone_lockout_verified\":true,"
               "\"thermal_lockout_76c_verified\":true,"
               "\"rung3_zero_llm_ops_verified\":true}\n");
    /* G07 */
    write_text(root / "G07/act.json",
               "{\"multi_file_act_verified\":true,\"shadow_worktree_isolated\":true,"
               "\"ast_lock_s_sig_x_body_concurrent\":true}\n");
    write_text(root / "G07/merge_queue.json",
               "{\"merge_queue_commits\":8,\"git_index_lock_errors\":0}\n");
    /* G08 */
    write_text(root / "G08/seals.json", "{\"p6_sealed_receipts\":3}\n");
    write_text(root / "G08/calibration.json", "{\"verifier_power_score\":0.67}\n");
    write_text(root / "G08/mutation.json",
               "{\"mutants_killed\":20,\"mutants_reachable\":20}\n");
    write_text(root / "G08/hmac.json",
               "{\"hmac_signatures_valid\":true,\"producer_plane_ne_judge_plane\":true}\n");
    /* G09 */
    write_text(root / "G09/upgrade.json",
               "{\"sovereignty_legs_passed\":4,\"abi_torn_wal_fuzz_passed\":true,"
               "\"handoff_checkpoint_present\":true,\"exit_code\":42,"
               "\"boot_canary_passed\":true,\"lkg_restore_byte_identical\":true}\n");
    /* G10 */
    write_text(root / "G10/cockpit.json",
               "{\"spsc_frames_streamed\":64,\"avalonia_live_unfocused\":true}\n");
    write_text(root / "G10/visionqa.json",
               "{\"headless_visionqa_live_passed\":true,"
               "\"headless_visionqa_empty_negative_failed\":true}\n");
    write_text(root / "G10/cyberui.json",
               "{\"cyberui_parity_cases\":400,\"cyberui_allocs_per_frame\":0}\n");
    /* G11 */
    write_text(root / "G11/chat.json",
               "{\"model_turn_not_wired_count\":0,\"grounded_chat_turns\":2,"
               "\"conductor_intents_consumed\":true}\n");
    write_text(root / "G11/mcp.json",
               "{\"mcp_live_spsc_ring\":true,\"mcp_harness_chat_processed\":true}\n");
    /* G12 */
    write_text(root / "G12/model_lab.json",
               "{\"model_lab_holdout_bpb\":1.5,\"model_lab_untrained_control_bpb\":2.0}\n");
    write_text(root / "G12/proof.json",
               "{\"z3_valid_identity_proved\":true,\"z3_n25_refuted\":true,"
               "\"n18_dimensional_mismatch_rejected\":true}\n");
    write_text(root / "G12/dims.json",
               "{\"effective_dim_2d\":2.0,\"effective_dim_3d\":3.0}\n");
    /* G13 */
    write_text(root / "G13/lsp.json", "{\"lsp_langs\":6,\"lsp_child_rss_bytes\":1048576}\n");
    write_text(root / "G13/promotion.json", "{\"name_only_main_promotions\":0}\n");
    write_text(root / "G13/linear_gate.json", "{\"linear_work_gate_passed\":true}\n");
    write_text(root / "G13/ymm.json", "{\"scalar_ymm_instructions\":0}\n");
    write_text(root / "G13/entropy.json", "{\"built_only_module_count\":0}\n");
    /* G14 */
    write_text(root / "G14/hostile.json", "{\"hostile_redteam_exit\":0}\n");
    /* The cut-wire registry is the authority for the contract count: a
     * transcribed constant silently rots when a plan adds cut-wires. */
    const std::string contracts =
        std::to_string(cyber::metrology::kTotalCutwireCount);
    write_text(root / "G14/contracts.json",
               "{\"contracts_passed\":" + contracts +
                   ",\"contracts_total\":" + contracts +
                   ",\"contracts_fresh_sha\":true}\n");
    /* The seeded-mutation corpus is measured at run time (12 modelled mutants
     * plus the real source-level mutants); this fixture mirrors the artifact
     * the producer currently emits (23/23, CP95 0.8778766 >= 0.85). The gate
     * derives the bound from the counts, so the exact size is not a threshold. */
    write_text(root / "G14/seeded_mutation.json",
               "{\"seeded_mutation_recall\":23,\"seeded_mutation_total\":23,"
               "\"mutation_false_positives\":0}\n");
}

void copy_tree(const fs::path& from, const fs::path& to) {
    std::error_code ec;
    fs::remove_all(to, ec);
    fs::copy(from, to, fs::copy_options::recursive, ec);
}

const cyber::certify::receipts::GateOutcome* find_gate(const ProduceReport& report,
                                                       const std::string& id) {
    for (const auto& gate : report.gates) {
        if (gate.id == id) return &gate;
    }
    return nullptr;
}

std::string read_text(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

/* Backdate an artifact so the fresh-SHA guard has a deterministic stale input. */
bool set_mtime_epoch(const fs::path& path, long when) {
    struct utimbuf times {};
    times.actime = when;
    times.modtime = when;
    return ::utime(path.c_str(), &times) == 0;
}

bool is_hex64(const std::string& text) {
    if (text.size() != 64) return false;
    for (const char c : text) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

/* Flip one hex digit of the declared payload digest (a receipt-tamper control). */
std::string tamper_digest(std::string text) {
    const std::string marker = "\"payload_sha256\":\"";
    const std::size_t at = text.find(marker);
    if (at == std::string::npos) return {};
    const std::size_t pos = at + marker.size();
    if (pos >= text.size()) return {};
    text[pos] = text[pos] == '0' ? '1' : '0';
    return text;
}

bool is_git_object_id(const std::string& text) {
    if (text.size() != 40 && text.size() != 64) return false;
    for (const char c : text) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

/* Walk up from the current directory to a checkout, so the HEAD-dependent
 * assertions are deterministic wherever the test binary is invoked from. */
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

/* Run `to` as the working directory for the HEAD probe of certify-v2. */
struct ScopedCwd {
    explicit ScopedCwd(const fs::path& to) {
        if (to.empty()) return;
        std::error_code ec;
        previous_ = fs::current_path(ec);
        if (ec) return;
        fs::current_path(to, ec);
        if (ec) previous_.clear();
    }
    ~ScopedCwd() {
        if (previous_.empty()) return;
        std::error_code ec;
        fs::current_path(previous_, ec);
    }
    ScopedCwd(const ScopedCwd&) = delete;
    ScopedCwd& operator=(const ScopedCwd&) = delete;
    fs::path previous_;
};

/* 13: every receipt records its HEAD and primary artifact; an empty artifact
 *     never seals a PASS; and certify-v2 consumes the record honestly
 *     (fresh = PASS, stale = NODATA:artifact-stale, legacy/forged = typed
 *     NODATA, never a crash and never PASS). */
void test_head_and_artifact_binding(const fs::path& base, const fs::path& artifacts) {
    const fs::path repo = find_repo_root();
    const fs::path root = base / "root_head_binding";
    ProduceOptions options;
    options.repo_root = repo.empty() ? base : repo;
    options.artifacts = artifacts;
    options.root = root;
    const ProduceReport report = cyber::certify::receipts::produce(options);
    EXPECT_D(report.certified, report.text);

    const auto parsed = cyber::json::parse(read_text(root / "G01.json"));
    std::string head_sha;
    std::string artifact_path;
    std::string artifact_sha;
    double head_epoch = 0;
    double artifact_mtime = 0;
    const bool fields =
        parsed.ok && cyber::json::read_string(parsed.value, "head_sha", &head_sha) &&
        cyber::json::read_number(parsed.value, "head_epoch_s", &head_epoch) &&
        cyber::json::read_string(parsed.value, "artifact_path", &artifact_path) &&
        cyber::json::read_string(parsed.value, "artifact_sha256", &artifact_sha) &&
        cyber::json::read_number(parsed.value, "artifact_mtime_s", &artifact_mtime);
    EXPECT_D(fields, "receipt carries the head/artifact binding");
    if (!repo.empty()) {
        EXPECT_D(is_git_object_id(head_sha), head_sha);
        EXPECT_D(head_epoch > 0, head_sha);
    } else {
        EXPECT_D(head_sha == "NODATA:head-unknown", head_sha);
    }
    EXPECT_D(artifact_path.find("G01/make.rc") != std::string::npos, artifact_path);
    EXPECT_D(artifact_sha == cyber::core::sha256_hex(read_text(artifacts / "G01/make.rc")),
             artifact_sha);
    EXPECT_D(artifact_mtime > 0, artifact_path);

    /* An empty primary artifact can never seal a PASS. */
    {
        const fs::path empty_inputs = base / "artifacts_empty_input";
        copy_tree(artifacts, empty_inputs);
        write_text(empty_inputs / "G03/self_check.json", std::string());
        ProduceOptions empty;
        empty.repo_root = options.repo_root;
        empty.artifacts = empty_inputs;
        empty.root = base / "root_empty_input";
        const ProduceReport empty_report = cyber::certify::receipts::produce(empty);
        const auto* gate = find_gate(empty_report, "G03");
        EXPECT_D(gate != nullptr && gate->status == "NODATA",
                 gate == nullptr ? "no gate" : gate->status + " " + gate->reason);
        EXPECT_D(gate != nullptr && gate->reason.find("artifact-empty") != std::string::npos,
                 gate == nullptr ? "no gate" : gate->reason);
    }

    /* Consumption by the certify-v2 fresh-HEAD guard. */
    ScopedCwd cwd(repo);
    const auto consume = [](const fs::path& receipt, std::int64_t head_epoch) {
        cyber::metrology::CertifyV2Options v2;
        v2.gates = {{"G01", "receipt-head", {"/bin/true"}, receipt.string()}};
        v2.require_fresh_head = true;
        v2.head_epoch_s = head_epoch;
        const cyber::metrology::CertifyV2Report consumed =
            cyber::metrology::run_certify_v2(v2);
        return consumed.results.empty() ? std::string("no result")
                                        : consumed.results[0].status;
    };

    /* Control: the fresh receipt at its own HEAD is PASS. */
    if (!repo.empty()) {
        const std::string fresh = consume(root / "G01.json", 1);
        EXPECT_D(fresh == "PASS", fresh);
    }

    /* A receipt older than HEAD is NODATA:artifact-stale, never PASS. */
    {
        const fs::path stale = base / "receipt_stale.json";
        EXPECT(fs::copy_file(root / "G01.json", stale,
                             fs::copy_options::overwrite_existing));
        EXPECT(set_mtime_epoch(stale, 1000));
        const std::string status = consume(stale, 2000);
        EXPECT_D(status == "NODATA:artifact-stale", status);
    }

    /* A legacy receipt without head_sha is typed NODATA, never a crash/PASS. */
    {
        const fs::path legacy = base / "receipt_legacy.json";
        write_text(legacy,
                   "{\"schema\":\"certify_v1_gate.v1\",\"gate\":\"G01\","
                   "\"status\":\"PASS\",\"measured\":{},\"payload_sha256\":\"\"}\n");
        const std::string status = consume(legacy, 1);
        EXPECT_D(status.rfind("NODATA:", 0) == 0, status);
        if (!repo.empty()) EXPECT_D(status == "NODATA:head-mismatch", status);
    }

    /* Negative control: a fabricated head_sha that is not HEAD is rejected. */
    {
        const fs::path forged = base / "receipt_forged.json";
        std::string text = read_text(root / "G01.json");
        const std::string marker = "\"head_sha\":\"";
        const std::size_t at = text.find(marker);
        EXPECT(at != std::string::npos);
        if (at != std::string::npos) {
            const std::size_t begin = at + marker.size();
            const std::size_t end = text.find('"', begin);
            std::string fabricated = text.substr(begin, end - begin);
            for (char& c : fabricated) c = c == 'f' ? 'e' : 'f';
            text.replace(begin, end - begin, fabricated);
            write_text(forged, text);
            EXPECT(fs::exists(forged));
            const std::string status = consume(forged, 1);
            EXPECT_D(status.rfind("NODATA:", 0) == 0, status);
            if (!repo.empty()) EXPECT_D(status == "NODATA:head-mismatch", status);
        }
    }
}

}  // namespace

int main() {
    std::error_code ec;
    const fs::path base = fs::temp_directory_path(ec) /
                          ("cyber_certify_receipts_" +
                           std::to_string(static_cast<long long>(::getpid())));
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);

    const fs::path artifacts = base / "artifacts";
    write_all_artifacts(artifacts);

    /* 1: all real artifacts -> 14 receipts the aggregator certifies. */
    {
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = artifacts;
        options.root = base / "root_all";
        const ProduceReport report = cyber::certify::receipts::produce(options);
        const auto aggregate = cyber::certify::run(
            cyber::certify::Options{options.root, false, {}});
        EXPECT_D(report.certified && aggregate.certified,
                 report.text + " aggregate=" + aggregate.text);
        EXPECT(report.passed == 14 && report.failed == 0 && report.nodata == 0);
        EXPECT(aggregate.passed == 14 && aggregate.failed == 0 && aggregate.nodata == 0);
        EXPECT(aggregate.gates.size() == 14);
        /* Every one of the 14 receipts is SHA-bound: the declared payload
         * digest is 64 hex and equals the aggregator's re-derived digest, and
         * every evidence entry carries a 64-hex digest. */
        for (std::size_t i = 0; i < aggregate.gates.size(); ++i) {
            const auto& gate = aggregate.gates[i];
            char id[16];
            std::snprintf(id, sizeof(id), "G%02d", static_cast<int>(i) + 1);
            EXPECT_D(gate.id == id, gate.id);
            EXPECT_D(gate.status == cyber::certify::GateStatus::Pass, gate.id);
            EXPECT_D(is_hex64(gate.receipt_sha256), gate.id + " receipt_sha256");
            EXPECT_D(is_hex64(gate.artifact_sha256), gate.id + " artifact_sha256");
            const fs::path receipt = options.root / (gate.id + ".json");
            EXPECT_D(fs::exists(receipt), receipt.string());
            const auto parsed = cyber::json::parse(read_text(receipt));
            std::string declared;
            EXPECT_D(parsed.ok &&
                         cyber::json::read_string(parsed.value, "payload_sha256", &declared) &&
                         is_hex64(declared) && declared == gate.receipt_sha256,
                     gate.id + " payload_sha256");
            const cyber::json::Value* evidence =
                parsed.ok ? parsed.value.find("evidence") : nullptr;
            EXPECT_D(evidence != nullptr && !evidence->items.empty(), gate.id + " evidence");
            if (evidence != nullptr) {
                for (const auto& item : evidence->items) {
                    std::string sha;
                    EXPECT_D(cyber::json::read_string(item, "sha256", &sha) && is_hex64(sha),
                             gate.id + " evidence sha256");
                }
            }
        }
    }

    /* 2: delete one artifact -> that gate is NODATA and the aggregate is not
     *    certified. */
    {
        const fs::path partial = base / "artifacts_missing";
        copy_tree(artifacts, partial);
        fs::remove(partial / "G07/merge_queue.json", ec);
        EXPECT(!ec);
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = partial;
        options.root = base / "root_missing";
        const ProduceReport report = cyber::certify::receipts::produce(options);
        const auto* gate = find_gate(report, "G07");
        const auto aggregate = cyber::certify::run(
            cyber::certify::Options{options.root, false, {}});
        EXPECT_D(gate != nullptr && gate->status == "NODATA",
                 gate == nullptr ? "no gate" : gate->reason);
        EXPECT_D(!report.certified && !aggregate.certified && aggregate.nodata == 1,
                 report.text);
        EXPECT(report.passed == 13 && report.nodata == 1);
        EXPECT(aggregate.passed == 13 && aggregate.failed == 0);
        /* The persisted receipt says NODATA, never PASS, and the aggregator
         * keeps it as typed absence. */
        const auto sealed = cyber::json::parse(read_text(options.root / "G07.json"));
        std::string status;
        EXPECT_D(sealed.ok &&
                     cyber::json::read_string(sealed.value, "status", &status) &&
                     status.rfind("NODATA:", 0) == 0,
                 sealed.ok ? status : "unparseable receipt");
        EXPECT_D(aggregate.gates[6].status == cyber::certify::GateStatus::NoData,
                 aggregate.gates[6].reason);
    }

    /* 2b: an empty root has no prerequisites at all: 14 typed NODATA, never a
     *     zero and never PASS. */
    {
        ProduceOptions options;
        options.repo_root = base;
        options.root = base / "root_empty";
        const ProduceReport report = cyber::certify::receipts::produce(options);
        EXPECT(report.gates.size() == 14);
        EXPECT(report.produced == 14 && report.passed == 0 && report.failed == 0 &&
               report.nodata == 14);
        EXPECT(!report.certified);
        for (const auto& gate : report.gates) {
            EXPECT_D(gate.status == "NODATA", gate.id + " " + gate.status);
            EXPECT_D(gate.reason.rfind("NODATA:", 0) == 0, gate.id + " " + gate.reason);
            EXPECT_D(is_hex64(gate.receipt_sha256), gate.id + " receipt sha");
        }
        const auto aggregate =
            cyber::certify::run(cyber::certify::Options{options.root, false, {}});
        EXPECT(aggregate.nodata == 14 && aggregate.passed == 0 && !aggregate.certified);
    }

    /* 2c: re-producing one gate over an already certified root must not claim
     *     CERTIFIED from the other 13 stale receipts. */
    {
        const fs::path root = base / "root_only";
        ProduceOptions full;
        full.repo_root = base;
        full.artifacts = artifacts;
        full.root = root;
        const ProduceReport all = cyber::certify::receipts::produce(full);
        EXPECT(all.certified);
        EXPECT(cyber::certify::run(cyber::certify::Options{root, false, {}}).certified);
        ProduceOptions one = full;
        one.only = {"G01"};
        const ProduceReport partial = cyber::certify::receipts::produce(one);
        EXPECT_D(!partial.certified, partial.text);
        EXPECT(partial.passed == 1 && partial.failed == 0 && partial.nodata == 0);
        /* The on-disk aggregate is still green: the guard, not the aggregate,
         * is what fails closed. */
        EXPECT(cyber::certify::run(cyber::certify::Options{root, false, {}}).certified);
    }

    /* 3: a failing test log yields FAIL, never PASS. */
    {
        const fs::path failing = base / "artifacts_failing";
        copy_tree(artifacts, failing);
        write_text(failing / "G02/asan.json",
                   "{\"exit\":1,\"leaks\":2,\"ub_reports\":1}\n");
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = failing;
        options.root = base / "root_failing";
        const ProduceReport report = cyber::certify::receipts::produce(options);
        const auto* gate = find_gate(report, "G02");
        EXPECT_D(gate != nullptr && gate->status == "FAIL",
                 gate == nullptr ? "no gate" : gate->reason);
        EXPECT(report.failed >= 1 && !report.certified);
        const auto parsed = cyber::json::parse(
            read_text(options.root / "G02.json"));
        std::string status;
        EXPECT(parsed.ok && cyber::json::read_string(parsed.value, "status", &status) &&
               status != "PASS");
        const auto aggregate =
            cyber::certify::run(cyber::certify::Options{options.root, false, {}});
        EXPECT(aggregate.failed == 1 && aggregate.passed == 13 && !aggregate.certified);
    }

    /* 3b: a candidate the aggregator rejects is rewritten to FAIL, never left
     *     as a PASS receipt. */
    {
        const fs::path weak = base / "artifacts_weak";
        copy_tree(artifacts, weak);
        /* A receipt claiming zero provider sites is self-contradictory: the
         * pre-Plan-31 magic constant 7 is not the rule any more, but the
         * measured count must still be positive. */
        write_text(weak / "G06/provider.json",
                   "{\"llm_sites_via_provider_pool\":0,\"sibling_retry_verified\":true}\n");
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = weak;
        options.root = base / "root_weak";
        const ProduceReport report = cyber::certify::receipts::produce(options);
        const auto* gate = find_gate(report, "G06");
        EXPECT_D(gate != nullptr && gate->status == "FAIL",
                 gate == nullptr ? "no gate" : gate->status + " " + gate->reason);
        EXPECT_D(gate != nullptr &&
                     gate->reason.find("llm_sites_via_provider_pool") != std::string::npos,
                 gate == nullptr ? "no gate" : gate->reason);
        const auto parsed = cyber::json::parse(read_text(options.root / "G06.json"));
        std::string status;
        EXPECT(parsed.ok && cyber::json::read_string(parsed.value, "status", &status) &&
               status.rfind("FAIL", 0) == 0);
        const auto aggregate =
            cyber::certify::run(cyber::certify::Options{options.root, false, {}});
        EXPECT(aggregate.failed == 1 && !aggregate.certified);
    }

    /* 3c: a zero-denominator prerequisite is typed NODATA in `measured`, never
     *     a numeric 0 that could be mistaken for a measurement. */
    {
        const fs::path degenerate = base / "artifacts_degenerate";
        copy_tree(artifacts, degenerate);
        write_text(degenerate / "G08/mutation.json",
                   "{\"mutants_killed\":0,\"mutants_reachable\":0}\n");
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = degenerate;
        options.root = base / "root_degenerate";
        const ProduceReport report = cyber::certify::receipts::produce(options);
        const auto* gate = find_gate(report, "G08");
        EXPECT_D(gate != nullptr && gate->status == "NODATA",
                 gate == nullptr ? "no gate" : gate->status + " " + gate->reason);
        const auto parsed = cyber::json::parse(read_text(options.root / "G08.json"));
        const cyber::json::Value* measured =
            parsed.ok ? parsed.value.find("measured") : nullptr;
        const cyber::json::Value* rate =
            measured != nullptr ? measured->find("adjusted_kill_rate") : nullptr;
        EXPECT_D(rate != nullptr && rate->kind == cyber::json::Value::Kind::String &&
                     rate->text.rfind("NODATA:", 0) == 0,
                 rate == nullptr ? "no rate" : rate->text);
    }

    /* 4: an existing aggregator self-test fixture receipt is refused (and is
     *    replaced by NODATA, never trusted). */
    {
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = artifacts;
        options.root = base / "root_fixture";
        std::string why;
        write_gate_fixture(options.root, "G03");
        EXPECT(cyber::certify::receipts::is_self_test_fixture_receipt(
            options.root / "G03.json", &why));
        const ProduceReport report = cyber::certify::receipts::produce(options);
        const auto* gate = find_gate(report, "G03");
        EXPECT_D(gate != nullptr && gate->status == "NODATA" &&
                     gate->reason.find("refused-self-test-fixture") != std::string::npos,
                 gate == nullptr ? "no gate" : gate->status + " " + gate->reason);
        EXPECT(!cyber::certify::receipts::is_self_test_fixture_receipt(
            options.root / "G03.json"));
        const auto aggregate = cyber::certify::run(
            cyber::certify::Options{options.root, false, {}});
        EXPECT(!aggregate.certified);
    }

    /* 4b: a self-test fixture handed in as a raw artifact is refused. */
    {
        const fs::path poisoned = base / "artifacts_fixture";
        copy_tree(artifacts, poisoned);
        write_gate_fixture(poisoned / "G06", "G06");
        fs::copy(poisoned / "G06/G06.json", poisoned / "G06/provider.json",
                 fs::copy_options::overwrite_existing, ec);
        EXPECT(!ec);
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = poisoned;
        options.root = base / "root_fixture_input";
        const ProduceReport report = cyber::certify::receipts::produce(options);
        const auto* gate = find_gate(report, "G06");
        EXPECT_D(gate != nullptr && gate->status == "NODATA" &&
                     gate->reason.find("refused-self-test-fixture") != std::string::npos,
                 gate == nullptr ? "no gate" : gate->status + " " + gate->reason);
    }

    /* 5: a command that fails overrides the artifact value and yields FAIL. */
    {
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = artifacts;
        options.root = base / "root_command_fail";
        options.run_commands = true;
        CommandSpec spec;
        spec.argv = {"/bin/false"};
        spec.evidence_name = "false.log";
        spec.measured_key = "asan_exit";
        options.commands["G02"].push_back(spec);
        const ProduceReport report = cyber::certify::receipts::produce(options);
        const auto* gate = find_gate(report, "G02");
        EXPECT_D(gate != nullptr && gate->status == "FAIL",
                 gate == nullptr ? "no gate" : gate->reason);
    }

    /* 6: a missing command is typed absence, not FAIL-as-PASS. */
    {
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = artifacts;
        options.root = base / "root_command_missing";
        options.run_commands = true;
        CommandSpec spec;
        spec.argv = {"/nonexistent/cyber-gate-binary"};
        spec.evidence_name = "missing.log";
        options.commands["G09"].push_back(spec);
        const ProduceReport report = cyber::certify::receipts::produce(options);
        const auto* gate = find_gate(report, "G09");
        EXPECT_D(gate != nullptr && gate->status == "NODATA" &&
                     gate->reason.find("command-missing") != std::string::npos,
                 gate == nullptr ? "no gate" : gate->status + " " + gate->reason);
    }

    /* 7: the producer CLI entry point seals and certifies a full artifact set. */
    {
        const fs::path root = base / "root_cli";
        std::vector<std::string> args = {
            "cyber", "--produce", "--root", root.string(),
            "--artifacts", artifacts.string(), "--repo", base.string(), "--json"};
        std::vector<char*> argv;
        for (auto& item : args) argv.push_back(item.data());
        const int rc = cyber::certify::receipts::producer_cli(
            static_cast<int>(argv.size()), argv.data());
        EXPECT_D(rc == 0, std::to_string(rc));
        const auto aggregate = cyber::certify::run(
            cyber::certify::Options{root, false, {}});
        EXPECT(aggregate.certified);
    }

    /* 8: the composite is SHA-bound. Corrupting one evidence artifact, or one
     *    receipt's declared digest, flips CERTIFIED -> FAIL; restoring the
     *    evidence restores the composite. */
    {
        const fs::path root = base / "root_tamper";
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = artifacts;
        options.root = root;
        const ProduceReport report = cyber::certify::receipts::produce(options);
        EXPECT(report.certified);

        const fs::path ledger = root / "G05" / "ledger";
        EXPECT(fs::exists(ledger));
        const std::string original = read_text(ledger);
        EXPECT(!original.empty());
        std::string flipped = original;
        if (!flipped.empty()) flipped[0] = flipped[0] == 'X' ? 'Y' : 'X';
        write_text(ledger, flipped);
        const auto tampered =
            cyber::certify::run(cyber::certify::Options{root, false, {}});
        EXPECT(!tampered.certified && tampered.failed == 1);
        EXPECT_D(tampered.gates[4].status == cyber::certify::GateStatus::Fail &&
                     tampered.gates[4].reason.find("evidence-sha-mismatch") !=
                         std::string::npos,
                 tampered.gates[4].reason);

        write_text(ledger, original);
        EXPECT(cyber::certify::run(cyber::certify::Options{root, false, {}}).certified);

        const fs::path receipt = root / "G07.json";
        const std::string tampered_receipt = tamper_digest(read_text(receipt));
        EXPECT(!tampered_receipt.empty());
        write_text(receipt, tampered_receipt);
        const auto digest_tampered =
            cyber::certify::run(cyber::certify::Options{root, false, {}});
        EXPECT(!digest_tampered.certified && digest_tampered.failed == 1);
        EXPECT_D(digest_tampered.gates[6].status == cyber::certify::GateStatus::Fail &&
                     digest_tampered.gates[6].reason.find("sha-mismatch") != std::string::npos,
                 digest_tampered.gates[6].reason);
    }

    /* 9: Immutable Floor F01. Every emitted receipt declares two distinct
     *    planes; a self-graded producer refuses every gate and writes no
     *    receipt at all. */
    {
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = artifacts;
        options.root = base / "root_planes";
        options.only = {"G01"};
        const ProduceReport report = cyber::certify::receipts::produce(options);
        EXPECT_D(report.certified == false && report.passed == 1, report.text);
        const auto parsed = cyber::json::parse(read_text(options.root / "G01.json"));
        std::string producer_plane;
        std::string judge_plane;
        EXPECT_D(parsed.ok &&
                     cyber::json::read_string(parsed.value, "producer_plane", &producer_plane) &&
                     cyber::json::read_string(parsed.value, "judge_plane", &judge_plane) &&
                     !producer_plane.empty() && !judge_plane.empty() &&
                     producer_plane != judge_plane,
                 producer_plane + " vs " + judge_plane);
    }
    {
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = artifacts;
        options.root = base / "root_self_graded";
        options.judge_plane = options.producer_plane;
        const ProduceReport report = cyber::certify::receipts::produce(options);
        EXPECT_D(report.produced == 0 && report.passed == 0 && report.nodata == 14,
                 report.text);
        for (const auto& gate : report.gates) {
            EXPECT_D(gate.status == "NODATA", gate.id + " " + gate.status);
            EXPECT_D(gate.reason.find("producer-is-judge") != std::string::npos,
                     gate.id + " " + gate.reason);
        }
        EXPECT(!fs::exists(options.root / "G01.json"));
    }
    /* 9b: the aggregator refuses a PASS receipt that graded itself, and the
     *     untampered control certifies. */
    {
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = artifacts;
        options.root = base / "root_self_graded_receipt";
        const ProduceReport report = cyber::certify::receipts::produce(options);
        EXPECT(report.certified);
        const fs::path receipt = options.root / "G01.json";
        const auto parsed = cyber::json::parse(read_text(receipt));
        EXPECT(parsed.ok);
        if (parsed.ok) {
            cyber::json::Value document = parsed.value;
            std::string producer_plane;
            EXPECT(cyber::json::read_string(document, "producer_plane", &producer_plane));
            for (auto& field : document.fields) {
                if (field.first == "judge_plane") field.second.text = producer_plane;
            }
            write_text(receipt, cyber::certify::receipts::seal_gate_receipt(document));
            const auto aggregate =
                cyber::certify::run(cyber::certify::Options{options.root, false, {}});
            EXPECT(!aggregate.certified && aggregate.failed == 1);
            EXPECT_D(aggregate.gates[0].status == cyber::certify::GateStatus::Fail &&
                         aggregate.gates[0].reason.find("producer-is-judge") !=
                             std::string::npos,
                     aggregate.gates[0].reason);
        }
    }

    /* 10: Fresh-SHA guard. An artifact older than HEAD is stale -> NODATA,
     *     never PASS; the same artifact is accepted when the guard is off. */
    {
        const fs::path stale = base / "artifacts_stale";
        copy_tree(artifacts, stale);
        EXPECT(set_mtime_epoch(stale / "G01/make.rc", 1000000));

        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = stale;
        options.root = base / "root_stale";
        options.require_fresh = true;
        options.head_epoch_s = 2000000;
        const ProduceReport report = cyber::certify::receipts::produce(options);
        const auto* gate = find_gate(report, "G01");
        EXPECT_D(gate != nullptr && gate->status == "NODATA" &&
                     gate->reason.find("stale-artifact") != std::string::npos,
                 gate == nullptr ? "no gate" : gate->status + " " + gate->reason);
        EXPECT_D(report.passed == 13 && report.nodata == 1 && !report.certified,
                 report.text);

        ProduceOptions control = options;
        control.root = base / "root_stale_control";
        control.require_fresh = false;
        EXPECT_D(cyber::certify::receipts::produce(control).certified, "control");

        ProduceOptions no_head = options;
        no_head.root = base / "root_stale_no_head";
        no_head.head_epoch_s = 0;
        const ProduceReport absent = cyber::certify::receipts::produce(no_head);
        const auto* absent_gate = find_gate(absent, "G01");
        EXPECT_D(absent_gate != nullptr && absent_gate->status == "NODATA" &&
                     absent_gate->reason.find("head-epoch-unavailable") != std::string::npos,
                 absent_gate == nullptr ? "no gate" : absent_gate->reason);
    }

    /* 11: The command runner really spawns a child (posix_spawn path) and
     *     captures its stdout as sealed evidence. */
    {
        ProduceOptions options;
        options.repo_root = base;
        options.artifacts = artifacts;
        options.root = base / "root_spawn";
        options.run_commands = true;
        CommandSpec spec;
        spec.argv = {"/bin/sh", "-c", "printf spawn-marker; exit 0"};
        spec.evidence_name = "spawn.log";
        options.commands["G02"].push_back(spec);
        const ProduceReport report = cyber::certify::receipts::produce(options);
        EXPECT_D(report.certified, report.text);
        const std::string log = read_text(options.root / "G02/spawn.log");
        EXPECT_D(log.find("spawn-marker") != std::string::npos, log);
        EXPECT_D(log.find("# exit: 0") != std::string::npos, log);
    }

    /* 12: the sealed digest binds exactly the canonical body it covers: a
     *     stale payload_sha256 is replaced (never trusted) and re-sealing the
     *     sealed document is byte-identical (no second digest layer). */
    {
        cyber::json::Value document;
        document.kind = cyber::json::Value::Kind::Object;
        cyber::json::Value gate;
        gate.kind = cyber::json::Value::Kind::String;
        gate.text = "G01";
        document.fields.emplace_back("gate", gate);
        cyber::json::Value stale;
        stale.kind = cyber::json::Value::Kind::String;
        stale.text = std::string(64, '0');
        document.fields.emplace_back("payload_sha256", stale);

        const std::string sealed = cyber::certify::receipts::seal_gate_receipt(document);
        const auto parsed = cyber::json::parse(sealed);
        std::string declared;
        EXPECT(parsed.ok &&
               cyber::json::read_string(parsed.value, "payload_sha256", &declared));
        EXPECT_D(declared != std::string(64, '0'), "a stale digest must be replaced");
        cyber::json::Value body;
        body.kind = cyber::json::Value::Kind::Object;
        if (parsed.ok) {
            for (const auto& field : parsed.value.fields) {
                if (field.first != "payload_sha256") body.fields.push_back(field);
            }
        }
        EXPECT_D(declared == cyber::core::sha256_hex(
                                 cyber::certify::receipts::canonical_json(body)),
                 "payload_sha256 is sha256 of the canonical body");
        EXPECT_D(parsed.ok &&
                     cyber::certify::receipts::canonical_json(parsed.value) == sealed,
                 "the sealed receipt is canonical");
        EXPECT_D(cyber::certify::receipts::seal_gate_receipt(parsed.value) == sealed,
                 "re-sealing is idempotent");
    }

    test_head_and_artifact_binding(base, artifacts);

    std::printf("CERTIFY_RECEIPTS_TEST checks=%d failures=%d\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
