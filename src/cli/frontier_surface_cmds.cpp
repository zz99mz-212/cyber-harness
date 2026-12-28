#include "cyber/frontier_surface_cmds.hpp"

#include "cyber/belief_state.hpp"
#include "cyber/bridge_certify.hpp"
#include "cyber/bridge_elicitation.hpp"
#include "cyber/bridge_judge.hpp"
#include "cyber/ccx_pool.hpp"
#include "cyber/cellular_sheaf.hpp"
#include "cyber/clause_repair.hpp"
#include "cyber/conformal_q32.hpp"
#include "cyber/context_manager.hpp"
#include "cyber/conversation.hpp"
#include "cyber/core.hpp"
#include "cyber/coverage_stop.hpp"
#include "cyber/dimensionality_geometry.hpp"
#include "cyber/dual_supervisor.hpp"
#include "cyber/embedding_bridge.hpp"
#include "cyber/energy_verifier.hpp"
#include "cyber/experiment_receipt.hpp"
#include "cyber/experiment_validation.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/frontier_ctqw.hpp"
#include "cyber/frontier_dm_vne.hpp"
#include "cyber/frontier_lorentz_index.hpp"
#include "cyber/frontier_planner.hpp"
#include "cyber/frontier_sb_qubo.hpp"
#include "cyber/frontier_tempering.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/git_harness_dag.hpp"
#include "cyber/homeostatic_governor.hpp"
#include "cyber/hybrid_model_router.hpp"
#include "cyber/knowledge_mobilizer.hpp"
#include "cyber/llama_bridge.hpp"
#include "cyber/model_router.hpp"
#include "cyber/model_tuning.hpp"
#include "cyber/physics.hpp"
#include "cyber/physics_latent/syntergic_field.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/rd_experiment_loop.hpp"
#include "cyber/reason/discovery_engines.hpp"
#include "cyber/reason/perspective_synth.hpp"
#include "cyber/reason/reasoning_engine.hpp"
#include "cyber/reason/relation_vocab.hpp"
#include "cyber/recursive_engine.hpp"
#include "cyber/scanner_gate.hpp"
#include "cyber/specialist_bridge.hpp"
#include "cyber/tournament.hpp"
#include "cyber/workflow_engine.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <numeric>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace cyber::cli {
namespace {

std::string json_esc(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string qstr(std::string_view s) {
    return "\"" + json_esc(s) + "\"";
}

std::string fmt_double(double v, int prec = 6) {
    if (std::isnan(v)) return "null";
    if (std::isinf(v)) return v > 0 ? "\"inf\"" : "\"-inf\"";
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(prec) << v;
    return oss.str();
}

bool read_file_text(const fs::path& p, std::string& out) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

struct CommonArgs {
    std::string sub;
    std::string db_path;
    std::string model_id = "default-local";
    std::string kind = "procrustes";
    std::string anchors_path;
    std::string workflow_id = "W-01";
    std::string subject;
    std::string repo_path = ".";
    std::string algo = "DM-VNE";
    std::string ablate;
    std::string config_path = "config/providers.toml";
    std::string task_class = "code_edit";
    std::string receipt_path;
    std::string input_path;
    std::string query;
    std::string arch;
    std::string workload = "chat_fast";
    std::string kv_type = "q8_0";
    double      weights_gb = 0.0;
    bool        has_weights_gb = false;
    double      vram_gb = 0.0;
    bool        has_vram_gb = false;
    uint32_t    max_ctx = 32768u;
    bool        truncated = false;
    bool        oom = false;
    bool        rate_limited = false;
    double      latency_ms = 0.0;
    double      vram_used_gb = 0.0;
    uint64_t    budget = 256;
    bool        privacy_strict = false;
    bool        json = false;
    std::string err;

    /* cyber route select */
    uint32_t    hour = 0;
    bool        has_hour = false;
    uint32_t    prompt_tokens = 512;
    uint32_t    output_tokens = 256;
    uint32_t    hops = 0;
    uint32_t    sheaf_h1 = 0;
    bool        confidential = false;
    bool        zdr_cloud = false;
    bool        prev_verifier_failed = false;
    bool        prev_verifier_passed = false;
    std::string provider;
    std::string endpoint;
    std::string small_model = "cyber-llama-small";
    std::string large_model = "cyber-llama-large";
    std::string cloud_provider;
    uint64_t    kv_bytes_per_token = 0;
    bool        has_kv_bytes = false;

    /* cyber experiment evaluate */
    std::string matched_control;
    std::string hypothesis_id = "H-CLI-EVAL";
    std::string knob_name = "hybrid_router";
    std::string family = "cli_fixture";
    uint32_t    trials = 20;
    uint32_t    min_trials = 20;
    uint32_t    max_truncated = 0;
    double      min_lift_pp = 2.0;
    double      kill_line_pp = -5.0;
    double      e_threshold = 10.0;

    /* cyber validate */
    std::string exp_id;
    std::string prereg_file;
    std::string canary_id;
    std::string replication_level;
    std::string replicator_id;
    std::string out_path;
    bool        all = false;
    bool        live = false;
    bool        mutations = false;
    /* Plan 38 replication evidence (CLI flags; all default absent/false). */
    std::string parent_host_id;
    std::string host_id;
    std::string parent_build_sha256;
    std::string build_sha256;
    std::string parent_judge_sha256;
    std::string judge_sha256;
    uint32_t    external_task_count = 0;
    bool        agrees_in_ci = false;
    bool        external_tasks_post_cutoff = false;
    bool        mechanism_check_pass = false;
    bool        negative_results_logged = false;

    /* cyber geometry */
    std::string geom_in_path;
    std::string geom_op_path;
    uint32_t    geom_rows = 0;
    bool        geom_has_rows = false;
    uint32_t    geom_cols = 0;
    bool        geom_has_cols = false;
    uint32_t    geom_k = 0;
    bool        geom_has_k = false;
    uint32_t    geom_split = 0;
    bool        geom_has_split = false;
    uint32_t    geom_seed = 0;
    bool        geom_has_seed = false;
    bool        geom_open = false;

    /* Plan 39 bridge wiring flags (additive; defaults preserve prior CLI). */
    std::string producer_plane;
    std::string judge_plane;
    std::string cal_sha;
    std::string panel_path;
    std::string task_sha;
    std::string control_id;
    std::string domain;
    std::string claim_json;
    std::string kv_blob;
    std::string kv_prefix;
    std::string kv_model_sha;
    std::string kv_cal_sha;
    std::string kv_parent;
    uint32_t    kv_segments = 1;
    bool        has_kv_segments = false;
    uint64_t    kv_byte_size = 0;
    bool        has_kv_byte_size = false;
    bool        kv_bos_pos_zero = true;
    uint64_t    gallery_max_ticks = 0;
    uint64_t    gallery_tick_ms = 1000;
    double      decode_ms = 0.0;

    /* Plan 39 GitHarness DAG surface flags (additive). */
    std::string dag_mode = "talker";
    std::string dag_phase = "PH0";
    std::string dag_kind = "turn";
    std::string dag_provenance = "system";
    std::string dag_parents;
    std::string dag_payload = "{}";
    bool        has_dag_payload = false;
    std::string dag_content;
    bool        has_dag_content = false;
    std::string dag_reason;
    bool        has_dag_reason = false;
    std::string dag_receipt_sha;
    std::string dag_verdict;
    std::string dag_belief_diff_sha;
    std::string dag_hypothesis_id;
};

CommonArgs parse_args(int argc, char** argv, bool expect_sub,
                      std::string* second_sub = nullptr) {
    CommonArgs a;
    int i = 2;
    if (expect_sub && i < argc && argv[i][0] != '-') {
        a.sub = argv[i++];
        if (second_sub != nullptr && i < argc && argv[i][0] != '-') {
            *second_sub = argv[i++];
        }
    }
    for (; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        auto need_val = [&](std::string& dst) -> bool {
            if (i + 1 >= argc) {
                a.err = std::string("missing value for ") + std::string(arg);
                return false;
            }
            dst = argv[++i];
            return true;
        };
        if (arg == "--json") {
            a.json = true;
        } else if (arg == "--privacy-strict") {
            a.privacy_strict = true;
        } else if (arg == "--db") {
            if (!need_val(a.db_path)) return a;
        } else if (arg == "--model") {
            if (!need_val(a.model_id)) return a;
        } else if (arg == "--kind") {
            if (!need_val(a.kind)) return a;
            a.dag_kind = a.kind;
        } else if (arg == "--anchors") {
            if (!need_val(a.anchors_path)) return a;
        } else if (arg == "--id") {
            if (!need_val(a.workflow_id)) return a;
        } else if (arg == "--budget") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const unsigned long long val = std::strtoull(raw.c_str(), &end, 10);
            if (end == raw.c_str() || (end && *end != '\0')) {
                a.err = "invalid --budget value: " + raw;
                return a;
            }
            a.budget = static_cast<uint64_t>(val);
        } else if (arg == "--subject") {
            if (!need_val(a.subject)) return a;
        } else if (arg == "--repo") {
            if (!need_val(a.repo_path)) return a;
        } else if (arg == "--algo") {
            if (!need_val(a.algo)) return a;
        } else if (arg == "--ablate") {
            if (!need_val(a.ablate)) return a;
        } else if (arg == "--config") {
            if (!need_val(a.config_path)) return a;
        } else if (arg == "--task") {
            if (!need_val(a.task_class)) return a;
        } else if (arg == "--receipt") {
            if (!need_val(a.receipt_path)) return a;
        } else if (arg == "--input") {
            if (!need_val(a.input_path)) return a;
        } else if (arg == "--query") {
            if (!need_val(a.query)) return a;
        } else if (arg == "--arch") {
            if (!need_val(a.arch)) return a;
        } else if (arg == "--workload") {
            if (!need_val(a.workload)) return a;
        } else if (arg == "--kv") {
            if (!need_val(a.kv_type)) return a;
        } else if (arg == "--truncated") {
            a.truncated = true;
        } else if (arg == "--oom") {
            a.oom = true;
        } else if (arg == "--rate-limited") {
            a.rate_limited = true;
        } else if (arg == "--weights-gb" || arg == "--vram-gb" ||
                   arg == "--latency-ms" || arg == "--vram-used-gb") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const double val = std::strtod(raw.c_str(), &end);
            if (end == raw.c_str() || (end && *end != '\0') || !std::isfinite(val) || val < 0.0) {
                a.err = "invalid " + std::string(arg) + " value: " + raw;
                return a;
            }
            if (arg == "--weights-gb") {
                a.weights_gb = val;
                a.has_weights_gb = true;
            } else if (arg == "--vram-gb") {
                a.vram_gb = val;
                a.has_vram_gb = true;
            } else if (arg == "--latency-ms") {
                a.latency_ms = val;
            } else {
                a.vram_used_gb = val;
            }
        } else if (arg == "--max-ctx") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const unsigned long long val = std::strtoull(raw.c_str(), &end, 10);
            if (end == raw.c_str() || (end && *end != '\0') || val == 0ULL ||
                val > static_cast<unsigned long long>(UINT32_MAX)) {
                a.err = "invalid --max-ctx value: " + raw;
                return a;
            }
            a.max_ctx = static_cast<uint32_t>(val);
        } else if (arg == "--hour" || arg == "--prompt-tokens" || arg == "--core-tokens" ||
                   arg == "--output-tokens" ||
                   arg == "--hops" || arg == "--sheaf-h1" || arg == "--trials" ||
                   arg == "--min-trials" || arg == "--max-truncated") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const unsigned long long val = std::strtoull(raw.c_str(), &end, 10);
            if (raw.empty() || raw[0] == '-' || end == raw.c_str() ||
                (end && *end != '\0') ||
                val > static_cast<unsigned long long>(UINT32_MAX)) {
                a.err = "invalid " + std::string(arg) + " value: " + raw;
                return a;
            }
            const uint32_t v32 = static_cast<uint32_t>(val);
            if (arg == "--hour") {
                if (v32 > 23u) {
                    a.err = "invalid --hour value (expected 0-23): " + raw;
                    return a;
                }
                a.hour = v32;
                a.has_hour = true;
            } else if (arg == "--prompt-tokens" || arg == "--core-tokens") {
                a.prompt_tokens = v32;
            } else if (arg == "--output-tokens") {
                a.output_tokens = v32;
            } else if (arg == "--hops") {
                a.hops = v32;
            } else if (arg == "--sheaf-h1") {
                a.sheaf_h1 = v32;
            } else if (arg == "--trials") {
                a.trials = v32;
            } else if (arg == "--min-trials") {
                a.min_trials = v32;
            } else {
                a.max_truncated = v32;
            }
        } else if (arg == "--kv-bytes-per-token") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const unsigned long long val = std::strtoull(raw.c_str(), &end, 10);
            if (raw.empty() || raw[0] == '-' || end == raw.c_str() ||
                (end && *end != '\0')) {
                a.err = "invalid --kv-bytes-per-token value: " + raw;
                return a;
            }
            a.kv_bytes_per_token = static_cast<uint64_t>(val);
            a.has_kv_bytes = true;
        } else if (arg == "--min-lift-pp" || arg == "--kill-line-pp" ||
                   arg == "--e-threshold") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const double val = std::strtod(raw.c_str(), &end);
            if (end == raw.c_str() || (end && *end != '\0') || !std::isfinite(val)) {
                a.err = "invalid " + std::string(arg) + " value: " + raw;
                return a;
            }
            if (arg == "--min-lift-pp") {
                a.min_lift_pp = val;
            } else if (arg == "--kill-line-pp") {
                a.kill_line_pp = val;
            } else {
                a.e_threshold = val;
            }
        } else if (arg == "--confidential") {
            a.confidential = true;
        } else if (arg == "--zdr-cloud") {
            a.zdr_cloud = true;
        } else if (arg == "--prev-verifier-failed") {
            a.prev_verifier_failed = true;
        } else if (arg == "--prev-verifier-passed") {
            a.prev_verifier_passed = true;
        } else if (arg == "--provider") {
            if (!need_val(a.provider)) return a;
        } else if (arg == "--endpoint") {
            if (!need_val(a.endpoint)) return a;
        } else if (arg == "--small-model") {
            if (!need_val(a.small_model)) return a;
        } else if (arg == "--large-model") {
            if (!need_val(a.large_model)) return a;
        } else if (arg == "--cloud-provider") {
            if (!need_val(a.cloud_provider)) return a;
        } else if (arg == "--matched-control") {
            if (!need_val(a.matched_control)) return a;
        } else if (arg == "--hypothesis-id") {
            if (!need_val(a.hypothesis_id)) return a;
            a.dag_hypothesis_id = a.hypothesis_id;
        } else if (arg == "--knob") {
            if (!need_val(a.knob_name)) return a;
        } else if (arg == "--family") {
            if (!need_val(a.family)) return a;
        } else if (arg == "--exp") {
            if (!need_val(a.exp_id)) return a;
        } else if (arg == "--file") {
            if (!need_val(a.prereg_file)) return a;
        } else if (arg == "--out") {
            if (!need_val(a.out_path)) return a;
        } else if (arg == "--in") {
            if (!need_val(a.geom_in_path)) return a;
        } else if (arg == "--op") {
            if (!need_val(a.geom_op_path)) return a;
        } else if (arg == "--open") {
            a.geom_open = true;
        } else if (arg == "--rows" || arg == "--cols" || arg == "--k" ||
                   arg == "--split" || arg == "--seed") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const unsigned long long val = std::strtoull(raw.c_str(), &end, 10);
            if (raw.empty() || raw[0] == '-' || end == raw.c_str() ||
                (end && *end != '\0') ||
                val > static_cast<unsigned long long>(UINT32_MAX)) {
                a.err = "invalid " + std::string(arg) + " value: " + raw;
                return a;
            }
            const uint32_t v32 = static_cast<uint32_t>(val);
            if (arg == "--seed") {
                a.geom_seed = v32;
                a.geom_has_seed = true;
            } else {
                if (v32 == 0u) {
                    a.err = "invalid " + std::string(arg) +
                            " value (must be >=1): " + raw;
                    return a;
                }
                if (arg == "--rows") {
                    a.geom_rows = v32;
                    a.geom_has_rows = true;
                } else if (arg == "--cols") {
                    a.geom_cols = v32;
                    a.geom_has_cols = true;
                } else if (arg == "--k") {
                    a.geom_k = v32;
                    a.geom_has_k = true;
                } else {
                    a.geom_split = v32;
                    a.geom_has_split = true;
                }
            }
        } else if (arg == "--canary") {
            if (!need_val(a.canary_id)) return a;
        } else if (arg == "--level") {
            if (!need_val(a.replication_level)) return a;
        } else if (arg == "--replicator") {
            if (!need_val(a.replicator_id)) return a;
        } else if (arg == "--parent-host" || arg == "--parent-host-id") {
            if (!need_val(a.parent_host_id)) return a;
        } else if (arg == "--host" || arg == "--host-id") {
            if (!need_val(a.host_id)) return a;
        } else if (arg == "--build-sha" || arg == "--build-sha256") {
            if (!need_val(a.build_sha256)) return a;
        } else if (arg == "--parent-build-sha" || arg == "--parent-build-sha256") {
            if (!need_val(a.parent_build_sha256)) return a;
        } else if (arg == "--judge-sha" || arg == "--judge-sha256") {
            if (!need_val(a.judge_sha256)) return a;
        } else if (arg == "--parent-judge-sha" || arg == "--parent-judge-sha256") {
            if (!need_val(a.parent_judge_sha256)) return a;
        } else if (arg == "--external-task-count" || arg == "--external-tasks-count") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const unsigned long long val = std::strtoull(raw.c_str(), &end, 10);
            if (raw.empty() || raw[0] == '-' || end == raw.c_str() ||
                (end && *end != '\0') ||
                val > static_cast<unsigned long long>(UINT32_MAX)) {
                a.err = "invalid " + std::string(arg) + " value: " + raw;
                return a;
            }
            a.external_task_count = static_cast<uint32_t>(val);
        } else if (arg == "--agrees-in-ci") {
            a.agrees_in_ci = true;
        } else if (arg == "--external-tasks-post-cutoff") {
            a.external_tasks_post_cutoff = true;
        } else if (arg == "--mechanism-check-pass") {
            a.mechanism_check_pass = true;
        } else if (arg == "--negative-results-logged") {
            a.negative_results_logged = true;
        } else if (arg == "--all") {
            a.all = true;
        } else if (arg == "--live") {
            a.live = true;
        } else if (arg == "--mutations") {
            a.mutations = true;
        } else if (arg == "--producer-plane" || arg == "--producer") {
            if (!need_val(a.producer_plane)) return a;
        } else if (arg == "--judge-plane" || arg == "--judge") {
            if (!need_val(a.judge_plane)) return a;
        } else if (arg == "--cal") {
            if (!need_val(a.cal_sha)) return a;
        } else if (arg == "--panel") {
            if (!need_val(a.panel_path)) return a;
        } else if (arg == "--task-sha") {
            if (!need_val(a.task_sha)) return a;
        } else if (arg == "--control" || arg == "--control-id") {
            if (!need_val(a.control_id)) return a;
        } else if (arg == "--domain") {
            if (!need_val(a.domain)) return a;
        } else if (arg == "--claim") {
            if (!need_val(a.claim_json)) return a;
        } else if (arg == "--kv-blob" || arg == "--blob") {
            if (!need_val(a.kv_blob)) return a;
        } else if (arg == "--kv-prefix" || arg == "--prefix") {
            if (!need_val(a.kv_prefix)) return a;
        } else if (arg == "--kv-model-sha" || arg == "--model-sha") {
            if (!need_val(a.kv_model_sha)) return a;
        } else if (arg == "--kv-cal-sha" || arg == "--cal-sha") {
            if (!need_val(a.kv_cal_sha)) return a;
        } else if (arg == "--kv-parent" || arg == "--parent") {
            if (!need_val(a.kv_parent)) return a;
        } else if (arg == "--segments" || arg == "--byte-size") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const unsigned long long val = std::strtoull(raw.c_str(), &end, 10);
            if (raw.empty() || raw[0] == '-' || end == raw.c_str() ||
                (end && *end != '\0')) {
                a.err = "invalid " + std::string(arg) + " value: " + raw;
                return a;
            }
            if (arg == "--segments") {
                a.kv_segments = static_cast<uint32_t>(val);
                a.has_kv_segments = true;
            } else {
                a.kv_byte_size = static_cast<uint64_t>(val);
                a.has_kv_byte_size = true;
            }
        } else if (arg == "--bos-pos-zero") {
            a.kv_bos_pos_zero = true;
        } else if (arg == "--no-bos-pos-zero") {
            a.kv_bos_pos_zero = false;
        } else if (arg == "--gallery-max-ticks") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const unsigned long long val = std::strtoull(raw.c_str(), &end, 10);
            if (raw.empty() || raw[0] == '-' || end == raw.c_str() || (end && *end != '\0')) {
                a.err = "invalid --gallery-max-ticks value: " + raw;
                return a;
            }
            a.gallery_max_ticks = static_cast<uint64_t>(val);
        } else if (arg == "--gallery-tick-ms") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const unsigned long long val = std::strtoull(raw.c_str(), &end, 10);
            if (raw.empty() || raw[0] == '-' || end == raw.c_str() || (end && *end != '\0') ||
                val == 0) {
                a.err = "invalid --gallery-tick-ms value: " + raw;
                return a;
            }
            a.gallery_tick_ms = static_cast<uint64_t>(val);
        } else if (arg == "--decode-ms") {
            std::string raw;
            if (!need_val(raw)) return a;
            char* end = nullptr;
            const double val = std::strtod(raw.c_str(), &end);
            if (raw.empty() || end == raw.c_str() || (end && *end != '\0') || !(val > 0.0)) {
                a.err = "invalid --decode-ms value: " + raw;
                return a;
            }
            a.decode_ms = val;
        } else if (arg == "--mode") {
            if (!need_val(a.dag_mode)) return a;
        } else if (arg == "--phase") {
            if (!need_val(a.dag_phase)) return a;
        } else if (arg == "--provenance") {
            if (!need_val(a.dag_provenance)) return a;
        } else if (arg == "--parents") {
            if (!need_val(a.dag_parents)) return a;
        } else if (arg == "--payload") {
            if (!need_val(a.dag_payload)) return a;
            a.has_dag_payload = true;
        } else if (arg == "--content") {
            if (!need_val(a.dag_content)) return a;
            a.has_dag_content = true;
        } else if (arg == "--reason") {
            if (!need_val(a.dag_reason)) return a;
            a.has_dag_reason = true;
        } else if (arg == "--receipt-sha") {
            if (!need_val(a.dag_receipt_sha)) return a;
        } else if (arg == "--verdict") {
            if (!need_val(a.dag_verdict)) return a;
        } else if (arg == "--belief-diff-sha") {
            if (!need_val(a.dag_belief_diff_sha)) return a;
        } else {
            a.err = "unknown argument: " + std::string(arg);
            return a;
        }
    }
    return a;
}

int print_arg_error(const std::string& verb, const std::string& msg, bool json) {
    if (json) {
        std::cout << "{\"verb\":" << qstr(verb) << ",\"ok\":false,\"error\":" << qstr(msg) << "}\n";
    } else {
        std::cerr << "error (" << verb << "): " << msg << "\n";
    }
    return 2;
}

int64_t now_ts_ns() noexcept {
    return static_cast<int64_t>(cyber::core::now_ns());
}

/* Process peak RSS (VmHWM) in bytes; quiet NaN when unavailable (typed
 * absence, never an invented zero). */
double peak_rss_bytes() noexcept {
#if defined(__linux__)
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("VmHWM:", 0) != 0) continue;
        const char* p = line.c_str() + 6;
        char* end = nullptr;
        const unsigned long long kb = std::strtoull(p, &end, 10);
        if (end == p) break;
        return static_cast<double>(kb) * 1024.0;
    }
#endif
    return std::numeric_limits<double>::quiet_NaN();
}

double elapsed_ms(std::chrono::steady_clock::time_point a,
                  std::chrono::steady_clock::time_point b) noexcept {
    return std::chrono::duration<double, std::milli>(b - a).count();
}

/* Canonical Plan 37 algorithm id for a CLI mathlab selector. */
std::string plan_algo_id(std::string_view cli) {
    if (cli == "LOGSIG") return "A4";
    if (cli == "BBP") return "A5";
    if (cli == "EDFL") return "A7";
    if (cli == "SB") return "A8";
    if (cli == "OMD") return "M2";
    if (cli == "LORENTZ") return "M3";
    if (cli == "FWHT") return "T1";
    if (cli == "NBTS") return "NBTS";
    if (cli == "DM-VNE") return "P34-DM-VNE";
    if (cli == "CTQW") return "P34-CTQW";
    return std::string(cli);
}

std::optional<cyber::frontier::NbtsComponent> parse_nbts_component(std::string_view name) {
    using cyber::frontier::NbtsComponent;
    if (name == "signature" || name == "A4") return NbtsComponent::Signature;
    if (name == "non_backtracking" || name == "nb" || name == "A2") {
        return NbtsComponent::NonBacktracking;
    }
    if (name == "tropical" || name == "A3") return NbtsComponent::Tropical;
    if (name == "sinkhorn" || name == "A1") return NbtsComponent::Sinkhorn;
    return std::nullopt;
}

/* Simple in-memory BridgeKg for cyber bridge elicit */
class StaticBridgeKg final : public cyber::control::BridgeKg {
public:
    void add_edge(const std::string& a, const std::string& b,
                  const std::string& rel, const std::string& ev) {
        adj_[a].push_back({b, rel, ev});
        adj_[b].push_back({a, rel, ev});
    }

    bool has_node(std::string_view name) const override {
        return adj_.find(std::string(name)) != adj_.end();
    }

    std::vector<cyber::control::KgNeighbor> neighbors(std::string_view name) const override {
        const auto it = adj_.find(std::string(name));
        if (it == adj_.end()) return {};
        return it->second;
    }

    std::uint32_t degree(std::string_view name) const override {
        const auto it = adj_.find(std::string(name));
        return it == adj_.end() ? 0u : static_cast<std::uint32_t>(it->second.size());
    }

    std::vector<std::string> node_names() const override {
        std::vector<std::string> out;
        out.reserve(adj_.size());
        for (const auto& kv : adj_) out.push_back(kv.first);
        return out;
    }

private:
    std::map<std::string, std::vector<cyber::control::KgNeighbor>> adj_;
};

std::string resolve_tier_label(cyber::control::BridgeTier tier) noexcept {
    switch (tier) {
        case cyber::control::BridgeTier::TierAWhitebox: return "TIER_A_WHITEBOX";
        case cyber::control::BridgeTier::TierBGraybox:  return "TIER_B_GRAYBOX";
        case cyber::control::BridgeTier::TierCBlackbox: return "TIER_C_BLACKBOX";
    }
    return "TIER_C_BLACKBOX";
}

bool parse_anchor_file(const std::string& path,
                       std::vector<double>& src,
                       std::vector<double>& dst,
                       uint32_t& n_anchors,
                       uint32_t& d_src,
                       uint32_t& d_dst,
                       std::string& err) {
    std::string raw;
    if (!read_file_text(path, raw)) {
        err = "NODATA:anchors-file-unreadable:" + path;
        return false;
    }
    /* Accept whitespace-separated rows: first half src, second half dst,
     * with header line "d_src d_dst" when non-comment first line has 2 ints. */
    std::istringstream iss(raw);
    std::string line;
    bool got_header = false;
    src.clear();
    dst.clear();
    n_anchors = 0;
    d_src = 0;
    d_dst = 0;
    while (std::getline(iss, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream ls(line);
        std::vector<double> vals;
        double v = 0.0;
        while (ls >> v) {
            if (!std::isfinite(v)) {
                err = "NODATA:anchors-non-finite";
                return false;
            }
            vals.push_back(v);
        }
        if (vals.empty()) continue;
        if (!got_header) {
            if (vals.size() == 2 && vals[0] >= 1.0 && vals[1] >= 1.0) {
                d_src = static_cast<uint32_t>(vals[0]);
                d_dst = static_cast<uint32_t>(vals[1]);
                got_header = true;
                continue;
            }
            err = "NODATA:anchors-missing-header-dims";
            return false;
        }
        if (vals.size() != static_cast<size_t>(d_src) + static_cast<size_t>(d_dst)) {
            err = "NODATA:anchors-row-width-mismatch";
            return false;
        }
        for (uint32_t c = 0; c < d_src; ++c) src.push_back(vals[c]);
        for (uint32_t c = 0; c < d_dst; ++c) dst.push_back(vals[d_src + c]);
        ++n_anchors;
    }
    if (n_anchors < 16) {
        err = "NODATA:insufficient-anchors:" + std::to_string(n_anchors);
        return false;
    }
    return true;
}

bool is_sha256_hex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

std::string resolve_cli_sha(std::string_view provided, const std::string& seed) {
    if (is_sha256_hex64(provided)) return std::string(provided);
    if (!provided.empty()) return cyber::core::sha256_hex("sha:" + std::string(provided));
    return cyber::core::sha256_hex(seed);
}

bool cli_wal_write_ok(const std::string& status, bool persisted) {
    return status == "not-configured" || persisted;
}

/* ============================================================================
 * 1. cyber bridge status|calibrate|verify|infer|elicit|judge
 * ========================================================================== */
int handle_bridge(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "status" : a.sub;

    if (sub == "status") {
        cyber::control::DlLlamaApi llama;
        const bool llama_ok = llama.load();
        cyber::control::BridgeExecutor exec(llama_ok ? &llama : nullptr);
        cyber::control::BridgeRequest req;
        req.preferred_tier = cyber::control::BridgeTier::TierAWhitebox;
        req.model_id = a.model_id;
        const auto caps = exec.resolve(req);
        const std::string tier_label = resolve_tier_label(caps.tier);

        std::vector<cyber::storage::BridgeCalibrationRow> cals;
        std::string wal_note = "NODATA:frontier-db-not-provided";
        if (!a.db_path.empty()) {
            if (!fs::exists(a.db_path)) {
                wal_note = "NODATA:frontier-db-absent:" + a.db_path;
            } else {
                cyber::storage::FrontierWalStore wal;
                std::string werr;
                if (wal.open(a.db_path, true, &werr)) {
                    cals = wal.list_bridge_calibrations(&werr);
                    wal_note = werr.empty() ? "OK" : werr;
                } else {
                    wal_note = werr;
                }
            }
        }

        const std::string lib_status = llama_ok ? llama.loaded_path() : llama.error();
        const int32_t abi_version =
            (llama_ok && llama.ext_abi_version != nullptr) ? llama.ext_abi_version() : 0;
        const bool has_v1 = llama.has_cyber_ext();
        const bool has_v2 = llama.has_cyber_ext_v2();
        const bool has_v3 = llama.has_cyber_ext_v3();
        const bool has_v4 = llama.has_cyber_ext_v4();
        const bool has_v5 = llama.has_cyber_ext_v5();
        const bool has_v6 = llama.has_cyber_ext_v6();
        const bool has_v7 = llama.has_cyber_ext_v7();

        bool   wilson_ok = false;
        int32_t wilson_flat_rc = 0;
        int32_t wilson_contra_rc = 0;
        double wilson_flat_defect = std::numeric_limits<double>::quiet_NaN();
        double wilson_contra_defect = std::numeric_limits<double>::quiet_NaN();

        bool    basin_ok = false;
        int32_t basin_rc = 0;
        bool    basin_trap_detected = false;
        double  basin_kl_divergence = std::numeric_limits<double>::quiet_NaN();
        double  basin_wiener_flatness = std::numeric_limits<double>::quiet_NaN();
        bool    basin_masked_inf_preserved = false;

        bool    contrastive_ok = false;
        int32_t contrastive_rc = 0;
        double  contrastive_kl_divergence = std::numeric_limits<double>::quiet_NaN();
        bool    contrastive_banned_masked = false;

        bool        v7_depth_ok = false;
        int32_t     v7_depth_easy_rc = 0;
        int32_t     v7_depth_hard_rc = 0;
        int32_t     v7_depth_easy = -1;
        int32_t     v7_depth_hard = -1;

        bool        v7_contrast_ok = false;
        int32_t     v7_contrast_rc = 0;
        double      v7_contrast_kl = std::numeric_limits<double>::quiet_NaN();
        double      v7_contrast_entropy_after = std::numeric_limits<double>::quiet_NaN();
        int32_t     v7_contrast_top_changed = 0;

        bool        v7_vram_ok = false;
        int32_t     v7_vram_rc = 0;
        uint32_t    v7_vram_parallel_cap = 0;

        bool        v7_sleep_ok = false;
        int32_t     v7_sleep_rc = 0;
        int32_t     v7_sleep_local_hour = -1;
        int32_t     v7_sleep_in_window = 0;
        std::string v7_sleep_reason = "NODATA:cyber-ext-v7-unavailable";

        if (has_v5) {
            constexpr int32_t kWilsonEdges = 4;
            const std::array<float, kWilsonEdges> q_id{1.0f, 0.0f, 0.0f, 0.0f};
            const std::array<float, kWilsonEdges> q_flip{0.0f, 1.0f, 0.0f, 0.0f};
            double flat_trace = 0.0;
            double flat_defect = 0.0;
            double contra_trace = 0.0;
            double contra_defect = 0.0;
            wilson_flat_rc = llama.ext_wilson_plaquette_score(
                q_id.data(), q_id.data(), q_id.data(), q_id.data(),
                kWilsonEdges, &flat_trace, &flat_defect);
            wilson_contra_rc = llama.ext_wilson_plaquette_score(
                q_id.data(), q_flip.data(), q_id.data(), q_id.data(),
                kWilsonEdges, &contra_trace, &contra_defect);
            if (wilson_flat_rc == 0 && wilson_contra_rc == 0) {
                wilson_ok = true;
                wilson_flat_defect = flat_defect;
                wilson_contra_defect = contra_defect;
            }

            constexpr int32_t kCanaryVocab = 64;
            std::array<float, kCanaryVocab> logits{};
            logits.fill(0.0f);
            logits[5]  = 10.0f;
            logits[12] = 0.5f;
            logits[63] = -std::numeric_limits<float>::infinity();
            const cyber::control::LlamaToken prompt_toks[1] = {5};
            const cyber::control::LlamaToken bridge_toks[1] = {12};
            const float bridge_wts[1] = {1.0f};
            double h_before = 0.0;
            double h_after = 0.0;
            double w_flat = 0.0;
            double kl_div = 0.0;
            int32_t trap = 0;
            basin_rc = llama.ext_sample_basin_escape_v2(
                logits.data(), kCanaryVocab,
                prompt_toks, 1,
                bridge_toks, bridge_wts, 1,
                2.0, 1.5, 0.35,
                &h_before, &h_after, &w_flat, &kl_div, &trap);
            if (basin_rc == 0) {
                basin_ok = true;
                basin_trap_detected = (trap != 0);
                basin_kl_divergence = kl_div;
                basin_wiener_flatness = w_flat;
                basin_masked_inf_preserved = (std::isinf(logits[63]) && logits[63] < 0.0f);
            }
        }

        if (has_v6) {
            constexpr int32_t kContrastVocab = 32;
            std::array<float, kContrastVocab> logits_main{};
            std::array<float, kContrastVocab> logits_basin{};
            logits_main.fill(0.0f);
            logits_basin.fill(0.0f);
            logits_main[4]  = 8.0f;
            logits_main[9]  = 4.0f;
            logits_basin[4] = 8.0f;
            logits_basin[9] = 1.0f;
            const cyber::control::LlamaToken banned[1] = {4};
            double c_kl = 0.0;
            double c_entropy_after = 0.0;
            int32_t c_masked_count = 0;
            contrastive_rc = llama.ext_sample_contrastive_mobilize(
                logits_main.data(), logits_basin.data(), kContrastVocab,
                banned, 1,
                1.5, 0.01, 0.5,
                &c_kl, &c_entropy_after, &c_masked_count);
            if (contrastive_rc == 0) {
                contrastive_ok = true;
                contrastive_kl_divergence = c_kl;
                contrastive_banned_masked =
                    (c_masked_count >= 1) &&
                    (std::isinf(logits_main[4]) && logits_main[4] < 0.0f);
            }
        }

        if (has_v7) {
            int32_t easy_loops = 0;
            int32_t hard_loops = 0;
            v7_depth_easy_rc = llama.decide_adaptive_depth(0.10, 0.05, 5.0, 1, 4, &easy_loops);
            v7_depth_hard_rc = llama.decide_adaptive_depth(3.00, 0.85, 0.05, 1, 4, &hard_loops);
            if (v7_depth_easy_rc == 0 && v7_depth_hard_rc == 0) {
                v7_depth_ok = true;
                v7_depth_easy = easy_loops;
                v7_depth_hard = hard_loops;
            }

            constexpr int32_t kV7Vocab = 8;
            const std::array<float, kV7Vocab> logits_deep{1.0f, 3.5f, 0.5f, 0.2f, 0.1f, 0.0f, -0.5f, -1.0f};
            const std::array<float, kV7Vocab> logits_shallow{2.5f, 2.0f, 0.4f, 0.2f, 0.1f, 0.0f, -0.5f, -1.0f};
            std::array<float, kV7Vocab> out_logits{};
            double out_kl = 0.0;
            double out_ent = 0.0;
            int32_t out_top_changed = 0;
            v7_contrast_rc = llama.sample_loop_contrast(
                logits_deep.data(), logits_shallow.data(), kV7Vocab,
                0.5, 0.1, 1.0,
                out_logits.data(), &out_kl, &out_ent, &out_top_changed);
            if (v7_contrast_rc == 0 && std::isfinite(out_kl)) {
                v7_contrast_ok = true;
                v7_contrast_kl = out_kl;
                v7_contrast_entropy_after = out_ent;
                v7_contrast_top_changed = out_top_changed;
            }

            uint32_t par_cap = 0;
            v7_vram_rc = llama.compute_vram_parallel_cap(
                5ULL * 1024ULL * 1024ULL * 1024ULL,
                7ULL * 1024ULL * 1024ULL * 1024ULL,
                8192u,
                65536ULL,
                4u,
                &par_cap);
            if (v7_vram_rc == 0) {
                v7_vram_ok = true;
                v7_vram_parallel_cap = par_cap;
            }

            char reason_buf[128]{};
            int32_t local_hour = -1;
            int32_t in_window = 0;
            v7_sleep_rc = llama.check_sleep_window(
                21, 9, 0, &local_hour, &in_window, reason_buf, sizeof(reason_buf));
            if (v7_sleep_rc == 0) {
                v7_sleep_ok = true;
                v7_sleep_local_hour = local_hour;
                v7_sleep_in_window = in_window;
                v7_sleep_reason = reason_buf;
            } else {
                v7_sleep_reason = reason_buf[0] != '\0'
                    ? std::string(reason_buf)
                    : ("NODATA:sleep-window-rc:" + std::to_string(v7_sleep_rc));
            }
        }

        if (a.json) {
            std::cout << "{\"verb\":\"bridge\",\"sub\":\"status\",\"model\":" << qstr(a.model_id)
                      << ",\"active_tier\":" << qstr(tier_label)
                      << ",\"downgraded\":" << (caps.downgraded ? "true" : "false")
                      << ",\"downgrade_reason\":" << qstr(caps.downgrade_reason)
                      << ",\"libllama_loaded\":" << (llama_ok ? "true" : "false")
                      << ",\"libllama_status\":" << qstr(lib_status)
                      << ",\"abi_version\":" << abi_version
                      << ",\"has_cyber_ext\":" << (has_v1 ? "true" : "false")
                      << ",\"has_cyber_ext_v2\":" << (has_v2 ? "true" : "false")
                      << ",\"has_cyber_ext_v3\":" << (has_v3 ? "true" : "false")
                      << ",\"has_cyber_ext_v4\":" << (has_v4 ? "true" : "false")
                      << ",\"has_cyber_ext_v5\":" << (has_v5 ? "true" : "false")
                      << ",\"has_cyber_ext_v6\":" << (has_v6 ? "true" : "false")
                      << ",\"has_cyber_ext_v7\":" << (has_v7 ? "true" : "false")
                      << ",\"wilson_flat_defect\":" << fmt_double(wilson_flat_defect, 6)
                      << ",\"wilson_contradiction_defect\":" << fmt_double(wilson_contra_defect, 6)
                      << ",\"basin_v2_trap_detected\":"
                      << (basin_ok ? (basin_trap_detected ? "true" : "false") : "null")
                      << ",\"basin_v2_kl_divergence\":" << fmt_double(basin_kl_divergence, 6)
                      << ",\"basin_v2_wiener_flatness\":" << fmt_double(basin_wiener_flatness, 6)
                      << ",\"basin_v2_masked_inf_preserved\":"
                      << (basin_ok ? (basin_masked_inf_preserved ? "true" : "false") : "null")
                      << ",\"contrastive_kl_divergence\":" << fmt_double(contrastive_kl_divergence, 6)
                      << ",\"contrastive_banned_masked\":"
                      << (contrastive_ok ? (contrastive_banned_masked ? "true" : "false") : "null")
                      << ",\"v7_adaptive_depth_easy\":"
                      << (v7_depth_ok ? std::to_string(v7_depth_easy) : "null")
                      << ",\"v7_adaptive_depth_hard\":"
                      << (v7_depth_ok ? std::to_string(v7_depth_hard) : "null")
                      << ",\"v7_loop_contrast_kl\":" << fmt_double(v7_contrast_kl, 6)
                      << ",\"v7_loop_contrast_entropy_after\":" << fmt_double(v7_contrast_entropy_after, 6)
                      << ",\"v7_loop_contrast_top_changed\":"
                      << (v7_contrast_ok ? (v7_contrast_top_changed != 0 ? "true" : "false") : "null")
                      << ",\"v7_vram_parallel_cap\":"
                      << (v7_vram_ok ? std::to_string(v7_vram_parallel_cap) : "null")
                      << ",\"v7_sleep_local_hour\":"
                      << (v7_sleep_ok ? std::to_string(v7_sleep_local_hour) : "null")
                      << ",\"v7_in_sleep_window\":"
                      << (v7_sleep_ok ? (v7_sleep_in_window != 0 ? "true" : "false") : "null")
                      << ",\"v7_sleep_reason\":" << qstr(v7_sleep_reason)
                      << ",\"wal_status\":" << qstr(wal_note)
                      << ",\"calibrations\":[";
            for (size_t i = 0; i < cals.size(); ++i) {
                if (i) std::cout << ",";
                std::cout << "{\"bridge_id\":" << qstr(cals[i].bridge_id)
                          << ",\"tier\":" << qstr(cals[i].tier)
                          << ",\"geometry\":" << qstr(cals[i].geometry_kind)
                          << ",\"d_src\":" << cals[i].d_src
                          << ",\"d_dst\":" << cals[i].d_dst
                          << ",\"n_anchors\":" << cals[i].n_anchors
                          << ",\"calibration_sha256\":" << qstr(cals[i].calibration_sha256)
                          << "}";
            }
            std::cout << "]}\n";
        } else {
            std::cout << "bridge status: tier=" << tier_label
                      << " libllama=" << (llama_ok ? "loaded:" : "") << lib_status
                      << " wal=" << wal_note
                      << " calibrations=" << cals.size() << "\n";
            std::cout << "  abi_version=" << abi_version
                      << " has_cyber_ext=" << (has_v1 ? "true" : "false")
                      << " has_cyber_ext_v2=" << (has_v2 ? "true" : "false")
                      << " has_cyber_ext_v3=" << (has_v3 ? "true" : "false")
                      << " has_cyber_ext_v4=" << (has_v4 ? "true" : "false")
                      << " has_cyber_ext_v5=" << (has_v5 ? "true" : "false")
                      << " has_cyber_ext_v6=" << (has_v6 ? "true" : "false")
                      << " has_cyber_ext_v7=" << (has_v7 ? "true" : "false") << "\n";
            if (has_v5) {
                if (wilson_ok) {
                    std::cout << "  wilson_flat_defect=" << fmt_double(wilson_flat_defect, 6)
                              << " wilson_contradiction_defect="
                              << fmt_double(wilson_contra_defect, 6) << "\n";
                } else {
                    std::cout << "  wilson_canary=NODATA:rc:" << wilson_flat_rc
                              << "," << wilson_contra_rc << "\n";
                }
                if (basin_ok) {
                    std::cout << "  basin_v2_trap_detected="
                              << (basin_trap_detected ? "true" : "false")
                              << " basin_v2_kl_divergence=" << fmt_double(basin_kl_divergence, 6)
                              << " basin_v2_wiener_flatness=" << fmt_double(basin_wiener_flatness, 6)
                              << " basin_v2_masked_inf_preserved="
                              << (basin_masked_inf_preserved ? "true" : "false") << "\n";
                } else {
                    std::cout << "  basin_v2_canary=NODATA:rc:" << basin_rc << "\n";
                }
            }
            if (has_v6) {
                if (contrastive_ok) {
                    std::cout << "  contrastive_kl_divergence="
                              << fmt_double(contrastive_kl_divergence, 6)
                              << " contrastive_banned_masked="
                              << (contrastive_banned_masked ? "true" : "false") << "\n";
                } else {
                    std::cout << "  contrastive_canary=NODATA:rc:" << contrastive_rc << "\n";
                }
            }
            if (has_v7) {
                if (v7_depth_ok) {
                    std::cout << "  v7_adaptive_depth_easy=" << v7_depth_easy
                              << " v7_adaptive_depth_hard=" << v7_depth_hard << "\n";
                } else {
                    std::cout << "  v7_adaptive_depth_canary=NODATA:rc:"
                              << v7_depth_easy_rc << "," << v7_depth_hard_rc << "\n";
                }
                if (v7_contrast_ok) {
                    std::cout << "  v7_loop_contrast_kl=" << fmt_double(v7_contrast_kl, 6)
                              << " v7_loop_contrast_entropy_after="
                              << fmt_double(v7_contrast_entropy_after, 6)
                              << " v7_loop_contrast_top_changed="
                              << (v7_contrast_top_changed != 0 ? "true" : "false") << "\n";
                } else {
                    std::cout << "  v7_loop_contrast_canary=NODATA:rc:" << v7_contrast_rc << "\n";
                }
                if (v7_vram_ok) {
                    std::cout << "  v7_vram_parallel_cap=" << v7_vram_parallel_cap << "\n";
                } else {
                    std::cout << "  v7_vram_canary=NODATA:rc:" << v7_vram_rc << "\n";
                }
                if (v7_sleep_ok) {
                    std::cout << "  v7_sleep_local_hour=" << v7_sleep_local_hour
                              << " v7_in_sleep_window=" << (v7_sleep_in_window != 0 ? "true" : "false")
                              << " v7_sleep_reason=" << v7_sleep_reason << "\n";
                } else {
                    std::cout << "  v7_sleep_canary=" << v7_sleep_reason << "\n";
                }
            }
            if (caps.downgraded) {
                std::cout << "  downgrade_reason=" << caps.downgrade_reason << "\n";
            }
        }
        return 0;
    }

    if (sub == "calibrate") {
        std::vector<double> src;
        std::vector<double> dst;
        uint32_t n_anchors = 24;
        uint32_t d_src = 8;
        uint32_t d_dst = 8;
        std::string source_label = "MODEL:probe-calibration";

        if (!a.anchors_path.empty()) {
            std::string perr;
            if (!parse_anchor_file(a.anchors_path, src, dst, n_anchors, d_src, d_dst, perr)) {
                if (a.json) {
                    std::cout << "{\"verb\":\"bridge\",\"sub\":\"calibrate\",\"ok\":false,\"reason\":"
                              << qstr(perr) << "}\n";
                } else {
                    std::cerr << perr << "\n";
                }
                return 1;
            }
            source_label = "FILE:" + a.anchors_path;
        } else {
            /* Deterministic synthetic orthogonal-like calibration probe (labeled MODEL:probe-calibration). */
            src.resize(static_cast<size_t>(n_anchors) * d_src);
            dst.resize(static_cast<size_t>(n_anchors) * d_dst);
            for (uint32_t i = 0; i < n_anchors; ++i) {
                for (uint32_t j = 0; j < d_src; ++j) {
                    const double phase = 0.37 * static_cast<double>(i + 1) * static_cast<double>(j + 1);
                    src[static_cast<size_t>(i) * d_src + j] = std::sin(phase) + 0.25 * std::cos(phase * 1.7);
                }
                for (uint32_t j = 0; j < d_dst; ++j) {
                    const uint32_t sj = (j + 1) % d_src;
                    dst[static_cast<size_t>(i) * d_dst + j] =
                        1.1 * src[static_cast<size_t>(i) * d_src + sj];
                }
            }
        }

        const std::string bridge_id = a.kind + ":" + a.model_id;
        cyber::bridge::BridgeTransform bt;
        if (a.kind == "procrustes") {
            bt = cyber::bridge::fit_procrustes_bridge(
                src.data(), dst.data(), n_anchors, d_src, d_dst, 1e-4,
                bridge_id, "harness-probe", a.model_id);
        } else if (a.kind == "ridge") {
            bt = cyber::bridge::fit_ridge_wa_bridge(
                src.data(), dst.data(), n_anchors, d_src, d_dst, 1e-2,
                bridge_id, "harness-probe", a.model_id);
        } else if (a.kind == "gw-ot") {
            const uint32_t n_gw = std::min<uint32_t>(n_anchors, 16u);
            bt = cyber::bridge::fit_unbalanced_gw_bridge(
                src.data(), dst.data(), n_gw, n_gw, d_src, d_dst,
                0.05f, 2.0f, 8u, bridge_id, "harness-probe", a.model_id);
        } else {
            return print_arg_error("bridge calibrate", "unknown --kind: " + a.kind, a.json);
        }

        std::string seal_reason;
        const bool seal_ok = bt.ok && cyber::bridge::verify_bridge_seal(bt, &seal_reason);
        std::string weights_json;
        if (bt.ok) weights_json = cyber::bridge::serialize_bridge_json(bt);

        std::string wal_status = "not-requested";
        if (seal_ok && !a.db_path.empty()) {
            cyber::storage::FrontierWalStore wal;
            std::string werr;
            if (!wal.open(a.db_path, false, &werr)) {
                wal_status = "NODATA:wal-open-failed:" + werr;
            } else {
                cyber::storage::BridgeCalibrationRow row;
                row.bridge_id = bt.bridge_id;
                row.tier = cyber::bridge::to_string(bt.tier);
                row.geometry_kind = cyber::bridge::to_string(bt.geometry);
                row.source_space_id = bt.src_model_id;
                row.target_model_id = bt.dst_model_id;
                row.d_src = static_cast<int64_t>(bt.d_src);
                row.d_dst = static_cast<int64_t>(bt.d_dst);
                row.n_anchors = static_cast<int64_t>(bt.anchor_count);
                row.target_radius_mean = bt.envelope.target_rms;
                row.calibration_sha256 = bt.calibration_sha256;
                row.weights_json = weights_json;
                row.created_ts_ns = now_ts_ns();
                if (wal.upsert_bridge_calibration(row, &werr)) {
                    wal_status = "persisted";
                } else {
                    wal_status = "NODATA:wal-write-failed:" + werr;
                }
            }
        }

        if (a.json) {
            std::cout << "{\"verb\":\"bridge\",\"sub\":\"calibrate\",\"ok\":"
                      << (seal_ok ? "true" : "false")
                      << ",\"bridge_id\":" << qstr(bt.bridge_id)
                      << ",\"kind\":" << qstr(a.kind)
                      << ",\"source\":" << qstr(source_label)
                      << ",\"d_src\":" << bt.d_src
                      << ",\"d_dst\":" << bt.d_dst
                      << ",\"n_anchors\":" << bt.anchor_count
                      << ",\"fit_residual\":" << fmt_double(bt.fit_residual, 9)
                      << ",\"global_scale\":" << fmt_double(bt.global_scale, 6)
                      << ",\"seal_ok\":" << (seal_ok ? "true" : "false")
                      << ",\"seal_reason\":" << qstr(bt.ok ? seal_reason : bt.nodata_reason)
                      << ",\"calibration_sha256\":" << qstr(bt.calibration_sha256)
                      << ",\"wal_status\":" << qstr(wal_status)
                      << "}\n";
        } else {
            std::cout << "bridge calibrate: ok=" << (seal_ok ? "true" : "false")
                      << " id=" << bt.bridge_id
                      << " source=" << source_label
                      << " residual=" << fmt_double(bt.fit_residual, 9)
                      << " sha=" << bt.calibration_sha256.substr(0, 16)
                      << " wal=" << wal_status << "\n";
        }
        return seal_ok ? 0 : 1;
    }

    if (sub == "verify") {
        cyber::metrology::BridgeEvalRequest req;
        req.bridge_id = a.kind + ":" + a.model_id;
        req.producer_plane = a.producer_plane.empty() ? "bridge_cli_probe" : a.producer_plane;
        req.judge_plane = a.judge_plane.empty() ? "metrology_certifier" : a.judge_plane;
        req.task_class = a.task_class;
        req.bridge_cal_sha256 = a.cal_sha;
        req.task_sha256 = a.task_sha;
        req.control_id = a.control_id;
        req.input_path = a.input_path;
        req.n_samples = 20;

        const int64_t ts_ns = now_ts_ns();
        cyber::storage::FrontierWalStore wal;
        bool wal_open = false;
        std::string wal_open_status = "not-configured";
        if (!a.db_path.empty()) {
            std::string werr;
            if (wal.open(a.db_path, false, &werr)) {
                wal_open = true;
            } else {
                wal_open_status = werr.empty() ? "NODATA:wal-open-failed" : werr;
            }
        }
        const auto outcome = cyber::metrology::bridge_verify_and_persist(
            req, wal_open ? &wal : nullptr, ts_ns);
        const auto& receipt = outcome.receipt;
        const std::string wal_status =
            (a.db_path.empty() || wal_open) ? outcome.wal.status : wal_open_status;
        const bool persisted_ok =
            outcome.wal.persisted && (a.db_path.empty() || wal_open);
        const std::string chain_sha = outcome.wal.chain_sha256;

        if (a.json) {
            std::string out = receipt.canonical_json;
            if (!out.empty() && out.back() == '}') {
                out.pop_back();
                out += ",\"receipt_sha256\":" + qstr(receipt.receipt_sha256);
                out += ",\"wal_status\":" + qstr(wal_status);
                if (!chain_sha.empty())
                    out += ",\"chain_sha256\":" + qstr(chain_sha);
                out.push_back('}');
            }
            std::cout << out << "\n";
        } else {
            std::cout << "bridge verify: verdict=" << receipt.verdict
                      << " gates=" << receipt.gates.size()
                      << " controls=" << receipt.matched_controls.size()
                      << " sha=" << receipt.receipt_sha256.substr(0, 16)
                      << " wal=" << wal_status;
            if (!chain_sha.empty())
                std::cout << " chain=" << chain_sha.substr(0, 16);
            std::cout << "\n";
        }
        return (receipt.verdict == "CERTIFIED" &&
                cli_wal_write_ok(wal_status, persisted_ok))
                   ? 0
                   : 1;
    }

    if (sub == "infer") {
        cyber::metrology::BridgeInferRequest req;
        req.bridge_id = a.kind + ":" + a.model_id;
        req.producer_plane =
            a.producer_plane.empty() ? "bridge_cli_producer" : a.producer_plane;
        req.judge_plane = a.judge_plane;
        req.task_class = a.task_class;
        req.bridge_cal_sha256 = a.cal_sha;
        req.task_sha256 = a.task_sha;
        req.control_id = a.control_id;
        req.input_path = a.input_path;

        cyber::control::DlLlamaApi llama;
        const bool llama_ok = llama.load();
        cyber::control::BridgeExecutor exec(llama_ok ? &llama : nullptr);
        cyber::control::BridgeRequest breq;
        breq.preferred_tier = cyber::control::BridgeTier::TierAWhitebox;
        breq.model_id = a.model_id;
        const auto caps = exec.resolve(breq);

        const int64_t ts_ns = now_ts_ns();
        cyber::storage::FrontierWalStore wal;
        bool wal_open = false;
        std::string wal_open_status = "not-configured";
        if (!a.db_path.empty()) {
            std::string werr;
            if (wal.open(a.db_path, false, &werr)) {
                wal_open = true;
            } else {
                wal_open_status = werr.empty() ? "NODATA:wal-open-failed" : werr;
            }
        }
        const auto outcome = cyber::metrology::bridge_infer_and_persist(
            req, wal_open ? &wal : nullptr, ts_ns);
        const std::string wal_status =
            (a.db_path.empty() || wal_open) ? outcome.wal.status : wal_open_status;
        const bool persisted_ok =
            outcome.wal.persisted && (a.db_path.empty() || wal_open);

        if (a.json) {
            std::cout << "{\"verb\":\"bridge\",\"sub\":\"infer\",\"encoding_ok\":"
                      << (outcome.encoding_ok ? "true" : "false")
                      << ",\"encoding_sha256\":" << qstr(outcome.encoding_sha256)
                      << ",\"physics_verdict\":" << qstr(outcome.physics_verdict)
                      << ",\"physics_post_drift\":"
                      << fmt_double(outcome.physics_post_drift, 15)
                      << ",\"math_verdict\":" << qstr(outcome.math_verdict)
                      << ",\"math_accepted\":"
                      << (outcome.math_accepted ? "true" : "false")
                      << ",\"resolved_tier\":" << qstr(resolve_tier_label(caps.tier))
                      << ",\"downgrade_reason\":" << qstr(caps.downgrade_reason)
                      << ",\"verdict\":" << qstr(outcome.receipt.verdict)
                      << ",\"receipt_sha256\":" << qstr(outcome.receipt.receipt_sha256)
                      << ",\"wal_status\":" << qstr(wal_status)
                      << ",\"chain_sha256\":" << qstr(outcome.wal.chain_sha256)
                      << "}\n";
        } else {
            std::cout << "bridge infer: encode="
                      << (outcome.encoding_ok
                              ? std::string("ok")
                              : (outcome.encoding_nodata.empty()
                                     ? std::string("NODATA:encoding-failed")
                                     : outcome.encoding_nodata))
                      << " physics=" << outcome.physics_verdict
                      << " drift=" << fmt_double(outcome.physics_post_drift, 15)
                      << " math=" << outcome.math_verdict
                      << " tier=" << resolve_tier_label(caps.tier)
                      << " wal=" << wal_status << "\n";
        }
        return ((outcome.encoding_ok && outcome.physics_accepted) &&
                cli_wal_write_ok(wal_status, persisted_ok))
                   ? 0
                   : 1;
    }

    if (sub == "writeback" || sub == "verify-writeback") {
        const std::string domain = a.domain.empty() ? "both" : a.domain;
        if (domain != "physics" && domain != "math" && domain != "both") {
            return print_arg_error("bridge writeback", "unknown --domain: " + domain, a.json);
        }
        cyber::metrology::BridgeWritebackRequest req;
        req.bridge_id = a.kind + ":" + a.model_id;
        req.producer_plane =
            a.producer_plane.empty() ? "bridge_cli_producer" : a.producer_plane;
        req.judge_plane = a.judge_plane;
        req.task_class = a.task_class;
        req.bridge_cal_sha256 = a.cal_sha;
        req.task_sha256 = a.task_sha;
        req.control_id = a.control_id;
        req.input_path = a.input_path;
        req.domain = domain;
        req.claim_json = a.claim_json.empty() ? std::string("{\"expr\":\"2+3==5\"}")
                                              : a.claim_json;

        const int64_t ts_ns = now_ts_ns();
        cyber::storage::FrontierWalStore wal;
        bool wal_open = false;
        std::string wal_open_status = "not-configured";
        if (!a.db_path.empty()) {
            std::string werr;
            if (wal.open(a.db_path, false, &werr)) {
                wal_open = true;
            } else {
                wal_open_status = werr.empty() ? "NODATA:wal-open-failed" : werr;
            }
        }
        const auto outcome = cyber::metrology::bridge_writeback_and_persist(
            req, wal_open ? &wal : nullptr, ts_ns);
        const std::string wal_status =
            (a.db_path.empty() || wal_open) ? outcome.wal.status : wal_open_status;
        const bool persisted_ok =
            outcome.wal.persisted && (a.db_path.empty() || wal_open);
        if (a.json) {
            std::cout << "{\"verb\":\"bridge\",\"sub\":\"writeback\",\"domain\":"
                      << qstr(domain)
                      << ",\"verdict\":" << qstr(outcome.receipt.verdict)
                      << ",\"physics_verdict\":" << qstr(outcome.physics_verdict)
                      << ",\"physics_accepted\":"
                      << (outcome.physics_accepted ? "true" : "false")
                      << ",\"math_verdict\":" << qstr(outcome.math_verdict)
                      << ",\"math_accepted\":"
                      << (outcome.math_accepted ? "true" : "false")
                      << ",\"receipt_sha256\":"
                      << qstr(outcome.receipt.receipt_sha256)
                      << ",\"wal_status\":" << qstr(wal_status)
                      << ",\"chain_sha256\":" << qstr(outcome.wal.chain_sha256)
                      << "}\n";
        } else {
            std::cout << "bridge writeback: domain=" << domain
                      << " verdict=" << outcome.receipt.verdict
                      << " physics=" << outcome.physics_verdict
                      << " math=" << outcome.math_verdict
                      << " wal=" << wal_status << "\n";
        }
        return (outcome.accepted && cli_wal_write_ok(wal_status, persisted_ok)) ? 0 : 1;
    }

    if (sub == "kv-checkpoint" || sub == "kv") {
        if (a.kv_blob.empty()) {
            return print_arg_error("bridge kv-checkpoint", "missing --kv-blob", a.json);
        }
        const int64_t ts_ns = now_ts_ns();
        cyber::storage::BridgeKvCheckpointRow row;
        row.host_model_sha256 = resolve_cli_sha(
            a.kv_model_sha, "kv-model:" + a.model_id);
        const std::string cal_input = !a.kv_cal_sha.empty() ? a.kv_cal_sha : a.cal_sha;
        row.bridge_cal_sha256 = resolve_cli_sha(
            cal_input, "kv-cal:" + a.kind + ":" + a.model_id);
        row.bos_pos_zero = a.kv_bos_pos_zero;
        row.segment_count = a.has_kv_segments ? static_cast<int64_t>(a.kv_segments) : 1;
        row.blob_path = a.kv_blob;
        if (a.has_kv_byte_size) {
            row.byte_size = static_cast<int64_t>(a.kv_byte_size);
        } else {
            std::error_code ec;
            const auto sz = fs::file_size(a.kv_blob, ec);
            row.byte_size = ec ? 0 : static_cast<int64_t>(sz);
        }
        row.created_ts_ns = ts_ns;
        if (!a.kv_prefix.empty()) {
            row.prefix_hash = resolve_cli_sha(a.kv_prefix, "kv-prefix:" + a.kv_prefix);
        }

        std::string wal_status = "not-configured";
        std::string checkpoint_sha;
        bool persisted = false;
        if (!a.db_path.empty()) {
            cyber::storage::FrontierWalStore wal;
            std::string werr;
            if (!wal.open(a.db_path, false, &werr)) {
                wal_status = werr.empty() ? "NODATA:wal-open-failed" : werr;
            } else {
                if (a.kv_prefix.empty()) {
                    row.prefix_hash = cyber::core::sha256_hex(
                        "kv-prefix:" + a.model_id + ":" + std::to_string(ts_ns) + ":" + a.kv_blob);
                }
                if (!a.kv_parent.empty()) {
                    row.parent_checkpoint_sha256 = a.kv_parent;
                } else {
                    const auto existing = wal.list_bridge_kv_checkpoints(100000, &werr);
                    if (!existing.empty()) {
                        row.parent_checkpoint_sha256 = existing.back().checkpoint_sha256;
                    }
                }
                const auto wb = cyber::metrology::persist_bridge_kv_checkpoint(&wal, row);
                wal_status = wb.status;
                checkpoint_sha = wb.checkpoint_sha256;
                persisted = wb.persisted;
            }
        }

        if (a.json) {
            std::cout << "{\"verb\":\"bridge\",\"sub\":\"kv-checkpoint\",\"ok\":"
                      << (persisted ? "true" : "false")
                      << ",\"checkpoint_sha256\":" << qstr(checkpoint_sha)
                      << ",\"parent_checkpoint_sha256\":"
                      << qstr(row.parent_checkpoint_sha256)
                      << ",\"prefix_hash\":" << qstr(row.prefix_hash)
                      << ",\"bos_pos_zero\":" << (row.bos_pos_zero ? "true" : "false")
                      << ",\"byte_size\":" << row.byte_size
                      << ",\"wal_status\":" << qstr(wal_status)
                      << "}\n";
        } else {
            std::cout << "bridge kv-checkpoint: ok=" << (persisted ? "true" : "false")
                      << " sha=" << checkpoint_sha.substr(0, 16)
                      << " parent=" << row.parent_checkpoint_sha256.substr(0, 16)
                      << " wal=" << wal_status << "\n";
        }
        return persisted ? 0 : 1;
    }

    if (sub == "judge") {
        cyber::metrology::BridgeJudgeConfig cfg;
        cfg.db_path = a.db_path;
        cfg.judge_plane = a.judge_plane.empty() ? "L5_TRUST_VERIFIER" : a.judge_plane;
        cfg.expected_producer_plane = a.producer_plane;
        cfg.gallery_max_ticks = a.gallery_max_ticks;
        cfg.gallery_tick_ms = a.gallery_tick_ms;
        cfg.decode_ms = a.decode_ms;
        if (!a.panel_path.empty()) {
            std::ifstream in(a.panel_path);
            if (!in) {
                return print_arg_error("bridge judge", "cannot read --panel: " + a.panel_path, a.json);
            }
            cfg.producer_receipt_json =
                std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        }
        const auto rep = cyber::metrology::run_bridge_judge(cfg);
        if (a.json) {
            std::cout << rep.canonical_json << "\n";
        } else {
            std::cout << "bridge judge: verdict=" << rep.verdict
                      << " checks=" << rep.checks.size()
                      << " bridge_rows=" << rep.bridge_eval_rows
                      << " kv_rows=" << rep.kv_rows
                      << " dag_nodes=" << rep.dag_nodes
                      << " calibrations=" << rep.calibration_rows
                      << " seal=" << rep.payload_sha256.substr(0, 16) << "\n";
        }
        if (rep.verdict == "PASS") return 0;
        if (rep.verdict.rfind("NODATA", 0) == 0) return 2;
        return 1;
    }

    if (sub == "elicit") {
        StaticBridgeKg kg;
        kg.add_edge("Scheduler", "WalWriter", "persists_via", "receipt:wal-1");
        kg.add_edge("WalWriter", "ReplayGate", "verifies", "receipt:replay-1");

        cyber::control::EntitySource es;
        es.kg_nodes = kg.node_names();

        cyber::control::BridgeElicitationOptions opts;
        opts.enabled = true;
        opts.max_hops = 3;
        opts.limit = 8;

        const std::string prompt = "How does Scheduler connect to ReplayGate?";
        const auto res = cyber::control::elicit_bridge(
            kg, es, prompt, prompt,
            [](std::string_view) -> std::string { return "WalWriter"; },
            [](std::string_view p) -> std::string { return std::string("grounded:") + std::string(p.substr(0, std::min<size_t>(p.size(), 40))); },
            opts);

        const auto mob = cyber::mobilize::plan_mobilization(
            cyber::mobilize::FailureClass::CrossSourceConflict,
            "Scheduler->ReplayGate", false, 4);

        if (a.json) {
            std::cout << "{\"verb\":\"bridge\",\"sub\":\"elicit\",\"augmented\":"
                      << (res.augmented ? "true" : "false")
                      << ",\"verified_bridge\":" << qstr(res.receipt.bridge)
                      << ",\"model_calls\":" << res.model_calls
                      << ",\"receipt_sha256\":" << qstr(res.receipt.sha256)
                      << ",\"nodata\":" << qstr(res.nodata)
                      << ",\"mobilization_class\":" << qstr(cyber::mobilize::failure_class_name(mob.failure_class))
                      << ",\"triangulation_required\":" << (mob.triangulation.required ? "true" : "false")
                      << "}\n";
        } else {
            std::cout << "bridge elicit: augmented=" << (res.augmented ? "true" : "false")
                      << " bridge=" << res.receipt.bridge
                      << " calls=" << res.model_calls
                      << " mob=" << cyber::mobilize::failure_class_name(mob.failure_class) << "\n";
        }
        return res.augmented ? 0 : 1;
    }

    return print_arg_error("bridge", "unknown subcommand: " + sub, a.json);
}

/* ============================================================================
 * 2. cyber workflow run [--id W-01..W-11|all] [--db <path>] [--json]
 * ========================================================================== */
cyber::workflow::WorkflowRequest make_probe_workflow_req(cyber::workflow::WorkflowId id) {
    cyber::workflow::WorkflowRequest req;
    req.id = id;
    switch (id) {
        case cyber::workflow::WorkflowId::W01_EpistemicSynthesis:
            req.w01.query = "verify invariant contract";
            req.w01.claims = {
                {"WAL append preserves SHA-256 chain", true, "sha:wal-chain-probe", false},
                {"Speculative hypothesis unverified", false, "", true},
            };
            req.w01.synthesize = [](std::string_view q, const std::vector<std::string>& ev) {
                return std::string(q) + " [evidence=" + std::to_string(ev.size()) + "]";
            };
            break;
        case cyber::workflow::WorkflowId::W02_PostStateContractBuild:
            req.w02.contract.expected_files = {"include/cyber/frontier_surface_cmds.hpp"};
            req.w02.contract.expected_clauses = {"C1"};
            req.w02.contract.expected_tests = {"T1"};
            req.w02.execute_build = []() {
                cyber::workflow::PostStateObserved obs;
                obs.build_ok = true;
                obs.actual_files = {"include/cyber/frontier_surface_cmds.hpp"};
                obs.actual_clauses = {"C1"};
                obs.actual_tests = {"T1"};
                return obs;
            };
            break;
        case cyber::workflow::WorkflowId::W03_PdrRtv:
            req.w03.prompt = "select minimal invariant proof";
            req.w03.num_branches = 4;
            req.w03.generate = [](size_t idx, std::string_view) { return "cand-" + std::to_string(idx); };
            req.w03.distill = [](const std::vector<std::string>& cs) { return cs.empty() ? "" : cs[0]; };
            req.w03.refine = [](std::string_view, std::string_view d) { return std::string(d) + ":refined"; };
            req.w03.score_vote = [](std::string_view a, std::string_view b) { return a.compare(b); };
            break;
        case cyber::workflow::WorkflowId::W04_VeriHarnessDisagreement:
            req.w04.claims = {{"peer_a", "claim alpha"}, {"peer_b", "claim beta"}};
            req.w04.judge = [](std::string_view) { return "A"; };
            req.w04.challenge = [](std::string_view) { return "B"; };
            break;
        case cyber::workflow::WorkflowId::W05_SpeculativeCascade:
            req.w05.prompt = "check boundary condition";
            req.w05.difficulty_score = 0.25;
            req.w05.local_attempt = [](std::string_view) {
                return cyber::workflow::CascadeAttempt{true, 0.91, "local-ok"};
            };
            req.w05.cloud_attempt = [](std::string_view) {
                return cyber::workflow::CascadeAttempt{true, 0.95, "cloud-ok"};
            };
            break;
        case cyber::workflow::WorkflowId::W06_CounterfactualBisect:
            req.w06.revisions = {"r0", "r1", "r2", "r3"};
            req.w06.predicate = [](std::string_view rev) { return rev == "r0" || rev == "r1"; };
            req.w06.counterfactual_check = [](std::string_view culprit) { return culprit == "r2"; };
            break;
        case cyber::workflow::WorkflowId::W07_SkillCompilation:
            req.w07.skill_id = "skill.wal.check";
            req.w07.trace_steps = {"open_wal", "verify_chain", "report"};
            req.w07.rights_cleared = true;
            req.w07.producer_id = "producer_plane";
            req.w07.judge_id = "judge_plane";
            req.w07.holdout_passed = 5;
            req.w07.holdout_total = 5;
            req.w07.compile = [](const std::vector<std::string>& t) {
                return "compiled_steps=" + std::to_string(t.size());
            };
            break;
        case cyber::workflow::WorkflowId::W08_GrammarFastPathShield:
            req.w08.prompt = "emit json receipt";
            req.w08.grammar_id = "json_v1";
            req.w08.generate_constrained = [](std::string_view, std::string_view) { return "{\"ok\":true}"; };
            req.w08.fortress_scan = [](std::string_view) {
                return cyber::workflow::FortressGateVerdict{false, 0, "clean"};
            };
            break;
        case cyber::workflow::WorkflowId::W09_SequentialEdflEarlyStop:
            req.w09.alpha = 0.05;
            req.w09.null_mean = 0.5;
            req.w09.samples = {0.9, 0.92, 0.95, 0.88, 0.94, 0.91, 0.96, 0.93, 0.97, 0.92, 0.95, 0.94};
            break;
        case cyber::workflow::WorkflowId::W10_CorrelatedVerifierCascade:
            req.w10.plane_error_rates = {0.05, 0.05, 0.05};
            req.w10.corr_matrix = {
                {1.0, 0.25, 0.25},
                {0.25, 1.0, 0.25},
                {0.25, 0.25, 1.0},
            };
            break;
        case cyber::workflow::WorkflowId::W11_MinionsPrivateFilter:
            req.w11.task_prompt = "summarize sanitized findings";
            req.w11.private_chunks = {{"c1", "SECRET_TOKEN_XYZ_123456 clean metric=42", {"SECRET_TOKEN_XYZ_123456"}}};
            req.w11.cloud_plan = [](std::string_view) { return std::vector<std::string>{"extract metric"}; };
            req.w11.local_filter = [](std::string_view, const cyber::workflow::PrivateChunk&) {
                return "metric=42";
            };
            req.w11.cloud_aggregate = [](std::string_view, const std::vector<std::string>& s) {
                return "agg:" + (s.empty() ? std::string("none") : s[0]);
            };
            break;
    }
    return req;
}

int handle_workflow(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "run" : a.sub;
    if (sub != "run") return print_arg_error("workflow", "unknown subcommand: " + sub, a.json);

    std::vector<cyber::workflow::WorkflowId> ids;
    if (a.workflow_id == "all") {
        const char* all_codes[11] = {"W-01","W-02","W-03","W-04","W-05","W-06","W-07","W-08","W-09","W-10","W-11"};
        for (const char* c : all_codes) {
            if (auto parsed = cyber::workflow::parse_workflow_id(c)) ids.push_back(*parsed);
        }
    } else {
        auto parsed = cyber::workflow::parse_workflow_id(a.workflow_id);
        if (!parsed) return print_arg_error("workflow run", "invalid --id: " + a.workflow_id, a.json);
        ids.push_back(*parsed);
    }

    std::vector<cyber::workflow::WorkflowReceipt> receipts;
    bool all_verified = true;
    std::string wal_status = "not-requested";
    cyber::storage::FrontierWalStore wal;
    bool wal_open = false;
    if (!a.db_path.empty()) {
        std::string werr;
        wal_open = wal.open(a.db_path, false, &werr);
        wal_status = wal_open ? "open" : ("NODATA:wal-open-failed:" + werr);
    }

    for (auto id : ids) {
        auto rec = cyber::workflow::dispatch_workflow(make_probe_workflow_req(id));
        const bool verified = cyber::workflow::verify_workflow_receipt(rec);
        all_verified = all_verified && verified;
        if (wal_open) {
            std::string werr;
            std::string payload = "{\"workflow_code\":" + qstr(rec.workflow_code) +
                                  ",\"verdict\":" + qstr(rec.verdict) +
                                  ",\"receipt_sha256\":" + qstr(rec.receipt_sha256) + "}";
            if (wal.append_receipt("workflow_episodes",
                                   rec.workflow_code + ":" + rec.receipt_sha256.substr(0, 12),
                                   payload, now_ts_ns(), nullptr, &werr)) {
                wal_status = "persisted";
            } else {
                wal_status = "NODATA:wal-write-failed:" + werr;
            }
        }
        receipts.push_back(std::move(rec));
    }

    if (a.json) {
        std::cout << "{\"verb\":\"workflow\",\"sub\":\"run\",\"provenance\":\"MODEL:probe-callbacks\",\"all_verified\":"
                  << (all_verified ? "true" : "false")
                  << ",\"wal_status\":" << qstr(wal_status)
                  << ",\"results\":[";
        for (size_t i = 0; i < receipts.size(); ++i) {
            if (i) std::cout << ",";
            const auto& r = receipts[i];
            std::cout << "{\"workflow_code\":" << qstr(r.workflow_code)
                      << ",\"title\":" << qstr(cyber::workflow::workflow_id_title(r.id))
                      << ",\"ok\":" << (r.ok ? "true" : "false")
                      << ",\"verdict\":" << qstr(r.verdict)
                      << ",\"summary\":" << qstr(r.summary)
                      << ",\"receipt_sha256\":" << qstr(r.receipt_sha256) << "}";
        }
        std::cout << "]}\n";
    } else {
        for (const auto& r : receipts) {
            std::cout << "workflow " << r.workflow_code << ": verdict=" << r.verdict
                      << " ok=" << (r.ok ? "true" : "false")
                      << " sha=" << r.receipt_sha256.substr(0, 16) << "\n";
        }
    }
    return all_verified ? 0 : 1;
}

/* ============================================================================
 * 3. cyber loop status [--db <path>] [--json]
 * ========================================================================== */
/* ============================================================================
 * 3a. cyber loop dag status|verify|append [--db <path>] [--json]
 *
 * Production call path for the Plan 39 GitHarness Turn/Hypothesis DAG. The
 * frontier WAL is the single authority: append loads the existing chain,
 * rejects missing/corrupt parents, persists the immutable node and re-verifies
 * the WAL parent chain. No state is written anywhere else.
 * ========================================================================== */
int handle_loop_dag(const CommonArgs& a, const std::string& action_in) {
    using namespace cyber::dag;
    const std::string action = action_in.empty() ? std::string("status") : action_in;
    auto emit_err = [&](const std::string& verdict, const std::string& detail,
                        int rc) -> int {
        if (a.json) {
            std::cout << "{\"verb\":\"loop\",\"sub\":\"dag\",\"action\":" << qstr(action)
                      << ",\"ok\":false,\"verdict\":" << qstr(verdict)
                      << ",\"detail\":" << qstr(detail) << "}\n";
        } else {
            std::cerr << "loop dag " << action << ": " << verdict
                      << (detail.empty() ? std::string() : (" (" + detail + ")")) << "\n";
        }
        return rc;
    };
    if (action != "status" && action != "verify" && action != "append") {
        return print_arg_error("loop dag", "unknown subcommand: " + action, a.json);
    }
    if (a.db_path.empty()) return emit_err("NODATA:frontier-db-not-provided", "", 1);

    if (action == "status" || action == "verify") {
        if (!fs::exists(a.db_path)) {
            return emit_err("NODATA:frontier-db-absent:" + a.db_path, "", 1);
        }
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        if (!wal.open(a.db_path, true, &werr)) {
            return emit_err("NODATA:wal-open-failed:" + werr, "", 1);
        }
        GitHarnessDag dag;
        std::string lerr;
        if (!dag.load(wal, &lerr)) {
            return emit_err(lerr.empty() ? "RED:dag-load-failed" : lerr, "", 1);
        }
        std::string cerr;
        std::string perr;
        const bool chain_ok = dag.verify_chain(&cerr);
        const bool parents_ok = wal.verify_git_harness_parents(&perr);
        const bool ok = chain_ok && parents_ok && cerr.empty() && perr.empty();
        size_t root_count = 0, talker = 0, reasoner = 0;
        const auto nodes = dag.nodes();
        for (const auto& n : nodes) {
            if (n.kind == GitHarnessNodeKind::Root) ++root_count;
            if (n.mode == GitHarnessMode::Talker) ++talker;
            else if (n.mode == GitHarnessMode::Reasoner) ++reasoner;
        }
        const auto tips = dag.tips();
        const std::string verdict =
            ok ? std::string("OK:dag-") + action
               : (!cerr.empty() ? cerr : (!perr.empty() ? perr : "RED:dag-invalid"));
        if (a.json) {
            std::cout << "{\"verb\":\"loop\",\"sub\":\"dag\",\"action\":" << qstr(action)
                      << ",\"ok\":" << (ok ? "true" : "false")
                      << ",\"verdict\":" << qstr(verdict)
                      << ",\"node_count\":" << nodes.size()
                      << ",\"root_count\":" << root_count
                      << ",\"talker_count\":" << talker
                      << ",\"reasoner_count\":" << reasoner
                      << ",\"chain_ok\":" << (chain_ok ? "true" : "false")
                      << ",\"wal_parents_ok\":" << (parents_ok ? "true" : "false")
                      << ",\"error\":" << qstr(cerr.empty() ? perr : cerr)
                      << ",\"tips\":[";
            for (size_t i = 0; i < tips.size(); ++i) {
                if (i) std::cout << ",";
                std::cout << qstr(tips[i]);
            }
            std::cout << "],\"nodes\":[";
            for (size_t i = 0; i < nodes.size(); ++i) {
                if (i) std::cout << ",";
                const auto& n = nodes[i];
                std::cout << "{\"node_sha256\":" << qstr(n.node_sha256)
                          << ",\"kind\":" << qstr(git_harness_kind_name(n.kind))
                          << ",\"mode\":" << qstr(git_harness_mode_name(n.mode))
                          << ",\"phase\":" << qstr(n.phase)
                          << ",\"provenance\":" << qstr(git_harness_provenance_name(n.provenance_channel))
                          << ",\"hypothesis_id\":" << qstr(n.hypothesis_id)
                          << ",\"receipt_sha256\":" << qstr(n.receipt_sha256)
                          << ",\"parents\":[";
                for (size_t j = 0; j < n.parent_sha256.size(); ++j) {
                    if (j) std::cout << ",";
                    std::cout << qstr(n.parent_sha256[j]);
                }
                std::cout << "]}";
            }
            std::cout << "]}\n";
        } else {
            std::cout << "loop dag " << action << ": verdict=" << verdict
                      << " nodes=" << nodes.size() << " roots=" << root_count
                      << " talker=" << talker << " reasoner=" << reasoner
                      << " tips=" << tips.size() << "\n";
        }
        return ok ? 0 : 1;
    }

    /* append: single WAL authority. */
    cyber::storage::FrontierWalStore wal;
    std::string werr;
    if (!wal.open(a.db_path, false, &werr)) {
        return emit_err("NODATA:wal-open-failed:" + werr, "", 1);
    }
    GitHarnessDag dag;
    std::string lerr;
    if (!dag.load(wal, &lerr)) {
        return emit_err(lerr.empty() ? "RED:dag-load-failed" : lerr, "", 1);
    }
    GitHarnessMode mode;
    if (!git_harness_parse_mode(a.dag_mode, mode)) {
        return emit_err("NODATA:unknown-mode:" + a.dag_mode, "", 1);
    }
    GitHarnessNodeKind kind;
    if (!git_harness_parse_kind(a.dag_kind, kind)) {
        return emit_err("NODATA:unknown-kind:" + a.dag_kind, "", 1);
    }
    GitHarnessProvenance prov;
    if (!git_harness_parse_provenance(a.dag_provenance, prov)) {
        return emit_err("NODATA:unknown-provenance:" + a.dag_provenance, "", 1);
    }
    GitHarnessAppendSpec spec;
    spec.kind = kind;
    spec.mode = mode;
    spec.phase = a.dag_phase;
    spec.provenance_channel = prov;
    spec.hypothesis_id = a.dag_hypothesis_id;
    spec.belief_diff_sha256 = a.dag_belief_diff_sha;
    spec.receipt_sha256 = a.dag_receipt_sha;
    spec.ts_ns = now_ts_ns();
    std::string parent_list = a.dag_parents.empty() ? a.kv_parent : a.dag_parents;
    size_t start = 0;
    while (start <= parent_list.size()) {
        const size_t comma = parent_list.find(',', start);
        const size_t end = (comma == std::string::npos) ? parent_list.size() : comma;
        if (end > start) spec.parents.emplace_back(parent_list.substr(start, end - start));
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    if (kind == GitHarnessNodeKind::Turn && a.has_dag_content) {
        spec.payload_json = "{\"content\":" + qstr(a.dag_content) + "}";
    } else if (kind == GitHarnessNodeKind::Abort && a.has_dag_reason) {
        spec.payload_json = "{\"reason\":" + qstr(a.dag_reason) + "}";
    } else if (a.has_dag_payload) {
        spec.payload_json = a.dag_payload;
    } else {
        spec.payload_json = "{}";
    }
    if (kind == GitHarnessNodeKind::Merge) {
        spec.merge_receipt.receipt_sha256 = a.dag_receipt_sha;
        spec.merge_receipt.producer_plane = a.producer_plane;
        spec.merge_receipt.judge_plane = a.judge_plane;
        spec.merge_receipt.verdict = a.dag_verdict;
    }
    const auto res = dag.append(spec);
    if (!res.ok) return emit_err(res.status, "", 1);
    std::string perr;
    if (!dag.persist(wal, &perr)) {
        return emit_err(perr.empty() ? "NODATA:wal-write-failed" : perr, "", 1);
    }
    if (a.json) {
        std::cout << "{\"verb\":\"loop\",\"sub\":\"dag\",\"action\":\"append\""
                  << ",\"ok\":true,\"verdict\":\"OK:dag-append\""
                  << ",\"node_sha256\":" << qstr(res.node_sha256)
                  << ",\"kind\":" << qstr(git_harness_kind_name(kind))
                  << ",\"mode\":" << qstr(git_harness_mode_name(mode))
                  << ",\"phase\":" << qstr(a.dag_phase)
                  << ",\"parents\":[";
        for (size_t i = 0; i < spec.parents.size(); ++i) {
            if (i) std::cout << ",";
            std::cout << qstr(spec.parents[i]);
        }
        std::cout << "],\"receipt_sha256\":" << qstr(a.dag_receipt_sha)
                  << ",\"hypothesis_id\":" << qstr(a.dag_hypothesis_id)
                  << ",\"wal_status\":\"persisted\"}\n";
    } else {
        std::cout << "loop dag append: ok sha=" << res.node_sha256
                  << " kind=" << git_harness_kind_name(kind)
                  << " mode=" << git_harness_mode_name(mode)
                  << " wal=persisted\n";
    }
    return 0;
}

int handle_loop(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "status" : a.sub;
    if (sub != "status") return print_arg_error("loop", "unknown subcommand: " + sub, a.json);

    cyber::control::TurnStateMachine tsm(cyber::control::TurnMode::ChatFast);
    const std::array<cyber::control::TurnStage, 7> stages = {
        cyber::control::TurnStage::S1_Classify,
        cyber::control::TurnStage::S2_Forage,
        cyber::control::TurnStage::S3_Compile,
        cyber::control::TurnStage::S4_Execute,
        cyber::control::TurnStage::S5_Verify,
        cyber::control::TurnStage::S6_Consolidate,
        cyber::control::TurnStage::S7_Compact,
    };
    bool turn_walk_ok = true;
    for (size_t i = 1; i < stages.size(); ++i) {
        if (!tsm.advance_to(stages[i]).ok) turn_walk_ok = false;
    }

    cyber::runtime::SupervisorStateMachine ssm;
    const auto sup_json = ssm.status_json();
    const std::array<cyber::runtime::SupervisorState, 6> sup_states = {
        cyber::runtime::SupervisorState::Idle,
        cyber::runtime::SupervisorState::Attaching,
        cyber::runtime::SupervisorState::Active,
        cyber::runtime::SupervisorState::Draining,
        cyber::runtime::SupervisorState::Halted,
        cyber::runtime::SupervisorState::Indexing,
    };

    const std::array<std::string_view, 27> all_tables = {
        "cognitive_control_state","energy_receipts","clause_repair_runs","workflow_episodes",
        "forage_receipts","bridge_receipts","belief_entries","masked_observation_ptrs","synapse_edges",
        "sheaf_kernel_receipts",
        "homeostasis_ticks","preset_bandit_state","qd_archive_cells","experiment_receipts","retire_ledger",
        "provider_capabilities","routing_receipts",
        "math_lab_trials",
        "validation_runs","canary_results","replication_receipts",
        "bridge_calibrations","bridge_eval_receipts","bridge_kv_checkpoints","conversation_turns",
        "git_harness_nodes","receipts_v3",
    };

    std::string wal_status = "NODATA:frontier-db-not-provided";
    std::vector<std::pair<std::string_view, int64_t>> counts;
    if (!a.db_path.empty()) {
        if (!fs::exists(a.db_path)) {
            wal_status = "NODATA:frontier-db-absent:" + a.db_path;
        } else {
            cyber::storage::FrontierWalStore wal;
            std::string werr;
            if (wal.open(a.db_path, true, &werr)) {
                wal_status = "OK";
                for (auto t : all_tables) {
                    counts.emplace_back(t, wal.row_count(t, &werr));
                }
            } else {
                wal_status = werr;
            }
        }
    }

    if (a.json) {
        std::cout << "{\"verb\":\"loop\",\"sub\":\"status\",\"turn_walk_ok\":"
                  << (turn_walk_ok ? "true" : "false")
                  << ",\"turn_stages\":[";
        for (size_t i = 0; i < stages.size(); ++i) {
            if (i) std::cout << ",";
            std::cout << qstr(cyber::control::turn_stage_name(stages[i]));
        }
        std::cout << "],\"supervisor_states\":[";
        for (size_t i = 0; i < sup_states.size(); ++i) {
            if (i) std::cout << ",";
            std::cout << qstr(cyber::runtime::supervisor_state_name(sup_states[i]));
        }
        std::cout << "],\"supervisor\":" << sup_json
                  << ",\"wal_status\":" << qstr(wal_status)
                  << ",\"wal_row_counts\":{";
        for (size_t i = 0; i < counts.size(); ++i) {
            if (i) std::cout << ",";
            std::cout << qstr(counts[i].first) << ":" << counts[i].second;
        }
        std::cout << "}}\n";
    } else {
        std::cout << "loop status: turn_stages=7(walk_ok=" << (turn_walk_ok ? "true" : "false")
                  << ") supervisor_states=6 wal=" << wal_status
                  << " tables=" << counts.size() << "\n";
    }
    return 0;
}

/* ============================================================================
 * 4. cyber energy verify [--db <path>] [--json]
 * ========================================================================== */
int handle_energy(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "verify" : a.sub;
    if (sub != "verify") return print_arg_error("energy", "unknown subcommand: " + sub, a.json);

    cyber::energy::TextVerifierSpec spec;
    spec.required_tokens = {"receipt", "sha256"};
    spec.forbidden_tokens = {"UNVERIFIED_BYPASS"};
    spec.contradiction_pairs = {{"VERIFIED", "CONTRADICTED"}};
    spec.check_balanced_brackets = true;
    spec.count_nodata_markers = true;

    cyber::energy::EnergyVerifierConfig cfg;
    cfg.k_candidates = 3;
    cfg.max_repair_rounds = 2;
    cfg.seed = 42;
    cfg.verifier_enabled = true;

    const auto checker = cyber::energy::make_text_checker(spec);
    const auto proposer = [](std::size_t attempt, std::uint64_t,
                             const std::vector<cyber::energy::EnergyTerm>& ce, int round) {
        cyber::energy::Candidate c;
        c.id = "cand-" + std::to_string(attempt);
        if (round == 0 && attempt == 0) {
            c.text = "{draft missing token}";
        } else if (round == 0 && attempt == 1) {
            c.text = "{receipt sha256 verified (unbalanced}";
        } else if (!ce.empty() || attempt >= 2) {
            c.text = "{receipt sha256}";
        } else {
            c.text = "{receipt sha256}";
        }
        return c;
    };

    const auto rec = cyber::energy::run_energy_verifier(cfg, proposer, checker);

    cyber::bridge::PhysicsWritebackRequest preq;
    preq.producer_plane = "energy_cli_probe";
    preq.judge_plane = "physics_firewall";
    preq.proposed_state = {0.707, 0.707};
    cyber::bridge::InvariantSpec inv;
    inv.name = "unit_norm";
    inv.kind = cyber::bridge::InvariantSpec::Kind::Quadratic;
    inv.weights = {1.0, 1.0};
    inv.target_value = 1.0;
    inv.tolerance = 1e-12;
    preq.invariants.push_back(inv);
    const auto pv = cyber::bridge::verify_physics_writeback(preq);

    std::string wal_status = "not-requested";
    if (!a.db_path.empty()) {
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        std::string payload = "{\"verdict\":" + qstr(rec.verdict) +
                              ",\"physics_verdict\":" + qstr(pv.verdict) +
                              ",\"sha256\":" + qstr(rec.sha256) + "}";
        if (wal.open(a.db_path, false, &werr) &&
            wal.append_receipt("energy_receipts", "energy:" + rec.sha256.substr(0, 12),
                               payload, now_ts_ns(), nullptr, &werr)) {
            wal_status = "persisted";
        } else {
            wal_status = "NODATA:wal-write-failed:" + werr;
        }
    }

    if (a.json) {
        std::cout << "{\"verb\":\"energy\",\"sub\":\"verify\",\"verdict\":" << qstr(rec.verdict)
                  << ",\"candidates_evaluated\":" << rec.candidates.size()
                  << ",\"rounds_used\":" << rec.rounds_used
                  << ",\"sha256\":" << qstr(rec.sha256)
                  << ",\"physics_verdict\":" << qstr(pv.verdict)
                  << ",\"physics_post_drift\":" << fmt_double(pv.post_projection_max_drift, 15)
                  << ",\"wal_status\":" << qstr(wal_status) << "}\n";
    } else {
        std::cout << "energy verify: verdict=" << rec.verdict
                  << " candidates=" << rec.candidates.size()
                  << " physics=" << pv.verdict
                  << " drift=" << fmt_double(pv.post_projection_max_drift, 15)
                  << " sha=" << rec.sha256.substr(0, 16) << "\n";
    }
    return (rec.accepted_ok() && pv.accepted) ? 0 : 1;
}

/* ============================================================================
 * 5. cyber repair run [--db <path>] [--json]
 * ========================================================================== */
int handle_repair(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "run" : a.sub;
    if (sub != "run") return print_arg_error("repair", "unknown subcommand: " + sub, a.json);

    const std::string draft =
        "line1: header invariant ok\n"
        "line2: check = BAD_VALUE;\n"
        "line3: footer intact\n"
        "line4: trailing ok\n"
        "line5: sealed ok\n";

    cyber::clause_repair::ClauseRepairConfig cfg;
    cfg.enabled = true;
    cfg.max_steps = 3;
    cfg.max_spans_per_step = 2;
    cfg.degrade_clause_fraction = 0.50;
    cfg.degrade_byte_fraction = 0.50;
    cfg.seed = 7;

    const auto verifier = [](std::string_view text) {
        cyber::clause_repair::VerifierReport rep;
        if (text.find("BAD_VALUE") != std::string_view::npos) {
            cyber::clause_repair::VerifierFailure f;
            f.clause_id = "CLAUSE:bad-value";
            f.reason = "must replace BAD_VALUE with GOOD_VALUE";
            f.start_line = 2;
            f.end_line = 2;
            f.confidence = 0.1;
            f.severity = 2.0;
            rep.failures.push_back(std::move(f));
        }
        return rep;
    };
    const auto infill = [](const cyber::clause_repair::InfillRequest&) {
        return std::string("line2: check = GOOD_VALUE;\n");
    };

    const auto res = cyber::clause_repair::run_clause_repair(draft, verifier, infill, cfg);

    std::string wal_status = "not-requested";
    if (!a.db_path.empty()) {
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        const std::string outcome_name = cyber::clause_repair::clause_repair_outcome_name(res.outcome);
        std::string payload = "{\"outcome\":" + qstr(outcome_name) +
                              ",\"accepted\":" + (res.accepted ? "true" : "false") +
                              ",\"receipts\":" + std::to_string(res.receipts.size()) + "}";
        if (wal.open(a.db_path, false, &werr) &&
            wal.append_receipt("clause_repair_runs",
                               "repair:" + cyber::core::sha256_hex(payload).substr(0, 12),
                               payload, now_ts_ns(), nullptr, &werr)) {
            wal_status = "persisted";
        } else {
            wal_status = "NODATA:wal-write-failed:" + werr;
        }
    }

    if (a.json) {
        std::cout << "{\"verb\":\"repair\",\"sub\":\"run\",\"accepted\":"
                  << (res.accepted ? "true" : "false")
                  << ",\"outcome\":" << qstr(cyber::clause_repair::clause_repair_outcome_name(res.outcome))
                  << ",\"receipts\":" << res.receipts.size()
                  << ",\"verifier_calls\":" << res.verifier_calls
                  << ",\"model_calls\":" << res.model_calls
                  << ",\"wal_status\":" << qstr(wal_status) << "}\n";
    } else {
        std::cout << "repair run: accepted=" << (res.accepted ? "true" : "false")
                  << " outcome=" << cyber::clause_repair::clause_repair_outcome_name(res.outcome)
                  << " receipts=" << res.receipts.size()
                  << " verifier_calls=" << res.verifier_calls << "\n";
    }
    return res.accepted ? 0 : 1;
}

/* ============================================================================
 * 6. cyber forage run [--budget N] [--db <path>] [--json]
 * ========================================================================== */
int handle_forage(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "run" : a.sub;
    if (sub != "run") return print_arg_error("forage", "unknown subcommand: " + sub, a.json);

    cyber::context::SynapseGraph sg;
    std::string graph_source = "MODEL:probe-graph";
    if (!a.db_path.empty() && fs::exists(a.db_path)) {
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        if (wal.open(a.db_path, true, &werr)) {
            const auto rows = wal.load_synapse_edges(0, 256, &werr);
            if (!rows.empty()) {
                graph_source = "WAL:" + a.db_path;
                for (const auto& r : rows) {
                    cyber::context::BiTemporalEdge e;
                    e.src = r.src;
                    e.dst = r.dst;
                    e.weight = r.weight;
                    e.t_valid_from = static_cast<uint64_t>(std::max<int64_t>(0, r.t_valid_from));
                    e.t_valid_to = static_cast<uint64_t>(std::max<int64_t>(0, r.t_valid_to));
                    e.t_ingested = static_cast<uint64_t>(std::max<int64_t>(0, r.t_ingested));
                    sg.add_edge(std::move(e));
                }
            }
        }
    }
    if (sg.edge_count() == 0) {
        sg.add_edge({"wal", "sheaf", 0.9, 1, 0, 1});
        sg.add_edge({"sheaf", "governor", 0.8, 1, 0, 1});
        sg.add_edge({"wal", "belief", 0.7, 1, 0, 1});
    }
    const auto all_nodes = sg.nodes();
    std::vector<std::string> seeds;
    if (!all_nodes.empty()) seeds.push_back(all_nodes.front());
    const auto syn = sg.spread_activation(seeds);

    std::vector<cyber::context::RgChunkNode> rg_nodes = {
        {"chunk_ir_0", cyber::core::sha256_hex("ir0"), true, 1.0},
        {"chunk_ir_1", cyber::core::sha256_hex("ir1"), true, 1.0},
        {"chunk_uv_0", cyber::core::sha256_hex("uv0"), false, 0.5},
    };
    std::vector<cyber::context::RgEdge> rg_edges = {{0, 2, 0.8}, {2, 1, 0.7}};
    const auto rg = cyber::context::rg_compact_context(rg_nodes, rg_edges);

    cyber::context::MemoryTierQuery mq;
    mq.in_working_hot = true;
    mq.cached_confidence = 0.9;
    mq.min_confidence = 0.5;
    const auto tier = cyber::context::route_memory_tier(mq);

    cyber::context::ForageSource s1;
    s1.id = "src_wal";
    s1.kind = cyber::context::ForageKind::FileExcerpt;
    s1.text = "frontier_wal enforces sha256 chain across 26 canonical tables";
    s1.identifiers = {"frontier_wal", "sha256"};
    s1.targets = {"wal"};

    cyber::context::ForageSource s2;
    s2.id = "src_sheaf";
    s2.kind = cyber::context::ForageKind::KgNeighbour;
    s2.text = "cellular_sheaf verifies exact integer H1 cohomology";
    s2.identifiers = {"cellular_sheaf", "cohomology"};
    s2.targets = {"sheaf"};

    cyber::context::ForageOptions fopts;
    fopts.budget = a.budget;
    const auto fres = cyber::context::forage_context("verify frontier_wal and cellular_sheaf", {s1, s2}, fopts);

    if (a.json) {
        std::cout << "{\"verb\":\"forage\",\"sub\":\"run\",\"budget\":" << a.budget
                  << ",\"graph_source\":" << qstr(graph_source)
                  << ",\"synapse_ranked\":" << syn.ranked.size()
                  << ",\"rg_converged\":" << (rg.converged ? "true" : "false")
                  << ",\"rg_sha256\":" << qstr(rg.sha256)
                  << ",\"memory_tier\":" << qstr(cyber::context::memory_tier_name(tier.tier))
                  << ",\"forage_selected\":" << fres.receipt.selected.size()
                  << ",\"forage_cost\":" << fres.receipt.total_cost
                  << ",\"forage_sha256\":" << qstr(fres.receipt.sha256)
                  << ",\"forage_nodata\":" << qstr(fres.nodata) << "}\n";
    } else {
        std::cout << "forage run: graph=" << graph_source
                  << " synapse=" << syn.ranked.size()
                  << " rg_converged=" << (rg.converged ? "true" : "false")
                  << " tier=" << cyber::context::memory_tier_name(tier.tier)
                  << " selected=" << fres.receipt.selected.size()
                  << " cost=" << fres.receipt.total_cost << "/" << a.budget << "\n";
    }
    return fres.ok() ? 0 : 1;
}

/* ============================================================================
 * 7. cyber belief status|verify [--db <path>] [--subject <id>] [--json]
 * ========================================================================== */
int handle_belief(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "status" : a.sub;
    if (sub != "status" && sub != "verify") {
        return print_arg_error("belief", "unknown subcommand: " + sub, a.json);
    }

    std::vector<cyber::storage::BeliefEntryRow> entries;
    std::string wal_status = "NODATA:frontier-db-not-provided";
    if (!a.db_path.empty()) {
        if (!fs::exists(a.db_path)) {
            wal_status = "NODATA:frontier-db-absent:" + a.db_path;
        } else {
            cyber::storage::FrontierWalStore wal;
            std::string werr;
            if (wal.open(a.db_path, true, &werr)) {
                entries = wal.query_beliefs(a.subject, 0, 128, &werr);
                wal_status = werr.empty() ? "OK" : werr;
            } else {
                wal_status = werr;
            }
        }
    }

    cyber::metrology::ContradictionQuarantine quarantine;
    for (const auto& e : entries) {
        cyber::metrology::AssertiveClaim c;
        c.subject_root = e.subject;
        c.exclusive_slot = e.predicate;
        c.value = e.object_val;
        c.confidence_q32 = (e.status == "VERIFIED" || e.status == "CONTRADICTED")
                               ? cyber::metrology::ContradictionQuarantine::kOneQ32
                               : (cyber::metrology::ContradictionQuarantine::kOneQ32 / 2u);
        c.source_id = e.evidence_sha;
        quarantine.ingest(c);
    }

    cyber::metrology::SplitConformalV1 sc;
    std::vector<uint64_t> cal_probs = {
        cyber::metrology::SplitConformalV1::prob_to_q32(0.92),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.88),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.95),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.81),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.90),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.87),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.93),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.89),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.94),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.86),
    };
    sc.calibrate_from_probs_q32(cal_probs, 1u, 10u);
    const std::array<uint64_t, 2> test_probs = {
        cyber::metrology::SplitConformalV1::prob_to_q32(0.93),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.07),
    };
    const auto conf_dec = sc.predict_q32(test_probs.data(), test_probs.size());

    cyber::frontier::DensityBeliefState dbs;
    dbs.rank = 2;
    dbs.dim = 4;
    dbs.psi_re = {1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0};
    dbs.psi_im.assign(8, 0.0);
    dbs.weights = {0.7, 0.3};
    const auto vne = cyber::frontier::von_neumann_entropy(dbs);

    cyber::control::belief::BeliefState chain;
    cyber::control::belief::BeliefProposal p;
    p.clause_id = "C_PROBE";
    p.text = "belief verification probe";
    p.target = cyber::control::belief::ClauseState::Verified;
    p.evidence_kind = cyber::control::belief::EvidenceKind::VerifierReceipt;
    p.evidence_ref = cyber::core::sha256_hex("belief-probe");
    const auto gate = chain.apply(p);
    const auto cver = chain.verify_chain();

    if (a.json) {
        std::cout << "{\"verb\":\"belief\",\"sub\":" << qstr(sub)
                  << ",\"wal_status\":" << qstr(wal_status)
                  << ",\"belief_entries\":" << entries.size()
                  << ",\"contradictions\":" << quarantine.contradictions().size()
                  << ",\"conformal_q_hat_q32\":" << sc.q_hat_q32()
                  << ",\"conformal_set_size\":" << conf_dec.prediction_set.size()
                  << ",\"dm_vne_ok\":" << (vne.ok ? "true" : "false")
                  << ",\"dm_vne_entropy\":" << fmt_double(vne.entropy, 8)
                  << ",\"chain_gate_admitted\":" << (gate.admitted ? "true" : "false")
                  << ",\"chain_ok\":" << (cver.ok ? "true" : "false") << "}\n";
    } else {
        std::cout << "belief " << sub << ": wal=" << wal_status
                  << " entries=" << entries.size()
                  << " contradictions=" << quarantine.contradictions().size()
                  << " vne=" << fmt_double(vne.entropy, 6)
                  << " chain_ok=" << (cver.ok ? "true" : "false") << "\n";
    }
    return (vne.ok && cver.ok) ? 0 : 1;
}

/* ============================================================================
 * 8. cyber sheaf gate [--repo <path>] [--db <path>] [--json]
 * ========================================================================== */
int handle_sheaf(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "gate" : a.sub;
    if (sub != "gate") return print_arg_error("sheaf", "unknown subcommand: " + sub, a.json);

    fs::path repo(a.repo_path);
    if (!fs::exists(repo)) {
        if (a.json) {
            std::cout << "{\"verb\":\"sheaf\",\"sub\":\"gate\",\"ok\":false,\"reason\":"
                      << qstr("NODATA:repo-absent:" + a.repo_path) << "}\n";
        } else {
            std::cerr << "NODATA:repo-absent:" << a.repo_path << "\n";
        }
        return 1;
    }

    std::vector<fs::path> scan_files;
    auto collect_dir = [&](const fs::path& dir) {
        if (!fs::exists(dir) || !fs::is_directory(dir)) return;
        std::error_code ec;
        for (const auto& entry : fs::recursive_directory_iterator(dir, ec)) {
            if (!entry.is_regular_file()) continue;
            const auto ext = entry.path().extension().string();
            if (ext == ".hpp" || ext == ".cpp" || ext == ".h") {
                scan_files.push_back(entry.path());
            }
        }
    };
    collect_dir(repo / "include" / "cyber");
    collect_dir(repo / "src" / "cli");
    std::sort(scan_files.begin(), scan_files.end());
    if (scan_files.size() > 32) scan_files.resize(32);

    std::vector<std::pair<std::string, std::string>> file_texts;
    std::vector<cyber::kg::InterfaceSymbol> symbols;
    std::vector<std::pair<std::string, std::string>> includes;
    for (const auto& p : scan_files) {
        std::string txt;
        if (!read_file_text(p, txt)) continue;
        std::error_code ec;
        std::string rel = fs::relative(p, repo, ec).generic_string();
        if (rel.empty()) rel = p.filename().string();
        auto parsed = cyber::kg::parse_interface_symbols(txt, rel);
        symbols.insert(symbols.end(), parsed.begin(), parsed.end());
        file_texts.emplace_back(std::move(rel), std::move(txt));
    }

    const auto alias_idx = cyber::kg::collect_workspace_aliases(file_texts);
    const auto build = cyber::kg::build_interface_sheaf(symbols, includes, alias_idx);

    cyber::kg::WorkspaceSheaf sheaf(std::max<uint16_t>(1, build.stalk_dim));
    if (build.exact) {
        sheaf.apply(build.patch);
    }
    const auto rep = sheaf.report();

    size_t dual_certs_verified = 0;
    const auto certs = sheaf.dual_certificates();
    for (const auto& c : certs) {
        if (cyber::kg::verify_dual_certificate(sheaf, c)) ++dual_certs_verified;
    }

    const std::vector<double> admm_x0;
    const auto admm = cyber::kg::sheaf_admm_consensus(sheaf, admm_x0);

    cyber::kg::ScannerGateKernel gate;
    const std::array<std::string_view, 2> allowed_e = {"function", "file"};
    const std::array<std::string_view, 2> allowed_r = {"defines", "imports"};
    const uint64_t emask = cyber::kg::to_entity_mask(allowed_e);
    const uint64_t rmask = cyber::kg::to_rel_mask(allowed_r);
    gate.upsert_contract("sheaf_cli", cyber::kg::CompiledContract(emask, rmask, true));
    const auto ok_chk = gate.validate_contract("sheaf_cli", emask, rmask, 1);
    const auto deny_chk = gate.validate_contract("sheaf_cli", emask | (1ULL << 15), rmask, 1);

    std::string wal_status = "not-requested";
    if (!a.db_path.empty()) {
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        std::string payload = "{\"dim_h0\":" + std::to_string(rep.dim_h0) +
                              ",\"dim_h1\":" + std::to_string(rep.dim_h1) +
                              ",\"receipt_sha256\":" + qstr(rep.receipt_sha256) + "}";
        if (wal.open(a.db_path, false, &werr) &&
            wal.append_receipt("sheaf_kernel_receipts",
                               "sheaf:" + rep.receipt_sha256.substr(0, 12),
                               payload, now_ts_ns(), nullptr, &werr)) {
            wal_status = "persisted";
        } else {
            wal_status = "NODATA:wal-write-failed:" + werr;
        }
    }

    const bool gate_ok = build.exact && rep.exact && ok_chk.ok && !deny_chk.ok;
    if (a.json) {
        std::cout << "{\"verb\":\"sheaf\",\"sub\":\"gate\",\"ok\":" << (gate_ok ? "true" : "false")
                  << ",\"files_scanned\":" << file_texts.size()
                  << ",\"symbols_parsed\":" << symbols.size()
                  << ",\"mismatched_symbols\":" << build.mismatched_symbols
                  << ",\"dim_h0\":" << rep.dim_h0
                  << ",\"dim_h1\":" << rep.dim_h1
                  << ",\"euler_verified\":" << (rep.euler_verified ? "true" : "false")
                  << ",\"exact\":" << (rep.exact ? "true" : "false")
                  << ",\"dual_certs\":" << certs.size()
                  << ",\"dual_certs_verified\":" << dual_certs_verified
                  << ",\"admm_status\":" << qstr(admm.status)
                  << ",\"scanner_allow_ok\":" << (ok_chk.ok ? "true" : "false")
                  << ",\"scanner_deny_blocked\":" << (!deny_chk.ok ? "true" : "false")
                  << ",\"receipt_sha256\":" << qstr(rep.receipt_sha256)
                  << ",\"wal_status\":" << qstr(wal_status) << "}\n";
    } else {
        std::cout << "sheaf gate: ok=" << (gate_ok ? "true" : "false")
                  << " files=" << file_texts.size()
                  << " symbols=" << symbols.size()
                  << " H0=" << rep.dim_h0 << " H1=" << rep.dim_h1
                  << " admm=" << admm.status
                  << " scanner_bitmask=" << ((ok_chk.ok && !deny_chk.ok) ? "ok" : "fail") << "\n";
    }
    return gate_ok ? 0 : 1;
}

/* ============================================================================
 * 9. cyber governor replay|gate [--db <path>] [--json] + exported helper
 * ========================================================================== */
int handle_governor(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "replay" : a.sub;
    if (sub == "replay") {
        if (a.db_path.empty()) {
            if (a.json) {
                std::cout << "{\"verb\":\"governor\",\"sub\":\"replay\",\"ok\":false,\"reason\":\"NODATA:frontier-db-not-provided\"}\n";
            } else {
                std::cout << "NODATA:frontier-db-not-provided\n";
            }
            return 1;
        }
        return print_governor_wal_summary(a.db_path, a.json) ? 0 : 1;
    }

    if (sub == "gate") {
        cyber::control::FullMeasurementReceiptSet mset;
        if (!a.db_path.empty() && fs::exists(a.db_path)) {
            cyber::storage::FrontierWalStore wal;
            std::string werr;
            if (wal.open(a.db_path, true, &werr)) {
                const auto rows = wal.read_receipts("homeostasis_ticks", 8, &werr);
                if (!rows.empty()) {
                    mset.baseline_trajectory = rows.front().receipt_sha256;
                }
            }
        }
        const auto verdict = cyber::control::evaluate_full_measurement_gate(mset);

        cyber::control::CbfQpShield shield;
        const auto cbf = shield.filter_scalar(12.0, 0.0, 64.0, 4.0, 8.0, 8.0);

        cyber::control::FloquetConfig fcfg;
        fcfg.state_dim = 2;
        fcfg.window = 16;
        cyber::control::FloquetMonodromyDetector floq(fcfg);
        cyber::control::FloquetVerdict fver;
        for (int i = 0; i < 16; ++i) {
            const double val = (i % 2 == 0) ? 0.5 : -0.5;
            fver = floq.push_pair(val, -val * 0.5);
        }

        if (a.json) {
            std::cout << "{\"verb\":\"governor\",\"sub\":\"gate\",\"tuning_enabled\":"
                      << (verdict.tuning_enabled ? "true" : "false")
                      << ",\"missing_count\":" << verdict.missing.size()
                      << ",\"gate_reason\":" << qstr(verdict.reason)
                      << ",\"cbf_u_safe\":" << fmt_double(cbf.u_safe[0], 4)
                      << ",\"cbf_converged\":" << (cbf.qp_converged ? "true" : "false")
                      << ",\"floquet_mode\":" << qstr(cyber::control::floquet_mode_name(fver.mode))
                      << ",\"floquet_trip\":" << (fver.trip ? "true" : "false")
                      << ",\"floquet_rho\":" << fmt_double(fver.spectral_radius, 6) << "}\n";
        } else {
            std::cout << "governor gate: tuning_enabled=" << (verdict.tuning_enabled ? "true" : "false")
                      << " missing=" << verdict.missing.size()
                      << " cbf_u_safe=" << fmt_double(cbf.u_safe[0], 3)
                      << " floquet=" << cyber::control::floquet_mode_name(fver.mode) << "\n";
        }
        return 0;
    }

    return print_arg_error("governor", "unknown subcommand: " + sub, a.json);
}

/* ============================================================================
 * 10. cyber mathlab run --algo ... | retire-list
 * ========================================================================== */
int handle_mathlab(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "run" : a.sub;
    const auto topo = cyber::runtime::ZenCcxTopology::detect_from_sysfs();

    if (sub == "retire-list") {
        const auto policy = cyber::experiment::RetireCondition::defaults();
        std::string wal_status = "NODATA:retire-ledger-not-provided";
        std::string ledger_json = "null";
        if (!a.db_path.empty()) {
            if (!fs::exists(a.db_path)) {
                wal_status = "NODATA:frontier-db-absent:" + a.db_path;
            } else {
                cyber::storage::FrontierWalStore wal;
                std::string werr;
                if (wal.open(a.db_path, true, &werr)) {
                    const auto kv = wal.get_kv("retire_ledger", "default", &werr);
                    if (kv) {
                        wal_status = "OK";
                        ledger_json = kv->value_json;
                    } else {
                        wal_status = "NODATA:retire-ledger-empty";
                    }
                } else {
                    wal_status = werr;
                }
            }
        }
        if (a.json) {
            std::cout << "{\"verb\":\"mathlab\",\"sub\":\"retire-list\",\"policy\":"
                      << qstr(policy.describe())
                      << ",\"wal_status\":" << qstr(wal_status)
                      << ",\"ledger\":" << ledger_json << "}\n";
        } else {
            std::cout << "mathlab retire-list: policy=" << policy.describe()
                      << " wal=" << wal_status << "\n";
        }
        return 0;
    }

    if (sub != "run") return print_arg_error("mathlab", "unknown subcommand: " + sub, a.json);

    bool ok = false;
    uint64_t avx2_calls = 0;
    uint64_t scalar_calls = 0;
    std::string metric_name;
    double metric_val = 0.0;
    std::string detail;

    /* Plan 37 math-lab receipt fields (frontier_planner.hpp). */
    std::string ablation_removed;
    std::string ablation_status =
        a.ablate.empty() ? std::string() : ("NODATA:ablation-not-applicable:" + a.algo);
    std::string retire_reason;
    std::string control_id = "NODATA:no-matched-control";
    double effect = std::numeric_limits<double>::quiet_NaN();
    double wall_ratio_vs_control = std::numeric_limits<double>::quiet_NaN();
    double sinkhorn_residual = std::numeric_limits<double>::quiet_NaN();
    std::vector<uint64_t> seed_set;
    const auto t_start = std::chrono::steady_clock::now();

    if (a.algo == "DM-VNE") {
        cyber::frontier::dm_vne_reset_counters();
        cyber::frontier::DensityBeliefState s;
        s.rank = 2;
        s.dim = 8;
        s.psi_re.assign(16, 0.0);
        s.psi_im.assign(16, 0.0);
        s.psi_re[0] = 1.0;
        s.psi_re[9] = 1.0;
        s.weights = {0.6, 0.4};
        const auto res = cyber::frontier::von_neumann_entropy(s);
        ok = res.ok;
        metric_name = "entropy_nats";
        metric_val = res.entropy;
        avx2_calls = cyber::frontier::dm_vne_avx2_calls();
        scalar_calls = cyber::frontier::dm_vne_scalar_calls();
        detail = res.reason;
    } else if (a.algo == "CTQW") {
        double err = 0.0;
        ok = cyber::frontier::ctqw_self_check(&err);
        metric_name = "unitarity_err";
        metric_val = err;
        avx2_calls = cyber::frontier::ctqw_avx2_available() ? 1u : 0u;
        scalar_calls = avx2_calls ? 0u : 1u;
        detail = ok ? "OK" : "NODATA:ctqw-unitarity";
    } else if (a.algo == "SB") {
        cyber::frontier::sb_reset_counters();
        cyber::frontier::SbProblem prob;
        prob.n = 8;
        prob.J.assign(64, 0.0f);
        for (uint32_t i = 0; i < 7; ++i) {
            prob.J[i * 8 + (i + 1)] = 1.0f;
            prob.J[(i + 1) * 8 + i] = 1.0f;
        }
        cyber::frontier::SbConfig cfg;
        cfg.variant = cyber::frontier::SbVariant::Discrete;
        cfg.steps = 120;
        const auto res = cyber::frontier::sb_solve(prob, cfg);
        ok = res.ok;
        metric_name = "best_energy";
        metric_val = res.best_energy;
        avx2_calls = cyber::frontier::sb_avx2_calls();
        scalar_calls = cyber::frontier::sb_scalar_calls();
        detail = res.reason;
    } else if (a.algo == "LORENTZ") {
        const std::vector<std::pair<uint32_t, uint32_t>> edges = {{0,1},{0,2},{1,3},{1,4},{2,5}};
        const auto emb = cyber::frontier::embed_tree_hsdte(6, edges);
        /* CW_37_11 near-zero guard: identical / near-identical points must stay
         * finite through the arsinh rationalization (never acosh(1 + eps)). */
        cyber::frontier::LorentzPoint16 p0 = cyber::frontier::lorentz_origin(1.0f);
        cyber::frontier::LorentzPoint16 p1 = p0;
        p1.x[3] = 1e-8f;
        cyber::frontier::project_to_lorentz(p1, 1.0f);
        const double d_near = cyber::frontier::lorentz_distance(p0, p1, 1.0f);
        const bool near_ok = std::isfinite(d_near) && d_near >= 0.0;
        ok = emb.ok && near_ok;
        metric_name = "mean_edge_error";
        metric_val = emb.mean_edge_error;
        detail = !emb.ok ? emb.nodata_reason
                         : (near_ok ? "OK" : "RED:hsdte-nearzero-nan");
        if (!near_ok) retire_reason = "RED:hsdte-nearzero-nan";
    } else if (a.algo == "LOGSIG") {
        cyber::frontier::logsig_reset_dispatch_counters();
        std::array<std::array<float, cyber::frontier::kLogSigDim>, 2> incs{};
        incs[0] = {1.0f, 0.5f, 0.0f, 0.2f, 0.0f, 0.0f, 0.1f, 0.0f, 0.0f};
        incs[1] = {0.0f, 1.0f, -0.5f, 0.0f, 0.3f, 0.0f, 0.0f, 0.2f, 0.0f};
        const auto sig = cyber::frontier::logsig_compute_path(incs);
        const auto cnt = cyber::frontier::logsig_dispatch_counters();
        ok = true;
        metric_name = "levy_area_0_1";
        metric_val = static_cast<double>(sig.v[cyber::frontier::logsig_pair_index(0, 1)]);
        avx2_calls = cnt.avx2_calls;
        scalar_calls = cnt.scalar_calls;
        detail = "OK";
    } else if (a.algo == "BBP") {
        constexpr uint32_t p = 4;
        std::vector<double> cov(p * p, 0.0);
        for (uint32_t i = 0; i < p; ++i) cov[i * p + i] = 1.0;
        cov[0] = 3.5;
        const auto res = cyber::frontier::spiked_bbp_denoise(cov, p, 200);
        ok = (res.status == cyber::frontier::PlannerStatus::Ok ||
              res.status == cyber::frontier::PlannerStatus::Nodata);
        metric_name = "bulk_deviation";
        metric_val = res.bulk_deviation;
        detail = res.nodata_reason.empty() ? "OK" : res.nodata_reason;
        if (res.status == cyber::frontier::PlannerStatus::Nodata &&
            res.nodata_reason.rfind("NODATA:assumption-violated", 0) == 0) {
            retire_reason = res.nodata_reason;
        }
    } else if (a.algo == "EDFL") {
        cyber::frontier::SequentialEdflConfig cfg;
        cfg.mu0 = 0.5;
        cfg.alpha = 0.05;
        cyber::frontier::SequentialEdfl edfl(cfg);
        if (!a.input_path.empty()) {
            /* Provider-logprob seam (CW_37_07): absent or out-of-domain
             * logprobs are typed NODATA, never a fabricated observation. */
            std::ifstream in(a.input_path);
            std::vector<double> logprobs;
            double v = 0.0;
            while (in >> v) logprobs.push_back(v);
            const auto feed = cyber::frontier::sequential_edfl_feed_logprobs(edfl, logprobs);
            ok = feed.ok;
            metric_name = "final_e_value";
            metric_val = edfl.state().e_value;
            detail = feed.ok ? (feed.stopped ? "STOPPED_REJECT_NULL" : "RUNNING")
                             : feed.reason;
        } else {
            for (int i = 0; i < 20; ++i) edfl.observe(0.95);
            ok = true;
            metric_name = "final_e_value";
            metric_val = edfl.state().e_value;
            detail = edfl.stopped() ? "STOPPED_REJECT_NULL" : "RUNNING";
        }
    } else if (a.algo == "FWHT") {
        std::array<float, cyber::frontier::kFwhtBlockSize> buf{};
        buf[0] = 1.0f;
        buf[1] = 0.5f;
        cyber::frontier::fwht_block_128(buf.data());
        cyber::frontier::fwht_block_128(buf.data());
        ok = std::fabs(buf[0] - 128.0f) < 1e-3f;
        metric_name = "involution_buf0";
        metric_val = static_cast<double>(buf[0]);
        detail = ok ? "OK" : "RED:fwht-involution-mismatch";
    } else if (a.algo == "OMD") {
        cyber::frontier::SimplexOmdBandit bandit(4, cyber::frontier::OmdRegularizer::TsallisHalf);
        const std::array<double, 4> losses = {0.1, 0.8, 0.9, 0.7};
        ok = bandit.update_full_info(losses);
        metric_name = "best_arm_prob";
        metric_val = bandit.probs()[0];
        detail = ok ? "OK" : "NODATA:omd-update-failed";
    } else if (a.algo == "NBTS") {
        if (a.ablate.empty()) {
            ok = cyber::frontier::frontier_planner_canary();
            metric_name = "canary_pass";
            metric_val = ok ? 1.0 : 0.0;
            detail = ok ? "OK" : "RED:nbts-canary-failed";
        } else {
            const auto comp = parse_nbts_component(a.ablate);
            if (!comp) {
                return print_arg_error(
                    "mathlab run",
                    "unknown --ablate component: " + a.ablate +
                        " (signature|non_backtracking|tropical|sinkhorn)",
                    a.json);
            }
            /* Deterministic bidirectional chain fixture: the NB mask has
             * reverse edges to exclude and there are no facet costs, so a
             * component with no measurable contribution (Sinkhorn without
             * facets) is a genuine zero-drop ablation. */
            const std::vector<cyber::frontier::PlannerEdge> e{
                {0, 1, 1.0}, {1, 0, 1.0}, {1, 2, 2.0}, {2, 1, 2.0},
                {2, 3, 1.0}, {3, 2, 1.0}, {3, 4, 1.0}, {4, 3, 1.0}};
            cyber::frontier::NbtsConfig cfg;
            cfg.budget = 8;
            cfg.top_p = 2;
            const auto tn0 = std::chrono::steady_clock::now();
            const cyber::frontier::NbtsPlan rep =
                cyber::frontier::nbts_ablation_report(5, e, 0, 4, cfg);
            const auto tn1 = std::chrono::steady_clock::now();
            const cyber::frontier::NbPlan pu =
                cyber::frontier::puct_plan(5, e, 0, 4, cfg.budget);
            const auto tp1 = std::chrono::steady_clock::now();
            const auto abl = cyber::frontier::mathlab_nbts_ablation(rep, *comp);
            ok = abl.ok;
            metric_name = "ablation_effect";
            metric_val = abl.effect;
            effect = abl.effect;
            ablation_removed = cyber::frontier::nbts_component_name(*comp);
            ablation_status = abl.token;
            detail = abl.token;
            control_id = "puct";
            retire_reason = abl.retire ? abl.token : "";
            sinkhorn_residual = rep.sinkhorn_residual;
            const double nb_ms = elapsed_ms(tn0, tn1);
            const double pu_ms = elapsed_ms(tn1, tp1);
            if (pu_ms > 0.0) wall_ratio_vs_control = nb_ms / pu_ms;
            (void)pu;
        }
    } else {
        return print_arg_error("mathlab run", "unknown --algo: " + a.algo, a.json);
    }

    const auto t_end = std::chrono::steady_clock::now();
    const double wall_ms = elapsed_ms(t_start, t_end);
    const double rss_bytes = peak_rss_bytes();
    if (retire_reason.empty() && detail.rfind("RED:", 0) == 0) retire_reason = detail;

    cyber::frontier::MathLabTrialReceipt rec;
    rec.algo_id = plan_algo_id(a.algo);
    rec.algo_cli = a.algo;
    rec.ablation_removed = ablation_removed;
    rec.control_id = control_id;
    rec.small_case_exact_ok = ok;
    rec.avx2_calls = avx2_calls;
    rec.scalar_calls = scalar_calls;
    rec.effect = effect;
    rec.wall_ratio_vs_control = wall_ratio_vs_control;
    rec.wall_ms = wall_ms;
    rec.peak_rss_bytes = rss_bytes;
    rec.metric_name = metric_name;
    rec.metric_value = metric_val;
    rec.detail = detail;
    rec.seed_set = seed_set;
    if (rec.seed_set.empty()) rec.seed_set_nodata = "NODATA:no-seed-registry";
    rec.sinkhorn_residual = sinkhorn_residual;
    if (!retire_reason.empty()) {
        rec.verdict = "RETIRED";
    } else if (ok) {
        rec.verdict = "KEPT";
    } else if (detail.rfind("NODATA:", 0) == 0) {
        rec.verdict = detail;
    } else {
        rec.verdict = "NODATA:" + (detail.empty() ? std::string("trial-failed") : detail);
    }

    const int64_t ts_ns = now_ts_ns();
    std::string wal_status = "NODATA:frontier-db-not-provided";
    std::string retire_status =
        retire_reason.empty() ? "not-triggered" : "NODATA:frontier-db-not-provided";
    std::string receipt_sha256;
    if (!a.db_path.empty()) {
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        if (!wal.open(a.db_path, false, &werr)) {
            wal_status = "NODATA:wal-open-failed:" + werr;
            if (!retire_reason.empty()) retire_status = wal_status;
        } else {
            const std::string payload = cyber::frontier::mathlab_trial_payload_json(rec);
            if (!wal.append_receipt("math_lab_trials",
                                   cyber::frontier::mathlab_trial_receipt_id(rec),
                                   payload, ts_ns, &receipt_sha256, &werr)) {
                wal_status = "NODATA:wal-write-failed:" + werr;
                if (!retire_reason.empty()) retire_status = wal_status;
            } else {
                wal_status = "persisted";
                rec.receipt_sha256 = receipt_sha256;
                if (!retire_reason.empty()) {
                    cyber::frontier::MathLabRetireEntry entry;
                    entry.algo_id = rec.algo_id;
                    entry.ablation_removed = rec.ablation_removed;
                    entry.reason = retire_reason;
                    entry.effect = effect;
                    entry.receipt_sha256 = receipt_sha256;
                    entry.policy = cyber::experiment::RetireCondition::defaults().describe();
                    entry.ts_ns = ts_ns;
                    const auto existing = wal.get_kv("retire_ledger", "default", &werr);
                    const auto app = cyber::frontier::mathlab_retire_ledger_append(
                        existing ? existing->value_json : "", entry);
                    if (!app.ok) {
                        retire_status = app.error;
                    } else if (wal.put_kv("retire_ledger", "default", app.ledger_json,
                                          ts_ns, nullptr, &werr)) {
                        retire_status = "persisted";
                    } else {
                        retire_status = "NODATA:retire-ledger-write-failed:" + werr;
                    }
                }
            }
        }
    }

    cyber::metrology::CoverageInputs cov_in;
    cov_in.capture = {10, 10, 5};
    const auto cov_dec = cyber::metrology::decide(cov_in);

    if (a.json) {
        std::cout << "{\"verb\":\"mathlab\",\"sub\":\"run\",\"algo\":" << qstr(a.algo)
                  << ",\"algo_id\":" << qstr(rec.algo_id)
                  << ",\"ok\":" << (ok ? "true" : "false")
                  << ",\"metric_name\":" << qstr(metric_name)
                  << ",\"metric_value\":" << fmt_double(metric_val, 8)
                  << ",\"avx2_calls\":" << avx2_calls
                  << ",\"scalar_calls\":" << scalar_calls
                  << ",\"detail\":" << qstr(detail)
                  << ",\"verdict\":" << qstr(rec.verdict)
                  << ",\"ablation\":" << qstr(ablation_removed)
                  << ",\"ablation_status\":" << qstr(ablation_status)
                  << ",\"ablation_effect\":" << fmt_double(effect, 8)
                  << ",\"control_id\":" << qstr(control_id)
                  << ",\"wall_ms\":" << fmt_double(wall_ms, 3)
                  << ",\"wall_ratio_vs_control\":" << fmt_double(wall_ratio_vs_control, 4)
                  << ",\"peak_rss_bytes\":" << fmt_double(rss_bytes, 0)
                  << ",\"wal_status\":" << qstr(wal_status)
                  << ",\"receipt_sha256\":" << qstr(receipt_sha256)
                  << ",\"retire_status\":" << qstr(retire_status)
                  << ",\"coverage_verdict\":" << qstr(cyber::metrology::verdict_name(cov_dec.verdict))
                  << ",\"ccx_sysfs_detected\":" << (topo.sysfs_detected ? "true" : "false")
                  << ",\"ccx_hypervisor\":" << (topo.hypervisor_detected ? "true" : "false")
                  << ",\"ccx_allowed_cpus\":" << topo.allowed_cpus.size()
                  << ",\"ccx0_phys_cpus\":" << topo.ccx0_phys_cpus.size()
                  << ",\"ccx1_phys_cpus\":" << topo.ccx1_phys_cpus.size() << "}\n";
    } else {
        std::cout << "mathlab " << a.algo << ": ok=" << (ok ? "true" : "false")
                  << " " << metric_name << "=" << fmt_double(metric_val, 6)
                  << " avx2_calls=" << avx2_calls << " scalar_calls=" << scalar_calls
                  << " cpus=" << topo.allowed_cpus.size()
                  << " coverage=" << cyber::metrology::verdict_name(cov_dec.verdict);
        if (!ablation_removed.empty()) {
            std::cout << " ablate=" << ablation_removed << " effect=" << fmt_double(effect, 6);
        }
        std::cout << " verdict=" << rec.verdict
                  << " wal=" << wal_status
                  << " retire=" << retire_status;
        if (!receipt_sha256.empty()) std::cout << " sha=" << receipt_sha256.substr(0, 16);
        std::cout << "\n";
    }
    return ok ? 0 : 1;
}

/* ============================================================================
 * 11. cyber route explain|select
 *   explain [--config <toml>] [--task <cls>] [--privacy-strict] [--json]
 *   select  [--hour 0-23] [--prompt-tokens N|--core-tokens N] [--output-tokens N] [--hops N]
 *           [--sheaf-h1 N] [--confidential] [--provider <name>] [--endpoint <url>]
 *           [--zdr-cloud] [--cloud-provider <name>] [--weights-gb X]
 *           [--kv-bytes-per-token N] [--small-model <id>] [--large-model <id>]
 *           [--vram-gb X] [--vram-used-gb X] [--prev-verifier-failed] [--json]
 * ========================================================================== */
uint32_t current_local_hour() noexcept {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    if (localtime_s(&tm, &now) != 0) return 24u;
#else
    if (localtime_r(&now, &tm) == nullptr) return 24u;
#endif
    return static_cast<uint32_t>(tm.tm_hour);
}

/* LM Studio's default listener is :1234. The router matches provider/endpoint
 * text, so normalize the bare port form into its deprecated-provider gate. */
bool endpoint_uses_retired_lmstudio_port(std::string_view endpoint) noexcept {
    return endpoint.find(":1234") != std::string_view::npos;
}

int handle_route_select(const CommonArgs& a) {
    constexpr double kGiB = 1024.0 * 1024.0 * 1024.0;

    const cyber::tune::RuntimeHardwareSnapshot probe = cyber::tune::probe_local_hardware();
    const cyber::runtime::ZenCcxTopology topo = cyber::runtime::ZenCcxTopology::detect_from_sysfs();

    cyber::router::HardwareTelemetry hw;
    hw.vram_total_bytes = probe.vram_total_bytes;
    hw.vram_free_bytes  = probe.vram_free_bytes;
    if (a.has_vram_gb) {
        hw.vram_total_bytes = static_cast<uint64_t>(std::llround(a.vram_gb * kGiB));
        const uint64_t used = static_cast<uint64_t>(std::llround(a.vram_used_gb * kGiB));
        hw.vram_free_bytes = hw.vram_total_bytes > used ? hw.vram_total_bytes - used : 0u;
    }
    hw.ram_free_bytes = probe.ram_available_bytes;
    hw.physical_cores = std::max(1u, probe.cpu_threads);
    hw.ccx_cores = topo.ccx0_phys_cpus.empty()
                       ? hw.physical_cores
                       : static_cast<uint32_t>(std::min<size_t>(topo.ccx0_phys_cpus.size(),
                                                               hw.physical_cores));
    hw.local_hour = a.has_hour ? a.hour : current_local_hour();
    hw.sleep_window_override = false;

    if (!a.endpoint.empty()) {
        hw.cyber_llama_endpoint = a.endpoint;
    } else if (const char* env_ep = std::getenv("CYBER_LLAMA_ENDPOINT");
               env_ep != nullptr && env_ep[0] != '\0') {
        hw.cyber_llama_endpoint = env_ep;
    }

    hw.has_zdr_cloud = a.zdr_cloud;
    hw.cloud_provider_name = a.cloud_provider;
    hw.local_small_model = a.small_model;
    hw.local_large_model = a.large_model;

    /* Without explicit model telemetry, use a labelled nominal profile so the
     * command is useful out of the box; every value is echoed in the output. */
    const bool weights_fixture = !a.has_weights_gb;
    const double weights_gb = weights_fixture ? 2.0 : a.weights_gb;
    hw.model_weights_bytes =
        static_cast<uint64_t>(std::llround(std::max(0.0, weights_gb) * kGiB));

    const bool kv_fixture = !a.has_kv_bytes;
    hw.kv_bytes_per_token = kv_fixture
        ? cyber::tune::estimate_kv_bytes_per_token(a.arch, "q8_0", true)
        : a.kv_bytes_per_token;

    cyber::router::TaskDemand d;
    d.prompt_tokens                  = a.prompt_tokens;
    d.expected_output_tokens         = a.output_tokens;
    d.hop_count                      = a.hops;
    d.sheaf_h1_obstructions          = a.sheaf_h1;
    d.prev_verifier_ran              = a.prev_verifier_failed || a.prev_verifier_passed;
    d.prev_verifier_passed           = a.prev_verifier_passed && !a.prev_verifier_failed;
    d.is_confidential_or_quarantined = a.confidential;
    d.is_interactive                 = true;
    d.requested_provider             = a.provider;
    const bool lmstudio_endpoint =
        endpoint_uses_retired_lmstudio_port(hw.cyber_llama_endpoint);
    if (d.requested_provider.empty() && lmstudio_endpoint) {
        d.requested_provider = "lmstudio";
    }

    const cyber::router::RoutingDecision dec = cyber::router::route_request(hw, d);
    const bool dev_mode = cyber::router::quiet_hours_dev_mode_active();
    const bool quiet    = cyber::router::is_quiet_hours_local(hw.local_hour);
    const std::string_view tier = cyber::router::to_string(dec.tier);
    const char* hour_source = a.has_hour ? "cli" : "localtime";

    if (a.json) {
        std::cout << "{\"verb\":\"route\",\"sub\":\"select\",\"ok\":true"
                  << ",\"admitted\":" << (dec.admitted ? "true" : "false")
                  << ",\"tier\":" << qstr(tier)
                  << ",\"provider\":" << qstr(dec.provider_name)
                  << ",\"endpoint\":" << qstr(dec.endpoint)
                  << ",\"model_id\":" << qstr(dec.model_id)
                  << ",\"refusal_reason\":" << qstr(dec.refusal_reason)
                  << ",\"escalated_from_local\":" << (dec.escalated_from_local ? "true" : "false")
                  << ",\"rationale\":" << qstr(dec.rationale)
                  << ",\"decision_sha256\":" << qstr(dec.decision_sha256)
                  << ",\"runtime_cfg\":{\"n_ctx\":" << dec.runtime_cfg.n_ctx
                  << ",\"n_batch\":" << dec.runtime_cfg.n_batch
                  << ",\"n_ubatch\":" << dec.runtime_cfg.n_ubatch
                  << ",\"n_parallel\":" << dec.runtime_cfg.n_parallel
                  << ",\"kv_quant\":" << qstr(dec.runtime_cfg.kv_quant)
                  << ",\"decode_threads\":" << dec.runtime_cfg.decode_threads
                  << ",\"prefill_threads\":" << dec.runtime_cfg.prefill_threads
                  << ",\"loop_mode\":" << dec.runtime_cfg.loop_mode
                  << ",\"loop_depth_k\":" << dec.runtime_cfg.loop_depth_k
                  << ",\"flash_attn\":" << (dec.runtime_cfg.flash_attn ? "true" : "false")
                  << ",\"kv_unified\":" << (dec.runtime_cfg.kv_unified ? "true" : "false")
                  << ",\"endpoint\":" << qstr(dec.runtime_cfg.endpoint) << "}"
                  << ",\"inputs\":{\"hour\":" << hw.local_hour
                  << ",\"hour_source\":" << qstr(hour_source)
                  << ",\"quiet_hours\":" << (quiet ? "true" : "false")
                  << ",\"dev_mode_active\":" << (dev_mode ? "true" : "false")
                  << ",\"vram_total_bytes\":" << hw.vram_total_bytes
                  << ",\"vram_free_bytes\":" << hw.vram_free_bytes
                  << ",\"ram_free_bytes\":" << hw.ram_free_bytes
                  << ",\"physical_cores\":" << hw.physical_cores
                  << ",\"ccx_cores\":" << hw.ccx_cores
                  << ",\"model_weights_bytes\":" << hw.model_weights_bytes
                  << ",\"weights_source\":" << qstr(weights_fixture ? "fixture-default-2GiB" : "cli")
                  << ",\"kv_bytes_per_token\":" << hw.kv_bytes_per_token
                  << ",\"kv_source\":" << qstr(kv_fixture ? "estimate" : "cli")
                  << ",\"prompt_tokens\":" << d.prompt_tokens
                  << ",\"output_tokens\":" << d.expected_output_tokens
                  << ",\"hops\":" << d.hop_count
                  << ",\"sheaf_h1\":" << d.sheaf_h1_obstructions
                  << ",\"confidential\":" << (d.is_confidential_or_quarantined ? "true" : "false")
                  << ",\"requested_provider\":" << qstr(d.requested_provider)
                  << ",\"lmstudio_endpoint_detected\":" << (lmstudio_endpoint ? "true" : "false")
                  << ",\"zdr_cloud\":" << (hw.has_zdr_cloud ? "true" : "false")
                  << ",\"cloud_provider\":" << qstr(hw.cloud_provider_name)
                  << ",\"cyber_llama_endpoint\":" << qstr(hw.cyber_llama_endpoint) << "}}\n";
    } else {
        std::cout << "route select: tier=" << tier
                  << " admitted=" << (dec.admitted ? "true" : "false");
        if (!dec.provider_name.empty()) std::cout << " provider=" << dec.provider_name;
        if (!dec.model_id.empty()) std::cout << " model=" << dec.model_id;
        std::cout << "\n";
        if (!dec.endpoint.empty()) std::cout << "  endpoint: " << dec.endpoint << "\n";
        if (!dec.refusal_reason.empty()) std::cout << "  refusal: " << dec.refusal_reason << "\n";
        std::cout << "  runtime: n_ctx=" << dec.runtime_cfg.n_ctx
                  << " n_batch=" << dec.runtime_cfg.n_batch
                  << " n_ubatch=" << dec.runtime_cfg.n_ubatch
                  << " n_parallel=" << dec.runtime_cfg.n_parallel
                  << " kv_quant=" << dec.runtime_cfg.kv_quant
                  << " decode_threads=" << dec.runtime_cfg.decode_threads
                  << " prefill_threads=" << dec.runtime_cfg.prefill_threads
                  << " loop_mode=" << dec.runtime_cfg.loop_mode
                  << " loop_depth_k=" << dec.runtime_cfg.loop_depth_k << "\n";
        std::cout << "  rationale: " << dec.rationale << "\n";
        std::cout << "  decision_sha256: " << dec.decision_sha256 << "\n";
        std::cout << "  inputs: hour=" << hw.local_hour << " (" << hour_source << ")"
                  << " quiet_hours=" << (quiet ? "true" : "false")
                  << " dev_mode=" << (dev_mode ? "true" : "false")
                  << " vram_free=" << hw.vram_free_bytes
                  << " weights=" << hw.model_weights_bytes
                  << " kv_per_token=" << hw.kv_bytes_per_token << "\n";
    }
    return 0;
}

int handle_route(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "explain" : a.sub;
    if (sub == "select") return handle_route_select(a);
    if (sub != "explain") return print_arg_error("route", "unknown subcommand: " + sub, a.json);

    cyber::control::ModelRouter router;
    std::string lerr;
    if (!router.load(a.config_path, lerr)) {
        if (a.json) {
            std::cout << "{\"verb\":\"route\",\"sub\":\"explain\",\"ok\":false,\"reason\":"
                      << qstr(lerr) << "}\n";
        } else {
            std::cerr << lerr << "\n";
        }
        return 1;
    }

    cyber::control::RouteRequest raw;
    raw.task_class = a.task_class;
    raw.goal_kind = "verify";
    raw.context_tokens = 2048;
    raw.privacy_strict = a.privacy_strict;

    cyber::control::RouteGuardrailReport gr;
    const auto req = cyber::control::sanitize_route_request(raw, &gr);

    cyber::control::LocalityPolicy pol;
    if (a.privacy_strict) {
        pol.mode = cyber::control::LocalityPolicyMode::Privacy;
        pol.privacy_strict = true;
        pol.unknown_policy = "exclude";
    }
    router.set_locality_policy(pol);

    cyber::control::HyperflareCalibrator hf;
    router.set_hyperflare_calibrator(&hf);
    const auto hf_est = hf.estimate(req.task_class, req.reasoning_depth);

    std::vector<cyber::control::RouteExclusion> excluded;
    const auto ranked = router.rank(req, &excluded);

    if (a.json) {
        std::cout << "{\"verb\":\"route\",\"sub\":\"explain\",\"config\":" << qstr(a.config_path)
                  << ",\"task_class\":" << qstr(req.task_class)
                  << ",\"privacy_strict\":" << (a.privacy_strict ? "true" : "false")
                  << ",\"guardrail_sanitized\":" << (gr.sanitized ? "true" : "false")
                  << ",\"hyperflare_has_data\":" << (hf_est.has_data ? "true" : "false")
                  << ",\"ranked\":[";
        for (size_t i = 0; i < ranked.size(); ++i) {
            if (i) std::cout << ",";
            std::cout << "{\"provider\":" << qstr(ranked[i].provider)
                      << ",\"model\":" << qstr(ranked[i].model)
                      << ",\"score\":" << fmt_double(ranked[i].score, 4)
                      << ",\"reason\":" << qstr(ranked[i].reason) << "}";
        }
        std::cout << "],\"excluded\":[";
        for (size_t i = 0; i < excluded.size(); ++i) {
            if (i) std::cout << ",";
            std::cout << "{\"provider\":" << qstr(excluded[i].provider)
                      << ",\"model\":" << qstr(excluded[i].model)
                      << ",\"reason\":" << qstr(excluded[i].reason) << "}";
        }
        std::cout << "]}\n";
    } else {
        std::cout << "route explain: task=" << req.task_class
                  << " privacy_strict=" << (a.privacy_strict ? "true" : "false")
                  << " ranked=" << ranked.size()
                  << " excluded=" << excluded.size()
                  << " hyperflare_data=" << (hf_est.has_data ? "true" : "false") << "\n";
        if (!ranked.empty()) {
            std::cout << "  top: " << ranked.front().provider << "/" << ranked.front().model
                      << " score=" << fmt_double(ranked.front().score, 3) << "\n";
        }
    }
    return 0;
}

/* ============================================================================
 * 12. cyber provider fingerprint|conformance [--json]
 * ========================================================================== */
int handle_provider(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "fingerprint" : a.sub;

    if (sub == "fingerprint") {
        const auto suite = cyber::fleet::build_lidar_probe_suite();
        std::vector<cyber::fleet::LidarProbeResponse> base_resp;
        std::vector<cyber::fleet::LidarProbeResponse> drifted_resp;
        for (const auto& tc : suite) {
            std::string good_out;
            for (const auto& m : tc.expected_markers) good_out += m + " ";
            base_resp.push_back({tc.id, good_out, 12.0});
            drifted_resp.push_back({tc.id, "unrelated drifted output", 12.0});
        }
        const auto sig_base = cyber::fleet::compute_lidar_signature(suite, base_resp);
        const auto sig_same = cyber::fleet::run_lidar_fingerprint_check(sig_base, sig_base);
        const auto sig_drift = cyber::fleet::compute_lidar_signature(suite, drifted_resp);
        const auto drift_chk = cyber::fleet::run_lidar_fingerprint_check(sig_base, sig_drift);

        if (a.json) {
            std::cout << "{\"verb\":\"provider\",\"sub\":\"fingerprint\",\"cases\":" << suite.size()
                      << ",\"suite_sha256\":" << qstr(sig_base.suite_sha256)
                      << ",\"self_drift_detected\":" << (sig_same.drift_detected ? "true" : "false")
                      << ",\"perturbed_drift_detected\":" << (drift_chk.drift_detected ? "true" : "false")
                      << ",\"perturbed_status\":" << qstr(drift_chk.status) << "}\n";
        } else {
            std::cout << "provider fingerprint: cases=" << suite.size()
                      << " self_drift=" << (sig_same.drift_detected ? "true" : "false")
                      << " perturbed_drift=" << (drift_chk.drift_detected ? "true" : "false")
                      << " sha=" << sig_base.suite_sha256.substr(0, 16) << "\n";
        }
        return (!sig_same.drift_detected && drift_chk.drift_detected) ? 0 : 1;
    }

    if (sub == "conformance") {
        const std::string sse =
            "event: message\ndata: {\"delta\":\"hel\"}\n\n"
            "event: message\ndata: {\"delta\":\"lo\"}\n\n"
            "data: [DONE]\n\n";
        const auto whole = cyber::fleet::parse_sse_chunked(sse, {});
        const auto byte1 = cyber::fleet::parse_sse_chunked(sse, {1});
        const bool sse_parity = whole.ok && byte1.ok && whole.done && byte1.done &&
                                (whole.events == byte1.events);

        const auto c_rpm = cyber::fleet::classify_http_429("rate limit requests per minute exceeded");
        const auto c_tpm = cyber::fleet::classify_http_429("tokens per minute limit reached");
        const auto c_quo = cyber::fleet::classify_http_429("insufficient_quota exceeded");
        const auto c_ovr = cyber::fleet::classify_http_429("server overloaded try again");
        const auto c_unk = cyber::fleet::classify_http_429("mystery error");

        if (a.json) {
            std::cout << "{\"verb\":\"provider\",\"sub\":\"conformance\",\"sse_1byte_parity\":"
                      << (sse_parity ? "true" : "false")
                      << ",\"sse_events\":" << byte1.events.size()
                      << ",\"classify_429\":{\"rpm\":" << qstr(cyber::fleet::rate_limit_429_class_name(c_rpm))
                      << ",\"tpm\":" << qstr(cyber::fleet::rate_limit_429_class_name(c_tpm))
                      << ",\"quota\":" << qstr(cyber::fleet::rate_limit_429_class_name(c_quo))
                      << ",\"overloaded\":" << qstr(cyber::fleet::rate_limit_429_class_name(c_ovr))
                      << ",\"unknown\":" << qstr(cyber::fleet::rate_limit_429_class_name(c_unk))
                      << "}}\n";
        } else {
            std::cout << "provider conformance: sse_1byte_parity=" << (sse_parity ? "true" : "false")
                      << " events=" << byte1.events.size()
                      << " 429_classes=5\n";
        }
        return sse_parity ? 0 : 1;
    }

    return print_arg_error("provider", "unknown subcommand: " + sub, a.json);
}

/* ============================================================================
 * 13. cyber validate prereg|run|canary|replicate|design|nontautology
 *   prereg   --file <prereg.toml> [--exp <id>] [--db <path>] [--json]
 *   run      --exp E-V1..E-V16 | --all [--file <prereg.toml>] [--out <path>]
 *            [--db <path>] [--live] [--mutations] [--json]
 *   canary   [--all | --canary CW_38_01..14] [--db <path>] [--json]
 *   design   [--file <prereg.toml|prereg-dir>] [--json]
 *   nontautology [--json]
 *   replicate [--receipt <sha|path>] [--level <N0..N5|name>] [--replicator <id>]
 *            [--host <id>] [--parent-host <id>] [--build-sha <hex>]
 *            [--parent-build-sha <hex>] [--judge-sha <hex>]
 *            [--parent-judge-sha <hex>] [--agrees-in-ci]
 *            [--external-tasks-post-cutoff] [--external-task-count N]
 *            [--mechanism-check-pass] [--negative-results-logged]
 *            [--db <path>] [--json]
 * ========================================================================== */
namespace {

bool cli_is_sha256_hex(std::string_view s) {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

std::string cli_typed_wal_reason(std::string raw, const std::string& fallback) {
    if (raw.rfind("RED:", 0) == 0 || raw.rfind("NODATA:", 0) == 0) return raw;
    if (raw.empty()) return fallback;
    return fallback + ":" + raw;
}

} // namespace

int handle_validate(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "run" : a.sub;
    if (sub != "prereg" && sub != "run" && sub != "canary" && sub != "replicate" &&
        sub != "design" && sub != "nontautology") {
        return print_arg_error("validate", "unknown subcommand: " + sub, a.json);
    }

    auto emit_validate_error = [&](const std::string& reason) -> int {
        if (a.json) {
            std::cout << "{\"verb\":\"validate\",\"sub\":" << qstr(sub)
                      << ",\"ok\":false,\"reason\":" << qstr(reason) << "}\n";
        } else {
            std::cerr << "validate " << sub << ": " << reason << "\n";
        }
        return 1;
    };

    if (sub == "design") {
        const std::string target = a.prereg_file;
        if (!target.empty() && !std::filesystem::is_directory(target)) {
            auto parsed = cyber::validation::load_prereg_file(target);
            if (!parsed.ok) return emit_validate_error(parsed.reason);
            auto design = cyber::validation::ev_design_from_prereg(parsed.spec);
            cyber::validation::seal_ev_design(design);
            const auto chk = cyber::validation::validate_ev_design(design);
            if (a.json) {
                std::cout << cyber::validation::serialize_ev_design_json(design) << "\n";
            } else {
                std::cout << "validate design: " << design.experiment_id
                          << " status=" << (chk.ok ? "VALID" : chk.reason)
                          << " n=" << design.n_tasks << "/" << design.min_n
                          << " fixture=" << chk.fixture_state << "\n";
            }
            if (!chk.ok) return emit_validate_error(chk.reason);
            return 0;
        }
        const auto audit = cyber::validation::audit_ev_design_registry(target);
        if (a.json) {
            std::cout << cyber::validation::serialize_ev_design_audit_json(audit)
                      << "\n";
        } else {
            std::cout << "validate design: designs=" << audit.designs_valid << "/"
                      << audit.designs_expected
                      << " fixtures_absent=" << audit.fixtures_absent
                      << " red=" << audit.red
                      << " audit=" << audit.audit_sha256.substr(0, 16) << "\n";
            for (const auto& e : audit.entries) {
                std::cout << "  " << e.experiment_id << " " << e.status
                          << " n=" << e.n_tasks << "/" << e.min_n
                          << " seeds>=" << e.min_seeds
                          << " rule=" << e.rule_kind
                          << " fixture=" << e.fixture_state << "\n";
            }
        }
        const bool ok = audit.designs_valid == audit.designs_expected &&
                        audit.red == 0;
        return ok ? 0 : 1;
    }

    if (sub == "nontautology") {
        const auto proofs = cyber::validation::run_canary_nontautology_battery();
        std::size_t ok_count = 0;
        for (const auto& p : proofs) {
            if (p.nontautological) ++ok_count;
        }
        if (a.json) {
            std::cout << "{\"verb\":\"validate\",\"sub\":\"nontautology\",\"ok\":"
                      << (ok_count == proofs.size() ? "true" : "false")
                      << ",\"proofs\":[";
            for (std::size_t i = 0; i < proofs.size(); ++i) {
                if (i) std::cout << ",";
                std::cout << cyber::validation::serialize_canary_nontautology_json(
                    proofs[i]);
            }
            std::cout << "]}\n";
        } else {
            for (const auto& p : proofs) {
                std::cout << "validate nontautology: " << p.canary_id << " "
                          << p.status << " normal=" << p.normal_token
                          << " clean=" << (p.clean_control_token.empty()
                                               ? "<empty>"
                                               : p.clean_control_token)
                          << " clean_ok="
                          << (p.clean_control_passed ? "true" : "false")
                          << "\n";
            }
            std::cout << "validate nontautology: " << ok_count << "/"
                      << proofs.size() << " proven\n";
        }
        return ok_count == proofs.size() ? 0 : 1;
    }

    if (sub == "prereg") {
        if (a.prereg_file.empty()) {
            return emit_validate_error("NODATA:prereg-file-required:use --file <prereg.toml>");
        }
        auto parsed = cyber::validation::load_prereg_file(a.prereg_file);
        if (!parsed.ok) return emit_validate_error(parsed.reason);
        if (!a.exp_id.empty() && parsed.spec.experiment_id != a.exp_id) {
            return emit_validate_error("RED:prereg-experiment-mismatch:" +
                                       parsed.spec.experiment_id + "!=" + a.exp_id);
        }
        const std::string digest = cyber::validation::prereg_digest(parsed.spec);
        const std::string canon = cyber::validation::prereg_canonical_json(parsed.spec);
        std::string wal_status = "NODATA:frontier-db-not-provided";
        std::string wal_sha;
        if (!a.db_path.empty()) {
            cyber::storage::FrontierWalStore wal;
            std::string werr;
            if (!wal.open(a.db_path, false, &werr)) {
                return emit_validate_error(
                    cli_typed_wal_reason(werr, "NODATA:wal-open-failed"));
            }
            if (!cyber::validation::persist_prereg_record(wal, parsed.spec, &wal_sha, &werr)) {
                return emit_validate_error(
                    cli_typed_wal_reason(werr, "NODATA:wal-append-failed"));
            }
            wal_status = "OK";
        }
        if (a.json) {
            std::cout << "{\"verb\":\"validate\",\"sub\":\"prereg\",\"ok\":true"
                      << ",\"experiment_id\":" << qstr(parsed.spec.experiment_id)
                      << ",\"plan16_id\":" << qstr(parsed.spec.plan16_id)
                      << ",\"prereg_digest\":" << qstr(digest)
                      << ",\"seeds_count\":" << parsed.spec.seeds.size()
                      << ",\"wal_status\":" << qstr(wal_status)
                      << ",\"wal_sha256\":" << qstr(wal_sha)
                      << ",\"canonical_json\":" << qstr(canon) << "}\n";
        } else {
            std::cout << "validate prereg: experiment=" << parsed.spec.experiment_id
                      << " digest=" << digest.substr(0, 16)
                      << " seeds=" << parsed.spec.seeds.size()
                      << " wal=" << wal_status << "\n";
        }
        return 0;
    }

    if (sub == "run") {
        if (a.live) {
            return emit_validate_error("NODATA:live-execution-not-wired");
        }
        if (a.mutations) {
            return emit_validate_error("NODATA:mutation-battery-not-wired-in-validate");
        }
        if (a.all && !a.prereg_file.empty()) {
            return emit_validate_error("RED:prereg-file-requires-single-exp");
        }
        std::vector<std::string> ids;
        if (a.all) {
            ids = cyber::validation::supported_experiments();
        } else {
            if (a.exp_id.empty()) {
                return emit_validate_error(
                    "NODATA:experiment-id-required:use --exp E-V1..E-V16 or --all");
            }
            if (!cyber::validation::experiment_supported(a.exp_id)) {
                return emit_validate_error("NODATA:unknown-experiment:" + a.exp_id);
            }
            ids.push_back(a.exp_id);
        }

        cyber::storage::FrontierWalStore wal;
        bool wal_open = false;
        if (!a.db_path.empty()) {
            std::string werr;
            if (!wal.open(a.db_path, false, &werr)) {
                return emit_validate_error(
                    cli_typed_wal_reason(werr, "NODATA:wal-open-failed"));
            }
            wal_open = true;
        }

        struct EmittedRun {
            std::string experiment_id;
            std::string receipt_json;
            std::string receipt_sha256;
            std::string verdict;
            std::string artifact_path;
            std::string wal_sha256;
            std::string wal_status;
        };
        std::vector<EmittedRun> emitted;
        std::string failure;
        for (const auto& id : ids) {
            cyber::validation::PreregSpec prereg;
            if (!a.prereg_file.empty()) {
                auto parsed = cyber::validation::load_prereg_file(a.prereg_file);
                if (!parsed.ok) { failure = parsed.reason; break; }
                if (parsed.spec.experiment_id != id) {
                    failure = "RED:prereg-experiment-mismatch:" +
                              parsed.spec.experiment_id + "!=" + id;
                    break;
                }
                prereg = parsed.spec;
            } else {
                prereg = cyber::validation::default_prereg_spec(id);
            }
            const std::string digest = cyber::validation::prereg_digest(prereg);

            std::string artifact_path;
            bool wal_artifact = false;
            if (!a.out_path.empty()) {
                if (a.all) {
                    std::error_code ec;
                    fs::create_directories(a.out_path, ec);
                    artifact_path = (fs::path(a.out_path) /
                                     (id + "-" + digest.substr(0, 8) + ".json")).string();
                } else {
                    artifact_path = a.out_path;
                }
            } else if (!a.db_path.empty()) {
                artifact_path = "wal:validation_runs:" + id + ":" + digest.substr(0, 12);
                wal_artifact = true;
            } else {
                artifact_path = ".cyber/validation/" + id + "-" +
                                digest.substr(0, 12) + ".json";
            }

            auto res = cyber::validation::run_validation_experiment(id, prereg, artifact_path);
            if (!res.ok) { failure = res.reason; break; }

            std::string wal_sha;
            std::string wal_status = "NODATA:frontier-db-not-provided";
            if (wal_open) {
                std::string werr;
                if (!cyber::validation::persist_validation_receipt(
                        wal, res.receipt, &wal_sha, &werr)) {
                    return emit_validate_error(
                        cli_typed_wal_reason(werr, "NODATA:wal-append-failed"));
                }
                std::string row_sha;
                if (!cyber::validation::verify_persisted_validation_receipt(
                        wal, res.receipt, &row_sha, &werr)) {
                    return emit_validate_error(
                        cli_typed_wal_reason(werr, "NODATA:wal-verify-failed"));
                }
                if (!row_sha.empty()) wal_sha = row_sha;
                wal_status = "OK";
            }
            cyber::validation::ValidationReceipt verified;
            if (wal_artifact) {
                if (!wal_open) { failure = "NODATA:wal-not-open"; break; }
                std::string werr;
                const auto rows = wal.read_receipts("validation_runs", 1, &werr);
                if (rows.empty()) {
                    failure = werr.empty() ? "NODATA:wal-row-absent" : werr;
                    break;
                }
                const auto chk = cyber::validation::verify_validation_receipt_json(
                    rows[0].payload_json, &verified);
                if (!chk.ok) { failure = chk.reason; break; }
                if (verified.receipt_sha256 != res.receipt.receipt_sha256) {
                    failure = "RED:wal-latest-receipt-mismatch";
                    break;
                }
            } else {
                std::error_code ec;
                const fs::path ap(artifact_path);
                if (ap.has_parent_path()) fs::create_directories(ap.parent_path(), ec);
                const std::string body =
                    cyber::validation::serialize_validation_receipt_json(res.receipt);
                std::ofstream ofs(artifact_path, std::ios::binary | std::ios::trunc);
                if (!ofs) {
                    failure = "NODATA:artifact-unwritable:" + artifact_path;
                    break;
                }
                ofs.write(body.data(), static_cast<std::streamsize>(body.size()));
                ofs.close();
                if (!ofs) {
                    failure = "NODATA:artifact-write-failed:" + artifact_path;
                    break;
                }
                const auto chk =
                    cyber::validation::verify_validation_receipt_file(artifact_path);
                if (!chk.ok) { failure = chk.reason; break; }
                verified = chk.receipt;
            }
            emitted.push_back({id,
                               cyber::validation::serialize_validation_receipt_json(verified),
                               verified.receipt_sha256,
                               verified.verdict,
                               artifact_path,
                               wal_sha,
                               wal_status});
        }
        if (!failure.empty()) return emit_validate_error(failure);

        if (a.json) {
            if (emitted.size() == 1) {
                std::cout << "{\"verb\":\"validate\",\"sub\":\"run\",\"ok\":true"
                          << ",\"experiment_id\":" << qstr(emitted[0].experiment_id)
                          << ",\"verdict\":" << qstr(emitted[0].verdict)
                          << ",\"receipt_sha256\":" << qstr(emitted[0].receipt_sha256)
                          << ",\"artifact_path\":" << qstr(emitted[0].artifact_path)
                          << ",\"wal_status\":" << qstr(emitted[0].wal_status)
                          << ",\"wal_sha256\":" << qstr(emitted[0].wal_sha256)
                          << ",\"receipt\":" << emitted[0].receipt_json << "}\n";
            } else {
                std::cout << "{\"verb\":\"validate\",\"sub\":\"run\",\"ok\":true"
                          << ",\"wal_status\":"
                          << qstr(emitted.empty() ? "NODATA:no-runs"
                                                  : emitted[0].wal_status)
                          << ",\"receipts\":[";
                for (size_t i = 0; i < emitted.size(); ++i) {
                    if (i) std::cout << ",";
                    std::cout << emitted[i].receipt_json;
                }
                std::cout << "]}\n";
            }
        } else {
            for (const auto& e : emitted) {
                std::cout << "validate run: exp=" << e.experiment_id
                          << " verdict=" << e.verdict
                          << " sha=" << e.receipt_sha256.substr(0, 16)
                          << " artifact=" << e.artifact_path
                          << " wal=" << e.wal_status << "\n";
            }
        }
        return 0;
    }

    if (sub == "canary") {
        cyber::storage::FrontierWalStore wal;
        bool wal_open = false;
        std::string wal_status = "NODATA:frontier-db-not-provided";
        if (!a.db_path.empty()) {
            std::string werr;
            if (!wal.open(a.db_path, false, &werr)) {
                return emit_validate_error(
                    cli_typed_wal_reason(werr, "NODATA:wal-open-failed"));
            }
            wal_open = true;
            wal_status = "OK";
        }
        std::vector<cyber::validation::CanaryResult> results;
        if (!a.canary_id.empty()) {
            cyber::validation::CanaryResult one;
            std::string cerr;
            if (!cyber::validation::run_canary(a.canary_id, &one, &cerr)) {
                return emit_validate_error(cerr);
            }
            results.push_back(std::move(one));
        } else {
            results = cyber::validation::run_canary_battery();
        }
        for (const auto& r : results) {
            const auto chk = cyber::validation::validate_canary_result(r);
            if (!chk.ok) return emit_validate_error(chk.reason);
        }
        size_t tripped = 0;
        std::string wal_sha;
        for (const auto& r : results) {
            if (r.tripped_as_expected) ++tripped;
            if (wal_open) {
                std::string wsha, row_sha, werr;
                if (!cyber::validation::persist_canary_result(wal, r, &wsha, &werr)) {
                    return emit_validate_error(
                        cli_typed_wal_reason(werr, "NODATA:wal-append-failed"));
                }
                if (!cyber::validation::verify_persisted_canary_result(
                        wal, r, &row_sha, &werr)) {
                    return emit_validate_error(
                        cli_typed_wal_reason(werr, "NODATA:wal-verify-failed"));
                }
                wal_sha = row_sha.empty() ? wsha : row_sha;
            }
        }
        const bool all_tripped = (tripped == results.size() && !results.empty());
        if (a.json) {
            std::cout << "{\"verb\":\"validate\",\"sub\":\"canary\",\"ok\":"
                      << (all_tripped ? "true" : "false")
                      << ",\"count\":" << results.size()
                      << ",\"tripped\":" << tripped
                      << ",\"wal_status\":" << qstr(wal_status)
                      << ",\"wal_sha256\":" << qstr(wal_sha)
                      << ",\"results\":[";
            for (size_t i = 0; i < results.size(); ++i) {
                if (i) std::cout << ",";
                std::cout << cyber::validation::serialize_canary_json(results[i]);
            }
            std::cout << "]}\n";
        } else {
            for (const auto& r : results) {
                std::cout << "validate canary: " << r.canary_id
                          << " observed=" << r.observed_token
                          << " tripped=" << (r.tripped_as_expected ? "true" : "false")
                          << "\n";
            }
            std::cout << "validate canary: tripped=" << tripped << "/" << results.size() << "\n";
        }
        return all_tripped ? 0 : 1;
    }

    /* replicate: verify a persisted parent validation receipt in this fresh
     * process, evaluate the 5-level ladder from explicit evidence, persist
     * the sealed replication receipt (including RED/NODATA outcomes), and
     * verify the WAL chain before reporting. */
    cyber::validation::ProofLevel requested =
        cyber::validation::ProofLevel::RerunSameBinary;
    if (!a.replication_level.empty()) {
        const auto pl = cyber::validation::parse_proof_level(a.replication_level);
        if (!pl) {
            return emit_validate_error("RED:proof-level-unknown:" + a.replication_level);
        }
        requested = *pl;
    }
    auto check_sha_flag = [&](const std::string& val, const char* flag) -> bool {
        if (val.empty()) return true;
        if (cli_is_sha256_hex(val)) return true;
        emit_validate_error("RED:invalid-sha256:" + std::string(flag));
        return false;
    };
    if (!check_sha_flag(a.build_sha256, "--build-sha") ||
        !check_sha_flag(a.parent_build_sha256, "--parent-build-sha") ||
        !check_sha_flag(a.judge_sha256, "--judge-sha") ||
        !check_sha_flag(a.parent_judge_sha256, "--parent-judge-sha")) {
        return 1;
    }

    const std::string receipt_ref =
        !a.receipt_path.empty() ? a.receipt_path : a.prereg_file;
    if (receipt_ref.empty()) {
        return emit_validate_error(
            "NODATA:parent-receipt-required:use --receipt <sha|path>");
    }

    cyber::storage::FrontierWalStore wal;
    bool wal_open = false;
    bool db_open_failed = false;
    if (!a.db_path.empty()) {
        std::string werr;
        if (!wal.open(a.db_path, false, &werr)) {
            emit_validate_error(cli_typed_wal_reason(werr, "NODATA:wal-open-failed"));
            db_open_failed = true;
        } else {
            wal_open = true;
        }
    }
    if (db_open_failed) return 1;

    cyber::validation::ValidationReceipt parent;
    bool have_parent = false;
    bool ref_is_file = false;
    {
        std::error_code ec;
        const fs::path p(receipt_ref);
        const bool exists = fs::exists(p, ec) && !ec;
        if (exists) {
            ref_is_file = fs::is_regular_file(p, ec) && !ec;
        }
    }
    if (ref_is_file) {
        const auto chk = cyber::validation::verify_validation_receipt_file(receipt_ref);
        if (!chk.ok) {
            const bool typed = chk.reason.rfind("RED:", 0) == 0 ||
                               chk.reason.rfind("NODATA:", 0) == 0;
            return emit_validate_error(
                typed ? chk.reason : "NODATA:parent-receipt-invalid:" + chk.reason);
        }
        parent = chk.receipt;
        have_parent = true;
    } else if (wal_open) {
        std::string werr;
        if (!wal.verify_chain("validation_runs", &werr)) {
            return emit_validate_error(
                cli_typed_wal_reason(werr, "RED:wal-chain-invalid:validation_runs"));
        }
        const auto rows = wal.read_receipts("validation_runs", 1024, &werr);
        if (rows.empty() && !werr.empty()) {
            return emit_validate_error(
                cli_typed_wal_reason(werr, "NODATA:wal-read-failed"));
        }
        std::string direct_err;
        for (const auto& row : rows) {
            cyber::validation::ValidationReceipt parsed;
            const auto chk = cyber::validation::verify_validation_receipt_json(
                row.payload_json, &parsed);
            const bool direct =
                (row.id == receipt_ref || row.receipt_sha256 == receipt_ref);
            if (!chk.ok) {
                if (direct && direct_err.empty()) direct_err = chk.reason;
                continue;
            }
            const bool match = direct ||
                               parsed.receipt_sha256 == receipt_ref ||
                               parsed.payload_sha256 == receipt_ref;
            if (match) {
                parent = parsed;
                have_parent = true;
                break;
            }
        }
        if (!have_parent) {
            if (!direct_err.empty()) return emit_validate_error(direct_err);
            return emit_validate_error("NODATA:parent-receipt-not-found:" + receipt_ref);
        }
    } else {
        std::error_code ec;
        if (fs::exists(fs::path(receipt_ref), ec) && !ec) {
            return emit_validate_error("NODATA:parent-receipt-unreadable:" + receipt_ref);
        }
        return emit_validate_error("NODATA:parent-receipt-not-found:" + receipt_ref);
    }
    if (!have_parent) {
        return emit_validate_error("NODATA:parent-receipt-not-found:" + receipt_ref);
    }
    if (!a.exp_id.empty() && parent.experiment_id != a.exp_id) {
        return emit_validate_error("RED:parent-experiment-mismatch:" +
                                   parent.experiment_id + "!=" + a.exp_id);
    }

    cyber::validation::ReplicationEvidence ev;
    ev.parent_run_sha256 = parent.receipt_sha256;
    ev.producer_id = parent.producer_plane;
    ev.replicator_id = a.replicator_id;
    ev.parent_host_id = a.parent_host_id;
    ev.host_id = a.host_id;
    ev.parent_build_sha256 = !a.parent_build_sha256.empty()
                                 ? a.parent_build_sha256
                                 : parent.harness_sha256;
    ev.build_sha256 = !a.build_sha256.empty()
                          ? a.build_sha256
                          : cyber::validation::validation_harness_sha256(
                                parent.experiment_id);
    ev.parent_judge_sha256 = a.parent_judge_sha256;
    ev.judge_sha256 = a.judge_sha256;
    ev.agrees_in_ci = a.agrees_in_ci;
    ev.fresh_process_verify_pass = true; /* verified persisted bytes above */
    ev.external_tasks_post_cutoff = a.external_tasks_post_cutoff;
    ev.external_task_count = a.external_task_count;
    ev.mechanism_check_pass = a.mechanism_check_pass;
    ev.negative_results_logged = a.negative_results_logged;

    const auto rep = cyber::validation::evaluate_replication(ev, requested, 0);
    std::string wal_status = "NODATA:frontier-db-not-provided";
    std::string wal_sha;
    if (wal_open) {
        std::string werr, row_sha;
        if (!cyber::validation::persist_replication_receipt(wal, rep, &wal_sha, &werr)) {
            return emit_validate_error(
                cli_typed_wal_reason(werr, "NODATA:wal-append-failed"));
        }
        if (!cyber::validation::verify_persisted_replication_receipt(
                wal, rep, &row_sha, &werr)) {
            return emit_validate_error(
                cli_typed_wal_reason(werr, "NODATA:wal-verify-failed"));
        }
        if (!row_sha.empty()) wal_sha = row_sha;
        wal_status = "OK";
    }
    const bool promoted = rep.status.rfind("PROMOTED:", 0) == 0;
    if (a.json) {
        std::cout << "{\"verb\":\"validate\",\"sub\":\"replicate\",\"ok\":"
                  << (promoted ? "true" : "false")
                  << ",\"status\":" << qstr(rep.status)
                  << ",\"proof_level\":"
                  << qstr(cyber::validation::proof_level_name(rep.awarded_level))
                  << ",\"requested_level\":"
                  << qstr(cyber::validation::proof_level_name(rep.requested_level))
                  << ",\"parent_receipt_sha256\":" << qstr(ev.parent_run_sha256)
                  << ",\"wal_status\":" << qstr(wal_status)
                  << ",\"wal_sha256\":" << qstr(wal_sha)
                  << ",\"receipt\":"
                  << cyber::validation::serialize_replication_receipt_json(rep) << "}\n";
    } else {
        std::cout << "validate replicate: status=" << rep.status
                  << " proof_level="
                  << cyber::validation::proof_level_name(rep.awarded_level) << "\n";
    }
    return promoted ? 0 : 1;
}

/* ============================================================================
 * 14. cyber experiment validate|archive|evaluate
 *   validate [--db <path>] [--receipt <path>] [--json]
 *   archive  --db <path> [--json]
 *   evaluate [--matched-control <id>] [--hypothesis-id <id>] [--knob <name>]
 *            [--family <name>] [--trials N] [--min-trials N] [--min-lift-pp X]
 *            [--kill-line-pp X] [--e-threshold X] [--max-truncated N] [--json]
 * ========================================================================== */
std::vector<cyber::rd::TrialObservation> build_experiment_fixture(const CommonArgs& a) {
    std::vector<cyber::rd::TrialObservation> trials;
    trials.reserve(a.trials);
    for (uint32_t i = 0; i < a.trials; ++i) {
        cyber::rd::TrialObservation t;
        t.family          = a.family;
        t.task_id         = "task-" + std::to_string(i);
        t.on_pass         = (i % 3u) != 2u;
        t.off_pass        = (i % 4u) == 0u;
        t.latency_on_ms   = 10.0 + static_cast<double>(i % 5u);
        t.latency_off_ms  = 12.0 + static_cast<double>(i % 5u);
        t.truncated       = false;
        t.receipt_sha256  = cyber::core::sha256_hex(
            "rd-cli-fixture:" + a.family + ":" + std::to_string(i) + ":" +
            (t.on_pass ? "1" : "0") + (t.off_pass ? "1" : "0"));
        trials.push_back(std::move(t));
    }
    return trials;
}

int handle_experiment_evaluate(const CommonArgs& a) {
    cyber::rd::PreRegisteredHypothesis hyp;
    hyp.id                = a.hypothesis_id;
    hyp.knob_name         = a.knob_name;
    hyp.matched_control   = a.matched_control;
    hyp.min_lift_pp       = a.min_lift_pp;
    hyp.kill_line_pp      = a.kill_line_pp;
    hyp.min_trials        = a.min_trials;
    hyp.alpha_e_threshold = a.e_threshold;
    hyp.max_truncated     = a.max_truncated;

    const std::vector<cyber::rd::TrialObservation> trials = build_experiment_fixture(a);
    const cyber::rd::CampaignReport report = cyber::rd::evaluate_campaign(hyp, trials);
    /* Positive verdicts only: NODATA_UNMEASURED and INVALID_DESIGN fail closed. */
    const bool measured =
        report.verdict == cyber::rd::CampaignVerdict::HOLD_NEED_DATA ||
        report.verdict == cyber::rd::CampaignVerdict::PROMOTE ||
        report.verdict == cyber::rd::CampaignVerdict::KILL_AND_RETIRE;

    if (a.json) {
        std::cout << cyber::rd::serialize_campaign_report_json(report) << "\n";
    } else {
        std::cout << "experiment evaluate: hypothesis=" << report.hypothesis_id
                  << " control=" << (hyp.matched_control.empty() ? "NODATA:missing" : hyp.matched_control)
                  << " verdict=" << cyber::rd::campaign_verdict_name(report.verdict)
                  << " reason=" << report.reason << "\n"
                  << "  trials=" << report.n_trials
                  << " lift_pp=" << fmt_double(report.lift_pp, 3)
                  << " e_value=" << fmt_double(report.sequential_e_value, 4)
                  << " e_passed=" << (report.e_value_passed ? "true" : "false")
                  << " families=" << report.families.size()
                  << " vetoed=" << report.vetoed_families.size()
                  << " worst_family=" << report.worst_family << "\n";
    }
    return measured ? 0 : 1;
}

int handle_experiment(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "validate" : a.sub;
    if (sub == "evaluate") return handle_experiment_evaluate(a);
    if (sub == "validate") {
        std::string wal_chain_status = "NODATA:frontier-db-not-provided";
        size_t wal_rows = 0;
        bool wal_ok = true;
        if (!a.db_path.empty()) {
            if (!fs::exists(a.db_path)) {
                wal_chain_status = "NODATA:frontier-db-absent:" + a.db_path;
            } else {
                cyber::storage::FrontierWalStore wal;
                std::string werr;
                if (wal.open(a.db_path, true, &werr)) {
                    wal_ok = wal.verify_chain("experiment_receipts", &werr);
                    wal_rows = static_cast<size_t>(std::max<int64_t>(0, wal.row_count("experiment_receipts", &werr)));
                    wal_chain_status = wal_ok ? "OK" : werr;
                } else {
                    wal_ok = false;
                    wal_chain_status = werr;
                }
            }
        }

        std::string receipt_note = "MODEL:probe-receipt";
        cyber::experiment::ExperimentReceipt r;
        r.experiment_id = "exp-cli-probe";
        r.hypothesis = "sha seal detects post-hoc tamper";
        r.metric = "latency_ms";
        r.direction = "minimize";
        r.decision_rule = "mean_delta <= -0.02";
        r.baseline_id = "ctrl-baseline";
        r.seeds = {11, 22, 33};
        r.kill_line = "delta > 0.05";
        r.retire_condition = cyber::experiment::RetireCondition::defaults().describe();
        r.verdict = cyber::experiment::ExperimentVerdict::Held;
        r.evidence_refs = {"sha:probe-evidence"};
        cyber::experiment::seal_experiment_receipt(r);
        const auto valid = cyber::experiment::validate_experiment_receipt(r);

        auto tampered = r;
        tampered.decision_rule = "changed-after-seal";
        const auto tamper_chk = cyber::experiment::validate_experiment_receipt(tampered);

        if (!a.receipt_path.empty()) {
            std::string body;
            if (!read_file_text(a.receipt_path, body)) {
                receipt_note = "NODATA:receipt-file-unreadable:" + a.receipt_path;
            } else {
                receipt_note = "FILE:" + a.receipt_path + " (bytes=" + std::to_string(body.size()) +
                               ", sha256=" + cyber::core::sha256_hex(body).substr(0, 16) + ")";
            }
        }

        const bool ok = wal_ok && valid.ok && !tamper_chk.ok;
        if (a.json) {
            std::cout << "{\"verb\":\"experiment\",\"sub\":\"validate\",\"ok\":" << (ok ? "true" : "false")
                      << ",\"wal_chain_status\":" << qstr(wal_chain_status)
                      << ",\"wal_rows\":" << wal_rows
                      << ",\"receipt_source\":" << qstr(receipt_note)
                      << ",\"valid_ok\":" << (valid.ok ? "true" : "false")
                      << ",\"tamper_rejected\":" << (!tamper_chk.ok ? "true" : "false")
                      << ",\"tamper_reason\":" << qstr(tamper_chk.reason)
                      << ",\"payload_sha256\":" << qstr(r.payload_sha256) << "}\n";
        } else {
            std::cout << "experiment validate: ok=" << (ok ? "true" : "false")
                      << " wal=" << wal_chain_status << " rows=" << wal_rows
                      << " tamper_rejected=" << (!tamper_chk.ok ? "true" : "false") << "\n";
        }
        return ok ? 0 : 1;
    }

    if (sub == "archive") {
        if (a.db_path.empty() || !fs::exists(a.db_path)) {
            const std::string reason = a.db_path.empty()
                                           ? "NODATA:frontier-db-not-provided"
                                           : ("NODATA:frontier-db-absent:" + a.db_path);
            if (a.json) {
                std::cout << "{\"verb\":\"experiment\",\"sub\":\"archive\",\"ok\":false,\"reason\":"
                          << qstr(reason) << "}\n";
            } else {
                std::cout << reason << "\n";
            }
            return 1;
        }
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        if (!wal.open(a.db_path, true, &werr)) {
            if (a.json) {
                std::cout << "{\"verb\":\"experiment\",\"sub\":\"archive\",\"ok\":false,\"reason\":"
                          << qstr(werr) << "}\n";
            } else {
                std::cerr << werr << "\n";
            }
            return 1;
        }
        const auto rows = wal.read_receipts("experiment_receipts", 64, &werr);
        if (a.json) {
            std::cout << "{\"verb\":\"experiment\",\"sub\":\"archive\",\"ok\":true,\"count\":"
                      << rows.size() << ",\"rows\":[";
            for (size_t i = 0; i < rows.size(); ++i) {
                if (i) std::cout << ",";
                std::cout << "{\"id\":" << qstr(rows[i].id)
                          << ",\"receipt_sha256\":" << qstr(rows[i].receipt_sha256)
                          << ",\"ts_ns\":" << rows[i].ts_ns << "}";
            }
            std::cout << "]}\n";
        } else {
            std::cout << "experiment archive: count=" << rows.size() << "\n";
            for (const auto& r : rows) {
                std::cout << "  " << r.id << " sha=" << r.receipt_sha256.substr(0, 16) << "\n";
            }
        }
        return 0;
    }

    return print_arg_error("experiment", "unknown subcommand: " + sub, a.json);
}

/* ============================================================================
 * 15. cyber tune probe|solve|adapt [options] [--json]
 * ========================================================================== */
bool parse_tune_workload(std::string_view s, cyber::tune::RuntimeWorkloadClass& out) noexcept {
    if (s == "chat_fast" || s == "chat") {
        out = cyber::tune::RuntimeWorkloadClass::ChatFast;
        return true;
    }
    if (s == "long_context") {
        out = cyber::tune::RuntimeWorkloadClass::LongContext;
        return true;
    }
    if (s == "batch_parallel") {
        out = cyber::tune::RuntimeWorkloadClass::BatchParallel;
        return true;
    }
    if (s == "reasoning" || s == "reasoning_deep") {
        out = cyber::tune::RuntimeWorkloadClass::ReasoningDeep;
        return true;
    }
    if (s == "verify" || s == "verification") {
        out = cyber::tune::RuntimeWorkloadClass::Verification;
        return true;
    }
    return false;
}

void print_tune_profile_text(std::string_view sub, const cyber::tune::RuntimeLoadProfile& p) {
    std::cout << "tune " << sub << ": model=" << p.model_id
              << " workload=" << cyber::tune::runtime_workload_name(p.workload)
              << " context_length=" << p.context_length
              << " max_parallel=" << p.max_parallel
              << " gpu_offload_ratio=" << fmt_double(p.gpu_offload_ratio, 2)
              << " max_tokens=" << p.max_tokens
              << " kv_cache_type=" << p.kv_cache_type << "\n"
              << "  lms_load_args: " << p.lms_load_args << "\n"
              << "  llama_server_args: " << p.llama_server_args << "\n"
              << "  receipt_sha256: " << p.receipt_sha256 << "\n";
    if (!p.nodata.empty()) {
        std::cout << "  nodata: " << p.nodata << "\n";
    }
    if (!p.rationale.empty()) {
        std::cout << "  rationale: " << p.rationale << "\n";
    }
}

int handle_tune(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "probe" : a.sub;
    constexpr double kGiB = 1024.0 * 1024.0 * 1024.0;

    cyber::tune::RuntimeHardwareSnapshot hw = cyber::tune::probe_local_hardware();

    if (sub == "probe") {
        if (a.json) {
            std::cout << "{\"verb\":\"tune\",\"sub\":\"probe\",\"vram_detected\":"
                      << (hw.vram_detected ? "true" : "false")
                      << ",\"vram_total_bytes\":" << hw.vram_total_bytes
                      << ",\"vram_free_bytes\":" << hw.vram_free_bytes
                      << ",\"ram_total_bytes\":" << hw.ram_total_bytes
                      << ",\"ram_available_bytes\":" << hw.ram_available_bytes
                      << ",\"cpu_threads\":" << hw.cpu_threads
                      << ",\"gpu_device_path\":" << qstr(hw.gpu_device_path)
                      << ",\"nodata\":" << qstr(hw.nodata) << "}\n";
        } else {
            const double vram_total_gib = static_cast<double>(hw.vram_total_bytes) / kGiB;
            const double vram_free_gib = static_cast<double>(hw.vram_free_bytes) / kGiB;
            const double ram_total_gib = static_cast<double>(hw.ram_total_bytes) / kGiB;
            const double ram_avail_gib = static_cast<double>(hw.ram_available_bytes) / kGiB;
            std::cout << "tune probe: ";
            if (hw.vram_detected) {
                std::cout << "vram_total_gib=" << fmt_double(vram_total_gib, 2)
                          << " vram_free_gib=" << fmt_double(vram_free_gib, 2)
                          << " gpu_device=" << hw.gpu_device_path;
            } else {
                std::cout << (hw.nodata.empty() ? "NODATA:gpu-sysfs-unavailable" : hw.nodata);
            }
            std::cout << " ram_total_gib=" << fmt_double(ram_total_gib, 2)
                      << " ram_avail_gib=" << fmt_double(ram_avail_gib, 2)
                      << " cpu_threads=" << hw.cpu_threads << "\n";
        }
        return 0;
    }

    if (sub != "solve" && sub != "adapt") {
        return print_arg_error("tune", "unknown subcommand: " + sub, a.json);
    }

    cyber::tune::RuntimeWorkloadClass wcls = cyber::tune::RuntimeWorkloadClass::ChatFast;
    if (!parse_tune_workload(a.workload, wcls)) {
        return print_arg_error("tune " + sub, "unknown --workload: " + a.workload, a.json);
    }

    if (a.has_vram_gb) {
        const uint64_t override_bytes = static_cast<uint64_t>(std::llround(a.vram_gb * kGiB));
        hw.vram_total_bytes = override_bytes;
        hw.vram_free_bytes = override_bytes;
        if (override_bytes > 0ULL) {
            hw.vram_detected = true;
            hw.gpu_device_path = "override:cli";
            hw.nodata.clear();
        } else {
            hw.vram_detected = false;
            hw.gpu_device_path.clear();
            hw.nodata = "NODATA:gpu-sysfs-unavailable";
        }
    }

    cyber::tune::RuntimeModelDescriptor model;
    model.model_id = a.model_id;
    model.arch = a.arch;
    model.weights_bytes = static_cast<uint64_t>(std::llround(a.weights_gb * kGiB));
    model.max_context_length = a.max_ctx;

    const auto profile = cyber::tune::solve_runtime_load_profile(hw, model, wcls, a.kv_type);
    if (sub == "solve") {
        if (a.json) {
            std::cout << cyber::tune::serialize_runtime_profile_json(profile) << "\n";
        } else {
            print_tune_profile_text("solve", profile);
        }
        return 0;
    }

    cyber::tune::RuntimeTelemetryFeedback fb;
    fb.oom = a.oom;
    fb.rate_limited = a.rate_limited;
    fb.truncated = a.truncated;
    fb.ok = !a.oom && !a.rate_limited && !a.truncated;
    fb.latency_ms = a.latency_ms;
    fb.vram_used_bytes = static_cast<uint64_t>(std::llround(a.vram_used_gb * kGiB));

    const auto adapted = cyber::tune::adapt_runtime_profile(profile, fb, hw);
    if (a.json) {
        std::cout << cyber::tune::serialize_runtime_profile_json(adapted) << "\n";
    } else {
        print_tune_profile_text("adapt", adapted);
    }
    return 0;
}

/* ============================================================================
 * 16. cyber reason <deduce|abduct|discover|sheaf-decompose|syntergic|disparate-bridge>
 * ========================================================================== */
int handle_reason(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "deduce" : a.sub;

    std::string input_text;
    std::string source_label = "MODEL:probe-" + sub;
    if (!a.input_path.empty()) {
        std::error_code ec;
        if (!fs::is_directory(a.input_path, ec)) {
            if (!read_file_text(a.input_path, input_text)) {
                const std::string reason = "NODATA:reason-input-unreadable:" + a.input_path;
                if (a.json) {
                    std::cout << "{\"verb\":\"reason\",\"sub\":" << qstr(sub)
                              << ",\"ok\":false,\"reason\":" << qstr(reason) << "}\n";
                } else {
                    std::cerr << reason << "\n";
                }
                return 1;
            }
            source_label = "FILE:" + a.input_path;
        } else {
            source_label = "DIR:" + a.input_path;
        }
    } else if (!a.query.empty()) {
        source_label = "QUERY";
    }

    if (sub == "deduce" || sub == "abduct") {
        cyber::reason::ReasoningGraph g;
        size_t ingested = 0;
        std::string target_node;
        if (!input_text.empty()) {
            ingested = g.ingest_nl_context(input_text, -1, a.input_path);
        }
        if (!a.query.empty()) {
            ingested += g.ingest_nl_context(a.query, -1, "cli_query");
            target_node = a.query;
        }
        if (g.node_count() == 0) {
            source_label = "MODEL:probe-" + sub;
            g.add_named_edge("config_drift", "abi_mismatch", "causes", 950000, "probe", 1);
            g.add_named_edge("abi_mismatch", "build_failure", "causes", 920000, "probe", 2);
            g.add_named_edge("build_failure", "release_block", "causes", 900000, "probe", 3);
            target_node = (sub == "deduce") ? "config_drift" : "release_block";
        } else if (target_node.empty() || !g.has_node(target_node)) {
            target_node = (sub == "deduce") ? g.nodes().front().name : g.nodes().back().name;
        }

        const cyber::reason::ReasonClaim claim =
            (sub == "deduce") ? g.deduce(target_node) : g.abduct(target_node);
        const cyber::reason::VerifyResult vr = g.verify_certificate(claim);
        const std::string cert = claim.cert_sha256.empty()
                                     ? cyber::reason::compute_claim_cert_sha256(claim)
                                     : claim.cert_sha256;

        if (a.json) {
            std::cout << "{\"verb\":\"reason\",\"sub\":" << qstr(sub)
                      << ",\"source\":" << qstr(source_label)
                      << ",\"vocab_count\":" << cyber::reason::relation_count()
                      << ",\"vocab_digest\":" << cyber::reason::vocab_digest_u64()
                      << ",\"ingested\":" << ingested
                      << ",\"nodes\":" << g.node_count()
                      << ",\"edges\":" << g.live_edge_count()
                      << ",\"target\":" << qstr(target_node)
                      << ",\"status\":" << qstr(cyber::reason::reason_status_name(claim.status))
                      << ",\"answer\":" << qstr(claim.answer)
                      << ",\"confidence_ppm\":" << claim.confidence_ppm
                      << ",\"hops\":" << claim.hops
                      << ",\"verify_valid\":" << (vr.valid ? "true" : "false")
                      << ",\"verify_code\":" << qstr(vr.code)
                      << ",\"cert_sha256\":" << qstr(cert)
                      << "}\n";
        } else {
            std::cout << "reason " << sub << ": source=" << source_label
                      << " status=" << cyber::reason::reason_status_name(claim.status)
                      << " answer=" << claim.answer
                      << " conf_ppm=" << claim.confidence_ppm
                      << " verify=" << (vr.valid ? "ok" : vr.code)
                      << " cert=" << cert.substr(0, 16) << "\n";
        }
        return claim.status == cyber::reason::ReasonStatus::Invalid ? 1 : 0;
    }

    if (sub == "discover") {
        cyber::reason::DiscoveryRouter router;
        cyber::reason::DiscoveryInput din;
        din.query = a.query.empty() ? "root cause contradiction across sources" : a.query;
        if (!input_text.empty()) {
            din.texts.push_back({"in-1", a.input_path, "input", input_text});
            std::istringstream iss(input_text);
            std::string line;
            size_t idx = 0;
            while (std::getline(iss, line) && idx < 256) {
                std::istringstream ls(line);
                std::string s, p, o;
                if (ls >> s >> p >> o) {
                    cyber::reason::DiscoveryObservation obs;
                    obs.id = "obs-" + std::to_string(++idx);
                    obs.subject = s;
                    obs.predicate = p;
                    obs.object = o;
                    obs.source = a.input_path;
                    obs.domain = "input";
                    din.observations.push_back(obs);
                    din.edges.push_back({s, o, p, a.input_path, "input", 1.0, 0, false, false});
                }
            }
        } else {
            din.source_domain = "control";
            din.target_domain = "storage";
            din.edges.push_back({"scheduler", "wal_writer", "causes", "probe", "control", 1.0, 1, false, false});
            din.edges.push_back({"wal_writer", "replay_gate", "enables", "probe", "storage", 0.9, 2, false, false});
            din.observations.push_back({"obs-1", "scheduler", "causes", "wal_writer", "probe", "control", 1, 0, 0, 1.0, 0.0, false, false});
            din.observations.push_back({"obs-2", "wal_writer", "enables", "replay_gate", "probe", "storage", 2, 0, 0, 0.9, 0.0, false, false});
        }
        const auto mode = router.select_mode(din.query);
        const auto bundle = router.route_and_execute(mode, din);
        if (a.json) {
            std::cout << "{\"verb\":\"reason\",\"sub\":\"discover\",\"source\":" << qstr(source_label)
                      << ",\"mode_code\":" << qstr(cyber::reason::DiscoveryRouter::mode_code(mode))
                      << ",\"mode_name\":" << qstr(cyber::reason::DiscoveryRouter::mode_name(mode))
                      << ",\"executed\":" << bundle.executed_count
                      << ",\"ok_count\":" << bundle.ok_count
                      << ",\"nodata_count\":" << bundle.nodata_count
                      << ",\"aggregate_score\":" << fmt_double(bundle.aggregate_score, 6)
                      << ",\"receipt_sha256\":" << qstr(bundle.combined_receipt_sha256)
                      << ",\"findings\":[";
            for (size_t i = 0; i < bundle.findings.size(); ++i) {
                if (i) std::cout << ",";
                const auto& f = bundle.findings[i];
                std::cout << "{\"code\":" << qstr(cyber::reason::DiscoveryRouter::engine_code(f.engine_id))
                          << ",\"name\":" << qstr(f.engine_name)
                          << ",\"status\":" << qstr(f.status)
                          << ",\"score\":" << fmt_double(f.score, 6)
                          << ",\"summary\":" << qstr(f.summary) << "}";
            }
            std::cout << "]}\n";
        } else {
            std::cout << "reason discover: mode=" << cyber::reason::DiscoveryRouter::mode_code(mode)
                      << " executed=" << bundle.executed_count
                      << " ok=" << bundle.ok_count
                      << " nodata=" << bundle.nodata_count
                      << " score=" << fmt_double(bundle.aggregate_score, 4)
                      << " sha=" << bundle.combined_receipt_sha256.substr(0, 16) << "\n";
        }
        return 0;
    }

    if (sub == "sheaf-decompose") {
        std::vector<cyber::recursive::RepoFileUnit> files;
        if (!a.input_path.empty()) {
            std::error_code ec;
            if (fs::is_directory(a.input_path, ec) && !ec) {
                size_t count = 0;
                for (const auto& ent : fs::directory_iterator(a.input_path, ec)) {
                    if (ec || count >= 32) break;
                    if (!ent.is_regular_file(ec) || ec) continue;
                    std::string body;
                    if (read_file_text(ent.path(), body)) {
                        files.push_back({ent.path().string(), std::move(body), ent.path().stem().string(), {}});
                        ++count;
                    }
                }
            } else if (!input_text.empty()) {
                files.push_back({a.input_path, input_text, fs::path(a.input_path).stem().string(), {}});
            }
        }
        if (files.empty()) {
            source_label = "MODEL:probe-sheaf-decompose";
            files.push_back({"mod_a.hpp", "struct Packet { int a; };\n", "mod_a", {}});
            files.push_back({"mod_b.hpp", "struct Packet { double a; double b; };\n", "mod_b", {}});
        }
        cyber::recursive::RecursionBudget budget;
        budget.max_depth = 3;
        budget.max_nodes = 64;
        const std::string q = a.query.empty() ? "Packet ABI consistency" : a.query;
        const auto res = cyber::recursive::run_fractal_sheaf_decompose(files, q, budget);
        if (a.json) {
            std::cout << "{\"verb\":\"reason\",\"sub\":\"sheaf-decompose\",\"source\":" << qstr(source_label)
                      << ",\"files\":" << files.size()
                      << ",\"total_h1_obstructions\":" << res.total_h1_obstructions
                      << ",\"conflicts\":" << res.conflicts.size()
                      << ",\"subtrees_expanded\":" << res.subtrees_expanded
                      << ",\"subtrees_masked\":" << res.subtrees_masked
                      << ",\"any_truncated\":" << (res.any_truncated ? "true" : "false")
                      << ",\"depth_reached\":" << res.telemetry.depth_reached
                      << ",\"receipt_sha256\":" << qstr(res.telemetry.receipt_sha256) << "}\n";
        } else {
            std::cout << "reason sheaf-decompose: source=" << source_label
                      << " files=" << files.size()
                      << " h1=" << res.total_h1_obstructions
                      << " conflicts=" << res.conflicts.size()
                      << " expanded=" << res.subtrees_expanded
                      << " masked=" << res.subtrees_masked
                      << " sha=" << res.telemetry.receipt_sha256.substr(0, 16) << "\n";
        }
        return 0;
    }

    if (sub == "syntergic") {
        cyber::synfield::FieldConfig fcfg;
        fcfg.n = 64;
        fcfg.deg = 4;
        fcfg.a = 0.15f;
        fcfg.iters = 12;
        fcfg.mu = 0.15f;
        fcfg.c = 1.0f;
        std::vector<float> s0(fcfg.n, 0.0f);
        std::vector<float> u(fcfg.n, 0.0f);
        std::vector<float> out(fcfg.n, 0.0f);
        for (uint32_t i = 0; i < fcfg.n; ++i) {
            s0[i] = std::sin(0.2f * static_cast<float>(i));
            u[i] = 0.1f * std::cos(0.15f * static_cast<float>(i));
        }
        const auto mg = cyber::synfield::field_multigrid_settle(
            fcfg, s0.data(), u.data(), nullptr, nullptr, out.data(), 1e-4, 16, 2, 2, true, 500);

        const std::size_t hd = 64;
        const auto ha = cyber::ghrr::encode_symbol("A", hd);
        const auto hb = cyber::ghrr::encode_symbol("B", hd);
        const auto hab = cyber::ghrr::bind(ha, hb);
        const auto plaq = cyber::ghrr::compute_plaquette_holonomy(ha, hb, cyber::ghrr::dagger(hab), 1e-3);

        constexpr std::size_t kN = 16;
        std::vector<float> z(kN, 0.25f);
        std::vector<float> prior(kN, 0.0f);
        std::vector<float> scratch(4 * kN, 0.0f);
        cyber::settle::EnergyWeights w;
        cyber::settle::SettleConfig scfg;
        scfg.k_max = 32;
        cyber::settle::SettleInputs sinp;
        sinp.prior = prior.data();
        sinp.spectrum_known = true;
        sinp.mu_lipschitz = 0.5f;
        cyber::settle::SettleReport srep;
        const auto sst = cyber::settle::settle_four_energy(z.data(), scratch.data(), kN, w, scfg, sinp, &srep);

        if (a.json) {
            std::cout << "{\"verb\":\"reason\",\"sub\":\"syntergic\""
                      << ",\"avx2_available\":" << (cyber::synfield::avx2_available() ? "true" : "false")
                      << ",\"mg_rc\":" << mg.rc
                      << ",\"mg_vcycles\":" << mg.vcycles
                      << ",\"mg_residual\":" << fmt_double(mg.metrics.residual, 9)
                      << ",\"mg_dirichlet_energy\":" << fmt_double(mg.metrics.dirichlet_energy, 6)
                      << ",\"mg_work_speedup\":" << fmt_double(mg.work_speedup, 4)
                      << ",\"mg_wall_speedup\":" << fmt_double(mg.wall_speedup, 4)
                      << ",\"plaquette_frobenius_error\":" << fmt_double(plaq.frobenius_error, 9)
                      << ",\"plaquette_consistent\":" << (plaq.consistent ? "true" : "false")
                      << ",\"settle_status\":" << static_cast<int>(sst)
                      << ",\"settle_k_used\":" << srep.k_used
                      << ",\"settle_energy_init\":" << fmt_double(srep.energy_init, 6)
                      << ",\"settle_energy_final\":" << fmt_double(srep.energy_final, 6)
                      << ",\"settle_rho\":" << fmt_double(srep.rho, 6)
                      << "}\n";
        } else {
            std::cout << "reason syntergic: mg_rc=" << mg.rc
                      << " vcycles=" << mg.vcycles
                      << " work_speedup=" << fmt_double(mg.work_speedup, 2)
                      << " plaq_err=" << fmt_double(plaq.frobenius_error, 6)
                      << " settle_status=" << static_cast<int>(sst)
                      << " k_used=" << srep.k_used << "\n";
        }
        return (mg.rc == 0 && sst == cyber::settle::SettleStatus::Ok) ? 0 : 1;
    }

    if (sub == "disparate-bridge") {
        cyber::reason::DiscoveryRouter router;
        cyber::reason::DiscoveryInput din;
        din.query = a.query.empty() ? "cross-domain structural bridge transfer" : a.query;
        din.source_domain = "fluid";
        din.target_domain = "circuit";
        din.edges.push_back({"pressure", "flow", "causes", "probe", "fluid", 1.0, 1, false, false});
        din.edges.push_back({"flow", "resistance", "inversely_related", "probe", "fluid", 0.9, 2, false, false});
        din.edges.push_back({"voltage", "current", "causes", "probe", "circuit", 1.0, 3, false, false});
        din.edges.push_back({"current", "impedance", "inversely_related", "probe", "circuit", 0.9, 4, false, false});
        din.observations.push_back({"o1", "pressure", "causes", "flow", "probe", "fluid", 1, 0, 0, 1.0, 0.0, false, false});
        din.observations.push_back({"o2", "voltage", "causes", "current", "probe", "circuit", 2, 0, 0, 1.0, 0.0, false, false});

        const auto f_d12 = router.run_engine(cyber::reason::DiscoveryEngineId::D12_Transport, din);
        const auto f_d17 = router.run_engine(cyber::reason::DiscoveryEngineId::D17_Transfer, din);
        const auto f_d24 = router.run_engine(cyber::reason::DiscoveryEngineId::D24_BridgeSubstrate, din);

        cyber::reason::ReasoningGraph g;
        g.add_named_edge("pressure", "flow", "causes", 950000, "fluid", 1);
        g.add_named_edge("pressure", "voltage", "analog_of", 900000, "bridge", 2);
        const auto analogy = g.analogy_transfer("pressure", "flow", "voltage");

        if (a.json) {
            std::cout << "{\"verb\":\"reason\",\"sub\":\"disparate-bridge\",\"source\":" << qstr(source_label)
                      << ",\"d12_status\":" << qstr(f_d12.status)
                      << ",\"d12_score\":" << fmt_double(f_d12.score, 6)
                      << ",\"d12_receipt\":" << qstr(f_d12.receipt_sha256)
                      << ",\"d17_status\":" << qstr(f_d17.status)
                      << ",\"d17_score\":" << fmt_double(f_d17.score, 6)
                      << ",\"d17_receipt\":" << qstr(f_d17.receipt_sha256)
                      << ",\"d24_status\":" << qstr(f_d24.status)
                      << ",\"d24_score\":" << fmt_double(f_d24.score, 6)
                      << ",\"d24_receipt\":" << qstr(f_d24.receipt_sha256)
                      << ",\"analogy_status\":" << qstr(cyber::reason::reason_status_name(analogy.status))
                      << ",\"analogy_answer\":" << qstr(analogy.answer)
                      << ",\"analogy_cert\":" << qstr(analogy.cert_sha256)
                      << "}\n";
        } else {
            std::cout << "reason disparate-bridge: d12=" << f_d12.status
                      << " d17=" << f_d17.status
                      << " d24=" << f_d24.status
                      << " analogy=" << cyber::reason::reason_status_name(analogy.status)
                      << " answer=" << analogy.answer << "\n";
        }
        return 0;
    }

    return print_arg_error("reason", "unknown subcommand: " + sub, a.json);
}

} // namespace

bool print_governor_wal_summary(const std::string& db_path, bool json) {
    if (db_path.empty() || !fs::exists(db_path)) {
        const std::string reason = db_path.empty()
                                       ? "NODATA:frontier-db-not-provided"
                                       : ("NODATA:frontier-db-absent:" + db_path);
        if (json) {
            std::cout << "{\"verb\":\"governor\",\"sub\":\"replay\",\"ok\":false,\"reason\":"
                      << qstr(reason) << "}\n";
        } else {
            std::cout << reason << "\n";
        }
        return false;
    }

    cyber::storage::FrontierWalStore wal;
    std::string werr;
    if (!wal.open(db_path, true, &werr)) {
        if (json) {
            std::cout << "{\"verb\":\"governor\",\"sub\":\"replay\",\"ok\":false,\"reason\":"
                      << qstr(werr) << "}\n";
        } else {
            std::cerr << werr << "\n";
        }
        return false;
    }

    const auto rows = wal.read_receipts("homeostasis_ticks", 128, &werr);
    if (rows.empty()) {
        if (json) {
            std::cout << "{\"verb\":\"governor\",\"sub\":\"replay\",\"ok\":false,\"reason\":\"NODATA:no-homeostasis-ticks\",\"db\":"
                      << qstr(db_path) << "}\n";
        } else {
            std::cout << "NODATA:no-homeostasis-ticks (" << db_path << ")\n";
        }
        return false;
    }

    cyber::control::FloquetConfig fcfg;
    fcfg.state_dim = 2;
    fcfg.window = 32;
    cyber::control::FloquetMonodromyDetector floq(fcfg);
    cyber::control::FloquetVerdict fver;
    cyber::control::CbfQpShield shield;

    size_t parsed_ok = 0;
    size_t parse_failed = 0;
    size_t cbf_braked = 0;
    size_t cut_wires = 0;
    double last_u = 0.0;
    double last_err = 0.0;
    bool   gate_9pt = false;
    std::string last_preset;

    for (auto it = rows.rbegin(); it != rows.rend(); ++it) {
        cyber::control::HomeostasisSnapshot snap;
        std::string perr;
        if (!cyber::control::HomeostasisSnapshot::from_json(it->payload_json, snap, &perr)) {
            ++parse_failed;
            continue;
        }
        ++parsed_ok;
        if (snap.cbf_braked) ++cbf_braked;
        if (snap.cut_wire) ++cut_wires;
        const auto cbf = shield.filter_scalar(snap.u_desired, 0.0, 64.0, 4.0, last_u, 8.0);
        if (cbf.used_fallback || cbf.hard_refusal) ++cbf_braked;
        fver = floq.push_pair(snap.error, snap.u_applied - last_u);
        last_u = snap.u_applied;
        last_err = snap.error;
        gate_9pt = snap.gate_9point_complete;
        last_preset = snap.preset_id;
    }

    if (json) {
        std::cout << "{\"verb\":\"governor\",\"sub\":\"replay\",\"ok\":" << (parsed_ok > 0 ? "true" : "false")
                  << ",\"db\":" << qstr(db_path)
                  << ",\"ticks_total\":" << rows.size()
                  << ",\"ticks_parsed\":" << parsed_ok
                  << ",\"ticks_failed\":" << parse_failed
                  << ",\"cbf_braked\":" << cbf_braked
                  << ",\"cut_wires\":" << cut_wires
                  << ",\"last_u_applied\":" << fmt_double(last_u, 6)
                  << ",\"last_error\":" << fmt_double(last_err, 6)
                  << ",\"last_preset\":" << qstr(last_preset)
                  << ",\"gate_9point_complete\":" << (gate_9pt ? "true" : "false")
                  << ",\"floquet_mode\":" << qstr(cyber::control::floquet_mode_name(fver.mode))
                  << ",\"floquet_trip\":" << (fver.trip ? "true" : "false") << "}\n";
    } else {
        std::cout << "governor replay: db=" << db_path
                  << " ticks=" << parsed_ok << "/" << rows.size()
                  << " cbf_braked=" << cbf_braked
                  << " cut_wires=" << cut_wires
                  << " floquet=" << cyber::control::floquet_mode_name(fver.mode) << "\n";
    }
    return parsed_ok > 0;
}

/* ============================================================================
 * 16. cyber geometry summary|subspace|bivector|holonomy|cone|dof
 *
 * Classical numerical geometry over concrete matrices (Plan 47 / R58).
 * Matrix files are plain row-major numbers separated by whitespace and/or
 * commas; '#' starts a comment.  No external dependencies and no randomness.
 * k=12 is a mathematical forensic lens (C(12,2)=66 planes), not physical
 * spacetime.
 * ========================================================================== */

struct GeometryMatrix {
    size_t rows = 0;
    size_t cols = 0;
    std::vector<double> data;
};

bool parse_geometry_matrix_text(const std::string& text,
                                uint32_t expect_rows, bool has_rows,
                                uint32_t expect_cols, bool has_cols,
                                GeometryMatrix& out, std::string& nodata) {
    out = GeometryMatrix{};
    std::istringstream iss(text);
    std::string line;
    size_t line_no = 0;
    while (std::getline(iss, line)) {
        ++line_no;
        const size_t hash = line.find('#');
        if (hash != std::string::npos) line.erase(hash);
        std::vector<double> values;
        const char* p = line.c_str();
        while (*p != '\0') {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == ',' || *p == ';') ++p;
            if (*p == '\0') break;
            const char* start = p;
            while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' &&
                   *p != ',' && *p != ';') {
                ++p;
            }
            const std::string tok(start, static_cast<size_t>(p - start));
            char* end = nullptr;
            const double v = std::strtod(tok.c_str(), &end);
            if (end == tok.c_str() || (end != nullptr && *end != '\0')) {
                nodata = "NODATA:invalid-number:line-" + std::to_string(line_no) +
                         ":" + tok;
                return false;
            }
            if (!std::isfinite(v)) {
                nodata = "NODATA:non-finite-input:line-" + std::to_string(line_no);
                return false;
            }
            values.push_back(v);
        }
        if (values.empty()) continue;
        if (out.cols == 0) {
            out.cols = values.size();
        } else if (values.size() != out.cols) {
            nodata = "NODATA:ragged-matrix:line-" + std::to_string(line_no);
            return false;
        }
        if (out.data.size() + values.size() > cyber::geometry::kMaxWorkEntries) {
            nodata = "NODATA:input-too-large";
            return false;
        }
        out.data.insert(out.data.end(), values.begin(), values.end());
        ++out.rows;
    }
    if (out.rows == 0 || out.cols == 0 || out.data.empty()) {
        nodata = "NODATA:empty-input";
        return false;
    }
    if (has_rows && out.rows != expect_rows) {
        nodata = "NODATA:shape-mismatch:rows-expected-" + std::to_string(expect_rows) +
                 "-got-" + std::to_string(out.rows);
        return false;
    }
    if (has_cols && out.cols != expect_cols) {
        nodata = "NODATA:shape-mismatch:cols-expected-" + std::to_string(expect_cols) +
                 "-got-" + std::to_string(out.cols);
        return false;
    }
    return true;
}

bool load_geometry_matrix(const std::string& path,
                          uint32_t expect_rows, bool has_rows,
                          uint32_t expect_cols, bool has_cols,
                          GeometryMatrix& out, std::string& nodata) {
    if (path.empty()) {
        nodata = "NODATA:input-path-missing";
        return false;
    }
    std::string raw;
    if (!read_file_text(path, raw)) {
        nodata = "NODATA:input-file-unreadable:" + path;
        return false;
    }
    return parse_geometry_matrix_text(raw, expect_rows, has_rows,
                                      expect_cols, has_cols, out, nodata);
}

std::string geometry_double_array(const std::vector<double>& values) {
    std::ostringstream os;
    os << "[";
    for (size_t i = 0; i < values.size(); ++i) {
        if (i > 0) os << ",";
        os << fmt_double(values[i], 9);
    }
    os << "]";
    return os.str();
}

int emit_geometry_payload(const CommonArgs& a, const std::string& payload, int rc) {
    if (!a.out_path.empty()) {
        std::ofstream out(a.out_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            const std::string reason = "NODATA:out-unwritable:" + a.out_path;
            if (a.json) {
                std::cout << "{\"verb\":\"geometry\",\"sub\":" << qstr(a.sub)
                          << ",\"ok\":false,\"nodata\":" << qstr(reason) << "}\n";
            } else {
                std::cout << "geometry " << a.sub << ": " << reason << "\n";
            }
            return 1;
        }
        out << payload;
        if (!out.good()) {
            const std::string reason = "NODATA:out-write-failed:" + a.out_path;
            if (a.json) {
                std::cout << "{\"verb\":\"geometry\",\"sub\":" << qstr(a.sub)
                          << ",\"ok\":false,\"nodata\":" << qstr(reason) << "}\n";
            } else {
                std::cout << "geometry " << a.sub << ": " << reason << "\n";
            }
            return 1;
        }
    }
    std::cout << payload;
    if (payload.empty() || payload.back() != '\n') std::cout << "\n";
    return rc;
}

int geometry_fail(const CommonArgs& a, std::string reason) {
    if (reason.empty()) reason = "NODATA:geometry-failed";
    if (reason.rfind("NODATA:", 0) != 0) reason = "NODATA:" + reason;
    if (a.json) {
        std::ostringstream os;
        os << "{\"verb\":\"geometry\",\"sub\":" << qstr(a.sub)
           << ",\"ok\":false,\"nodata\":" << qstr(reason) << "}\n";
        return emit_geometry_payload(a, os.str(), 1);
    }
    return emit_geometry_payload(a, "geometry " + a.sub + ": " + reason + "\n", 1);
}

int handle_geometry_summary(const CommonArgs& a) {
    GeometryMatrix m;
    std::string nodata;
    if (!load_geometry_matrix(a.geom_in_path, a.geom_rows, a.geom_has_rows,
                              a.geom_cols, a.geom_has_cols, m, nodata)) {
        return geometry_fail(a, nodata);
    }
    const uint32_t k = a.geom_has_k ? a.geom_k : cyber::geometry::kForensicLensK;
    cyber::geometry::SpectralOptions opts;
    opts.center = true;
    opts.include_spectrum = true;
    const cyber::geometry::SpectralSummary s =
        cyber::geometry::compute_spectral_summary(m.data.data(), m.rows, m.cols, k, &opts);
    if (!s.valid) return geometry_fail(a, s.nodata);
    const double residual =
        s.total_variance > 0.0 ? std::max(0.0, 1.0 - s.explained_energy) : 0.0;
    std::ostringstream os;
    if (a.json) {
        os << "{\"verb\":\"geometry\",\"sub\":\"summary\",\"ok\":true"
           << ",\"in\":" << qstr(a.geom_in_path)
           << ",\"rows\":" << s.rows << ",\"cols\":" << s.cols
           << ",\"k\":" << k
           << ",\"rank\":" << s.rank
           << ",\"effective_rank\":" << fmt_double(s.effective_rank, 9)
           << ",\"stable_rank\":" << fmt_double(s.stable_rank, 9)
           << ",\"participation_ratio\":" << fmt_double(s.participation_ratio, 9)
           << ",\"total_variance\":" << fmt_double(s.total_variance, 9)
           << ",\"explained_energy\":" << fmt_double(s.explained_energy, 9)
           << ",\"projection_residual\":" << fmt_double(residual, 9)
           << ",\"top_energy_fractions\":" << geometry_double_array(s.top_energy_fractions)
           << ",\"spectrum\":" << geometry_double_array(s.spectrum) << "}\n";
    } else {
        os << "geometry summary: rows=" << s.rows << " cols=" << s.cols
           << " k=" << k << " rank=" << s.rank
           << " effective_rank=" << fmt_double(s.effective_rank, 6)
           << " stable_rank=" << fmt_double(s.stable_rank, 6)
           << " participation_ratio=" << fmt_double(s.participation_ratio, 6)
           << " total_variance=" << fmt_double(s.total_variance, 6)
           << " explained_energy=" << fmt_double(s.explained_energy, 6)
           << " projection_residual=" << fmt_double(residual, 6) << "\n";
    }
    return emit_geometry_payload(a, os.str(), 0);
}

int handle_geometry_subspace(const CommonArgs& a) {
    GeometryMatrix m;
    std::string nodata;
    if (!load_geometry_matrix(a.geom_in_path, a.geom_rows, a.geom_has_rows,
                              a.geom_cols, a.geom_has_cols, m, nodata)) {
        return geometry_fail(a, nodata);
    }
    size_t d = 0;
    size_t k = 0;
    bool horizontal = false;
    if (a.geom_has_k) {
        const size_t want = a.geom_k;
        if (m.cols == 2 * want) {
            horizontal = true;
            k = want;
            d = m.rows;
        } else if (m.cols == want && (m.rows % 2) == 0) {
            horizontal = false;
            k = want;
            d = m.rows / 2;
        } else {
            return geometry_fail(
                a, "NODATA:subspace-layout:expected-d-x-2k-or-2d-x-k (rows=" +
                       std::to_string(m.rows) + ",cols=" + std::to_string(m.cols) +
                       ",k=" + std::to_string(want) + ")");
        }
    } else if ((m.cols % 2) == 0 && m.cols >= 2) {
        horizontal = true;
        k = m.cols / 2;
        d = m.rows;
    } else if ((m.rows % 2) == 0 && m.rows >= 2) {
        horizontal = false;
        k = m.cols;
        d = m.rows / 2;
    } else {
        return geometry_fail(a, "NODATA:subspace-layout-unrecognized");
    }
    if (k == 0 || d == 0 || k > d) {
        return geometry_fail(a, "NODATA:rank-deficient:subspace-dim-exceeds-ambient");
    }
    std::vector<double> q1(d * k, 0.0);
    std::vector<double> q2(d * k, 0.0);
    if (horizontal) {
        for (size_t r = 0; r < d; ++r) {
            for (size_t c = 0; c < k; ++c) {
                q1[r * k + c] = m.data[r * m.cols + c];
                q2[r * k + c] = m.data[r * m.cols + k + c];
            }
        }
    } else {
        for (size_t r = 0; r < d; ++r) {
            for (size_t c = 0; c < k; ++c) {
                q1[r * k + c] = m.data[r * m.cols + c];
                q2[r * k + c] = m.data[(d + r) * m.cols + c];
            }
        }
    }
    const cyber::geometry::PrincipalAngles pa =
        cyber::geometry::principal_angles(q1.data(), d, k, q2.data(), k, false);
    if (!pa.valid) return geometry_fail(a, pa.nodata);
    const double residual =
        pa.k > 0 ? (pa.chordal_distance * pa.chordal_distance / static_cast<double>(pa.k))
                 : 0.0;
    const double explained = pa.k > 0 ? std::max(0.0, std::min(1.0, 1.0 - residual)) : 0.0;
    std::ostringstream os;
    if (a.json) {
        os << "{\"verb\":\"geometry\",\"sub\":\"subspace\",\"ok\":true"
           << ",\"in\":" << qstr(a.geom_in_path)
           << ",\"layout\":" << qstr(horizontal ? "horizontal" : "vertical")
           << ",\"ambient_dim\":" << pa.dim
           << ",\"k1\":" << pa.k1 << ",\"k2\":" << pa.k2 << ",\"k\":" << pa.k
           << ",\"cosines\":" << geometry_double_array(pa.cosines)
           << ",\"angles\":" << geometry_double_array(pa.angles)
           << ",\"grassmann_distance\":" << fmt_double(pa.grassmann_distance, 9)
           << ",\"max_principal_angle\":" << fmt_double(pa.max_principal_angle, 9)
           << ",\"chordal_distance\":" << fmt_double(pa.chordal_distance, 9)
           << ",\"explained_energy\":" << fmt_double(explained, 9)
           << ",\"projection_residual\":" << fmt_double(residual, 9) << "}\n";
    } else {
        os << "geometry subspace: layout=" << (horizontal ? "horizontal" : "vertical")
           << " ambient_dim=" << pa.dim << " k=" << pa.k
           << " grassmann_distance=" << fmt_double(pa.grassmann_distance, 6)
           << " max_principal_angle=" << fmt_double(pa.max_principal_angle, 6)
           << " chordal_distance=" << fmt_double(pa.chordal_distance, 6)
           << " explained_energy=" << fmt_double(explained, 6)
           << " projection_residual=" << fmt_double(residual, 6) << "\n";
        for (size_t i = 0; i < pa.k; ++i) {
            os << "  angle[" << i << "]=" << fmt_double(pa.angles[i], 6)
               << " cos=" << fmt_double(pa.cosines[i], 6) << "\n";
        }
    }
    return emit_geometry_payload(a, os.str(), 0);
}

int handle_geometry_bivector(const CommonArgs& a) {
    GeometryMatrix m;
    std::string nodata;
    if (!load_geometry_matrix(a.geom_in_path, a.geom_rows, a.geom_has_rows,
                              a.geom_cols, a.geom_has_cols, m, nodata)) {
        return geometry_fail(a, nodata);
    }
    if (!a.geom_op_path.empty()) {
        GeometryMatrix op;
        if (!load_geometry_matrix(a.geom_op_path, 0, false, 0, false, op, nodata)) {
            return geometry_fail(a, nodata);
        }
        if (op.rows != op.cols) {
            return geometry_fail(a, "NODATA:operator-not-square");
        }
        if (op.cols != m.cols) {
            return geometry_fail(a, "NODATA:operator-dimension-mismatch:data-cols=" +
                                       std::to_string(m.cols) + ",op-dim=" +
                                       std::to_string(op.cols));
        }
        const uint32_t k = a.geom_has_k
                               ? a.geom_k
                               : static_cast<uint32_t>(std::min<size_t>(
                                     cyber::geometry::kForensicLensK, m.cols));
        const cyber::geometry::TopKBivector tb = cyber::geometry::bivector_for_top_k(
            m.data.data(), m.rows, m.cols, op.data.data(), op.rows, k, true);
        if (!tb.valid) return geometry_fail(a, tb.nodata);
        std::ostringstream os;
        if (a.json) {
            os << "{\"verb\":\"geometry\",\"sub\":\"bivector\",\"ok\":true"
               << ",\"mode\":\"forensic_top_k\""
               << ",\"in\":" << qstr(a.geom_in_path)
               << ",\"op\":" << qstr(a.geom_op_path)
               << ",\"k\":" << tb.k << ",\"ambient_dim\":" << tb.ambient_dim
               << ",\"planes\":" << tb.pairwise_plane_energy.size()
               << ",\"plane_energies\":"
               << geometry_double_array(tb.pairwise_plane_energy)
               << ",\"explained_energy\":" << fmt_double(tb.explained_energy, 9)
               << ",\"projection_residual\":" << fmt_double(tb.projection_residual, 9)
               << ",\"operator_residual\":" << fmt_double(tb.operator_residual, 9)
               << ",\"skew_frobenius\":"
               << fmt_double(tb.coupling.skew_frobenius, 9)
               << ",\"symmetric_frobenius\":"
               << fmt_double(tb.coupling.symmetric_frobenius, 9)
               << ",\"total_frobenius\":"
               << fmt_double(tb.coupling.total_frobenius, 9)
               << ",\"skew_fraction\":" << fmt_double(tb.coupling.skew_fraction, 9)
               << ",\"k_is_forensic_lens\":"
               << ((tb.k == cyber::geometry::kForensicLensK) ? "true" : "false")
               << "}\n";
        } else {
            os << "geometry bivector: mode=forensic_top_k k=" << tb.k
               << " ambient_dim=" << tb.ambient_dim
               << " planes=" << tb.pairwise_plane_energy.size()
               << " explained_energy=" << fmt_double(tb.explained_energy, 6)
               << " projection_residual=" << fmt_double(tb.projection_residual, 6)
               << " operator_residual=" << fmt_double(tb.operator_residual, 6)
               << " skew_frobenius=" << fmt_double(tb.coupling.skew_frobenius, 6)
               << " symmetric_frobenius="
               << fmt_double(tb.coupling.symmetric_frobenius, 6)
               << " skew_fraction=" << fmt_double(tb.coupling.skew_fraction, 6) << "\n";
            if (tb.k == cyber::geometry::kForensicLensK) {
                os << "  note: k=12 is a mathematical forensic lens (exterior algebra C(12,2)=66), not physical spacetime\n";
            }
            size_t idx = 0;
            for (size_t i = 0; i < tb.k; ++i) {
                for (size_t j = i + 1; j < tb.k; ++j) {
                    os << "  plane[" << idx << "] (" << i << "," << j
                       << ") energy="
                       << fmt_double(tb.pairwise_plane_energy[idx], 9) << "\n";
                    ++idx;
                }
            }
        }
        return emit_geometry_payload(a, os.str(), 0);
    }

    if (m.rows != m.cols) {
        return geometry_fail(a,
                             "NODATA:operator-not-square:provide-square-operator-or---in-X---op-A");
    }
    if (a.geom_has_k && static_cast<size_t>(a.geom_k) != m.rows) {
        return geometry_fail(a, "NODATA:k-must-equal-operator-dim:" +
                                   std::to_string(a.geom_k) + "!=" +
                                   std::to_string(m.rows));
    }
    const size_t k = m.rows;
    const cyber::geometry::BivectorCoupling bc =
        cyber::geometry::bivector_coupling(m.data.data(), k);
    if (!bc.valid) return geometry_fail(a, bc.nodata);
    std::ostringstream os;
    if (a.json) {
        os << "{\"verb\":\"geometry\",\"sub\":\"bivector\",\"ok\":true"
           << ",\"mode\":\"operator\""
           << ",\"in\":" << qstr(a.geom_in_path)
           << ",\"k\":" << bc.k << ",\"planes\":" << bc.pairwise_plane_energy.size()
           << ",\"plane_energies\":"
           << geometry_double_array(bc.pairwise_plane_energy)
           << ",\"explained_energy\":1.000000000"
           << ",\"projection_residual\":0.000000000"
           << ",\"operator_residual\":0.000000000"
           << ",\"skew_frobenius\":" << fmt_double(bc.skew_frobenius, 9)
           << ",\"symmetric_frobenius\":" << fmt_double(bc.symmetric_frobenius, 9)
           << ",\"total_frobenius\":" << fmt_double(bc.total_frobenius, 9)
           << ",\"skew_fraction\":" << fmt_double(bc.skew_fraction, 9)
           << ",\"k_is_forensic_lens\":"
           << ((bc.k == cyber::geometry::kForensicLensK) ? "true" : "false")
           << "}\n";
    } else {
        os << "geometry bivector: mode=operator k=" << bc.k
           << " planes=" << bc.pairwise_plane_energy.size()
           << " explained_energy=1.000000 projection_residual=0.000000"
           << " skew_frobenius=" << fmt_double(bc.skew_frobenius, 6)
           << " symmetric_frobenius=" << fmt_double(bc.symmetric_frobenius, 6)
           << " total_frobenius=" << fmt_double(bc.total_frobenius, 6)
           << " skew_fraction=" << fmt_double(bc.skew_fraction, 6) << "\n";
        if (bc.k == cyber::geometry::kForensicLensK) {
            os << "  note: k=12 is a mathematical forensic lens (exterior algebra C(12,2)=66), not physical spacetime\n";
        }
        size_t idx = 0;
        for (size_t i = 0; i < bc.k; ++i) {
            for (size_t j = i + 1; j < bc.k; ++j) {
                os << "  plane[" << idx << "] (" << i << "," << j
                   << ") energy="
                   << fmt_double(bc.pairwise_plane_energy[idx], 9) << "\n";
                ++idx;
            }
        }
    }
    return emit_geometry_payload(a, os.str(), 0);
}

int handle_geometry_holonomy(const CommonArgs& a) {
    GeometryMatrix m;
    std::string nodata;
    if (!load_geometry_matrix(a.geom_in_path, a.geom_rows, a.geom_has_rows,
                              a.geom_cols, a.geom_has_cols, m, nodata)) {
        return geometry_fail(a, nodata);
    }
    const size_t d = m.rows;
    const size_t k = a.geom_has_k ? static_cast<size_t>(a.geom_k) : m.cols;
    if (k == 0 || (m.cols % k) != 0) {
        return geometry_fail(a, "NODATA:holonomy-layout:cols-must-be-L*k (cols=" +
                                   std::to_string(m.cols) + ",k=" +
                                   std::to_string(k) + ")");
    }
    const size_t layers = m.cols / k;
    if (layers == 0) return geometry_fail(a, "NODATA:empty-input");
    if (k > d) return geometry_fail(a, "NODATA:rank-deficient:holonomy-k-gt-d");
    std::vector<double> bases(layers * d * k, 0.0);
    for (size_t l = 0; l < layers; ++l) {
        for (size_t r = 0; r < d; ++r) {
            for (size_t c = 0; c < k; ++c) {
                bases[(l * d + r) * k + c] = m.data[r * m.cols + l * k + c];
            }
        }
    }
    const bool closed_loop = !a.geom_open;
    const cyber::geometry::LayerTransportResult lt =
        cyber::geometry::layer_transport_holonomy(bases.data(), layers, d, k,
                                                  closed_loop);
    if (!lt.valid) return geometry_fail(a, lt.nodata);
    std::ostringstream os;
    if (a.json) {
        os << "{\"verb\":\"geometry\",\"sub\":\"holonomy\",\"ok\":true"
           << ",\"in\":" << qstr(a.geom_in_path)
           << ",\"layers\":" << lt.layers << ",\"ambient_dim\":" << lt.dim
           << ",\"k\":" << lt.k
           << ",\"closed_loop\":" << (lt.closed_loop ? "true" : "false")
           << ",\"holonomy_angle\":" << fmt_double(lt.holonomy_angle, 9)
           << ",\"holonomy_frobenius\":" << fmt_double(lt.holonomy_frobenius, 9)
           << ",\"subspace_drift\":" << fmt_double(lt.subspace_drift, 9)
           << ",\"mean_subspace_drift\":" << fmt_double(lt.mean_subspace_drift, 9)
           << ",\"procrustes_residual\":" << fmt_double(lt.procrustes_residual, 9)
           << ",\"step_angles\":" << geometry_double_array(lt.step_angles) << "}\n";
    } else {
        os << "geometry holonomy: layers=" << lt.layers
           << " ambient_dim=" << lt.dim << " k=" << lt.k
           << " closed_loop=" << (lt.closed_loop ? "true" : "false")
           << " holonomy_angle=" << fmt_double(lt.holonomy_angle, 6)
           << " holonomy_frobenius=" << fmt_double(lt.holonomy_frobenius, 6)
           << " subspace_drift=" << fmt_double(lt.subspace_drift, 6)
           << " mean_subspace_drift=" << fmt_double(lt.mean_subspace_drift, 6)
           << " procrustes_residual=" << fmt_double(lt.procrustes_residual, 6) << "\n";
        for (size_t i = 0; i < lt.step_angles.size(); ++i) {
            os << "  step_angle[" << i << "]="
               << fmt_double(lt.step_angles[i], 6) << "\n";
        }
    }
    return emit_geometry_payload(a, os.str(), 0);
}

int handle_geometry_cone(const CommonArgs& a) {
    GeometryMatrix m;
    std::string nodata;
    if (!load_geometry_matrix(a.geom_in_path, a.geom_rows, a.geom_has_rows,
                              a.geom_cols, a.geom_has_cols, m, nodata)) {
        return geometry_fail(a, nodata);
    }
    if (m.rows != m.cols) {
        return geometry_fail(a, "NODATA:adjacency-must-be-square");
    }
    const size_t n = m.rows;
    const size_t seed = a.geom_has_seed ? static_cast<size_t>(a.geom_seed) : 0;
    if (seed >= n) {
        return geometry_fail(a, "NODATA:seed-out-of-range:" + std::to_string(seed) +
                                   ">=" + std::to_string(n));
    }
    std::vector<uint8_t> reachable;
    if (!cyber::geometry::causal_cone(m.data.data(), n, seed, reachable)) {
        return geometry_fail(a, "NODATA:causal-cone-failed");
    }
    size_t count = 0;
    for (const uint8_t v : reachable) {
        if (v != 0) ++count;
    }
    std::vector<double> mask;
    mask.reserve(reachable.size());
    for (const uint8_t v : reachable) mask.push_back(v != 0 ? 1.0 : 0.0);
    std::ostringstream os;
    if (a.json) {
        os << "{\"verb\":\"geometry\",\"sub\":\"cone\",\"ok\":true"
           << ",\"in\":" << qstr(a.geom_in_path)
           << ",\"nodes\":" << n << ",\"seed\":" << seed
           << ",\"reachable_count\":" << count
           << ",\"reachable\":" << geometry_double_array(mask) << "}\n";
    } else {
        os << "geometry cone: nodes=" << n << " seed=" << seed
           << " reachable_count=" << count << "\n  reachable=[";
        bool first = true;
        for (size_t i = 0; i < reachable.size(); ++i) {
            if (reachable[i] == 0) continue;
            if (!first) os << ",";
            os << i;
            first = false;
        }
        os << "]\n";
    }
    return emit_geometry_payload(a, os.str(), 0);
}

int handle_geometry_dof(const CommonArgs& a) {
    GeometryMatrix x;
    GeometryMatrix w;
    std::string nodata;
    if (!load_geometry_matrix(a.geom_in_path, a.geom_rows, a.geom_has_rows,
                              a.geom_cols, a.geom_has_cols, x, nodata)) {
        return geometry_fail(a, nodata);
    }
    if (!a.geom_op_path.empty()) {
        if (!load_geometry_matrix(a.geom_op_path, 0, false, 0, false, w, nodata)) {
            return geometry_fail(a, nodata);
        }
        if (w.cols != x.cols) {
            return geometry_fail(a, "NODATA:readout-dimension-mismatch:x-cols=" +
                                       std::to_string(x.cols) + ",w-cols=" +
                                       std::to_string(w.cols));
        }
    } else {
        const size_t total_rows = x.rows;
        size_t n = 0;
        if (a.geom_has_split) {
            n = static_cast<size_t>(a.geom_split);
        } else if ((total_rows % 2) == 0) {
            n = total_rows / 2;
        }
        if (n == 0 || n >= total_rows) {
            return geometry_fail(a, "NODATA:missing-split:provide---op-W-or---split-N");
        }
        const size_t d = x.cols;
        GeometryMatrix stacked = x;
        x = GeometryMatrix{};
        x.rows = n;
        x.cols = d;
        x.data.assign(stacked.data.begin(),
                      stacked.data.begin() + static_cast<std::ptrdiff_t>(n * d));
        w.rows = total_rows - n;
        w.cols = d;
        w.data.assign(stacked.data.begin() + static_cast<std::ptrdiff_t>(n * d),
                      stacked.data.end());
    }
    const cyber::geometry::DofBudget db = cyber::geometry::compute_dof_budget(
        x.data.data(), x.rows, x.cols, w.data.data(), w.rows);
    if (!db.valid) return geometry_fail(a, db.nodata);
    std::ostringstream os;
    if (a.json) {
        os << "{\"verb\":\"geometry\",\"sub\":\"dof\",\"ok\":true"
           << ",\"in\":" << qstr(a.geom_in_path)
           << ",\"samples\":" << db.samples
           << ",\"ambient_dim\":" << db.ambient_dim
           << ",\"readout_dim\":" << db.readout_dim
           << ",\"active_dim\":" << db.active_dim
           << ",\"total_variance\":" << fmt_double(db.total_variance, 9)
           << ",\"active_variance\":" << fmt_double(db.active_variance, 9)
           << ",\"gauge_variance\":" << fmt_double(db.gauge_variance, 9)
           << ",\"active_fraction\":" << fmt_double(db.active_fraction, 9)
           << ",\"gauge_fraction\":" << fmt_double(db.gauge_fraction, 9)
           << ",\"explained_energy\":" << fmt_double(db.active_fraction, 9)
           << ",\"projection_residual\":" << fmt_double(db.gauge_fraction, 9)
           << ",\"effective_rank\":" << fmt_double(db.effective_rank, 9)
           << ",\"covariance_eigenvalues\":"
           << geometry_double_array(db.covariance_eigenvalues) << "}\n";
    } else {
        os << "geometry dof: samples=" << db.samples
           << " ambient_dim=" << db.ambient_dim
           << " readout_dim=" << db.readout_dim
           << " active_dim=" << db.active_dim
           << " active_fraction=" << fmt_double(db.active_fraction, 6)
           << " gauge_fraction=" << fmt_double(db.gauge_fraction, 6)
           << " explained_energy=" << fmt_double(db.active_fraction, 6)
           << " projection_residual=" << fmt_double(db.gauge_fraction, 6)
           << " effective_rank=" << fmt_double(db.effective_rank, 6)
           << " total_variance=" << fmt_double(db.total_variance, 6) << "\n";
    }
    return emit_geometry_payload(a, os.str(), 0);
}

void print_geometry_usage() {
    std::cout
        << "cyber geometry <summary|subspace|bivector|holonomy|cone|dof> [options]\n"
        << "  Matrix files: row-major numbers separated by whitespace/comma; '#' comments.\n"
        << "  summary   --in X(n x d) [--k K]             spectral/effective DOF summary\n"
        << "  subspace  --in [Q1|Q2](d x 2k) or [Q1;Q2](2d x k) [--k K]\n"
        << "            principal angles + Grassmann distance between two subspaces\n"
        << "  bivector  --in A(k x k)                     skew/plane coupling of operator\n"
        << "            --in X(n x d) --op A(d x d) [--k K]  forensic top-k plane lens\n"
        << "  holonomy  --in layers(d x (L*k)) [--k K] [--open]\n"
        << "            Procrustes layer transport + holonomy angle/drift\n"
        << "  cone      --in adj(n x n) [--seed S]        transitive reachable causal cone\n"
        << "  dof       --in X(n x d) --op W(d_out x d)   active vs gauge DOF budget\n"
        << "            or --in [X;W]((n+d_out) x d) [--split N]\n"
        << "  Common: [--rows N] [--cols N] shape assertions; [--out path] also write\n"
        << "          the result; [--json] machine output. Missing/invalid/NaN inputs\n"
        << "          fail closed with typed NODATA and exit 1.\n"
        << "  Note: k=12 is a mathematical forensic lens (C(12,2)=66 planes), not\n"
        << "        physical spacetime; arbitrary k is supported.\n";
}

int handle_geometry(const CommonArgs& a) {
    const std::string sub = a.sub.empty() ? "help" : a.sub;
    if (sub == "help") {
        print_geometry_usage();
        return 0;
    }
    if (sub == "summary") return handle_geometry_summary(a);
    if (sub == "subspace") return handle_geometry_subspace(a);
    if (sub == "bivector") return handle_geometry_bivector(a);
    if (sub == "holonomy") return handle_geometry_holonomy(a);
    if (sub == "cone") return handle_geometry_cone(a);
    if (sub == "dof") return handle_geometry_dof(a);
    return print_arg_error("geometry", "unknown subcommand: " + sub, a.json);
}

int cmd_frontier_surface(int argc, char** argv, bool* handled) {
    if (handled) *handled = false;
    if (argc < 2 || !argv || !argv[1]) return 0;

    const std::string_view verb(argv[1]);
    auto mark = [&]() {
        if (handled) *handled = true;
    };

    if (verb == "bridge") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("bridge", a.err, a.json);
        return handle_bridge(a);
    }
    if (verb == "workflow") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("workflow", a.err, a.json);
        return handle_workflow(a);
    }
    if (verb == "loop") {
        mark();
        std::string action;
        const auto a = parse_args(argc, argv, true, &action);
        if (!a.err.empty()) return print_arg_error("loop", a.err, a.json);
        if (a.sub == "dag") return handle_loop_dag(a, action);
        return handle_loop(a);
    }
    if (verb == "energy") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("energy", a.err, a.json);
        return handle_energy(a);
    }
    if (verb == "repair") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("repair", a.err, a.json);
        return handle_repair(a);
    }
    if (verb == "forage") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("forage", a.err, a.json);
        return handle_forage(a);
    }
    if (verb == "belief") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("belief", a.err, a.json);
        return handle_belief(a);
    }
    if (verb == "sheaf") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("sheaf", a.err, a.json);
        return handle_sheaf(a);
    }
    if (verb == "governor") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("governor", a.err, a.json);
        return handle_governor(a);
    }
    if (verb == "mathlab") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("mathlab", a.err, a.json);
        return handle_mathlab(a);
    }
    if (verb == "route") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("route", a.err, a.json);
        return handle_route(a);
    }
    if (verb == "provider") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("provider", a.err, a.json);
        return handle_provider(a);
    }
    if (verb == "validate") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("validate", a.err, a.json);
        return handle_validate(a);
    }
    if (verb == "experiment") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("experiment", a.err, a.json);
        return handle_experiment(a);
    }
    if (verb == "tune") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("tune", a.err, a.json);
        return handle_tune(a);
    }
    if (verb == "reason") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("reason", a.err, a.json);
        return handle_reason(a);
    }
    if (verb == "geometry") {
        mark();
        const auto a = parse_args(argc, argv, true);
        if (!a.err.empty()) return print_arg_error("geometry", a.err, a.json);
        return handle_geometry(a);
    }

    return 0;
}

} // namespace cyber::cli
