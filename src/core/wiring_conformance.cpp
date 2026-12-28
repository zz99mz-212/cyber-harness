#include "cyber/wiring_conformance.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::wiring {

namespace {

namespace fs = std::filesystem;

/* --------------------------------------------------------------- helpers --- */

std::string trim(std::string_view in) {
    size_t begin = 0;
    size_t end   = in.size();
    while (begin < end &&
           (in[begin] == ' ' || in[begin] == '\t' || in[begin] == '\r' || in[begin] == '\n')) {
        ++begin;
    }
    while (end > begin &&
           (in[end - 1] == ' ' || in[end - 1] == '\t' || in[end - 1] == '\r' ||
            in[end - 1] == '\n')) {
        --end;
    }
    return std::string(in.substr(begin, end - begin));
}

std::string normalize_source_line(std::string_view in) {
    return trim(in);
}

bool read_file_text(const fs::path& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    if (!in.good() && !in.eof()) return false;
    out = ss.str();
    return true;
}

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= text.size()) {
        const size_t nl = text.find('\n', pos);
        std::string line = (nl == std::string_view::npos)
                               ? std::string(text.substr(pos))
                               : std::string(text.substr(pos, nl - pos));
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return lines;
}

std::string strip_toml_comment(std::string_view line) {
    bool in_string = false;
    bool escaped   = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            }
            continue;
        }
        if (c == '"') {
            in_string = true;
        } else if (c == '#') {
            return std::string(line.substr(0, i));
        }
    }
    return std::string(line);
}

bool parse_toml_string(std::string_view raw, std::string& out, std::string& err) {
    const std::string s = trim(raw);
    if (s.size() < 2 || s.front() != '"' || s.back() != '"') {
        err = "expected quoted string";
        return false;
    }
    std::string value;
    for (size_t i = 1; i + 1 < s.size(); ++i) {
        const char c = s[i];
        if (c == '\\') {
            if (i + 2 >= s.size()) {
                err = "unterminated escape";
                return false;
            }
            const char next = s[++i];
            switch (next) {
                case '"':  value.push_back('"');  break;
                case '\\': value.push_back('\\'); break;
                case 'n':  value.push_back('\n'); break;
                case 'r':  value.push_back('\r'); break;
                case 't':  value.push_back('\t'); break;
                default:
                    err = "unsupported escape";
                    return false;
            }
        } else if (c == '"') {
            err = "unescaped quote in string";
            return false;
        } else {
            value.push_back(c);
        }
    }
    out = std::move(value);
    return true;
}

bool parse_toml_string_array(std::string_view raw, std::vector<std::string>& out,
                             std::string& err) {
    const std::string s = trim(raw);
    if (s.size() < 2 || s.front() != '[' || s.back() != ']') {
        err = "expected string array";
        return false;
    }
    const std::string inner = trim(std::string_view(s).substr(1, s.size() - 2));
    out.clear();
    if (inner.empty()) return true;

    size_t pos = 0;
    while (pos < inner.size()) {
        while (pos < inner.size() && (inner[pos] == ' ' || inner[pos] == '\t' ||
                                      inner[pos] == '\n' || inner[pos] == '\r')) {
            ++pos;
        }
        if (pos >= inner.size()) break;
        if (inner[pos] != '"') {
            err = "array element is not a quoted string";
            return false;
        }
        size_t end = pos + 1;
        bool escaped = false;
        while (end < inner.size()) {
            const char c = inner[end];
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                break;
            }
            ++end;
        }
        if (end >= inner.size()) {
            err = "unterminated array string";
            return false;
        }
        std::string value;
        if (!parse_toml_string(inner.substr(pos, end - pos + 1), value, err)) return false;
        out.push_back(std::move(value));
        pos = end + 1;
        while (pos < inner.size() && (inner[pos] == ' ' || inner[pos] == '\t' ||
                                      inner[pos] == '\n' || inner[pos] == '\r')) {
            ++pos;
        }
        if (pos < inner.size()) {
            if (inner[pos] != ',') {
                err = "expected ',' in array";
                return false;
            }
            ++pos;
        }
    }
    return true;
}

void append_json_string(std::string& out, std::string_view in) {
    out.push_back('"');
    for (const char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(static_cast<unsigned char>(c) >> 4) & 0xF]);
                    out.push_back(kHex[static_cast<unsigned char>(c) & 0xF]);
                } else {
                    out.push_back(c);
                }
                break;
        }
    }
    out.push_back('"');
}

void append_json_string_array(std::string& out, std::vector<std::string> values) {
    std::sort(values.begin(), values.end());
    out.push_back('[');
    for (size_t i = 0; i < values.size(); ++i) {
        if (i > 0) out.push_back(',');
        append_json_string(out, values[i]);
    }
    out.push_back(']');
}

bool is_hex_64(std::string_view text) {
    if (text.size() != 64) return false;
    for (const char c : text) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

bool is_sha256_hash(std::string_view text) {
    return starts_with(text, "sha256:") && is_hex_64(text.substr(7));
}

bool is_typed_nodata(std::string_view text) {
    return starts_with(text, "NODATA:") && text.size() > 7;
}

bool is_valid_status(std::string_view status) {
    return status == "S0" || status == "S1" || status == "S2+S3" || status == "NOD";
}

bool is_valid_nodata_reason(std::string_view reason) {
    static constexpr const char* kReasons[] = {
        "not-implemented",   "test-only",          "unwired",
        "no-telemetry",      "no-scenario",        "hardware-unavailable",
        "rapl-unprivileged", "not-calibrated",     "blocked-by-fortress",
        "external-not-verified",
    };
    for (const char* candidate : kReasons) {
        if (reason == candidate) return true;
    }
    return false;
}

bool is_valid_capability_id(std::string_view id) {
    if (id.empty() || id.front() == '.' || id.back() == '.') return false;
    bool prev_dot = false;
    for (const char c : id) {
        if (c == '.') {
            if (prev_dot) return false;
            prev_dot = true;
            continue;
        }
        prev_dot = false;
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        if (!ok) return false;
    }
    return id.find('.') != std::string_view::npos;
}

bool is_shipped_entry_point(std::string_view name) {
    for (const auto& entry : shipped_entry_points()) {
        if (entry == name) return true;
    }
    return false;
}

std::string join_sorted(std::vector<std::string> values, std::string_view sep) {
    std::sort(values.begin(), values.end());
    std::string out;
    for (size_t i = 0; i < values.size(); ++i) {
        if (i > 0) out += sep;
        out += values[i];
    }
    return out;
}

/* ------------------------------------------------------- call-path anchors --- */

struct AnchorBinding {
    std::string              file;
    std::vector<std::string> symbols;
};

struct CapabilityBinding {
    std::string                  capability_id;
    std::vector<AnchorBinding>   anchors;
    std::vector<std::string>     binary_tokens;
};

/* Each binding names real production source anchors and symbol tokens that
 * must coexist. The call_path_hash is the SHA-256 over the normalized matched
 * source lines, so changing or deleting a production call site turns the
 * declared hash into RED:call-path-hash-mismatch / RED:call-path-unwired. */
const std::vector<CapabilityBinding>& call_path_bindings() {
    static const std::vector<CapabilityBinding> kBindings = {
        {"surface.self_check",
         {
             {"src/core/capability.cpp", {"SelfCheckReport run_self_check"}},
             {"src/surfaces/cyber_cli.cpp", {"run_self_check"}},
             {"src/surfaces/cyberd.cpp", {"run_self_check"}},
             {"src/surfaces/cyber_mcp.cpp", {"run_self_check"}},
         },
         {"run_self_check"}},
        {"surface.mcp_server",
         {
             {"src/core/capability.cpp", {"mcp_tool_status"}},
             {"src/surfaces/cyber_mcp.cpp", {"tools/list", "harness_status"}},
         },
         {"tools/list", "harness_status"}},
        {"ctl.autonomous_pipeline.run_cycle",
         {
             {"src/surfaces/cyberd.cpp",
              {"AutonomousPipeline", "record_pipeline_call_path", "record_pipeline_canary"}},
             {"src/core/capability.cpp", {"record_pipeline_canary"}},
         },
         {"AutonomousPipeline"}},
        {"storage.wal",
         {
             {"src/surfaces/cyberd.cpp", {"AsyncWalWriter"}},
             {"src/storage/wal_engine.cpp", {"AsyncWalWriter"}},
         },
         {"AsyncWalWriter"}},
        {"control.governor",
         {
             {"src/surfaces/cyberd.cpp", {"CyberneticGovernor"}},
             {"src/control/governor.cpp", {"CyberneticGovernor"}},
         },
         {"CyberneticGovernor"}},
        {"hardware.detect",
         {
             {"src/core/capability.cpp", {"detect_hardware"}},
             {"src/core/hardware.cpp", {"detect_hardware"}},
         },
         {}},
        {"resources.governor",
         {
             {"src/core/capability.cpp", {"admit_work"}},
             {"src/core/resources.cpp", {"admit_work"}},
         },
         {}},
        {"metrology.tost",
         {
             {"src/core/capability.cpp", {"evaluate_tost_dial"}},
             {"src/metrology/tost_pmu.cpp", {"evaluate_tost_dial"}},
         },
         {}},
        {"kg.rdf_projection",
         {
             {"src/core/capability.cpp", {"to_ntriples"}},
             {"src/kg/rdf_projection.cpp", {"to_ntriples"}},
         },
         {}},
        {"cognitive.substrate12d",
         {
             {"src/core/capability.cpp", {"record_substrate12d_dispatch"}},
             {"src/surfaces/cyber_cli.cpp", {"record_substrate12d_dispatch"}},
         },
         {}},
        {"kg.transfer_ledger",
         {
             {"src/core/capability.cpp", {"record_transfer_check_canary"}},
             {"src/surfaces/cyber_cli.cpp", {"record_transfer_check_canary"}},
         },
         {}},
        {"upgrade.self",
         {
             {"src/core/capability.cpp", {"record_upgrade_canary"}},
             {"src/surfaces/cyber_cli.cpp", {"record_upgrade_canary"}},
         },
         {}},
        {"cognitive.generative_discovery",
         {
             {"src/core/capability.cpp", {"record_generative_discovery_canary"}},
             {"src/surfaces/cyber_cli.cpp", {"record_generative_discovery_canary"}},
         },
         {}},
        /* Behaviour-probe call paths: run_self_check dispatches the probe in
         * src/core/capability.cpp and the probe constructs/operates the real
         * subsystem, so the pair (probe call site, implementation symbol) is a
         * shipped source path. No entry here is a test binary. */
        {"memory.context_epoch",
         {
             {"src/core/capability.cpp", {"ContextEpochStore"}},
             {"src/control/context_epoch.cpp", {"ContextEpochStore"}},
         },
         {}},
        {"cognitive.hnsw_index",
         {
             {"src/core/capability.cpp", {"HnswIndex"}},
             {"src/cognitive/hnsw.cpp", {"HnswIndex"}},
         },
         {}},
        {"metrology.bottleneck_diagnosis",
         {
             {"src/core/capability.cpp", {"cyber::diag::diagnose"}},
             {"src/control/bottleneck.cpp", {"diagnose"}},
         },
         {}},
        {"control.hypothesis_tournament",
         {
             {"src/core/capability.cpp", {"cyber::tour::Tournament"}},
             {"src/control/tournament.cpp", {"Tournament"}},
         },
         {}},
        {"control.taste_profile",
         {
             {"src/core/capability.cpp", {"cyber::taste::score_text"}},
             {"src/control/taste.cpp", {"score_text"}},
         },
         {}},
        {"kg.patch_engine",
         {
             {"src/core/capability.cpp", {"replace_exact"}},
             {"src/control/patch_engine.cpp", {"replace_exact"}},
         },
         {}},
        {"kg.agent_history_ingest",
         {
             {"src/core/capability.cpp", {"cyber::history::run_ingest"}},
             {"src/adapter/agent_history.cpp", {"IngestReport run_ingest("}},
         },
         {}},
        {"storage.pcsr",
         {
             {"src/core/capability.cpp", {"PcsrGraph"}},
             {"src/storage/pcsr_graph.cpp", {"PcsrGraph"}},
         },
         {}},
        {"control.fsm",
         {
             {"src/core/capability.cpp", {"CpnFsm"}},
             {"src/control/cpn_fsm.cpp", {"CpnFsm"}},
         },
         {}},
        {"control.leases",
         {
             {"src/core/capability.cpp", {"ASTScopeLeaseManager"}},
             {"src/control/leases_commit.cpp", {"ASTScopeLeaseManager"}},
         },
         {}},
        {"statistics.primitives",
         {
             {"src/core/capability.cpp", {"wilson_interval"}},
             {"include/cyber/statistics.hpp", {"wilson_interval"}},
         },
         {}},
        {"control.conversation",
         {
             {"src/core/capability.cpp", {"ConversationStore"}},
             {"src/control/conversation.cpp", {"ConversationStore"}},
         },
         {}},
        {"self.model",
         {
             {"src/core/capability.cpp", {"assemble(options)"}},
             {"src/control/self_model.cpp", {"SelfModel assemble("}},
         },
         {}},
        {"sandbox.landlock",
         {
             {"src/core/capability.cpp", {"query_landlock_abi_version"}},
             {"src/sandbox/landlock_sandbox.cpp", {"query_landlock_abi_version"}},
         },
         {}},
        {"fortress.engines",
         {
             {"src/core/capability.cpp", {"FortressEngine"}},
             {"src/fortress/fortress_engines.cpp", {"FortressEngine"}},
         },
         {}},
        {"cognitive.gnn",
         {
             {"src/core/capability.cpp", {"MetaGNN"}},
             {"src/cognitive/gnn_avx2.cpp", {"MetaGNN"}},
         },
         {}},
        {"workspace.secret_scan",
         {
             {"src/core/capability.cpp", {"workspace_secret_scan_probe"}},
             {"src/adapter/workspace_index.cpp", {"workspace_secret_scan_probe"}},
         },
         {}},
        {"workspace.index_dispatch",
         {
             {"src/core/capability.cpp", {"workspace_dispatch_probe"}},
             {"src/adapter/workspace_index.cpp", {"workspace_dispatch_probe"}},
         },
         {}},
        /* Frontier canary call paths (Plan 24 PH-C): the shipped self-check
         * surface (`cyber --self-check`, also cyberd/cyber-mcp) calls
         * run_frontier_canaries(), which runs each canary_* function against
         * the real subsystem. The binding proves entry point -> canary runner
         * -> subsystem call; it is S1 reachability only and never promotes
         * the entry to S2+S3 (the registry status stays NOD until a runtime
         * artifact receipt exists). */
        {"belief.state",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_belief_state", "cyber::control::belief::BeliefState::verify_entries"}},
         },
         {}},
        {"repair.clause_mask",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_repair_clause_mask", "cyber::clause_repair::ClauseRepairOutcome"}},
         },
         {}},
        {"verify.energy_vector",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_verify_energy_vector", "cyber::energy::evaluate_candidate"}},
         },
         {}},
        {"control.bridge_elicitation",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_bridge_elicitation", "cyber::control::BridgeKg"}},
         },
         {}},
        {"experiment.receipt_validator",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_experiment_receipt_validator", "cyber::experiment::ExperimentVerdict"}},
         },
         {}},
        {"control.homeostatic_governor",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_homeostatic_governor", "cyber::control::ConservativePresetBandit"}},
         },
         {}},
        {"kg.workspace_sheaf",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_workspace_sheaf", "cyber::kg::FileInterfaceFacts"}},
         },
         {}},
        {"cognitive.sheaf_efe_forager",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_sheaf_efe_forager", "cyber::sheaf_efe::select_sheaf"}},
         },
         {}},
        {"frontier.planner_nb_tropical",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_frontier_planner_nb_tropical", "cyber::frontier::frontier_planner_canary"}},
         },
         {}},
        {"frontier.tempering_sampler",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_frontier_tempering_sampler", "cyber::frontier::temper_run"}},
         },
         {}},
        {"bridge.procrustes_avx2",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_bridge_procrustes_avx2", "cyber::bridge::fit_procrustes_bridge"}},
         },
         {}},
        {"bridge.gw_ot_align",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_bridge_gw_ot_align", "cyber::bridge::fit_unbalanced_gw_bridge"}},
         },
         {}},
        {"bridge.writeback_firewall",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_bridge_writeback_firewall", "cyber::bridge::InvariantSpec"}},
         },
         {}},
        {"bridge.tier_a_libllama",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_bridge_tier_a_libllama", "cyber::control::DlLlamaApi"}},
         },
         {}},
        {"bridge.metrology_judge",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_bridge_metrology_judge", "cyber::metrology::certify_bridge"}},
         },
         {}},
        {"cognitive.knowledge_mobilizer",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_cognitive_knowledge_mobilizer", "cyber::mobilize::pack_evidence"}},
         },
         {}},
        {"cognitive.dual_mode_chat",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_cognitive_dual_mode_chat", "cyber::control::TurnStateMachine"}},
         },
         {}},
        {"frontier.dm_vne",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_frontier_dm_vne", "cyber::frontier::von_neumann_entropy"}},
         },
         {}},
        {"frontier.sb_qubo",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_frontier_sb_qubo", "cyber::frontier::SbVariant"}},
         },
         {}},
        {"frontier.lorentz_index",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_frontier_lorentz_index", "cyber::frontier::LorentzIndex"}},
         },
         {}},
        {"reason.causal_engine",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_reason_causal_engine", "cyber::reason::ReasonStatus"}},
         },
         {}},
        {"physics.syntergic_ghrr",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_physics_syntergic_ghrr", "cyber::synfield::field_step_avx2"}},
         },
         {}},
        {"control.recursive_engine",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_control_recursive_engine", "cyber::recursive::run_recursive_latent_settle"}},
         },
         {}},
        {"frontier.superposition",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_frontier_superposition", "fr::collapse_superposition(h, 2, coupling, cfg, &coh)"}},
         },
         {}},
        {"frontier.mi_coupling",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_frontier_mi_coupling", "fr::mutual_information_discrete(a.data(), b.data(), kN, 2, 2, &mi, &nmi)"}},
         },
         {}},
        {"control.adaptive_intelligence_tuner",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_control_adaptive_intelligence_tuner", "cyber::tune_step"}},
         },
         {}},
        {"control.quiet_hours_dev_mode",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_control_quiet_hours_dev_mode", "cyber::router::quiet_hours_dev_mode_active"}},
         },
         {}},
        {"frontier.tensor_train_mps",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_frontier_tensor_train_mps", "cyber::frontier::mps_kv_seam_canary"}},
         },
         {}},
        {"geometry.dimensionality",
         {
             {"src/surfaces/cyber_cli.cpp", {"run_frontier_canaries"}},
             {"src/core/capability.cpp",
              {"run_frontier_canaries", "canary_geometry_dimensionality", "const SpectralSummary s = compute_spectral_summary"}},
         },
         {}},
    };
    return kBindings;
}

const CapabilityBinding* binding_for(std::string_view id) {
    for (const auto& binding : call_path_bindings()) {
        if (binding.capability_id == id) return &binding;
    }
    return nullptr;
}

/* -------------------------------------------------------- registry parsing --- */

} // namespace

const std::vector<std::string>& shipped_entry_points() {
    static const std::vector<std::string> kEntryPoints = {"cyber", "cyberd", "cyber-mcp"};
    return kEntryPoints;
}

std::vector<RegistryEntry> parse_registry_toml(std::string_view text,
                                               std::vector<std::string>* errors) {
    std::vector<std::string> local_errors;
    std::vector<std::string>* errs = errors != nullptr ? errors : &local_errors;
    errs->clear();

    std::vector<RegistryEntry> entries;
    RegistryEntry* current = nullptr;
    std::vector<std::string> current_keys;
    const auto lines = split_lines(text);
    for (size_t i = 0; i < lines.size(); ++i) {
        const size_t line_no = i + 1;
        const std::string cleaned = strip_toml_comment(lines[i]);
        const std::string line = trim(cleaned);
        if (line.empty()) continue;
        if (line == "[[capability]]") {
            entries.push_back(RegistryEntry{});
            current = &entries.back();
            current_keys.clear();
            continue;
        }
        if (starts_with(line, "[")) {
            errs->push_back("line " + std::to_string(line_no) + ": unsupported table " + line);
            continue;
        }
        if (current == nullptr) {
            errs->push_back("line " + std::to_string(line_no) +
                            ": key outside [[capability]] section");
            continue;
        }
        size_t eq = std::string::npos;
        bool in_string = false;
        bool escaped = false;
        for (size_t j = 0; j < line.size(); ++j) {
            const char c = line[j];
            if (in_string) {
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == '"') in_string = false;
                continue;
            }
            if (c == '"') {
                in_string = true;
            } else if (c == '=') {
                eq = j;
                break;
            }
        }
        if (eq == std::string::npos) {
            errs->push_back("line " + std::to_string(line_no) + ": expected key = value");
            continue;
        }
        const std::string key = trim(std::string_view(line).substr(0, eq));
        const std::string raw_value = trim(std::string_view(line).substr(eq + 1));
        if (key.empty() || raw_value.empty()) {
            errs->push_back("line " + std::to_string(line_no) + ": empty key or value");
            continue;
        }
        const bool is_array = starts_with(raw_value, "[");
        if (is_array) {
            if (key != "entry_points" && key != "test_ids") {
                errs->push_back("line " + std::to_string(line_no) + ": " + key +
                                " must be a string");
                continue;
            }
            std::vector<std::string> parsed;
            std::string err;
            if (!parse_toml_string_array(raw_value, parsed, err)) {
                errs->push_back("line " + std::to_string(line_no) + ": " + key + ": " + err);
                continue;
            }
            if (std::find(current_keys.begin(), current_keys.end(), key) !=
                current_keys.end()) {
                errs->push_back("line " + std::to_string(line_no) + ": duplicate key " + key);
                continue;
            }
            current_keys.push_back(key);
            if (key == "entry_points") current->entry_points = std::move(parsed);
            else current->test_ids = std::move(parsed);
            continue;
        }
        std::string value;
        std::string err;
        if (!parse_toml_string(raw_value, value, err)) {
            errs->push_back("line " + std::to_string(line_no) + ": " + key + ": " + err);
            continue;
        }
        if (key == "entry_points" || key == "test_ids") {
            errs->push_back("line " + std::to_string(line_no) + ": " + key +
                            " must be a string array");
            continue;
        }
        if (std::find(current_keys.begin(), current_keys.end(), key) != current_keys.end()) {
            errs->push_back("line " + std::to_string(line_no) + ": duplicate key " + key);
            continue;
        }
        current_keys.push_back(key);
        static const std::set<std::string> kKnownKeys = {
            "capability_id", "call_path_hash", "production_binary", "runtime_probe",
            "telemetry_metric", "receipt_id", "status", "nodata_reason"};
        if (kKnownKeys.find(key) == kKnownKeys.end()) {
            errs->push_back("line " + std::to_string(line_no) + ": unknown key " + key);
            continue;
        }
        if (key == "capability_id") current->capability_id = value;
        else if (key == "call_path_hash") current->call_path_hash = value;
        else if (key == "production_binary") current->production_binary = value;
        else if (key == "runtime_probe") current->runtime_probe = value;
        else if (key == "telemetry_metric") current->telemetry_metric = value;
        else if (key == "receipt_id") current->receipt_id = value;
        else if (key == "status") current->status = value;
        else if (key == "nodata_reason") current->nodata_reason = value;
    }
    if (entries.empty()) errs->push_back("registry contains no [[capability]] entries");
    return entries;
}

std::string canonical_registry_json(const std::vector<RegistryEntry>& entries) {
    std::vector<const RegistryEntry*> ordered;
    ordered.reserve(entries.size());
    for (const auto& entry : entries) ordered.push_back(&entry);
    std::sort(ordered.begin(), ordered.end(),
              [](const RegistryEntry* a, const RegistryEntry* b) {
                  return a->capability_id < b->capability_id;
              });

    std::string out = "{\"capabilities\":[";
    for (size_t i = 0; i < ordered.size(); ++i) {
        const RegistryEntry& e = *ordered[i];
        if (i > 0) out.push_back(',');
        out += "{\"call_path_hash\":";
        append_json_string(out, e.call_path_hash);
        out += ",\"capability_id\":";
        append_json_string(out, e.capability_id);
        out += ",\"entry_points\":";
        append_json_string_array(out, e.entry_points);
        out += ",\"nodata_reason\":";
        append_json_string(out, e.nodata_reason);
        out += ",\"production_binary\":";
        append_json_string(out, e.production_binary);
        out += ",\"receipt_id\":";
        append_json_string(out, e.receipt_id);
        out += ",\"runtime_probe\":";
        append_json_string(out, e.runtime_probe);
        out += ",\"status\":";
        append_json_string(out, e.status);
        out += ",\"telemetry_metric\":";
        append_json_string(out, e.telemetry_metric);
        out += ",\"test_ids\":";
        append_json_string_array(out, e.test_ids);
        out.push_back('}');
    }
    out += "],\"schema\":\"cyber.wiring_registry.v1\"}";
    return out;
}

std::string registry_sha256(const std::vector<RegistryEntry>& entries) {
    return cyber::core::sha256_hex(canonical_registry_json(entries));
}

std::vector<std::string> discover_capability_inventory(const std::string& repo_root,
                                                       std::vector<std::string>* nodata) {
    if (nodata != nullptr) nodata->clear();
    const fs::path source = fs::path(repo_root) / "src/core/capability.cpp";
    std::string text;
    if (!read_file_text(source, text)) {
        if (nodata != nullptr) nodata->push_back("NODATA:capability-source-missing:" +
                                                 source.string());
        return {};
    }
    const size_t start = text.find("CapabilityRegistry build_default_registry()");
    if (start == std::string::npos) {
        if (nodata != nullptr) {
            nodata->push_back("NODATA:capability-registry-function-missing");
        }
        return {};
    }
    const std::string body = text.substr(start);
    std::set<std::string> ids;
    const auto lines = split_lines(body);
    for (const std::string& raw : lines) {
        /* Drop line comments so an example in prose never becomes inventory. */
        std::string line;
        bool in_string = false;
        bool escaped = false;
        for (size_t i = 0; i < raw.size(); ++i) {
            const char c = raw[i];
            if (in_string) {
                line.push_back(c);
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == '"') in_string = false;
                continue;
            }
            if (c == '"') {
                in_string = true;
                line.push_back(c);
            } else if (c == '/' && i + 1 < raw.size() && raw[i + 1] == '/') {
                break;
            } else {
                line.push_back(c);
            }
        }
        static constexpr const char* kPatterns[] = {"add(\"", "add_frontier_canary(\""};
        for (const char* pattern : kPatterns) {
            size_t pos = 0;
            while ((pos = line.find(pattern, pos)) != std::string::npos) {
                /* Require a token boundary before "add". */
                if (pos > 0) {
                    const char prev = line[pos - 1];
                    const bool ident = (prev >= 'a' && prev <= 'z') ||
                                       (prev >= 'A' && prev <= 'Z') ||
                                       (prev >= '0' && prev <= '9') || prev == '_';
                    if (ident) {
                        pos += std::string_view(pattern).size();
                        continue;
                    }
                }
                const size_t quote = pos + std::string_view(pattern).size() - 1;
                const size_t end = line.find('"', quote + 1);
                if (end != std::string::npos) {
                    const std::string id = line.substr(quote + 1, end - quote - 1);
                    if (!id.empty()) ids.insert(id);
                }
                pos += std::string_view(pattern).size();
            }
        }
    }
    return std::vector<std::string>(ids.begin(), ids.end());
}

CallPathEvidence compute_call_path(const RegistryEntry& entry,
                                   const OracleOptions& options) {
    CallPathEvidence result;
    const CapabilityBinding* binding = binding_for(entry.capability_id);
    if (binding == nullptr) {
        result.verdict = "NODATA:no-call-path-binding";
        return result;
    }

    std::string canonical;
    canonical += "cyber.wiring.call_path.v1\n";
    canonical += "capability_id=" + entry.capability_id + "\n";
    canonical += "production_binary=" + entry.production_binary + "\n";
    canonical += "entry_points=" + join_sorted(entry.entry_points, ",") + "\n";

    for (const AnchorBinding& anchor : binding->anchors) {
        const fs::path path = fs::path(options.repo_root) / anchor.file;
        std::string text;
        if (!read_file_text(path, text)) {
            result.verdict = "NODATA:source-anchor-missing:" + anchor.file;
            result.hash.clear();
            return result;
        }
        const auto lines = split_lines(text);
        canonical += "anchor=" + anchor.file + "\n";
        for (const std::string& symbol : anchor.symbols) {
            size_t matched = 0;
            for (const std::string& line : lines) {
                if (line.find(symbol) == std::string::npos) continue;
                ++matched;
                canonical += "symbol=" + symbol + "\n";
                canonical += "line=" + normalize_source_line(line) + "\n";
            }
            if (matched == 0) {
                result.verdict = "RED:call-path-unwired:" + entry.capability_id + ":" + symbol;
                result.hash.clear();
                return result;
            }
            result.anchors.push_back(anchor.file + ":" + symbol);
        }
    }
    result.hash = "sha256:" + cyber::core::sha256_hex(canonical);
    result.verdict = "OK";
    return result;
}

RegistryReport verify_registry(const OracleOptions& options) {
    RegistryReport report;
    report.shipped_entry_points = shipped_entry_points();
    const fs::path registry_path =
        options.registry_path.empty()
            ? fs::path(options.repo_root) / "capabilities/registry.toml"
            : (fs::path(options.registry_path).is_absolute()
                   ? fs::path(options.registry_path)
                   : fs::path(options.repo_root) / options.registry_path);
    report.registry_path = registry_path.string();

    std::string text;
    if (!read_file_text(registry_path, text)) {
        report.findings.push_back("NODATA:registry-missing:" + report.registry_path);
        report.verdict = report.findings.front();
        report.ok = false;
        report.json = report_to_json(report);
        return report;
    }

    std::vector<std::string> parse_errors;
    std::vector<RegistryEntry> entries = parse_registry_toml(text, &parse_errors);
    if (!parse_errors.empty()) {
        for (const std::string& error : parse_errors) {
            report.findings.push_back("RED:registry-malformed:" + error);
        }
        report.verdict = report.findings.front();
        report.ok = false;
        report.json = report_to_json(report);
        return report;
    }
    report.entries = entries.size();
    report.registry_sha256 = registry_sha256(entries);

    /* Inventory: explicit override or read-only parse of capability.cpp. */
    std::vector<std::string> nodata_inventory;
    if (!options.inventory.empty()) {
        report.inventory_capabilities = options.inventory;
        std::sort(report.inventory_capabilities.begin(), report.inventory_capabilities.end());
        report.inventory_capabilities.erase(
            std::unique(report.inventory_capabilities.begin(),
                        report.inventory_capabilities.end()),
            report.inventory_capabilities.end());
    } else {
        report.inventory_capabilities =
            discover_capability_inventory(options.repo_root, &nodata_inventory);
    }
    if (!nodata_inventory.empty()) {
        for (const auto& reason : nodata_inventory) {
            report.findings.push_back(reason);
        }
    }
    if (report.inventory_capabilities.empty() && nodata_inventory.empty()) {
        report.findings.push_back("NODATA:inventory-empty");
    }

    std::set<std::string> inventory_set(report.inventory_capabilities.begin(),
                                        report.inventory_capabilities.end());
    std::set<std::string> registered_set;
    std::set<std::string> covered_entry_points;

    /* Sort registry entries by id for deterministic verdict output. */
    std::sort(entries.begin(), entries.end(),
              [](const RegistryEntry& a, const RegistryEntry& b) {
                  return a.capability_id < b.capability_id;
              });

    for (const RegistryEntry& entry : entries) {
        CapabilityVerdict verdict;
        verdict.capability_id = entry.capability_id;
        verdict.declared_hash = entry.call_path_hash;
        verdict.declared_status = entry.status;
        verdict.declared_nodata_reason = entry.nodata_reason;

        std::vector<std::string> entry_findings;
        auto fail = [&](std::string reason) {
            entry_findings.push_back(std::move(reason));
        };

        if (!is_valid_capability_id(entry.capability_id)) {
            fail("RED:invalid-capability-id:" + entry.capability_id);
        }
        if (entry.capability_id.empty() ||
            inventory_set.find(entry.capability_id) == inventory_set.end()) {
            fail("RED:registry-unknown:" + entry.capability_id);
        }
        if (!registered_set.insert(entry.capability_id).second) {
            fail("RED:duplicate-capability:" + entry.capability_id);
        }
        if (entry.entry_points.empty()) {
            fail("RED:missing-entry-points:" + entry.capability_id);
        }
        for (const std::string& ep : entry.entry_points) {
            if (!is_shipped_entry_point(ep)) {
                fail("RED:non-shipped-entry-point:" + entry.capability_id + ":" + ep);
            } else {
                covered_entry_points.insert(ep);
            }
        }
        if (entry.production_binary.empty()) {
            fail("RED:missing-production-binary:" + entry.capability_id);
        } else if (std::find(entry.entry_points.begin(), entry.entry_points.end(),
                             entry.production_binary) == entry.entry_points.end()) {
            fail("RED:production-binary-not-in-entry-points:" + entry.capability_id);
        }
        if (entry.runtime_probe.empty()) {
            fail("RED:missing-runtime-probe:" + entry.capability_id);
        }
        if (entry.telemetry_metric.empty()) {
            fail("RED:missing-telemetry-metric:" + entry.capability_id);
        }
        if (entry.receipt_id.empty()) {
            fail("RED:missing-receipt-id:" + entry.capability_id);
        }
        if (entry.test_ids.empty()) {
            fail("RED:missing-test-ids:" + entry.capability_id);
        }
        if (!is_valid_status(entry.status)) {
            fail("RED:invalid-status:" + entry.capability_id + ":" + entry.status);
        } else if (entry.status == "NOD") {
            if (!is_valid_nodata_reason(entry.nodata_reason)) {
                fail("RED:invalid-nodata-reason:" + entry.capability_id + ":" +
                     entry.nodata_reason);
            }
        } else if (!entry.nodata_reason.empty()) {
            fail("RED:nodata-reason-with-non-nod-status:" + entry.capability_id);
        }

        /* Call-path evidence + hash agreement. */
        const bool declared_sha = is_sha256_hash(entry.call_path_hash);
        const bool declared_nodata = is_typed_nodata(entry.call_path_hash);
        if (entry.call_path_hash.empty()) {
            fail("RED:missing-call-path-hash:" + entry.capability_id);
        } else if (!declared_sha && !declared_nodata) {
            fail("RED:call-path-hash-malformed:" + entry.capability_id);
        }
        if (entry.status != "NOD" && !declared_sha) {
            fail("RED:non-nod-status-without-call-path-hash:" + entry.capability_id);
        }

        const CapabilityBinding* binding = binding_for(entry.capability_id);
        if (binding != nullptr) {
            const CallPathEvidence evidence = compute_call_path(entry, options);
            if (evidence.verdict != "OK") {
                /* Source evidence is missing or unwired: fail closed with the
                 * typed reason. */
                fail(evidence.verdict);
            } else {
                verdict.computed_hash = evidence.hash;
                if (!declared_sha) {
                    fail("RED:call-path-hash-unbound:" + entry.capability_id);
                } else if (entry.call_path_hash != evidence.hash) {
                    fail("RED:call-path-hash-mismatch:" + entry.capability_id);
                } else {
                    verdict.hash_verified = true;
                }
                /* Optional binary evidence: production binary must carry the
                 * expected symbol tokens (raw mangled symbol names contain
                 * the class/function tokens). */
                if (!options.binary_dir.empty() && !binding->binary_tokens.empty()) {
                    const fs::path binary_path =
                        fs::path(options.binary_dir) / entry.production_binary;
                    std::string bytes;
                    if (!read_file_text(binary_path, bytes)) {
                        fail("NODATA:binary-absent:" + entry.production_binary);
                    } else {
                        for (const std::string& token : binding->binary_tokens) {
                            if (bytes.find(token) == std::string::npos) {
                                fail("RED:binary-symbol-missing:" +
                                     entry.production_binary + ":" + token);
                                break;
                            }
                        }
                    }
                }
            }
        } else if (declared_sha) {
            /* A hand-written hash for a capability the oracle cannot resolve is
             * unverifiable; fail closed instead of blessing it. */
            fail("RED:call-path-anchor-unknown:" + entry.capability_id);
        }

        /* REQ-A24-02: a test-only or unverified path is never admissible/proven.
         * S2+S3 is the admissible claim, so it requires a machine-verified call
         * path and a persisted receipt. An unbound canary stays NOD. */
        if (entry.status == "S2+S3") {
            if (!verdict.hash_verified) {
                fail("RED:req-a24-02-s2s3-without-verified-call-path:" +
                     entry.capability_id);
            }
            if (entry.receipt_id.empty() || is_typed_nodata(entry.receipt_id)) {
                fail("RED:req-a24-02-s2s3-without-receipt:" + entry.capability_id);
            }
        }

        /* Per-entry verdict: findings win, then verified hash, then honest
         * unbound NODATA. */
        if (!entry_findings.empty()) {
            verdict.verdict = entry_findings.front();
            for (const auto& finding : entry_findings) {
                report.findings.push_back(finding);
            }
        } else if (verdict.hash_verified) {
            verdict.verdict = "OK";
            ++report.verified_call_paths;
        } else if (declared_nodata) {
            verdict.verdict = "NODATA:not-bound";
            report.nodata.push_back(entry.capability_id + ":" + entry.call_path_hash);
            ++report.unbound_call_paths;
        } else {
            verdict.verdict = "OK";
        }
        report.capabilities.push_back(std::move(verdict));
    }

    /* Registry completeness: every discovered capability id must be present. */
    for (const std::string& id : report.inventory_capabilities) {
        if (registered_set.find(id) == registered_set.end()) {
            report.findings.push_back("RED:registry-incomplete:" + id);
        }
    }
    /* Every shipped entry point must be covered by at least one entry. */
    for (const std::string& ep : report.shipped_entry_points) {
        if (covered_entry_points.find(ep) == covered_entry_points.end()) {
            report.findings.push_back("RED:entry-point-unregistered:" + ep);
        }
    }

    if (report.findings.empty() && report.verified_call_paths == 0) {
        report.findings.push_back("NODATA:no-call-path-hashes-verified");
    }
    report.ok = report.findings.empty();
    if (report.ok) {
        report.verdict = "OK";
    } else {
        report.verdict = report.findings.front();
    }
    report.json = report_to_json(report);
    return report;
}

std::string report_to_json(const RegistryReport& report) {
    std::string out;
    out += "{\"capabilities\":[";
    for (size_t i = 0; i < report.capabilities.size(); ++i) {
        const CapabilityVerdict& c = report.capabilities[i];
        if (i > 0) out.push_back(',');
        out += "{\"capability_id\":";
        append_json_string(out, c.capability_id);
        out += ",\"computed_hash\":";
        append_json_string(out, c.computed_hash);
        out += ",\"declared_hash\":";
        append_json_string(out, c.declared_hash);
        out += ",\"declared_nodata_reason\":";
        append_json_string(out, c.declared_nodata_reason);
        out += ",\"declared_status\":";
        append_json_string(out, c.declared_status);
        out += ",\"hash_verified\":";
        out += c.hash_verified ? "true" : "false";
        out += ",\"verdict\":";
        append_json_string(out, c.verdict);
        out.push_back('}');
    }
    out += "],\"entries\":";
    out += std::to_string(report.entries);
    out += ",\"findings\":[";
    for (size_t i = 0; i < report.findings.size(); ++i) {
        if (i > 0) out.push_back(',');
        append_json_string(out, report.findings[i]);
    }
    out += "],\"inventory\":[";
    for (size_t i = 0; i < report.inventory_capabilities.size(); ++i) {
        if (i > 0) out.push_back(',');
        append_json_string(out, report.inventory_capabilities[i]);
    }
    out += "],\"nodata\":[";
    for (size_t i = 0; i < report.nodata.size(); ++i) {
        if (i > 0) out.push_back(',');
        append_json_string(out, report.nodata[i]);
    }
    out += "],\"ok\":";
    out += report.ok ? "true" : "false";
    out += ",\"registry_path\":";
    append_json_string(out, report.registry_path);
    out += ",\"registry_sha256\":";
    append_json_string(out, report.registry_sha256);
    out += ",\"schema\":\"cyber.wiring_conformance.v1\",\"shipped_entry_points\":[";
    for (size_t i = 0; i < report.shipped_entry_points.size(); ++i) {
        if (i > 0) out.push_back(',');
        append_json_string(out, report.shipped_entry_points[i]);
    }
    out += "],\"unbound_call_paths\":";
    out += std::to_string(report.unbound_call_paths);
    out += ",\"verdict\":";
    append_json_string(out, report.verdict);
    out += ",\"verified_call_paths\":";
    out += std::to_string(report.verified_call_paths);
    out.push_back('}');
    return out;
}

std::string render_registry_report_text(const RegistryReport& report) {
    std::ostringstream out;
    out << "wiring_conformance verdict=" << report.verdict
        << " ok=" << (report.ok ? "true" : "false")
        << " entries=" << report.entries
        << " verified_call_paths=" << report.verified_call_paths
        << " unbound_call_paths=" << report.unbound_call_paths;
    if (!report.registry_sha256.empty()) {
        out << " registry_sha256=" << report.registry_sha256;
    }
    out << "\n";
    for (const std::string& finding : report.findings) {
        out << finding << "\n";
    }
    return out.str();
}

/* ======================================================================
 * Plan 24 §7 / REQ-A24-10 / CW_A24_NON_CPP_CS_CONTROL_PLANE:
 * language-boundary and runtime-module allowlist check.
 * ==================================================================== */

namespace {

std::string lb_lower(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (const char c : in) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string lb_basename(std::string_view path) {
    const size_t pos = path.find_last_of("/\\");
    if (pos == std::string_view::npos) return std::string(path);
    return std::string(path.substr(pos + 1));
}

std::string lb_extension(std::string_view path) {
    const std::string base = lb_basename(path);
    const size_t dot = base.find_last_of('.');
    if (dot == std::string::npos || dot == 0) return {};
    return lb_lower(base.substr(dot + 1));
}

bool lb_ext_in(const std::string& ext, std::initializer_list<const char*> values) {
    for (const char* v : values) {
        if (ext == v) return true;
    }
    return false;
}

bool lb_is_foreign_language(std::string_view language) {
    return !(language == "c" || language == "c++" || language == "c#" ||
             language == "data" || language == "system-lib");
}

struct LbRuntimePattern {
    const char* language;
    std::vector<const char*> needles;
};

const std::vector<LbRuntimePattern>& lb_disallowed_runtime_patterns() {
    static const std::vector<LbRuntimePattern> kPatterns = {
        {"python", {"libpython", "python"}},
        {"javascript", {"libnode", "libv8"}},
        {"java", {"libjvm", "libjava", "libjli", "jvm.so"}},
        {"ruby", {"libruby", "ruby"}},
        {"perl", {"libperl", "perl"}},
        {"php", {"libphp", "php"}},
        {"lua", {"liblua", "lua"}},
        {"go", {"libgo.so", "libgolang"}},
        {"tcl", {"libtcl", "tcl"}},
        {"dart", {"libdart", "dart"}},
        {"elixir", {"libelixir", "elixir"}},
        {"mono", {"libmono", "mono.so"}},
    };
    return kPatterns;
}

std::string lb_detect_disallowed_runtime(std::string_view module) {
    const std::string base = lb_lower(lb_basename(module));
    for (const auto& pattern : lb_disallowed_runtime_patterns()) {
        for (const char* needle : pattern.needles) {
            if (base.find(needle) != std::string::npos) return pattern.language;
        }
    }
    return {};
}

bool lb_is_allowed_csharp_runtime(std::string_view module) {
    const std::string base = lb_lower(lb_basename(module));
    static constexpr const char* kPrefixes[] = {
        "libcoreclr.so", "libhostfxr.so", "libhostpolicy.so",
        "libclrjit.so",  "libmscordaccore.so", "libmscordbi.so",
    };
    for (const char* prefix : kPrefixes) {
        if (starts_with(base, prefix)) return true;
    }
    return false;
}

bool lb_pattern_matches(std::string_view pattern, std::string_view module) {
    if (pattern.empty()) return false;
    if (pattern.back() == '*') {
        return starts_with(module, pattern.substr(0, pattern.size() - 1));
    }
    return pattern == module;
}

bool lb_allowlist_contains(std::string_view module,
                           const std::vector<std::string>& allowlist) {
    const std::string base = lb_basename(module);
    for (const std::string& pattern : allowlist) {
        if (lb_pattern_matches(pattern, base)) return true;
    }
    return false;
}

bool lb_is_secret_like(std::string_view value) {
    const std::string lower = lb_lower(value);
    static constexpr const char* kTokens[] = {
        "secret", "token", "password", "passwd", "apikey", "api_key",
        "bearer", "private_key", "credential",
    };
    for (const char* token : kTokens) {
        if (lower.find(token) != std::string::npos) return true;
    }
    static constexpr const char* kPrefixes[] = {
        "sk-", "ghp_", "gho_", "akia", "xoxb-", "xoxp-", "-----begin",
    };
    for (const char* prefix : kPrefixes) {
        if (starts_with(lower, prefix)) return true;
    }
    return false;
}

/* Returns empty string when valid, else a typed reason (never echoes the
 * offending value, so a bad allowlist entry cannot leak a secret). */
std::string lb_validate_allowlist_entry(std::string_view entry) {
    if (entry.empty()) return "empty";
    if (entry.size() > 256) return "too-long";
    if (entry.find("..") != std::string_view::npos) return "path-traversal";
    if (lb_is_secret_like(entry)) return "secret-like";
    for (const char c : entry) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                        c == '-' || c == '+' || c == '*';
        if (!ok) {
            if (c == '/' || c == '\\') return "path-separator";
            if (c == '=' || c == ':' || c == ';') return "credential-separator";
            return "invalid-character";
        }
    }
    return {};
}

bool lb_read_at(const fs::path& path, uint64_t file_size, uint64_t offset,
                size_t size, std::vector<uint8_t>& out, std::string& error) {
    static constexpr uint64_t kMaxReadBytes = 64ull * 1024ull * 1024ull;
    static constexpr uint64_t kMaxOffset = 1024ull * 1024ull * 1024ull;
    if (size > kMaxReadBytes) {
        error = "bounded-read-exceeded";
        return false;
    }
    if (offset > kMaxOffset || offset > file_size ||
        static_cast<uint64_t>(size) > file_size - offset) {
        error = "offset-out-of-bounds";
        return false;
    }
    out.assign(size, 0);
    if (size == 0) return true;
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error = "open-failed";
        return false;
    }
    in.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!in) {
        error = "seek-failed";
        return false;
    }
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(size));
    if (in.gcount() != static_cast<std::streamsize>(size)) {
        error = "short-read";
        return false;
    }
    return true;
}

uint16_t lb_rd16(const uint8_t* p, bool big_endian) {
    if (!big_endian) return static_cast<uint16_t>(p[0] | (uint16_t(p[1]) << 8));
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1]);
}

uint32_t lb_rd32(const uint8_t* p, bool big_endian) {
    if (!big_endian) {
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    }
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint64_t lb_rd64(const uint8_t* p, bool big_endian) {
    uint64_t value = 0;
    if (!big_endian) {
        for (int i = 7; i >= 0; --i) value = (value << 8) | p[i];
    } else {
        for (int i = 0; i < 8; ++i) value = (value << 8) | p[i];
    }
    return value;
}

struct LbElfSection {
    uint32_t name = 0;
    uint32_t type = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint32_t link = 0;
    uint64_t entsize = 0;
};

std::string lb_read_shebang_language(const fs::path& path, bool& is_shebang) {
    is_shebang = false;
    std::error_code ec;
    const uint64_t file_size = fs::file_size(path, ec);
    if (ec) return {};
    if (file_size == 0) return {};
    std::vector<uint8_t> header;
    std::string error;
    const size_t want = static_cast<size_t>(std::min<uint64_t>(file_size, 128));
    if (!lb_read_at(path, file_size, 0, want, header, error)) return {};
    if (header.size() < 2 || header[0] != '#' || header[1] != '!') return {};
    is_shebang = true;
    std::string line;
    for (size_t i = 2; i < header.size(); ++i) {
        const char c = static_cast<char>(header[i]);
        if (c == '\n' || c == '\r' || c == '\0') break;
        line.push_back(c);
    }
    const std::string lower = lb_lower(line);
    static const std::pair<const char*, const char*> kInterpreters[] = {
        {"python", "python"}, {"node", "javascript"}, {"deno", "javascript"},
        {"bun", "javascript"}, {"ruby", "ruby"}, {"perl", "perl"},
        {"php", "php"}, {"lua", "lua"}, {"pwsh", "powershell"},
        {"powershell", "powershell"}, {"java", "java"}, {"julia", "julia"},
        {"Rscript", "r"},
    };
    for (const auto& [token, language] : kInterpreters) {
        if (lower.find(lb_lower(token)) != std::string::npos) return language;
    }
    if (lower.find("sh") != std::string::npos) return "shell";
    return "script";
}

} // namespace

const std::vector<std::string>& language_boundary_binaries() {
    static const std::vector<std::string> kBinaries = {"cyber", "cyberd", "cyber-mcp"};
    return kBinaries;
}

const std::vector<std::string>& builtin_library_allowlist() {
    static const std::vector<std::string> kAllowlist = {
        "ld-linux-aarch64.so.*",
        "ld-linux-x86-64.so.*",
        "libatomic.so.*",
        "libc.so.*",
        "libcrypt.so.*",
        "libcrypto.so.*",
        "libcyber_harness.so",
        "libllama.so.*",
        "libdl.so.*",
        "libgcc_s.so.*",
        "libgomp.so.*",
        "libm.so.*",
        "libpthread.so.*",
        "libresolv.so.*",
        "librt.so.*",
        "libsqlite3.so.*",
        "libssl.so.*",
        "libstdc++.so.*",
        "libutil.so.*",
        "libz.so.*",
        "libz3.so.*",
        "linux-vdso.so.*",
    };
    return kAllowlist;
}

std::string classify_boundary_language(std::string_view relative_path) {
    const std::string ext = lb_extension(relative_path);
    if (lb_ext_in(ext, {"c"})) return "c";
    if (lb_ext_in(ext, {"cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx",
                        "h++", "inl", "ipp", "tpp", "inc"})) {
        return "c++";
    }
    if (lb_ext_in(ext, {"cs", "csproj", "sln", "axaml", "xaml", "props",
                        "targets", "resx", "cshtml"})) {
        return "c#";
    }
    if (lb_ext_in(ext, {"py", "pyc", "pyw", "pyo", "pyi"})) return "python";
    if (lb_ext_in(ext, {"js", "mjs", "cjs", "jsx"})) return "javascript";
    if (lb_ext_in(ext, {"ts", "tsx"})) return "typescript";
    if (lb_ext_in(ext, {"rb", "erb"})) return "ruby";
    if (lb_ext_in(ext, {"go"})) return "go";
    if (lb_ext_in(ext, {"rs"})) return "rust";
    if (lb_ext_in(ext, {"java", "class", "jar"})) return "java";
    if (lb_ext_in(ext, {"kt", "kts"})) return "kotlin";
    if (lb_ext_in(ext, {"swift"})) return "swift";
    if (lb_ext_in(ext, {"php"})) return "php";
    if (lb_ext_in(ext, {"pl", "pm"})) return "perl";
    if (lb_ext_in(ext, {"lua"})) return "lua";
    if (lb_ext_in(ext, {"sh", "bash", "zsh", "ksh"})) return "shell";
    if (lb_ext_in(ext, {"ps1", "psm1"})) return "powershell";
    if (lb_ext_in(ext, {"bat", "cmd"})) return "batch";
    if (lb_ext_in(ext, {"dart"})) return "dart";
    if (lb_ext_in(ext, {"ex", "exs"})) return "elixir";
    if (lb_ext_in(ext, {"scala", "sc"})) return "scala";
    if (lb_ext_in(ext, {"groovy"})) return "groovy";
    if (lb_ext_in(ext, {"jl"})) return "julia";
    if (lb_ext_in(ext, {"r"})) return "r";
    if (lb_ext_in(ext, {"m", "mm"})) return "objective-c";
    if (lb_ext_in(ext, {"wasm"})) return "wasm";
    return "data";
}

bool is_allowed_boundary_library(std::string_view module,
                                 const std::vector<std::string>& allowlist) {
    const std::string name = lb_basename(module);
    if (name.empty()) return false;
    if (!lb_detect_disallowed_runtime(name).empty()) return false;
    if (lb_is_allowed_csharp_runtime(name)) return true;
    const std::vector<std::string>& effective =
        allowlist.empty() ? builtin_library_allowlist() : allowlist;
    return lb_allowlist_contains(name, effective);
}

std::vector<std::string> extract_elf_dt_needed(const std::string& binary_path,
                                               std::string* error) {
    std::vector<std::string> needed;
    std::string local_error;
    std::string* err = error != nullptr ? error : &local_error;
    err->clear();

    const fs::path path(binary_path);
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) {
        *err = "not-a-regular-file";
        return needed;
    }
    const uint64_t file_size = fs::file_size(path, ec);
    if (ec || file_size < 52) {
        *err = "file-too-small";
        return needed;
    }

    /* Bounded read #1: the ELF identification/header (max 64 bytes). */
    std::vector<uint8_t> ident;
    const size_t ident_size = static_cast<size_t>(
        std::min<uint64_t>(file_size, 64));
    if (!lb_read_at(path, file_size, 0, ident_size, ident, *err)) return needed;
    if (ident.size() < 16 || ident[0] != 0x7f || ident[1] != 'E' ||
        ident[2] != 'L' || ident[3] != 'F') {
        *err = "not-elf";
        return needed;
    }
    const uint8_t elf_class = ident[4];
    const uint8_t elf_data = ident[5];
    if ((elf_class != 1 && elf_class != 2) || (elf_data != 1 && elf_data != 2)) {
        *err = "unsupported-elf-ident";
        return needed;
    }
    const bool is64 = elf_class == 2;
    const bool be = elf_data == 2;
    const size_t min_header = is64 ? 64 : 52;
    if (ident.size() < min_header) {
        *err = "truncated-elf-header";
        return needed;
    }

    uint64_t shoff = 0;
    uint16_t shentsize = 0;
    uint16_t shnum = 0;
    if (is64) {
        shoff = lb_rd64(ident.data() + 40, be);
        shentsize = lb_rd16(ident.data() + 58, be);
        shnum = lb_rd16(ident.data() + 60, be);
    } else {
        shoff = lb_rd32(ident.data() + 32, be);
        shentsize = lb_rd16(ident.data() + 46, be);
        shnum = lb_rd16(ident.data() + 48, be);
    }
    static constexpr uint16_t kMaxSections = 4096;
    const uint16_t min_shentsize = is64 ? 64 : 40;
    if (shnum == 0) return needed; /* no section table: no DT_NEEDED */
    if (shnum > kMaxSections || shentsize < min_shentsize || shentsize > 256) {
        *err = "section-table-bounded";
        return needed;
    }
    const uint64_t table_bytes = static_cast<uint64_t>(shnum) * shentsize;
    if (table_bytes > 1024ull * 1024ull) {
        *err = "section-table-too-large";
        return needed;
    }

    /* Bounded read #2: the section header table. */
    std::vector<uint8_t> table;
    if (!lb_read_at(path, file_size, shoff, static_cast<size_t>(table_bytes),
                    table, *err)) {
        return needed;
    }
    std::vector<LbElfSection> sections;
    sections.reserve(shnum);
    for (uint16_t i = 0; i < shnum; ++i) {
        const uint8_t* p = table.data() + static_cast<size_t>(i) * shentsize;
        LbElfSection s;
        s.name = lb_rd32(p + 0, be);
        s.type = lb_rd32(p + 4, be);
        if (is64) {
            s.offset = lb_rd64(p + 24, be);
            s.size = lb_rd64(p + 32, be);
            s.link = lb_rd32(p + 40, be);
            s.entsize = lb_rd64(p + 56, be);
        } else {
            s.offset = lb_rd32(p + 16, be);
            s.size = lb_rd32(p + 20, be);
            s.link = lb_rd32(p + 24, be);
            s.entsize = lb_rd32(p + 36, be);
        }
        sections.push_back(s);
    }

    std::set<std::string> seen;
    bool saw_dynamic = false;
    for (const LbElfSection& dyn : sections) {
        if (dyn.type != 6 /* SHT_DYNAMIC */) continue;
        saw_dynamic = true;
        if (dyn.link >= sections.size()) {
            *err = "dynamic-link-invalid";
            return {};
        }
        const LbElfSection& strtab = sections[dyn.link];
        if (dyn.size > 16ull * 1024ull * 1024ull ||
            strtab.size > 64ull * 1024ull * 1024ull) {
            *err = "dynamic-section-too-large";
            return {};
        }
        std::vector<uint8_t> dyn_bytes;
        std::vector<uint8_t> str_bytes;
        if (!lb_read_at(path, file_size, dyn.offset,
                        static_cast<size_t>(dyn.size), dyn_bytes, *err)) {
            return {};
        }
        if (!lb_read_at(path, file_size, strtab.offset,
                        static_cast<size_t>(strtab.size), str_bytes, *err)) {
            return {};
        }
        const size_t entry_size = is64 ? 16 : 8;
        if (dyn.entsize != 0 && dyn.entsize != entry_size) {
            *err = "dynamic-entry-size-invalid";
            return {};
        }
        for (size_t off = 0; off + entry_size <= dyn_bytes.size();
             off += entry_size) {
            const uint8_t* p = dyn_bytes.data() + off;
            const uint64_t tag =
                is64 ? lb_rd64(p, be) : static_cast<uint64_t>(lb_rd32(p, be));
            const uint64_t val =
                is64 ? lb_rd64(p + 8, be) : static_cast<uint64_t>(lb_rd32(p + 4, be));
            if (tag == 0 /* DT_NULL */) break;
            if (tag != 1 /* DT_NEEDED */) continue;
            if (val >= str_bytes.size()) {
                *err = "needed-string-offset-invalid";
                return {};
            }
            std::string value;
            for (size_t k = static_cast<size_t>(val); k < str_bytes.size(); ++k) {
                const char c = static_cast<char>(str_bytes[k]);
                if (c == '\0') break;
                value.push_back(c);
            }
            if (value.empty()) continue;
            const std::string base = lb_basename(value);
            if (base.empty()) continue;
            if (seen.insert(base).second) needed.push_back(base);
        }
    }
    (void)saw_dynamic;
    return needed;
}

LanguageBoundaryReport check_language_boundary(const LanguageBoundaryOptions& options) {
    LanguageBoundaryReport report;
    report.repo_root = options.repo_root;
    report.binary_dir = options.binary_dir;

    const fs::path repo(options.repo_root);
    std::error_code ec;
    if (!fs::is_directory(repo, ec)) {
        report.findings.push_back("NODATA:repo-root-missing:" + options.repo_root);
        report.nodata.push_back(report.findings.back());
        report.verdict = report.findings.front();
        report.ok = false;
        report.json = report_to_json(report);
        return report;
    }

    /* Allowlist: explicit or builtin; validated fail-closed without echoing
     * any offending value. */
    std::vector<std::string> raw_allowlist =
        options.allowlist.empty() ? builtin_library_allowlist() : options.allowlist;
    std::vector<std::string> valid_allowlist;
    for (size_t i = 0; i < raw_allowlist.size(); ++i) {
        const std::string reason = lb_validate_allowlist_entry(raw_allowlist[i]);
        if (!reason.empty()) {
            report.findings.push_back("RED:allowlist-invalid:index=" +
                                      std::to_string(i) + ":reason=" + reason);
            continue;
        }
        if (std::find(valid_allowlist.begin(), valid_allowlist.end(),
                      raw_allowlist[i]) == valid_allowlist.end()) {
            valid_allowlist.push_back(raw_allowlist[i]);
        }
    }
    std::sort(valid_allowlist.begin(), valid_allowlist.end());
    report.allowlist = valid_allowlist;
    {
        std::string canonical_allowlist;
        for (const std::string& entry : report.allowlist) {
            canonical_allowlist += entry;
            canonical_allowlist.push_back('\n');
        }
        report.allowlist_sha256 = cyber::core::sha256_hex(canonical_allowlist);
    }

    /* Control-plane source census (src/, include/, gui/). scripts/ (all files) and
     * embedded tests dirs are external verification tools, never failures. */
    static const std::set<std::string> kSkipDirs = {
        ".git", ".vs", ".idea", "bin", "obj", "build", "CMakeFiles",
        "_deps", "node_modules", "packages", "TestResults", "target",
        "dist", "out", "artifacts",
    };
    std::set<std::string> external_tools;
    std::vector<std::string> control_plane_scan;
    bool scan_limit = false;

    auto in_scripts = [](const fs::path& rel) {
        auto it = rel.begin();
        return it != rel.end() && it->string() == "scripts";
    };
    auto in_tests = [](const fs::path& rel) {
        for (const auto& part : rel) {
            if (lb_lower(part.string()) == "tests") return true;
        }
        return false;
    };

    auto collect_tree = [&](const fs::path& root, bool root_is_scripts) {
        if (!fs::is_directory(root, ec)) return;
        fs::recursive_directory_iterator it(
            root, fs::directory_options::skip_permission_denied, ec);
        const fs::recursive_directory_iterator end;
        for (; !ec && it != end; it.increment(ec)) {
            const fs::directory_entry& entry = *it;
            std::error_code entry_ec;
            const std::string name = entry.path().filename().string();
            if (entry.is_directory(entry_ec)) {
                if (kSkipDirs.find(name) != kSkipDirs.end()) {
                    it.disable_recursion_pending();
                }
                continue;
            }
            if (!entry.is_regular_file(entry_ec)) continue;
            const fs::path rel = fs::relative(entry.path(), repo, entry_ec);
            if (entry_ec) continue;
            const std::string rel_str = rel.generic_string();
            if (root_is_scripts || in_scripts(rel)) {
                external_tools.insert(rel_str);
                continue;
            }
            if (in_tests(rel)) {
                external_tools.insert(rel_str);
                continue;
            }
            if (control_plane_scan.size() >= options.max_control_plane_files) {
                scan_limit = true;
                return;
            }
            control_plane_scan.push_back(rel_str);
        }
    };

    collect_tree(repo / "scripts", true);
    for (const char* root_name : {"src", "include", "gui"}) {
        const fs::path root = repo / root_name;
        if (fs::is_directory(root, ec)) collect_tree(root, false);
    }
    /* Require the core control-plane source roots; a missing root is typed
     * absence, never a vacuous pass. */
    for (const char* required : {"src", "include"}) {
        if (!fs::is_directory(repo / required, ec)) {
            report.findings.push_back(std::string("NODATA:control-plane-root-missing:") +
                                      required);
        }
    }
    if (scan_limit) {
        report.findings.push_back("NODATA:control-plane-scan-limit-exceeded:" +
                                  std::to_string(options.max_control_plane_files));
    }

    std::sort(control_plane_scan.begin(), control_plane_scan.end());
    report.external_tools.assign(external_tools.begin(), external_tools.end());
    report.external_tool_files = report.external_tools.size();

    for (const std::string& rel : control_plane_scan) {
        ++report.control_plane_files;
        std::string language = classify_boundary_language(rel);
        if (language == "data") {
            /* An extensionless/unknown file with a foreign-runtime shebang is
             * still a control-plane source, not data. */
            bool is_shebang = false;
            const std::string shebang =
                lb_read_shebang_language(repo / rel, is_shebang);
            if (is_shebang && !shebang.empty()) language = shebang;
        }
        report.control_plane_languages.push_back(rel + ":" + language);
        if (lb_is_foreign_language(language)) {
            report.disallowed_sources.push_back(rel);
            report.findings.push_back(
                "RED:CW_A24_NON_CPP_CS_CONTROL_PLANE:control-plane-source:" +
                rel + ":" + language);
        }
    }

    /* Shipped binary dynamic-dependency scan. */
    std::set<std::string> disallowed_modules_set;
    std::set<std::string> scanned_binary_set;
    auto process_module = [&](const std::string& binary, const std::string& raw_module,
                              const std::string& origin) {
        const std::string module = lb_basename(raw_module);
        if (module.empty()) return;
        LanguageModuleRecord rec;
        rec.binary = binary;
        rec.module = module;
        rec.origin = origin;
        const std::string runtime = lb_detect_disallowed_runtime(module);
        if (!runtime.empty()) {
            rec.language = runtime;
            rec.verdict = "RED:disallowed-linked-runtime";
            report.disallowed_modules.push_back(module);
            disallowed_modules_set.insert(module);
            report.findings.push_back(
                "RED:CW_A24_NON_CPP_CS_CONTROL_PLANE:disallowed-linked-runtime:" +
                module + ":" + binary);
        } else if (lb_is_allowed_csharp_runtime(module)) {
            rec.language = "c#";
            rec.verdict = "ALLOWED";
        } else if (lb_allowlist_contains(module, valid_allowlist)) {
            rec.language = "system-lib";
            rec.verdict = "ALLOWED";
        } else {
            rec.language = "unknown-runtime";
            rec.verdict = "RED:module-not-allowlisted";
            report.disallowed_modules.push_back(module);
            disallowed_modules_set.insert(module);
            report.findings.push_back(
                "RED:CW_A24_NON_CPP_CS_CONTROL_PLANE:module-not-allowlisted:" +
                module + ":" + binary);
        }
        report.modules.push_back(std::move(rec));
    };

    const fs::path bin_dir(options.binary_dir);
    const bool have_bin_dir =
        !options.binary_dir.empty() && fs::is_directory(bin_dir, ec);
    if (!have_bin_dir) {
        for (const std::string& binary : language_boundary_binaries()) {
            report.binaries_absent.push_back(binary);
        }
        report.findings.push_back("NODATA:binaries-absent");
    } else {
        for (const std::string& binary : language_boundary_binaries()) {
            const fs::path path = bin_dir / binary;
            if (!fs::is_regular_file(path, ec)) {
                report.binaries_absent.push_back(binary);
                report.findings.push_back("NODATA:binary-absent:" + binary);
                continue;
            }
            std::string elf_error;
            const std::vector<std::string> modules =
                extract_elf_dt_needed(path.string(), &elf_error);
            if (!elf_error.empty()) {
                report.findings.push_back(
                    "NODATA:elf-unreadable:" + binary + ":" + elf_error);
                continue;
            }
            report.binaries_scanned.push_back(binary);
            scanned_binary_set.insert(binary);
            ++report.scanned_binaries;
            for (const std::string& module : modules) {
                process_module(binary, module, "elf-dt-needed");
            }
        }
        /* Linked local harness library: scan its DT_NEEDED closure too. */
        const fs::path harness = bin_dir / "libcyber_harness.so";
        if (fs::is_regular_file(harness, ec)) {
            std::string elf_error;
            const std::vector<std::string> modules =
                extract_elf_dt_needed(harness.string(), &elf_error);
            if (!elf_error.empty()) {
                report.findings.push_back(
                    "NODATA:elf-unreadable:libcyber_harness.so:" + elf_error);
            } else {
                report.binaries_scanned.push_back("libcyber_harness.so");
                scanned_binary_set.insert("libcyber_harness.so");
                ++report.scanned_binaries;
                for (const std::string& module : modules) {
                    process_module("libcyber_harness.so", module, "elf-dt-needed");
                }
            }
        }
    }

    /* Cut-wire/test seam: explicitly injected modules behave exactly like a
     * linked dependency, and are checked even when binaries are absent. */
    for (const std::string& injected : options.injected_modules) {
        if (injected.empty()) continue;
        process_module("injected", injected, "injected");
    }

    std::sort(report.disallowed_modules.begin(), report.disallowed_modules.end());
    report.disallowed_modules.erase(
        std::unique(report.disallowed_modules.begin(), report.disallowed_modules.end()),
        report.disallowed_modules.end());
    std::sort(report.disallowed_sources.begin(), report.disallowed_sources.end());
    std::sort(report.binaries_absent.begin(), report.binaries_absent.end());
    std::sort(report.binaries_scanned.begin(), report.binaries_scanned.end());
    std::sort(report.control_plane_languages.begin(),
              report.control_plane_languages.end());
    std::sort(report.modules.begin(), report.modules.end(),
              [](const LanguageModuleRecord& a, const LanguageModuleRecord& b) {
                  if (a.binary != b.binary) return a.binary < b.binary;
                  if (a.module != b.module) return a.module < b.module;
                  if (a.origin != b.origin) return a.origin < b.origin;
                  return a.verdict < b.verdict;
              });

    /* RED takes precedence over NODATA; deterministic ordering. */
    std::sort(report.findings.begin(), report.findings.end());
    std::stable_sort(report.findings.begin(), report.findings.end(),
                     [](const std::string& a, const std::string& b) {
                         return starts_with(a, "RED:") && !starts_with(b, "RED:");
                     });
    report.nodata.clear();
    for (const std::string& finding : report.findings) {
        if (starts_with(finding, "NODATA:")) report.nodata.push_back(finding);
    }
    report.ok = report.findings.empty();
    report.verdict = report.ok ? "OK" : report.findings.front();

    /* Deterministic content digest over relative/path-free evidence. */
    std::ostringstream canonical;
    canonical << "cyber.language_boundary.v1\n";
    canonical << "allowlist_sha256=" << report.allowlist_sha256 << "\n";
    canonical << "control_plane_files=" << report.control_plane_files << "\n";
    canonical << "external_tool_files=" << report.external_tool_files << "\n";
    for (const std::string& line : report.control_plane_languages) {
        canonical << "source=" << line << "\n";
    }
    for (const std::string& line : report.external_tools) {
        canonical << "external=" << line << "\n";
    }
    for (const std::string& line : report.binaries_scanned) {
        canonical << "binary=present:" << line << "\n";
    }
    for (const std::string& line : report.binaries_absent) {
        canonical << "binary=absent:" << line << "\n";
    }
    for (const LanguageModuleRecord& rec : report.modules) {
        canonical << "module=" << rec.binary << ":" << rec.module << ":"
                  << rec.origin << ":" << rec.language << ":" << rec.verdict << "\n";
    }
    for (const std::string& finding : report.findings) {
        canonical << "finding=" << finding << "\n";
    }
    canonical << "verdict=" << report.verdict << "\n";
    report.content_sha256 = cyber::core::sha256_hex(canonical.str());
    (void)scanned_binary_set;
    report.json = report_to_json(report);
    return report;
}

std::string report_to_json(const LanguageBoundaryReport& report) {
    std::string out;
    out += "{\"allowlist\":";
    append_json_string_array(out, report.allowlist);
    out += ",\"allowlist_sha256\":";
    append_json_string(out, report.allowlist_sha256);
    out += ",\"binaries_absent\":";
    append_json_string_array(out, report.binaries_absent);
    out += ",\"binaries_scanned\":";
    append_json_string_array(out, report.binaries_scanned);
    out += ",\"binary_dir\":";
    append_json_string(out, report.binary_dir);
    out += ",\"content_sha256\":";
    append_json_string(out, report.content_sha256);
    out += ",\"control_plane_files\":";
    out += std::to_string(report.control_plane_files);
    out += ",\"control_plane_languages\":";
    append_json_string_array(out, report.control_plane_languages);
    out += ",\"disallowed_modules\":";
    append_json_string_array(out, report.disallowed_modules);
    out += ",\"disallowed_sources\":";
    append_json_string_array(out, report.disallowed_sources);
    out += ",\"external_tool_files\":";
    out += std::to_string(report.external_tool_files);
    out += ",\"external_tools\":";
    append_json_string_array(out, report.external_tools);
    out += ",\"findings\":[";
    for (size_t i = 0; i < report.findings.size(); ++i) {
        if (i > 0) out.push_back(',');
        append_json_string(out, report.findings[i]);
    }
    out += "],\"modules\":[";
    for (size_t i = 0; i < report.modules.size(); ++i) {
        if (i > 0) out.push_back(',');
        const LanguageModuleRecord& rec = report.modules[i];
        out += "{\"binary\":";
        append_json_string(out, rec.binary);
        out += ",\"language\":";
        append_json_string(out, rec.language);
        out += ",\"module\":";
        append_json_string(out, rec.module);
        out += ",\"origin\":";
        append_json_string(out, rec.origin);
        out += ",\"verdict\":";
        append_json_string(out, rec.verdict);
        out.push_back('}');
    }
    out += "],\"nodata\":";
    append_json_string_array(out, report.nodata);
    out += ",\"ok\":";
    out += report.ok ? "true" : "false";
    out += ",\"repo_root\":";
    append_json_string(out, report.repo_root);
    out += ",\"scanned_binaries\":";
    out += std::to_string(report.scanned_binaries);
    out += ",\"schema\":\"cyber.language_boundary.v1\",\"verdict\":";
    append_json_string(out, report.verdict);
    out.push_back('}');
    return out;
}

std::string render_language_boundary_text(const LanguageBoundaryReport& report) {
    std::ostringstream out;
    out << "language_boundary verdict=" << report.verdict
        << " ok=" << (report.ok ? "true" : "false")
        << " control_plane_files=" << report.control_plane_files
        << " external_tool_files=" << report.external_tool_files
        << " scanned_binaries=" << report.scanned_binaries
        << " disallowed_sources=" << report.disallowed_sources.size()
        << " disallowed_modules=" << report.disallowed_modules.size()
        << " content_sha256=" << report.content_sha256
        << " allowlist_sha256=" << report.allowlist_sha256;
    out << "\n";
    for (const std::string& finding : report.findings) {
        out << finding << "\n";
    }
    return out.str();
}

} // namespace cyber::wiring
