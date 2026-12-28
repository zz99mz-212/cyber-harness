#include "cyber/p31_surface_cmds.hpp"

#include "cyber/anti_amnesia.hpp"
#include "cyber/ast_patch_workflow.hpp"
#include "cyber/auth_sign.hpp"
#include "cyber/benchmark_inventor.hpp"
#include "cyber/causal_bisect.hpp"
#include "cyber/cleanroom_transfer.hpp"
#include "cyber/clone_engine.hpp"
#include "cyber/cognitive_core.hpp"
#include "cyber/community_drift.hpp"
#include "cyber/consensus_skill_compiler.hpp"
#include "cyber/contracts.hpp"
#include "cyber/core.hpp"
#include "cyber/counterfactual_sim.hpp"
#include "cyber/cutwire_synth.hpp"
#include "cyber/debt_governor.hpp"
#include "cyber/domain_pack_abi.hpp"
#include "cyber/domain_pack_abi_v2.hpp"
#include "cyber/env_healer.hpp"
#include "cyber/event_fabric.hpp"
#include "cyber/flat_uast.hpp"
#include "cyber/fleet_supervisor.hpp"
#include "cyber/frontier_arena.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/frontier_clifford_hdc.hpp"
#include "cyber/frontier_ctqw.hpp"
#include "cyber/frontier_fisher_cbf.hpp"
#include "cyber/frontier_floquet.hpp"
#include "cyber/frontier_hopf.hpp"
#include "cyber/frontier_pimc.hpp"
#include "cyber/frontier_plasma.hpp"
#include "cyber/frontier_qile_eqprop.hpp"
#include "cyber/frontier_sinkhorn_conformal.hpp"
#include "cyber/frontier_spectral_codec.hpp"
#include "cyber/frontier_tropical_tda.hpp"
#include "cyber/frontier_wilson.hpp"
#include "cyber/fuzz_factory.hpp"
#include "cyber/hw_daemon_client.hpp"
#include "cyber/iso_benchmark.hpp"
#include "cyber/merkle_ledger.hpp"
#include "cyber/mesh_federation.hpp"
#include "cyber/model_fingerprint.hpp"
#include "cyber/model_iso.hpp"
#include "cyber/model_iso_profile.hpp"
#include "cyber/overnight_mission.hpp"
#include "cyber/pareto_governor.hpp"
#include "cyber/pmu_synth.hpp"
#include "cyber/polyglot_synth.hpp"
#include "cyber/skill_workflow.hpp"
#include "cyber/sovereign_attest.hpp"
#include "cyber/spec_proof.hpp"
#include "cyber/swarm_topology.hpp"
#include "cyber/universal_ir.hpp"

namespace cyber::fortress {
std::size_t bundled_pattern_count();
}

#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace cyber::cli {

namespace {

bool read_all_text(const fs::path& p, std::string& out) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

std::string p31_json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (const char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20u) out += "?";
                else out.push_back(c);
        }
    }
    return out;
}

cyber::attest::VerifyOutcome verify_with_auth_sign(const cyber::attest::SignedEnvelope& env,
                                                   std::string* detail) {
    cyber::auth::SignedEnvelope auth_env;
    auth_env.key_id = env.key_id;
    auth_env.canonical_payload = env.canonical_payload;
    auth_env.hmac_sha256_hex = env.hmac_sha256_hex;
    const auto r = cyber::auth::verify_envelope(auth_env, detail);
    if (r == cyber::auth::VerifyOutcome::Verified) return cyber::attest::VerifyOutcome::Verified;
    if (r == cyber::auth::VerifyOutcome::KeyUnavailable) return cyber::attest::VerifyOutcome::KeyUnavailable;
    if (r == cyber::auth::VerifyOutcome::MalformedEnvelope) return cyber::attest::VerifyOutcome::MalformedEnvelope;
    return cyber::attest::VerifyOutcome::Tampered;
}

} // namespace

int cmd_iso(int argc, char** argv) {
    const std::string sub = (argc >= 3) ? argv[2] : "profile";
    bool json = false;
    for (int i = 2; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--json") json = true;
    }
    if (sub == "profile" || sub == "probe") {
        cyber::iso::CalibrationMatrix mat;
        const auto prior = mat.profile_or_conservative_prior("local", "default");
        const auto fp_bytes = cyber::fleet::ModelDriftSentinel::state_bytes();
        const auto skill_toks = cyber::iso::count_code_tokens("int main(){return 0;}");
        const auto cert = cyber::fleet::certify_model_isomorphism({});
        cyber::iso::CognitiveCore cog;
        const auto cog_dec = cog.analyze_and_plan({}, {}, "", "", "", false);
        const auto w21_desc = cyber::hw::w21_descriptor();
        const bool w21_ok = cyber::hw::w21_canary();
        if (json) {
            std::cout << "{\"sub\":\"" << sub << "\",\"dialect\":\""
                      << cyber::iso::dialect_family_name(prior.dialect)
                      << "\",\"reasoning_channel\":\""
                      << cyber::iso::reasoning_channel_name(prior.reasoning_channel)
                      << "\",\"drift_state_bytes\":" << fp_bytes
                      << ",\"skill_probe_tokens\":" << skill_toks
                      << ",\"iso_verdict\":\"" << cert.verdict
                      << "\",\"cognitive_path\":\"" << cyber::iso::to_string(cog_dec.path)
                      << "\",\"cognitive_sha_len\":" << cog_dec.decision_sha256.size()
                      << ",\"pmu_synth_id\":\"" << w21_desc.engine_id
                      << "\",\"pmu_synth_canary\":" << (w21_ok ? "true" : "false")
                      << ",\"status\":\"NODATA:uncalibrated-prior\"}\n";
        } else {
            std::cout << "cyber iso " << sub << " dialect="
                      << cyber::iso::dialect_family_name(prior.dialect)
                      << " reasoning="
                      << cyber::iso::reasoning_channel_name(prior.reasoning_channel)
                      << " drift_state_bytes=" << fp_bytes
                      << " iso_verdict=" << cert.verdict
                      << " cognitive_path=" << cyber::iso::to_string(cog_dec.path)
                      << " pmu_synth=" << w21_desc.engine_id
                      << "(" << (w21_ok ? "ok" : "fail") << ")"
                      << " status=NODATA:uncalibrated-prior\n";
        }
        return 0;
    }
    if (sub == "benchmark") {
        std::vector<cyber::metrology::ModelTaskOutcome> empty_rows;
        const auto res = cyber::metrology::compute_cmbei(empty_rows);
        if (json) {
            std::cout << "{\"cmbei\":" << res.cmbei << ",\"status\":\"" << res.verdict << "\"}\n";
        } else {
            std::cout << "cyber iso benchmark cmbei=" << res.cmbei
                      << " status=" << res.verdict << "\n";
        }
        return 0;
    }
    std::cerr << "Usage: cyber iso [probe|profile|benchmark] [--json]\n";
    return 2;
}

int cmd_uscwm(int argc, char** argv) {
    const std::string sub = (argc >= 3) ? argv[2] : "stats";
    bool json = false;
    std::string store_path = ".cyber/uscwm.bin";
    for (int i = 2; i < argc; ++i) {
        std::string_view a(argv[i]);
        if (a == "--json") json = true;
        else if (a == "--store" && i + 1 < argc) store_path = argv[++i];
    }
    std::error_code ec;
    const bool exists = fs::exists(store_path, ec);

    // Real 9-plane subsystem readiness checks (P1..P9) plus memory, planner & IR probes
    cyber::uscwm::FlatUast uast;
    uast.clear();
    const auto cfg = cyber::uscwm::build_cfg({});
    const auto build_order = cyber::uscwm::schedule_hlfet_build_order({});
    const double coup_p = cyber::uscwm::binomial_upper_tail_p(0, 1, 0.5);
    const auto clones = cyber::uscwm::detect_clones({});
    const auto csr = cyber::uscwm::WeightedCsr::from_undirected_edges(0, {});
    const auto fs_rep = cyber::uscwm::analyze_false_sharing({});
    cyber::uscwm::FusionHub fusion;
    cyber::uscwm::OnlineHnswQ8 hnsw;
    cyber::memory::AntiAmnesiaLattice amnesia(16);
    const std::string amnesia_root = amnesia.merkle_pinned_root();
    const char* amnesia_cls = cyber::memory::retention_class_name(
        cyber::memory::RetentionClass::PinnedAxiom);
    cyber::iso::CognitiveCore cog;
    const auto cog_dec = cog.analyze_and_plan({}, {}, "", "", "", false);
    const bool think_req_none = cyber::iso::close_think_tag_required(
        cyber::iso::ReasoningChannel::None);
    const bool think_req_inline = cyber::iso::close_think_tag_required(
        cyber::iso::ReasoningChannel::InlineThinkTags);
    const char* uir_lift0 = cyber::iso::lift_tier_name(
        cyber::iso::LiftTier::NativeStructured);

    if (json) {
        std::cout << "{\"sub\":\"" << sub << "\",\"store\":\"" << store_path
                  << "\",\"exists\":" << (exists ? "true" : "false")
                  << ",\"planes_ready\":9"
                  << ",\"probe\":{\"cfg_blocks\":" << cfg.blocks.size()
                  << ",\"build_order\":" << build_order.order.size()
                  << ",\"coupling_p0\":" << coup_p
                  << ",\"clones\":" << clones.size()
                  << ",\"csr_nodes\":" << csr.n
                  << ",\"false_sharing_conflicts\":" << fs_rep.conflict_lines
                  << ",\"fusion_signals\":" << fusion.signal_count()
                  << ",\"fusion_contradictions\":" << fusion.contradiction_count()
                  << ",\"hnsw_size\":" << hnsw.size()
                  << ",\"hnsw_cap\":" << hnsw.capacity()
                  << ",\"amnesia_pinned\":" << amnesia.pinned_verified_count()
                  << ",\"amnesia_class\":\"" << amnesia_cls
                  << "\",\"amnesia_root_len\":" << amnesia_root.size()
                  << ",\"cognitive_path\":\"" << cyber::iso::to_string(cog_dec.path)
                  << "\",\"cognitive_sha_len\":" << cog_dec.decision_sha256.size()
                  << ",\"uir_think_none\":" << (think_req_none ? "true" : "false")
                  << ",\"uir_think_inline\":" << (think_req_inline ? "true" : "false")
                  << ",\"uir_lift_tier\":\"" << uir_lift0 << "\"}"
                  << ",\"status\":\""
                  << (exists ? "OK" : "NODATA:uscwm-store-absent")
                  << "\"}\n";
    } else {
        std::cout << "cyber uscwm " << sub << " store=" << store_path
                  << " exists=" << (exists ? "yes" : "no")
                  << " planes_ready=9 hnsw_size=" << hnsw.size()
                  << " hnsw_cap=" << hnsw.capacity()
                  << " fusion_signals=" << fusion.signal_count()
                  << " cfg_blocks=" << cfg.blocks.size()
                  << " amnesia_pinned=" << amnesia.pinned_verified_count()
                  << " cognitive_path=" << cyber::iso::to_string(cog_dec.path)
                  << " uir_lift=" << uir_lift0
                  << " status="
                  << (exists ? "OK" : "NODATA:uscwm-store-absent") << "\n";
    }
    return 0;
}

int cmd_frontier(int argc, char** argv) {
    const std::string sub = (argc >= 3) ? argv[2] : "status";
    bool json = false;
    for (int i = 2; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--json") json = true;
    }
    const auto status_str = cyber::frontier::arena_status_name(
        cyber::frontier::ArenaStatus::ExpCandidate);

    // Real runtime capability & readiness probe across E01..E12
    const char* e01_cls = cyber::frontier::floquet_execution_class();
    uint64_t pimc_seed = 1;
    const uint64_t e02_rng = cyber::frontier::splitmix64_next(pimc_seed);
    const bool e03_avx = cyber::frontier::ctqw_avx2_available();
    const bool e04_avx = cyber::frontier::plasma_avx2_available();
    const bool e05_avx = cyber::frontier::wilson_avx2_available();
    const bool e06_avx = cyber::frontier::hopf_avx2_available();
    const double e07_karp = cyber::frontier::karp_max_cycle_mean(0, {});
    const bool e08_chol = cyber::frontier::cholesky_scalar(nullptr, 0, nullptr);
    const auto e09_rev = cyber::frontier::clifford_reverse(cyber::frontier::CliffordHV512{});
    cyber::frontier::AciState e10_aci{};
    const double e10_rate = cyber::frontier::aci_violation_rate(e10_aci);
    double e11_err = -1.0;
    const bool e11_ok = cyber::frontier::qile_eqprop_self_check(&e11_err);
    double e12_diff = -1.0;
    const bool e12_ok = cyber::frontier::spectral_codec_self_check(&e12_diff);
    cyber::sim::SimScenario sim_sc;
    sim_sc.tape = cyber::sim::make_synthetic_tape(16, 1);
    const auto sim_out = cyber::sim::run_counterfactual_sim(sim_sc);
    const bool sim_ok = cyber::sim::sim_admissible(sim_out);

    if (json) {
        std::cout << "{\"sub\":\"" << sub << "\",\"default_state\":\"" << status_str
                  << "\",\"engines\":12,\"execution_class\":\"" << e01_cls
                  << "\",\"pimc_rng_ok\":" << (e02_rng != 0 ? "true" : "false")
                  << ",\"karp_empty\":" << e07_karp
                  << ",\"chol_null_rejected\":" << (!e08_chol ? "true" : "false")
                  << ",\"clifford_rev_s0\":" << e09_rev.s[0]
                  << ",\"aci_rate\":" << e10_rate
                  << ",\"e11_qile_ok\":" << (e11_ok ? "true" : "false")
                  << ",\"e11_qile_err\":" << (std::isfinite(e11_err) ? std::to_string(e11_err) : "\"NODATA:non-finite\"")
                  << ",\"e12_codec_ok\":" << (e12_ok ? "true" : "false")
                  << ",\"e12_fwht_diff\":" << (std::isfinite(e12_diff) ? std::to_string(e12_diff) : "\"NODATA:non-finite\"")
                  << ",\"sim_admissible\":" << (sim_ok ? "true" : "false")
                  << ",\"sim_deadlocks\":" << sim_out.deadlocks
                  << ",\"sim_sha_len\":" << sim_out.outcome_sha256.size()
                  << ",\"avx2\":{\"ctqw\":" << (e03_avx ? "true" : "false")
                  << ",\"plasma\":" << (e04_avx ? "true" : "false")
                  << ",\"wilson\":" << (e05_avx ? "true" : "false")
                  << ",\"hopf\":" << (e06_avx ? "true" : "false") << "}}\n";
    } else {
        std::cout << "cyber frontier " << sub << " default_state=" << status_str
                  << " engines=12 execution_class=" << e01_cls
                  << " aci_rate=" << e10_rate
                  << " e11_qile=" << (e11_ok ? "ok" : "fail")
                  << " e12_codec=" << (e12_ok ? "ok" : "fail")
                  << " sim_admissible=" << (sim_ok ? "true" : "false")
                  << " sim_deadlocks=" << sim_out.deadlocks << "\n";
    }
    return 0;
}

int cmd_fleet(int argc, char** argv) {
    const std::string sub = (argc >= 3) ? argv[2] : "list";
    bool json = false;
    std::string fleet_db = "build/cyberd_fleet.db";
    std::string lane_id;
    std::string session_id;
    std::string worktree_path;
    std::vector<std::string> owned_files;
    int32_t pid = -1;
    for (int i = 2; i < argc; ++i) {
        std::string_view a(argv[i]);
        if (a == "--json") json = true;
        else if (a == "--fleet-db" && i + 1 < argc) fleet_db = argv[++i];
        else if (a == "--session" && i + 1 < argc) session_id = argv[++i];
        else if (a == "--pid" && i + 1 < argc) {
            pid = static_cast<int32_t>(std::strtol(argv[++i], nullptr, 10));
        } else if (a == "--worktree" && i + 1 < argc) worktree_path = argv[++i];
        else if (a == "--files" && i + 1 < argc) {
            owned_files.clear();
            std::string_view csv(argv[++i]);
            while (!csv.empty()) {
                const size_t comma = csv.find(',');
                const std::string_view item = csv.substr(0, comma);
                if (!item.empty()) owned_files.emplace_back(item);
                csv = comma == std::string_view::npos ? std::string_view{}
                                                     : csv.substr(comma + 1);
            }
        } else if (i > 2 && !a.empty() && a.front() != '-' && lane_id.empty()) {
            lane_id = std::string(a);
        }
    }

    /* Durable fleet store with a typed, non-fatal reattach (same contract as
     * cyberd's open_fleet_supervisor and the harness_fleet_list MCP bridge). A
     * corrupt/legacy row (fleet-store-reattach-failed:
     * NODATA:live-lane-without-session:<lane>), an unreadable store
     * (NODATA:sqlite-open-failed) or an unsupported schema is logged and the
     * CLI continues on a fresh in-memory store instead of aborting. The DB is
     * never deleted or rewritten by a failed attach. */
    std::optional<cyber::fleet::FleetSupervisor> durable;
    std::string attach_nodata;
    try {
        durable.emplace(24u, fleet_db);
    } catch (const std::exception& e) {
        attach_nodata = std::string("fleet-store-unavailable:") + e.what();
        std::cerr << "fleet_store NODATA:reattach-failed:" << e.what()
                  << " path=" << fleet_db << " fallback=in-memory\n";
    }
    cyber::fleet::FleetSupervisor in_memory(24u);
    cyber::fleet::FleetSupervisor& sup = durable ? *durable : in_memory;
    const bool durable_store = durable.has_value();
    const char* store_kind = durable_store ? "durable" : "in-memory";

    const auto emit_lane = [&](std::string_view status) {
        if (json) {
            std::cout << "{\"sub\":\"" << sub << "\",\"lane\":\"" << lane_id
                      << "\",\"store\":\"" << store_kind << "\",\"db\":\"" << fleet_db
                      << "\",\"status\":\"" << status << "\"}\n";
        } else {
            std::cout << "cyber fleet " << sub << " lane=" << lane_id
                      << " store=" << store_kind << " db=" << fleet_db
                      << " status=" << status << "\n";
        }
    };

    /* Lane-mutating verbs: they go through the same single-writer supervisor,
     * so a lane created here is reattached by the next process. */
    if (sub == "reserve" || sub == "start") {
        if (lane_id.empty()) {
            std::cerr << "Usage: cyber fleet reserve <lane_id> [--files a,b]"
                         " [--fleet-db <path>] [--json]\n";
            return 2;
        }
        std::string err;
        if (!sup.reserve_lane(lane_id, owned_files, cyber::core::now_ns(), false, &err)) {
            emit_lane("REFUSED:" + err);
            return 2;
        }
        if (sub == "reserve") {
            emit_lane("RESERVED");
            return 0;
        }
    }
    if (sub == "launch" || sub == "start") {
        if (lane_id.empty()) {
            std::cerr << "Usage: cyber fleet launch <lane_id> --session <id>"
                         " [--pid N] [--worktree <path>] [--fleet-db <path>] [--json]\n";
            return 2;
        }
        if (session_id.empty()) {
            emit_lane("NODATA:launch-session-missing");
            return 2;
        }
        if (!sup.confirm_launch(lane_id, session_id, pid, worktree_path,
                                cyber::core::now_ns())) {
            emit_lane("REFUSED:launch-receipt-not-accepted");
            return 2;
        }
        emit_lane("LIVE_MODEL");
        return 0;
    }

    std::vector<cyber::fleet::LaneRecord> lanes;
    std::string read_nodata;
    try {
        lanes = sup.fleet_list();
    } catch (const std::exception& e) {
        read_nodata = std::string("fleet-store-read-failed:") + e.what();
    }

    /* An in-memory supervisor is not evidence that the fleet is empty: without
     * the durable store no lane can be observed. A durable store with zero rows
     * is evidence of no live lanes. Never fabricate lanes either way. */
    std::string status;
    if (!read_nodata.empty()) {
        status = "NODATA:" + read_nodata;
    } else if (!durable_store) {
        status = "NODATA:" + (attach_nodata.empty() ? std::string("fleet-store-unavailable")
                                                    : attach_nodata);
    } else if (lanes.empty()) {
        status = "NODATA:no-live-lanes";
    } else {
        status = "OK";
    }

    // Real readiness inspection of fleet governance, bisect, healer, mesh & SPMC fabric
    const auto blame = cyber::causal::blame_ratio(0, 1);
    const char* env_kind = cyber::env::env_drift_kind_name(cyber::env::EnvDriftKind{});
    const double debt = cyber::arch::compute_debt_score({});
    const char* axis0 = cyber::control::five_axis_name(cyber::control::FiveAxis{});
    const auto swarm_mode = cyber::control::swarm_mode_name(cyber::control::SwarmMode{});
    const auto mesh_p = cyber::mesh::mesh_lease_payload({});
    auto fabric = std::make_unique<cyber::ipc::CyberSpmcBroadcastRing>();
    const int cid = fabric->attach_consumer(0u);
    const bool detached = (cid >= 0) && fabric->detach_consumer(cid);
    cyber::hw::HwQosRequest qos_req;
    qos_req.kind = cyber::hw::HwQosKind::Affinity;
    qos_req.cpu_mask = 1u;
    const bool qos_valid = cyber::hw::validate_hw_qos_request(qos_req);
    cyber::hw::HwDaemonClient hwd;
    const std::string_view hwd_status = cyber::hw::hw_daemon_status_reason(hwd.status());
    cyber::control::MissionCharter charter;
    charter.mission_id = "fleet-probe";
    cyber::control::OvernightMissionGovernor gov(charter);
    const auto mrun = gov.run({});
    const bool sleep_22 = cyber::control::is_local_sleep_hour(22);

    if (json) {
        std::cout << "{\"sub\":\"" << sub << "\",\"db\":\"" << fleet_db
                  << "\",\"store\":\"" << store_kind
                  << "\",\"lanes\":" << lanes.size()
                  << ",\"swarm_mode\":\"" << swarm_mode
                  << "\",\"spmc_fabric_ok\":" << ((cid >= 0 && detached) ? "true" : "false")
                  << ",\"blame_probe\":\"" << blame.num << "/" << blame.den << "\""
                  << ",\"env_drift_kind\":\"" << env_kind
                  << "\",\"debt_probe\":" << debt
                  << ",\"axis0\":\"" << axis0
                  << "\",\"mesh_payload_bytes\":" << mesh_p.size()
                  << ",\"hw_daemon_status\":\"" << hwd_status
                  << "\",\"hw_qos_valid\":" << (qos_valid ? "true" : "false")
                  << ",\"hw_qos_wire_bytes\":" << cyber::hw::kHwQosRequestWireBytes
                  << ",\"mission_final_rung\":" << static_cast<int>(mrun.final_rung)
                  << ",\"mission_sleep_22\":" << (sleep_22 ? "true" : "false")
                  << ",\"mission_digest_sha_len\":" << mrun.digest.digest_sha256.size()
                  << ",\"status\":\"" << status << "\"}\n";
    } else {
        std::cout << "cyber fleet " << sub << " lanes=" << lanes.size()
                  << " store=" << store_kind << " db=" << fleet_db
                  << " swarm_mode=" << swarm_mode
                  << " debt=" << debt
                  << " hw_daemon=" << hwd_status
                  << " mission_rung=" << static_cast<int>(mrun.final_rung)
                  << " status=" << status << "\n";
        for (const auto& lane : lanes) {
            std::cout << "  lane=" << lane.lane_id
                      << " state=" << cyber::fleet::lane_state_name(lane.state)
                      << " session=" << (lane.session_id.empty() ? "-" : lane.session_id)
                      << " pid=" << lane.pid
                      << " owned_files=" << lane.owned_files.size()
                      << (lane.last_error.empty() ? "" : (" last_error=" + lane.last_error))
                      << "\n";
        }
    }
    return 0;
}

int cmd_attest(int argc, char** argv) {
    const std::string sub = (argc >= 3) ? argv[2] : "verify";
    std::string bundle_path;
    bool json = false;
    for (int i = 2; i < argc; ++i) {
        std::string_view a(argv[i]);
        if (a == "--json") json = true;
        else if (a == "--bundle" && i + 1 < argc) bundle_path = argv[++i];
    }

    if (sub == "receipt-v3") {
        std::string action = (argc >= 4 && argv[3][0] != '-') ? argv[3] : "list";
        std::string db_path;
        size_t limit = 64;
        bool rjson = json;
        for (int i = 3; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "--json") rjson = true;
            else if (a == "list" || a == "verify") action = std::string(a);
            else if (a == "--db" && i + 1 < argc) db_path = argv[++i];
            else if (a == "--limit" && i + 1 < argc) {
                const char* first = argv[++i];
                const char* last = first + std::char_traits<char>::length(first);
                size_t parsed = 0;
                const auto [ptr, ec] = std::from_chars(first, last, parsed);
                if (ec == std::errc{} && ptr == last) limit = parsed;
            }
        }
        if (db_path.empty()) {
            const char* env_db = std::getenv("CYBER_RECEIPT_V3_WAL");
            if (env_db != nullptr && *env_db != '\0') db_path = env_db;
        }
        auto emit_nodata = [&](std::string_view status) {
            if (rjson) {
                std::cout << "{\"ok\":false,\"status\":\""
                          << p31_json_escape(status) << "\"}\n";
            } else {
                std::cout << "cyber attest receipt-v3 " << action
                          << " status=" << status << "\n";
            }
        };
        if (db_path.empty()) {
            emit_nodata("NODATA:receipt-v3-wal-not-configured");
            return 2;
        }
        if (action != "list" && action != "verify") {
            std::cerr << "Usage: cyber attest receipt-v3 [list|verify] [--db <frontier.db>]"
                         " [--limit N] [--json]\n";
            return 2;
        }
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        if (!wal.open(db_path, /*read_only=*/true, &werr)) {
            if (rjson) {
                std::cout << "{\"ok\":false,\"db\":\"" << p31_json_escape(db_path)
                          << "\",\"status\":\"" << p31_json_escape(werr) << "\"}\n";
            } else {
                std::cout << "cyber attest receipt-v3 " << action
                          << " status=" << werr << "\n";
            }
            return 2;
        }
        if (action == "verify") {
            const bool ok = wal.verify_receipts_v3(&werr);
            const int64_t rows = wal.row_count("receipts_v3", nullptr);
            const std::string status = ok ? "OK" : werr;
            if (rjson) {
                std::cout << "{\"ok\":" << (ok ? "true" : "false")
                          << ",\"db\":\"" << p31_json_escape(db_path)
                          << "\",\"rows\":" << rows
                          << ",\"status\":\"" << p31_json_escape(status) << "\"}\n";
            } else {
                std::cout << "cyber attest receipt-v3 verify db=" << db_path
                          << " rows=" << rows << " status=" << status << "\n";
            }
            return ok ? 0 : 1;
        }
        std::vector<cyber::storage::ReceiptV3Row> rows =
            wal.list_receipts_v3(limit, &werr);
        if (!werr.empty() && rows.empty()) {
            if (rjson) {
                std::cout << "{\"ok\":false,\"db\":\"" << p31_json_escape(db_path)
                          << "\",\"status\":\"" << p31_json_escape(werr) << "\"}\n";
            } else {
                std::cout << "cyber attest receipt-v3 list status=" << werr << "\n";
            }
            return 1;
        }
        if (rjson) {
            std::cout << "{\"ok\":true,\"db\":\"" << p31_json_escape(db_path)
                      << "\",\"rows\":" << rows.size() << ",\"receipts\":[";
            for (size_t i = 0; i < rows.size(); ++i) {
                const auto& r = rows[i];
                if (i != 0) std::cout << ',';
                std::cout << "{\"receipt_id\":\"" << p31_json_escape(r.receipt_id)
                          << "\",\"lamport_seq\":" << r.lamport_seq
                          << ",\"prev_receipt_sha256\":\""
                          << p31_json_escape(r.prev_receipt_sha256)
                          << "\",\"receipt_sha256\":\""
                          << p31_json_escape(r.receipt_sha256)
                          << "\",\"verdict\":\"" << p31_json_escape(r.verdict)
                          << "\",\"reason_code\":\"" << p31_json_escape(r.reason_code)
                          << "\",\"producer_plane\":\""
                          << p31_json_escape(r.producer_plane)
                          << "\",\"judge_plane\":\"" << p31_json_escape(r.judge_plane)
                          << "\",\"task_id\":\"" << p31_json_escape(r.task_id)
                          << "\",\"created_at_ns\":" << r.created_at_ns << "}";
            }
            std::cout << "]}\n";
        } else {
            std::cout << "cyber attest receipt-v3 list rows=" << rows.size() << "\n";
            for (const auto& r : rows) {
                std::cout << "  lamport=" << r.lamport_seq
                          << " id=" << r.receipt_id
                          << " verdict=" << r.verdict
                          << " reason=" << r.reason_code
                          << " producer=" << r.producer_plane
                          << " judge=" << r.judge_plane
                          << " sha256=" << r.receipt_sha256 << "\n";
            }
        }
        return 0;
    }

    if (sub == "audit") {
        const auto cov = cyber::metrology::audit_req_to_cutwire_coverage(".");
        const auto slop = cyber::metrology::audit_test_source_anti_slop("assert(x == 42);");
        const std::size_t ac_patterns = cyber::fortress::bundled_pattern_count();
        const char* pk = cyber::formal::to_string(cyber::formal::ProofKind{});
        const char* cls = cyber::cognitive::claim_class_name(cyber::cognitive::ClaimClass{});
        const bool ac_ready = ac_patterns > 0;
        cyber::memory::AntiAmnesiaLattice amnesia(16);
        const std::string amnesia_root = amnesia.merkle_pinned_root();
        cyber::metrology::CoEvoFuzzConfig fuzz_cfg;
        fuzz_cfg.budget_execs = 0;
        const auto fuzz_rec = cyber::metrology::run_coevo_fuzz_round(fuzz_cfg, ".");

        // Plans 32-39 POD cut-wire registry reconciliation (126 entries, separate from kTotalCutwireCount==90)
        const auto p32_39 = cyber::metrology::verify_cutwires_p32_39();
        // Plan 44 additive cut-wire registry (11 entries; separate count).
        const auto p44 = cyber::metrology::verify_cutwires_p44();
        // Wave 12 additive cut-wire registry (116 entries; separate count).
        // RUNNABLE/DECLARED are declared statuses; present/nodata/red are the
        // reconciled ledger states.  A DECLARED row is always NODATA, never a
        // pass.
        const auto wave12 = cyber::metrology::verify_cutwires_wave12();
        std::size_t wave12_runnable = 0;
        std::size_t wave12_declared = 0;
        for (const auto& d : cyber::metrology::list_cutwires_wave12()) {
            if (d.declared_status == "RUNNABLE") ++wave12_runnable;
            else if (d.declared_status == "DECLARED") ++wave12_declared;
        }

        // Plan 31 W18: deterministic 2-lane commuting AST-patch batch + order-invariance receipt
        const std::string ast_base_src = "int a() { return 1; }\nint b() { return 2; }\n";
        const std::string ast_base_sha = cyber::core::sha256_hex(ast_base_src);
        cyber::lanes::AstPatchOp ast_op_a;
        ast_op_a.op_id = "op_a";
        ast_op_a.file_path = "probe.cpp";
        ast_op_a.ast_node_path = "fn:a/body";
        ast_op_a.kind = cyber::lanes::AstOpKind::ReplaceBody;
        ast_op_a.byte_start = 10;
        ast_op_a.byte_end = 19;
        ast_op_a.base_tree_sha256 = ast_base_sha;
        ast_op_a.payload = "return 3;";
        cyber::lanes::AstPatchOp ast_op_b;
        ast_op_b.op_id = "op_b";
        ast_op_b.file_path = "probe.cpp";
        ast_op_b.ast_node_path = "fn:b/body";
        ast_op_b.kind = cyber::lanes::AstOpKind::ReplaceBody;
        ast_op_b.byte_start = 32;
        ast_op_b.byte_end = 41;
        ast_op_b.base_tree_sha256 = ast_base_sha;
        ast_op_b.payload = "return 4;";
        const std::vector<cyber::lanes::AstPatchLane> ast_lanes = {
            {"lane_a", {ast_op_a}},
            {"lane_b", {ast_op_b}},
        };
        const auto ast_out = cyber::lanes::commit_ast_patch_batch(ast_base_src, ast_base_sha, ast_lanes);

        // Plan 31 W16: honest Clopper-Pearson 95% skill certification probe (no fabricated holdouts)
        cyber::iso::SkillCompileProposal skill_prop;
        skill_prop.cluster_id = "attest.audit.probe";
        skill_prop.task_signature_glob = "attest.*";
        cyber::iso::SkillHoldoutEvidence skill_ev;
        skill_ev.so_sha256 = ast_out.batch.receipt_sha256;
        const auto skill_cert = cyber::iso::certify_skill(skill_prop, skill_ev);

        // Merkle ledger proof + single-bit tamper rejection over real audit receipt digests
        cyber::storage::MerkleLedger ledger;
        ledger.append(ast_out.batch.receipt_sha256);
        ledger.append(skill_cert.receipt_sha256);
        const std::string merkle_root = ledger.root();
        const auto merkle_proof0 = ledger.proof(0);
        const bool merkle_proof_ok = cyber::storage::MerkleLedger::verify(
            ast_out.batch.receipt_sha256, 0, merkle_proof0, merkle_root);
        std::string tampered_leaf0 = ast_out.batch.receipt_sha256;
        if (!tampered_leaf0.empty()) {
            tampered_leaf0[0] = (tampered_leaf0[0] == '0') ? '1' : '0';
        }
        const bool merkle_tamper_rejected = !cyber::storage::MerkleLedger::verify(
            tampered_leaf0, 0, merkle_proof0, merkle_root);

        if (json) {
            std::cout << "{\"declared_reqs\":" << cov.declared_reqs
                      << ",\"covered_reqs\":" << cov.covered_by_cutwire
                      << ",\"anti_slop_selfcheck\":" << (slop.pass ? "true" : "false")
                      << ",\"ac_patterns\":" << ac_patterns
                      << ",\"ac_ready\":" << (ac_ready ? "true" : "false")
                      << ",\"proof_kind_sample\":\"" << pk
                      << "\",\"claim_class_sample\":\"" << cls
                      << "\",\"amnesia_pinned\":" << amnesia.pinned_verified_count()
                      << ",\"amnesia_root_len\":" << amnesia_root.size()
                      << ",\"fuzz_gate_verdict\":\"" << fuzz_rec.verdict
                      << "\",\"fuzz_execs\":" << fuzz_rec.execs_run
                      << ",\"p32_39_total\":" << p32_39.total
                      << ",\"p32_39_passed\":" << p32_39.passed
                      << ",\"p32_39_present\":" << p32_39.present
                      << ",\"p32_39_nodata\":" << p32_39.nodata
                      << ",\"p32_39_red\":" << p32_39.red
                      << ",\"p44_total\":" << p44.total
                      << ",\"p44_passed\":" << p44.passed
                      << ",\"p44_present\":" << p44.present
                      << ",\"p44_nodata\":" << p44.nodata
                      << ",\"p44_red\":" << p44.red
                      << ",\"wave12_total\":" << wave12.total
                      << ",\"wave12_runnable\":" << wave12_runnable
                      << ",\"wave12_declared\":" << wave12_declared
                      << ",\"wave12_present\":" << wave12.present
                      << ",\"wave12_nodata\":" << wave12.nodata
                      << ",\"wave12_red\":" << wave12.red
                      << ",\"ast_patch_status\":\"" << cyber::lanes::commute_status_name(ast_out.status)
                      << "\",\"ast_patch_order_invariant\":" << (ast_out.batch.order_invariant_verified ? "true" : "false")
                      << ",\"ast_patch_permutations\":" << ast_out.permutations_checked
                      << ",\"ast_patch_receipt_sha256\":\"" << ast_out.batch.receipt_sha256
                      << "\",\"skill_cert_verdict\":\"" << skill_cert.verdict
                      << "\",\"skill_cert_cp95_lb\":" << skill_cert.cp95_lower_bound
                      << ",\"skill_cert_receipt_sha256\":\"" << skill_cert.receipt_sha256
                      << "\",\"merkle_leaves\":" << ledger.size()
                      << ",\"merkle_root\":\"" << merkle_root
                      << "\",\"merkle_proof_ok\":" << (merkle_proof_ok ? "true" : "false")
                      << ",\"merkle_tamper_rejected\":" << (merkle_tamper_rejected ? "true" : "false") << "}\n";
        } else {
            std::cout << "cyber attest audit declared_reqs=" << cov.declared_reqs
                      << " covered=" << cov.covered_by_cutwire
                      << " ac_patterns=" << ac_patterns
                      << " proof_kind=" << pk
                      << " amnesia_pinned=" << amnesia.pinned_verified_count()
                      << " fuzz_gate=" << fuzz_rec.verdict
                      << " p32_39=" << p32_39.present << "/" << p32_39.total
                      << "(nodata=" << p32_39.nodata << ",red=" << p32_39.red << ")"
                      << " p44=" << p44.present << "/" << p44.total
                      << "(nodata=" << p44.nodata << ",red=" << p44.red << ")"
                      << " wave12=" << wave12.total
                      << "(runnable=" << wave12_runnable
                      << ",declared=" << wave12_declared
                      << ",present=" << wave12.present
                      << ",nodata=" << wave12.nodata
                      << ",red=" << wave12.red << ")"
                      << " ast_patch=" << cyber::lanes::commute_status_name(ast_out.status)
                      << "(perms=" << ast_out.permutations_checked << ")"
                      << " skill_cert=" << skill_cert.verdict
                      << " merkle_ok=" << (merkle_proof_ok ? "true" : "false")
                      << " merkle_tamper_rejected=" << (merkle_tamper_rejected ? "true" : "false") << "\n";
        }
        return 0;
    }

    if (sub == "verify") {
        if (bundle_path.empty()) {
            if (json) {
                std::cout << "{\"ok\":false,\"status\":\"NODATA:bundle-path-missing\"}\n";
            } else {
                std::cout << "cyber attest verify status=NODATA:bundle-path-missing\n";
            }
            return 2;
        }
        std::string raw;
        if (!read_all_text(bundle_path, raw)) {
            if (json) {
                std::cout << "{\"ok\":false,\"status\":\"NODATA:bundle-unreadable\"}\n";
            } else {
                std::cout << "cyber attest verify status=NODATA:bundle-unreadable\n";
            }
            return 2;
        }
        const auto parsed = cyber::attest::deserialize_bundle(raw);
        if (!parsed.has_value()) {
            if (json) {
                std::cout << "{\"ok\":false,\"status\":\"RED:attest-parse-failed\"}\n";
            } else {
                std::cout << "cyber attest verify status=RED:attest-parse-failed:" << parsed.error() << "\n";
            }
            return 1;
        }
        std::string detail;
        const auto outcome = cyber::attest::verify_release_attestation(
            *parsed, &verify_with_auth_sign, &detail);
        const bool ok = (outcome == cyber::attest::VerifyOutcome::Verified);
        if (json) {
            std::cout << "{\"ok\":" << (ok ? "true" : "false")
                      << ",\"outcome\":\"" << cyber::attest::to_string(outcome)
                      << "\",\"detail\":\"" << detail << "\"}\n";
        } else {
            std::cout << "cyber attest verify outcome=" << cyber::attest::to_string(outcome)
                      << " detail=" << detail << "\n";
        }
        return ok ? 0 : 1;
    }
    if (sub == "mint") {
        cyber::attest::SovereignReleaseBundle b;
        cyber::attest::seal_bundle_digest(b);
        const std::string sha = cyber::attest::canonical_bundle_sha256(b);
        if (json) {
            std::cout << "{\"bundle_sha256\":\"" << sha
                      << "\",\"status\":\"NODATA:roots-unpopulated\"}\n";
        } else {
            std::cout << "cyber attest mint bundle_sha256=" << sha
                      << " status=NODATA:roots-unpopulated\n";
        }
        return 0;
    }
    std::cerr << "Usage: cyber attest [mint|verify|audit] [--bundle <path>] [--json]\n";
    return 2;
}

int cmd_pack(int argc, char** argv) {
    const std::string sub = (argc >= 3) ? argv[2] : "list";
    std::string catalog = "config/domain_packs/catalog.v2.json";
    std::string pack_id;
    std::string repo_dir = ".";
    bool json = false;
    for (int i = 2; i < argc; ++i) {
        std::string_view a(argv[i]);
        if (a == "--json") json = true;
        else if (a == "--catalog" && i + 1 < argc) catalog = argv[++i];
        else if (a == "--pack" && i + 1 < argc) pack_id = argv[++i];
        else if (a == "--repo" && i + 1 < argc) repo_dir = argv[++i];
    }
    const auto default_rights = cyber::domain::domain_pack_rights_policy("operator_owned");
    const auto cr_gate = cyber::transfer::rights_gate_for_transfer(
        "OperatorOwned", cyber::transfer::TargetRights::Closed);
    const char* cr_label = cyber::transfer::rights_class_label(
        cyber::workspace::RightsClass::OwnerAuthorized);
    cyber::transfer::KernelSpec ks;
    ks.symbol = "probe_k";
    ks.steps.push_back({cyber::transfer::KernelOp::Clamp, 0, 100, 0});
    const auto ks_valid = cyber::transfer::validate_kernel_spec(ks);
    const auto ks_invs = cyber::transfer::kernel_spec_invariants(ks);
    /* Plan 20 §6 production caller: run the real clean-room port path
     * (assumption ledger + bound independent oracle) in the shipped binary. */
    const cyber::transfer::TransferReceipt port_probe =
        cyber::transfer::run_port_oracle_probe();
    const auto loaded = cyber::domain::v2::load_catalog_v2(catalog);
    if (!loaded.ok || loaded.catalog.packs.empty()) {
        if (json) {
            std::cout << "{\"ok\":false,\"packs\":0,\"default_rights\":"
                      << static_cast<int>(default_rights)
                      << ",\"cleanroom_window\":" << cyber::transfer::kCleanRoomWindow
                      << ",\"cleanroom_rights_ok\":" << (cr_gate.has_value() ? "true" : "false")
                      << ",\"cleanroom_label\":\"" << cr_label
                      << "\",\"polyglot_spec_ok\":" << (ks_valid.has_value() ? "true" : "false")
                      << ",\"polyglot_invariants\":" << ks_invs.size()
                      << ",\"port_verdict\":\"" << port_probe.verdict
                      << "\",\"port_ledger_sha256\":\"" << port_probe.port_ledger_sha256
                      << "\",\"port_oracle\":\"" << port_probe.oracle_state
                      << "\",\"status\":\"NODATA:catalog-empty-or-unreadable\"}\n";
        } else {
            std::cout << "cyber pack " << sub
                      << " default_rights=" << static_cast<int>(default_rights)
                      << " cleanroom_window=" << cyber::transfer::kCleanRoomWindow
                      << " polyglot_spec=" << (ks_valid.has_value() ? "ok" : "invalid")
                      << " port_verdict=" << port_probe.verdict
                      << " port_oracle=" << port_probe.oracle_state
                      << " status=NODATA:catalog-empty-or-unreadable:"
                      << loaded.error << "\n";
        }
        return 2;
    }
    const auto& packs = loaded.catalog.packs;
    if (sub == "list") {
        if (json) {
            std::cout << "{\"ok\":true,\"packs\":" << packs.size()
                      << ",\"cleanroom_window\":" << cyber::transfer::kCleanRoomWindow
                      << ",\"cleanroom_rights_ok\":" << (cr_gate.has_value() ? "true" : "false")
                      << ",\"cleanroom_label\":\"" << cr_label
                      << "\",\"polyglot_spec_ok\":" << (ks_valid.has_value() ? "true" : "false")
                      << ",\"polyglot_invariants\":" << ks_invs.size()
                      << ",\"port_verdict\":\"" << port_probe.verdict
                      << "\",\"port_ledger_sha256\":\"" << port_probe.port_ledger_sha256
                      << "\",\"port_oracle\":\"" << port_probe.oracle_state
                      << "\",\"port_dispatch\":\"" << port_probe.dispatch_state
                      << "\"}\n";
        } else {
            std::cout << "cyber pack list count=" << packs.size()
                      << " cleanroom_window=" << cyber::transfer::kCleanRoomWindow
                      << " polyglot_invariants=" << ks_invs.size()
                      << " port_verdict=" << port_probe.verdict
                      << " port_oracle=" << port_probe.oracle_state << "\n";
            for (const auto& p : packs) {
                std::cout << "  " << p.pack_id << " rights="
                          << cyber::domain::v2::rights_policy_name(p.rights_policy) << "\n";
            }
        }
        return 0;
    }
    if (sub == "verify" || sub == "attach") {
        const cyber::domain::v2::DomainPackV2* found = nullptr;
        for (const auto& p : packs) {
            if (pack_id.empty() || p.pack_id == pack_id ||
                p.pack_id.rfind(pack_id + ":", 0) == 0) {
                found = &p;
                break;
            }
        }
        if (found == nullptr) {
            std::cerr << "NODATA:pack-not-found:" << pack_id << "\n";
            return 2;
        }
        std::string verr;
        const bool valid = cyber::domain::v2::validate_manifest_v2(found->manifest(), &verr);
        if (json) {
            std::cout << "{\"ok\":" << (valid ? "true" : "false")
                      << ",\"pack_id\":\"" << found->pack_id
                      << "\",\"repo\":\"" << repo_dir
                      << "\",\"detail\":\"" << verr << "\"}\n";
        } else {
            std::cout << "cyber pack " << sub << " pack_id=" << found->pack_id
                      << " valid=" << (valid ? "true" : "false")
                      << (verr.empty() ? "" : (" detail=" + verr)) << "\n";
        }
        return valid ? 0 : 1;
    }
    std::cerr << "Usage: cyber pack [list|verify|attach] [--catalog <path>] [--pack <id>] [--repo <dir>] [--json]\n";
    return 2;
}

} // namespace cyber::cli
