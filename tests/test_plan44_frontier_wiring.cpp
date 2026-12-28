/* Plan 44 frontier-module production-wiring tests (REQ-44-07 / REQ-44-10 /
 * REQ-44-11 canary/probe surfaces).
 *
 * Covers:
 *   1. adaptive_intelligence_tuner canary probe (matched static control,
 *      non-finite fail-closed guard, determinism, persistence round-trip).
 *   2. frontier_superposition canary probe (interference vs zero-phase control,
 *      non-finite guard, determinism, artifact SHA).
 *   3. frontier_mi_coupling canary probe (coupled vs independent control, XOR,
 *      non-finite guard, determinism, artifact SHA).
 *   4. WorkspaceSheaf::gate_exact() exact integer dual-certificate gate:
 *      consistent section -> PASS, twisted contradiction -> CONTRADICTION with
 *      verified certificate, missing certificate -> typed NODATA, tampered
 *      certificate -> typed NODATA, production patch gate consumes the exact
 *      certificate path, advisory Sheaf-ADMM never overrides exact H^1.
 *   5. model_tuning production integration of the adaptive tuner behind the
 *      default-off CYBER_ADAPTIVE_TUNER env gate: static profile bit-identical
 *      when disabled, typed NODATA when telemetry/history are absent, applied
 *      deterministic profile with receipt/persistence when enabled.
 *
 * External seam (read-only; cyber-llama is NOT edited by this harness work):
 *   - MPS-KV: cyber-llama/include/cyber_llama/mps_kv.hpp exposes
 *     cyber_llama::mps::mps_kv_compress / mps_kv_decompress with wire magic
 *     "MPSK", MpsKvConfig/MpsKvStats and an explicit rel-error contract. Plan
 *     44 REQ-44-06 needs an ext-ABI hook (`cyber_llama_kv_compress_ckv2`) in
 *     cyber-llama; the harness side consumes it through llama_bridge/dlopen.
 *   - Looped transformer: cyber-llama/include/cyber_llama/looped_transformer.hpp
 *     exposes LoopMode::HEUN_RK2_MIDPOINT (mode 2), validate_loop_config,
 *     compute_core_bounds and decide_adaptive_depth; the ABI v7 bridge binds
 *     all six wrappers in src/control/llama_bridge.cpp.
 *   - Full-weight mobilizer: harness-owned src/cognitive/full_weight_mobilizer.cpp
 *     is reached by workflow_engine; it is outside this slice's ownership and
 *     is covered by test_full_weight_mobilizer.
 *   These seams are documented here and in the R24 report rather than modified.
 */

#include "cyber/adaptive_intelligence_tuner.hpp"
#include "cyber/cellular_sheaf.hpp"
#include "cyber/frontier_mi_coupling.hpp"
#include "cyber/frontier_superposition.hpp"
#include "cyber/model_tuning.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(cond)) {                                                            \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);            \
            ++g_failures;                                                         \
        }                                                                         \
    } while (0)

namespace {

using namespace cyber;
using namespace cyber::frontier;
using namespace cyber::kg;
using namespace cyber::tune;

constexpr uint16_t kWsDim = 4;

class EnvGuard {
public:
    explicit EnvGuard(const char* name) : name_(name) {
        const char* old = std::getenv(name);
        had_ = old != nullptr;
        if (had_) old_ = old;
        ::unsetenv(name);
    }
    ~EnvGuard() {
        if (had_) {
            ::setenv(name_.c_str(), old_.c_str(), 1);
        } else {
            ::unsetenv(name_.c_str());
        }
    }
    void set(const char* value) { ::setenv(name_.c_str(), value, 1); }
    void unset() { ::unsetenv(name_.c_str()); }

private:
    std::string name_;
    bool had_ = false;
    std::string old_;
};

FileInterfaceFacts facts_of(const std::string& file, const std::string& module,
                            uint64_t seed) {
    return FileInterfaceFacts{file, module, {seed, seed + 1, seed + 2, seed + 3}};
}

InterfaceLink id_link(const std::string& from, const std::string& to,
                      const std::string& label) {
    return InterfaceLink{from, to, label, {}};
}

InterfaceLink twist_link(const std::string& from, const std::string& to,
                         const std::string& label) {
    return InterfaceLink{from, to, label, {{0, 1}, {1, 2}, {2, 3}, {3, 0}}};
}

WorkspaceSheaf make_triangle(bool twist_closing) {
    WorkspaceSheaf s(kWsDim);
    s.set_node(facts_of("include/a.hpp", "mod-a", 11));
    s.set_node(facts_of("include/b.hpp", "mod-b", 22));
    s.set_node(facts_of("include/c.hpp", "mod-c", 33));
    s.set_link(id_link("include/a.hpp", "include/b.hpp", "ab"));
    s.set_link(id_link("include/b.hpp", "include/c.hpp", "bc"));
    s.set_link(twist_closing ? twist_link("include/c.hpp", "include/a.hpp", "ca")
                             : id_link("include/c.hpp", "include/a.hpp", "ca"));
    return s;
}

RuntimeHardwareSnapshot test_hardware() {
    RuntimeHardwareSnapshot hw;
    hw.vram_detected = true;
    hw.vram_total_bytes = 16ULL * 1024ULL * 1024ULL * 1024ULL;
    hw.vram_free_bytes = 12ULL * 1024ULL * 1024ULL * 1024ULL;
    hw.ram_total_bytes = 32ULL * 1024ULL * 1024ULL * 1024ULL;
    hw.ram_available_bytes = 24ULL * 1024ULL * 1024ULL * 1024ULL;
    hw.cpu_threads = 8;
    return hw;
}

RuntimeModelDescriptor test_model() {
    RuntimeModelDescriptor m;
    m.model_id = "lfm2.5-1.2b";
    m.arch = "lfm2";
    m.weights_bytes = 800ULL * 1024ULL * 1024ULL;
    m.max_context_length = 32768;
    return m;
}

TuneObservation good_telemetry(double quality) {
    TuneObservation o;
    o.ok = true;
    o.latency_ms = 100.0;
    o.quality = quality;
    o.kl = 0.02;
    o.norm_ratio = 1.05;
    o.rss_mib = 10.0;
    o.vram_used_fraction = 0.10;
    o.acceptance_rate = 0.80;
    o.entropy = 1.0;
    return o;
}

TuneState seeded_history(const std::string& model_id) {
    TuneState st;
    st.model_id = model_id;
    st.steps = 1;
    st.quality_ema = 0.10;
    st.latency_ema = 100.0;
    st.beta = 0.0;
    st.loops = 1;
    st.context_tokens = 1024;
    st.parallel = 1;
    st.violations = 0;
    return st;
}

/* ------------------------------------------------------------------ */
/* 1. Adaptive tuner canary                                            */
/* ------------------------------------------------------------------ */
void test_adaptive_tuner_canary() {
    const AdaptiveTunerCanaryResult a = adaptive_tuner_canary();
    const AdaptiveTunerCanaryResult b = adaptive_tuner_canary();
    CHECK(a.ok);
    CHECK(a.status == "PASS");
    CHECK(a.artifact_sha256.size() == 64);
    CHECK(a.artifact_sha256 == b.artifact_sha256);
    CHECK(a.artifact_json == b.artifact_json);
    CHECK(a.artifact_json.find("\"nan_inf_count\":0") != std::string::npos);
    CHECK(a.matched_control_ok);
    CHECK(a.treatment_loops > a.static_control_loops);
    CHECK(a.static_control_loops == 1);
    CHECK(a.nonfinite_input_rejected);
    CHECK(a.fail_closed_ok);
    CHECK(a.deterministic);
    CHECK(a.persistence_roundtrip_ok);
    CHECK(a.nan_inf_count == 0);
    std::printf("tuner canary: %s treatment_loops=%d static_control=%d sha=%.16s\n",
                a.status.c_str(), a.treatment_loops, a.static_control_loops,
                a.artifact_sha256.c_str());
}

/* ------------------------------------------------------------------ */
/* 2. Superposition canary                                             */
/* ------------------------------------------------------------------ */
void test_superposition_canary() {
    const SuperpositionCanaryResult a = superposition_canary();
    const SuperpositionCanaryResult b = superposition_canary();
    CHECK(a.ok);
    CHECK(a.status == "PASS");
    CHECK(a.artifact_sha256.size() == 64);
    CHECK(a.artifact_sha256 == b.artifact_sha256);
    CHECK(a.artifact_json == b.artifact_json);
    CHECK(a.artifact_json.find("\"nan_inf_count\":0") != std::string::npos);
    CHECK(a.k == 2);
    CHECK(a.treatment_selected == 1);
    CHECK(a.zero_phase_control_selected == 0);
    CHECK(a.treatment_selected != a.zero_phase_control_selected);
    CHECK(a.matched_control_ok);
    CHECK(a.treatment_weight[1] > a.treatment_weight[0]);
    CHECK(a.control_weight[0] >= a.control_weight[1]);
    CHECK(a.nonfinite_input_rejected);
    CHECK(a.deterministic);
    CHECK(a.nan_inf_count == 0);

    /* Direct finite/non-finite guard check on the kernel. */
    Hypothesis nan_h[1] = {Hypothesis{1, std::nan(""), 0.0, 0.0, 1.0}};
    SuperpositionConfig cfg;
    SuperpositionResult out{};
    CHECK(collapse_superposition(nan_h, 1, nullptr, cfg, &out) == -4);
    CHECK(!out.finite);

    std::printf("superposition canary: %s treatment=H%u zero_phase=H%u sha=%.16s\n",
                a.status.c_str(), a.treatment_selected, a.zero_phase_control_selected,
                a.artifact_sha256.c_str());
}

/* ------------------------------------------------------------------ */
/* 3. MI coupling canary                                               */
/* ------------------------------------------------------------------ */
void test_mi_coupling_canary() {
    const MiCouplingCanaryResult a = mi_coupling_canary();
    const MiCouplingCanaryResult b = mi_coupling_canary();
    CHECK(a.ok);
    CHECK(a.status == "PASS");
    CHECK(a.artifact_sha256.size() == 64);
    CHECK(a.artifact_sha256 == b.artifact_sha256);
    CHECK(a.artifact_json == b.artifact_json);
    CHECK(a.artifact_json.find("\"nan_inf_count\":0") != std::string::npos);
    CHECK(a.coupled_max_mi > 2.0);
    CHECK(a.independent_max_mi < 0.5);
    CHECK(a.coupled_max_mi > a.independent_max_mi);
    CHECK(a.coupled_nnz > a.independent_nnz);
    CHECK(a.xor_mi > 0.95 && a.xor_mi < 1.05);
    CHECK(a.matched_control_ok);
    CHECK(a.nonfinite_input_rejected);
    CHECK(a.deterministic);
    CHECK(a.nan_inf_count == 0);
    std::printf("mi canary: %s coupled=%.4f independent=%.4f xor=%.4f sha=%.16s\n",
                a.status.c_str(), a.coupled_max_mi, a.independent_max_mi, a.xor_mi,
                a.artifact_sha256.c_str());
}

/* ------------------------------------------------------------------ */
/* 4. Sheaf exact certificate contradiction gate                       */
/* ------------------------------------------------------------------ */
void test_sheaf_exact_gate() {
    /* Valid consistent section passes. */
    const WorkspaceSheaf consistent = make_triangle(false);
    const SheafExactGateVerdict pass = consistent.gate_exact();
    CHECK(pass.status == SheafGateStatus::Pass);
    CHECK(pass.accepted);
    CHECK(pass.status_tag == "PASS");
    CHECK(pass.reason.rfind("PASS:sheaf-h1=0", 0) == 0);
    CHECK(pass.report.exact && pass.report.euler_verified && pass.report.dim_h1 == 0);
    CHECK(pass.certificate_sha256 == pass.report.receipt_sha256);
    CHECK(pass.certificate_sha256.size() == 64);

    /* Contradiction caught with an exact verifiable dual certificate. */
    const WorkspaceSheaf twisted = make_triangle(true);
    const SheafExactGateVerdict contra = twisted.gate_exact();
    CHECK(contra.status == SheafGateStatus::Contradiction);
    CHECK(!contra.accepted);
    CHECK(contra.status_tag == "CONTRADICTION");
    CHECK(contra.reason.rfind("CONTRADICTION:sheaf-h1", 0) == 0);
    CHECK(contra.report.exact && contra.report.euler_verified && contra.report.dim_h1 == 1);
    CHECK(contra.certificates_verified >= 1);
    CHECK(!contra.certificates.empty());
    CHECK(contra.certificate_sha256.size() == 64);
    CHECK(std::string(sheaf_gate_status_name(SheafGateStatus::Contradiction)) ==
          "CONTRADICTION");
    if (!contra.certificates.empty()) {
        CHECK(contra.certificates.front().exact_verified);
        CHECK(verify_dual_certificate(twisted, contra.certificates.front()));
    }

    /* Missing certificate on exact H^1 > 0 is a typed NODATA, not PASS and not
     * a heuristic contradiction claim. */
    const std::vector<SheafDualCertificate> none;
    const SheafExactGateVerdict missing =
        twisted.gate_exact(std::span<const SheafDualCertificate>(none));
    CHECK(missing.status == SheafGateStatus::NoData);
    CHECK(!missing.accepted);
    CHECK(missing.status_tag == "NODATA");
    CHECK(missing.nodata_reason == "NODATA:sheaf-certificate-missing");
    CHECK(missing.reason == "NODATA:sheaf-certificate-missing");

    /* Certificate whose exact_verified flag is false -> NODATA. */
    if (!contra.certificates.empty()) {
        std::vector<SheafDualCertificate> not_exact = contra.certificates;
        not_exact.front().exact_verified = false;
        const SheafExactGateVerdict v_not_exact =
            twisted.gate_exact(std::span<const SheafDualCertificate>(not_exact));
        CHECK(v_not_exact.status == SheafGateStatus::NoData);
        CHECK(v_not_exact.nodata_reason == "NODATA:sheaf-certificate-not-exact");

        /* Tampered certificate (dual_phi flipped, recomputed SHA, flag left
         * true) must fail independent integer verification -> NODATA. */
        std::vector<SheafDualCertificate> tampered = contra.certificates;
        if (!tampered.front().dual_phi.empty()) {
            tampered.front().dual_phi[0] += 1;
            tampered.front().certificate_sha256 =
                sheaf_dual_certificate_sha256(tampered.front());
            const SheafExactGateVerdict v_bad =
                twisted.gate_exact(std::span<const SheafDualCertificate>(tampered));
            CHECK(v_bad.status == SheafGateStatus::NoData);
            CHECK(v_bad.nodata_reason == "NODATA:sheaf-certificate-invalid");
        }
    }

    /* Advisory Sheaf-ADMM can never override exact H^1; gate stays strict. */
    const std::vector<double> init_x(3 * kWsDim, 1.0);
    const SheafAdmmReport admm = sheaf_admm_consensus(twisted, init_x);
    CHECK(admm.advisory_only);
    CHECK(admm.override_blocked);
    CHECK(admm.status == "BLOCKED_BY_EXACT_H1");
    CHECK(twisted.gate_exact().status == SheafGateStatus::Contradiction);

    /* Production patch gate consumes the exact certificate path: twist
     * refusal names verified certificates; consistent patch still passes. */
    WorkspaceSheaf base = make_triangle(false);
    WorkspaceSheafPatch twist_patch;
    twist_patch.upsert_links.push_back(
        twist_link("include/c.hpp", "include/a.hpp", "ca"));
    const WorkspacePatchVerdict refused = base.gate(twist_patch);
    CHECK(!refused.accepted);
    CHECK(refused.reason.rfind("REFUSE:sheaf-h1", 0) == 0);
    CHECK(refused.reason.find("certificates_verified=") != std::string::npos);
    CHECK(refused.reason.find("certificates_verified=0") == std::string::npos);
    CHECK(refused.reason.find("(LOCALLY_SHORTENED)") != std::string::npos);

    WorkspaceSheafPatch good_patch;
    good_patch.upsert_nodes.push_back(facts_of("include/d.hpp", "mod-d", 44));
    good_patch.upsert_links.push_back(id_link("include/c.hpp", "include/d.hpp", "cd"));
    good_patch.upsert_links.push_back(id_link("include/d.hpp", "include/a.hpp", "da"));
    const WorkspacePatchVerdict accepted = base.gate(good_patch);
    CHECK(accepted.accepted);
    CHECK(accepted.reason.rfind("ACCEPT:sheaf-h1=0", 0) == 0);

    std::printf("sheaf gate: pass=%s contradiction=%s missing=%s patch_refuse_certs=%s\n",
                sheaf_gate_status_name(pass.status),
                sheaf_gate_status_name(contra.status),
                sheaf_gate_status_name(missing.status),
                refused.reason.find("certificates_verified=") != std::string::npos &&
                        refused.reason.find("certificates_verified=0") == std::string::npos
                    ? "yes"
                    : "no");
}

/* ------------------------------------------------------------------ */
/* 5. model_tuning production adaptive tuner caller                   */
/* ------------------------------------------------------------------ */
void test_model_tuning_adaptive_production() {
    EnvGuard env(kAdaptiveTunerEnv);
    env.unset();
    CHECK(!adaptive_tuner_env_enabled());

    const RuntimeHardwareSnapshot hw = test_hardware();
    const RuntimeModelDescriptor model = test_model();

    /* Static-profile control: default-off env leaves profile bit-identical,
     * including JSON/receipt and no adaptive fields. */
    const RuntimeLoadProfile static_a = solve_runtime_load_profile(
        hw, model, RuntimeWorkloadClass::ChatFast);
    const RuntimeLoadProfile static_b = solve_runtime_load_profile(
        hw, model, RuntimeWorkloadClass::ChatFast, "q8_0", true, "Vulkan0");
    CHECK(static_a.receipt_sha256 == static_b.receipt_sha256);
    CHECK(serialize_runtime_profile_json(static_a) == serialize_runtime_profile_json(static_b));
    CHECK(static_a.adaptive_tuner_status.empty());
    CHECK(static_a.adaptive_loops == 0);
    CHECK(serialize_runtime_profile_json(static_a).find("adaptive_tuner_status") ==
          std::string::npos);

    AdaptiveTuneRequest req;
    req.has_telemetry = true;
    req.telemetry = good_telemetry(0.90);
    req.has_history = true;
    req.history = seeded_history(model.model_id);

    const AdaptiveTuneOutcome disabled_out = solve_runtime_load_profile_with_adaptive_tuner(
        hw, model, RuntimeWorkloadClass::ChatFast, "q8_0", true, "Vulkan0", &req);
    CHECK(!disabled_out.enabled);
    CHECK(!disabled_out.applied);
    CHECK(disabled_out.status == kAdaptiveTunerStatusDisabled);
    CHECK(disabled_out.profile.receipt_sha256 == static_a.receipt_sha256);
    CHECK(serialize_runtime_profile_json(disabled_out.profile) ==
          serialize_runtime_profile_json(static_a));

    env.set("0");
    CHECK(!adaptive_tuner_env_enabled());
    const RuntimeLoadProfile static_zero = solve_runtime_load_profile(
        hw, model, RuntimeWorkloadClass::ChatFast);
    CHECK(static_zero.receipt_sha256 == static_a.receipt_sha256);

    /* Explicit gate enabled but no telemetry/history -> typed NODATA and the
     * static dials are preserved. */
    env.set("1");
    CHECK(adaptive_tuner_env_enabled());
    const RuntimeLoadProfile no_telemetry = solve_runtime_load_profile(
        hw, model, RuntimeWorkloadClass::ChatFast);
    CHECK(no_telemetry.adaptive_tuner_status == kAdaptiveTunerNoTelemetry);
    CHECK(no_telemetry.adaptive_tuner_nodata == kAdaptiveTunerNoTelemetry);
    CHECK(no_telemetry.context_length == static_a.context_length);
    CHECK(no_telemetry.max_parallel == static_a.max_parallel);
    CHECK(no_telemetry.max_tokens == static_a.max_tokens);
    CHECK(serialize_runtime_profile_json(no_telemetry).find(
              "\"adaptive_tuner_status\":\"NODATA:adaptive-tuner-no-telemetry\"") !=
          std::string::npos);

    AdaptiveTuneRequest telemetry_only = req;
    telemetry_only.has_history = false;
    const AdaptiveTuneOutcome no_history_out = solve_runtime_load_profile_with_adaptive_tuner(
        hw, model, RuntimeWorkloadClass::ChatFast, "q8_0", true, "Vulkan0",
        &telemetry_only);
    CHECK(no_history_out.status == kAdaptiveTunerNoHistory);
    CHECK(no_history_out.profile.adaptive_tuner_nodata == kAdaptiveTunerNoHistory);
    CHECK(!no_history_out.applied);
    CHECK(no_history_out.profile.context_length == static_a.context_length);
    CHECK(no_history_out.profile.max_parallel == static_a.max_parallel);

    AdaptiveTuneRequest bad_env = req;
    bad_env.envelope.loops_min = 5;
    bad_env.envelope.loops_max = 2;
    const AdaptiveTuneOutcome bad_env_out = solve_runtime_load_profile_with_adaptive_tuner(
        hw, model, RuntimeWorkloadClass::ChatFast, "q8_0", true, "Vulkan0", &bad_env);
    CHECK(bad_env_out.status == kAdaptiveTunerInvalidEnvelope);
    CHECK(!bad_env_out.applied);

    /* Enabled with telemetry + history: production call path applies a
     * bounded tuner decision, deterministic across runs, with persistence. */
    const std::string state_path = "/tmp/opencode/r24_adaptive_tuner_state.jsonl";
    std::remove(state_path.c_str());
    AdaptiveTuneRequest applied_req = req;
    applied_req.persist_state_path = state_path;
    const AdaptiveTuneOutcome out1 = solve_runtime_load_profile_with_adaptive_tuner(
        hw, model, RuntimeWorkloadClass::ChatFast, "q8_0", true, "Vulkan0", &applied_req);
    const AdaptiveTuneOutcome out2 = solve_runtime_load_profile_with_adaptive_tuner(
        hw, model, RuntimeWorkloadClass::ChatFast, "q8_0", true, "Vulkan0", &applied_req);
    CHECK(out1.enabled);
    CHECK(out1.applied);
    CHECK(out1.status == kAdaptiveTunerStatusApplied);
    CHECK(out1.profile.adaptive_tuner_status == kAdaptiveTunerStatusApplied);
    CHECK(out1.profile.adaptive_tuner_nodata.empty());
    CHECK(out1.profile.adaptive_loops == 2);
    CHECK(out1.profile.adaptive_contrast_beta == 0.0);
    CHECK(out1.profile.context_length >= 1 &&
          out1.profile.context_length <= model.max_context_length);
    CHECK(out1.profile.context_length <= static_a.context_length);
    CHECK(out1.profile.max_parallel >= 1 && out1.profile.max_parallel <= 8);
    CHECK(out1.profile.max_parallel <= static_a.max_parallel);
    CHECK(out1.profile.max_tokens <= std::max<uint32_t>(1, out1.profile.context_length / 2));
    CHECK(out1.profile.adaptive_tuner_receipt_sha256.size() == 64);
    CHECK(out1.profile.adaptive_tuner_receipt_sha256 == out1.tuner_receipt_sha256);
    CHECK(out1.static_receipt_sha256 == static_a.receipt_sha256);
    CHECK(out1.tuner_receipt_sha256 != out1.static_receipt_sha256);
    CHECK(out1.profile.receipt_sha256 == out2.profile.receipt_sha256);
    CHECK(serialize_runtime_profile_json(out1.profile) ==
          serialize_runtime_profile_json(out2.profile));
    CHECK(out1.state_jsonl == out2.state_jsonl);
    CHECK(out1.tuner_receipt_sha256 == out2.tuner_receipt_sha256);
    TuneState persisted_restore;
    CHECK(tune_state_from_jsonl(out1.state_jsonl, &persisted_restore));
    CHECK(persisted_restore.model_id == model.model_id);
    CHECK(persisted_restore.loops == out1.state.loops);
    CHECK(persisted_restore.parallel == out1.state.parallel);
    CHECK(persisted_restore.steps == out1.state.steps);

    /* Persistence file has both deterministic state lines. */
    {
        std::ifstream in(state_path);
        std::string line1, line2;
        CHECK(static_cast<bool>(std::getline(in, line1)));
        CHECK(static_cast<bool>(std::getline(in, line2)));
        CHECK(line1 == out1.state_jsonl);
        CHECK(line2 == out1.state_jsonl);
    }
    std::remove(state_path.c_str());

    /* 7-argument overload is the same production path. */
    AdaptiveTuneRequest no_persist = req;
    const RuntimeLoadProfile via_overload = solve_runtime_load_profile(
        hw, model, RuntimeWorkloadClass::ChatFast, "q8_0", true, "Vulkan0", no_persist);
    CHECK(via_overload.receipt_sha256 == out1.profile.receipt_sha256);
    CHECK(via_overload.adaptive_loops == out1.profile.adaptive_loops);

    /* Unsafe telemetry fails closed onto the minimum corner inside the
     * envelope; output remains finite and deterministic. */
    AdaptiveTuneRequest unsafe_req = req;
    unsafe_req.telemetry.kl = unsafe_req.envelope.max_kl + 1.0;
    const AdaptiveTuneOutcome unsafe_out = solve_runtime_load_profile_with_adaptive_tuner(
        hw, model, RuntimeWorkloadClass::ChatFast, "q8_0", true, "Vulkan0", &unsafe_req);
    CHECK(unsafe_out.applied);
    CHECK(unsafe_out.status == "APPLIED:fail-closed");
    CHECK(unsafe_out.profile.adaptive_loops == 1);
    CHECK(unsafe_out.profile.adaptive_contrast_beta == 0.0);
    CHECK(unsafe_out.profile.context_length == 1024);
    CHECK(unsafe_out.profile.max_parallel == 1);
    CHECK(unsafe_out.state.violations == 1);
    CHECK(std::isfinite(unsafe_out.profile.adaptive_contrast_beta));

    /* Restore env and confirm the static control is still bit-identical. */
    env.unset();
    const RuntimeLoadProfile static_end = solve_runtime_load_profile(
        hw, model, RuntimeWorkloadClass::ChatFast);
    CHECK(static_end.receipt_sha256 == static_a.receipt_sha256);
    CHECK(serialize_runtime_profile_json(static_end) ==
          serialize_runtime_profile_json(static_a));

    std::printf("model_tuning adaptive: disabled_sha=%.16s applied_sha=%.16s loops=%d parallel=%u\n",
                static_a.receipt_sha256.c_str(),
                out1.profile.adaptive_tuner_receipt_sha256.c_str(),
                out1.profile.adaptive_loops, out1.profile.max_parallel);
}

} // namespace

int main() {
    test_adaptive_tuner_canary();
    test_superposition_canary();
    test_mi_coupling_canary();
    test_sheaf_exact_gate();
    test_model_tuning_adaptive_production();

    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        std::printf("PASS plan44_frontier_wiring\n");
        return 0;
    }
    std::printf("FAIL plan44_frontier_wiring\n");
    return 1;
}
