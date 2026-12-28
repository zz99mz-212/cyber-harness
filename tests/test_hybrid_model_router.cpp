#include "cyber/amplifier_levi.hpp"
#include "cyber/frontier_surface_cmds.hpp"
#include "cyber/hybrid_model_router.hpp"
#include "cyber/model_router.hpp"

#include "scratch_root.hpp"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

using cyber::router::BackendTier;
using cyber::router::HardwareTelemetry;
using cyber::router::RoutingDecision;
using cyber::router::TaskDemand;
using cyber::router::compute_decision_sha256;
using cyber::router::is_quiet_hours_local;
using cyber::router::route_request;

namespace {

constexpr uint64_t kMiB = 1024ULL * 1024ULL;
constexpr uint64_t kGiB = 1024ULL * kMiB;

int g_checks = 0;

const std::string& absent_dev_file() {
    static const test_support::ScratchRoot root;
    static const std::string path = (root / "dev_mode_absent").string();
    return path;
}

const std::string& scratch_dir() {
    static const test_support::ScratchRoot root;
    static const std::string path = root.path().string();
    return path;
}

std::string write_text_file(const std::string& name, const std::string& text) {
    const std::filesystem::path path = std::filesystem::path(scratch_dir()) / name;
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::trunc);
    out << text;
    out.close();
    return path.string();
}

/* Saves/clears one environment variable and restores it on scope exit, so the
 * wiring tests never leak configuration into the CLI test that follows. */
struct EnvGuard {
    std::string name;
    bool        had = false;
    std::string saved;

    explicit EnvGuard(std::string variable) : name(std::move(variable)) {
        if (const char* value = std::getenv(name.c_str())) {
            had   = true;
            saved = value;
        }
        ::unsetenv(name.c_str());
    }
    ~EnvGuard() {
        if (had) {
            ::setenv(name.c_str(), saved.c_str(), 1);
        } else {
            ::unsetenv(name.c_str());
        }
    }
    EnvGuard(const EnvGuard&)            = delete;
    EnvGuard& operator=(const EnvGuard&) = delete;

    void set(const std::string& value) { ::setenv(name.c_str(), value.c_str(), 1); }
    void clear() { ::unsetenv(name.c_str()); }
};

int64_t epoch_at_local_hour(int hour) {
    const std::time_t now = std::time(nullptr);
    std::tm           local{};
    if (localtime_r(&now, &local) == nullptr) return static_cast<int64_t>(now);
    local.tm_hour = hour;
    local.tm_min  = 0;
    local.tm_sec  = 0;
    return static_cast<int64_t>(std::mktime(&local));
}

bool load_router(cyber::control::ModelRouter& router, const std::string& config) {
    std::string err;
    if (!router.load(config, err)) {
        std::fprintf(stderr, "router load failed: %s\n", err.c_str());
        return false;
    }
    return true;
}

const char* kHybridProviders = R"TOML(
[[provider]]
name = "cyber_llama"
kind = "openai_compatible"
base_url = "http://127.0.0.1:8080/v1"
api_key_env = "TEST_HYBRID_KEY"
model_ids = ["local-small", "local-large"]
context_window_tokens = 131072
priority = 50
enabled = true
locality = "local"

[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://cloud.example/v1"
api_key_env = "TEST_HYBRID_KEY"
model_ids = ["cloud-1"]
context_window_tokens = 1000000
priority = 40
enabled = true
locality = "cloud"
)TOML";

const char* kHybridLocalOnly = R"TOML(
[[provider]]
name = "cyber_llama"
kind = "openai_compatible"
base_url = "http://127.0.0.1:8080/v1"
api_key_env = "TEST_HYBRID_KEY"
model_ids = ["local-small", "local-large"]
context_window_tokens = 131072
priority = 50
enabled = true
locality = "local"
)TOML";

/* lmstudio-kind local provider: the ModelRouter sleep-zone filter applies to
 * it structurally, so the dev-mode override is exercised end to end. */
const char* kHybridLmstudioOnly = R"TOML(
[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
api_key_env = "TEST_HYBRID_KEY"
model_ids = ["local-small", "local-large"]
context_window_tokens = 131072
priority = 50
enabled = true
)TOML";

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond);         \
            return 1;                                                            \
        }                                                                        \
    } while (0)

HardwareTelemetry make_daytime_hw() {
    HardwareTelemetry hw;
    hw.vram_total_bytes    = 8u * kGiB;
    hw.vram_free_bytes     = 6u * kGiB;
    hw.ram_free_bytes      = 16u * kGiB;
    hw.physical_cores      = 8u;
    hw.ccx_cores           = 4u;
    hw.local_hour          = 14u;
    hw.sleep_window_override = false;
    hw.has_zdr_cloud       = true;
    hw.cloud_provider_name = "opencode-zdr";
    hw.local_small_model   = "lfm2.5-1.2b";
    hw.local_large_model   = "qwen3-8b";
    hw.model_weights_bytes = 2u * kGiB;
    hw.kv_bytes_per_token  = 32768u;  // 32 KiB/token -> 128 MiB per 4k tokens
    return hw;
}

int test_defaults_and_quiet_hours() {
    HardwareTelemetry hw_def;
    CHECK(hw_def.cyber_llama_endpoint == "http://127.0.0.1:8080/v1");
    CHECK(hw_def.cyber_llama_endpoint.find("1234") == std::string::npos);

    // Default [21, 9) midnight-wrap checks
    CHECK(is_quiet_hours_local(21u) == true);
    CHECK(is_quiet_hours_local(22u) == true);
    CHECK(is_quiet_hours_local(23u) == true);
    CHECK(is_quiet_hours_local(0u)  == true);
    CHECK(is_quiet_hours_local(4u)  == true);
    CHECK(is_quiet_hours_local(8u)  == true);
    CHECK(is_quiet_hours_local(9u)  == false);
    CHECK(is_quiet_hours_local(12u) == false);
    CHECK(is_quiet_hours_local(20u) == false);

    // Out-of-range hour fails closed as quiet
    CHECK(is_quiet_hours_local(24u) == true);
    CHECK(is_quiet_hours_local(99u) == true);

    // Non-wrapping custom window [10, 18) and empty window [5, 5)
    CHECK(is_quiet_hours_local(9u, 10u, 18u) == false);
    CHECK(is_quiet_hours_local(10u, 10u, 18u) == true);
    CHECK(is_quiet_hours_local(17u, 10u, 18u) == true);
    CHECK(is_quiet_hours_local(18u, 10u, 18u) == false);
    CHECK(is_quiet_hours_local(12u, 5u, 5u) == false);
    return 0;
}

int test_fail_closed_retired_and_deprecated() {
    const auto hw = make_daytime_hw();

    // Retired SubQ (case-insensitive)
    for (const char* req : {"subq", "SubQ", "SUBQ-savant", "https://api.subq.ai/v1"}) {
        TaskDemand d;
        d.requested_provider = req;
        const auto r = route_request(hw, d);
        CHECK(!r.admitted);
        CHECK(r.tier == BackendTier::BLOCKED_NODATA);
        CHECK(r.refusal_reason == "NODATA:provider-retired:subq");
        CHECK(r.runtime_cfg.n_parallel == 0u);
        CHECK(r.decision_sha256.size() == 64u);
    }

    // Deprecated LM Studio (case-insensitive)
    for (const char* req : {"lmstudio", "LMStudio", "lm-studio", "lm_studio"}) {
        TaskDemand d;
        d.requested_provider = req;
        const auto r = route_request(hw, d);
        CHECK(!r.admitted);
        CHECK(r.tier == BackendTier::BLOCKED_NODATA);
        CHECK(r.refusal_reason == "NODATA:provider-deprecated-use-cyber-llama");
        CHECK(r.runtime_cfg.n_parallel == 0u);
        CHECK(r.decision_sha256.size() == 64u);
    }

    // Local endpoint pointing to deprecated/retired hosts also fails closed
    {
        auto bad = hw;
        bad.cyber_llama_endpoint = "http://lmstudio.local:1234/v1";
        TaskDemand d;
        const auto r = route_request(bad, d);
        CHECK(!r.admitted);
        CHECK(r.refusal_reason == "NODATA:provider-deprecated-use-cyber-llama");
    }
    {
        auto bad = hw;
        bad.cyber_llama_endpoint = "https://api.subq.ai/v1";
        TaskDemand d;
        const auto r = route_request(bad, d);
        CHECK(!r.admitted);
        CHECK(r.refusal_reason == "NODATA:provider-retired:subq");
    }
    return 0;
}

int test_sleep_window_and_confidential_gate() {
    auto hw = make_daytime_hw();
    hw.local_hour = 23u;
    hw.sleep_window_override = false;

    // Quiet hours + non-confidential + ZDR cloud -> CLOUD_ZDR fallback
    {
        TaskDemand d;
        d.is_confidential_or_quarantined = false;
        const auto r = route_request(hw, d);
        CHECK(r.admitted);
        CHECK(r.tier == BackendTier::CLOUD_ZDR);
        CHECK(r.endpoint.empty());
        CHECK(r.runtime_cfg.endpoint.empty());
        CHECK(r.runtime_cfg.n_parallel == 0u);
        CHECK(r.runtime_cfg.kv_quant == "q8_0");
        CHECK(r.rationale.find("sleep-window") != std::string::npos);
    }

    // Quiet hours + confidential + ZDR cloud -> BLOCKED_NODATA (never leaks to cloud)
    {
        TaskDemand d;
        d.is_confidential_or_quarantined = true;
        const auto r = route_request(hw, d);
        CHECK(!r.admitted);
        CHECK(r.tier == BackendTier::BLOCKED_NODATA);
        CHECK(r.refusal_reason == "NODATA:local-model-forbidden-quiet-hours");
    }

    // Quiet hours + non-confidential + NO ZDR cloud -> BLOCKED_NODATA (ZDR hard-gate)
    {
        auto no_zdr = hw;
        no_zdr.has_zdr_cloud = false;
        TaskDemand d;
        const auto r = route_request(no_zdr, d);
        CHECK(!r.admitted);
        CHECK(r.tier == BackendTier::BLOCKED_NODATA);
        CHECK(r.refusal_reason == "NODATA:local-model-forbidden-quiet-hours");
    }

    // Flip sleep_window_override ON -> local cyber-llama admitted
    {
        auto ov = hw;
        ov.sleep_window_override = true;
        TaskDemand d;
        d.is_confidential_or_quarantined = true;
        const auto r = route_request(ov, d);
        CHECK(r.admitted);
        CHECK(r.tier == BackendTier::CYBER_LLAMA_SMALL);
        CHECK(r.provider_name == "cyber-llama");
        CHECK(r.endpoint == "http://127.0.0.1:8080/v1");
        CHECK(r.runtime_cfg.endpoint == "http://127.0.0.1:8080/v1");
    }

    // Explicit cloud request with confidential data or without ZDR fails closed
    {
        auto day = make_daytime_hw();
        TaskDemand d;
        d.requested_provider = "opencode-zdr";
        d.is_confidential_or_quarantined = true;
        const auto r = route_request(day, d);
        CHECK(!r.admitted);
        CHECK(r.tier == BackendTier::BLOCKED_NODATA);
        CHECK(r.refusal_reason == "NODATA:confidential-cloud-egress-forbidden");

        day.has_zdr_cloud = false;
        d.is_confidential_or_quarantined = false;
        const auto r2 = route_request(day, d);
        CHECK(!r2.admitted);
        CHECK(r2.tier == BackendTier::BLOCKED_NODATA);
        CHECK(r2.refusal_reason == "NODATA:cloud-zdr-required");
    }
    return 0;
}

int test_verifier_gated_escalation() {
    auto hw = make_daytime_hw();

    // 1. Fresh request -> CYBER_LLAMA_SMALL
    TaskDemand fresh;
    fresh.prompt_tokens = 512u;
    fresh.expected_output_tokens = 256u;
    const auto r_small = route_request(hw, fresh);
    CHECK(r_small.admitted);
    CHECK(r_small.tier == BackendTier::CYBER_LLAMA_SMALL);
    CHECK(r_small.model_id == "lfm2.5-1.2b");
    CHECK(r_small.endpoint == "http://127.0.0.1:8080/v1");
    CHECK(r_small.runtime_cfg.kv_quant == "q8_0");
    CHECK(r_small.runtime_cfg.flash_attn == true);
    CHECK(r_small.runtime_cfg.kv_unified == true);
    CHECK(r_small.runtime_cfg.decode_threads == 4u);
    CHECK(r_small.runtime_cfg.prefill_threads == 8u);
    CHECK(r_small.runtime_cfg.n_batch == 512u);
    CHECK(r_small.runtime_cfg.n_ubatch <= r_small.runtime_cfg.n_batch);

    // 2. Verifier ran & failed + large configured & fits -> CYBER_LLAMA_LARGE
    TaskDemand failed = fresh;
    failed.prev_verifier_ran = true;
    failed.prev_verifier_passed = false;
    const auto r_large = route_request(hw, failed);
    CHECK(r_large.admitted);
    CHECK(r_large.tier == BackendTier::CYBER_LLAMA_LARGE);
    CHECK(r_large.model_id == "qwen3-8b");
    CHECK(r_large.provider_name == "cyber-llama");

    // 3. Verifier failed + large unavailable + non-confidential + ZDR -> CLOUD_ZDR (escalated_from_local=true)
    {
        auto no_large = hw;
        no_large.local_large_model.clear();
        const auto r_cloud = route_request(no_large, failed);
        CHECK(r_cloud.admitted);
        CHECK(r_cloud.tier == BackendTier::CLOUD_ZDR);
        CHECK(r_cloud.escalated_from_local == true);
    }

    // 4. Verifier failed + large unavailable + confidential -> retry CYBER_LLAMA_SMALL with elevated loop_depth_k
    {
        auto no_large = hw;
        no_large.local_large_model.clear();
        auto conf_failed = failed;
        conf_failed.is_confidential_or_quarantined = true;
        const auto r_retry = route_request(no_large, conf_failed);
        CHECK(r_retry.admitted);
        CHECK(r_retry.tier == BackendTier::CYBER_LLAMA_SMALL);
        CHECK(r_retry.runtime_cfg.loop_depth_k > r_small.runtime_cfg.loop_depth_k);
        CHECK(r_retry.runtime_cfg.loop_mode >= 1u);
    }

    // 5. Verifier failed + local VRAM exhausted + NO ZDR cloud -> BLOCKED_NODATA
    {
        auto tight = hw;
        tight.vram_free_bytes = 512u * kMiB;
        tight.has_zdr_cloud = false;
        const auto r_blk = route_request(tight, failed);
        CHECK(!r_blk.admitted);
        CHECK(r_blk.tier == BackendTier::BLOCKED_NODATA);
        CHECK(r_blk.refusal_reason == "NODATA:insufficient-vram-for-local");
        CHECK(r_blk.runtime_cfg.n_parallel == 0u);
    }

    // 6. Verifier ran & PASSED -> stays on CYBER_LLAMA_SMALL (no unnecessary escalation)
    {
        TaskDemand passed = fresh;
        passed.prev_verifier_ran = true;
        passed.prev_verifier_passed = true;
        const auto r_ok = route_request(hw, passed);
        CHECK(r_ok.admitted);
        CHECK(r_ok.tier == BackendTier::CYBER_LLAMA_SMALL);
    }
    return 0;
}

int test_differential_knobs_and_sha_tamper() {
    auto hw = make_daytime_hw();
    TaskDemand d;
    d.prompt_tokens = 512u;
    d.expected_output_tokens = 512u;

    // VRAM sweep: raising vram_free_bytes strictly raises n_ctx and n_parallel
    hw.vram_free_bytes = 2560u * kMiB;  // budget=min(2252.8,2048)=2048 MiB == weights -> 0 headroom
    CHECK(!route_request(hw, d).admitted || route_request(hw, d).tier == BackendTier::CLOUD_ZDR);

    hw.has_zdr_cloud = false;
    hw.kv_bytes_per_token = 65536u;  // 64 KiB/token -> 256 MiB per 4k tokens
    hw.vram_free_bytes = 3u * kGiB;  // budget=min(2703.36, 2560)=2560 MiB -> avail_kv=512 MiB -> 8192 ctx
    const auto r_low = route_request(hw, d);
    CHECK(r_low.admitted);
    CHECK(r_low.tier == BackendTier::CYBER_LLAMA_SMALL);
    CHECK(r_low.runtime_cfg.n_ctx == 8192u);
    CHECK(r_low.runtime_cfg.n_parallel == 2u);

    hw.vram_free_bytes = 5u * kGiB;  // budget=min(4505.6, 4608)=4505.6 MiB -> avail_kv=2457.6 MiB -> 32768 ctx
    const auto r_mid = route_request(hw, d);
    CHECK(r_mid.admitted);
    CHECK(r_mid.runtime_cfg.n_ctx == 32768u);
    CHECK(r_mid.runtime_cfg.n_parallel == 8u);
    CHECK(r_mid.runtime_cfg.n_ctx > r_low.runtime_cfg.n_ctx);
    CHECK(r_mid.runtime_cfg.n_parallel > r_low.runtime_cfg.n_parallel);

    // Core topology sweep: decode_threads follows ccx_cores clamped [1, physical_cores], prefill follows physical_cores
    hw.physical_cores = 12u;
    hw.ccx_cores = 6u;
    const auto r_topo1 = route_request(hw, d);
    CHECK(r_topo1.runtime_cfg.decode_threads == 6u);
    CHECK(r_topo1.runtime_cfg.prefill_threads == 12u);

    hw.ccx_cores = 16u;  // clamped to physical_cores
    const auto r_topo2 = route_request(hw, d);
    CHECK(r_topo2.runtime_cfg.decode_threads == 12u);
    CHECK(r_topo2.runtime_cfg.prefill_threads == 12u);

    // Interactive vs batch ubatch sensitivity (always <= n_batch)
    d.is_interactive = true;
    const auto r_inter = route_request(hw, d);
    d.is_interactive = false;
    const auto r_batch = route_request(hw, d);
    CHECK(r_inter.runtime_cfg.n_ubatch < r_batch.runtime_cfg.n_ubatch);
    CHECK(r_batch.runtime_cfg.n_ubatch <= r_batch.runtime_cfg.n_batch);

    // Loop mode/depth sensitivity on hop_count & sheaf_h1_obstructions
    TaskDemand simple;
    simple.hop_count = 1u;
    simple.sheaf_h1_obstructions = 0u;
    const auto r_s = route_request(hw, simple);

    TaskDemand hard;
    hard.hop_count = 4u;
    hard.sheaf_h1_obstructions = 3u;
    const auto r_h = route_request(hw, hard);
    CHECK(r_s.runtime_cfg.loop_mode == 0u);
    CHECK(r_s.runtime_cfg.loop_depth_k == 1u);
    CHECK(r_h.runtime_cfg.loop_mode == 2u);
    CHECK(r_h.runtime_cfg.loop_depth_k == 4u);
    CHECK(r_h.runtime_cfg.loop_depth_k > r_s.runtime_cfg.loop_depth_k);

    // KV quant hard invariant: never q4_k_m
    CHECK(r_s.runtime_cfg.kv_quant == "q8_0");
    CHECK(r_h.runtime_cfg.kv_quant == "q8_0");
    CHECK(r_h.runtime_cfg.kv_quant != "q4_k_m");

    // Demand exceeding local 131072 cap escalates to ZDR cloud or blocks
    {
        TaskDemand huge;
        huge.prompt_tokens = 140000u;
        huge.expected_output_tokens = 1024u;
        const auto r_blk = route_request(hw, huge);
        CHECK(!r_blk.admitted);
        CHECK(r_blk.refusal_reason == "NODATA:context-exceeds-local-cap");

        auto with_zdr = hw;
        with_zdr.has_zdr_cloud = true;
        const auto r_esc = route_request(with_zdr, huge);
        CHECK(r_esc.admitted);
        CHECK(r_esc.tier == BackendTier::CLOUD_ZDR);
        CHECK(r_esc.escalated_from_local == true);
    }

    // Demand growth decreases n_parallel safely within VRAM headroom
    {
        TaskDemand small_d;
        small_d.prompt_tokens = 512u;
        small_d.expected_output_tokens = 512u;
        TaskDemand big_d;
        big_d.prompt_tokens = 12000u;
        big_d.expected_output_tokens = 2000u;
        const auto rs = route_request(hw, small_d);
        const auto rb = route_request(hw, big_d);
        CHECK(rs.admitted && rb.admitted);
        CHECK(rs.runtime_cfg.n_parallel > rb.runtime_cfg.n_parallel);
    }

    // Single-field tamper sensitivity on decision_sha256
    {
        const auto orig = route_request(hw, simple);
        CHECK(orig.decision_sha256.size() == 64u);
        CHECK(orig.decision_sha256 == compute_decision_sha256(orig));

        auto tampered = orig;
        tampered.runtime_cfg.n_parallel += 1u;
        CHECK(compute_decision_sha256(tampered) != orig.decision_sha256);

        tampered = orig;
        tampered.runtime_cfg.kv_quant = "q4_k_m";
        CHECK(compute_decision_sha256(tampered) != orig.decision_sha256);

        tampered = orig;
        tampered.model_id += "-tampered";
        CHECK(compute_decision_sha256(tampered) != orig.decision_sha256);

        tampered = orig;
        tampered.escalated_from_local = !tampered.escalated_from_local;
        CHECK(compute_decision_sha256(tampered) != orig.decision_sha256);
    }
    return 0;
}

int test_quiet_hours_dev_mode_toggle() {
    // Explicit dev-mode on/off switch for working through quiet hours.
    HardwareTelemetry hw = make_daytime_hw();
    hw.local_hour = 23u;
    hw.sleep_window_override = false;
    hw.has_zdr_cloud = false;
    TaskDemand d;
    d.is_confidential_or_quarantined = true;

    const char * old_dev = std::getenv("CYBER_LLAMA_DEV_MODE");
    const char * old_file = std::getenv("CYBER_LLAMA_DEV_MODE_FILE");
    const bool had_dev = old_dev != nullptr;
    const bool had_file = old_file != nullptr;
    const std::string saved_dev = had_dev ? old_dev : "";
    const std::string saved_file = had_file ? old_file : "";

    unsetenv("CYBER_LLAMA_DEV_MODE");
    setenv("CYBER_LLAMA_DEV_MODE_FILE", absent_dev_file().c_str(), 1);
    CHECK(!cyber::router::quiet_hours_dev_mode_active());
    {
        const auto r = route_request(hw, d);
        CHECK(!r.admitted);
        CHECK(r.tier == BackendTier::BLOCKED_NODATA);
        CHECK(r.refusal_reason == "NODATA:local-model-forbidden-quiet-hours");
    }

    setenv("CYBER_LLAMA_DEV_MODE", "1", 1);
    CHECK(cyber::router::quiet_hours_dev_mode_active());
    {
        const auto r = route_request(hw, d);
        CHECK(r.admitted);
        CHECK(r.tier == BackendTier::CYBER_LLAMA_SMALL);
    }

    // Explicit env=0 forces dev mode off even if a state file says ON.
    setenv("CYBER_LLAMA_DEV_MODE", "0", 1);
    CHECK(!cyber::router::quiet_hours_dev_mode_active());
    {
        const auto r = route_request(hw, d);
        CHECK(!r.admitted);
        CHECK(r.refusal_reason == "NODATA:local-model-forbidden-quiet-hours");
    }

    if (had_dev) { setenv("CYBER_LLAMA_DEV_MODE", saved_dev.c_str(), 1); } else { unsetenv("CYBER_LLAMA_DEV_MODE"); }
    if (had_file) { setenv("CYBER_LLAMA_DEV_MODE_FILE", saved_file.c_str(), 1); } else { unsetenv("CYBER_LLAMA_DEV_MODE_FILE"); }
    return 0;
}

int test_cli_route_select_is_wired() {
    char a0[] = "cyber";
    char a1[] = "route";
    char a2[] = "select";
    char a3[] = "--hour";
    char a4[] = "14";
    char a5[] = "--json";
    char* argv[] = {a0, a1, a2, a3, a4, a5, nullptr};

    std::ostringstream captured;
    std::streambuf* const old_buf = std::cout.rdbuf(captured.rdbuf());
    bool handled = false;
    const int rc = cyber::cli::cmd_frontier_surface(6, argv, &handled);
    std::cout.rdbuf(old_buf);

    const std::string out = captured.str();
    CHECK(handled);
    CHECK(rc == 0);
    CHECK(out.find("\"verb\":\"route\"") != std::string::npos);
    CHECK(out.find("\"sub\":\"select\"") != std::string::npos);
    CHECK(out.find("\"decision_sha256\":\"") != std::string::npos);
    CHECK(out.find("\"runtime_cfg\":{") != std::string::npos);
    return 0;
}

/* ================= Plan 43 REQ-43-10/11 production wiring =================
 *
 * The hybrid router is evaluated on the real ModelRouter::choose() path.
 * Default is advisory: the winner and its receipt text are byte-identical to
 * rank().front() (the LEVI pattern). CYBER_HYBRID_ROUTER=1 applies it.
 */

int test_hybrid_router_production_wiring_100_tasks() {
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
    EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
    EnvGuard levi_env("CYBER_LEVI_ROUTER");

    dev_file_env.set(absent_dev_file());
    hour_env.set("14");

    cyber::control::ModelRouter router;
    CHECK(load_router(router, write_text_file("hybrid_wiring_providers.toml", kHybridProviders)));
    router.set_now(epoch_at_local_hour(14));

    cyber::control::RouteRequest req;
    req.task_class     = "chat";
    req.context_tokens = 128;

    cyber::router::reset_hybrid_route_telemetry_for_test();
    cyber::fleet::reset_levi_route_telemetry_for_test();

    const cyber::control::RouteChoice control = router.choose(req);
    const std::string                winner  = control.provider;
    bool                             deterministic = true;
    for (int i = 0; i < 100; ++i) {
        const cyber::control::RouteChoice choice = router.choose(req);
        if (choice.provider != winner) deterministic = false;
    }
    CHECK(deterministic);
    /* 100 production selections (plus the control) each evaluate the hybrid
     * router exactly once, and LEVI still runs on the same path. */
    CHECK(cyber::router::hybrid_route_call_count() == 101u);
    CHECK(cyber::fleet::levi_route_call_count() == 101u);

    const std::vector<cyber::control::RouteChoice> ranked = router.rank(req);
    CHECK(!ranked.empty());
    CHECK(control.provider == ranked.front().provider);
    CHECK(control.model == ranked.front().model);
    CHECK(control.reason == ranked.front().reason);
    CHECK(control.score == ranked.front().score);

    /* Advisory stays byte-identical even when the hybrid policy would prefer
     * another locality: at 23:00 it would route cloud, yet the default winner
     * is still exactly the pre-wiring rank winner. */
    hour_env.set("23");
    router.set_now(epoch_at_local_hour(23));
    const cyber::control::RouteChoice night = router.choose(req);
    const std::vector<cyber::control::RouteChoice> night_ranked = router.rank(req);
    CHECK(!night_ranked.empty());
    CHECK(night.provider == night_ranked.front().provider);
    CHECK(night.model == night_ranked.front().model);
    CHECK(night.reason == night_ranked.front().reason);
    return 0;
}

int test_enforced_quiet_hours_routes_cloud_or_typed_nodata() {
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
    EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
    EnvGuard levi_env("CYBER_LEVI_ROUTER");

    hybrid_env.set("1");
    hour_env.set("23");
    dev_file_env.set(absent_dev_file());

    cyber::control::ModelRouter router;
    CHECK(load_router(router, write_text_file("hybrid_quiet_providers.toml", kHybridProviders)));
    router.set_now(epoch_at_local_hour(23));

    cyber::control::RouteRequest req;
    req.task_class     = "chat";
    req.context_tokens = 128;

    cyber::router::reset_hybrid_route_telemetry_for_test();
    const cyber::control::RouteChoice cloud = router.choose(req);
    CHECK(cloud.ok());
    CHECK(cloud.provider == "opencode-go");
    CHECK(cyber::router::hybrid_route_last_tier() == "CLOUD_ZDR");
    CHECK(cyber::router::hybrid_route_last_reason().find("sleep-window") !=
          std::string::npos);

    /* No usable cloud route: the typed quiet-hours absence, never a local
     * wake and never a generic no-provider-fits. */
    router.mark_unavailable("opencode-go");
    const cyber::control::RouteChoice blocked = router.choose(req);
    CHECK(!blocked.ok());
    CHECK(blocked.provider.empty());
    CHECK(blocked.reason.rfind("NODATA:local-model-forbidden-quiet-hours", 0) == 0);
    CHECK(cyber::router::hybrid_route_last_tier() == "BLOCKED_NODATA");

    cyber::control::ModelRouter local_only;
    CHECK(load_router(local_only,
                      write_text_file("hybrid_quiet_local_only.toml", kHybridLocalOnly)));
    local_only.set_now(epoch_at_local_hour(23));
    const cyber::control::RouteChoice no_cloud = local_only.choose(req);
    CHECK(!no_cloud.ok());
    CHECK(no_cloud.reason.rfind("NODATA:local-model-forbidden-quiet-hours", 0) == 0);
    return 0;
}

int test_enforced_dev_mode_allows_local() {
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
    EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
    EnvGuard levi_env("CYBER_LEVI_ROUTER");
    EnvGuard sleep_env("CYBER_LLAMA_ALLOW_SLEEP_WINDOW");

    hybrid_env.set("1");
    hour_env.set("23");
    dev_env.set("1");
    dev_file_env.set(absent_dev_file());

    cyber::control::ModelRouter router;
    CHECK(load_router(router, write_text_file("hybrid_dev_lmstudio.toml", kHybridLmstudioOnly)));
    router.set_now(epoch_at_local_hour(23));

    cyber::control::RouteRequest req;
    req.task_class     = "chat";
    req.context_tokens = 128;

    cyber::router::reset_hybrid_route_telemetry_for_test();
    const cyber::control::RouteChoice local = router.choose(req);
    CHECK(local.ok());
    CHECK(local.provider == "lmstudio");
    CHECK(cyber::router::hybrid_route_last_tier() == "CYBER_LLAMA_SMALL");

    /* Without the dev toggle the same request is refused: the override is the
     * only reason local work is admitted through the quiet window. */
    dev_env.set("0");
    const cyber::control::RouteChoice blocked = router.choose(req);
    CHECK(!blocked.ok());
    CHECK(blocked.reason.rfind("NODATA:local-model-forbidden-quiet-hours", 0) == 0);
    return 0;
}

int test_enforced_unknown_quarantine_refused() {
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
    EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
    EnvGuard levi_env("CYBER_LEVI_ROUTER");

    hybrid_env.set("1");
    hour_env.set("23");
    dev_file_env.set(absent_dev_file());

    cyber::control::ModelRouter router;
    CHECK(load_router(router, write_text_file("hybrid_quarantine_providers.toml",
                                             kHybridProviders)));
    router.set_now(epoch_at_local_hour(23));

    cyber::control::RouteRequest req;
    req.task_class     = "chat";
    req.context_tokens = 128;
    req.data_class     = "UnknownQuarantine";

    /* Quiet hours + UnknownQuarantine: local is asleep and cloud egress is
     * denied by rights, so the answer is the typed quiet-hours block. */
    const cyber::control::RouteChoice night = router.choose(req);
    CHECK(!night.ok());
    CHECK(night.provider.empty());
    CHECK(night.reason.rfind("NODATA:local-model-forbidden-quiet-hours", 0) == 0);
    CHECK(night.reason.find("confidential") != std::string::npos);

    /* Daytime with no local route: the quarantine still forbids cloud. */
    hour_env.set("14");
    router.set_now(epoch_at_local_hour(14));
    router.mark_unavailable("cyber_llama");
    const cyber::control::RouteChoice day = router.choose(req);
    CHECK(!day.ok());
    CHECK(day.reason.rfind("NODATA:confidential-no-local-fit", 0) == 0);
    return 0;
}

int test_enforced_invalid_route_fails_closed() {
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
    EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
    EnvGuard levi_env("CYBER_LEVI_ROUTER");

    hybrid_env.set("1");
    hour_env.set("14");
    dev_file_env.set(absent_dev_file());

    cyber::control::ModelRouter router;
    CHECK(load_router(router, write_text_file("hybrid_invalid_providers.toml", kHybridProviders)));
    router.set_now(epoch_at_local_hour(14));

    cyber::control::RouteRequest huge;
    huge.task_class     = "chat";
    huge.context_tokens = 2'000'000; /* beyond both declared windows */

    cyber::router::reset_hybrid_route_telemetry_for_test();
    const cyber::control::RouteChoice choice = router.choose(huge);
    CHECK(!choice.ok());
    CHECK(choice.provider.empty());
    CHECK(choice.reason.rfind("NODATA:", 0) == 0);
    CHECK(cyber::router::hybrid_route_call_count() > 0u);
    return 0;
}

} // namespace

int main() {
    setenv("CYBER_LLAMA_DEV_MODE_FILE", absent_dev_file().c_str(), 1);
    unsetenv("CYBER_LLAMA_DEV_MODE");
    if (test_defaults_and_quiet_hours() != 0) return 1;
    if (test_fail_closed_retired_and_deprecated() != 0) return 1;
    if (test_sleep_window_and_confidential_gate() != 0) return 1;
    if (test_verifier_gated_escalation() != 0) return 1;
    if (test_differential_knobs_and_sha_tamper() != 0) return 1;
    if (test_quiet_hours_dev_mode_toggle() != 0) return 1;
    if (test_hybrid_router_production_wiring_100_tasks() != 0) return 1;
    if (test_enforced_quiet_hours_routes_cloud_or_typed_nodata() != 0) return 1;
    if (test_enforced_dev_mode_allows_local() != 0) return 1;
    if (test_enforced_unknown_quarantine_refused() != 0) return 1;
    if (test_enforced_invalid_route_fails_closed() != 0) return 1;
    if (test_cli_route_select_is_wired() != 0) return 1;
    std::printf("PASS test_hybrid_model_router (%d checks)\n", g_checks);
    return 0;
}
