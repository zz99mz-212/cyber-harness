#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace cyber::router {

enum class BackendTier {
    CYBER_LLAMA_SMALL,
    CYBER_LLAMA_LARGE,
    CLOUD_ZDR,
    BLOCKED_NODATA,
};

struct HardwareTelemetry {
    uint64_t    vram_total_bytes      = 0;
    uint64_t    vram_free_bytes       = 0;
    uint64_t    ram_free_bytes        = 0;
    uint32_t    physical_cores        = 8;
    uint32_t    ccx_cores             = 4;
    uint32_t    local_hour            = 12;
    bool        sleep_window_override = false;
    std::string cyber_llama_endpoint  = "http://127.0.0.1:8080/v1";
    bool        has_zdr_cloud         = false;
    std::string cloud_provider_name;
    std::string local_small_model;
    std::string local_large_model;
    uint64_t    model_weights_bytes   = 0;
    uint64_t    kv_bytes_per_token    = 0;
    /* Caller-observed local feasibility (e.g. ModelRouter already ranked the
     * local candidate as fitting its window and capabilities). When
     * local_fit_known is true the VRAM/weights heuristics are not consulted:
     * the observation is the receipt, so no telemetry is invented. */
    bool        local_fit_known      = false;
    bool        local_fits           = false;
};

struct TaskDemand {
    uint32_t    prompt_tokens                  = 0;
    uint32_t    expected_output_tokens         = 0;
    uint32_t    hop_count                      = 0;
    uint32_t    sheaf_h1_obstructions          = 0;
    bool        prev_verifier_passed           = false;
    bool        prev_verifier_ran              = false;
    double      prev_confidence                = 0.0;
    bool        is_confidential_or_quarantined = false;
    bool        is_interactive                 = true;
    std::string requested_provider;
};

struct DynamicRuntimeConfig {
    uint32_t    n_ctx           = 4096;
    uint32_t    n_batch         = 512;
    uint32_t    n_ubatch        = 512;
    uint32_t    n_parallel      = 0;
    std::string kv_quant        = "q8_0";  // NEVER "q4_k_m" (blocked per Plan 36)
    uint32_t    decode_threads  = 4;
    uint32_t    prefill_threads = 8;
    uint32_t    loop_mode       = 0;       // 0=off, 1=banach, 2=rk2
    uint32_t    loop_depth_k    = 1;       // [1, 4]
    bool        flash_attn      = true;
    bool        kv_unified      = true;
    std::string endpoint;
};

struct RoutingDecision {
    bool                 admitted             = false;
    BackendTier          tier                 = BackendTier::BLOCKED_NODATA;
    std::string          provider_name;
    std::string          endpoint;
    std::string          model_id;
    std::string          refusal_reason;
    bool                 escalated_from_local = false;
    std::string          rationale;
    DynamicRuntimeConfig runtime_cfg;
    std::string          decision_sha256;
};

[[nodiscard]] std::string_view to_string(BackendTier tier) noexcept;

// Returns true when local_hour falls inside [start_hour, end_hour) on a 24-hour clock
// (midnight-wrap safe). Out-of-range hours (>= 24) fail closed as quiet (true).
[[nodiscard]] bool is_quiet_hours_local(uint32_t local_hour,
                                        uint32_t start_hour = 21u,
                                        uint32_t end_hour   = 9u) noexcept;

// Quiet-hours development toggle (on/off switch for working on the model
// through the night). Reads CYBER_LLAMA_DEV_MODE (1|on|true|yes; explicit 0/off
// wins) or the state file written by scripts/cyber_llama_dev_mode.sh
// (CYBER_LLAMA_DEV_MODE_FILE, default $HOME/.config/cyber-llama/dev_mode).
// Fail-closed (false) when unset and the state file is OFF/absent.
[[nodiscard]] bool quiet_hours_dev_mode_active() noexcept;

/* Production-wiring telemetry (Plan 43 REQ-43-10/11). route_request() is
 * evaluated on every ModelRouter::choose() selection. Enforcement is opt-in
 * (CYBER_HYBRID_ROUTER=1|on|true|enforce); the default is advisory and never
 * reorders, drops or rewrites a route. */
[[nodiscard]] bool hybrid_route_enforcement_enabled() noexcept;
[[nodiscard]] uint64_t hybrid_route_call_count() noexcept;
void reset_hybrid_route_telemetry_for_test() noexcept;
[[nodiscard]] std::string hybrid_route_last_tier();
[[nodiscard]] std::string hybrid_route_last_reason();

// Computes canonical length-prefixed SHA-256 hex digest over all routing decision fields.
[[nodiscard]] std::string compute_decision_sha256(const RoutingDecision& decision);

// Routes a task demand to local cyber-llama (ABI v7 / http://127.0.0.1:8080/v1),
// ZDR cloud fallback, or typed fail-closed BLOCKED_NODATA.
[[nodiscard]] RoutingDecision route_request(const HardwareTelemetry& hw,
                                            const TaskDemand&        demand);

} // namespace cyber::router
