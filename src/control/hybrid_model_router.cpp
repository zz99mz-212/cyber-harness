#include "cyber/hybrid_model_router.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>

namespace cyber::router {

namespace {

constexpr uint64_t kVramReserveBytes  = 512ULL * 1024ULL * 1024ULL;  // 512 MiB
constexpr uint32_t kMinCtx            = 4096u;
constexpr uint32_t kMaxCtx            = 131072u;
constexpr uint32_t kDefaultBatch      = 512u;
constexpr uint32_t kInteractiveUbatch = 256u;
constexpr uint32_t kMinLoopDepth      = 1u;
constexpr uint32_t kMaxLoopDepth      = 4u;
constexpr uint32_t kDefaultQuietStart = 21u;
constexpr uint32_t kDefaultQuietEnd   = 9u;
constexpr const char* kKvQuantDefault = "q8_0";

constexpr std::array<uint32_t, 6> kCtxBuckets = {
    4096u, 8192u, 16384u, 32768u, 65536u, 131072u
};
constexpr std::array<uint32_t, 4> kParallelBuckets = {
    1u, 2u, 4u, 8u
};

[[nodiscard]] std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char ch : s) {
        out.push_back(static_cast<char>(std::tolower(ch)));
    }
    return out;
}

[[nodiscard]] bool contains_ci(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) {
        return false;
    }
    const std::string h = to_lower_ascii(haystack);
    const std::string n = to_lower_ascii(needle);
    return h.find(n) != std::string::npos;
}

[[nodiscard]] bool is_subq_token(std::string_view s) {
    return contains_ci(s, "subq");
}

[[nodiscard]] bool is_lmstudio_token(std::string_view s) {
    return contains_ci(s, "lmstudio") ||
           contains_ci(s, "lm-studio") ||
           contains_ci(s, "lm_studio");
}

[[nodiscard]] bool is_auto_or_local_request(std::string_view req) {
    if (req.empty()) {
        return true;
    }
    const std::string lower = to_lower_ascii(req);
    return lower == "auto" ||
           lower == "local" ||
           lower == "cyber-llama" ||
           lower == "cyber_llama" ||
           lower == "cyberllama";
}

[[nodiscard]] uint64_t safe_vram_budget(uint64_t vram_total_bytes,
                                        uint64_t vram_free_bytes) noexcept {
    uint64_t effective_free = vram_free_bytes;
    if (vram_total_bytes > 0u) {
        effective_free = std::min(effective_free, vram_total_bytes);
    }
    if (effective_free <= kVramReserveBytes) {
        return 0u;
    }
    // Overflow-safe computation of floor(effective_free * 0.88) == floor(effective_free * 22 / 25).
    const uint64_t pct_88 = (effective_free / 25u) * 22u + ((effective_free % 25u) * 22u) / 25u;
    const uint64_t minus_reserve = effective_free - kVramReserveBytes;
    return std::min(pct_88, minus_reserve);
}

[[nodiscard]] uint64_t saturating_add_u64(uint64_t a, uint64_t b) noexcept {
    if (std::numeric_limits<uint64_t>::max() - a < b) {
        return std::numeric_limits<uint64_t>::max();
    }
    return a + b;
}

[[nodiscard]] uint32_t next_pow2_ctx_bucket(uint64_t tokens) noexcept {
    for (uint32_t bucket : kCtxBuckets) {
        if (tokens <= static_cast<uint64_t>(bucket)) {
            return bucket;
        }
    }
    return kMaxCtx;
}

[[nodiscard]] DynamicRuntimeConfig build_base_runtime_cfg(const HardwareTelemetry& hw,
                                                          const TaskDemand&        demand) {
    DynamicRuntimeConfig cfg;
    cfg.n_ctx           = kMinCtx;
    cfg.n_batch         = kDefaultBatch;
    cfg.n_ubatch        = demand.is_interactive ? kInteractiveUbatch : kDefaultBatch;
    cfg.n_parallel      = 0u;
    cfg.kv_quant        = kKvQuantDefault;
    cfg.prefill_threads = std::max(1u, hw.physical_cores);
    const uint32_t raw_ccx = (hw.ccx_cores == 0u) ? cfg.prefill_threads : hw.ccx_cores;
    cfg.decode_threads  = std::clamp(raw_ccx, 1u, cfg.prefill_threads);
    cfg.loop_mode       = 0u;
    cfg.loop_depth_k    = kMinLoopDepth;
    cfg.flash_attn      = true;
    cfg.kv_unified      = true;
    cfg.endpoint.clear();
    return cfg;
}

void dial_loop_params(DynamicRuntimeConfig& cfg,
                      const TaskDemand&     demand,
                      bool                  verifier_retry_local) noexcept {
    uint32_t depth = kMinLoopDepth;
    uint32_t mode  = 0u;

    if (demand.hop_count >= 2u) {
        depth += 1u;
        mode = std::max(mode, 1u);
    }
    if (demand.hop_count >= 4u) {
        depth += 1u;
        mode = std::max(mode, 2u);
    }
    if (demand.sheaf_h1_obstructions >= 1u) {
        depth += 1u;
        mode = std::max(mode, 1u);
    }
    if (demand.sheaf_h1_obstructions >= 2u) {
        mode = std::max(mode, 2u);
    }
    if (demand.sheaf_h1_obstructions >= 3u) {
        depth += 1u;
    }

    if (verifier_retry_local) {
        depth = std::max(depth + 1u, 2u);
        mode = (mode == 0u) ? 1u : 2u;
    }

    cfg.loop_mode    = mode;
    cfg.loop_depth_k = std::clamp(depth, kMinLoopDepth, kMaxLoopDepth);
}

struct LocalFitResult {
    bool                 fits = false;
    std::string          reason;
    DynamicRuntimeConfig cfg;
};

[[nodiscard]] LocalFitResult evaluate_local_fit(const HardwareTelemetry& hw,
                                                const TaskDemand&        demand) {
    LocalFitResult res;
    res.cfg = build_base_runtime_cfg(hw, demand);
    res.cfg.endpoint = hw.cyber_llama_endpoint;

    /* A caller that already ranked the local candidate (ModelRouter checks
     * window, lease, capability and privacy gates) owns the feasibility
     * receipt. Trust it instead of inventing VRAM numbers here. */
    if (hw.local_fit_known) {
        if (!hw.local_fits) {
            res.reason = "NODATA:local-router-ineligible";
            return res;
        }
        res.cfg.n_parallel = 1u;
        res.fits           = true;
        return res;
    }

    const uint64_t demand_tokens = saturating_add_u64(
        static_cast<uint64_t>(demand.prompt_tokens),
        static_cast<uint64_t>(demand.expected_output_tokens));

    if (demand_tokens > static_cast<uint64_t>(kMaxCtx)) {
        res.reason = "NODATA:context-exceeds-local-cap";
        return res;
    }

    const uint64_t budget = safe_vram_budget(hw.vram_total_bytes, hw.vram_free_bytes);
    if (budget == 0u) {
        res.reason = "NODATA:insufficient-vram-for-local";
        return res;
    }

    if (hw.model_weights_bytes == 0u) {
        res.reason = "NODATA:missing-model-weights-telemetry";
        return res;
    }

    if (budget <= hw.model_weights_bytes) {
        res.reason = "NODATA:insufficient-vram-for-local";
        return res;
    }

    const uint64_t avail_kv = budget - hw.model_weights_bytes;
    const uint32_t slot_ctx = next_pow2_ctx_bucket(
        std::max<uint64_t>(static_cast<uint64_t>(kMinCtx), demand_tokens));

    if (hw.kv_bytes_per_token == 0u) {
        // Without per-token KV cost telemetry, refuse speculative context expansion.
        if (slot_ctx > kMinCtx) {
            res.reason = "NODATA:missing-kv-telemetry";
            return res;
        }
        res.cfg.n_ctx      = kMinCtx;
        res.cfg.n_parallel = 1u;
        res.fits           = true;
        return res;
    }

    const uint64_t max_tokens_by_vram = avail_kv / hw.kv_bytes_per_token;
    if (max_tokens_by_vram < static_cast<uint64_t>(slot_ctx)) {
        res.reason = "NODATA:insufficient-vram-for-local";
        return res;
    }

    uint32_t chosen_ctx = kMinCtx;
    for (uint32_t bucket : kCtxBuckets) {
        if (static_cast<uint64_t>(bucket) <= max_tokens_by_vram) {
            chosen_ctx = bucket;
        }
    }
    if (chosen_ctx < slot_ctx) {
        res.reason = "NODATA:insufficient-vram-for-local";
        return res;
    }

    const uint32_t slots_raw = chosen_ctx / slot_ctx;
    uint32_t chosen_parallel = 1u;
    for (uint32_t p : kParallelBuckets) {
        if (p <= slots_raw) {
            chosen_parallel = p;
        }
    }

    res.cfg.n_ctx      = chosen_ctx;
    res.cfg.n_parallel = chosen_parallel;
    res.fits           = true;
    return res;
}

void append_lp_field(std::string& out, std::string_view value) {
    const uint64_t n = static_cast<uint64_t>(value.size());
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((n >> shift) & 0xFFu));
    }
    out.append(value.data(), value.size());
}

void append_lp_u64(std::string& out, uint64_t value) {
    append_lp_field(out, std::to_string(value));
}

void append_lp_bool(std::string& out, bool value) {
    append_lp_field(out, value ? "1" : "0");
}

[[nodiscard]] RoutingDecision finalize(RoutingDecision d) {
    // Hard invariant: never allow blocked KV quantization.
    if (d.runtime_cfg.kv_quant != kKvQuantDefault) {
        d.runtime_cfg.kv_quant = kKvQuantDefault;
    }
    if (d.runtime_cfg.n_ubatch > d.runtime_cfg.n_batch) {
        d.runtime_cfg.n_ubatch = d.runtime_cfg.n_batch;
    }
    if (!d.admitted) {
        d.tier = BackendTier::BLOCKED_NODATA;
        d.runtime_cfg.n_parallel = 0u;
    }
    d.decision_sha256 = compute_decision_sha256(d);
    return d;
}

[[nodiscard]] RoutingDecision make_blocked(const HardwareTelemetry& hw,
                                           const TaskDemand&        demand,
                                           std::string_view         refusal_reason,
                                           std::string_view         rationale) {
    RoutingDecision d;
    d.admitted             = false;
    d.tier                 = BackendTier::BLOCKED_NODATA;
    d.refusal_reason       = std::string(refusal_reason);
    d.escalated_from_local = false;
    d.rationale            = std::string(rationale);
    d.runtime_cfg          = build_base_runtime_cfg(hw, demand);
    d.runtime_cfg.n_parallel = 0u;
    d.runtime_cfg.endpoint.clear();
    return finalize(std::move(d));
}

[[nodiscard]] RoutingDecision make_cloud_zdr(const HardwareTelemetry& hw,
                                             const TaskDemand&        demand,
                                             bool                     escalated_from_local,
                                             std::string_view         rationale) {
    RoutingDecision d;
    d.admitted             = true;
    d.tier                 = BackendTier::CLOUD_ZDR;
    d.provider_name        = hw.cloud_provider_name.empty() ? "cloud-zdr" : hw.cloud_provider_name;
    d.endpoint.clear();
    d.model_id             = "cloud-zdr";
    d.escalated_from_local = escalated_from_local;
    d.rationale            = std::string(rationale);
    d.runtime_cfg          = build_base_runtime_cfg(hw, demand);
    d.runtime_cfg.n_parallel = 0u;
    d.runtime_cfg.endpoint.clear();
    dial_loop_params(d.runtime_cfg, demand, false);
    return finalize(std::move(d));
}

[[nodiscard]] RoutingDecision make_local(BackendTier                 tier,
                                         const HardwareTelemetry&    hw,
                                         const TaskDemand&           demand,
                                         const DynamicRuntimeConfig& cfg,
                                         std::string_view            model_id,
                                         bool                        verifier_retry_local,
                                         std::string_view            rationale) {
    RoutingDecision d;
    d.admitted             = true;
    d.tier                 = tier;
    d.provider_name        = "cyber-llama";
    d.endpoint             = hw.cyber_llama_endpoint;
    d.model_id             = std::string(model_id);
    d.escalated_from_local = false;
    d.rationale            = std::string(rationale);
    d.runtime_cfg          = cfg;
    d.runtime_cfg.endpoint = hw.cyber_llama_endpoint;
    d.runtime_cfg.kv_quant = kKvQuantDefault;
    dial_loop_params(d.runtime_cfg, demand, verifier_retry_local);
    return finalize(std::move(d));
}

} // namespace

std::string_view to_string(BackendTier tier) noexcept {
    switch (tier) {
        case BackendTier::CYBER_LLAMA_SMALL: return "CYBER_LLAMA_SMALL";
        case BackendTier::CYBER_LLAMA_LARGE: return "CYBER_LLAMA_LARGE";
        case BackendTier::CLOUD_ZDR:         return "CLOUD_ZDR";
        case BackendTier::BLOCKED_NODATA:    return "BLOCKED_NODATA";
    }
    return "BLOCKED_NODATA";
}

bool is_quiet_hours_local(uint32_t local_hour,
                          uint32_t start_hour,
                          uint32_t end_hour) noexcept {
    if (local_hour >= 24u || start_hour >= 24u || end_hour >= 24u) {
        return true; // Invalid clock/window fails closed as quiet.
    }
    if (start_hour == end_hour) {
        return false;
    }
    if (start_hour < end_hour) {
        return local_hour >= start_hour && local_hour < end_hour;
    }
    // Midnight-wrap window (e.g., [21, 9)).
    return local_hour >= start_hour || local_hour < end_hour;
}

namespace {

bool dev_mode_token_truthy(std::string token) {
    token = to_lower_ascii(token);
    size_t a = 0;
    size_t b = token.size();
    while (a < b && std::isspace(static_cast<unsigned char>(token[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(token[b - 1]))) --b;
    token = token.substr(a, b - a);
    return token == "1" || token == "on" || token == "true" || token == "yes";
}

bool dev_mode_file_on() {
    std::string path;
    if (const char * env_path = std::getenv("CYBER_LLAMA_DEV_MODE_FILE")) {
        if (env_path[0] != '\0') path = env_path;
    }
    if (path.empty()) {
        const char * home = std::getenv("HOME");
        if (!home || home[0] == '\0') return false;
        path = std::string(home) + "/.config/cyber-llama/dev_mode";
    }
    std::ifstream f(path);
    if (!f.good()) return false;
    std::string line;
    if (!std::getline(f, line)) return false;
    const size_t sp = line.find_first_of(" \t\r\n");
    if (sp != std::string::npos) line.resize(sp);
    return dev_mode_token_truthy(line);
}

} // namespace

bool quiet_hours_dev_mode_active() noexcept {
    if (const char * raw = std::getenv("CYBER_LLAMA_DEV_MODE")) {
        if (raw[0] != '\0') {
            return dev_mode_token_truthy(raw);
        }
    }
    return dev_mode_file_on();
}

namespace {

std::atomic<uint64_t> g_hybrid_route_calls{0};
std::mutex            g_hybrid_route_mu;
std::string           g_hybrid_last_tier{"NODATA:not-routed"};
std::string           g_hybrid_last_reason{"NODATA:not-routed"};

void record_hybrid_route(const RoutingDecision& decision) {
    g_hybrid_route_calls.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lock(g_hybrid_route_mu);
    g_hybrid_last_tier   = std::string(to_string(decision.tier));
    g_hybrid_last_reason = decision.admitted ? decision.rationale
                                            : decision.refusal_reason;
}

} // namespace

bool hybrid_route_enforcement_enabled() noexcept {
    const char* raw = std::getenv("CYBER_HYBRID_ROUTER");
    if (raw == nullptr || raw[0] == '\0') return false;
    std::string value(raw);
    for (char& c : value) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return value == "1" || value == "on" || value == "true" || value == "enforce";
}

uint64_t hybrid_route_call_count() noexcept {
    return g_hybrid_route_calls.load(std::memory_order_relaxed);
}

void reset_hybrid_route_telemetry_for_test() noexcept {
    g_hybrid_route_calls.store(0, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lock(g_hybrid_route_mu);
    g_hybrid_last_tier   = "NODATA:not-routed";
    g_hybrid_last_reason = "NODATA:not-routed";
}

std::string hybrid_route_last_tier() {
    std::lock_guard<std::mutex> lock(g_hybrid_route_mu);
    return g_hybrid_last_tier;
}

std::string hybrid_route_last_reason() {
    std::lock_guard<std::mutex> lock(g_hybrid_route_mu);
    return g_hybrid_last_reason;
}


std::string compute_decision_sha256(const RoutingDecision& d) {
    std::string buf;
    buf.reserve(512u);
    append_lp_bool(buf, d.admitted);
    append_lp_field(buf, to_string(d.tier));
    append_lp_field(buf, d.provider_name);
    append_lp_field(buf, d.endpoint);
    append_lp_field(buf, d.model_id);
    append_lp_field(buf, d.refusal_reason);
    append_lp_bool(buf, d.escalated_from_local);
    append_lp_field(buf, d.rationale);
    append_lp_u64(buf, d.runtime_cfg.n_ctx);
    append_lp_u64(buf, d.runtime_cfg.n_batch);
    append_lp_u64(buf, d.runtime_cfg.n_ubatch);
    append_lp_u64(buf, d.runtime_cfg.n_parallel);
    append_lp_field(buf, d.runtime_cfg.kv_quant);
    append_lp_u64(buf, d.runtime_cfg.decode_threads);
    append_lp_u64(buf, d.runtime_cfg.prefill_threads);
    append_lp_u64(buf, d.runtime_cfg.loop_mode);
    append_lp_u64(buf, d.runtime_cfg.loop_depth_k);
    append_lp_bool(buf, d.runtime_cfg.flash_attn);
    append_lp_bool(buf, d.runtime_cfg.kv_unified);
    append_lp_field(buf, d.runtime_cfg.endpoint);
    return cyber::core::sha256_hex(buf);
}

namespace {

[[nodiscard]] RoutingDecision route_request_impl(const HardwareTelemetry& hw,
                                                 const TaskDemand&        demand) {
    // 1. Hard fail-closed checks on explicitly requested provider.
    if (is_subq_token(demand.requested_provider)) {
        return make_blocked(hw, demand,
                            "NODATA:provider-retired:subq",
                            "SubQ provider is retired and blocked fail-closed");
    }
    if (is_lmstudio_token(demand.requested_provider)) {
        return make_blocked(hw, demand,
                            "NODATA:provider-deprecated-use-cyber-llama",
                            "LM Studio provider is deprecated; use cyber-llama (ABI v7)");
    }

    const bool cloud_is_subq = is_subq_token(hw.cloud_provider_name);
    const bool cloud_is_lmstudio = is_lmstudio_token(hw.cloud_provider_name);
    const bool cloud_zdr_ok = hw.has_zdr_cloud &&
                              !demand.is_confidential_or_quarantined &&
                              !cloud_is_subq &&
                              !cloud_is_lmstudio;

    // 2. Explicit non-local provider request must pass confidential + ZDR gates.
    if (!is_auto_or_local_request(demand.requested_provider)) {
        if (demand.is_confidential_or_quarantined) {
            return make_blocked(hw, demand,
                                "NODATA:confidential-cloud-egress-forbidden",
                                "Confidential or quarantined task cannot leave to cloud");
        }
        if (!hw.has_zdr_cloud) {
            return make_blocked(hw, demand,
                                "NODATA:cloud-zdr-required",
                                "Requested cloud provider lacks ZDR hard-gate attestation");
        }
        if (cloud_is_subq) {
            return make_blocked(hw, demand,
                                "NODATA:provider-retired:subq",
                                "Configured cloud provider SubQ is retired");
        }
        if (cloud_is_lmstudio) {
            return make_blocked(hw, demand,
                                "NODATA:provider-deprecated-use-cyber-llama",
                                "Configured cloud provider LM Studio is deprecated");
        }
        if (!hw.cloud_provider_name.empty() &&
            to_lower_ascii(demand.requested_provider) != to_lower_ascii(hw.cloud_provider_name)) {
            return make_blocked(hw, demand,
                                "NODATA:requested-provider-unavailable",
                                "Requested cloud provider does not match attested ZDR provider");
        }
        return make_cloud_zdr(hw, demand, false,
                              "Explicit ZDR cloud provider request admitted");
    }

    // 3. Reject retired or deprecated endpoints wired into local telemetry.
    if (is_subq_token(hw.cyber_llama_endpoint)) {
        return make_blocked(hw, demand,
                            "NODATA:provider-retired:subq",
                            "Local endpoint points to retired SubQ provider");
    }
    if (is_lmstudio_token(hw.cyber_llama_endpoint)) {
        return make_blocked(hw, demand,
                            "NODATA:provider-deprecated-use-cyber-llama",
                            "Local endpoint points to deprecated LM Studio; use cyber-llama");
    }

    // 4. Local quiet/sleep window gate ([21:00, 09:00) local time).
    //    Explicit per-request override or the quiet-hours dev-mode toggle admits
    //    local work through the night (auditable via reason/decision hash).
    const bool sleep_override = hw.sleep_window_override || quiet_hours_dev_mode_active();
    if (is_quiet_hours_local(hw.local_hour, kDefaultQuietStart, kDefaultQuietEnd) &&
        !sleep_override) {
        if (cloud_zdr_ok) {
            return make_cloud_zdr(
                hw, demand, false,
                "sleep-window fallback to CLOUD_ZDR (cyber-llama blocked during quiet hours 21:00-09:00)");
        }
        const std::string why = demand.is_confidential_or_quarantined
            ? "cyber-llama blocked during quiet hours 21:00-09:00 and confidential data cannot use cloud"
            : "cyber-llama blocked during quiet hours 21:00-09:00 and no eligible ZDR cloud fallback";
        return make_blocked(hw, demand,
                            "NODATA:local-model-forbidden-quiet-hours",
                            why);
    }

    // 5. Evaluate local cyber-llama endpoint and VRAM headroom.
    const bool local_endpoint_ok = !hw.cyber_llama_endpoint.empty();
    const LocalFitResult fit = evaluate_local_fit(hw, demand);
    const bool small_ready = local_endpoint_ok && !hw.local_small_model.empty() && fit.fits;
    const bool large_ready = local_endpoint_ok && !hw.local_large_model.empty() && fit.fits;
    const bool verifier_failed = demand.prev_verifier_ran && !demand.prev_verifier_passed;

    // 6. Verifier-gated escalation path.
    if (verifier_failed) {
        if (large_ready) {
            return make_local(BackendTier::CYBER_LLAMA_LARGE, hw, demand, fit.cfg,
                              hw.local_large_model, false,
                              "Verifier failed on prior attempt; escalated to CYBER_LLAMA_LARGE");
        }
        if (cloud_zdr_ok) {
            return make_cloud_zdr(
                hw, demand, true,
                "Verifier failed and CYBER_LLAMA_LARGE unavailable/unfit; escalated from local to CLOUD_ZDR");
        }
        if (small_ready) {
            return make_local(
                BackendTier::CYBER_LLAMA_SMALL, hw, demand, fit.cfg,
                hw.local_small_model, true,
                "Verifier failed; retrying CYBER_LLAMA_SMALL with elevated loop_depth_k");
        }
        if (demand.is_confidential_or_quarantined) {
            return make_blocked(hw, demand,
                                "NODATA:confidential-no-local-fit",
                                "Verifier failed, local cyber-llama unavailable/unfit, and confidential data cannot leave to cloud");
        }
        if (!local_endpoint_ok) {
            return make_blocked(hw, demand,
                                "NODATA:cyber-llama-endpoint-missing",
                                "cyber-llama endpoint is empty and no eligible ZDR cloud fallback");
        }
        if (!hw.has_zdr_cloud && !fit.reason.empty()) {
            return make_blocked(hw, demand,
                                fit.reason,
                                "Verifier failed, local cyber-llama does not fit VRAM, and ZDR cloud is unavailable");
        }
        return make_blocked(hw, demand,
                            fit.reason.empty() ? "NODATA:no-local-model-configured" : fit.reason,
                            "Verifier failed and neither local cyber-llama nor ZDR cloud is eligible");
    }

    // 7. Normal path: prefer CYBER_LLAMA_SMALL first, then LARGE, then CLOUD_ZDR.
    if (small_ready) {
        return make_local(BackendTier::CYBER_LLAMA_SMALL, hw, demand, fit.cfg,
                          hw.local_small_model, false,
                          "Admitted on local cyber-llama small tier");
    }
    if (large_ready) {
        return make_local(BackendTier::CYBER_LLAMA_LARGE, hw, demand, fit.cfg,
                          hw.local_large_model, false,
                          "Small model unconfigured; admitted on local cyber-llama large tier");
    }
    if (cloud_zdr_ok) {
        return make_cloud_zdr(
            hw, demand, true,
            "Local cyber-llama unavailable or VRAM-insufficient; escalated to CLOUD_ZDR");
    }

    if (demand.is_confidential_or_quarantined) {
        return make_blocked(hw, demand,
                            "NODATA:confidential-no-local-fit",
                            "Confidential or quarantined task cannot leave to cloud and local cyber-llama is ineligible");
    }
    if (!local_endpoint_ok) {
        return make_blocked(hw, demand,
                            "NODATA:cyber-llama-endpoint-missing",
                            "cyber-llama endpoint is empty and no eligible ZDR cloud fallback");
    }
    if (!fit.fits && !fit.reason.empty()) {
        return make_blocked(hw, demand,
                            fit.reason,
                            "Local cyber-llama cannot fit VRAM/context and no eligible ZDR cloud fallback");
    }
    return make_blocked(hw, demand,
                        "NODATA:no-local-model-configured",
                        "No local cyber-llama model configured and no eligible ZDR cloud fallback");
}

} // namespace

RoutingDecision route_request(const HardwareTelemetry& hw,
                              const TaskDemand&        demand) {
    const RoutingDecision decision = route_request_impl(hw, demand);
    record_hybrid_route(decision);
    return decision;
}

} // namespace cyber::router
