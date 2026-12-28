#pragma once

/*
 * cyber::tune - per-(provider, model) adaptive dialing for parallel sessions.
 *
 * The harness may run many sessions at once across providers and models.  A
 * static "max parallel calls" is wrong for every one of them at some point:
 * a local LM Studio server saturates on one model while a cloud API tolerates
 * far more.  This module keeps one small state record per (provider, model)
 * and adjusts the dials from observed outcomes with an AIMD (additive
 * increase / multiplicative decrease) policy.
 *
 * Policy (deterministic, documented, bounded):
 *
 *   concurrency_limit
 *     - starts at kMinConcurrency (1), never below it, capped by
 *       kMaxConcurrency (32);
 *     - a successful outcome whose latency is at or below kLatencyTargetMs
 *       adds one (additive increase);
 *     - a timeout, a rate-limit (HTTP 429) or any other error halves it
 *       (multiplicative decrease), floor kMinConcurrency;
 *     - a timeout or rate-limit additionally opens a cooldown window of
 *       kCooldownMs during which admission is refused.
 *
 *   max_tokens
 *     - starts at kDefaultMaxTokens (2048), bounded to
 *       [kMinMaxTokens (256), kMaxMaxTokens (65536)];
 *     - a truncated outcome doubles it (bounded).
 *
 *   batch_size
 *     - starts at 1, bounded by kMaxBatchSize (64);
 *     - a successful outcome whose smoothed throughput is at least
 *       kBatchRaiseTokensPerS adds one.
 *
 *   context_fraction
 *     - context_tokens / context_budget, clamped to [0, 1], kept as a
 *       high-water mark with the corresponding token count.
 *
 *   ewma latency / tokens-per-second / success / error
 *     - exponentially weighted moving averages with kEwmaAlpha (0.3); the
 *       first sample seeds the average.
 *
 * Quiet hours: a local provider (LM Studio and friends) is refused with
 * "NODATA:local-model-forbidden-quiet-hours" and concurrency 0.  Cloud
 * providers (SubQ and other free providers) are unaffected.
 *
 * Determinism: the state map is ordered by (provider, model); the JSON
 * encoding has a fixed key order and shortest round-trip decimals.  Given the
 * same outcome stream and clock the output is byte-identical.
 *
 * No external dependencies and no global clock are required: the clock can be
 * injected with set_now_ns() for tests; otherwise a steady monotonic clock is
 * used.
 */

#include "cyber/adaptive_intelligence_tuner.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace cyber::tune {

class TunableRegistry;

/* ------------------------------------------------------------------ */
/* Bounds and policy constants (documented above)                      */
/* ------------------------------------------------------------------ */

inline constexpr uint32_t kMinConcurrency       = 1;
inline constexpr uint32_t kMaxConcurrency       = 32;
inline constexpr uint32_t kMaxBatchSize         = 64;
inline constexpr uint32_t kDefaultMaxTokens     = 2048;
inline constexpr uint32_t kMinMaxTokens         = 256;
inline constexpr uint32_t kMaxMaxTokens         = 65536;
inline constexpr uint64_t kCooldownMs           = 5000;
inline constexpr double   kLatencyTargetMs      = 2000.0;
inline constexpr double   kBatchRaiseTokensPerS = 200.0;
inline constexpr double   kEwmaAlpha            = 0.3;

/* "NODATA:local-model-forbidden-quiet-hours" when a local provider is
 * requested during quiet hours. */
inline constexpr const char* kLocalQuietHoursRefusal =
    "NODATA:local-model-forbidden-quiet-hours";
inline constexpr const char* kCooldownRefusal = "NODATA:cooldown";
inline constexpr const char* kNoObservations   = "NODATA:no-observations";

/* True for providers that run a model on this machine (LM Studio, Ollama,
 * llama.cpp, ...).  Matching is case-insensitive on the provider id.  SubQ
 * and other cloud providers are not local. */
bool is_local_provider(std::string_view provider) noexcept;

/* ------------------------------------------------------------------ */
/* Observations and state                                              */
/* ------------------------------------------------------------------ */

struct ModelOutcome {
    std::string provider, model;
    bool        ok           = false;
    bool        timeout      = false;
    bool        rate_limited = false;
    bool        truncated    = false;
    double      latency_ms   = 0.0;
    double      tokens_in    = 0.0; /* prompt tokens as reported */
    double      tokens_out   = 0.0; /* completion tokens */
    /* Prompt-cache hits, reported SEPARATELY.  A cached token was still part
     * of the prompt count the provider billed or reported; it is never
     * silently subtracted from (or added to) tokens_in. */
    double      tokens_cached = 0.0;
    double      cost         = 0.0;
    uint64_t    context_tokens = 0;
    uint64_t    context_budget = 0;
    uint64_t    ts_ns          = 0; /* 0 => use the tuner clock */
};

/* One dial's admissible range.  min/max/floor come from the tunables registry
 * when declared (model_tuner.<knob>.min/.max/.floor); otherwise the compiled
 * defaults above apply.  floor is an absolute lower bound: no proposal is
 * ever below it, even when min is smaller. */
struct KnobBounds {
    std::string name;
    double      min     = 0.0;
    double      max     = 0.0;
    double      floor   = 0.0;
    bool        declared = false;
};

/* The three AIMD dial names accepted by set_knob_bounds/knob_bounds. */
inline constexpr const char* kKnobConcurrency = "concurrency";
inline constexpr const char* kKnobBatchSize   = "batch_size";
inline constexpr const char* kKnobMaxTokens   = "max_tokens";

struct ModelState {
    std::string provider, model;
    double      ewma_latency_ms   = 0.0;
    double      ewma_tokens_per_s = 0.0;
    double      success_rate      = 0.0; /* EWMA of ok        */
    double      error_rate        = 0.0; /* EWMA of not-ok    */
    uint32_t    concurrency_limit = kMinConcurrency;
    uint32_t    batch_size        = 1;
    uint32_t    max_tokens        = kDefaultMaxTokens;
    double      context_fraction  = 0.0; /* high-water mark */
    uint64_t    context_tokens_high_water = 0;
    uint64_t    cooldown_until_ns = 0;
    uint64_t    observations     = 0;
    uint64_t    successes        = 0;
    uint64_t    errors           = 0;
    uint64_t    timeouts         = 0;
    uint64_t    rate_limited     = 0;
    uint64_t    truncated        = 0;
    uint64_t    last_update_ns   = 0;
};

struct Recommendation {
    uint32_t    concurrency = kMinConcurrency;
    uint32_t    batch_size  = 1;
    uint32_t    max_tokens  = kDefaultMaxTokens;
    uint64_t    context_tokens = 0;
    std::string reason;
    std::string nodata; /* empty when the recommendation is usable */
};

/* One router-facing signal. usable is false only for a real refusal
 * (cooldown or quiet-hours local); an unobserved model is usable with a zero
 * bonus because absence of evidence is not a refusal. */
struct RankingSignal {
    bool        usable = true;
    double      bonus  = 0.0;  /* bounded additive score */
    std::string reason;
    std::string nodata;
};

/* ------------------------------------------------------------------ */
/* Tuner                                                               */
/* ------------------------------------------------------------------ */

class ModelTuner {
public:
    ModelTuner();
    ~ModelTuner();

    ModelTuner(const ModelTuner&) = delete;
    ModelTuner& operator=(const ModelTuner&) = delete;
    ModelTuner(ModelTuner&&) noexcept;
    ModelTuner& operator=(ModelTuner&&) noexcept;

    /* Feed one outcome.  Updates every dial according to the policy. */
    void observe(const ModelOutcome& outcome);

    /* Current dials for one model.  Never returns a zero concurrency except
     * for a typed refusal (local model during quiet hours), which carries the
     * refusal in `nodata`.  During an active cooldown the dialed concurrency
     * is returned with reason "cooldown-active" and nodata "NODATA:cooldown". */
    Recommendation recommend(std::string_view provider,
                              std::string_view model,
                              bool quiet_hours) const;

    /* Ranking projection used by ModelRouter: refuses (usable=false) only on
     * a cooldown or a quiet-hours local refusal; otherwise a bounded bonus
     * from smoothed success rate minus latency. Pure and deterministic. */
    RankingSignal ranking_signal(std::string_view provider,
                                 std::string_view model,
                                 bool quiet_hours) const;

    /* In-process admission.  Enforces the per-model concurrency limit and the
     * cooldown window.  Returns false for a quiet-hours local model, an
     * active cooldown, or a saturated model.  Every true must be paired with
     * release(). */
    bool admit(std::string_view provider, std::string_view model,
               bool quiet_hours);
    void release(std::string_view provider, std::string_view model);

    /* Snapshot of one model's state, if it has been seen. */
    std::optional<ModelState> state(std::string_view provider,
                                    std::string_view model) const;

    /* ------------------------------------------------------------------ */
    /* Declared bounds, floors and the outcome ledger                      */
    /* ------------------------------------------------------------------ */

    /* Declares the admissible range of one dial.  Refuses an unknown knob, a
     * non-finite value, min > max, or a floor outside [min, max] with a typed
     * error; the stored bounds are untouched. */
    bool set_knob_bounds(const std::string& knob, double min, double max,
                         double floor, std::string* err = nullptr);

    /* Reads model_tuner.<knob>.min/.max/.floor from reg.  A knob is applied
     * only when both min and max are declared; floor defaults to min.  Returns
     * how many knobs were applied.  When none were declared, err (if given)
     * carries NODATA:model-tuner-tunables-undeclared. */
    std::size_t apply_tunable_bounds(const TunableRegistry& reg,
                                     std::string* err = nullptr);

    /* Current bounds for one dial (compiled defaults when undeclared). */
    KnobBounds knob_bounds(const std::string& knob) const;

    /* Clamps a measured proposal into [max(min, floor), max].  A floor knob
     * can never be proposed below its floor. */
    double clamp_proposal(const std::string& knob, double measured) const;

    /* Enables persistence of the outcome ledger to path (append-only JSONL).
     * Returns false with a typed error when the file cannot be opened. */
    bool set_outcome_ledger(const std::string& path, std::string* err = nullptr);

    /* The in-memory JSONL outcome ledger: one line per observe(), carrying
     * prompt/completion/cached tokens as distinct fields. */
    std::string outcome_ledger() const;

    /* Typed error from the last ledger write, empty when the last write
     * succeeded (or no ledger path is set). */
    std::string outcome_ledger_error() const;

    /* Canonical JSON: fixed key order, models sorted by (provider, model). */
    std::string to_json() const;
    bool from_json(std::string_view json, std::string* err = nullptr);

    bool save(const std::string& path, std::string* err = nullptr) const;
    bool load(const std::string& path, std::string* err = nullptr);

    /* Deterministic clock injection (tests).  set_now_ns(0) is a real time of
     * zero, not "unset"; use clear_now_ns() to return to the steady clock. */
    void set_now_ns(uint64_t now_ns) noexcept;
    void clear_now_ns() noexcept;
    uint64_t now_ns() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/* ------------------------------------------------------------------ */
/* Dynamic Hardware & Runtime Auto-Tuner (llama.cpp / LM Studio)       */
/* ------------------------------------------------------------------ */

enum class RuntimeWorkloadClass : uint8_t {
    ChatFast = 0,
    LongContext,
    BatchParallel,
    ReasoningDeep,
    Verification
};
const char* runtime_workload_name(RuntimeWorkloadClass w) noexcept;

struct RuntimeHardwareSnapshot {
    uint64_t vram_total_bytes = 0;
    uint64_t vram_free_bytes = 0;
    uint64_t ram_total_bytes = 0;
    uint64_t ram_available_bytes = 0;
    uint32_t cpu_threads = 1;
    bool     vram_detected = false;
    std::string gpu_device_path;
    std::string nodata; /* "" when VRAM detected, else "NODATA:gpu-sysfs-unavailable" */
};

struct RuntimeModelDescriptor {
    std::string model_id;
    std::string arch;                /* e.g. "lfm2", "gemma4", "gemma3", "qwen35", "nemotron_h", ... */
    uint64_t    weights_bytes = 0;
    uint32_t    max_context_length = 4096;
    bool        is_thinking = false; /* auto-detected from model_id/arch too */
};

struct RuntimeLoadProfile {
    std::string model_id;
    std::string arch;
    RuntimeWorkloadClass workload = RuntimeWorkloadClass::ChatFast;
    uint64_t weights_bytes = 0;
    uint64_t estimated_kv_bytes = 0;
    uint64_t usable_vram_bytes = 0;
    double   gpu_offload_ratio = 0.0; /* 1.0 => "max" */
    uint32_t context_length = 4096;   /* power of 2, <= model.max_context_length */
    uint32_t max_parallel = 1;        /* 1..8 */
    uint32_t n_batch = 512;
    uint32_t n_ubatch = 256;
    uint32_t n_threads = 1;
    uint32_t n_threads_batch = 1;
    uint32_t max_tokens = 768;
    double   temperature = 0.0;
    double   top_p = 0.9;
    double   min_p = 0.05;
    std::string kv_cache_type = "q8_0"; /* NEVER "q4_k_m" (Plan 36 guard) */
    bool     kv_q4km_blocked = true;
    bool     flash_attn_enabled = true;
    bool     kv_unified = true;
    bool     continuous_batching = true;
    std::string vulkan_device = "Vulkan0";
    std::string lms_load_args;          /* e.g. "--gpu max --context-length 65536 --parallel 1 -y" */
    std::string llama_server_args;      /* e.g. "-fa on --device Vulkan0 -ngl 99 -c 65536 -np 1 -b 1024 -ub 512 --cache-type-k q8_0 --cache-type-v q8_0 --kv-unified -cb -t 4 -tb 8" */
    std::string rationale;
    std::string nodata;
    std::string kv_compression_mode = "q8_0_fa_snapshot_compressed";
    std::string receipt_sha256;
    /* REQ-44-10 adaptive-tuner overlay provenance. Empty/zero when the env
     * gate is off, so the default static profile JSON/receipt is bit-identical. */
    std::string adaptive_tuner_status;    // "" (disabled) | "APPLIED" | "NODATA:..."
    std::string adaptive_tuner_nodata;
    int32_t     adaptive_loops = 0;
    double      adaptive_contrast_beta = 0.0;
    std::string adaptive_tuner_receipt_sha256;
};

struct RuntimeTelemetryFeedback {
    bool     oom = false;
    bool     rate_limited = false;
    bool     truncated = false;
    bool     ok = true;
    double   latency_ms = 0.0;
    double   tokens_per_sec = 0.0;
    uint64_t vram_used_bytes = 0;
    bool     kv_health_valid = false;
    uint64_t live_kv_state_bytes = 0;
    uint64_t live_vram_free_bytes = 0;
};

inline constexpr uint64_t kMinVramHeadroomBytes = 512ULL * 1024ULL * 1024ULL;

RuntimeHardwareSnapshot probe_local_hardware();
uint64_t estimate_kv_bytes_per_token(std::string_view arch,
                                     std::string_view kv_cache_type,
                                     bool flash_attn_enabled = true) noexcept;
RuntimeLoadProfile solve_runtime_load_profile(
    const RuntimeHardwareSnapshot& hw,
    const RuntimeModelDescriptor& model,
    RuntimeWorkloadClass workload,
    std::string_view requested_kv_type = "q8_0",
    bool flash_attn_enabled = true,
    std::string_view vulkan_device = "Vulkan0");

/* ------------------------------------------------------------------ */
/* REQ-44-10 adaptive tuner production integration                     */
/* ------------------------------------------------------------------ */

inline constexpr const char* kAdaptiveTunerEnv = "CYBER_ADAPTIVE_TUNER";
inline constexpr const char* kAdaptiveTunerStatusDisabled = "DISABLED";
inline constexpr const char* kAdaptiveTunerStatusApplied = "APPLIED";
inline constexpr const char* kAdaptiveTunerNoTelemetry =
    "NODATA:adaptive-tuner-no-telemetry";
inline constexpr const char* kAdaptiveTunerNoHistory =
    "NODATA:adaptive-tuner-no-history";
inline constexpr const char* kAdaptiveTunerInvalidEnvelope =
    "NODATA:adaptive-tuner-invalid-envelope";
inline constexpr const char* kAdaptiveTunerModelMismatch =
    "NODATA:adaptive-tuner-model-mismatch";
inline constexpr const char* kAdaptiveTunerPersistFailed =
    "NODATA:adaptive-tuner-persist-failed";

/* True only when CYBER_ADAPTIVE_TUNER is explicitly set to 1/true/on/yes.
 * Unset or any other value leaves solve_runtime_load_profile static and
 * bit-identical (safe default-off gate). */
bool adaptive_tuner_env_enabled() noexcept;

/* Telemetry/history input for the closed-loop tuner overlay. */
struct AdaptiveTuneRequest {
    bool has_telemetry = false;
    ::cyber::TuneObservation telemetry;
    bool has_history = false;
    ::cyber::TuneState history;
    ::cyber::TuneEnvelope envelope;
    /* Optional append-only JSONL persistence path for the post-step state. */
    std::string persist_state_path;
};

struct AdaptiveTuneOutcome {
    RuntimeLoadProfile profile;
    bool enabled = false;
    bool applied = false;
    std::string status;  // "DISABLED" | "APPLIED" | "NODATA:..."
    std::string nodata;
    ::cyber::TuneDecision decision;
    ::cyber::TuneState state;
    std::string state_jsonl;
    std::string static_receipt_sha256;
    std::string tuner_receipt_sha256;
};

/* Adaptive overload: only applies when the env gate is enabled AND telemetry
 * and history are both supplied; otherwise returns the static profile with a
 * typed NODATA status (or DISABLED when the gate is off). The tuner may narrow
 * context_length/max_parallel within the static solver's proven-safe bounds. */
RuntimeLoadProfile solve_runtime_load_profile(
    const RuntimeHardwareSnapshot& hw,
    const RuntimeModelDescriptor& model,
    RuntimeWorkloadClass workload,
    std::string_view requested_kv_type,
    bool flash_attn_enabled,
    std::string_view vulkan_device,
    const AdaptiveTuneRequest& adaptive_request);

/* Same production call path, returning the full tuner outcome (decision,
 * persisted state JSONL, receipt) alongside the resulting profile. */
AdaptiveTuneOutcome solve_runtime_load_profile_with_adaptive_tuner(
    const RuntimeHardwareSnapshot& hw,
    const RuntimeModelDescriptor& model,
    RuntimeWorkloadClass workload,
    std::string_view requested_kv_type = "q8_0",
    bool flash_attn_enabled = true,
    std::string_view vulkan_device = "Vulkan0",
    const AdaptiveTuneRequest* adaptive_request = nullptr);

RuntimeLoadProfile adapt_runtime_profile(
    const RuntimeLoadProfile& current,
    const RuntimeTelemetryFeedback& fb,
    const RuntimeHardwareSnapshot& hw);
std::string serialize_runtime_profile_json(const RuntimeLoadProfile& p);

} // namespace cyber::tune
