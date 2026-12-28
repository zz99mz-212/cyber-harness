#pragma once

#include "cyber/fleet.hpp"
#include "cyber/subq_client.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <vector>

namespace cyber::ctxm { class LimitRegistry; }

namespace cyber::fleet {

/* Environment variable holding the operator's LM Studio key.  Read at call
 * time; never logged, never persisted. */
inline constexpr const char* kLmStudioApiKeyEnv = "LMSTUDIO_API_KEY";

/* "Authorization: Bearer <key>" from the environment, or "" when unset. */
std::string lmstudio_auth_header();

/* Native C++23 LM Studio (route_kind='local-http') Integration (Plan 05 §1-§3) */

static constexpr uint64_t MIN_RESIDENCY_DWELL_NS = 120ULL * 1000ULL * 1000ULL * 1000ULL;

/* Quiet window is the operator's sleep window: 21:00-09:00 local time.  It is
 * defined once here and every LM Studio / LEVI surface reads it - no surface
 * may hardcode a different hour. */
inline constexpr int kQuietHoursStartLocal = 21;
inline constexpr int kQuietHoursEndLocal   = 9;
/* Sentinel values: "not measured yet".  A consumer resolves them at call time
 * from the clock / hwmon and records a typed NODATA when that fails; they are
 * never a fabricated 14:00 or 62 C. */
inline constexpr int    kNodataLocalHour = -1;
inline constexpr double kNodataGpuTempC  = -1.0;
/* RX 6600-class thermal ceiling; a config may override it. */
inline constexpr double kGpuThermalCeilingC = 76.0;

/* Documented TEST-ONLY local-hour override.  Production reads the real local
 * clock with localtime_r(); a fixture that must exercise a specific hour sets
 * this variable to 0..23.  An explicit hour passed to an entry point always
 * wins over it, and an unparsable value is ignored (the clock wins) rather
 * than guessed. */
inline constexpr const char* kLocalHourOverrideEnv = "CYBER_LMSTUDIO_HOUR";

/* Resolve the local hour for a local-model entry point:
 *   injected_hour (0..23) > CYBER_LMSTUDIO_HOUR (0..23) > localtime_r().
 * Returns kNodataLocalHour when the clock cannot be read: typed absence, never
 * a fabricated hour. */
int resolve_lmstudio_local_hour(int injected_hour = kNodataLocalHour) noexcept;

/* The typed, socket-free refusals every local-model entry point (probe,
 * discover, context-window, ensure_resident, chat, CLI probe/run, provider
 * ranking/failover) must return BEFORE touching the network:
 *
 *   NODATA:lmstudio:sleep-zone:hour=<h>            (21:00-09:00 local)
 *   NODATA:lmstudio:thermal-lockout:temp_c=<t>:ceiling_c=<c>
 */
std::string lmstudio_sleep_zone_reason(int hour);
std::string lmstudio_thermal_lockout_reason(double temp_c, double ceiling_c);

/* True when `hour` (0..23 local) falls inside [start, end), wrap-around
 * aware.  An unreadable hour (<0) is never reported as quiet: the caller must
 * carry NODATA, not invent a safe window. */
constexpr bool quiet_hours_at(int hour, int start = kQuietHoursStartLocal,
                              int end = kQuietHoursEndLocal) noexcept {
    if (hour < 0 || hour > 23 || start < 0 || start > 23 || end < 0 || end > 23) return false;
    if (start == end) return false;
    if (start < end) return hour >= start && hour < end;
    return hour >= start || hour < end;
}

enum class LmStudioStatus : uint8_t {
    OK = 0,
    EDENY_NON_LOOPBACK = 1,
    EDENY_VRAM_KV_CLIFF = 2,
    EDENY_QUIET_OR_HOT = 3,
    EHTTP_RATE_LIMIT_429 = 4,
    EHTTP_ERROR = 5,
    ENET_CONNECT = 6,
    ENET_IO = 7,
    ETIMEOUT = 8,
    EDECODER_ABORT = 9,
    EINVALID_URL = 10,
    EIO_SETUP = 11,
    EDENY_TOKEN_CAP_BAN = 12,
    EDENY_RESIDENCY_DWELL = 13,
    ELOCK_BUSY = 14,
    /* Typed absence, not an HTTP error: the key is not in the environment. */
    ENODATA_NO_API_KEY = 15,
    /* The server answered 401/403; the key was present but rejected. */
    EAUTH_REJECTED = 16,
    /* The decoder FSM reported a typed absence (e.g. an unterminated inline
     * think block): there is no answer to validate, but nothing was proven
     * invalid. The exact `NODATA:<reason>` is carried in error_code and
     * diagnostic - it is never collapsed into EDECODER_ABORT. */
    ENODATA_DECODER = 17,
    /* Plan 42: the legacy LM Studio runtime/config path is archived read-only;
     * legacy setup/config requests fail closed as NODATA:lmstudio-archived. */
    ENODATA_ARCHIVED = 18,
};

std::string_view lmstudio_status_code(LmStudioStatus status) noexcept;

enum class LocalModelClass : uint8_t {
    UNCLASSIFIED = 0,
    PRIMARY_SURGICAL_WORKHORSE = 1,   // gemma-4-e4b
    CPU_NATIVE_DRAFTER = 2,           // lfm2.5-2.6b
    DEEP_REASONING_4B = 3,            // qwen3.5-4b
    DEEP_REASONING_9B = 4,            // qwen3.5-9b
    BOILERPLATE_VISION_CRITIC = 5,    // gemma-4-e2b
    RETIRED_FOR_CODEGEN = 6,          // lfm2.5-1.2b
    ORNITH_SURGICAL_9B = 7,           // ornith-1.5-9b
    MELLUM_MOE_12B = 8,               // mellum2.1-12b-a2.5b-instruct
};

std::string_view local_model_class_name(LocalModelClass cls) noexcept;

struct ProbedModel {
    std::string     id;
    LocalModelClass model_class = LocalModelClass::UNCLASSIFIED;
    std::string     classification;
    bool            retired_for_codegen = false;
    bool            requires_gpu = true;
    double          est_weights_mib = 0.0;
    double          est_kv_32k_mib = 0.0;
};

struct ModelProbeResult {
    LmStudioStatus           status = LmStudioStatus::OK;
    std::string              error_code;
    std::string              diagnostic;
    int                      http_status = 0;
    bool                     socket_opened = false;
    std::vector<ProbedModel> models;
    std::vector<std::string> retired_models;
    std::string              raw_body;

    /* Residency measured from the native /api/v0/models surface: how many
     * models the server reports as loaded right now (state=="loaded") and
     * their ids.  This is a measurement, not a discovery catalogue: the
     * `models` vector above lists what is AVAILABLE.  When the native query
     * fails, resident_count stays 0 and residency_nodata carries the typed
     * reason - never a fabricated zero-with-no-explanation. */
    size_t                   resident_count = 0;
    std::vector<std::string> resident_models;
    std::string              residency_nodata;

    /* Local safety state resolved at probe time (or injected).  An unreadable
     * clock or hwmon sensor is a typed NODATA in local_state_nodata, never a
     * safe-looking 14:00 / 62 C. */
    int                      local_hour_24 = kNodataLocalHour;
    bool                     quiet_hours = false;
    double                   gpu_temp_celsius = kNodataGpuTempC;
    bool                     thermal_lockout = false;  /* >= ceiling (76 C) */
    bool                     thermal_stepdown = false; /* > 72 C, not locked out */
    std::string              local_state_nodata;
};

/* Read-only status snapshot from the native /api/v0/models surface: what the
 * server lists and what it reports as LOADED right now.  This is a pure
 * observation - it opens no load or unload path - so the 21:00-09:00 sleep zone
 * and the thermal ceiling never refuse it.  They are still REPORTED
 * (sleep_zone / thermal_lockout), never hidden.  Residency is the server's own
 * statement (state=="loaded" entries): it is never assumed and never clamped.
 * When the server cannot be reached, server_up=false and residency_nodata
 * carries the typed reason instead of an unexplained zero. */
struct LmStudioStatusSnapshot {
    LmStudioStatus           status = LmStudioStatus::OK;
    std::string              error_code;
    std::string              diagnostic;
    int                      http_status = 0;
    bool                     socket_opened = false;
    bool                     server_up = false;
    size_t                   models_available = 0;
    size_t                   resident_count = 0;
    std::vector<std::string> resident_models;
    std::string              residency_nodata;
    int                      local_hour_24 = kNodataLocalHour;
    bool                     sleep_zone = false;
    double                   gpu_temp_celsius = kNodataGpuTempC;
    bool                     thermal_lockout = false;
    std::string              local_state_nodata;
};

struct LmStudioConfig {
    std::string base_url = "http://127.0.0.1:1234/v1";
    std::string route_kind = "local-http";
    std::string route_id = "local-http:lmstudio";
    std::string default_model = "gemma-4-e4b";
    std::string quiet_hours_cpu_model = "lfm2.5-2.6b";
    std::string deep_reasoning_model = "qwen3.5-4b";
    std::string vision_critic_model = "gemma-4-e2b";
    std::string ornith_model = "ornith-1.5-9b";
    std::string mellum_model = "mellum2.1-12b-a2.5b-instruct";
    /* RX 6600 PreparedContract: the resident slab may never exceed 7,680 MiB
     * (zero GTT spill), so the default plans against the contract ceiling, not
     * the card's nominal 8 GiB.  config/lmstudio.toml carries the same value. */
    double      vram_budget_mib = 7680.0;
    double      vram_safety_reserve_mib = 384.0;
    std::string kv_quant = "q8_0";
    std::string kv_quant_fallback = "f16";
    int         quiet_hours_start = kQuietHoursStartLocal;
    int         quiet_hours_end = kQuietHoursEndLocal;
    double      gpu_thermal_ceiling_c = kGpuThermalCeilingC;
    int         connect_timeout_ms = 3000;
    int         read_timeout_ms = 30000;
    int         prefill_timeout_ms = 180000;
    int         token_stall_timeout_ms = 30000;
    /* 0 = derive from the selected model's window (lmstudio_think_cap_tokens).
     * A positive value is an explicit operator override. */
    size_t      max_think_tokens = 0;
    std::string vram_lock_path = ".cyber/locks/gpu_vram.lock";
    /* Residency cap: at most this many chat models resident at once.  The
     * reference host class (a single 8 GB RX 6600) can hold exactly one, so a
     * parsed value above 1 is clamped to 1 with a logged note; the field
     * exists so the generated template's max_resident_models round-trips
     * instead of being write-only. */
    int         max_resident_models = 1;
    uint64_t    min_residency_dwell_ns = MIN_RESIDENCY_DWELL_NS;
    /* When non-empty, the 120 s dwell timestamp is persisted as JSON here so a
     * FRESH PROCESS honours the same window (the in-memory map only spans one
     * process).  Empty keeps the guard process-local and touches no file. */
    std::string dwell_state_path;

    /* Context window. 0 means: use the window discovered from the server
     * (/api/v0/models) when available, else the documented conservative
     * 8,192 default. The reserve and 75% high-water mark always come from the
     * shared provider table in cyber/subq_client.hpp. */
    uint64_t    context_window_tokens = 0;
};

/* Result of asking the LM Studio server for the loaded model's window.
 * discovered=false with nodata_reason set means the server did not expose
 * one; callers then use the documented conservative default. */
struct ContextWindowProbe {
    bool        discovered = false;
    uint64_t    window_tokens = 0;
    std::string model;
    std::string source;         // "server:/api/v0/models" or "config"
    std::string nodata_reason;  // "NODATA:window-unknown" when not discovered
};

struct ChatMessage {
    std::string role;
    std::string content;
};

/* One entry from LM Studio's native /api/v0/models payload.  Absent server
 * fields stay empty/0 - typed absence, never a fabricated value. */
struct DiscoveredLocalModel {
    std::string id;
    std::string type;          /* "llm", "vlm", "embeddings", ... */
    std::string state;         /* "loaded", "not-loaded", ... */
    uint64_t    max_context_length = 0;
    uint64_t    loaded_context_length = 0;
    std::string quantization;
    std::string params;        /* e.g. "7B" when published */
    uint64_t    size_bytes = 0; /* when published */
};

/* Deterministic router ranking.  Higher score is better:
 *
 *   context_points = min(window, 1,048,576) / 1024   (1 point per 1k tokens)
 *   size_units     = params_b, else size_bytes / (0.5 GiB per B) when known
 *   size_points    = size_units > 0 ? 64 / max(size_units, 0.5) : 8 (neutral)
 *   loaded_points  = state == "loaded" ? 10 : 0
 *   score          = context_points + size_points + loaded_points
 *
 * Roles: type contains "embed" -> "embedding" (rank 0, never chat-routable);
 * "vlm" -> "vision"; everything else -> "chat".  Chat/vision entries are
 * ranked 1..n by score descending then id ascending; embeddings are listed
 * after them with rank 0. */
struct RankedLocalModel {
    std::string id;
    std::string role;
    uint64_t    window_tokens = 0;
    double      context_points = 0.0;
    double      size_points = 0.0;
    double      loaded_points = 0.0;
    double      score = 0.0;
    int         rank = 0;
};

struct DiscoverModelsResult {
    LmStudioStatus                    status = LmStudioStatus::OK;
    std::string                       error_code;
    std::string                       diagnostic;
    int                               http_status = 0;
    bool                              socket_opened = false;
    std::vector<DiscoveredLocalModel>  models;
    std::vector<RankedLocalModel>      ranking;
    std::vector<std::string>           registered_limits; /* "lmstudio/<id>=<window>" */
    size_t                            chat_routable = 0;

    /* Residency actually reported by /api/v0/models (state=="loaded").
     * Discovery is not residency: a model can be listed and not loaded, so
     * this count is what the <=1-resident invariant is checked against. */
    size_t                            resident_count = 0;
    std::vector<std::string>          resident_models;

    /* Local safety state (same fields and typed-absence rules as
     * ModelProbeResult). */
    int                               local_hour_24 = kNodataLocalHour;
    bool                              quiet_hours = false;
    double                            gpu_temp_celsius = kNodataGpuTempC;
    bool                              thermal_lockout = false;
    bool                              thermal_stepdown = false;
    std::string                       local_state_nodata;
};

struct ChatCompletionRequest {
    std::string              model = "gemma-4-e4b";
    std::string              system_prompt;
    std::string              user_prompt;
    std::vector<ChatMessage> messages; // Multi-turn messages; when non-empty, serialized in order
    double                   temperature = 0.2;
    /* 0 = derive from the configured/lmstudio_think_cap_tokens window; a
     * positive value is an explicit per-request override. */
    size_t                   max_think_tokens = 0;
    bool                     expect_think_tags = true;
    int                      prefill_timeout_ms = 0;      // 0 => use LmStudioConfig::prefill_timeout_ms (180000)
    int                      token_stall_timeout_ms = 0;  // 0 => use LmStudioConfig::token_stall_timeout_ms (30000)
    bool                     request_logprobs = false;
    int                      top_logprobs = 5;
    int                      eden_b_max = 4;
    double                   logprob_entropy_threshold_bits = 1.6;
    bool                     enable_repetition_guard = true;
    std::string              extra_json_fields; // Optional raw JSON fields validated by CW_TOKEN_CAP_BAN
    bool                     check_vram_guard = true;
    VramAllocationRequest    vram_req;
    bool                     require_gpu = true;
    /* -1 / <0 mean "not measured": chat_completion_stream() resolves them from
     * the local clock and hwmon at call time.  An unreadable value stays a
     * typed NODATA in the result - it is never replaced by a safe-looking
     * default. */
    int                      local_hour_24 = kNodataLocalHour;
    double                   gpu_temp_celsius = kNodataGpuTempC;
    bool                     validate_ast_hole = true;
    std::string              route_id = "local-http:lmstudio";
    std::vector<std::string> owned_symbols;
    std::vector<std::string> caller_chains;
    std::vector<std::string> active_traces;
};

struct ChatCompletionStreamResult {
    LmStudioStatus    status = LmStudioStatus::OK;
    std::string       error_code;
    std::string       diagnostic;
    int               http_status = 0;
    bool              socket_opened = false;
    VramGuardDecision vram_decision;
    bool              quiet_or_hot_blocked = false;
    /* What the guard actually saw: the resolved local hour and the thermal
     * reading (or its typed absence). */
    int               resolved_local_hour_24 = kNodataLocalHour;
    double            resolved_gpu_temp_celsius = kNodataGpuTempC;
    std::string       gpu_temp_nodata;
    bool              stage_3a_unconstrained_proven = false;
    bool              stage_3b_cfg_locked = false;
    bool              ast_hole_valid = false;
    DecoderStage      final_decoder_stage = DecoderStage::STAGE_3A_UNCONSTRAINED_THINK;
    size_t            think_tokens = 0;
    size_t            reasoning_tokens = 0;
    size_t            total_tokens = 0;
    double            ttft_ms = 0.0;
    double            total_ms = 0.0;
    double            tok_per_s = 0.0;
    std::string       think_text;
    std::string       reasoning_text;
    std::string       code_text;
    std::string       raw_sse_payload;
    bool              chunked_transfer_decoded = false;
    bool              reasoning_content_seen = false;
    bool              logprobs_seen = false;
    bool              logprob_fork_triggered = false;
    double            max_entropy_bits = 0.0;
    int               eden_branch_width = 1;
    bool              repetition_loop_aborted = false;
    std::string       repetition_pattern;
    NetCallReceipt    receipt;
    bool              receipt_recorded = false;
    bool              receipt_chain_avx2_verified = false;
    uint64_t          cli_subprocesses_spawned = 0;
};

struct PayloadValidationResult {
    bool        valid = true;
    std::string verdict = "GREEN:CW_TOKEN_CAP_CLEAN";
    std::string forbidden_key;
};

struct KvQuantAuditResult {
    bool        verified = false;
    std::string kv_k;
    std::string kv_v;
    std::string cmdline;
    std::string diagnostic;
};

struct ResidencyResult {
    LmStudioStatus           status = LmStudioStatus::OK;
    std::string              error_code;
    std::string              diagnostic;
    std::string              resident_model;
    bool                     already_resident = false;
    bool                     unloaded_previous = false;
    bool                     vram_freed_verified = false;
    bool                     post_load_verified = false;
    bool                     dwell_guard_blocked = false;
    bool                     quiet_hours_blocked = false;
    int                      local_hour_24 = kNodataLocalHour;
    double                   vram_used_mib = -1.0;
    std::vector<std::string> unloaded_models;
    /* Hardware-aware load plan actually chosen (and persisted). */
    std::string              load_profile_path;
    std::string              load_profile_reason;
    std::string              load_profile_nodata;
    bool                     load_profile_persisted = false;
    std::string              vram_verdict;      // guard verdict, GREEN/RED/NODATA
    uint64_t                 applied_context_length = 0;
    uint64_t                 applied_eval_batch_size = 0;
    bool                     applied_flash_attention = false;
    bool                     applied_offload_kv = false;
    /* Levers the LM Studio REST load API does not expose (typed absence). */
    std::string              load_wire_nodata;
};

/* Typed result of a quiet-hours / thermal unload.  A successful unload proves
 * the resident CHAT set is empty afterwards (re-queried, never assumed); a
 * refusal carries nodata_reason with the exact typed absence. */
struct UnloadResult {
    LmStudioStatus           status = LmStudioStatus::OK;
    std::string              error_code;
    std::string              diagnostic;
    std::string              reason;          /* caller-supplied cause, echoed */
    int                      local_hour_24 = kNodataLocalHour;
    bool                     quiet_hours = false;
    bool                     thermal_lockout = false;
    /* Set when hwmon could not be read: the thermal gate stays unknown, never
     * "cool".  Quiet hours can still justify the drain on its own. */
    std::string              gpu_temp_nodata;
    bool                     vram_lock_acquired = false;
    bool                     already_empty = false;
    size_t                   unloaded_count = 0;
    std::vector<std::string> unloaded_models;
    size_t                   remaining_resident = 0;
    bool                     residency_verified_empty = false;
    std::string              nodata_reason;
};

struct SetupWriteResult {
    LmStudioStatus status = LmStudioStatus::OK;
    std::string    error_code;
    std::string    diagnostic;
    std::string    lmstudio_toml_path;
    std::string    substrate_toml_path;
    std::string    lmstudio_mcp_json_path;
};

using StreamTokenCallback = std::function<void(std::string_view token,
                                               const DecoderTransitionResult& transition)>;

/* Loopback safety, CW_TOKEN_CAP_BAN validator, model classification & TOML config */
bool                    is_loopback_host(std::string_view host) noexcept;
ProbedModel             classify_local_model(std::string_view model_id);
PayloadValidationResult validate_completion_payload(std::string_view json_payload);
bool                    load_lmstudio_config_toml(const std::string& path,
                                                  LmStudioConfig& out_cfg,
                                                  std::string* err_out = nullptr);

/* Live hardware & OS telemetry readers */
std::optional<double> read_sysfs_vram_mib(const std::string& sysfs_drm_root = "/sys/class/drm");
std::optional<double> read_hwmon_gpu_temp_c(const std::string& sysfs_drm_root = "/sys/class/drm");
int                   current_local_hour_24() noexcept;
KvQuantAuditResult    verify_llama_cmdline_kv_quant(pid_t pid,
                                                    std::string_view expected_k = "q8_0",
                                                    const std::string& proc_root = "/proc");

/* Reconciles the VRAM KV-cliff guard with a load plan.  When layers are
 * offloaded to the CPU the KV cache can live in system RAM, so the VRAM
 * KV-cliff is NOT guarded: the returned verdict is a typed NODATA (never
 * GREEN) even when the GPU-resident weights fit.  With kv_on_cpu=false this is
 * exactly VramKvCliffGuard::check(). */
VramGuardDecision check_vram_load_plan(const VramKvCliffGuard& guard,
                                       const VramAllocationRequest& req,
                                       bool kv_on_cpu);

/* Shared 120 s residency-dwell state, keyed by the normalized VRAM lock path.
 * The in-memory map is process-local; when dwell_state_path is non-empty the
 * timestamp is also persisted as JSON so a fresh process (or a fresh client in
 * another process) honours the same window.  read returns 0 when nothing was
 * recorded.  write returns false when there is no path to persist to or the
 * file cannot be replaced atomically; the in-memory window is updated either
 * way.
 *
 * Persisted writes are merge-safe: the writer takes an exclusive advisory
 * `flock(2)` on `<dwell_state_path>.lock`, re-reads the current on-disk map,
 * merges with max-timestamp-per-key semantics, writes a temp file in the same
 * directory, fsyncs it, and rename()s it over the target.  A reader therefore
 * sees either the complete old file or the complete new one, never a torn
 * write, and a concurrent writer cannot drop another writer's entry.
 *
 * LOCK SCOPE (typed caveat, also exposed as kDwellLockAdvisoryOnly): the
 * sidecar lock is ADVISORY and COOPERATIVE.  It excludes writers that take the
 * same flock (across processes, and across threads in one process, because
 * flock ownership is per open file description), but it cannot stop a process
 * that ignores the lock.  We deliberately do NOT use fcntl(F_SETLK) here:
 * fcntl record locks are per-process, so a second in-process holder inherits
 * the lock and any single close/release drops it for every holder - that is
 * not exclusion we can honestly claim.  The VRAM residency lock keeps its own
 * fcntl authority plus the in-process registry.
 *
 * Diagnostics: the persisted file may be a partially-written legacy file.  The
 * reader never crashes: malformed entries are dropped, valid entries are
 * preserved, and the defect is reported as a typed NODATA
 * ("NODATA:dwell-file-malformed:<count>").  An absent file is the normal
 * initial state and is reported as file_present=false. */
struct DwellFileDiagnostics {
    bool        file_present = false;
    size_t      valid_entries = 0;
    size_t      malformed_entries = 0;
    /* Empty when the file was absent or parsed cleanly.  Otherwise one typed
     * reason: "NODATA:dwell-file-unconfigured", "NODATA:dwell-file-absent",
     * "NODATA:dwell-file-unreadable:<errno>" or
     * "NODATA:dwell-file-malformed:<count>". */
    std::string nodata;
};

struct DwellReadResult {
    uint64_t             ns = 0;
    DwellFileDiagnostics diagnostics;
};

struct DwellWriteResult {
    bool        persisted = false;
    bool        lock_acquired = false;
    /* Empty on a clean outcome.  On success it may still carry the repair
     * warning "NODATA:dwell-file-malformed:<count>" when malformed legacy
     * entries were dropped by the rewrite (valid entries are preserved).  On
     * failure it is the typed reason
     * ("NODATA:dwell-file-lock-unavailable", "NODATA:dwell-file-write-failed:<errno>",
     *  "NODATA:dwell-file-rename-failed:<errno>", ...). */
    std::string nodata;
};

/* Typed statement of what the dwell sidecar lock does and does not guarantee.
 * Surfaced for callers that report lock scope; never a claim of cross-process
 * exclusion against non-cooperating writers. */
inline constexpr std::string_view kDwellLockAdvisoryOnly =
    "NODATA:dwell-lock:advisory-cooperative-only";

uint64_t read_shared_dwell_ns(const std::string& dwell_state_path,
                              const std::string& lock_path);
/* Same read, with the parse diagnostics of the persisted file. */
DwellReadResult read_shared_dwell(const std::string& dwell_state_path,
                                  const std::string& lock_path);
bool     write_shared_dwell_ns(const std::string& dwell_state_path,
                               const std::string& lock_path, uint64_t ns);
/* Same merge-safe write, with lock / persistence diagnostics. */
DwellWriteResult write_shared_dwell(const std::string& dwell_state_path,
                                    const std::string& lock_path, uint64_t ns);

/* Real POSIX fcntl(F_SETLK/F_SETLKW) GPU VRAM residency lock */
class GpuVramLock {
public:
    explicit GpuVramLock(std::string lock_path = ".cyber/locks/gpu_vram.lock");
    ~GpuVramLock();

    GpuVramLock(const GpuVramLock&) = delete;
    GpuVramLock& operator=(const GpuVramLock&) = delete;

    bool acquire(bool blocking = true, std::string* err_out = nullptr);
    /* Like acquire(), but refuses (without opening the file) when ANY
     * GpuVramLock in this process already owns lock_path().  The check and the
     * registration are one atomic step under the process-wide residency
     * registry, so an unload cannot slip between a load's check and acquire.
     * The on-disk fcntl lock is still taken and remains the cross-process
     * authority. */
    bool acquire_if_unowned(bool blocking = false, std::string* err_out = nullptr);
    void release() noexcept;
    bool is_locked() const noexcept { return locked_; }
    const std::string& lock_path() const noexcept { return lock_path_; }

private:
    std::string lock_path_;
    int         fd_ = -1;
    bool        locked_ = false;
};

/* Native POSIX socket HTTP/1.1 + SSE LM Studio client (0 external CLI spawns) */
class LmStudioClient {
public:
    explicit LmStudioClient(LmStudioConfig cfg = {});

    const LmStudioConfig& config() const noexcept { return cfg_; }
    uint64_t              cli_subprocesses_spawned() const noexcept { return 0; }

    /* Enumerates the available models (/v1/models) and, when the native
     * /api/v0/models surface answers, records the RESIDENT count and the local
     * sleep-zone / thermal state.  local_hour_24 / gpu_temp_celsius are
     * injectable for tests; the sentinels resolve CYBER_LMSTUDIO_HOUR then the
     * live clock, and hwmon.
     *
     * The sleep-zone (21:00-09:00) and 76 C thermal checks run FIRST: inside
     * either the result is a typed NODATA (lmstudio_sleep_zone_reason /
     * lmstudio_thermal_lockout_reason) with socket_opened=false and NO socket
     * work at all. */
    ModelProbeResult probe_models(int local_hour_24 = kNodataLocalHour,
                                  double gpu_temp_celsius = kNodataGpuTempC) const;

    /* Read-only status query (GET /api/v0/models): lists the available models
     * and measures the resident set from the server's own state=="loaded"
     * entries.  Unlike probe_models()/discover_models()/ensure_resident() this
     * opens no load or unload path, so the sleep zone and thermal ceiling are
     * reported but do NOT refuse it.  No socket is opened when the base URL is
     * invalid or non-loopback; an absent server yields a typed NODATA
     * (server_up=false, residency_nodata="NODATA:..."), never a crash and
     * never a fabricated zero-with-no-reason.  local_hour_24 and
     * gpu_temp_celsius are injectable exactly like the other entry points. */
    LmStudioStatusSnapshot status_snapshot(int local_hour_24 = kNodataLocalHour,
                                           double gpu_temp_celsius = kNodataGpuTempC) const;

    /* GET /api/v0/models and read the loaded model's context window
     * (loaded_context_length, then max_context_length). Caches a successful
     * discovery. Never guesses: an absent field is NODATA:window-unknown.
     * Refuses in the sleep zone / at the thermal ceiling before any socket.
     *
     * local_hour_24 is injectable for tests like every other local entry
     * point; the sentinel resolves CYBER_LMSTUDIO_HOUR then the live clock
     * EXACTLY ONCE, and that one resolved hour drives the quiet-hours
     * decision.  The probe never performs an independent clock read of its
     * own, so an injected hour behaves identically at any wall-clock hour. */
    ContextWindowProbe probe_context_window(int local_hour_24 = kNodataLocalHour) const;

    /* GET /api/v0/models with the operator key.  Parses every entry
     * (id, type, state, max/loaded context, quantization, params), registers
     * each published window in `limits` when supplied, ranks the models for
     * the router (see RankedLocalModel) and refreshes discovered_models() /
     * model_ranking() on this instance - new models are visible without a
     * restart.  Typed NODATA on a missing key or a 401/403. */
    /* Also records resident_count / resident_models from the same payload and
     * the local sleep-zone / thermal state (injectable hour and temperature).
     * Sleep-zone / thermal refusal happens before any socket, exactly as in
     * probe_models(). */
    DiscoverModelsResult discover_models(cyber::ctxm::LimitRegistry* limits = nullptr,
                                         int    local_hour_24 = kNodataLocalHour,
                                         double gpu_temp_celsius = kNodataGpuTempC) const;

    /* Last discovery snapshot from this instance (empty before the first
     * successful discover_models()). */
    std::vector<DiscoveredLocalModel> discovered_models() const;
    std::vector<RankedLocalModel>      model_ranking() const;

    /* This provider's context row: config override > discovered > documented
     * default. known=false only for the default (NODATA:window-unknown). */
    ContextWindowResolution context_window() const;
    /* floor((window - reserve) * high_water) for LM Studio. */
    uint64_t context_budget_tokens(std::string* nodata_reason = nullptr) const;

    /* Ensures exactly ONE model is resident.
     *
     * - the local hour is resolved FIRST (injected > CYBER_LMSTUDIO_HOUR >
     *   localtime_r).  Inside the 21:00-09:00 sleep zone, or at/above the
     *   thermal ceiling, the call returns the typed NODATA refusal
     *   (lmstudio_sleep_zone_reason / lmstudio_thermal_lockout_reason) with
     *   quiet_hours_blocked set and the quiet-unload seam fired once, and
     *   opens NO socket: the refusals precede the lock and every HTTP call.
     * - the 120 s dwell guard is shared per VRAM lock path across client
     *   instances (in-process) and, when dwell_state_path is configured, across
     *   fresh processes, so a swap within 120 s of the last load is refused even
     *   when a new LmStudioClient was constructed for the call.
     * - every non-target resident model is unloaded, including when the target
     *   is already resident among others.
     * - the hardware-aware LoadProfile (detected envelope + model size)
     *   supplies context_length / gpu_layers / eval_batch_size / threads /
     *   flash_attention / offload_kv and is persisted to load_profile_path.
     *
     * The GpuVramLock stays held after a successful call so the following
     * chat_completion_stream() runs under the same lock; the stream releases
     * it. */
    /* gpu_temp_celsius is injectable for tests; the sentinel reads hwmon and
     * an unreadable sensor stays a typed NODATA (never a cool-looking guess). */
    ResidencyResult ensure_resident(const std::string& target_model,
                                    const std::string& lock_path = "",
                                    bool force_swap_ignore_dwell = false,
                                    int local_hour_24 = kNodataLocalHour,
                                    const std::string& load_profile_path =
                                        ".cyber/load_profiles.tsv",
                                    double gpu_temp_celsius = kNodataGpuTempC) const;

    /* Quiet-unload seam.  Called once when ensure_resident() finds quiet
     * hours active.  The client itself refuses socket-free in the sleep zone
     * and leaves the resident set untouched; the hook is where the daemon
     * (U17 `lmstudio.unload_local`) performs the unload.  Wiring it to the
     * daemon loop is the daemon's job; this class only provides and invokes
     * the hook. */
    using QuietUnloadCallback = std::function<void(std::string_view reason)>;
    void set_quiet_unload_callback(QuietUnloadCallback cb) const;

    /* Unload-only entry point for the quiet-hours / thermal drain (U17
     * `lmstudio.unload_local`).  Unlike ensure_resident() this never loads:
     *
     * - it runs only when the local GPU must be drained: inside the
     *   21:00-09:00 sleep zone OR at/above the thermal ceiling.  Outside both
     *   it is a typed NODATA refusal and opens no socket.  An unreadable
     *   clock is NODATA too - it is never treated as "awake".
     * - it takes the same GpuVramLock as ensure_resident() NON-blocking.  A
     *   load holds that lock for its whole lifetime, so a held lock is a
     *   typed ELOCK_BUSY refusal: an unload can never race a load.  (fcntl
     *   locks are per-process, so a lock already held by THIS client is
     *   checked explicitly as well.)
     * - it queries /api/v0/models, unloads every resident chat model, then
     *   re-queries and refuses unless none remain.  Embedding models are not
     *   chat-routable and are left alone.
     * - zero resident chat models is a successful no-op: no redundant
     *   unload request is sent.
     *
     * local_hour_24 / gpu_temp_celsius are injectable for tests exactly like
     * the other local entry points. */
    UnloadResult unload_resident_model(const std::string& reason,
                                       const std::string& lock_path = "",
                                       int local_hour_24 = kNodataLocalHour,
                                       double gpu_temp_celsius = kNodataGpuTempC) const;

    ChatCompletionStreamResult chat_completion_stream(const ChatCompletionRequest& req,
                                                      NativeSession* session = nullptr,
                                                      AimdGovernor* aimd = nullptr,
                                                      const StreamTokenCallback& on_token = nullptr) const;

private:
    LmStudioConfig      cfg_;
    VramKvCliffGuard    vram_guard_;
    mutable uint64_t    last_load_ns_ = 0;
    mutable std::string last_loaded_model_;
    /* Residency lock spanning load + stream; released when the stream ends. */
    mutable std::unique_ptr<GpuVramLock> held_lock_;
    mutable QuietUnloadCallback         quiet_unload_cb_;
    /* Cached server discovery; 0 means nothing discovered yet. */
    mutable uint64_t    discovered_window_tokens_ = 0;
    mutable std::string discovered_window_model_;
    /* Live discovery snapshot; replaced atomically per discover_models(). */
    mutable std::vector<DiscoveredLocalModel> discovered_models_;
    mutable std::vector<RankedLocalModel>      model_ranking_;
};

/* Plan 42 retired the legacy LM Studio setup writer. The call fails closed with
 * typed NODATA:lmstudio-archived and writes no .cyber/lmstudio.toml,
 * .cyber/substrate.toml or .cyber/lmstudio_mcp.json files. */
SetupWriteResult write_lmstudio_setup(const std::string& repo_root,
                                      const LmStudioConfig& cfg = {});

} // namespace cyber::fleet
