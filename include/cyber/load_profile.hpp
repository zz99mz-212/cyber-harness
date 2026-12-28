#pragma once

/*
 * Dynamic load profiling for the LM Studio end (Plan 05).
 * =====================================================
 *
 * The loader should not use one hand-written `--n-gpu-layers` / `--ctx-size`
 * pair for every model.  This module derives a starting profile from the
 * measured hardware envelope and then tunes it with an AIMD loop driven by
 * real observations (tokens/s, VRAM in use, OOM, slowness).
 *
 * Absence is typed, never zero-as-unknown:
 *   - HardwareEnvelope::vram_bytes == 0   => vram_nodata is set
 *   - HardwareEnvelope::ram_bytes  == 0   => ram_nodata  is set
 *
 * The KV accounting uses nominal per-layer constants because the loader does
 * not parse GGUF metadata.  They are deliberately conservative and are
 * documented at their definitions; the server's reported
 * `loaded_context_length` remains authoritative once a model is loaded.
 */

#include "cyber/tunables.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace cyber::fleet {

inline constexpr uint64_t kMibBytes = 1024ULL * 1024ULL;
inline constexpr uint64_t kGibBytes = 1024ULL * kMibBytes;

/* Fraction of total VRAM a profile may ever plan against. */
inline constexpr uint64_t kVramUsableNumerator   = 9;
inline constexpr uint64_t kVramUsableDenominator = 10;

/* RX 6600 PreparedContract (Plan 30 §6.7 / §12.1).
 *
 * Load-time fail-closed fence for the reference 8 GB card: the resident slab
 * may never exceed 7,680 MiB (zero GTT spill) and the hot MALL/Infinity-Cache
 * footprint may never exceed 24 MiB of the 32 MiB part.  The driver exposes no
 * occupancy counter for the MALL, so a real caller leaves that tier as typed
 * absence rather than inventing a zero; this struct only judges numbers that
 * were actually supplied.
 *
 * Lives in its own namespace because lmstudio_client.cpp keeps a private
 * (anonymous-namespace) PreparedContract with the same intent; an unqualified
 * `PreparedContract` there must keep resolving to that one. */
namespace rx6600 {

struct PreparedContract {
    static constexpr uint64_t kMallMaxBytes       = 24ULL * kMibBytes;
    static constexpr uint64_t kVramSlabMaxBytes   = 7680ULL * kMibBytes;
    static constexpr uint64_t kHostRamTargetBytes = 4096ULL * kMibBytes;
    static constexpr uint64_t kCtxVramReserveBytes = 768ULL * kMibBytes;

    uint64_t vram_mall_hot_bytes{0};
    uint64_t vram_slab_bytes{0};
    uint64_t ddr4_pinned_bytes{0};
    uint64_t nvme_uring_slab_bytes{0};

    /* Returns false on the first breached ceiling and writes the exact verdict:
     *   "RED:vram-contract-exceeded"      (slab  > 7,680 MiB)
     *   "RED:mall-hot-contract-exceeded"  (MALL  > 24 MiB)
     * A contract inside both ceilings returns true and clears `reason`. */
    bool validate_fail_closed(std::string* reason = nullptr) const noexcept;
};

} // namespace rx6600

/* Production load fence shared by the LM Studio residency path: judges a
 * planned VRAM slab (and the MALL hot footprint when it was actually
 * measured) against the RX 6600 PreparedContract.
 *
 * Returns an empty string when both supplied numbers are inside their
 * ceilings.  Otherwise it returns the typed refusal
 *
 *   RED:lmstudio:prepared-contract-exceeded
 *
 * and, when `tier_reason` is supplied, the underlying tier verdict
 * (RED:vram-contract-exceeded / RED:mall-hot-contract-exceeded).  A caller
 * must not start a load on a non-empty result.  An unmeasured tier is passed
 * as 0 and is therefore not judged - absence is never a fabricated zero. */
std::string prepared_contract_refusal(uint64_t vram_slab_bytes,
                                      uint64_t vram_mall_hot_bytes = 0,
                                      std::string* tier_reason = nullptr) noexcept;

/* Nominal dense-transformer shape used when GGUF metadata is unavailable.
 * 32 layers and 8% of the weights outside the layer stack (embeddings, head,
 * norms) is a middle-of-the-road 7-9B layout.  A partial offload is therefore
 * an estimate, and the reason string says so. */
inline constexpr uint32_t kNominalTransformerLayers = 32;
inline constexpr uint64_t kNonLayerWeightPermille   = 80; /* 8.0% */

/* KV bytes per token for one layer.
 *   f16 : 2 (K and V) x 1024 elements x 2 bytes = 4096 B, i.e. 8 KV heads
 *         with head_dim 128 - the common 7-9B GQA shape.
 *   q8_0: q8_0 stores ~1.0625 bytes/element (32-element block: 2 B scale +
 *         32 x 1 B), so 4096 x 1.0625 / 2 = 2176 B.
 *   q4_0: 32-element block of 2 B scale + 16 B nibbles = 0.5625 B/element,
 *         so 4096 x 0.5625 / 2 = 1152 B.
 * These are planning constants, not a measurement of a particular model. */
inline constexpr uint64_t kKvBytesPerTokenPerLayerF16 = 4096;
inline constexpr uint64_t kKvBytesPerTokenPerLayerQ8  = 2176;
inline constexpr uint64_t kKvBytesPerTokenPerLayerQ4  = 1152;

inline constexpr uint64_t kMinContextTokens      = 512;
inline constexpr uint64_t kMaxContextTokens      = 131072;
/* Max-context policy planning ceiling (1M tokens).  The model's trained
 * window, discovered from the server later, remains authoritative. */
inline constexpr uint64_t kMaxContextTokensAggressive = 1048576;
inline constexpr uint64_t kPreferredContextTokens = 16384;
/* Below this context an all-layers load is not useful: keep the weights on the
 * GPU only when at least this much KV fits beside them, otherwise offload a
 * subset and leave real KV headroom. */
inline constexpr uint64_t kMinUsefulContextTokens = 4096;
inline constexpr uint64_t kContextAlignTokens    = 256;
inline constexpr uint64_t kContextStepTokens     = 2048;
inline constexpr uint64_t kDefaultCpuContextTokens = 8192;
inline constexpr int      kGpuLayerStep          = 4;

/* Max-context policy reserves this much VRAM for the driver / compute
 * scratch buffers so a planned context never fills the card completely. */
inline constexpr uint64_t kVramSafetyMarginBytes = 256 * kMibBytes;
/* With NODATA VRAM, always leave this much system RAM free. */
inline constexpr uint64_t kRamFreeSafetyBytes = 2 * kGibBytes;
/* "Weights are small" for the max-context policy: below half of the 90%
 * VRAM budget. */
inline constexpr uint64_t kSmallWeightsNumerator   = 1;
inline constexpr uint64_t kSmallWeightsDenominator = 2;

/* Throughput thresholds for the AIMD loop (tokens/s). */
inline constexpr double kSlowTokensPerSec = 5.0;
inline constexpr double kGoodTokensPerSec = 8.0;

/* Tunable names the AIMD loop reads its bounds from.  They are declared by
 * declare_load_profile_tunables(); an absent tunable falls back to the
 * documented hard bounds below. */
inline constexpr const char* kTunableGpuLayers  = "lmstudio.gpu_layers";
inline constexpr const char* kTunableContext     = "lmstudio.context_length";
inline constexpr const char* kTunableBatch       = "lmstudio.batch_size";
inline constexpr const char* kTunableThreads     = "lmstudio.threads";
inline constexpr const char* kTunableParallel    = "lmstudio.parallel_slots";

struct HardwareEnvelope {
    uint64_t vram_bytes  = 0;
    uint64_t ram_bytes   = 0;
    uint32_t cpu_cores   = 0;
    uint32_t cpu_threads = 0;
    bool     vulkan      = false;

    /* Typed absence.  Empty when the corresponding byte count is measured. */
    std::string vram_nodata;
    std::string ram_nodata;

    bool vram_known() const noexcept { return vram_bytes > 0; }
    bool ram_known() const noexcept { return ram_bytes > 0; }
};

/* Probes sysfs DRM for total VRAM, /proc/meminfo for RAM, sysconf plus sysfs
 * CPU topology for cores, and Vulkan ICD manifests for the backend flag.
 * Unreadable fields stay 0 with a NODATA reason. */
HardwareEnvelope detect_envelope();

/* Testable probe: same logic against explicit roots. */
HardwareEnvelope detect_envelope(const std::string& sysfs_drm_root,
                                 const std::string& meminfo_path,
                                 const std::string& vulkan_icd_root);

struct LoadProfile {
    std::string model;
    /* Selectable context policy.  Balanced keeps the documented KV share;
     * MaxContext pushes small-weight models up to the VRAM cap. */
    enum class Policy : uint8_t {
        Balanced = 0,
        MaxContext = 1,
    };
    Policy      policy        = Policy::Balanced;
    int         gpu_layers    = 0;   /* -1 = all layers */
    uint64_t    context_length = 0;
    uint64_t    batch_size    = 0;
    uint32_t    threads       = 0;
    uint32_t    parallel_slots = 1;
    std::string kv_cache_type;       /* "f16", "q8_0" or "q4_0" */
    bool        flash_attention = false;
    bool        offload_kv    = false;
    std::string reason;             /* per-field documented justification */
};

std::string_view context_policy_name(LoadProfile::Policy policy) noexcept;
bool context_policy_from_string(std::string_view name, LoadProfile::Policy& out) noexcept;

/* Fits weights + KV into ~90% of VRAM.  All layers when they fit, otherwise
 * the layer count that fits while reserving a quarter of VRAM for KV.
 * model_bytes == 0 is NODATA and yields a conservative CPU profile.
 *
 * Policy::Balanced is the original behavior.  Policy::MaxContext, when the
 * weights are under half of the 90% budget, spends everything down to a
 * 256 MiB VRAM margin on context: q8_0 KV first, q4_0 when that buys more
 * context, and a batch floor of 512. */
LoadProfile default_profile(const HardwareEnvelope& envelope,
                            const std::string& model,
                            uint64_t model_bytes,
                            LoadProfile::Policy policy = LoadProfile::Policy::Balanced);

struct Observation {
    double   tokens_per_sec  = 0.0;
    uint64_t vram_used_bytes = 0;
    bool     oom             = false;
    bool     slow            = false;
};

/* AIMD: on OOM or slowness halve/quarter the context (then shed layers at the
 * context floor); on measured VRAM headroom and good tokens/s add context and
 * layers.  Never exceeds the envelope's 90% VRAM cap or the registry bounds.
 * Always returns a profile with a non-empty reason, changed or not. */
LoadProfile tune(const HardwareEnvelope& envelope,
                 const LoadProfile& current,
                 const Observation& observation,
                 const cyber::tune::TunableRegistry& registry);

/* Declares the lmstudio.* knobs (defaults and admissible bounds) into any
 * registry.  Duplicates are left untouched. */
void declare_load_profile_tunables(cyber::tune::TunableRegistry& registry);

/* Per-model TSV persistence.  save() replaces the row for profile.model and
 * keeps every other model's row (atomic write + rename).  load() returns
 * nullopt with a typed NODATA reason when the file or row is absent/malformed. */
bool save_load_profile(const std::string& path, const LoadProfile& profile,
                       std::string* err = nullptr);
std::optional<LoadProfile> load_load_profile(const std::string& path,
                                            const std::string& model,
                                            std::string* err = nullptr);

} // namespace cyber::fleet
