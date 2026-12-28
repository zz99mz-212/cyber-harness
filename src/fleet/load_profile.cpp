#include "cyber/load_profile.hpp"
#include "cyber/platform.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

namespace cyber::fleet {

namespace {

constexpr uint64_t kKvF16PerToken =
    static_cast<uint64_t>(kNominalTransformerLayers) * kKvBytesPerTokenPerLayerF16;
constexpr uint64_t kKvQ8PerToken =
    static_cast<uint64_t>(kNominalTransformerLayers) * kKvBytesPerTokenPerLayerQ8;
constexpr uint64_t kKvQ4PerToken =
    static_cast<uint64_t>(kNominalTransformerLayers) * kKvBytesPerTokenPerLayerQ4;

uint64_t align_down(uint64_t v, uint64_t a) noexcept {
    return a == 0 ? v : (v / a) * a;
}

uint64_t mib(uint64_t bytes) noexcept {
    return (bytes + kMibBytes / 2) / kMibBytes;
}

uint64_t kv_bytes_per_token(std::string_view kv_type) noexcept {
    if (kv_type == "q4_0") return kKvQ4PerToken;
    if (kv_type == "q8_0") return kKvQ8PerToken;
    return kKvF16PerToken;
}

/* RX 6600 PreparedContract: on an 8 GB-class card the resident slab is hard
 * capped at 7,680 MiB (zero GTT spill) and 768 MiB is reserved for the context
 * ring.  90% of the reported VRAM is below the slab on the 8 GB card, so this
 * only ever tightens a plan; a larger card is not capped. */
constexpr uint64_t kEightGbClassVramBytes   = 9 * kGibBytes;
constexpr uint64_t kPreparedContractSlabBytes =
    rx6600::PreparedContract::kVramSlabMaxBytes;

uint64_t usable_vram_bytes(uint64_t vram_bytes) noexcept {
    uint64_t usable = vram_bytes * kVramUsableNumerator / kVramUsableDenominator;
    if (vram_bytes > 0 && vram_bytes <= kEightGbClassVramBytes) {
        usable = std::min(usable, kPreparedContractSlabBytes);
    }
    return usable;
}

/* Sysfs attribute through the platform seam: typed NODATA on any other OS. */
bool read_first_u64(const std::filesystem::path& path, uint64_t& out) {
    std::string text;
    std::string err;
    if (!cyber::platform::sysfs_text(path.string(), &text, &err)) return false;
    std::istringstream iss(text);
    uint64_t v = 0;
    if (!(iss >> v)) return false;
    out = v;
    return true;
}

} // namespace

/* ===================== RX 6600 PreparedContract ===================== */

namespace rx6600 {

bool PreparedContract::validate_fail_closed(std::string* reason) const noexcept {
    if (vram_slab_bytes > kVramSlabMaxBytes) {
        if (reason) *reason = "RED:vram-contract-exceeded";
        return false;
    }
    if (vram_mall_hot_bytes > kMallMaxBytes) {
        if (reason) *reason = "RED:mall-hot-contract-exceeded";
        return false;
    }
    if (reason) reason->clear();
    return true;
}

} // namespace rx6600

std::string prepared_contract_refusal(uint64_t vram_slab_bytes,
                                      uint64_t vram_mall_hot_bytes,
                                      std::string* tier_reason) noexcept {
    rx6600::PreparedContract contract;
    contract.vram_slab_bytes     = vram_slab_bytes;
    contract.vram_mall_hot_bytes = vram_mall_hot_bytes;
    std::string why;
    if (contract.validate_fail_closed(&why)) {
        if (tier_reason) tier_reason->clear();
        return {};
    }
    if (tier_reason) *tier_reason = why;
    return "RED:lmstudio:prepared-contract-exceeded";
}

/* ===================== Hardware envelope ===================== */

HardwareEnvelope detect_envelope(const std::string& sysfs_drm_root,
                                 const std::string& meminfo_path,
                                 const std::string& vulkan_icd_root) {
    namespace fs = std::filesystem;
    HardwareEnvelope env;
    std::error_code ec;

    /* VRAM: total memory of the largest DRM card that exposes it.  No card at
     * all is typed "GPU absent" - never 0 MiB dressed up as a measurement.  A
     * card whose VRAM node exists but cannot be read is a different reason. */
    bool card_seen = false;
    if (fs::exists(sysfs_drm_root, ec)) {
        uint64_t best = 0;
        for (const auto& entry : fs::directory_iterator(sysfs_drm_root, ec)) {
            const std::string name = entry.path().filename().string();
            if (name.rfind("card", 0) != 0) continue;
            /* cardN only: cardN-DP-1 and friends are connectors, not cards. */
            if (name.size() < 5 || name.find_first_not_of("0123456789", 4) != std::string::npos)
                continue;
            card_seen = true;
            uint64_t total = 0;
            if (read_first_u64(entry.path() / "device" / "mem_info_vram_total", total)) {
                best = std::max(best, total);
            }
        }
        if (best > 0) env.vram_bytes = best;
    }
    if (env.vram_bytes == 0) {
        env.vram_nodata = card_seen ? "NODATA:vram-unreadable" : "NODATA:gpu-absent";
    }

    /* RAM: MemTotal from /proc/meminfo (reported in kB) through the seam. */
    {
        std::string meminfo;
        std::string meminfo_err;
        bool        have_meminfo = false;
        try {
            have_meminfo = cyber::platform::proc_text(meminfo_path, &meminfo, &meminfo_err);
        } catch (...) {
            /* A path that cannot be streamed (e.g. a directory) is NODATA, not
             * an exception escaping into the caller. */
            have_meminfo = false;
        }
        if (have_meminfo) {
            std::istringstream lines(meminfo);
            std::string line;
            while (std::getline(lines, line)) {
                if (line.rfind("MemTotal:", 0) != 0) continue;
                std::istringstream ss(line.substr(9));
                uint64_t kb = 0;
                if (ss >> kb && kb > 0) env.ram_bytes = kb * 1024ULL;
                break;
            }
        }
    }
    if (env.ram_bytes == 0) env.ram_nodata = "NODATA:meminfo-unreadable";

    /* Threads from sysconf; physical cores from sysfs topology when present. */
    const long online = ::sysconf(_SC_NPROCESSORS_ONLN);
    env.cpu_threads = online > 0 ? static_cast<uint32_t>(online) : 1u;
    {
        std::set<std::pair<int, int>> packages_and_cores;
        const fs::path cpu_root =
            fs::path(cyber::platform::sysfs_root()) / "devices/system/cpu";
        if (fs::exists(cpu_root, ec)) {
            for (const auto& entry : fs::directory_iterator(cpu_root, ec)) {
                const std::string name = entry.path().filename().string();
                if (name.rfind("cpu", 0) != 0 || name.size() <= 3) continue;
                if (name.find_first_not_of("0123456789", 3) != std::string::npos) continue;
                uint64_t pkg = 0, core = 0;
                if (!read_first_u64(entry.path() / "topology" / "physical_package_id", pkg)) continue;
                if (!read_first_u64(entry.path() / "topology" / "core_id", core)) continue;
                packages_and_cores.emplace(static_cast<int>(pkg), static_cast<int>(core));
            }
        }
        env.cpu_cores = packages_and_cores.empty()
                            ? env.cpu_threads
                            : static_cast<uint32_t>(packages_and_cores.size());
        /* Offline CPUs can still have topology entries; never claim more
         * physical cores than online threads. */
        if (env.cpu_cores > env.cpu_threads) env.cpu_cores = env.cpu_threads;
    }

    /* Vulkan backend: at least one ICD manifest is installed. */
    if (fs::exists(vulkan_icd_root, ec)) {
        for (const auto& entry : fs::directory_iterator(vulkan_icd_root, ec)) {
            if (entry.path().extension() == ".json") {
                env.vulkan = true;
                break;
            }
        }
    }
    return env;
}

HardwareEnvelope detect_envelope() {
    return detect_envelope(cyber::platform::sysfs_root() + "/class/drm", "/proc/meminfo",
                           "/usr/share/vulkan/icd.d");
}

/* ===================== Default profile ===================== */

std::string_view context_policy_name(LoadProfile::Policy policy) noexcept {
    switch (policy) {
        case LoadProfile::Policy::Balanced:   return "balanced";
        case LoadProfile::Policy::MaxContext: return "max_context";
    }
    return "balanced";
}

bool context_policy_from_string(std::string_view name,
                                LoadProfile::Policy& out) noexcept {
    if (name == "balanced" || name == "0") {
        out = LoadProfile::Policy::Balanced;
        return true;
    }
    if (name == "max_context" || name == "max-context" || name == "1") {
        out = LoadProfile::Policy::MaxContext;
        return true;
    }
    return false;
}

LoadProfile default_profile(const HardwareEnvelope& envelope,
                            const std::string& model,
                            uint64_t model_bytes,
                            LoadProfile::Policy policy) {
    LoadProfile p;
    p.model = model;
    p.policy = policy;
    p.threads = envelope.cpu_cores > 0
                    ? envelope.cpu_cores
                    : (envelope.cpu_threads > 0 ? envelope.cpu_threads : 1u);
    p.parallel_slots = 1;
    p.flash_attention = envelope.vulkan;

    std::ostringstream why;
    why << "policy=" << context_policy_name(policy) << "; ";

    /* No GPU VRAM, or no model size: a conservative CPU profile is the only
     * honest answer.  Never guess an offload that cannot be backed by a fit. */
    if (!envelope.vram_known() || model_bytes == 0) {
        p.gpu_layers = 0;
        p.kv_cache_type = "q8_0";
        p.offload_kv = false;
        p.batch_size = 128;

        uint64_t ctx = kDefaultCpuContextTokens;
        if (envelope.ram_known()) {
            /* Never plan into the last 2 GiB of system RAM, then use only half
             * of what remains for KV so the model and the OS still fit. */
            const uint64_t free_budget =
                envelope.ram_bytes > kRamFreeSafetyBytes
                    ? envelope.ram_bytes - kRamFreeSafetyBytes
                    : envelope.ram_bytes / 2;
            ctx = align_down((free_budget / 2) / kKvQ8PerToken, kContextAlignTokens);
        }
        const uint64_t ceiling = policy == LoadProfile::Policy::MaxContext
                                     ? kMaxContextTokensAggressive
                                     : kMaxContextTokens;
        p.context_length = std::clamp<uint64_t>(ctx, kMinContextTokens, ceiling);

        if (!envelope.vram_known()) {
            why << "vram="
                << (envelope.vram_nodata.empty() ? "NODATA:vram-unreadable" : envelope.vram_nodata)
                << " -> gpu_layers=0 (CPU only); ";
        }
        if (model_bytes == 0) {
            why << "model_bytes=NODATA -> gpu_layers=0 (no weight estimate); ";
        }
        why << "context=" << p.context_length << " ["
            << (envelope.ram_known() ? "half of RAM above the 2 GiB reserve" : "documented 8192 CPU default")
            << ", q8_0 KV at " << kKvQ8PerToken << " B/token, " << kContextAlignTokens
            << "-token aligned]; ";
        why << "batch=128 [CPU prefill]; ";
        why << "threads=" << p.threads << " [physical cores]; ";
        why << "parallel_slots=1 [CPU-only: do not duplicate the KV cache]; ";
        why << "kv_cache=q8_0 [CPU memory pressure]; ";
        why << "flash_attention=" << (p.flash_attention ? "on" : "off") << " ["
            << (envelope.vulkan ? "Vulkan backend" : "no Vulkan backend") << "]; ";
        why << "offload_kv=off [no GPU layers]";
        p.reason = why.str();
        return p;
    }

    const uint64_t usable = usable_vram_bytes(envelope.vram_bytes);
    /* All layers only when the weights fit AND a useful KV window fits beside
     * them; a barely-fitting model would otherwise get a toy context. */
    const bool all_fit =
        model_bytes <= usable &&
        (usable - model_bytes) >= kMinUsefulContextTokens * kKvQ8PerToken;

    uint64_t weights_on_gpu = 0;
    uint64_t non_layer = 0;
    uint64_t per_layer = 0;

    if (all_fit) {
        p.gpu_layers = -1;
        weights_on_gpu = model_bytes;
        why << "gpu_layers=-1 [all " << kNominalTransformerLayers << "; weights "
            << mib(model_bytes) << " MiB fit in " << mib(usable) << " MiB usable VRAM (90%)]; ";
    } else {
        non_layer = model_bytes * kNonLayerWeightPermille / 1000;
        per_layer = (model_bytes - non_layer) / kNominalTransformerLayers;
        const uint64_t kv_reserve = usable / 4;
        uint64_t layers = 0;
        if (per_layer > 0 && usable > kv_reserve + non_layer) {
            layers = (usable - kv_reserve - non_layer) / per_layer;
        }
        if (layers >= kNominalTransformerLayers) layers = kNominalTransformerLayers - 1;
        p.gpu_layers = static_cast<int>(layers);
        weights_on_gpu = non_layer + layers * per_layer;
        why << "gpu_layers=" << p.gpu_layers << "/" << kNominalTransformerLayers
            << " [weights " << mib(model_bytes) << " MiB + "
            << kMinUsefulContextTokens << "-token KV do not fit in " << mib(usable)
            << " MiB usable; 25% of VRAM reserved for KV; per-layer "
            << mib(per_layer) << " MiB, non-layer " << mib(non_layer) << " MiB]; ";
    }

    uint64_t remaining = usable > weights_on_gpu ? usable - weights_on_gpu : 0;
    const uint64_t f16_at_preferred =
        kKvF16PerToken * kPreferredContextTokens;
    /* RX 6600 reference host: Plan 30 §12.1 pins KV to q4_0 and the production
     * loader attests q4_0 post-load.  For a partial offload on the 8 GB-class
     * card q8_0 is not a useful middle rung (32 MiB MALL, KV planned against
     * VRAM): q4_0 halves the KV footprint and matches the attested quant.  A
     * fully resident model keeps f16 when headroom allows it; a CPU-only plan
     * keeps q8_0 because its KV lives in system RAM. */
    const auto planned_kv = [&](int gpu_layers, std::string kv) {
        if (gpu_layers > 0 && envelope.vram_bytes > 0 &&
            envelope.vram_bytes <= kEightGbClassVramBytes) {
            return std::string("q4_0");
        }
        return kv;
    };
    p.kv_cache_type =
        planned_kv(p.gpu_layers, (remaining < f16_at_preferred) ? "q8_0" : "f16");
    uint64_t kvpt = kv_bytes_per_token(p.kv_cache_type);

    /* Even the minimum context may not fit after a barely-fitting all-layers
     * load.  Shed layers until it does instead of planning an overcommit. */
    if (remaining < kMinContextTokens * kvpt && p.gpu_layers < 0) {
        non_layer = model_bytes * kNonLayerWeightPermille / 1000;
        per_layer = model_bytes > non_layer
                        ? (model_bytes - non_layer) / kNominalTransformerLayers
                        : 0;
        const uint64_t need = kMinContextTokens * kKvQ8PerToken;
        if (per_layer > 0 && usable > need) {
            const uint64_t spend = usable - need;
            uint64_t layers = spend > non_layer ? (spend - non_layer) / per_layer : 0;
            if (layers >= kNominalTransformerLayers) layers = kNominalTransformerLayers - 1;
            p.gpu_layers = static_cast<int>(layers);
            weights_on_gpu = non_layer + layers * per_layer;
            remaining = usable > weights_on_gpu ? usable - weights_on_gpu : 0;
            p.kv_cache_type = planned_kv(p.gpu_layers, "q8_0");
            kvpt = kv_bytes_per_token(p.kv_cache_type);
            why << "minimum-context KV did not fit: gpu_layers -> " << p.gpu_layers
                << " with " << p.kv_cache_type << " KV; ";
        }
    }

    bool aggressive = false;
    if (policy == LoadProfile::Policy::MaxContext &&
        model_bytes < usable * kSmallWeightsNumerator / kSmallWeightsDenominator &&
        remaining > kVramSafetyMarginBytes) {
        /* Max-context: spend everything down to the VRAM margin on context.
         * Prefer q8_0 KV; drop to q4_0 only when q8_0 cannot reach the planning
         * ceiling and q4_0 buys more context. */
        aggressive = true;
        const uint64_t kv_budget = remaining - kVramSafetyMarginBytes;
        const uint64_t ctx_q8 = align_down(kv_budget / kKvQ8PerToken, kContextAlignTokens);
        uint64_t chosen_ctx = std::min<uint64_t>(ctx_q8, kMaxContextTokensAggressive);
        std::string chosen_kv = "q8_0";
        if (ctx_q8 < kMaxContextTokensAggressive) {
            const uint64_t ctx_q4 = align_down(kv_budget / kKvQ4PerToken, kContextAlignTokens);
            if (ctx_q4 > ctx_q8) {
                chosen_kv = "q4_0";
                chosen_ctx = std::min<uint64_t>(ctx_q4, kMaxContextTokensAggressive);
            }
        }
        p.kv_cache_type = chosen_kv;
        p.context_length = std::max<uint64_t>(kMinContextTokens, chosen_ctx);
        why << "context=" << p.context_length << " [max_context: weights "
            << mib(model_bytes) << " MiB < 50% of " << mib(usable)
            << " MiB usable; KV budget " << mib(kv_budget) << " MiB after the "
            << mib(kVramSafetyMarginBytes) << " MiB VRAM margin; ";
        if (chosen_kv == "q4_0") {
            why << "q8_0 reached " << ctx_q8 << " < ceiling "
                << kMaxContextTokensAggressive << ", q4_0 reaches " << chosen_ctx << "]; ";
        } else {
            why << "q8_0 reaches the " << kMaxContextTokensAggressive
                << "-token ceiling]; ";
        }
    } else {
        uint64_t ctx = kvpt > 0 ? remaining / kvpt : kMinContextTokens;
        ctx = align_down(ctx, kContextAlignTokens);
        const uint64_t ceiling = policy == LoadProfile::Policy::MaxContext
                                     ? kMaxContextTokensAggressive
                                     : kMaxContextTokens;
        p.context_length = std::clamp<uint64_t>(ctx, kMinContextTokens, ceiling);
        why << "context=" << p.context_length << " [" << mib(remaining)
            << " MiB KV headroom / " << kvpt << " B/token (" << p.kv_cache_type << "), "
            << kContextAlignTokens << "-token aligned";
        if (p.gpu_layers >= 0) why << "; conservative: KV counted against VRAM";
        why << "]; ";
        if (policy == LoadProfile::Policy::MaxContext) {
            why << "max_context not applied [weights " << mib(model_bytes)
                << " MiB are not under 50% of usable VRAM or no margin is left]; ";
        }
    }

    p.parallel_slots =
        (envelope.vram_bytes >= 12 * kGibBytes && p.gpu_layers != 0) ? 2u : 1u;
    const uint64_t base_batch =
        p.gpu_layers == 0 ? 128 : (p.gpu_layers < 0 ? 512 : 256);
    p.batch_size = base_batch * p.parallel_slots;
    if (aggressive) p.batch_size = std::max<uint64_t>(p.batch_size, 512);
    p.offload_kv = (p.gpu_layers < 0) && envelope.vulkan;

    why << "batch=" << p.batch_size << " [base " << base_batch << " x "
        << p.parallel_slots << " slot(s)"
        << (aggressive ? ", raised to the 512 max-context floor" : "") << "]; ";
    why << "threads=" << p.threads << " [physical cores]; ";
    why << "parallel_slots=" << p.parallel_slots << " ["
        << (envelope.vram_bytes >= 12 * kGibBytes ? "VRAM >= 12 GiB" : "VRAM < 12 GiB")
        << "]; ";
    why << "kv_cache=" << p.kv_cache_type << " [";
    if (p.kv_cache_type == "f16") {
        why << "f16 KV at 16k fits the headroom";
    } else if (p.kv_cache_type == "q8_0") {
        why << "q8_0: highest-quality KV that fits the plan";
    } else if (p.gpu_layers > 0 && envelope.vram_bytes > 0 &&
               envelope.vram_bytes <= kEightGbClassVramBytes) {
        why << "q4_0: RX 6600 reference host pins q4_0 KV for a partial offload";
    } else {
        why << "q4_0: q8_0 could not reach the context ceiling";
    }
    why << "]; ";
    why << "flash_attention=" << (p.flash_attention ? "on" : "off") << " ["
        << (envelope.vulkan ? "Vulkan backend supports it" : "no Vulkan backend")
        << "]; ";
    why << "offload_kv=" << (p.offload_kv ? "on" : "off") << " ["
        << (p.gpu_layers < 0 ? "all layers resident"
                            : "partial residency keeps KV on the CPU")
        << "]";
    p.reason = why.str();
    return p;
}

/* ===================== AIMD tuning ===================== */

namespace {

struct Bound {
    double lo = 0.0;
    double hi = 0.0;
};

Bound bound_of(const cyber::tune::TunableRegistry& registry, const char* name,
               Bound fallback) {
    if (const auto t = registry.get(name)) {
        return Bound{t->min_value, t->max_value};
    }
    return fallback;
}

uint64_t clamp_u64(double lo, double hi, uint64_t v) {
    const double dlo = lo < 0.0 ? 0.0 : lo;
    if (v < static_cast<uint64_t>(dlo)) v = static_cast<uint64_t>(dlo);
    if (hi >= 0.0 && v > static_cast<uint64_t>(hi)) v = static_cast<uint64_t>(hi);
    return v;
}

int layers_as_number(int gpu_layers) {
    return gpu_layers < 0 ? static_cast<int>(kNominalTransformerLayers) : gpu_layers;
}

} // namespace

LoadProfile tune(const HardwareEnvelope& envelope,
                 const LoadProfile& current,
                 const Observation& observation,
                 const cyber::tune::TunableRegistry& registry) {
    LoadProfile p = current;
    std::ostringstream why;

    const uint64_t budget =
        envelope.vram_bytes > 0 ? usable_vram_bytes(envelope.vram_bytes) : 0;
    const uint64_t kvpt = kv_bytes_per_token(p.kv_cache_type);

    const Bound gb = bound_of(registry, kTunableGpuLayers,
                              Bound{0.0, static_cast<double>(kNominalTransformerLayers)});
    const Bound cb = bound_of(registry, kTunableContext,
                              Bound{static_cast<double>(kMinContextTokens),
                                    static_cast<double>(kMaxContextTokens)});
    const Bound bb = bound_of(registry, kTunableBatch, Bound{64.0, 4096.0});
    const Bound tb = bound_of(
        registry, kTunableThreads,
        Bound{1.0, static_cast<double>(std::max<uint32_t>(1, envelope.cpu_threads))});
    const Bound pb = bound_of(registry, kTunableParallel, Bound{1.0, 8.0});

    /* Hard cap: the registry maximum, further capped by what the 90% VRAM
     * envelope can hold.  A measured vram_used makes the cap tight; an
     * unmeasured one still caps total KV at the whole budget. */
    const uint64_t planning_ceiling = p.policy == LoadProfile::Policy::MaxContext
                                         ? kMaxContextTokensAggressive
                                         : kMaxContextTokens;
    uint64_t ctx_cap = static_cast<uint64_t>(
        std::min(cb.hi, static_cast<double>(planning_ceiling)));
    if (budget > 0) {
        uint64_t envelope_cap = planning_ceiling;
        if (observation.vram_used_bytes == 0) {
            envelope_cap = kvpt > 0 ? budget / kvpt : planning_ceiling;
        } else if (observation.vram_used_bytes < budget) {
            envelope_cap = p.context_length +
                           (budget - observation.vram_used_bytes) / (kvpt > 0 ? kvpt : 1);
        } else {
            envelope_cap = p.context_length;
        }
        ctx_cap = std::min(ctx_cap, envelope_cap);
    }

    const bool oom = observation.oom;
    const bool slow = observation.slow ||
                      (observation.tokens_per_sec > 0.0 &&
                       observation.tokens_per_sec < kSlowTokensPerSec);
    const bool headroom = budget > 0 && observation.vram_used_bytes > 0 &&
                          observation.vram_used_bytes < budget * 4 / 5;
    const bool good_rate = observation.tokens_per_sec >= kGoodTokensPerSec;

    if (oom) {
        const uint64_t before = p.context_length;
        const uint64_t ctx =
            before > kMinContextTokens
                ? std::max<uint64_t>(kMinContextTokens,
                                     align_down(before / 2, kContextAlignTokens))
                : before;
        if (ctx < before) {
            p.context_length = ctx;
            why << "OOM: context " << before << "->" << ctx << " (halve); ";
        } else {
            const int before_layers = layers_as_number(p.gpu_layers);
            const int after_layers = std::max(0, before_layers - kGpuLayerStep);
            p.gpu_layers = after_layers;
            why << "OOM at context floor " << before << ": gpu_layers "
                << before_layers << "->" << after_layers << "; ";
        }
        /* Never raise KV precision on an OOM: q4_0 -> q8_0 would double the
         * KV footprint.  Only the unquantized f16 cache steps down. */
        if (p.kv_cache_type == "f16") {
            p.kv_cache_type = "q8_0";
            why << "kv_cache f16->q8_0; ";
        }
        if (p.parallel_slots > 1) {
            p.parallel_slots = 1;
            why << "parallel_slots->1; ";
        }
        if (p.batch_size > 256) {
            p.batch_size = 256;
            why << "batch->256; ";
        }
    } else if (slow) {
        const uint64_t before = p.context_length;
        const uint64_t ctx =
            std::max<uint64_t>(kMinContextTokens,
                               align_down(before * 3 / 4, kContextAlignTokens));
        if (ctx < before) {
            p.context_length = ctx;
            why << "slow (" << observation.tokens_per_sec << " tok/s < "
                << kSlowTokensPerSec << "): context " << before << "->" << ctx
                << " (x3/4); ";
        } else {
            const int before_layers = layers_as_number(p.gpu_layers);
            const int after_layers = std::max(0, before_layers - 2);
            p.gpu_layers = after_layers;
            why << "slow at context floor: gpu_layers " << before_layers << "->"
                << after_layers << "; ";
        }
        if (p.parallel_slots > 1) {
            p.parallel_slots = 1;
            why << "parallel_slots->1 to stop KV duplication; ";
        }
    } else if (headroom && good_rate) {
        const uint64_t before = p.context_length;
        uint64_t ctx = align_down(before + kContextStepTokens, kContextAlignTokens);
        if (ctx > ctx_cap) ctx = ctx_cap;
        if (ctx > before) {
            p.context_length = ctx;
            why << "headroom (" << mib(budget - observation.vram_used_bytes)
                << " MiB free) and " << observation.tokens_per_sec << " tok/s >= "
                << kGoodTokensPerSec << ": context " << before << "->" << ctx
                << " (+" << kContextStepTokens << "); ";
        } else {
            why << "headroom and good throughput but context " << before
                << " is at the cap " << ctx_cap << "; ";
        }
        if (p.gpu_layers >= 0 &&
            static_cast<uint32_t>(p.gpu_layers) < kNominalTransformerLayers &&
            budget - observation.vram_used_bytes > 512 * kMibBytes) {
            ++p.gpu_layers;
            why << "gpu_layers->" << p.gpu_layers << " (>=512 MiB headroom); ";
        }
    } else {
        why << "hold [";
        if (budget == 0) {
            why << "VRAM NODATA";
        } else if (observation.vram_used_bytes == 0) {
            why << "VRAM used NODATA";
        } else if (!headroom) {
            why << "no VRAM headroom (" << mib(observation.vram_used_bytes) << "/"
                << mib(budget) << " MiB)";
        } else {
            why << "throughput " << observation.tokens_per_sec
                << " tok/s below raise threshold " << kGoodTokensPerSec;
        }
        why << "]; ";
    }

    /* Clamp every lever into the envelope and the registry bounds. */
    if (p.gpu_layers < 0) {
        p.gpu_layers = -1; /* sentinel: all layers */
    } else {
        const int lo = static_cast<int>(std::max(0.0, gb.lo));
        const int hi = static_cast<int>(
            std::min<double>(gb.hi, static_cast<double>(kNominalTransformerLayers)));
        p.gpu_layers = std::clamp(p.gpu_layers, lo, hi >= lo ? hi : lo);
    }
    {
        const uint64_t lo = static_cast<uint64_t>(std::max(0.0, cb.lo));
        const uint64_t eff_lo = std::min(lo, ctx_cap);
        p.context_length = std::clamp(p.context_length, eff_lo, ctx_cap);
    }
    p.batch_size = clamp_u64(bb.lo, bb.hi, p.batch_size);
    {
        double hi = tb.hi;
        if (envelope.cpu_threads > 0) {
            hi = std::min<double>(hi, static_cast<double>(envelope.cpu_threads));
        }
        p.threads = static_cast<uint32_t>(clamp_u64(tb.lo, hi, p.threads));
    }
    p.parallel_slots =
        static_cast<uint32_t>(clamp_u64(pb.lo, pb.hi, p.parallel_slots));

    why << "final: policy=" << context_policy_name(p.policy)
        << " gpu_layers=" << p.gpu_layers
        << " context=" << p.context_length
        << " batch=" << p.batch_size
        << " threads=" << p.threads
        << " parallel_slots=" << p.parallel_slots
        << " kv=" << p.kv_cache_type
        << " flash=" << (p.flash_attention ? "on" : "off")
        << " offload_kv=" << (p.offload_kv ? "on" : "off");
    p.reason = why.str();
    return p;
}

/* ===================== Tunable declarations ===================== */

void declare_load_profile_tunables(cyber::tune::TunableRegistry& registry) {
    struct Spec {
        const char* name;
        const char* unit;
        const char* description;
        double      value;
        double      lo;
        double      hi;
    };
    const Spec specs[] = {
        {kTunableGpuLayers, "layers",
         "GPU layers to offload (-1 is the all-layers sentinel); AIMD raises under VRAM headroom and lowers on OOM.",
         0.0, 0.0, static_cast<double>(kNominalTransformerLayers)},
        {kTunableContext, "tokens",
         "Context window requested from the loader; hard-capped by the 90% VRAM envelope.",
         8192.0, static_cast<double>(kMinContextTokens),
         static_cast<double>(kMaxContextTokensAggressive)},
        {kTunableBatch, "tokens",
         "Prompt batch size: per-slot base multiplied by the parallel slot count.",
         512.0, 64.0, 4096.0},
        {kTunableThreads, "threads",
         "CPU threads for the non-offloaded graph; physical cores by default.",
         1.0, 1.0, 256.0},
        {kTunableParallel, "slots",
         "Parallel decode slots; kept at 1 below 12 GiB VRAM so the KV cache is not duplicated.",
         1.0, 1.0, 8.0},
    };
    for (const Spec& s : specs) {
        cyber::tune::Tunable t;
        t.name          = s.name;
        t.group         = "lmstudio";
        t.unit          = s.unit;
        t.description   = s.description;
        t.value         = s.value;
        t.default_value = s.value;
        t.min_value     = s.lo;
        t.max_value     = s.hi;
        t.source        = cyber::tune::TuneSource::CodeDefault;
        t.revision      = 0;
        std::string ignored;
        (void)registry.declare(t, &ignored);
    }
}

/* ===================== Per-model TSV persistence ===================== */

namespace {

constexpr std::string_view kLoadProfileHeader = "cyber-load-profile\t1";

std::string sanitize_tsv(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    }
    return out;
}

std::vector<std::string> split_tabs(std::string_view line) {
    std::vector<std::string> out;
    size_t start = 0;
    for (;;) {
        const size_t pos = line.find('\t', start);
        if (pos == std::string_view::npos) {
            out.emplace_back(line.substr(start));
            break;
        }
        out.emplace_back(line.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

} // namespace

bool save_load_profile(const std::string& path, const LoadProfile& profile,
                       std::string* err) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path p(path);
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);

    std::ostringstream row;
    row << sanitize_tsv(profile.model) << '\t'
        << profile.gpu_layers << '\t'
        << profile.context_length << '\t'
        << profile.batch_size << '\t'
        << profile.threads << '\t'
        << profile.parallel_slots << '\t'
        << sanitize_tsv(profile.kv_cache_type) << '\t'
        << (profile.flash_attention ? 1 : 0) << '\t'
        << (profile.offload_kv ? 1 : 0) << '\t'
        << sanitize_tsv(profile.reason) << '\t'
        << context_policy_name(profile.policy);
    const std::string new_row = row.str();

    /* Canonical rewrite: keep the header first and every other model's row in
     * its original position, replacing this model's row in place (and folding
     * away any duplicate rows).  A load -> save round-trip is therefore
     * byte-identical for an already-canonical file. */
    std::vector<std::string> lines;
    lines.emplace_back(kLoadProfileHeader);
    bool replaced = false;
    {
        std::ifstream in(path);
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty() || line.rfind("cyber-load-profile\t", 0) == 0) continue;
            const auto fields = split_tabs(line);
            if (!fields.empty() && fields.front() == profile.model) {
                if (!replaced) {
                    lines.push_back(new_row);
                    replaced = true;
                }
                continue;
            }
            lines.push_back(line);
        }
    }
    if (!replaced) lines.push_back(new_row);

    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) {
            if (err) *err = "load-profile: open failed: " + tmp;
            return false;
        }
        for (const auto& l : lines) out << l << '\n';
        if (!out) {
            if (err) *err = "load-profile: write failed: " + tmp;
            return false;
        }
    }
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        if (err) *err = std::string("load-profile: rename failed: ") + std::strerror(errno);
        std::remove(tmp.c_str());
        return false;
    }
    return true;
}

std::optional<LoadProfile> load_load_profile(const std::string& path,
                                            const std::string& model,
                                            std::string* err) {
    std::ifstream in(path);
    if (!in) {
        if (err) *err = "NODATA:load-profile-absent:" + path;
        return std::nullopt;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line.rfind("cyber-load-profile\t", 0) == 0) continue;
        const auto f = split_tabs(line);
        if (f.size() < 10 || f[0] != model) continue;
        try {
            LoadProfile p;
            p.model           = f[0];
            p.gpu_layers      = std::stoi(f[1]);
            p.context_length  = std::stoull(f[2]);
            p.batch_size      = std::stoull(f[3]);
            p.threads         = static_cast<uint32_t>(std::stoul(f[4]));
            p.parallel_slots  = static_cast<uint32_t>(std::stoul(f[5]));
            p.kv_cache_type   = f[6];
            p.flash_attention = std::stoi(f[7]) != 0;
            p.offload_kv      = std::stoi(f[8]) != 0;
            p.reason          = f[9];
            /* Field 10 is the policy; rows written before it existed are
             * balanced by definition. */
            p.policy = LoadProfile::Policy::Balanced;
            if (f.size() >= 11) {
                LoadProfile::Policy parsed = LoadProfile::Policy::Balanced;
                if (context_policy_from_string(f[10], parsed)) p.policy = parsed;
            }
            if (p.gpu_layers < -1 || p.context_length == 0 || p.threads == 0 ||
                p.parallel_slots == 0) {
                if (err) *err = "NODATA:load-profile-malformed:" + model;
                return std::nullopt;
            }
            return p;
        } catch (...) {
            if (err) *err = "NODATA:load-profile-malformed:" + model;
            return std::nullopt;
        }
    }
    if (err) *err = "NODATA:load-profile-absent:" + model;
    return std::nullopt;
}

} // namespace cyber::fleet
