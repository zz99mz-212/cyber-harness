#include "cyber/load_profile.hpp"

#include "scratch_root.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

using namespace cyber::fleet;
namespace ctune = cyber::tune;

namespace {

test_support::ScratchRoot g_scratch;

int g_failed = 0;
int g_checks = 0;

void expect(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) {
        std::cerr << "  [FAIL] " << what << "\n";
        ++g_failed;
    }
}

HardwareEnvelope envelope_8gib() {
    HardwareEnvelope e;
    e.vram_bytes = 8 * kGibBytes;
    e.ram_bytes = 32 * kGibBytes;
    e.cpu_cores = 8;
    e.cpu_threads = 16;
    e.vulkan = true;
    return e;
}

HardwareEnvelope envelope_16gib() {
    HardwareEnvelope e = envelope_8gib();
    e.vram_bytes = 16 * kGibBytes;
    return e;
}

bool same_profile(const LoadProfile& a, const LoadProfile& b) {
    return a.model == b.model && a.policy == b.policy && a.gpu_layers == b.gpu_layers &&
           a.context_length == b.context_length && a.batch_size == b.batch_size &&
           a.threads == b.threads && a.parallel_slots == b.parallel_slots &&
           a.kv_cache_type == b.kv_cache_type &&
           a.flash_attention == b.flash_attention && a.offload_kv == b.offload_kv &&
           a.reason == b.reason;
}

uint64_t kv_bytes_for(const std::string& kv) {
    if (kv == "q4_0") return kKvBytesPerTokenPerLayerQ4 * kNominalTransformerLayers;
    if (kv == "q8_0") return kKvBytesPerTokenPerLayerQ8 * kNominalTransformerLayers;
    return kKvBytesPerTokenPerLayerF16 * kNominalTransformerLayers;
}

void fill_tight_bounds(ctune::TunableRegistry& reg) {
    struct Spec {
        const char* name;
        double lo;
        double hi;
    };
    const Spec specs[] = {
        {kTunableGpuLayers, 0.0, 4.0},
        {kTunableContext, 1024.0, 4096.0},
        {kTunableBatch, 64.0, 256.0},
        {kTunableThreads, 1.0, 2.0},
        {kTunableParallel, 1.0, 1.0},
    };
    for (const Spec& s : specs) {
        ctune::Tunable t;
        t.name = s.name;
        t.group = "lmstudio";
        t.unit = "units";
        t.description = "test bound";
        t.value = s.lo;
        t.default_value = s.lo;
        t.min_value = s.lo;
        t.max_value = s.hi;
        std::string err;
        expect(reg.declare(t, &err), "declare test tunable " + std::string(s.name) + " " + err);
    }
}

/* ---------- 1. All layers fit: 8 GiB card, 5 GiB model ---------- */
void test_all_layers_fit() {
    const auto p = default_profile(envelope_8gib(), "model-5gib", 5 * kGibBytes);
    expect(p.gpu_layers == -1, "5 GiB model on 8 GiB card offloads all layers");
    expect(p.context_length > 8192, "5 GiB model derives a context above the 8k default");
    expect(p.context_length % kContextAlignTokens == 0, "context is 256-token aligned");
    expect(p.kv_cache_type == "f16", "5 GiB model keeps f16 KV (headroom allows it)");
    expect(p.offload_kv, "all layers resident offloads KV");
    expect(p.threads == 8, "threads = physical cores");
    expect(p.parallel_slots == 1, "parallel = 1 below 12 GiB VRAM");
    expect(!p.reason.empty() && p.reason.find("gpu_layers=-1") != std::string::npos,
           "reason documents the all-layers decision");
}

/* ---------- 2. Partial offload: 8 GiB card, 7 GiB model ---------- */
void test_partial_offload() {
    const auto p = default_profile(envelope_8gib(), "model-7gib", 7 * kGibBytes);
    expect(p.gpu_layers >= 0 &&
               static_cast<uint32_t>(p.gpu_layers) < kNominalTransformerLayers,
           "7 GiB model on 8 GiB card offloads only part of the layer stack");
    expect(p.gpu_layers > 0, "partial offload still keeps some layers on the GPU");
    expect(p.context_length >= kMinContextTokens, "partial offload derives a usable context");
    expect(p.kv_cache_type == "q4_0",
           "RX 6600 partial offload pins q4_0 KV instead of the q8_0 middle rung");
    expect(!p.offload_kv, "partial residency keeps KV on the CPU");
    expect(p.reason.find("gpu_layers=") != std::string::npos,
           "reason documents the partial layer decision");
}

/* ---------- 3. OOM lowers ------------------------------------------------- */
void test_oom_lowers() {
    ctune::TunableRegistry reg;
    declare_load_profile_tunables(reg);

    LoadProfile p = default_profile(envelope_8gib(), "model-5gib", 5 * kGibBytes);
    p.context_length = 32768;
    Observation obs;
    obs.oom = true;
    obs.vram_used_bytes = 7 * kGibBytes;
    obs.tokens_per_sec = 0.0;

    const auto next = tune(envelope_8gib(), p, obs, reg);
    expect(next.context_length < p.context_length, "OOM halves the context");
    expect(next.kv_cache_type == "q8_0", "OOM forces q8_0 KV");
    expect(next.parallel_slots == 1, "OOM collapses to one slot");
    expect(next.reason.find("OOM") != std::string::npos, "OOM reason is recorded");
}

void test_oom_at_floor_sheds_layers() {
    ctune::TunableRegistry reg;
    declare_load_profile_tunables(reg);

    LoadProfile p = default_profile(envelope_8gib(), "model-7gib", 7 * kGibBytes);
    p.context_length = kMinContextTokens;
    p.gpu_layers = 20;
    Observation obs;
    obs.oom = true;

    const auto next = tune(envelope_8gib(), p, obs, reg);
    expect(next.gpu_layers < p.gpu_layers,
           "OOM at the context floor sheds GPU layers instead");
    expect(next.context_length >= kMinContextTokens, "context never drops below the floor");
}

/* ---------- 4. Headroom raises ------------------------------------------- */
void test_headroom_raises() {
    ctune::TunableRegistry reg;
    declare_load_profile_tunables(reg);

    LoadProfile p = default_profile(envelope_8gib(), "model-5gib", 5 * kGibBytes);
    p.context_length = 8192;
    p.gpu_layers = 16;
    Observation obs;
    obs.tokens_per_sec = 20.0;
    obs.vram_used_bytes = 1 * kGibBytes; // far below the 7.2 GiB budget

    const auto next = tune(envelope_8gib(), p, obs, reg);
    expect(next.context_length > p.context_length, "headroom + good tok/s grows the context");
    expect(next.gpu_layers > p.gpu_layers, "headroom + good tok/s grows GPU layers");
    expect(next.context_length <= kMaxContextTokens, "context stays within the hard maximum");
}

void test_no_headroom_holds() {
    ctune::TunableRegistry reg;
    declare_load_profile_tunables(reg);

    const LoadProfile p = default_profile(envelope_8gib(), "model-5gib", 5 * kGibBytes);
    Observation obs;
    obs.tokens_per_sec = 20.0;
    obs.vram_used_bytes = 8 * kGibBytes; // over the whole card

    const auto next = tune(envelope_8gib(), p, obs, reg);
    expect(next.context_length == p.context_length,
           "no measured VRAM headroom means no context increase");
    expect(next.reason.find("hold") != std::string::npos,
           "unchanged profile still explains itself");
}

/* ---------- 5. Registry bounds respected --------------------------------- */
void test_bounds_respected() {
    ctune::TunableRegistry reg;
    fill_tight_bounds(reg);

    LoadProfile p = default_profile(envelope_8gib(), "model-5gib", 5 * kGibBytes);
    p.context_length = 2048;
    p.gpu_layers = 2;
    p.batch_size = 512;
    p.threads = 8;
    p.parallel_slots = 2;
    Observation obs;
    obs.tokens_per_sec = 40.0;
    obs.vram_used_bytes = 1 * kGibBytes;

    const auto next = tune(envelope_8gib(), p, obs, reg);
    expect(next.context_length >= 1024 && next.context_length <= 4096,
           "context clamped to the registry bounds");
    expect(next.gpu_layers >= 0 && next.gpu_layers <= 4,
           "gpu layers clamped to the registry bounds");
    expect(next.batch_size >= 64 && next.batch_size <= 256,
           "batch clamped to the registry bounds");
    expect(next.threads >= 1 && next.threads <= 2,
           "threads clamped to the registry bounds");
    expect(next.parallel_slots == 1, "parallel slots clamped to the registry bounds");
}

/* ---------- 6. Persistence round-trip ------------------------------------ */
void test_persistence_round_trip() {
    namespace fs = std::filesystem;
    const fs::path dir = g_scratch / "load_profile_test";
    std::error_code ec;
    fs::remove_all(dir, ec);
    const std::string path = (dir / "profiles.tsv").string();

    LoadProfile a = default_profile(envelope_8gib(), "gemma-4-e4b", 3 * kGibBytes);
    a.reason = "round trip reason\twith\ttabs";
    LoadProfile b = default_profile(envelope_16gib(), "qwen3.5-9b", 7 * kGibBytes);

    std::string err;
    expect(save_load_profile(path, a, &err), "save first profile: " + err);
    expect(save_load_profile(path, b, &err), "save second profile: " + err);

    const auto loaded_a = load_load_profile(path, a.model, &err);
    expect(loaded_a.has_value(), "first profile loads back: " + err);
    if (loaded_a) {
        expect(loaded_a->model == a.model && loaded_a->gpu_layers == a.gpu_layers &&
                   loaded_a->context_length == a.context_length &&
                   loaded_a->batch_size == a.batch_size &&
                   loaded_a->threads == a.threads &&
                   loaded_a->parallel_slots == a.parallel_slots &&
                   loaded_a->kv_cache_type == a.kv_cache_type &&
                   loaded_a->flash_attention == a.flash_attention &&
                   loaded_a->offload_kv == a.offload_kv,
               "first profile fields round-trip exactly");
        expect(loaded_a->reason.find('\t') == std::string::npos,
               "TSV sanitizes tabs in the reason");
    }

    const auto loaded_b = load_load_profile(path, b.model, &err);
    expect(loaded_b.has_value() && loaded_b->context_length == b.context_length,
           "second model's row survives the first model's rewrite");

    const auto missing = load_load_profile(path, "no-such-model", &err);
    expect(!missing.has_value() && err.find("NODATA:load-profile-absent") == 0,
           "absent model is a typed NODATA");

    // Re-saving the same model must replace, not duplicate, its row.
    b.context_length += 256;
    expect(save_load_profile(path, b, &err), "rewrite second profile: " + err);
    std::ifstream in(path);
    size_t rows = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("cyber-load-profile\t", 0) == 0 || line.empty()) continue;
        if (line.rfind(b.model + "\t", 0) == 0) ++rows;
    }
    expect(rows == 1, "per-model row is replaced, not duplicated");

    fs::remove_all(dir, ec);
}

/* ---------- 7. Determinism ----------------------------------------------- */
void test_determinism() {
    ctune::TunableRegistry reg;
    declare_load_profile_tunables(reg);

    const auto a = default_profile(envelope_8gib(), "model-7gib", 7 * kGibBytes);
    const auto b = default_profile(envelope_8gib(), "model-7gib", 7 * kGibBytes);
    expect(same_profile(a, b), "default_profile is deterministic");

    Observation obs;
    obs.tokens_per_sec = 12.0;
    obs.vram_used_bytes = 2 * kGibBytes;
    const auto t1 = tune(envelope_8gib(), a, obs, reg);
    const auto t2 = tune(envelope_8gib(), a, obs, reg);
    expect(same_profile(t1, t2), "tune is deterministic");
}

/* ---------- 8. Envelope detection against explicit roots ---------------- */
void test_detect_envelope() {
    namespace fs = std::filesystem;
    const fs::path root = g_scratch / "load_profile_env";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "drm" / "card0" / "device", ec);
    fs::create_directories(root / "icd.d", ec);
    {
        std::ofstream f(root / "drm" / "card0" / "device" / "mem_info_vram_total");
        f << (8ULL * kGibBytes);
    }
    {
        std::ofstream f(root / "meminfo");
        f << "MemTotal:       32768000 kB\nMemFree: 100 kB\n";
    }
    {
        std::ofstream f(root / "icd.d" / "fake_icd.x86_64.json");
        f << "{\"ICD\":{\"library_path\":\"libfake.so\"}}\n";
    }

    const auto env = detect_envelope((root / "drm").string(), (root / "meminfo").string(),
                                     (root / "icd.d").string());
    expect(env.vram_bytes == 8 * kGibBytes, "detect_envelope reads total VRAM from sysfs");
    expect(env.ram_bytes == 32768000ULL * 1024ULL, "detect_envelope reads MemTotal");
    expect(env.vulkan, "detect_envelope sees a Vulkan ICD manifest");
    expect(env.cpu_threads > 0 && env.cpu_cores > 0, "detect_envelope reports CPU topology");
    expect(env.cpu_cores <= env.cpu_threads, "physical cores never exceed threads");

    fs::create_directories(root / "empty", ec);
    const auto nodata = detect_envelope((root / "empty").string(), (root / "empty").string(),
                                        (root / "empty").string());
    expect(nodata.vram_bytes == 0 && nodata.vram_nodata == "NODATA:gpu-absent",
           "absent DRM devices is NODATA:gpu-absent, never 0 MiB as if measured");
    expect(nodata.ram_bytes == 0 && nodata.ram_nodata == "NODATA:meminfo-unreadable",
           "unreadable RAM is typed NODATA");
    expect(!nodata.vulkan, "no ICD manifest means no Vulkan claim");

    /* A card that exists but exposes no readable VRAM node is a different,
     * equally typed absence - it must not be reported as "GPU absent". */
    fs::create_directories(root / "drm_novram" / "card0" / "device", ec);
    const auto unreadable =
        detect_envelope((root / "drm_novram").string(), (root / "empty").string(),
                        (root / "empty").string());
    expect(unreadable.vram_bytes == 0 &&
               unreadable.vram_nodata == "NODATA:vram-unreadable",
           "a card with an unreadable VRAM node is NODATA:vram-unreadable");

    /* Live probe of this host: either real sysfs values or a typed absence. */
    const auto host = detect_envelope();
    if (host.vram_known()) {
        std::cout << "  host detect_envelope: VRAM=" << host.vram_bytes
                  << " B (" << (host.vram_bytes / kMibBytes) << " MiB), RAM="
                  << host.ram_bytes << " B, cores=" << host.cpu_cores
                  << ", threads=" << host.cpu_threads
                  << ", vulkan=" << (host.vulkan ? "yes" : "no") << "\n";
        expect(host.vram_nodata.empty(), "measured VRAM carries no NODATA reason");
    } else {
        std::cout << "  host detect_envelope: " << host.vram_nodata << "\n";
        expect(host.vram_nodata == "NODATA:gpu-absent" ||
                   host.vram_nodata == "NODATA:vram-unreadable",
               "absent host GPU is a typed NODATA, not a zero");
    }

    fs::remove_all(root, ec);
}

/* ---------- 9. Max-context policy ---------------------------------------- */
void test_max_context_beats_balanced_for_small_model() {
    const HardwareEnvelope env = envelope_8gib();
    const auto balanced =
        default_profile(env, "model-3gib", 3 * kGibBytes,
                        LoadProfile::Policy::Balanced);
    const auto maximal =
        default_profile(env, "model-3gib", 3 * kGibBytes,
                        LoadProfile::Policy::MaxContext);

    expect(maximal.policy == LoadProfile::Policy::MaxContext,
           "max-context profile records its policy");
    expect(maximal.context_length > balanced.context_length,
           "max_context yields more context than balanced for a small model");
    expect(maximal.context_length > 34304,
           "3 GiB max-context context is substantially above the old 34,304");
    expect(maximal.kv_cache_type == "q8_0" || maximal.kv_cache_type == "q4_0",
           "max_context uses a quantized KV cache");
    expect(maximal.batch_size >= 512, "max_context raises batch to at least 512");
    expect(maximal.gpu_layers == -1, "small weights still offload all layers");
    expect(maximal.parallel_slots == 1, "slots stay 1 below 12 GiB VRAM");
}

void test_max_context_never_exceeds_cap() {
    const HardwareEnvelope env = envelope_8gib();
    const uint64_t usable = env.vram_bytes * kVramUsableNumerator / kVramUsableDenominator;
    const uint64_t sizes[] = {1, 2, 3};
    for (uint64_t g : sizes) {
        const uint64_t weights = g * kGibBytes;
        const auto p =
            default_profile(env, std::to_string(g) + "gib", weights,
                            LoadProfile::Policy::MaxContext);
        expect(p.context_length <= kMaxContextTokensAggressive,
               std::to_string(g) + " GiB: context never exceeds the planning ceiling");
        const uint64_t budget = usable > weights + kVramSafetyMarginBytes
                                    ? usable - weights - kVramSafetyMarginBytes
                                    : 0;
        expect(p.context_length * kv_bytes_for(p.kv_cache_type) <= budget,
               std::to_string(g) + " GiB: KV fits the VRAM budget minus the margin");
    }
}

void test_max_context_policy_not_applied_to_large_weights() {
    const HardwareEnvelope env = envelope_8gib();
    const auto balanced =
        default_profile(env, "model-5gib", 5 * kGibBytes,
                        LoadProfile::Policy::Balanced);
    const auto maximal =
        default_profile(env, "model-5gib", 5 * kGibBytes,
                        LoadProfile::Policy::MaxContext);
    expect(maximal.context_length == balanced.context_length,
           "weights above 50% of usable VRAM keep the balanced KV share");
    expect(maximal.reason.find("max_context not applied") != std::string::npos,
           "fallback to balanced behavior is documented in the reason");
}

void test_max_context_nodata_vram_keeps_2gib_free() {
    HardwareEnvelope env;
    env.ram_bytes = 4 * kGibBytes;
    env.ram_nodata.clear();
    env.vram_nodata = "NODATA:vram-unreadable";
    env.cpu_cores = 4;
    env.cpu_threads = 8;

    const auto p =
        default_profile(env, "cpu-small", 2 * kGibBytes,
                        LoadProfile::Policy::MaxContext);
    expect(p.gpu_layers == 0, "NODATA VRAM falls back to CPU-only");
    expect(p.kv_cache_type == "q8_0", "NODATA VRAM uses the safe q8_0 KV");
    const uint64_t planned = p.context_length * kv_bytes_for(p.kv_cache_type);
    expect(planned <= (env.ram_bytes - kRamFreeSafetyBytes) / 2,
           "NODATA VRAM plans inside RAM above the 2 GiB reserve");
    expect(env.ram_bytes - planned >= kRamFreeSafetyBytes,
           "at least 2 GiB of RAM stays free");
    expect(p.reason.find("NODATA") != std::string::npos,
           "NODATA reason is carried into the profile");
}

void test_max_context_determinism_and_persistence() {
    const HardwareEnvelope env = envelope_8gib();
    const auto a = default_profile(env, "model-2gib", 2 * kGibBytes,
                                   LoadProfile::Policy::MaxContext);
    const auto b = default_profile(env, "model-2gib", 2 * kGibBytes,
                                   LoadProfile::Policy::MaxContext);
    expect(same_profile(a, b), "max_context default_profile is deterministic");

    const std::string path = (g_scratch / "load_profile_test" / "policy.tsv").string();
    std::string err;
    expect(save_load_profile(path, a, &err), "save max-context profile: " + err);
    const auto loaded = load_load_profile(path, a.model, &err);
    expect(loaded.has_value(), "max-context profile loads back: " + err);
    if (loaded) {
        expect(loaded->policy == LoadProfile::Policy::MaxContext,
               "max-context policy round-trips through the TSV");
        expect(loaded->context_length == a.context_length,
               "max-context context round-trips");
        expect(loaded->kv_cache_type == a.kv_cache_type,
               "max-context KV type round-trips");
    }

    /* A row written before the policy column existed loads as balanced. */
    {
        std::ofstream out(path);
        out << "cyber-load-profile\t1\n"
            << "legacy-model\t-1\t8192\t512\t8\t1\tf16\t1\t1\tlegacy row\n";
    }
    const auto legacy = load_load_profile(path, "legacy-model", &err);
    expect(legacy.has_value() && legacy->policy == LoadProfile::Policy::Balanced,
           "legacy row without a policy column loads as balanced");
}

/* ---------- 10. RX 6600 8 GiB: partial offload keeps KV on the CPU --------- */
void test_rx6600_partial_offload_kv_on_cpu() {
    const HardwareEnvelope env = envelope_8gib();
    const auto p = default_profile(env, "ornith-1.5-9b", 7 * kGibBytes);
    expect(p.gpu_layers >= 0 &&
               static_cast<uint32_t>(p.gpu_layers) < kNominalTransformerLayers,
           "RX 6600 8 GiB: 7 GiB model is a partial offload");
    expect(!p.offload_kv, "partial offload never claims KV is on the GPU");
    expect(p.reason.find("partial residency keeps KV on the CPU") != std::string::npos,
           "the reason states the KV decision instead of claiming the cliff is guarded");
}

/* ---------- 11. PreparedContract: exact fail-closed ceilings ------------- */
void test_prepared_contract() {
    using rx6600::PreparedContract;
    std::string reason;

    PreparedContract good;
    good.vram_slab_bytes = 7000 * kMibBytes;
    good.vram_mall_hot_bytes = 20 * kMibBytes;
    good.ddr4_pinned_bytes = 2 * kGibBytes;
    expect(good.validate_fail_closed(&reason), "a valid contract passes");
    expect(reason.empty(), "a valid contract clears the reason");

    PreparedContract edge;
    edge.vram_slab_bytes = PreparedContract::kVramSlabMaxBytes; // exactly 7,680 MiB
    edge.vram_mall_hot_bytes = PreparedContract::kMallMaxBytes; // exactly 24 MiB
    expect(edge.validate_fail_closed(&reason), "the ceilings themselves are admissible");

    PreparedContract slab;
    slab.vram_slab_bytes = 8192 * kMibBytes;
    expect(!slab.validate_fail_closed(&reason), "8192 MiB slab is refused");
    expect(reason == "RED:vram-contract-exceeded",
           "8192 MiB slab carries the exact RED:vram-contract-exceeded reason");

    PreparedContract one_over;
    one_over.vram_slab_bytes = PreparedContract::kVramSlabMaxBytes + 1;
    expect(!one_over.validate_fail_closed(&reason),
           "one byte over the slab ceiling is refused");
    expect(reason == "RED:vram-contract-exceeded",
           "one byte over keeps the exact slab reason");

    PreparedContract mall;
    mall.vram_mall_hot_bytes = 32 * kMibBytes;
    expect(!mall.validate_fail_closed(&reason), "32 MiB MALL is refused");
    expect(reason == "RED:mall-hot-contract-exceeded",
           "MALL refusal names the MALL tier");

    PreparedContract both;
    both.vram_slab_bytes = 8192 * kMibBytes;
    both.vram_mall_hot_bytes = 32 * kMibBytes;
    expect(!both.validate_fail_closed(&reason), "a contract over both ceilings is refused");
    expect(reason == "RED:vram-contract-exceeded",
           "the slab ceiling is reported first (deterministic)");

    /* Production fence: the same validator wrapped with the typed LM Studio
     * refusal used by ensure_resident() before any load request. */
    std::string tier;
    expect(prepared_contract_refusal(7000 * kMibBytes, 20 * kMibBytes, &tier).empty(),
           "a valid planned slab passes the production PreparedContract fence");
    expect(tier.empty(), "a passing production fence carries no tier verdict");

    const std::string slab_refusal =
        prepared_contract_refusal(8192 * kMibBytes, 0, &tier);
    expect(slab_refusal == "RED:lmstudio:prepared-contract-exceeded",
           "8192 MiB planned slab is refused with the typed LM Studio reason");
    expect(tier == "RED:vram-contract-exceeded",
           "the slab refusal keeps the underlying tier verdict");

    expect(prepared_contract_refusal(7680 * kMibBytes, 24 * kMibBytes).empty(),
           "exactly at both ceilings the production fence passes");
    expect(!prepared_contract_refusal(0, 32 * kMibBytes).empty(),
           "a measured 32 MiB MALL is refused even with a tiny slab");
}

/* ---------- 12. Reference host: Ryzen 7 2700X + RX 6600 ------------------ */
HardwareEnvelope envelope_2700x() {
    HardwareEnvelope e;
    e.vram_bytes = 8573157376ULL; // measured RX 6600 total on this host
    e.ram_bytes = 64 * kGibBytes;
    e.cpu_cores = 8;
    e.cpu_threads = 16;
    e.vulkan = true;
    return e;
}

void test_reference_host_profile() {
    const HardwareEnvelope env = envelope_2700x();
    const auto p = default_profile(env, "ref-9b-q4", 7 * kGibBytes);
    expect(p.threads == 8,
           "2700X: threads pinned to 8 physical cores, not 16 SMT siblings");
    expect(p.parallel_slots == 1,
           "2700X/RX 6600: parallel_slots=1 below 12 GiB VRAM");
    expect(p.kv_cache_type == "q4_0",
           "2700X/RX 6600: partial offload uses q4_0 KV");
    expect(p.flash_attention, "RX 6600 Vulkan host enables flash attention");
    expect(p.reason.find("q4_0") != std::string::npos,
           "the reason documents the q4_0 pin");

    HardwareEnvelope big = env;
    big.vram_bytes = 24 * kGibBytes;
    const auto bp = default_profile(big, "big", 5 * kGibBytes);
    expect(bp.parallel_slots == 2, ">= 12 GiB VRAM allows 2 parallel slots");
    expect(bp.kv_cache_type != "q4_0" || bp.gpu_layers <= 0,
           "the q4_0 pin is scoped to the 8 GB-class card");

    HardwareEnvelope novulkan = env;
    novulkan.vulkan = false;
    const auto np = default_profile(novulkan, "novk", 7 * kGibBytes);
    expect(!np.flash_attention, "no Vulkan backend means flash attention off");
}

/* ---------- 13. tune(): monotone and deterministic ----------------------- */
void test_tune_monotone_deterministic() {
    ctune::TunableRegistry reg;
    declare_load_profile_tunables(reg);
    const HardwareEnvelope env = envelope_2700x();

    LoadProfile base = default_profile(env, "tune-9b", 7 * kGibBytes);
    base.context_length = 32768;
    base.gpu_layers = 24;
    base.batch_size = 512;

    Observation oom;
    oom.oom = true;
    oom.vram_used_bytes = 8 * kGibBytes;
    const auto after_oom = tune(env, base, oom, reg);
    expect(after_oom.gpu_layers < base.gpu_layers ||
               after_oom.batch_size < base.batch_size,
           "an OOM observation lowers gpu_layers or batch size");
    expect(after_oom.gpu_layers <= base.gpu_layers, "OOM never raises gpu_layers");
    expect(after_oom.batch_size <= base.batch_size, "OOM never raises batch size");
    expect(after_oom.kv_cache_type != "f16", "OOM never leaves an unquantized KV cache");
    if (base.kv_cache_type == "q4_0") {
        expect(after_oom.kv_cache_type == "q4_0",
               "OOM never raises q4_0 KV back to q8_0");
    }

    LoadProfile at_floor = base;
    at_floor.context_length = kMinContextTokens;
    const auto floor = tune(env, at_floor, oom, reg);
    expect(floor.gpu_layers < at_floor.gpu_layers,
           "OOM at the context floor sheds GPU layers");

    Observation healthy;
    healthy.tokens_per_sec = 40.0;
    healthy.vram_used_bytes = 1 * kGibBytes;
    const auto after_good = tune(env, base, healthy, reg);
    expect(after_good.gpu_layers >= base.gpu_layers,
           "healthy high tok/s never lowers gpu_layers");
    expect(after_good.batch_size >= base.batch_size,
           "healthy high tok/s never lowers batch size");
    expect(after_good.context_length >= base.context_length,
           "healthy high tok/s never lowers context");

    const auto a = tune(env, base, oom, reg);
    const auto b = tune(env, base, oom, reg);
    const auto c = tune(env, base, oom, reg);
    expect(same_profile(a, b) && same_profile(b, c),
           "the same tune inputs give the same output three times");
}

/* ---------- 14. Canonical persistence: byte-identical round-trip --------- */
std::string read_whole_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in),
                       std::istreambuf_iterator<char>());
}

void test_persistence_byte_identical() {
    namespace fs = std::filesystem;
    const fs::path dir = g_scratch / "load_profile_canonical";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const std::string path_a = (dir / "a.tsv").string();
    std::string err;

    LoadProfile a = default_profile(envelope_2700x(), "canon-a", 7 * kGibBytes);
    a.reason += " with\ttabs\tand a trailing space ";
    LoadProfile b = default_profile(envelope_16gib(), "canon-b", 3 * kGibBytes);

    expect(save_load_profile(path_a, a, &err), "save a: " + err);
    expect(save_load_profile(path_a, b, &err), "save b: " + err);
    const std::string canonical = read_whole_file(path_a);

    const auto loaded = load_load_profile(path_a, a.model, &err);
    expect(loaded.has_value(), "a loads back: " + err);
    if (loaded) {
        expect(save_load_profile(path_a, *loaded, &err), "re-save loaded a: " + err);
        expect(read_whole_file(path_a) == canonical,
               "load -> save round-trip is byte-identical (canonical serialization)");
    }

    const auto loaded_b = load_load_profile(path_a, b.model, &err);
    expect(loaded_b.has_value(), "b loads back: " + err);
    if (loaded_b) {
        expect(save_load_profile(path_a, *loaded_b, &err), "re-save loaded b: " + err);
        expect(read_whole_file(path_a) == canonical,
               "rewriting b keeps the file byte-identical (no row reordering)");
    }

    fs::remove_all(dir, ec);
}

/* ---------- Table: 8 GiB VRAM at three model sizes ---------------------- */
void print_8gib_table() {
    const HardwareEnvelope env = envelope_8gib();
    const uint64_t sizes[] = {1, 2, 3, 5, 7};
    std::cout << "\n8 GiB VRAM profiles (Vulkan on, 8 physical cores, 90% usable = "
              << (8 * 9 / 10) << " GiB)\n";
    std::cout << std::left << std::setw(9) << "model" << std::right << std::setw(11)
              << "balanced" << std::setw(13) << "max_context" << std::setw(8)
              << "kv" << std::setw(8) << "slots" << std::setw(7) << "gpu\n";
    for (uint64_t g : sizes) {
        const std::string name = std::to_string(g) + " GiB";
        const auto bal =
            default_profile(env, name, g * kGibBytes, LoadProfile::Policy::Balanced);
        const auto mx =
            default_profile(env, name, g * kGibBytes, LoadProfile::Policy::MaxContext);
        std::cout << std::left << std::setw(9) << name << std::right << std::setw(11)
                  << bal.context_length << std::setw(13) << mx.context_length
                  << std::setw(8) << mx.kv_cache_type << std::setw(8)
                  << mx.parallel_slots << std::setw(7) << mx.gpu_layers << "\n";
    }
    std::cout << "\n";
}

} // namespace

int main() {
    std::cout << "load_profile tests\n";

    test_all_layers_fit();
    test_partial_offload();
    test_oom_lowers();
    test_oom_at_floor_sheds_layers();
    test_headroom_raises();
    test_no_headroom_holds();
    test_bounds_respected();
    test_persistence_round_trip();
    test_determinism();
    test_detect_envelope();
    test_max_context_beats_balanced_for_small_model();
    test_max_context_never_exceeds_cap();
    test_max_context_policy_not_applied_to_large_weights();
    test_max_context_nodata_vram_keeps_2gib_free();
    test_max_context_determinism_and_persistence();
    test_rx6600_partial_offload_kv_on_cpu();
    test_prepared_contract();
    test_reference_host_profile();
    test_tune_monotone_deterministic();
    test_persistence_byte_identical();
    print_8gib_table();

    std::cout << "Summary: " << (g_checks - g_failed) << " passed, " << g_failed
              << " failed (" << g_checks << " checks)\n";
    return g_failed == 0 ? 0 : 1;
}
