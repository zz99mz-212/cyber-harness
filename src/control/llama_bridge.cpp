#include "cyber/llama_bridge.hpp"

#include "cyber/bridge_certify.hpp"
#include "cyber/core.hpp"
#include "cyber/frontier_wal.hpp"

#include <dlfcn.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <utility>

namespace cyber::control {
namespace {

std::string json_escape_bridge(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

template <typename Fn>
bool bind_sym(void* handle, const char* name, Fn* out, std::string* missing_sym) {
    ::dlerror();
    void* sym = ::dlsym(handle, name);
    const char* err = ::dlerror();
    if (err != nullptr || sym == nullptr) {
        if (missing_sym != nullptr) *missing_sym = name;
        return false;
    }
    *out = reinterpret_cast<Fn>(sym);
    return true;
}

std::vector<std::string> libllama_candidates(const std::string& explicit_path) {
    std::vector<std::string> candidates;
    if (!explicit_path.empty()) {
        candidates.push_back(explicit_path);
        return candidates;
    }
    if (const char* env = std::getenv("CYBER_LLAMA_LIB"); env != nullptr && env[0] != '\0') {
        candidates.emplace_back(env);
    }
    if (const char* home = std::getenv("HOME"); home != nullptr && home[0] != '\0') {
        const std::string home_str(home);
        candidates.emplace_back(home_str + "/Documents/Github/cyber-llama/build/bin/libllama.so");
        candidates.emplace_back(home_str + "/llama.cpp/build/bin/libllama.so");
    }
    candidates.emplace_back("libllama.so.0");
    candidates.emplace_back("libllama.so");
    return candidates;
}

/* Required llama.cpp model-execution symbols. This table is the single list
 * mirrored by DlLlamaApi::load()/all_required_bound(), the in-process probe and
 * the link-mode decision: a link-time libllama provides all of them. */
const char* const kRequiredLlamaSymbolNames[] = {
    "llama_backend_init",
    "llama_backend_free",
    "llama_model_default_params",
    "llama_context_default_params",
    "llama_model_load_from_file",
    "llama_model_free",
    "llama_init_from_model",
    "llama_free",
    "llama_supports_gpu_offload",
    "llama_model_get_vocab",
    "llama_model_n_embd",
    "llama_model_n_layer",
    "llama_model_rope_type",
    "llama_vocab_bos",
    "llama_batch_init",
    "llama_batch_free",
    "llama_decode",
    "llama_set_adapter_cvec",
    "llama_state_seq_get_size",
    "llama_state_seq_get_data",
    "llama_state_seq_set_data",
    "llama_set_embeddings",
    "llama_get_embeddings_ith",
};
constexpr std::size_t kRequiredLlamaSymbolNameCount =
    sizeof(kRequiredLlamaSymbolNames) / sizeof(kRequiredLlamaSymbolNames[0]);
static_assert(kRequiredLlamaSymbolNameCount == 23,
              "required llama symbol table must mirror all_required_bound()");

/* Process global scope (RTLD_DEFAULT) only: a RTLD_LOCAL dlopen is invisible
 * here by construction, so dlopen-only can never look like in-process link. */
bool global_symbol_present(const char* name) {
    ::dlerror();
    void* sym = ::dlsym(RTLD_DEFAULT, name);
    return sym != nullptr && ::dlerror() == nullptr;
}

/* How many required symbols already live in the process global scope; records
 * the first absent name. 0 = not linked (dlopen fallback), N = all (adopt the
 * linked table), anything between = a partial link that must fail closed. */
int count_global_required_symbols(std::string* first_missing) {
    int present = 0;
    for (const char* name : kRequiredLlamaSymbolNames) {
        if (global_symbol_present(name)) {
            ++present;
        } else if (first_missing != nullptr && first_missing->empty()) {
            *first_missing = name;
        }
    }
    return present;
}

/* Opens the first dlopen-able candidate (RTLD_LAZY | RTLD_LOCAL). Returns the
 * handle or nullptr with *last_dl_error set to the last dlerror text. */
void* open_libllama_candidate(const std::vector<std::string>& candidates,
                              std::string* opened_path,
                              std::string* last_dl_error) {
    std::string last = "no-candidate";
    for (const std::string& candidate : candidates) {
        ::dlerror();
        void* h = ::dlopen(candidate.c_str(), RTLD_LAZY | RTLD_LOCAL);
        if (h != nullptr) {
            if (opened_path != nullptr) *opened_path = candidate;
            return h;
        }
        const char* err = ::dlerror();
        if (err != nullptr && err[0] != '\0') last = err;
    }
    if (last_dl_error != nullptr) *last_dl_error = last;
    return nullptr;
}

std::string join_embeddings_url(std::string base_url) {
    while (!base_url.empty() && base_url.back() == '/') base_url.pop_back();
    if (base_url.empty()) return {};
    constexpr std::string_view kSuffix = "/v1/embeddings";
    if (base_url.size() >= kSuffix.size() &&
        base_url.compare(base_url.size() - kSuffix.size(), kSuffix.size(), kSuffix) == 0) {
        return base_url;
    }
    constexpr std::string_view kV1 = "/v1";
    if (base_url.size() >= kV1.size() &&
        base_url.compare(base_url.size() - kV1.size(), kV1.size(), kV1) == 0) {
        return base_url + "/embeddings";
    }
    return base_url + "/v1/embeddings";
}

} // namespace

bool libllama_linked_in_process() noexcept {
    return count_global_required_symbols(nullptr) ==
           static_cast<int>(kRequiredLlamaSymbolNameCount);
}

/* --------------------------------------------------- M-RoPE helpers --- */

bool is_mrope_type(int32_t rope_type) noexcept {
    return rope_type == kLlamaRopeTypeMrope ||
           rope_type == kLlamaRopeTypeImrope ||
           rope_type == kLlamaRopeTypeVision;
}

std::size_t mrope_pos_stride(std::size_t k_soft_tokens, int32_t n_pos_per_embd) noexcept {
    const std::size_t per_embd = n_pos_per_embd > 1 ? static_cast<std::size_t>(n_pos_per_embd) : 1u;
    return k_soft_tokens * per_embd;
}

/* ------------------------------------------------------- DlLlamaApi --- */

const char* llama_link_mode_name(LlamaLinkMode mode) noexcept {
    switch (mode) {
        case LlamaLinkMode::Unloaded:        return "unloaded";
        case LlamaLinkMode::InProcessLinked: return "in-process-linked";
        case LlamaLinkMode::DynamicLibrary:  return "dynamic-library";
        case LlamaLinkMode::Mock:            return "mock";
    }
    return "unloaded";
}

DlLlamaApi::~DlLlamaApi() {
    unload();
}

DlLlamaApi::DlLlamaApi(DlLlamaApi&& other) noexcept
    : backend_init(other.backend_init),
      backend_free(other.backend_free),
      model_default_params(other.model_default_params),
      context_default_params(other.context_default_params),
      model_load_from_file(other.model_load_from_file),
      model_free(other.model_free),
      init_from_model(other.init_from_model),
      free(other.free),
      supports_gpu_offload(other.supports_gpu_offload),
      model_get_vocab(other.model_get_vocab),
      model_n_embd(other.model_n_embd),
      model_n_layer(other.model_n_layer),
      model_rope_type(other.model_rope_type),
      vocab_bos(other.vocab_bos),
      batch_init(other.batch_init),
      batch_free(other.batch_free),
      decode(other.decode),
      set_adapter_cvec(other.set_adapter_cvec),
      state_seq_get_size(other.state_seq_get_size),
      state_seq_get_data(other.state_seq_get_data),
      state_seq_set_data(other.state_seq_set_data),
      set_embeddings(other.set_embeddings),
      get_embeddings_ith(other.get_embeddings_ith),
      ext_abi_version(other.ext_abi_version),
      ext_probe_vulkan_vram(other.ext_probe_vulkan_vram),
      ext_eval_soft_prefix_gpu(other.ext_eval_soft_prefix_gpu),
      ext_apply_latent_perturbation(other.ext_apply_latent_perturbation),
      ext_spectral_entropy_logits(other.ext_spectral_entropy_logits),
      ext_kv_compress_snapshot(other.ext_kv_compress_snapshot),
      ext_kv_restore_snapshot(other.ext_kv_restore_snapshot),
      ext_kv_health_telemetry(other.ext_kv_health_telemetry),
      ext_sample_basin_escape(other.ext_sample_basin_escape),
      ext_configure_fast_vulkan_params(other.ext_configure_fast_vulkan_params),
      ext_probe_cpu_ccx_topology(other.ext_probe_cpu_ccx_topology),
      ext_apply_ccx_thread_pinning(other.ext_apply_ccx_thread_pinning),
      ext_configure_hpc_context(other.ext_configure_hpc_context),
      ext_configure_parallel_hpc(other.ext_configure_parallel_hpc),
      ext_fork_shared_prefix(other.ext_fork_shared_prefix),
      ext_batched_parallel_decode(other.ext_batched_parallel_decode),
      ext_kv_compress_ckv2(other.ext_kv_compress_ckv2),
      ext_kv_restore_ckv2(other.ext_kv_restore_ckv2),
      ext_speculative_verify_step(other.ext_speculative_verify_step),
      ext_parallel_tree_search(other.ext_parallel_tree_search),
      ext_latent_think_loop(other.ext_latent_think_loop),
      ext_wilson_plaquette_score(other.ext_wilson_plaquette_score),
      ext_sample_basin_escape_v2(other.ext_sample_basin_escape_v2),
      ext_sample_contrastive_mobilize(other.ext_sample_contrastive_mobilize),
      ext_adaptive_speculative_step(other.ext_adaptive_speculative_step),
      ext_apply_orthogonal_cvec(other.ext_apply_orthogonal_cvec),
      ext_set_loop_config(other.ext_set_loop_config),
      ext_get_loop_telemetry(other.ext_get_loop_telemetry),
      ext_decide_adaptive_depth(other.ext_decide_adaptive_depth),
      ext_sample_loop_contrast(other.ext_sample_loop_contrast),
      ext_compute_vram_parallel_cap(other.ext_compute_vram_parallel_cap),
      ext_check_sleep_window(other.ext_check_sleep_window),
      ext_mps_kv_compress_block(other.ext_mps_kv_compress_block),
      ext_mps_kv_restore_block(other.ext_mps_kv_restore_block),
      ext_kv_compress_mps_snapshot(other.ext_kv_compress_mps_snapshot),
      ext_kv_restore_mps_snapshot(other.ext_kv_restore_mps_snapshot),
      handle_(other.handle_),
      loaded_(other.loaded_),
      is_mock_(other.is_mock_),
      owns_handle_(other.owns_handle_),
      link_mode_(other.link_mode_),
      loaded_path_(std::move(other.loaded_path_)),
      error_(std::move(other.error_)) {
    other.handle_ = nullptr;
    other.loaded_ = false;
    other.is_mock_ = false;
    other.owns_handle_ = false;
    other.link_mode_ = LlamaLinkMode::Unloaded;
}

DlLlamaApi& DlLlamaApi::operator=(DlLlamaApi&& other) noexcept {
    if (this == &other) return *this;
    unload();
    backend_init           = other.backend_init;
    backend_free           = other.backend_free;
    model_default_params   = other.model_default_params;
    context_default_params = other.context_default_params;
    model_load_from_file   = other.model_load_from_file;
    model_free             = other.model_free;
    init_from_model        = other.init_from_model;
    free                   = other.free;
    supports_gpu_offload   = other.supports_gpu_offload;
    model_get_vocab        = other.model_get_vocab;
    model_n_embd           = other.model_n_embd;
    model_n_layer          = other.model_n_layer;
    model_rope_type        = other.model_rope_type;
    vocab_bos              = other.vocab_bos;
    batch_init             = other.batch_init;
    batch_free             = other.batch_free;
    decode                 = other.decode;
    set_adapter_cvec       = other.set_adapter_cvec;
    state_seq_get_size     = other.state_seq_get_size;
    state_seq_get_data     = other.state_seq_get_data;
    state_seq_set_data     = other.state_seq_set_data;
    set_embeddings                = other.set_embeddings;
    get_embeddings_ith            = other.get_embeddings_ith;
    ext_abi_version               = other.ext_abi_version;
    ext_probe_vulkan_vram         = other.ext_probe_vulkan_vram;
    ext_eval_soft_prefix_gpu      = other.ext_eval_soft_prefix_gpu;
    ext_apply_latent_perturbation = other.ext_apply_latent_perturbation;
    ext_spectral_entropy_logits      = other.ext_spectral_entropy_logits;
    ext_kv_compress_snapshot         = other.ext_kv_compress_snapshot;
    ext_kv_restore_snapshot          = other.ext_kv_restore_snapshot;
    ext_kv_health_telemetry          = other.ext_kv_health_telemetry;
    ext_sample_basin_escape          = other.ext_sample_basin_escape;
    ext_configure_fast_vulkan_params = other.ext_configure_fast_vulkan_params;
    ext_probe_cpu_ccx_topology       = other.ext_probe_cpu_ccx_topology;
    ext_apply_ccx_thread_pinning     = other.ext_apply_ccx_thread_pinning;
    ext_configure_hpc_context        = other.ext_configure_hpc_context;
    ext_configure_parallel_hpc       = other.ext_configure_parallel_hpc;
    ext_fork_shared_prefix           = other.ext_fork_shared_prefix;
    ext_batched_parallel_decode      = other.ext_batched_parallel_decode;
    ext_kv_compress_ckv2             = other.ext_kv_compress_ckv2;
    ext_kv_restore_ckv2              = other.ext_kv_restore_ckv2;
    ext_speculative_verify_step      = other.ext_speculative_verify_step;
    ext_parallel_tree_search         = other.ext_parallel_tree_search;
    ext_latent_think_loop            = other.ext_latent_think_loop;
    ext_wilson_plaquette_score       = other.ext_wilson_plaquette_score;
    ext_sample_basin_escape_v2       = other.ext_sample_basin_escape_v2;
    ext_sample_contrastive_mobilize  = other.ext_sample_contrastive_mobilize;
    ext_adaptive_speculative_step    = other.ext_adaptive_speculative_step;
    ext_apply_orthogonal_cvec        = other.ext_apply_orthogonal_cvec;
    ext_set_loop_config              = other.ext_set_loop_config;
    ext_get_loop_telemetry           = other.ext_get_loop_telemetry;
    ext_decide_adaptive_depth        = other.ext_decide_adaptive_depth;
    ext_sample_loop_contrast         = other.ext_sample_loop_contrast;
    ext_compute_vram_parallel_cap    = other.ext_compute_vram_parallel_cap;
    ext_check_sleep_window           = other.ext_check_sleep_window;
    ext_mps_kv_compress_block        = other.ext_mps_kv_compress_block;
    ext_mps_kv_restore_block         = other.ext_mps_kv_restore_block;
    ext_kv_compress_mps_snapshot     = other.ext_kv_compress_mps_snapshot;
    ext_kv_restore_mps_snapshot      = other.ext_kv_restore_mps_snapshot;
    handle_                          = other.handle_;
    loaded_                = other.loaded_;
    is_mock_               = other.is_mock_;
    owns_handle_           = other.owns_handle_;
    link_mode_             = other.link_mode_;
    loaded_path_           = std::move(other.loaded_path_);
    error_                 = std::move(other.error_);
    other.handle_          = nullptr;
    other.loaded_          = false;
    other.is_mock_         = false;
    other.owns_handle_     = false;
    other.link_mode_       = LlamaLinkMode::Unloaded;
    return *this;
}

void DlLlamaApi::unload() noexcept {
    /* RTLD_DEFAULT is borrowed from the process: never dlclose it. Only a
     * handle this object opened is released. */
    if (handle_ != nullptr && owns_handle_) {
        ::dlclose(handle_);
    }
    handle_ = nullptr;
    owns_handle_ = false;
    backend_init           = nullptr;
    backend_free           = nullptr;
    model_default_params   = nullptr;
    context_default_params = nullptr;
    model_load_from_file   = nullptr;
    model_free             = nullptr;
    init_from_model        = nullptr;
    free                   = nullptr;
    supports_gpu_offload   = nullptr;
    model_get_vocab        = nullptr;
    model_n_embd           = nullptr;
    model_n_layer          = nullptr;
    model_rope_type        = nullptr;
    vocab_bos              = nullptr;
    batch_init             = nullptr;
    batch_free             = nullptr;
    decode                 = nullptr;
    set_adapter_cvec       = nullptr;
    state_seq_get_size     = nullptr;
    state_seq_get_data     = nullptr;
    state_seq_set_data     = nullptr;
    set_embeddings                = nullptr;
    get_embeddings_ith            = nullptr;
    ext_abi_version               = nullptr;
    ext_probe_vulkan_vram         = nullptr;
    ext_eval_soft_prefix_gpu      = nullptr;
    ext_apply_latent_perturbation = nullptr;
    ext_spectral_entropy_logits      = nullptr;
    ext_kv_compress_snapshot         = nullptr;
    ext_kv_restore_snapshot          = nullptr;
    ext_kv_health_telemetry          = nullptr;
    ext_sample_basin_escape          = nullptr;
    ext_configure_fast_vulkan_params = nullptr;
    ext_probe_cpu_ccx_topology       = nullptr;
    ext_apply_ccx_thread_pinning     = nullptr;
    ext_configure_hpc_context        = nullptr;
    ext_configure_parallel_hpc       = nullptr;
    ext_fork_shared_prefix           = nullptr;
    ext_batched_parallel_decode      = nullptr;
    ext_kv_compress_ckv2             = nullptr;
    ext_kv_restore_ckv2              = nullptr;
    ext_speculative_verify_step      = nullptr;
    ext_parallel_tree_search         = nullptr;
    ext_latent_think_loop            = nullptr;
    ext_wilson_plaquette_score       = nullptr;
    ext_sample_basin_escape_v2       = nullptr;
    ext_sample_contrastive_mobilize  = nullptr;
    ext_adaptive_speculative_step    = nullptr;
    ext_apply_orthogonal_cvec        = nullptr;
    ext_set_loop_config              = nullptr;
    ext_get_loop_telemetry           = nullptr;
    ext_decide_adaptive_depth        = nullptr;
    ext_sample_loop_contrast         = nullptr;
    ext_compute_vram_parallel_cap    = nullptr;
    ext_check_sleep_window           = nullptr;
    ext_mps_kv_compress_block        = nullptr;
    ext_mps_kv_restore_block         = nullptr;
    ext_kv_compress_mps_snapshot     = nullptr;
    ext_kv_restore_mps_snapshot      = nullptr;
    loaded_                          = false;
    is_mock_               = false;
    link_mode_             = LlamaLinkMode::Unloaded;
    loaded_path_.clear();
    error_ = "NODATA:libllama-unavailable:unloaded";
}

bool DlLlamaApi::all_required_bound(std::string* missing_sym) const {
    const auto check = [missing_sym](bool present, const char* name) {
        if (!present && missing_sym != nullptr) *missing_sym = name;
        return present;
    };
    return check(backend_init != nullptr,           "llama_backend_init") &&
           check(backend_free != nullptr,           "llama_backend_free") &&
           check(model_default_params != nullptr,   "llama_model_default_params") &&
           check(context_default_params != nullptr, "llama_context_default_params") &&
           check(model_load_from_file != nullptr,   "llama_model_load_from_file") &&
           check(model_free != nullptr,             "llama_model_free") &&
           check(init_from_model != nullptr,        "llama_init_from_model") &&
           check(free != nullptr,                   "llama_free") &&
           check(supports_gpu_offload != nullptr,   "llama_supports_gpu_offload") &&
           check(model_get_vocab != nullptr,        "llama_model_get_vocab") &&
           check(model_n_embd != nullptr,           "llama_model_n_embd") &&
           check(model_n_layer != nullptr,          "llama_model_n_layer") &&
           check(model_rope_type != nullptr,        "llama_model_rope_type") &&
           check(vocab_bos != nullptr,              "llama_vocab_bos") &&
           check(batch_init != nullptr,             "llama_batch_init") &&
           check(batch_free != nullptr,             "llama_batch_free") &&
           check(decode != nullptr,                 "llama_decode") &&
           check(set_adapter_cvec != nullptr,       "llama_set_adapter_cvec") &&
           check(state_seq_get_size != nullptr,     "llama_state_seq_get_size") &&
           check(state_seq_get_data != nullptr,     "llama_state_seq_get_data") &&
           check(state_seq_set_data != nullptr,     "llama_state_seq_set_data") &&
           check(set_embeddings != nullptr,         "llama_set_embeddings") &&
           check(get_embeddings_ith != nullptr,     "llama_get_embeddings_ith");
}

bool DlLlamaApi::load(const std::string& explicit_path) {
    unload();

    /* Resolve the symbol SOURCE first. A process that already carries libllama
     * (linked into the harness) is used directly: dlopening a second copy
     * would give two independent runtimes and two KV state spaces in one
     * process. Only a fully present global set is adopted; a partial one is a
     * broken link and fails closed rather than mixing copies. */
    std::string first_missing;
    const int global_present = count_global_required_symbols(&first_missing);
    std::string opened_path;
    void* opened = nullptr;
    bool owns_opened = true;
    if (global_present == static_cast<int>(kRequiredLlamaSymbolNameCount)) {
        opened = RTLD_DEFAULT;
        owns_opened = false;
        opened_path = "in-process:linked";
    } else if (global_present != 0) {
        error_ = "NODATA:libllama-unavailable:partial-in-process-link:" +
                 std::to_string(global_present) + "/" +
                 std::to_string(kRequiredLlamaSymbolNameCount) + ":" +
                 (first_missing.empty() ? std::string("symbol") : first_missing);
        return false;
    } else {
        const std::vector<std::string> candidates = libllama_candidates(explicit_path);
        std::string last_dl_error = "no-candidate";
        opened = open_libllama_candidate(candidates, &opened_path, &last_dl_error);
        if (opened == nullptr) {
            error_ = "NODATA:libllama-unavailable:dlopen:" + last_dl_error;
            return false;
        }
    }

    std::string missing;
    const bool ok =
        bind_sym(opened, "llama_backend_init",           &backend_init,           &missing) &&
        bind_sym(opened, "llama_backend_free",           &backend_free,           &missing) &&
        bind_sym(opened, "llama_model_default_params",   &model_default_params,   &missing) &&
        bind_sym(opened, "llama_context_default_params", &context_default_params, &missing) &&
        bind_sym(opened, "llama_model_load_from_file",   &model_load_from_file,   &missing) &&
        bind_sym(opened, "llama_model_free",             &model_free,             &missing) &&
        bind_sym(opened, "llama_init_from_model",        &init_from_model,        &missing) &&
        bind_sym(opened, "llama_free",                   &free,                   &missing) &&
        bind_sym(opened, "llama_supports_gpu_offload",   &supports_gpu_offload,   &missing) &&
        bind_sym(opened, "llama_model_get_vocab",        &model_get_vocab,        &missing) &&
        bind_sym(opened, "llama_model_n_embd",           &model_n_embd,           &missing) &&
        bind_sym(opened, "llama_model_n_layer",          &model_n_layer,          &missing) &&
        bind_sym(opened, "llama_model_rope_type",        &model_rope_type,        &missing) &&
        bind_sym(opened, "llama_vocab_bos",              &vocab_bos,              &missing) &&
        bind_sym(opened, "llama_batch_init",             &batch_init,             &missing) &&
        bind_sym(opened, "llama_batch_free",             &batch_free,             &missing) &&
        bind_sym(opened, "llama_decode",                 &decode,                 &missing) &&
        bind_sym(opened, "llama_set_adapter_cvec",       &set_adapter_cvec,       &missing) &&
        bind_sym(opened, "llama_state_seq_get_size",     &state_seq_get_size,     &missing) &&
        bind_sym(opened, "llama_state_seq_get_data",     &state_seq_get_data,     &missing) &&
        bind_sym(opened, "llama_state_seq_set_data",     &state_seq_set_data,     &missing) &&
        bind_sym(opened, "llama_set_embeddings",         &set_embeddings,         &missing) &&
        bind_sym(opened, "llama_get_embeddings_ith",     &get_embeddings_ith,     &missing);

    if (!ok) {
        if (owns_opened) ::dlclose(opened);
        unload();
        error_ = "NODATA:libllama-unavailable:" + (missing.empty() ? std::string("symbol") : missing);
        return false;
    }

    /* Optional cyber_llama_ext.h hooks: bind if present, stay nullptr otherwise. */
    std::string ext_missing;
    if (!bind_sym(opened, "cyber_llama_ext_abi_version", &ext_abi_version, &ext_missing)) {
        ext_abi_version = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_probe_vulkan_vram", &ext_probe_vulkan_vram, &ext_missing)) {
        ext_probe_vulkan_vram = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_eval_soft_prefix_gpu", &ext_eval_soft_prefix_gpu, &ext_missing)) {
        ext_eval_soft_prefix_gpu = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_apply_latent_perturbation", &ext_apply_latent_perturbation, &ext_missing)) {
        ext_apply_latent_perturbation = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_spectral_entropy_logits", &ext_spectral_entropy_logits, &ext_missing)) {
        ext_spectral_entropy_logits = nullptr;
    }

    /* Optional cyber_llama_ext.h v2 hooks: bind if present, stay nullptr otherwise. */
    if (!bind_sym(opened, "cyber_llama_kv_compress_snapshot", &ext_kv_compress_snapshot, &ext_missing)) {
        ext_kv_compress_snapshot = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_kv_restore_snapshot", &ext_kv_restore_snapshot, &ext_missing)) {
        ext_kv_restore_snapshot = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_kv_health_telemetry", &ext_kv_health_telemetry, &ext_missing)) {
        ext_kv_health_telemetry = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_sample_basin_escape", &ext_sample_basin_escape, &ext_missing)) {
        ext_sample_basin_escape = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_configure_fast_vulkan_params", &ext_configure_fast_vulkan_params, &ext_missing)) {
        ext_configure_fast_vulkan_params = nullptr;
    }

    /* Optional cyber_llama_ext.h v3 hooks: bind if present, stay nullptr otherwise. */
    if (!bind_sym(opened, "cyber_llama_probe_cpu_ccx_topology", &ext_probe_cpu_ccx_topology, &ext_missing)) {
        ext_probe_cpu_ccx_topology = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_apply_ccx_thread_pinning", &ext_apply_ccx_thread_pinning, &ext_missing)) {
        ext_apply_ccx_thread_pinning = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_configure_hpc_context", &ext_configure_hpc_context, &ext_missing)) {
        ext_configure_hpc_context = nullptr;
    }

    /* Optional cyber_llama_ext.h v4 hooks: bind if present, stay nullptr otherwise. */
    if (!bind_sym(opened, "cyber_llama_configure_parallel_hpc", &ext_configure_parallel_hpc, &ext_missing)) {
        ext_configure_parallel_hpc = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_fork_shared_prefix", &ext_fork_shared_prefix, &ext_missing)) {
        ext_fork_shared_prefix = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_batched_parallel_decode", &ext_batched_parallel_decode, &ext_missing)) {
        ext_batched_parallel_decode = nullptr;
    }

    /* Optional cyber_llama_ext.h v5 hooks: bind if present, stay nullptr otherwise. */
    if (!bind_sym(opened, "cyber_llama_kv_compress_ckv2", &ext_kv_compress_ckv2, &ext_missing)) {
        ext_kv_compress_ckv2 = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_kv_restore_ckv2", &ext_kv_restore_ckv2, &ext_missing)) {
        ext_kv_restore_ckv2 = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_speculative_verify_step", &ext_speculative_verify_step, &ext_missing)) {
        ext_speculative_verify_step = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_parallel_tree_search", &ext_parallel_tree_search, &ext_missing)) {
        ext_parallel_tree_search = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_latent_think_loop", &ext_latent_think_loop, &ext_missing)) {
        ext_latent_think_loop = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_wilson_plaquette_score", &ext_wilson_plaquette_score, &ext_missing)) {
        ext_wilson_plaquette_score = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_sample_basin_escape_v2", &ext_sample_basin_escape_v2, &ext_missing)) {
        ext_sample_basin_escape_v2 = nullptr;
    }

    /* Optional cyber_llama_ext.h v6 hooks: bind if present, stay nullptr otherwise. */
    if (!bind_sym(opened, "cyber_llama_sample_contrastive_mobilize", &ext_sample_contrastive_mobilize, &ext_missing)) {
        ext_sample_contrastive_mobilize = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_adaptive_speculative_step", &ext_adaptive_speculative_step, &ext_missing)) {
        ext_adaptive_speculative_step = nullptr;
    }
    if (!bind_sym(opened, "cyber_llama_apply_orthogonal_cvec", &ext_apply_orthogonal_cvec, &ext_missing)) {
        ext_apply_orthogonal_cvec = nullptr;
    }

    /* Optional cyber_llama_ext.h v7 hooks: fail closed unless ABI >= 7 AND
     * all 6 symbols resolve non-null. */
    ext_set_loop_config           = nullptr;
    ext_get_loop_telemetry        = nullptr;
    ext_decide_adaptive_depth     = nullptr;
    ext_sample_loop_contrast      = nullptr;
    ext_compute_vram_parallel_cap = nullptr;
    ext_check_sleep_window        = nullptr;
    if (ext_abi_version != nullptr && ext_abi_version() >= 7) {
        const bool v7_ok =
            bind_sym(opened, "cyber_llama_set_loop_config",           &ext_set_loop_config,           &ext_missing) &&
            bind_sym(opened, "cyber_llama_get_loop_telemetry",        &ext_get_loop_telemetry,        &ext_missing) &&
            bind_sym(opened, "cyber_llama_decide_adaptive_depth",     &ext_decide_adaptive_depth,     &ext_missing) &&
            bind_sym(opened, "cyber_llama_sample_loop_contrast",      &ext_sample_loop_contrast,      &ext_missing) &&
            bind_sym(opened, "cyber_llama_compute_vram_parallel_cap", &ext_compute_vram_parallel_cap, &ext_missing) &&
            bind_sym(opened, "cyber_llama_check_sleep_window",        &ext_check_sleep_window,        &ext_missing);
        if (!v7_ok) {
            ext_set_loop_config           = nullptr;
            ext_get_loop_telemetry        = nullptr;
            ext_decide_adaptive_depth     = nullptr;
            ext_sample_loop_contrast      = nullptr;
            ext_compute_vram_parallel_cap = nullptr;
            ext_check_sleep_window        = nullptr;
        }
    }

    /* Optional cyber_llama_ext.h v8 MPS-KV production seam: fail closed unless
     * ABI >= 8 AND all 4 symbols resolve non-null. */
    ext_mps_kv_compress_block    = nullptr;
    ext_mps_kv_restore_block     = nullptr;
    ext_kv_compress_mps_snapshot = nullptr;
    ext_kv_restore_mps_snapshot  = nullptr;
    if (ext_abi_version != nullptr && ext_abi_version() >= 8) {
        const bool v8_ok =
            bind_sym(opened, "cyber_llama_mps_kv_compress_block",    &ext_mps_kv_compress_block,    &ext_missing) &&
            bind_sym(opened, "cyber_llama_mps_kv_restore_block",     &ext_mps_kv_restore_block,     &ext_missing) &&
            bind_sym(opened, "cyber_llama_kv_compress_mps_snapshot", &ext_kv_compress_mps_snapshot, &ext_missing) &&
            bind_sym(opened, "cyber_llama_kv_restore_mps_snapshot",  &ext_kv_restore_mps_snapshot,  &ext_missing);
        if (!v8_ok) {
            ext_mps_kv_compress_block    = nullptr;
            ext_mps_kv_restore_block     = nullptr;
            ext_kv_compress_mps_snapshot = nullptr;
            ext_kv_restore_mps_snapshot  = nullptr;
        }
    }

    handle_      = opened;
    loaded_      = true;
    is_mock_     = false;
    owns_handle_ = owns_opened;
    link_mode_   = owns_opened ? LlamaLinkMode::DynamicLibrary
                               : LlamaLinkMode::InProcessLinked;
    loaded_path_ = std::move(opened_path);
    error_.clear();
    return true;
}

bool DlLlamaApi::install_mock_for_test(const DlLlamaApi& mock, std::string label) {
    unload();
    std::string missing;
    if (!mock.all_required_bound(&missing)) {
        error_ = "NODATA:libllama-unavailable:" + missing;
        return false;
    }
    backend_init           = mock.backend_init;
    backend_free           = mock.backend_free;
    model_default_params   = mock.model_default_params;
    context_default_params = mock.context_default_params;
    model_load_from_file   = mock.model_load_from_file;
    model_free             = mock.model_free;
    init_from_model        = mock.init_from_model;
    free                   = mock.free;
    supports_gpu_offload   = mock.supports_gpu_offload;
    model_get_vocab        = mock.model_get_vocab;
    model_n_embd           = mock.model_n_embd;
    model_n_layer          = mock.model_n_layer;
    model_rope_type        = mock.model_rope_type;
    vocab_bos              = mock.vocab_bos;
    batch_init             = mock.batch_init;
    batch_free             = mock.batch_free;
    decode                 = mock.decode;
    set_adapter_cvec       = mock.set_adapter_cvec;
    state_seq_get_size     = mock.state_seq_get_size;
    state_seq_get_data     = mock.state_seq_get_data;
    state_seq_set_data     = mock.state_seq_set_data;
    set_embeddings                = mock.set_embeddings;
    get_embeddings_ith            = mock.get_embeddings_ith;
    ext_abi_version               = mock.ext_abi_version;
    ext_probe_vulkan_vram         = mock.ext_probe_vulkan_vram;
    ext_eval_soft_prefix_gpu      = mock.ext_eval_soft_prefix_gpu;
    ext_apply_latent_perturbation = mock.ext_apply_latent_perturbation;
    ext_spectral_entropy_logits      = mock.ext_spectral_entropy_logits;
    ext_kv_compress_snapshot         = mock.ext_kv_compress_snapshot;
    ext_kv_restore_snapshot          = mock.ext_kv_restore_snapshot;
    ext_kv_health_telemetry          = mock.ext_kv_health_telemetry;
    ext_sample_basin_escape          = mock.ext_sample_basin_escape;
    ext_configure_fast_vulkan_params = mock.ext_configure_fast_vulkan_params;
    ext_probe_cpu_ccx_topology       = mock.ext_probe_cpu_ccx_topology;
    ext_apply_ccx_thread_pinning     = mock.ext_apply_ccx_thread_pinning;
    ext_configure_hpc_context        = mock.ext_configure_hpc_context;
    ext_configure_parallel_hpc       = mock.ext_configure_parallel_hpc;
    ext_fork_shared_prefix           = mock.ext_fork_shared_prefix;
    ext_batched_parallel_decode      = mock.ext_batched_parallel_decode;
    ext_kv_compress_ckv2             = mock.ext_kv_compress_ckv2;
    ext_kv_restore_ckv2              = mock.ext_kv_restore_ckv2;
    ext_speculative_verify_step      = mock.ext_speculative_verify_step;
    ext_parallel_tree_search         = mock.ext_parallel_tree_search;
    ext_latent_think_loop            = mock.ext_latent_think_loop;
    ext_wilson_plaquette_score       = mock.ext_wilson_plaquette_score;
    ext_sample_basin_escape_v2       = mock.ext_sample_basin_escape_v2;
    ext_sample_contrastive_mobilize  = mock.ext_sample_contrastive_mobilize;
    ext_adaptive_speculative_step    = mock.ext_adaptive_speculative_step;
    ext_apply_orthogonal_cvec        = mock.ext_apply_orthogonal_cvec;
    ext_set_loop_config              = mock.ext_set_loop_config;
    ext_get_loop_telemetry           = mock.ext_get_loop_telemetry;
    ext_decide_adaptive_depth        = mock.ext_decide_adaptive_depth;
    ext_sample_loop_contrast         = mock.ext_sample_loop_contrast;
    ext_compute_vram_parallel_cap    = mock.ext_compute_vram_parallel_cap;
    ext_check_sleep_window           = mock.ext_check_sleep_window;
    ext_mps_kv_compress_block        = mock.ext_mps_kv_compress_block;
    ext_mps_kv_restore_block         = mock.ext_mps_kv_restore_block;
    ext_kv_compress_mps_snapshot     = mock.ext_kv_compress_mps_snapshot;
    ext_kv_restore_mps_snapshot      = mock.ext_kv_restore_mps_snapshot;
    handle_                          = nullptr;
    loaded_                = true;
    is_mock_               = true;
    owns_handle_           = false;
    link_mode_             = LlamaLinkMode::Mock;
    loaded_path_           = std::move(label);
    error_.clear();
    return true;
}

namespace {
int32_t count_ext_symbols(const DlLlamaApi& api); /* defined below */
} // namespace

int32_t DlLlamaApi::ext_symbol_count() const noexcept {
    return count_ext_symbols(*this);
}

bool DlLlamaApi::is_gpu_offload_active(int32_t n_gpu_layers) const noexcept {
    if (!loaded_ || supports_gpu_offload == nullptr) return false;
    return n_gpu_layers != 0 && supports_gpu_offload();
}

int32_t DlLlamaApi::set_loop_config(llama_context* ctx,
                                    int32_t mode,
                                    int32_t n_loops,
                                    int32_t core_start,
                                    int32_t core_end,
                                    float alpha_0,
                                    float decay_gamma,
                                    int32_t norm_match,
                                    int32_t hybrid_attn_only) const noexcept {
    if (!has_cyber_ext_v7()) return -1;
    return ext_set_loop_config(ctx, mode, n_loops, core_start, core_end,
                               alpha_0, decay_gamma, norm_match, hybrid_attn_only);
}

int32_t DlLlamaApi::get_loop_telemetry(llama_context* ctx,
                                       int32_t* out_mode,
                                       int32_t* out_n_loops,
                                       int32_t* out_core_start,
                                       int32_t* out_core_end,
                                       int32_t* out_native_supported,
                                       uint64_t* out_total_core_passes) const noexcept {
    if (!has_cyber_ext_v7()) return -1;
    return ext_get_loop_telemetry(ctx, out_mode, out_n_loops, out_core_start,
                                  out_core_end, out_native_supported, out_total_core_passes);
}

int32_t DlLlamaApi::decide_adaptive_depth(double prev_entropy,
                                          double prev_flatness,
                                          double prev_margin,
                                          int32_t min_loops,
                                          int32_t max_loops,
                                          int32_t* out_n_loops) const noexcept {
    if (!has_cyber_ext_v7()) return -1;
    return ext_decide_adaptive_depth(prev_entropy, prev_flatness, prev_margin,
                                     min_loops, max_loops, out_n_loops);
}

int32_t DlLlamaApi::sample_loop_contrast(const float* logits_deep,
                                         const float* logits_shallow,
                                         int32_t n_vocab,
                                         double contrast_beta,
                                         double plausibility_alpha,
                                         double kl_max,
                                         float* out_logits,
                                         double* out_kl,
                                         double* out_entropy_after,
                                         int32_t* out_top_changed) const noexcept {
    if (!has_cyber_ext_v7()) return -1;
    return ext_sample_loop_contrast(logits_deep, logits_shallow, n_vocab,
                                    contrast_beta, plausibility_alpha, kl_max,
                                    out_logits, out_kl, out_entropy_after, out_top_changed);
}

int32_t DlLlamaApi::compute_vram_parallel_cap(uint64_t model_weights_bytes,
                                              uint64_t vram_free_bytes,
                                              uint32_t active_ctx_len,
                                              uint64_t kv_bytes_per_token,
                                              uint32_t max_parallel_sessions,
                                              uint32_t* out_parallel_cap) const noexcept {
    if (!has_cyber_ext_v7()) return -1;
    return ext_compute_vram_parallel_cap(model_weights_bytes, vram_free_bytes,
                                         active_ctx_len, kv_bytes_per_token,
                                         max_parallel_sessions, out_parallel_cap);
}

int32_t DlLlamaApi::check_sleep_window(int32_t quiet_start_hour,
                                       int32_t quiet_end_hour,
                                       int32_t force_override,
                                       int32_t* out_local_hour,
                                       int32_t* out_in_sleep_window,
                                       char* out_reason,
                                       std::size_t out_reason_cap) const noexcept {
    if (!has_cyber_ext_v7()) {
        if (out_reason != nullptr && out_reason_cap > 0) {
            std::snprintf(out_reason, out_reason_cap, "%s", "NODATA:cyber-ext-v7-unavailable");
        }
        return -1;
    }
    return ext_check_sleep_window(quiet_start_hour, quiet_end_hour, force_override,
                                  out_local_hour, out_in_sleep_window,
                                  out_reason, out_reason_cap);
}

int32_t DlLlamaApi::mps_kv_compress_block(const float* block,
                                          uint32_t tokens,
                                          uint32_t dim,
                                          const MpsKvParams* params,
                                          uint8_t* dst,
                                          std::size_t dst_cap,
                                          std::size_t* out_wire_bytes,
                                          MpsKvStats* out_stats) const noexcept {
    if (!has_cyber_ext_v8()) return -1;
    return ext_mps_kv_compress_block(block, tokens, dim, params, dst, dst_cap,
                                     out_wire_bytes, out_stats);
}

int32_t DlLlamaApi::mps_kv_restore_block(const uint8_t* src,
                                         std::size_t src_bytes,
                                         float* dst,
                                         std::size_t dst_cap_floats,
                                         uint32_t* out_tokens,
                                         uint32_t* out_dim,
                                         MpsKvStats* out_stats) const noexcept {
    if (!has_cyber_ext_v8()) return -1;
    return ext_mps_kv_restore_block(src, src_bytes, dst, dst_cap_floats,
                                    out_tokens, out_dim, out_stats);
}

int32_t DlLlamaApi::kv_compress_mps_snapshot(llama_context* ctx,
                                             LlamaSeqId seq_id,
                                             const MpsKvParams* params,
                                             uint8_t* dst,
                                             std::size_t dst_cap,
                                             std::size_t* out_wire_bytes,
                                             MpsKvStats* out_stats) const noexcept {
    if (!has_cyber_ext_v8()) return -1;
    return ext_kv_compress_mps_snapshot(ctx, seq_id, params, dst, dst_cap,
                                        out_wire_bytes, out_stats);
}

int32_t DlLlamaApi::kv_restore_mps_snapshot(llama_context* ctx,
                                            LlamaSeqId dst_seq_id,
                                            const uint8_t* src,
                                            std::size_t src_bytes,
                                            MpsKvStats* out_stats) const noexcept {
    if (!has_cyber_ext_v8()) return -1;
    return ext_kv_restore_mps_snapshot(ctx, dst_seq_id, src, src_bytes, out_stats);
}

/* --------------------------------------------- Soft-prefix primitives --- */

double compute_mean_l2_norm(const float* data, std::size_t count_vecs,
                            std::size_t n_embd) noexcept {
    if (data == nullptr || count_vecs == 0 || n_embd == 0) return 0.0;
    double total = 0.0;
    for (std::size_t v = 0; v < count_vecs; ++v) {
        double sq = 0.0;
        const std::size_t base = v * n_embd;
        for (std::size_t d = 0; d < n_embd; ++d) {
            const double val = static_cast<double>(data[base + d]);
            if (!std::isfinite(val)) return -1.0;
            sq += val * val;
        }
        total += std::sqrt(sq);
    }
    return total / static_cast<double>(count_vecs);
}

bool validate_soft_prefix(std::size_t k_soft_tokens,
                          std::size_t n_embd,
                          const float* soft_embd,
                          double ref_token_embd_norm,
                          const SoftPrefixConfig& cfg,
                          double* out_norm_ratio,
                          std::string* err) {
    if (out_norm_ratio != nullptr) *out_norm_ratio = 0.0;
    if (err != nullptr) err->clear();

    const std::size_t hard_cap = std::min<std::size_t>(cfg.max_k, kMaxSoftPrefixTokens);
    if (k_soft_tokens > hard_cap) {
        if (err != nullptr) {
            *err = "NODATA:soft-prefix-k-exceeds-cap:" + std::to_string(k_soft_tokens) +
                   ">" + std::to_string(hard_cap);
        }
        return false;
    }
    if (k_soft_tokens == 0) return true;
    if (n_embd == 0 || soft_embd == nullptr) {
        if (err != nullptr) *err = "NODATA:soft-prefix-buffer-invalid";
        return false;
    }
    if (!(ref_token_embd_norm > 0.0) || !std::isfinite(ref_token_embd_norm)) {
        if (err != nullptr) *err = "NODATA:soft-prefix-uncalibrated-norm";
        return false;
    }
    const double mean_norm = compute_mean_l2_norm(soft_embd, k_soft_tokens, n_embd);
    if (mean_norm < 0.0 || !std::isfinite(mean_norm)) {
        if (err != nullptr) *err = "NODATA:soft-prefix-nonfinite-embedding";
        return false;
    }
    const double ratio = mean_norm / ref_token_embd_norm;
    if (out_norm_ratio != nullptr) *out_norm_ratio = ratio;

    const double lo = std::max(cfg.norm_ratio_min, kSoftPrefixNormMin);
    const double hi = std::min(cfg.norm_ratio_max, kSoftPrefixNormMax);
    if (ratio < lo || ratio > hi) {
        if (err != nullptr) {
            char buf[96];
            std::snprintf(buf, sizeof(buf),
                          "NODATA:soft-prefix-norm-out-of-range:%.4f-outside-[%.2f,%.2f]",
                          ratio, lo, hi);
            *err = buf;
        }
        return false;
    }
    return true;
}

SegmentedDecodeResult decode_segmented_with_soft_prefix(
    const DlLlamaApi&              api,
    llama_context*                 ctx,
    const llama_model*             model,
    const float*                   soft_embd,
    std::size_t                    k_soft_tokens,
    double                         ref_token_embd_norm,
    const std::vector<LlamaToken>& prompt_tokens,
    const SoftPrefixConfig&        cfg) {
    SegmentedDecodeResult out;
    if (!api.loaded()) {
        out.status = api.error().empty() ? "NODATA:libllama-unavailable:not-loaded" : api.error();
        return out;
    }
    if (ctx == nullptr || model == nullptr) {
        out.status = "NODATA:llama-null-handle";
        return out;
    }

    const int32_t n_embd_i = api.model_n_embd(model);
    if (n_embd_i <= 0) {
        out.status = "NODATA:llama-invalid-n-embd";
        return out;
    }
    const std::size_t n_embd = static_cast<std::size_t>(n_embd_i);

    std::string val_err;
    if (!validate_soft_prefix(k_soft_tokens, n_embd, soft_embd, ref_token_embd_norm,
                              cfg, &out.observed_norm_ratio, &val_err)) {
        out.status = std::move(val_err);
        return out;
    }

    const llama_vocab* vocab = api.model_get_vocab(model);
    const LlamaToken bos = cfg.bos_override >= 0
                               ? cfg.bos_override
                               : (vocab != nullptr ? api.vocab_bos(vocab) : kLlamaTokenNull);
    if (bos < 0) {
        out.status = "NODATA:bos-token-unavailable";
        return out;
    }

    const int32_t rope_type = api.model_rope_type(model);
    int32_t eff_n_pos_per_embd = cfg.n_pos_per_embd > 1 ? cfg.n_pos_per_embd : 1;
    if (is_mrope_type(rope_type) && eff_n_pos_per_embd < 4) {
        eff_n_pos_per_embd = 4;
        out.warnings.emplace_back("MODEL:mrope-pos-stride-enforced:4");
    }
    out.n_pos_per_embd = eff_n_pos_per_embd;

    const bool gpu_active = cfg.gpu_offload_active && api.supports_gpu_offload();
    if (!gpu_active) {
        out.warnings.emplace_back("NODATA:cpu-embd-nondeterminism-risk");
    }

    LlamaSeqId seq_id = cfg.seq_id;
    LlamaSeqId* seq_ptr = &seq_id;
    int32_t one_seq = 1;

    /* Segment 0: discrete BOS token at pos = 0. */
    {
        LlamaToken bos_tok = bos;
        LlamaPos   bos_pos = 0;
        int8_t     bos_logit = prompt_tokens.empty() && k_soft_tokens == 0 ? 1 : 0;
        LlamaBatch seg0{};
        seg0.n_tokens = 1;
        seg0.token    = &bos_tok;
        seg0.embd     = nullptr;
        seg0.pos      = &bos_pos;
        seg0.n_seq_id = &one_seq;
        seg0.seq_id   = &seq_ptr;
        seg0.logits   = &bos_logit;
        const int32_t rc = api.decode(ctx, seg0);
        out.last_rc = rc;
        if (rc != 0) {
            out.status = "ELlama:decode-seg0-bos:" + std::to_string(rc);
            return out;
        }
        ++out.segments_submitted;
        out.next_pos = 1;
    }

    /* Segment 1: FP32 soft embeddings with M-RoPE-safe pos buffer sized
     * k_soft_tokens * effective_n_pos_per_embd. */
    if (k_soft_tokens > 0) {
        const std::size_t pos_slots = mrope_pos_stride(k_soft_tokens, eff_n_pos_per_embd);
        std::vector<float>      embd_copy(soft_embd, soft_embd + k_soft_tokens * n_embd);
        std::vector<LlamaPos>   pos_buf(pos_slots, 0);
        std::vector<int32_t>    n_seq_ids(k_soft_tokens, 1);
        std::vector<LlamaSeqId*> seq_ptrs(k_soft_tokens, seq_ptr);
        std::vector<int8_t>     logits(k_soft_tokens, 0);

        /* Plane-major layout expected by llama.cpp M-RoPE:
         * plane 0 holds [t0..t_{k-1}], extra planes hold matching positions. */
        for (int32_t p = 0; p < eff_n_pos_per_embd; ++p) {
            const std::size_t plane_off = static_cast<std::size_t>(p) * k_soft_tokens;
            for (std::size_t i = 0; i < k_soft_tokens; ++i) {
                pos_buf[plane_off + i] = out.next_pos + static_cast<LlamaPos>(i);
            }
        }
        if (prompt_tokens.empty()) {
            logits.back() = 1;
        }

        LlamaBatch seg1{};
        seg1.n_tokens = static_cast<int32_t>(k_soft_tokens);
        seg1.token    = nullptr;
        seg1.embd     = embd_copy.data();
        seg1.pos      = pos_buf.data();
        seg1.n_seq_id = n_seq_ids.data();
        seg1.seq_id   = seq_ptrs.data();
        seg1.logits   = logits.data();
        const int32_t rc = api.decode(ctx, seg1);
        out.last_rc = rc;
        if (rc != 0) {
            out.status = "ELlama:decode-seg1-soft:" + std::to_string(rc);
            return out;
        }
        ++out.segments_submitted;
        out.soft_tokens    = k_soft_tokens;
        out.soft_pos_slots = pos_slots;
        out.next_pos += static_cast<LlamaPos>(k_soft_tokens);
    }

    /* Segment 2: discrete lexical anchors + prompt tokens. */
    if (!prompt_tokens.empty()) {
        const std::size_t n_tok = prompt_tokens.size();
        std::vector<LlamaToken>  tok_copy = prompt_tokens;
        std::vector<LlamaPos>    pos_buf(n_tok, 0);
        std::vector<int32_t>     n_seq_ids(n_tok, 1);
        std::vector<LlamaSeqId*> seq_ptrs(n_tok, seq_ptr);
        std::vector<int8_t>      logits(n_tok, 0);
        for (std::size_t i = 0; i < n_tok; ++i) {
            pos_buf[i] = out.next_pos + static_cast<LlamaPos>(i);
        }
        logits.back() = 1;

        LlamaBatch seg2{};
        seg2.n_tokens = static_cast<int32_t>(n_tok);
        seg2.token    = tok_copy.data();
        seg2.embd     = nullptr;
        seg2.pos      = pos_buf.data();
        seg2.n_seq_id = n_seq_ids.data();
        seg2.seq_id   = seq_ptrs.data();
        seg2.logits   = logits.data();
        const int32_t rc = api.decode(ctx, seg2);
        out.last_rc = rc;
        if (rc != 0) {
            out.status = "ELlama:decode-seg2-prompt:" + std::to_string(rc);
            return out;
        }
        ++out.segments_submitted;
        out.next_pos += static_cast<LlamaPos>(n_tok);
    }

    out.ok     = true;
    out.status = "MODEL:segmented-decode-ok";
    return out;
}

/* ----------------------------------------------------------- CvecGuard --- */

CvecGuard::CvecGuard(const DlLlamaApi* api, llama_context* ctx,
                     int32_t n_embd, int32_t il_start, int32_t il_end) noexcept
    : api_(api),
      ctx_(ctx),
      n_embd_(n_embd),
      il_start_(il_start),
      il_end_(il_end),
      active_(api != nullptr && api->loaded() && ctx != nullptr) {}

CvecGuard::~CvecGuard() {
    release();
}

CvecGuard::CvecGuard(CvecGuard&& other) noexcept
    : api_(other.api_),
      ctx_(other.ctx_),
      n_embd_(other.n_embd_),
      il_start_(other.il_start_),
      il_end_(other.il_end_),
      active_(other.active_) {
    other.active_ = false;
    other.ctx_    = nullptr;
    other.api_    = nullptr;
}

CvecGuard& CvecGuard::operator=(CvecGuard&& other) noexcept {
    if (this == &other) return *this;
    release();
    api_          = other.api_;
    ctx_          = other.ctx_;
    n_embd_       = other.n_embd_;
    il_start_     = other.il_start_;
    il_end_       = other.il_end_;
    active_       = other.active_;
    other.active_ = false;
    other.ctx_    = nullptr;
    other.api_    = nullptr;
    return *this;
}

void CvecGuard::release() noexcept {
    if (!active_) return;
    if (api_ != nullptr && api_->set_adapter_cvec != nullptr && ctx_ != nullptr) {
        (void)api_->set_adapter_cvec(ctx_, nullptr, 0, n_embd_, il_start_, il_end_);
    }
    active_ = false;
    ctx_    = nullptr;
    api_    = nullptr;
}

CvecApplyResult apply_steering_cvec(const DlLlamaApi&         api,
                                    llama_context*            ctx,
                                    const std::vector<float>& cvec_data,
                                    int32_t                   n_embd,
                                    int32_t                   il_start,
                                    int32_t                   il_end,
                                    double                    ref_radius,
                                    CvecGuard*                out_guard,
                                    double                    max_ratio,
                                    bool                      reject_over_cap) {
    CvecApplyResult out;
    if (!api.loaded()) {
        out.status = api.error().empty() ? "NODATA:libllama-unavailable:not-loaded" : api.error();
        return out;
    }
    if (ctx == nullptr || out_guard == nullptr) {
        out.status = "NODATA:cvec-null-handle";
        return out;
    }
    if (n_embd <= 0 || il_start < 0 || il_end < il_start) {
        out.status = "NODATA:cvec-invalid-layer-range";
        return out;
    }
    if (cvec_data.empty() || (cvec_data.size() % static_cast<std::size_t>(n_embd)) != 0) {
        out.status = "NODATA:cvec-invalid-buffer-shape";
        return out;
    }
    if (!(ref_radius > 0.0) || !std::isfinite(ref_radius)) {
        out.status = "NODATA:cvec-uncalibrated-radius";
        return out;
    }
    if (!(max_ratio > 0.0) || !std::isfinite(max_ratio)) {
        out.status = "NODATA:cvec-invalid-ratio";
        return out;
    }

    const double eff_ratio = std::min(max_ratio, kMaxCvecRefRadiusRatio);
    const double cap = eff_ratio * ref_radius;
    out.cap_l2_norm = cap;

    const std::size_t n_layers = cvec_data.size() / static_cast<std::size_t>(n_embd);
    double max_layer_norm = 0.0;
    for (std::size_t l = 0; l < n_layers; ++l) {
        double sq = 0.0;
        const std::size_t off = l * static_cast<std::size_t>(n_embd);
        for (int32_t d = 0; d < n_embd; ++d) {
            const double val = static_cast<double>(cvec_data[off + static_cast<std::size_t>(d)]);
            if (!std::isfinite(val)) {
                out.status = "NODATA:cvec-nonfinite-value";
                return out;
            }
            sq += val * val;
        }
        max_layer_norm = std::max(max_layer_norm, std::sqrt(sq));
    }
    out.input_l2_norm = max_layer_norm;

    std::vector<float> scaled = cvec_data;
    if (max_layer_norm > cap) {
        if (reject_over_cap) {
            char buf[96];
            std::snprintf(buf, sizeof(buf), "NODATA:cvec-norm-exceeds-cap:%.4f>%.4f",
                          max_layer_norm, cap);
            out.status = buf;
            return out;
        }
        const float factor = static_cast<float>(cap / max_layer_norm);
        for (float& v : scaled) v *= factor;
        out.clamped = true;
        out.applied_l2_norm = cap;
    } else {
        out.applied_l2_norm = max_layer_norm;
    }

    const int32_t rc = api.set_adapter_cvec(ctx, scaled.data(), scaled.size(),
                                            n_embd, il_start, il_end);
    out.rc = rc;
    if (rc != 0) {
        out.status = "ELlama:set-adapter-cvec:" + std::to_string(rc);
        return out;
    }

    *out_guard = CvecGuard(&api, ctx, n_embd, il_start, il_end);
    out.ok     = true;
    out.status = out.clamped ? "MODEL:cvec-applied-clamped" : "MODEL:cvec-applied";
    return out;
}

/* ------------------------------------------- Append-only KV snapshots --- */

bool checkpoint_seq_kv(const DlLlamaApi& api,
                       llama_context*    ctx,
                       LlamaSeqId        seq_id,
                       uint64_t          checkpoint_id,
                       KvSeqCheckpoint*  out,
                       std::string*      err) {
    if (err != nullptr) err->clear();
    if (!api.loaded()) {
        if (err != nullptr) *err = api.error().empty() ? "NODATA:libllama-unavailable:not-loaded" : api.error();
        return false;
    }
    if (ctx == nullptr || out == nullptr) {
        if (err != nullptr) *err = "NODATA:kv-checkpoint-null-handle";
        return false;
    }
    const std::size_t sz = api.state_seq_get_size(ctx, seq_id);
    if (sz == 0) {
        if (err != nullptr) *err = "NODATA:kv-checkpoint-empty";
        return false;
    }
    std::vector<uint8_t> buf(sz);
    const std::size_t copied = api.state_seq_get_data(ctx, buf.data(), buf.size(), seq_id);
    if (copied == 0 || copied > sz) {
        if (err != nullptr) *err = "ELlama:state-seq-get-data-failed";
        return false;
    }
    buf.resize(copied);
    KvSeqCheckpoint ckpt;
    ckpt.id            = checkpoint_id;
    ckpt.seq_id        = seq_id;
    ckpt.expected_size = copied;
    ckpt.sha256        = cyber::core::sha256_hex(std::string_view(
        reinterpret_cast<const char*>(buf.data()), buf.size()));
    ckpt.bytes         = std::move(buf);
    *out               = std::move(ckpt);
    return true;
}

bool restore_seq_kv(const DlLlamaApi&      api,
                    llama_context*         ctx,
                    const KvSeqCheckpoint& ckpt,
                    LlamaSeqId             dest_seq_id,
                    std::string*           err) {
    if (err != nullptr) err->clear();
    if (!api.loaded()) {
        if (err != nullptr) *err = api.error().empty() ? "NODATA:libllama-unavailable:not-loaded" : api.error();
        return false;
    }
    if (ctx == nullptr) {
        if (err != nullptr) *err = "NODATA:kv-restore-null-handle";
        return false;
    }
    if (!ckpt.valid()) {
        if (err != nullptr) *err = "NODATA:kv-checkpoint-invalid";
        return false;
    }
    const std::string actual_sha = cyber::core::sha256_hex(std::string_view(
        reinterpret_cast<const char*>(ckpt.bytes.data()), ckpt.bytes.size()));
    if (actual_sha != ckpt.sha256) {
        if (err != nullptr) *err = "EIntegrity:kv-checkpoint-sha-mismatch";
        return false;
    }
    const std::size_t written = api.state_seq_set_data(
        ctx, ckpt.bytes.data(), ckpt.bytes.size(), dest_seq_id);
    if (written == 0) {
        if (err != nullptr) *err = "ELlama:state-seq-set-data-failed";
        return false;
    }
    return true;
}

void AppendOnlyKvCheckpoints::configure_wal_hook(
    cyber::storage::FrontierWalStore* wal,
    std::string host_model_sha256,
    std::string bridge_cal_sha256,
    std::string blob_path,
    std::string prefix_hash,
    int64_t segment_count,
    bool bos_pos_zero,
    std::string cvec_sha256) {
    wal_ = wal;
    wal_host_model_sha256_ = std::move(host_model_sha256);
    wal_bridge_cal_sha256_ = std::move(bridge_cal_sha256);
    wal_blob_path_ = std::move(blob_path);
    wal_prefix_hash_ = std::move(prefix_hash);
    wal_segment_count_ = segment_count;
    wal_bos_pos_zero_ = bos_pos_zero;
    wal_cvec_sha256_ = std::move(cvec_sha256);
    last_wal_status_.clear();
    last_wal_checkpoint_sha256_.clear();
}

void AppendOnlyKvCheckpoints::clear_wal_hook() noexcept {
    wal_ = nullptr;
    wal_host_model_sha256_.clear();
    wal_bridge_cal_sha256_.clear();
    wal_blob_path_.clear();
    wal_prefix_hash_.clear();
    wal_cvec_sha256_.clear();
    wal_segment_count_ = 1;
    wal_bos_pos_zero_ = true;
    last_wal_status_.clear();
    last_wal_checkpoint_sha256_.clear();
}

bool AppendOnlyKvCheckpoints::append_from(const DlLlamaApi& api,
                                          llama_context*    ctx,
                                          LlamaSeqId        seq_id,
                                          uint64_t*         out_id,
                                          std::string*      err) {
    KvSeqCheckpoint ckpt;
    const uint64_t id = next_id_;
    if (!checkpoint_seq_kv(api, ctx, seq_id, id, &ckpt, err)) return false;

    if (wal_ != nullptr) {
        cyber::storage::BridgeKvCheckpointRow row;
        row.host_model_sha256 = wal_host_model_sha256_;
        row.bridge_cal_sha256 = wal_bridge_cal_sha256_;
        row.parent_checkpoint_sha256 = last_wal_checkpoint_sha256_;
        row.prefix_hash = wal_prefix_hash_.empty()
            ? cyber::core::sha256_hex("kv-prefix:" + std::to_string(seq_id) + ":" +
                                      std::to_string(id) + ":" + ckpt.sha256.substr(0, 16))
            : wal_prefix_hash_;
        row.bos_pos_zero = wal_bos_pos_zero_;
        row.segment_count = wal_segment_count_;
        row.cvec_sha256 = wal_cvec_sha256_;
        row.byte_size = static_cast<int64_t>(ckpt.bytes.size());
        row.blob_path = wal_blob_path_.empty()
            ? ("inline://kv-checkpoint/" + std::to_string(id))
            : wal_blob_path_;
        row.created_ts_ns = static_cast<int64_t>(cyber::core::now_ns());

        const auto wb =
            cyber::metrology::persist_bridge_kv_checkpoint(wal_, row);
        last_wal_status_ = wb.status;
        if (!wb.persisted) {
            if (err != nullptr) *err = wb.status;
            return false;
        }
        last_wal_checkpoint_sha256_ = wb.checkpoint_sha256;
    }

    snapshots_.push_back(std::move(ckpt));
    ++next_id_;
    if (out_id != nullptr) *out_id = id;
    return true;
}

const KvSeqCheckpoint* AppendOnlyKvCheckpoints::find(uint64_t checkpoint_id) const noexcept {
    for (const KvSeqCheckpoint& ckpt : snapshots_) {
        if (ckpt.id == checkpoint_id) return &ckpt;
    }
    return nullptr;
}

bool AppendOnlyKvCheckpoints::restore(const DlLlamaApi& api,
                                      llama_context*    ctx,
                                      uint64_t          checkpoint_id,
                                      LlamaSeqId        dest_seq_id,
                                      std::string*      err) const {
    const KvSeqCheckpoint* ckpt = find(checkpoint_id);
    if (ckpt == nullptr) {
        if (err != nullptr) *err = "NODATA:kv-checkpoint-not-found:" + std::to_string(checkpoint_id);
        return false;
    }
    return restore_seq_kv(api, ctx, *ckpt, dest_seq_id, err);
}

/* ---------------------------------- cyber-llama v2 KV & sampling wrappers */

namespace {

double softmax_shannon_entropy(const float* logits, int32_t n_vocab) noexcept {
    if (logits == nullptr || n_vocab <= 0) return 0.0;
    double max_val = static_cast<double>(logits[0]);
    for (int32_t i = 1; i < n_vocab; ++i) {
        const double v = static_cast<double>(logits[i]);
        if (v > max_val) max_val = v;
    }
    double sum_exp = 0.0;
    for (int32_t i = 0; i < n_vocab; ++i) {
        sum_exp += std::exp(static_cast<double>(logits[i]) - max_val);
    }
    if (!(sum_exp > 0.0) || !std::isfinite(sum_exp)) return 0.0;
    double h = 0.0;
    for (int32_t i = 0; i < n_vocab; ++i) {
        const double p = std::exp(static_cast<double>(logits[i]) - max_val) / sum_exp;
        if (p > 0.0) h -= p * std::log(p);
    }
    return std::isfinite(h) && h > 0.0 ? h : 0.0;
}

} // namespace

KvCompressedSnapshotResult compress_kv_snapshot(const DlLlamaApi& api,
                                                llama_context*    ctx,
                                                LlamaSeqId        seq_id) {
    KvCompressedSnapshotResult out;
    if (!api.loaded()) {
        out.status = api.error().empty()
            ? "NODATA:libllama-unavailable:not-loaded"
            : api.error();
        return out;
    }
    if (api.ext_kv_compress_snapshot == nullptr) {
        out.status = "NODATA:cyber-ext-v2-unavailable";
        return out;
    }
    if (ctx == nullptr) {
        out.status = "NODATA:kv-compress-null-handle";
        return out;
    }

    std::size_t needed = 0;
    std::size_t raw_bytes = 0;
    double ratio = 0.0;
    const int32_t rc_probe = api.ext_kv_compress_snapshot(
        ctx, seq_id, nullptr, 0, &needed, &raw_bytes, &ratio);
    if (rc_probe != 0) {
        out.status = "ELlama:ext-kv-compress-probe:" + std::to_string(rc_probe);
        return out;
    }
    if (needed == 0) {
        out.status = "NODATA:kv-compress-empty";
        return out;
    }

    std::vector<uint8_t> buf(needed);
    std::size_t written = 0;
    std::size_t raw_bytes_2 = raw_bytes;
    double ratio_2 = ratio;
    const int32_t rc_fill = api.ext_kv_compress_snapshot(
        ctx, seq_id, buf.data(), buf.size(), &written, &raw_bytes_2, &ratio_2);
    if (rc_fill != 0) {
        out.status = "ELlama:ext-kv-compress:" + std::to_string(rc_fill);
        return out;
    }
    if (written == 0 || written > buf.size()) {
        out.status = "ELlama:ext-kv-compress-size-invalid";
        return out;
    }

    buf.resize(written);
    out.sha256 = cyber::core::sha256_hex(std::string_view(
        reinterpret_cast<const char*>(buf.data()), buf.size()));
    out.compressed_bytes = std::move(buf);
    out.raw_bytes = raw_bytes_2;
    if (std::isfinite(ratio_2) && ratio_2 > 0.0) {
        out.compression_ratio = ratio_2;
    } else if (raw_bytes_2 > 0 && written > 0) {
        out.compression_ratio =
            static_cast<double>(raw_bytes_2) / static_cast<double>(written);
    }
    out.ok = true;
    out.status = "MODEL:kv-compressed-snapshot-ok";
    return out;
}

bool restore_kv_snapshot(const DlLlamaApi&           api,
                         llama_context*              ctx,
                         LlamaSeqId                  dst_seq_id,
                         const std::vector<uint8_t>& bytes,
                         std::string*                error_out) {
    if (error_out != nullptr) error_out->clear();
    if (!api.loaded()) {
        if (error_out != nullptr) {
            *error_out = api.error().empty()
                ? "NODATA:libllama-unavailable:not-loaded"
                : api.error();
        }
        return false;
    }
    if (api.ext_kv_restore_snapshot == nullptr) {
        if (error_out != nullptr) *error_out = "NODATA:cyber-ext-v2-unavailable";
        return false;
    }
    if (ctx == nullptr) {
        if (error_out != nullptr) *error_out = "NODATA:kv-restore-null-handle";
        return false;
    }
    if (bytes.empty()) {
        if (error_out != nullptr) *error_out = "NODATA:kv-restore-empty";
        return false;
    }

    const int32_t rc = api.ext_kv_restore_snapshot(
        ctx, dst_seq_id, bytes.data(), bytes.size());
    if (rc != 0) {
        if (error_out != nullptr) {
            *error_out = "ELlama:ext-kv-restore:" + std::to_string(rc);
        }
        return false;
    }
    return true;
}

BasinEscapeResult apply_basin_escape_sampling(
    const DlLlamaApi&              api,
    float*                         logits,
    int32_t                        n_vocab,
    const std::vector<LlamaToken>& prompt_tokens,
    const std::vector<LlamaToken>& bridge_tokens,
    const std::vector<float>&      bridge_weights,
    double                         echo_penalty,
    double                         bridge_gain) {
    BasinEscapeResult out;
    if (logits == nullptr || n_vocab <= 0) {
        out.status = "NODATA:basin-escape-invalid-args";
        return out;
    }
    if (!bridge_tokens.empty() && bridge_weights.size() != bridge_tokens.size()) {
        out.status = "NODATA:basin-escape-bridge-mismatch";
        return out;
    }
    if (!std::isfinite(echo_penalty) || echo_penalty < 0.0 ||
        !std::isfinite(bridge_gain) || bridge_gain < 0.0) {
        out.status = "NODATA:basin-escape-invalid-params";
        return out;
    }
    for (int32_t i = 0; i < n_vocab; ++i) {
        if (!std::isfinite(logits[i])) {
            out.status = "NODATA:basin-escape-nonfinite-logits";
            return out;
        }
    }

    if (api.loaded() && api.ext_sample_basin_escape != nullptr) {
        out.source = "cyber_llama_ext_v2";
        double h_before = 0.0;
        double h_after  = 0.0;
        int32_t trapped = 0;
        const int32_t rc = api.ext_sample_basin_escape(
            logits,
            n_vocab,
            prompt_tokens.empty() ? nullptr : prompt_tokens.data(),
            static_cast<int32_t>(prompt_tokens.size()),
            bridge_tokens.empty() ? nullptr : bridge_tokens.data(),
            bridge_weights.empty() ? nullptr : bridge_weights.data(),
            static_cast<int32_t>(bridge_tokens.size()),
            echo_penalty,
            bridge_gain,
            &h_before,
            &h_after,
            &trapped);
        out.rc = rc;
        if (rc != 0) {
            out.status = "ELlama:ext-sample-basin-escape:" + std::to_string(rc);
            return out;
        }
        if (!std::isfinite(h_before) || !std::isfinite(h_after)) {
            out.status = "ELlama:ext-sample-basin-escape-nonfinite";
            return out;
        }
        out.entropy_before = h_before;
        out.entropy_after  = h_after;
        out.basin_trap_detected = (trapped != 0);
        out.ok = true;
        out.status = out.basin_trap_detected
            ? "MODEL:basin-escape-applied"
            : "MODEL:basin-escape-no-trap";
        return out;
    }

    /* Deterministic pure-C++ Shannon-entropy basin-escape fallback. */
    out.source = "harness_cpu_fallback";
    out.entropy_before = softmax_shannon_entropy(logits, n_vocab);
    const double max_entropy = std::log(static_cast<double>(std::max<int32_t>(n_vocab, 2)));
    const double trap_threshold = std::min(1.5, 0.5 * max_entropy);
    out.basin_trap_detected = (out.entropy_before < trap_threshold);

    if (out.basin_trap_detected) {
        if (echo_penalty > 0.0 && !prompt_tokens.empty()) {
            std::vector<LlamaToken> seen;
            seen.reserve(prompt_tokens.size());
            for (const LlamaToken tok : prompt_tokens) {
                if (tok < 0 || tok >= n_vocab) continue;
                seen.push_back(tok);
            }
            std::sort(seen.begin(), seen.end());
            seen.erase(std::unique(seen.begin(), seen.end()), seen.end());
            const float pen = static_cast<float>(echo_penalty);
            for (const LlamaToken tok : seen) {
                logits[tok] -= pen;
            }
        }
        if (bridge_gain > 0.0 && !bridge_tokens.empty()) {
            for (std::size_t i = 0; i < bridge_tokens.size(); ++i) {
                const LlamaToken tok = bridge_tokens[i];
                const float w = bridge_weights[i];
                if (tok < 0 || tok >= n_vocab || !std::isfinite(w)) continue;
                logits[tok] += static_cast<float>(bridge_gain * static_cast<double>(w));
            }
        }
    }

    out.entropy_after = softmax_shannon_entropy(logits, n_vocab);
    out.ok = true;
    out.status = out.basin_trap_detected
        ? "MODEL:basin-escape-applied"
        : "MODEL:basin-escape-no-trap";
    return out;
}

/* ---------------------------------------------- Hidden-state extract --- */

bool extract_hidden_state(const DlLlamaApi&   api,
                          llama_context*      ctx,
                          int32_t             token_index,
                          int32_t             n_embd,
                          std::vector<float>* out,
                          std::string*        err) {
    if (err != nullptr) err->clear();
    if (!api.loaded()) {
        if (err != nullptr) *err = api.error().empty() ? "NODATA:libllama-unavailable:not-loaded" : api.error();
        return false;
    }
    if (ctx == nullptr || out == nullptr || n_embd <= 0) {
        if (err != nullptr) *err = "NODATA:hidden-state-invalid-args";
        return false;
    }
    api.set_embeddings(ctx, true);
    const float* embd = api.get_embeddings_ith(ctx, token_index);
    if (embd == nullptr) {
        if (err != nullptr) *err = "NODATA:hidden-state-unavailable";
        return false;
    }
    out->resize(static_cast<std::size_t>(n_embd));
    for (int32_t i = 0; i < n_embd; ++i) {
        if (!std::isfinite(embd[i])) {
            out->clear();
            if (err != nullptr) *err = "NODATA:hidden-state-nonfinite";
            return false;
        }
        (*out)[static_cast<std::size_t>(i)] = embd[i];
    }
    return true;
}

/* ------------------------------------------- Noisy Coconut Consensus --- */

namespace {

uint64_t splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double rand_signed_unit(uint64_t& state) noexcept {
    const uint64_t u = splitmix64(state) >> 11; /* 53 bits */
    const double unit = static_cast<double>(u) * (1.0 / 9007199254740992.0);
    return unit * 2.0 - 1.0;
}

double vec_l2_norm(const std::vector<float>& v) noexcept {
    double sq = 0.0;
    for (float x : v) {
        const double d = static_cast<double>(x);
        sq += d * d;
    }
    return std::sqrt(sq);
}

double vec_rms_norm(const std::vector<float>& v) noexcept {
    if (v.empty()) return 0.0;
    double sq = 0.0;
    for (float x : v) {
        const double d = static_cast<double>(x);
        if (!std::isfinite(d)) return -1.0;
        sq += d * d;
    }
    return std::sqrt(sq / static_cast<double>(v.size()));
}

double vec_cosine(const std::vector<float>& a, const std::vector<float>& b) noexcept {
    if (a.size() != b.size() || a.empty()) return 0.0;
    double dot = 0.0;
    double na = 0.0;
    double nb = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const double x = static_cast<double>(a[i]);
        const double y = static_cast<double>(b[i]);
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    const double denom = std::sqrt(na) * std::sqrt(nb);
    if (!(denom > 0.0) || !std::isfinite(denom)) return 0.0;
    return std::clamp(dot / denom, -1.0, 1.0);
}

double energy_shannon_entropy(const std::vector<float>& v) noexcept {
    double total = 0.0;
    for (float x : v) {
        const double d = static_cast<double>(x);
        total += d * d;
    }
    if (!(total > 0.0) || !std::isfinite(total)) return 0.0;
    double h = 0.0;
    for (float x : v) {
        const double d = static_cast<double>(x);
        const double p = (d * d) / total;
        if (p > 0.0) {
            h -= p * std::log(p);
        }
    }
    return h;
}

class ExtPerturbGuard {
public:
    ExtPerturbGuard() = default;
    ExtPerturbGuard(const DlLlamaApi* api, llama_context* ctx,
                    int32_t n_embd, int32_t il_start, int32_t il_end) noexcept
        : api_(api), ctx_(ctx), n_embd_(n_embd),
          il_start_(il_start), il_end_(il_end),
          active_(api != nullptr && api->ext_apply_latent_perturbation != nullptr && ctx != nullptr) {}
    ~ExtPerturbGuard() { release(); }
    ExtPerturbGuard(const ExtPerturbGuard&) = delete;
    ExtPerturbGuard& operator=(const ExtPerturbGuard&) = delete;

    void release() noexcept {
        if (!active_) return;
        if (api_ != nullptr && api_->ext_apply_latent_perturbation != nullptr && ctx_ != nullptr) {
            (void)api_->ext_apply_latent_perturbation(ctx_, nullptr, 0, n_embd_, il_start_, il_end_);
        }
        active_ = false;
        ctx_ = nullptr;
        api_ = nullptr;
    }

private:
    const DlLlamaApi* api_      = nullptr;
    llama_context*    ctx_      = nullptr;
    int32_t           n_embd_   = 0;
    int32_t           il_start_ = 0;
    int32_t           il_end_   = 0;
    bool              active_   = false;
};

} // namespace

NoisyCoconutConsensusResult run_noisy_coconut_consensus(
    const DlLlamaApi&                  api,
    llama_context*                     ctx,
    int32_t                            n_embd,
    const NoisyCoconutConsensusConfig& cfg) {
    NoisyCoconutConsensusResult out;
    if (!api.loaded()) {
        out.status = api.error().empty() ? "NODATA:libllama-unavailable:not-loaded" : api.error();
        return out;
    }
    if (ctx == nullptr || n_embd <= 0) {
        out.status = "NODATA:noisy-coconut-invalid-args";
        return out;
    }
    if (cfg.il_start < 0 || cfg.il_end < cfg.il_start) {
        out.status = "NODATA:noisy-coconut-invalid-layer-range";
        return out;
    }
    if (cfg.k_samples == 0) {
        out.status = "NODATA:noisy-coconut-invalid-k";
        return out;
    }
    if (!(cfg.ref_radius > 0.0) || !std::isfinite(cfg.ref_radius)) {
        out.status = "NODATA:noisy-coconut-uncalibrated-radius";
        return out;
    }
    if (!(cfg.noise_scale >= 0.0) || !std::isfinite(cfg.noise_scale)) {
        out.status = "NODATA:noisy-coconut-invalid-noise-scale";
        return out;
    }

    std::size_t k = cfg.k_samples;
    if (k > kMaxNoisyCoconutK) {
        k = kMaxNoisyCoconutK;
        out.warnings.emplace_back("MODEL:noisy-coconut-k-capped:" + std::to_string(kMaxNoisyCoconutK));
    }

    const double cap = kMaxCvecRefRadiusRatio * cfg.ref_radius;
    const double eff_scale = std::min(cfg.noise_scale, kMaxCvecRefRadiusRatio);
    const double target_norm = eff_scale * cfg.ref_radius;
    out.cap_perturbation_norm = cap;

    const bool use_ext = cfg.prefer_cyber_ext && (api.ext_apply_latent_perturbation != nullptr);
    out.used_cyber_ext = use_ext;
    if (!use_ext) {
        out.warnings.emplace_back("MODEL:noisy-coconut-fallback-cvec");
    }

    std::vector<std::vector<float>> samples;
    samples.reserve(k);
    double entropy_sum = 0.0;
    uint64_t rng = cfg.seed;

    for (std::size_t s = 0; s < k; ++s) {
        std::vector<float> delta(static_cast<std::size_t>(n_embd), 0.0f);
        for (int32_t d = 0; d < n_embd; ++d) {
            delta[static_cast<std::size_t>(d)] = static_cast<float>(rand_signed_unit(rng));
        }
        const double raw_norm = vec_l2_norm(delta);
        if (raw_norm > 0.0 && target_norm > 0.0) {
            /* Guard against float32 rounding nudging the resulting norm slightly above cap. */
            const double safe_target = std::min(target_norm, cap * (1.0 - 1e-6));
            const float scale = static_cast<float>(safe_target / raw_norm);
            for (float& x : delta) x *= scale;
            const double post_norm = vec_l2_norm(delta);
            if (post_norm > cap && post_norm > 0.0) {
                const float tighten = static_cast<float>((cap * (1.0 - 1e-5)) / post_norm);
                for (float& x : delta) x *= tighten;
            }
        } else {
            std::fill(delta.begin(), delta.end(), 0.0f);
        }
        const double applied_norm = vec_l2_norm(delta);
        out.max_perturbation_norm = std::max(out.max_perturbation_norm, applied_norm);

        std::vector<float> hidden;
        std::string err;
        if (use_ext) {
            const int32_t rc = api.ext_apply_latent_perturbation(
                ctx, delta.data(), delta.size(), n_embd, cfg.il_start, cfg.il_end);
            if (rc != 0) {
                out.status = "ELlama:ext-apply-latent-perturbation:" + std::to_string(rc);
                return out;
            }
            ExtPerturbGuard guard(&api, ctx, n_embd, cfg.il_start, cfg.il_end);
            if (!extract_hidden_state(api, ctx, cfg.token_index, n_embd, &hidden, &err)) {
                out.status = err;
                return out;
            }
        } else {
            CvecGuard guard;
            const CvecApplyResult cvec_res = apply_steering_cvec(
                api, ctx, delta, n_embd, cfg.il_start, cfg.il_end,
                cfg.ref_radius, &guard, kMaxCvecRefRadiusRatio, true);
            if (!cvec_res.ok) {
                out.status = cvec_res.status;
                return out;
            }
            if (!extract_hidden_state(api, ctx, cfg.token_index, n_embd, &hidden, &err)) {
                out.status = err;
                return out;
            }
        }

        double sample_h = 0.0;
        if (api.ext_spectral_entropy_logits != nullptr) {
            double shannon = 0.0;
            double spectral = 0.0;
            const int32_t hrc = api.ext_spectral_entropy_logits(
                hidden.data(), n_embd, &shannon, &spectral);
            if (hrc == 0 && std::isfinite(shannon)) {
                sample_h = shannon;
                out.used_ext_entropy = true;
            } else {
                sample_h = energy_shannon_entropy(hidden);
            }
        } else {
            sample_h = energy_shannon_entropy(hidden);
        }
        entropy_sum += sample_h;
        samples.push_back(std::move(hidden));
    }

    out.samples_run = samples.size();
    out.mean_entropy = entropy_sum / static_cast<double>(out.samples_run);

    out.consensus_state.assign(static_cast<std::size_t>(n_embd), 0.0f);
    for (const auto& h : samples) {
        for (int32_t d = 0; d < n_embd; ++d) {
            out.consensus_state[static_cast<std::size_t>(d)] +=
                h[static_cast<std::size_t>(d)] / static_cast<float>(out.samples_run);
        }
    }

    if (samples.size() <= 1) {
        out.pairwise_agreement = 1.0;
    } else {
        double sim_sum = 0.0;
        std::size_t pairs = 0;
        for (std::size_t i = 0; i < samples.size(); ++i) {
            for (std::size_t j = i + 1; j < samples.size(); ++j) {
                sim_sum += vec_cosine(samples[i], samples[j]);
                ++pairs;
            }
        }
        out.pairwise_agreement = sim_sum / static_cast<double>(pairs);
    }

    out.consensus_score = out.pairwise_agreement;
    out.low_confidence =
        (out.pairwise_agreement < cfg.agreement_threshold) ||
        (out.mean_entropy > cfg.entropy_threshold);
    out.ok = true;
    out.status = out.low_confidence
        ? "NODATA:noisy-coconut-consensus-collapsed"
        : "MODEL:noisy-coconut-consensus-ok";
    return out;
}

/* ----------------------------------------- Recursive Latent Refinement --- */

RecursiveLatentResult run_recursive_latent_refinement(
    const DlLlamaApi&            api,
    llama_context*               ctx,
    int32_t                      n_embd,
    const std::vector<float>&    initial_state,
    const RecursiveLatentConfig& cfg) {
    RecursiveLatentResult out;
    if (!api.loaded()) {
        out.status = api.error().empty() ? "NODATA:libllama-unavailable:not-loaded" : api.error();
        return out;
    }
    if (ctx == nullptr || n_embd <= 0 ||
        initial_state.size() != static_cast<std::size_t>(n_embd)) {
        out.status = "NODATA:recursive-latent-invalid-args";
        return out;
    }
    if (cfg.il_start < 0 || cfg.il_end < cfg.il_start) {
        out.status = "NODATA:recursive-latent-invalid-layer-range";
        return out;
    }
    if (!(cfg.ref_rms > 0.0) || !std::isfinite(cfg.ref_rms)) {
        out.status = "NODATA:recursive-latent-uncalibrated-rms";
        return out;
    }
    if (!(cfg.tol >= 0.0) || !std::isfinite(cfg.tol)) {
        out.status = "NODATA:recursive-latent-invalid-tol";
        return out;
    }
    if (!(cfg.ref_radius > 0.0) || !std::isfinite(cfg.ref_radius)) {
        out.status = "NODATA:recursive-latent-uncalibrated-radius";
        return out;
    }
    if (!(cfg.step_gain > 0.0) || !std::isfinite(cfg.step_gain)) {
        out.status = "NODATA:recursive-latent-invalid-gain";
        return out;
    }

    const double init_rms = vec_rms_norm(initial_state);
    if (init_rms < 0.0 || !std::isfinite(init_rms)) {
        out.status = "NODATA:recursive-latent-nonfinite-state";
        return out;
    }
    const double lo = std::max(cfg.rms_norm_min, kSoftPrefixNormMin);
    const double hi = std::min(cfg.rms_norm_max, kSoftPrefixNormMax);
    const double init_ratio = init_rms / cfg.ref_rms;
    out.initial_rms_ratio = init_ratio;
    out.final_rms_ratio = init_ratio;

    if (init_ratio < lo || init_ratio > hi) {
        char buf[96];
        std::snprintf(buf, sizeof(buf),
                      "NODATA:recursive-latent-rms-out-of-range:%.4f-outside-[%.2f,%.2f]",
                      init_ratio, lo, hi);
        out.status = buf;
        return out;
    }

    std::size_t max_depth = cfg.max_depth;
    if (max_depth > kMaxRecursiveLatentDepth) {
        max_depth = kMaxRecursiveLatentDepth;
        out.warnings.emplace_back(
            "MODEL:recursive-latent-depth-capped:" + std::to_string(kMaxRecursiveLatentDepth));
    }

    if (max_depth == 0) {
        out.ok = true;
        out.flat_control = true;
        out.final_state = initial_state;
        out.status = "MODEL:recursive-latent-flat-control";
        return out;
    }

    const bool use_ext = cfg.prefer_cyber_ext && (api.ext_apply_latent_perturbation != nullptr);
    out.used_cyber_ext = use_ext;
    if (!use_ext) {
        out.warnings.emplace_back("MODEL:recursive-latent-fallback-cvec");
    }

    const double cap = kMaxCvecRefRadiusRatio * cfg.ref_radius;
    const double gain = std::min(cfg.step_gain, 1.0);
    std::vector<float> cur = initial_state;
    double prev_diff_norm = 0.0;

    for (std::size_t step = 0; step < max_depth; ++step) {
        std::vector<float> feedback(static_cast<std::size_t>(n_embd), 0.0f);
        for (int32_t d = 0; d < n_embd; ++d) {
            feedback[static_cast<std::size_t>(d)] =
                static_cast<float>(static_cast<double>(cur[static_cast<std::size_t>(d)]) * gain);
        }
        const double fb_norm = vec_l2_norm(feedback);
        if (fb_norm > cap && fb_norm > 0.0) {
            const float factor = static_cast<float>(cap / fb_norm);
            for (float& x : feedback) x *= factor;
        }

        std::vector<float> next_state;
        std::string err;
        if (use_ext) {
            const int32_t rc = api.ext_apply_latent_perturbation(
                ctx, feedback.data(), feedback.size(), n_embd, cfg.il_start, cfg.il_end);
            if (rc != 0) {
                out.status = "ELlama:ext-apply-latent-perturbation:" + std::to_string(rc);
                out.final_state = std::move(cur);
                return out;
            }
            ExtPerturbGuard guard(&api, ctx, n_embd, cfg.il_start, cfg.il_end);
            if (!extract_hidden_state(api, ctx, cfg.token_index, n_embd, &next_state, &err)) {
                out.status = err;
                out.final_state = std::move(cur);
                return out;
            }
        } else {
            CvecGuard guard;
            const CvecApplyResult cvec_res = apply_steering_cvec(
                api, ctx, feedback, n_embd, cfg.il_start, cfg.il_end,
                cfg.ref_radius, &guard, kMaxCvecRefRadiusRatio, false);
            if (!cvec_res.ok) {
                out.status = cvec_res.status;
                out.final_state = std::move(cur);
                return out;
            }
            if (!extract_hidden_state(api, ctx, cfg.token_index, n_embd, &next_state, &err)) {
                out.status = err;
                out.final_state = std::move(cur);
                return out;
            }
        }

        double diff_sq = 0.0;
        for (int32_t d = 0; d < n_embd; ++d) {
            const double diff = static_cast<double>(next_state[static_cast<std::size_t>(d)]) -
                                static_cast<double>(cur[static_cast<std::size_t>(d)]);
            diff_sq += diff * diff;
        }
        const double diff_norm = std::sqrt(diff_sq);
        const double cur_norm = std::max(vec_l2_norm(cur), 1e-12);
        const double delta_rel = diff_norm / cur_norm;

        /* Check convergence before Banach ratio to avoid false aborts from jitter near fixed point. */
        const bool step_converged = delta_rel < cfg.tol;
        if (!step_converged && step >= 1 && prev_diff_norm > 0.0) {
            const double rho = diff_norm / prev_diff_norm;
            out.last_rho = rho;
            out.step_rhos.push_back(rho);
            if (!std::isfinite(rho) || rho >= 1.0) {
                out.ok = true;
                out.aborted_non_contractive = true;
                out.last_delta_rel = delta_rel;
                out.final_state = std::move(cur);
                out.status = "NODATA:recursive-latent-non-contractive";
                return out;
            }
        }

        double next_rms = vec_rms_norm(next_state);
        if (next_rms < 0.0 || !std::isfinite(next_rms)) {
            out.status = "NODATA:recursive-latent-nonfinite-state";
            out.final_state = std::move(cur);
            return out;
        }
        double rms_ratio = next_rms / cfg.ref_rms;
        if (rms_ratio < lo || rms_ratio > hi) {
            if (next_rms > 0.0) {
                const float scale = static_cast<float>(cfg.ref_rms / next_rms);
                for (float& x : next_state) x *= scale;
                next_rms = vec_rms_norm(next_state);
                rms_ratio = next_rms / cfg.ref_rms;
                out.warnings.emplace_back("MODEL:recursive-latent-rmsnorm-calibrated");
            }
        }

        out.steps_executed = step + 1;
        out.last_delta_rel = delta_rel;
        out.final_rms_ratio = rms_ratio;
        out.step_deltas.push_back(delta_rel);
        out.step_rms_ratios.push_back(rms_ratio);

        cur = std::move(next_state);
        prev_diff_norm = diff_norm;

        if (step_converged) {
            out.ok = true;
            out.converged = true;
            out.final_state = std::move(cur);
            out.status = "MODEL:recursive-latent-converged";
            return out;
        }
    }

    out.ok = true;
    out.final_state = std::move(cur);
    out.status = "MODEL:recursive-latent-max-depth";
    return out;
}

/* ------------------------------------------------------ BridgeExecutor --- */

const char* bridge_tier_name(BridgeTier tier) noexcept {
    switch (tier) {
        case BridgeTier::TierAWhitebox: return "TIER_A_WHITEBOX";
        case BridgeTier::TierBGraybox:  return "TIER_B_GRAYBOX";
        case BridgeTier::TierCBlackbox: return "TIER_C_BLACKBOX";
    }
    return "TIER_C_BLACKBOX";
}

int32_t KvSlotRegistry::assign(const std::string& slot_key, const std::string& prefix_sha256) {
    auto it = entries_.find(slot_key);
    if (it != entries_.end()) {
        it->second.prefix_sha256 = prefix_sha256;
        it->second.last_used_seq = ++seq_;
        return it->second.slot_id;
    }
    if (entries_.size() >= max_slots_ && !entries_.empty()) {
        auto lru = entries_.begin();
        for (auto cur = entries_.begin(); cur != entries_.end(); ++cur) {
            if (cur->second.last_used_seq < lru->second.last_used_seq) lru = cur;
        }
        const int32_t recycled_slot = lru->second.slot_id;
        entries_.erase(lru);
        entries_[slot_key] = KvSlotEntry{slot_key, recycled_slot, prefix_sha256, ++seq_};
        return recycled_slot;
    }
    const int32_t new_slot = static_cast<int32_t>(entries_.size());
    entries_[slot_key] = KvSlotEntry{slot_key, new_slot, prefix_sha256, ++seq_};
    return new_slot;
}

const KvSlotEntry* KvSlotRegistry::find(const std::string& slot_key) const noexcept {
    const auto it = entries_.find(slot_key);
    return it == entries_.end() ? nullptr : &it->second;
}

/* ------------------------------------- In-process inference probe --- */

namespace {

constexpr std::string_view kInprocProbeSchema = "cyber.inproc_probe.v1";

/* cyber_llama_ext.h surface (v1..v8 incl. cyber_llama_ext_abi_version). */
const char* const kExtSymbolNames[] = {
    "cyber_llama_ext_abi_version",
    "cyber_llama_probe_vulkan_vram",
    "cyber_llama_eval_soft_prefix_gpu",
    "cyber_llama_apply_latent_perturbation",
    "cyber_llama_spectral_entropy_logits",
    "cyber_llama_kv_compress_snapshot",
    "cyber_llama_kv_restore_snapshot",
    "cyber_llama_kv_health_telemetry",
    "cyber_llama_sample_basin_escape",
    "cyber_llama_configure_fast_vulkan_params",
    "cyber_llama_probe_cpu_ccx_topology",
    "cyber_llama_apply_ccx_thread_pinning",
    "cyber_llama_configure_hpc_context",
    "cyber_llama_configure_parallel_hpc",
    "cyber_llama_fork_shared_prefix",
    "cyber_llama_batched_parallel_decode",
    "cyber_llama_kv_compress_ckv2",
    "cyber_llama_kv_restore_ckv2",
    "cyber_llama_speculative_verify_step",
    "cyber_llama_parallel_tree_search",
    "cyber_llama_latent_think_loop",
    "cyber_llama_wilson_plaquette_score",
    "cyber_llama_sample_basin_escape_v2",
    "cyber_llama_sample_contrastive_mobilize",
    "cyber_llama_adaptive_speculative_step",
    "cyber_llama_apply_orthogonal_cvec",
    "cyber_llama_set_loop_config",
    "cyber_llama_get_loop_telemetry",
    "cyber_llama_decide_adaptive_depth",
    "cyber_llama_sample_loop_contrast",
    "cyber_llama_compute_vram_parallel_cap",
    "cyber_llama_check_sleep_window",
    "cyber_llama_mps_kv_compress_block",
    "cyber_llama_mps_kv_restore_block",
    "cyber_llama_kv_compress_mps_snapshot",
    "cyber_llama_kv_restore_mps_snapshot",
};
constexpr std::size_t kExtSymbolNameCount =
    sizeof(kExtSymbolNames) / sizeof(kExtSymbolNames[0]);
static_assert(kExtSymbolNameCount == 36,
              "ext symbol table must mirror the full cyber_llama_ext.h surface");

/* v7 gate symbols: abi >= 7 AND all six non-null (has_cyber_ext_v7()). */
const char* const kV7SymbolNames[] = {
    "cyber_llama_set_loop_config",
    "cyber_llama_get_loop_telemetry",
    "cyber_llama_decide_adaptive_depth",
    "cyber_llama_sample_loop_contrast",
    "cyber_llama_compute_vram_parallel_cap",
    "cyber_llama_check_sleep_window",
};

int32_t count_required_bound(const DlLlamaApi& api) {
    int32_t n = 0;
    n += api.backend_init != nullptr;
    n += api.backend_free != nullptr;
    n += api.model_default_params != nullptr;
    n += api.context_default_params != nullptr;
    n += api.model_load_from_file != nullptr;
    n += api.model_free != nullptr;
    n += api.init_from_model != nullptr;
    n += api.free != nullptr;
    n += api.supports_gpu_offload != nullptr;
    n += api.model_get_vocab != nullptr;
    n += api.model_n_embd != nullptr;
    n += api.model_n_layer != nullptr;
    n += api.model_rope_type != nullptr;
    n += api.vocab_bos != nullptr;
    n += api.batch_init != nullptr;
    n += api.batch_free != nullptr;
    n += api.decode != nullptr;
    n += api.set_adapter_cvec != nullptr;
    n += api.state_seq_get_size != nullptr;
    n += api.state_seq_get_data != nullptr;
    n += api.state_seq_set_data != nullptr;
    n += api.set_embeddings != nullptr;
    n += api.get_embeddings_ith != nullptr;
    return n;
}

int32_t count_ext_symbols(const DlLlamaApi& api) {
    int32_t n = 0;
    n += api.ext_abi_version != nullptr;
    n += api.ext_probe_vulkan_vram != nullptr;
    n += api.ext_eval_soft_prefix_gpu != nullptr;
    n += api.ext_apply_latent_perturbation != nullptr;
    n += api.ext_spectral_entropy_logits != nullptr;
    n += api.ext_kv_compress_snapshot != nullptr;
    n += api.ext_kv_restore_snapshot != nullptr;
    n += api.ext_kv_health_telemetry != nullptr;
    n += api.ext_sample_basin_escape != nullptr;
    n += api.ext_configure_fast_vulkan_params != nullptr;
    n += api.ext_probe_cpu_ccx_topology != nullptr;
    n += api.ext_apply_ccx_thread_pinning != nullptr;
    n += api.ext_configure_hpc_context != nullptr;
    n += api.ext_configure_parallel_hpc != nullptr;
    n += api.ext_fork_shared_prefix != nullptr;
    n += api.ext_batched_parallel_decode != nullptr;
    n += api.ext_kv_compress_ckv2 != nullptr;
    n += api.ext_kv_restore_ckv2 != nullptr;
    n += api.ext_speculative_verify_step != nullptr;
    n += api.ext_parallel_tree_search != nullptr;
    n += api.ext_latent_think_loop != nullptr;
    n += api.ext_wilson_plaquette_score != nullptr;
    n += api.ext_sample_basin_escape_v2 != nullptr;
    n += api.ext_sample_contrastive_mobilize != nullptr;
    n += api.ext_adaptive_speculative_step != nullptr;
    n += api.ext_apply_orthogonal_cvec != nullptr;
    n += api.ext_set_loop_config != nullptr;
    n += api.ext_get_loop_telemetry != nullptr;
    n += api.ext_decide_adaptive_depth != nullptr;
    n += api.ext_sample_loop_contrast != nullptr;
    n += api.ext_compute_vram_parallel_cap != nullptr;
    n += api.ext_check_sleep_window != nullptr;
    n += api.ext_mps_kv_compress_block != nullptr;
    n += api.ext_mps_kv_restore_block != nullptr;
    n += api.ext_kv_compress_mps_snapshot != nullptr;
    n += api.ext_kv_restore_mps_snapshot != nullptr;
    return n;
}

} // namespace

std::string InProcessInferenceProbe::evidence_payload() const {
    std::ostringstream out;
    out << "schema=" << kInprocProbeSchema
        << "\nlinked=" << (linked ? 1 : 0)
        << "\nlinked_symbol_count=" << linked_symbol_count
        << "\nprobed_symbol_count=" << probed_symbol_count
        << "\nbridge_available=" << (bridge_available ? 1 : 0)
        << "\nbridge_abi_v7=" << (bridge_abi_v7 ? 1 : 0)
        << "\nbridge_abi_version=" << bridge_abi_version
        << "\nbridge_required_symbol_count=" << bridge_required_symbol_count
        << "\nbridge_ext_symbol_count=" << bridge_ext_symbol_count
        << "\nbridge_path=" << bridge_path
        << "\nbridge_error=" << bridge_error
        << "\nstatus=" << status;
    return out.str();
}

std::string InProcessInferenceProbe::to_json() const {
    std::ostringstream out;
    out << "{\"probe\":\"in-process-inference\",\"schema\":\""
        << kInprocProbeSchema
        << "\",\"linked\":" << (linked ? "true" : "false")
        << ",\"linked_symbol_count\":" << linked_symbol_count
        << ",\"probed_symbol_count\":" << probed_symbol_count
        << ",\"bridge_available\":" << (bridge_available ? "true" : "false")
        << ",\"bridge_abi_v7\":" << (bridge_abi_v7 ? "true" : "false")
        << ",\"bridge_abi_version\":" << bridge_abi_version
        << ",\"bridge_required_symbol_count\":" << bridge_required_symbol_count
        << ",\"bridge_ext_symbol_count\":" << bridge_ext_symbol_count
        << ",\"bridge_path\":\"" << json_escape_bridge(bridge_path)
        << "\",\"bridge_error\":\"" << json_escape_bridge(bridge_error)
        << "\",\"status\":\"" << json_escape_bridge(status)
        << "\",\"evidence_sha256\":\"" << evidence_sha256 << "\"}";
    return out.str();
}

InProcessInferenceProbe in_process_inference_probe(const DlLlamaApi* bridge,
                                                   const std::string& explicit_lib_path) {
    InProcessInferenceProbe out;
    out.probed_symbol_count = static_cast<int32_t>(kRequiredLlamaSymbolNameCount);

    /* Link-time (or explicit RTLD_GLOBAL) symbols only: the bridge's own
     * dlopen is RTLD_LOCAL and cannot appear in RTLD_DEFAULT. */
    for (const char* name : kRequiredLlamaSymbolNames) {
        if (global_symbol_present(name)) ++out.linked_symbol_count;
    }
    out.linked = out.linked_symbol_count == out.probed_symbol_count;
    out.status = out.linked ? std::string(kInprocInferenceLinked)
                            : std::string(kInprocInferenceNotLinked);

    if (bridge != nullptr) {
        out.bridge_available = bridge->loaded();
        out.bridge_path      = bridge->loaded_path();
        if (out.bridge_available) {
            out.bridge_required_symbol_count = count_required_bound(*bridge);
            out.bridge_ext_symbol_count      = count_ext_symbols(*bridge);
            if (bridge->ext_abi_version != nullptr) {
                out.bridge_abi_version = bridge->ext_abi_version();
            }
            out.bridge_abi_v7 = bridge->has_cyber_ext_v7();
        } else {
            out.bridge_error = bridge->error();
        }
    } else {
        const std::vector<std::string> candidates = libllama_candidates(explicit_lib_path);
        std::string opened_path;
        std::string dl_error = "no-candidate";
        void* handle = open_libllama_candidate(candidates, &opened_path, &dl_error);
        if (handle != nullptr) {
            out.bridge_available = true;
            out.bridge_path      = opened_path;
            for (const char* name : kRequiredLlamaSymbolNames) {
                if (::dlsym(handle, name) != nullptr) ++out.bridge_required_symbol_count;
            }
            for (const char* name : kExtSymbolNames) {
                if (::dlsym(handle, name) != nullptr) ++out.bridge_ext_symbol_count;
            }
            auto* abi_fn = reinterpret_cast<int32_t (*)()>(
                ::dlsym(handle, "cyber_llama_ext_abi_version"));
            if (abi_fn != nullptr) out.bridge_abi_version = abi_fn();
            if (out.bridge_abi_version >= 7) {
                bool v7_all = true;
                for (const char* name : kV7SymbolNames) {
                    if (::dlsym(handle, name) == nullptr) {
                        v7_all = false;
                        break;
                    }
                }
                out.bridge_abi_v7 = v7_all;
            }
            ::dlclose(handle);
        } else {
            out.bridge_error = "NODATA:libllama-unavailable:dlopen:" + dl_error;
        }
    }

    out.evidence_sha256 = cyber::core::sha256_hex(out.evidence_payload());
    return out;
}

BridgeExecutor::BridgeExecutor(const DlLlamaApi* api, std::size_t max_slots)
    : api_(api), slots_(max_slots) {}

BridgeCapabilities BridgeExecutor::resolve(const BridgeRequest& req) const {
    BridgeCapabilities caps;
    caps.requested_tier = req.preferred_tier;
    /* Plan 05 honesty: a loaded bridge is not in-process linkage. Filled on
     * every return path so describe_json always carries the typed evidence. */
    caps.inproc_probe = in_process_inference_probe(api_);

    const bool has_tier_a = api_ != nullptr && api_->loaded();
    const bool has_tier_b = !req.base_url.empty() &&
                            (req.server_supports_embeddings || req.server_supports_gbnf ||
                             req.server_supports_logit_bias || req.server_supports_slots);

    if (req.preferred_tier == BridgeTier::TierAWhitebox) {
        if (has_tier_a) {
            caps.tier                    = BridgeTier::TierAWhitebox;
            caps.latent_injection        = "MODEL:tier-a-soft-prefix-and-cvec";
            caps.supports_gbnf           = true;
            caps.supports_logit_bias     = true;
            caps.supports_kv_slots       = true;
            caps.supports_cvec           = true;
            caps.supports_hidden_extract = true;
            caps.supports_invariant_cert = true;
            caps.gpu_offload_active      = req.gpu_offload_active && api_->supports_gpu_offload();
            if (!caps.gpu_offload_active) {
                caps.warnings.emplace_back("NODATA:cpu-embd-nondeterminism-risk");
            }
            return caps;
        }
        caps.downgraded = true;
        caps.downgrade_reason =
            (api_ != nullptr && !api_->error().empty())
                ? api_->error()
                : std::string("NODATA:libllama-unavailable:unconfigured");
        if (has_tier_b) {
            caps.tier = BridgeTier::TierBGraybox;
        } else {
            caps.tier = BridgeTier::TierCBlackbox;
        }
    } else if (req.preferred_tier == BridgeTier::TierBGraybox) {
        if (has_tier_b) {
            caps.tier = BridgeTier::TierBGraybox;
        } else {
            caps.downgraded       = true;
            caps.downgrade_reason = "NODATA:tier-b-endpoint-missing-graybox-features";
            caps.tier             = BridgeTier::TierCBlackbox;
        }
    } else {
        caps.tier = BridgeTier::TierCBlackbox;
    }

    if (caps.tier == BridgeTier::TierBGraybox) {
        caps.latent_injection = "NODATA:tier-b-http-only";
        if (req.server_supports_embeddings) {
            caps.embedding_endpoint = join_embeddings_url(req.base_url);
        }
        caps.supports_gbnf           = req.server_supports_gbnf;
        caps.supports_logit_bias     = req.server_supports_logit_bias;
        caps.supports_kv_slots       = req.server_supports_slots;
        caps.supports_invariant_cert = true;
        caps.invariant_certificate_id = req.invariant_certificate_id;
        return caps;
    }

    /* Tier C: cloud black-box invariant certificate only. */
    caps.tier                     = BridgeTier::TierCBlackbox;
    caps.latent_injection         = "NODATA:blackbox-provider";
    caps.supports_invariant_cert  = true;
    caps.invariant_certificate_id = req.invariant_certificate_id;
    return caps;
}

std::string BridgeExecutor::describe_json(const BridgeCapabilities& caps) const {
    std::ostringstream out;
    out << "{\"tier\":\"" << bridge_tier_name(caps.tier)
        << "\",\"requested_tier\":\"" << bridge_tier_name(caps.requested_tier)
        << "\",\"downgraded\":" << (caps.downgraded ? "true" : "false")
        << ",\"downgrade_reason\":\"" << json_escape_bridge(caps.downgrade_reason)
        << "\",\"latent_injection\":\"" << json_escape_bridge(caps.latent_injection)
        << "\",\"embedding_endpoint\":\"" << json_escape_bridge(caps.embedding_endpoint)
        << "\",\"supports_gbnf\":" << (caps.supports_gbnf ? "true" : "false")
        << ",\"supports_logit_bias\":" << (caps.supports_logit_bias ? "true" : "false")
        << ",\"supports_kv_slots\":" << (caps.supports_kv_slots ? "true" : "false")
        << ",\"supports_cvec\":" << (caps.supports_cvec ? "true" : "false")
        << ",\"supports_hidden_extract\":" << (caps.supports_hidden_extract ? "true" : "false")
        << ",\"supports_invariant_cert\":" << (caps.supports_invariant_cert ? "true" : "false")
        << ",\"gpu_offload_active\":" << (caps.gpu_offload_active ? "true" : "false")
        << ",\"invariant_certificate_id\":\"" << json_escape_bridge(caps.invariant_certificate_id)
        << "\",\"warnings\":[";
    for (std::size_t i = 0; i < caps.warnings.size(); ++i) {
        if (i != 0) out << ',';
        out << '"' << json_escape_bridge(caps.warnings[i]) << '"';
    }
    out << "],\"inproc_probe\":" << caps.inproc_probe.to_json() << "}";
    return out.str();
}

/* --------------------------------------------- Tier-A model execution --- */

std::string TierAProbeResult::evidence_payload() const {
    std::string body;
    body += "schema=cyber.tier_a_probe.v1\n";
    body += "link_mode=" + link_mode + "\n";
    body += "loaded_path=" + loaded_path + "\n";
    body += "model_path=" + model_path + "\n";
    body += "n_embd=" + std::to_string(n_embd) + "\n";
    body += "n_layer=" + std::to_string(n_layer) + "\n";
    body += "n_ctx=" + std::to_string(n_ctx) + "\n";
    body += "bos=" + std::to_string(bos) + "\n";
    body += "decode_rc=" + std::to_string(decode_rc) + "\n";
    body += "model_loaded=" + std::string(model_loaded ? "1" : "0") + "\n";
    body += "context_initialized=" + std::string(context_initialized ? "1" : "0") + "\n";
    body += "ok=" + std::string(ok ? "1" : "0") + "\n";
    return body;
}

std::string TierAProbeResult::receipt_sha256() const {
    return cyber::core::sha256_hex(
        std::string("canary:bridge.tier_a_libllama\n") + evidence_payload());
}

std::string TierAProbeResult::to_json() const {
    std::ostringstream out;
    out << "{\"ok\":" << (ok ? "true" : "false")
        << ",\"loaded\":" << (loaded ? "true" : "false")
        << ",\"linked_in_process\":" << (linked_in_process ? "true" : "false")
        << ",\"model_loaded\":" << (model_loaded ? "true" : "false")
        << ",\"context_initialized\":" << (context_initialized ? "true" : "false")
        << ",\"link_mode\":\"" << json_escape_bridge(link_mode)
        << "\",\"loaded_path\":\"" << json_escape_bridge(loaded_path)
        << "\",\"model_path\":\"" << json_escape_bridge(model_path)
        << "\",\"n_embd\":" << n_embd
        << ",\"n_layer\":" << n_layer
        << ",\"n_ctx\":" << n_ctx
        << ",\"bos\":" << bos
        << ",\"decode_rc\":" << decode_rc
        << ",\"error\":\"" << json_escape_bridge(error)
        << "\",\"evidence_sha256\":\"" << cyber::core::sha256_hex(evidence_payload())
        << "\",\"receipt_sha256\":\"" << (ok ? receipt_sha256() : std::string())
        << "\"}";
    return out.str();
}

TierAProbeResult run_tier_a_model_probe(DlLlamaApi& api,
                                        const std::string& gguf_path,
                                        uint32_t n_ctx) {
    TierAProbeResult out;
    out.model_path        = gguf_path;
    out.n_ctx             = n_ctx == 0 ? 128 : static_cast<int32_t>(n_ctx);
    out.loaded            = api.loaded();
    out.linked_in_process = api.linked_in_process();
    out.link_mode         = llama_link_mode_name(api.link_mode());
    out.loaded_path       = api.loaded_path();
    out.decode_rc         = -1;

    if (!api.loaded()) {
        out.error = api.error().empty() ? "NODATA:tier-a-bridge-unloaded" : api.error();
        return out;
    }
    if (!api.all_required_bound()) {
        out.error = "NODATA:tier-a-required-symbol-missing";
        return out;
    }
    if (gguf_path.empty()) {
        out.error = "NODATA:tier-a-model-path-empty";
        return out;
    }

    api.backend_init();
    LlamaModelParams mparams = api.model_default_params();
    mparams.n_gpu_layers = 0;
    llama_model* model = api.model_load_from_file(gguf_path.c_str(), mparams);
    if (model == nullptr) {
        api.backend_free();
        out.error = "NODATA:tier-a-model-load-failed";
        return out;
    }
    out.model_loaded = true;
    out.n_embd  = api.model_n_embd(model);
    out.n_layer = api.model_n_layer(model);
    if (out.n_embd <= 0 || out.n_layer <= 0) {
        api.model_free(model);
        api.backend_free();
        out.error = "NODATA:tier-a-model-dims-invalid";
        return out;
    }

    LlamaContextParams cparams = api.context_default_params();
    cparams.n_ctx           = static_cast<uint32_t>(out.n_ctx);
    cparams.n_batch         = 8;
    cparams.n_ubatch        = 8;
    cparams.n_seq_max       = 1;
    cparams.n_threads       = 4;
    cparams.n_threads_batch = 4;
    cparams.embeddings      = false;
    cparams.offload_kqv     = false;
    llama_context* ctx = api.init_from_model(model, cparams);
    if (ctx == nullptr) {
        api.model_free(model);
        api.backend_free();
        out.error = "NODATA:tier-a-context-init-failed";
        return out;
    }
    out.context_initialized = true;

    const llama_vocab* vocab = api.model_get_vocab(model);
    const LlamaToken bos = vocab != nullptr ? api.vocab_bos(vocab) : kLlamaTokenNull;
    out.bos = static_cast<int32_t>(bos);
    if (bos == kLlamaTokenNull) {
        api.free(ctx);
        api.model_free(model);
        api.backend_free();
        out.error = "NODATA:tier-a-bos-unavailable";
        return out;
    }

    LlamaBatch batch = api.batch_init(1, 0, 1);
    if (batch.token == nullptr || batch.pos == nullptr || batch.n_seq_id == nullptr ||
        batch.seq_id == nullptr || batch.logits == nullptr) {
        api.batch_free(batch);
        api.free(ctx);
        api.model_free(model);
        api.backend_free();
        out.error = "NODATA:tier-a-batch-init-failed";
        return out;
    }
    batch.n_tokens     = 1;
    batch.token[0]     = bos;
    batch.pos[0]       = 0;
    batch.n_seq_id[0]  = 1;
    batch.seq_id[0][0] = 0;
    batch.logits[0]    = 1;
    const int32_t decode_rc = api.decode(ctx, batch);
    out.decode_rc = decode_rc;
    api.batch_free(batch);
    api.free(ctx);
    api.model_free(model);
    api.backend_free();

    if (decode_rc != 0) {
        out.error = "NODATA:tier-a-decode-failed:rc=" + std::to_string(decode_rc);
        return out;
    }
    out.ok = true;
    return out;
}

TierAProbeResult run_tier_a_probe(const std::string& gguf_path, uint32_t n_ctx) {
    DlLlamaApi api;
    if (!api.load()) {
        TierAProbeResult out;
        out.model_path        = gguf_path;
        out.n_ctx             = n_ctx == 0 ? 128 : static_cast<int32_t>(n_ctx);
        out.loaded            = false;
        out.linked_in_process = api.linked_in_process();
        out.link_mode         = llama_link_mode_name(api.link_mode());
        out.loaded_path       = api.loaded_path();
        out.error             = api.error().empty() ? "NODATA:tier-a-libllama-unavailable"
                                                    : api.error();
        return out;
    }
    return run_tier_a_model_probe(api, gguf_path, n_ctx);
}

} // namespace cyber::control
