#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::storage {
class FrontierWalStore;
} // namespace cyber::storage

/* ===================== Tier-A/B/C llama.cpp Bridge ======================
 *
 * Build support links the shipped `cyber` CLI against a sibling libllama.so
 * when one is present at build time (Makefile/CMake auto-detect, overridable
 * with CYBER_LLAMA_LINK/CYBER_LLAMA_LIB_DIR); when the sibling library is
 * absent the build is unchanged and DlLlamaApi dynamically loads libllama.so
 * at runtime via dlopen/dlsym, matching the exact C ABI of libllama.so.0.0.8882
 * (llama.h). When libllama IS linked into a process, load() adopts those
 * process-global symbols instead of dlopening a second copy, and link_mode()
 * reports InProcessLinked. That linked branch is a real in-process path, not
 * a relabelled dlopen: the in-process probe resolves symbols from the process
 * global scope only, which a RTLD_LOCAL dlopen can never satisfy.
 *
 * Safety invariants:
 *   - Soft-prefix decode enforces k <= 64, calibrated norm ratio in [0.85, 1.15],
 *     segmented submission (BOS at pos=0 -> FP32 embd with M-RoPE-safe pos
 *     buffer sized k * n_pos_per_embd -> discrete prompt tokens), and flags
 *     NODATA:cpu-embd-nondeterminism-risk when GPU offload is inactive.
 *   - Control vector (cvec) steering enforces L2 norm <= 0.15 * ref_radius and
 *     installs an RAII CvecGuard that clears cvec (data = nullptr) on exit.
 *   - KV checkpoints are strictly append-only via llama_state_seq_get_size /
 *     get_data / set_data with SHA-256 verification. llama_memory_seq_rm is
 *     NEVER loaded or called.
 *   - Tier resolution (BridgeExecutor) never silently downgrades tiers: every
 *     downgrade records an explicit typed NODATA reason.
 * ===================================================================== */

namespace cyber::control {

/* Opaque llama.cpp C handles (ABI-identical without including llama.h). */
struct llama_vocab;
struct llama_model;
struct llama_context;

using LlamaPos   = int32_t;
using LlamaToken = int32_t;
using LlamaSeqId = int32_t;

inline constexpr LlamaToken kLlamaTokenNull = -1;

/* Exact ABI mirror of cyber_llama_ext.h v8 structs (frozen for ABI v8).
 * The harness never includes llama headers, so the layout is locked here with
 * static_asserts against the documented C layout (64 and 80 bytes). */
struct MpsKvParams {
    uint32_t max_rank              = 0;
    uint32_t power_iters           = 0;
    double   max_rel_error         = 0.0;
    uint64_t seed                  = 0;
    uint32_t dim                   = 0;
    uint32_t lossless_fallback     = 0;
    uint32_t fallback_to_ckv2      = 0;
    uint32_t min_tokens            = 0;
    uint32_t min_dim               = 0;
    uint32_t reserved0             = 0;
    double   min_compression_ratio = 0.0;
    uint64_t reserved1             = 0;
};

struct MpsKvStats {
    int32_t  status              = 0;
    uint32_t codec               = 0;
    uint32_t fallback_used       = 0;
    int32_t  fallback_status     = 0;
    uint32_t tokens              = 0;
    uint32_t dim                 = 0;
    uint32_t rank_used           = 0;
    uint32_t codec_flags         = 0;
    uint32_t lossless            = 0;
    uint32_t reserved0           = 0;
    double   rel_frobenius_error = 0.0;
    double   max_rel_error       = 0.0;
    double   compression_ratio   = 1.0;
    uint64_t raw_bytes           = 0;
    uint64_t wire_bytes          = 0;
};

/* Exact enum llama_rope_type values from llama.h
 * and ggml/include/ggml.h (libllama.so.0.0.8882). */
inline constexpr int32_t kLlamaRopeTypeNone   = -1;
inline constexpr int32_t kLlamaRopeTypeNorm   = 0;
inline constexpr int32_t kLlamaRopeTypeNeox   = 2;
inline constexpr int32_t kLlamaRopeTypeMrope  = 8;
inline constexpr int32_t kLlamaRopeTypeVision = 24;
inline constexpr int32_t kLlamaRopeTypeImrope = 40;

bool is_mrope_type(int32_t rope_type) noexcept;
std::size_t mrope_pos_stride(std::size_t k_soft_tokens, int32_t n_pos_per_embd) noexcept;

/* Exact ABI mirror of struct llama_batch (llama.h:235). */
struct LlamaBatch {
    int32_t       n_tokens = 0;
    LlamaToken*   token    = nullptr;
    float*        embd     = nullptr;
    LlamaPos*     pos      = nullptr;
    int32_t*      n_seq_id = nullptr;
    LlamaSeqId**  seq_id   = nullptr;
    int8_t*       logits   = nullptr;
};

/* Exact ABI mirror of struct llama_model_params (llama.h:286). */
struct LlamaModelParams {
    void*       devices                     = nullptr;
    const void* tensor_buft_overrides       = nullptr;
    int32_t     n_gpu_layers                = 0;
    int32_t     split_mode                  = 0;
    int32_t     main_gpu                    = 0;
    const float* tensor_split               = nullptr;
    bool (*progress_callback)(float, void*) = nullptr;
    void*       progress_callback_user_data = nullptr;
    const void* kv_overrides                = nullptr;
    bool        vocab_only                  = false;
    bool        use_mmap                    = true;
    bool        use_direct_io               = false;
    bool        use_mlock                   = false;
    bool        check_tensors               = false;
    bool        use_extra_bufts             = true;
    bool        no_host                     = false;
    bool        no_alloc                    = false;
};

/* Exact ABI mirror of struct llama_context_params (llama.h:331). */
struct LlamaContextParams {
    uint32_t    n_ctx               = 0;
    uint32_t    n_batch             = 0;
    uint32_t    n_ubatch            = 0;
    uint32_t    n_seq_max           = 0;
    int32_t     n_threads           = 0;
    int32_t     n_threads_batch     = 0;
    int32_t     rope_scaling_type   = 0;
    int32_t     pooling_type        = 0;
    int32_t     attention_type      = 0;
    int32_t     flash_attn_type     = 0;
    float       rope_freq_base      = 0.0f;
    float       rope_freq_scale     = 0.0f;
    float       yarn_ext_factor     = 0.0f;
    float       yarn_attn_factor    = 0.0f;
    float       yarn_beta_fast      = 0.0f;
    float       yarn_beta_slow      = 0.0f;
    uint32_t    yarn_orig_ctx       = 0;
    float       defrag_thold        = 0.0f;
    bool (*cb_eval)(void*, bool, void*) = nullptr;
    void*       cb_eval_user_data   = nullptr;
    int32_t     type_k              = 0;
    int32_t     type_v              = 0;
    bool (*abort_callback)(void*)   = nullptr;
    void*       abort_callback_data = nullptr;
    bool        embeddings          = false;
    bool        offload_kqv         = false;
    bool        no_perf             = false;
    bool        op_offload          = false;
    bool        swa_full            = false;
    bool        kv_unified          = false;
    void*       samplers            = nullptr;
    std::size_t n_samplers          = 0;
};

/* Where a DlLlamaApi function table came from. A bridge that merely loads is
 * NOT evidence of in-process linkage; this names the real symbol source.
 *   InProcessLinked  the process global scope (RTLD_DEFAULT): libllama is
 *                    linked into the harness executable/shared object.
 *   DynamicLibrary   a dlopen'd libllama handle owned by this object.
 *   Mock             a synthetic table installed for offline tests. */
enum class LlamaLinkMode : uint8_t {
    Unloaded = 0,
    InProcessLinked,
    DynamicLibrary,
    Mock,
};

const char* llama_link_mode_name(LlamaLinkMode mode) noexcept;

/* Dynamic loader for libllama.so (ABI: libllama.so.0.0.8882).
 * Note: llama_memory_seq_rm is deliberately NOT present on this surface. */
struct DlLlamaApi {
    /* Function pointers matching exact C signatures in llama.h. */
    void               (*backend_init)() = nullptr;
    void               (*backend_free)() = nullptr;
    LlamaModelParams   (*model_default_params)() = nullptr;
    LlamaContextParams (*context_default_params)() = nullptr;
    llama_model*       (*model_load_from_file)(const char* path_model, LlamaModelParams params) = nullptr;
    void               (*model_free)(llama_model* model) = nullptr;
    llama_context*     (*init_from_model)(llama_model* model, LlamaContextParams params) = nullptr;
    void               (*free)(llama_context* ctx) = nullptr;
    bool               (*supports_gpu_offload)() = nullptr;
    const llama_vocab* (*model_get_vocab)(const llama_model* model) = nullptr;
    int32_t            (*model_n_embd)(const llama_model* model) = nullptr;
    int32_t            (*model_n_layer)(const llama_model* model) = nullptr;
    int32_t            (*model_rope_type)(const llama_model* model) = nullptr;
    LlamaToken         (*vocab_bos)(const llama_vocab* vocab) = nullptr;
    LlamaBatch         (*batch_init)(int32_t n_tokens, int32_t embd, int32_t n_seq_max) = nullptr;
    void               (*batch_free)(LlamaBatch batch) = nullptr;
    int32_t            (*decode)(llama_context* ctx, LlamaBatch batch) = nullptr;
    int32_t            (*set_adapter_cvec)(llama_context* ctx, const float* data,
                                           std::size_t len, int32_t n_embd,
                                           int32_t il_start, int32_t il_end) = nullptr;
    std::size_t        (*state_seq_get_size)(llama_context* ctx, LlamaSeqId seq_id) = nullptr;
    std::size_t        (*state_seq_get_data)(llama_context* ctx, uint8_t* dst,
                                             std::size_t size, LlamaSeqId seq_id) = nullptr;
    std::size_t        (*state_seq_set_data)(llama_context* ctx, const uint8_t* src,
                                             std::size_t size, LlamaSeqId dest_seq_id) = nullptr;
    void               (*set_embeddings)(llama_context* ctx, bool embeddings) = nullptr;
    float*             (*get_embeddings_ith)(llama_context* ctx, int32_t i) = nullptr;

    /* Optional cyber_llama_ext.h symbols (gracefully nullptr on stock libllama.so).
     * NOT required by all_required_bound(). */
    int32_t            (*ext_abi_version)() = nullptr;
    int32_t            (*ext_probe_vulkan_vram)(uint64_t* total_bytes, uint64_t* free_bytes) = nullptr;
    int32_t            (*ext_eval_soft_prefix_gpu)(llama_context* ctx, LlamaToken bos_token,
                                                   const float* soft_embd, int32_t k_soft_tokens,
                                                   int32_t n_embd, int32_t n_pos_per_embd,
                                                   LlamaSeqId seq_id) = nullptr;
    int32_t            (*ext_apply_latent_perturbation)(llama_context* ctx, const float* delta,
                                                        std::size_t len, int32_t n_embd,
                                                        int32_t il_start, int32_t il_end) = nullptr;
    int32_t            (*ext_spectral_entropy_logits)(const float* logits, int32_t n_vocab,
                                                      double* out_shannon, double* out_spectral) = nullptr;

    /* Optional cyber_llama_ext.h v2 symbols (gracefully nullptr on stock
     * libllama.so and v1 cyber-llama). NOT required by all_required_bound(). */
    int32_t            (*ext_kv_compress_snapshot)(llama_context* ctx, int32_t seq_id,
                                                   uint8_t* dst, std::size_t dst_cap,
                                                   std::size_t* out_compressed_bytes,
                                                   std::size_t* out_raw_bytes,
                                                   double* out_ratio) = nullptr;
    int32_t            (*ext_kv_restore_snapshot)(llama_context* ctx, int32_t dst_seq_id,
                                                  const uint8_t* src, std::size_t src_bytes) = nullptr;
    int32_t            (*ext_kv_health_telemetry)(llama_context* ctx, uint32_t* n_ctx_total,
                                                  uint64_t* state_bytes, uint64_t* vram_total,
                                                  uint64_t* vram_free, int32_t* flash_attn_active) = nullptr;
    int32_t            (*ext_sample_basin_escape)(float* logits, int32_t n_vocab,
                                                  const int32_t* prompt_tokens, int32_t n_prompt,
                                                  const int32_t* bridge_tokens,
                                                  const float* bridge_weights, int32_t n_bridge,
                                                  double echo_penalty, double bridge_gain,
                                                  double* out_entropy_before,
                                                  double* out_entropy_after,
                                                  int32_t* out_basin_trap_detected) = nullptr;
    int32_t            (*ext_configure_fast_vulkan_params)(LlamaContextParams* cparams,
                                                           uint32_t n_ctx, uint32_t n_batch,
                                                           int32_t use_q8_kv) = nullptr;

    /* Optional cyber_llama_ext.h v3 symbols (gracefully nullptr if absent).
     * NOT required by all_required_bound(). */
    int32_t            (*ext_probe_cpu_ccx_topology)(uint32_t*, uint32_t*,
                                                     uint32_t*, uint32_t*) = nullptr;
    int32_t            (*ext_apply_ccx_thread_pinning)(int32_t, uint32_t*) = nullptr;
    int32_t            (*ext_configure_hpc_context)(LlamaContextParams*, uint32_t, uint32_t,
                                                    uint32_t, int32_t, int32_t, uint32_t) = nullptr;

    /* Optional cyber_llama_ext.h v4 symbols (gracefully nullptr if absent).
     * NOT required by all_required_bound(). */
    int32_t            (*ext_configure_parallel_hpc)(LlamaContextParams*, uint32_t, uint32_t,
                                                     uint32_t, uint32_t, int32_t, int32_t,
                                                     int32_t, int32_t, uint32_t) = nullptr;
    int32_t            (*ext_fork_shared_prefix)(llama_context*, LlamaSeqId, LlamaSeqId,
                                                 LlamaPos, LlamaPos) = nullptr;
    int32_t            (*ext_batched_parallel_decode)(llama_context*, const LlamaSeqId*,
                                                      const LlamaToken*, const LlamaPos*,
                                                      int32_t) = nullptr;

    /* Optional cyber_llama_ext.h v5 symbols (gracefully nullptr if absent).
     * NOT required by all_required_bound(). */
    int32_t            (*ext_kv_compress_ckv2)(llama_context*, LlamaSeqId, uint8_t*,
                                               std::size_t, std::size_t*, std::size_t*,
                                               double*, uint32_t*) = nullptr;
    int32_t            (*ext_kv_restore_ckv2)(llama_context*, LlamaSeqId, const uint8_t*,
                                              std::size_t) = nullptr;
    int32_t            (*ext_speculative_verify_step)(llama_context*, LlamaSeqId, LlamaPos,
                                                      const LlamaToken*, int32_t,
                                                      LlamaToken*, int32_t*,
                                                      LlamaToken*) = nullptr;
    int32_t            (*ext_parallel_tree_search)(llama_context*, LlamaSeqId, LlamaPos,
                                                   const LlamaToken*, int32_t, int32_t,
                                                   int32_t*, double*, LlamaToken*,
                                                   int32_t*) = nullptr;
    int32_t            (*ext_latent_think_loop)(llama_context*, const float*, std::size_t,
                                                int32_t, int32_t, int32_t, int32_t,
                                                double, double*, int32_t*) = nullptr;
    int32_t            (*ext_wilson_plaquette_score)(const float*, const float*,
                                                     const float*, const float*,
                                                     int32_t, double*, double*) = nullptr;
    int32_t            (*ext_sample_basin_escape_v2)(float*, int32_t, const LlamaToken*,
                                                     int32_t, const LlamaToken*,
                                                     const float*, int32_t, double,
                                                     double, double, double*, double*,
                                                     double*, double*, int32_t*) = nullptr;

    /* Optional cyber_llama_ext.h v6 symbols (gracefully nullptr if absent).
     * NOT required by all_required_bound(). */
    int32_t            (*ext_sample_contrastive_mobilize)(float*, const float*, int32_t,
                                                          const LlamaToken*, int32_t,
                                                          double, double, double,
                                                          double*, double*,
                                                          int32_t*) = nullptr;
    int32_t            (*ext_adaptive_speculative_step)(llama_context*, LlamaSeqId, LlamaPos,
                                                        const LlamaToken*, int32_t, int32_t,
                                                        int32_t*, LlamaToken*, int32_t*,
                                                        int32_t*, int32_t*) = nullptr;
    int32_t            (*ext_apply_orthogonal_cvec)(llama_context*, const float*, const float*,
                                                    std::size_t, int32_t, int32_t, int32_t,
                                                    double, double*, double*) = nullptr;

    /* Optional cyber_llama_ext.h v7 symbols (gracefully nullptr if absent).
     * Gated by ext_abi_version() >= 7 AND all 6 symbols non-null.
     * NOT required by all_required_bound(). */
    int32_t            (*ext_set_loop_config)(llama_context* ctx,
                                              int32_t mode,
                                              int32_t n_loops,
                                              int32_t core_start,
                                              int32_t core_end,
                                              float alpha_0,
                                              float decay_gamma,
                                              int32_t norm_match,
                                              int32_t hybrid_attn_only) = nullptr;
    int32_t            (*ext_get_loop_telemetry)(llama_context* ctx,
                                                 int32_t* out_mode,
                                                 int32_t* out_n_loops,
                                                 int32_t* out_core_start,
                                                 int32_t* out_core_end,
                                                 int32_t* out_native_supported,
                                                 uint64_t* out_total_core_passes) = nullptr;
    int32_t            (*ext_decide_adaptive_depth)(double prev_entropy,
                                                    double prev_flatness,
                                                    double prev_margin,
                                                    int32_t min_loops,
                                                    int32_t max_loops,
                                                    int32_t* out_n_loops) = nullptr;
    int32_t            (*ext_sample_loop_contrast)(const float* logits_deep,
                                                   const float* logits_shallow,
                                                   int32_t n_vocab,
                                                   double contrast_beta,
                                                   double plausibility_alpha,
                                                   double kl_max,
                                                   float* out_logits,
                                                   double* out_kl,
                                                   double* out_entropy_after,
                                                   int32_t* out_top_changed) = nullptr;
    int32_t            (*ext_compute_vram_parallel_cap)(uint64_t model_weights_bytes,
                                                        uint64_t vram_free_bytes,
                                                        uint32_t active_ctx_len,
                                                        uint64_t kv_bytes_per_token,
                                                        uint32_t max_parallel_sessions,
                                                        uint32_t* out_parallel_cap) = nullptr;
    int32_t            (*ext_check_sleep_window)(int32_t quiet_start_hour,
                                                 int32_t quiet_end_hour,
                                                 int32_t force_override,
                                                 int32_t* out_local_hour,
                                                 int32_t* out_in_sleep_window,
                                                 char* out_reason,
                                                 std::size_t out_reason_cap) = nullptr;

    /* Optional cyber_llama_ext.h v8 MPS-KV production seam (gracefully nullptr
     * if absent). Gated by ext_abi_version() >= 8 AND all 4 symbols non-null.
     * NOT required by all_required_bound(). */
    int32_t            (*ext_mps_kv_compress_block)(const float* block,
                                                    uint32_t tokens,
                                                    uint32_t dim,
                                                    const MpsKvParams* params,
                                                    uint8_t* dst,
                                                    std::size_t dst_cap,
                                                    std::size_t* out_wire_bytes,
                                                    MpsKvStats* out_stats) = nullptr;
    int32_t            (*ext_mps_kv_restore_block)(const uint8_t* src,
                                                   std::size_t src_bytes,
                                                   float* dst,
                                                   std::size_t dst_cap_floats,
                                                   uint32_t* out_tokens,
                                                   uint32_t* out_dim,
                                                   MpsKvStats* out_stats) = nullptr;
    int32_t            (*ext_kv_compress_mps_snapshot)(llama_context* ctx,
                                                       LlamaSeqId seq_id,
                                                       const MpsKvParams* params,
                                                       uint8_t* dst,
                                                       std::size_t dst_cap,
                                                       std::size_t* out_wire_bytes,
                                                       MpsKvStats* out_stats) = nullptr;
    int32_t            (*ext_kv_restore_mps_snapshot)(llama_context* ctx,
                                                      LlamaSeqId dst_seq_id,
                                                      const uint8_t* src,
                                                      std::size_t src_bytes,
                                                      MpsKvStats* out_stats) = nullptr;

    DlLlamaApi() = default;
    ~DlLlamaApi();
    DlLlamaApi(const DlLlamaApi&)            = delete;
    DlLlamaApi& operator=(const DlLlamaApi&) = delete;
    DlLlamaApi(DlLlamaApi&& other) noexcept;
    DlLlamaApi& operator=(DlLlamaApi&& other) noexcept;

    /* Loads libllama symbols, preferring the process itself:
     *   0. When every required llama_* symbol already resolves in the process
     *      global scope (RTLD_DEFAULT) - i.e. libllama is linked into the
     *      harness - those symbols are bound directly and NOTHING is dlopen'd.
     *      A partially present global set fails closed instead of mixing two
     *      libllama copies in one process.
     *   1..5. Otherwise dlopen explicit_path if non-empty, else search:
     *      CYBER_LLAMA_LIB, $HOME/Documents/Github/cyber-llama/build/bin/
     *      libllama.so, $HOME/llama.cpp/build/bin/libllama.so,
     *      libllama.so.0, libllama.so.
     * On failure returns false and sets error() to
     * "NODATA:libllama-unavailable:<sym_or_detail>".
     * link_mode() names which source was used; loaded_path() is the library
     * path, or "in-process:linked" for the linked case. */
    bool load(const std::string& explicit_path = {});
    void unload() noexcept;

    LlamaLinkMode link_mode() const noexcept { return link_mode_; }
    bool linked_in_process() const noexcept {
        return link_mode_ == LlamaLinkMode::InProcessLinked;
    }

    /* Installs a synthetic function-pointer table for offline unit testing.
     * Validates that all required function pointers are non-null. */
    bool install_mock_for_test(const DlLlamaApi& mock, std::string label = "mock");

    bool loaded() const noexcept { return loaded_; }
    bool has_cyber_ext() const noexcept {
        return loaded_ &&
               ext_abi_version != nullptr &&
               ext_probe_vulkan_vram != nullptr &&
               ext_eval_soft_prefix_gpu != nullptr &&
               ext_apply_latent_perturbation != nullptr &&
               ext_spectral_entropy_logits != nullptr;
    }
    bool has_cyber_ext_v2() const noexcept {
        return loaded_ &&
               ext_kv_compress_snapshot != nullptr &&
               ext_kv_restore_snapshot != nullptr &&
               ext_kv_health_telemetry != nullptr &&
               ext_sample_basin_escape != nullptr &&
               ext_configure_fast_vulkan_params != nullptr;
    }
    bool has_cyber_ext_v3() const noexcept {
        return loaded_ &&
               ext_probe_cpu_ccx_topology != nullptr &&
               ext_apply_ccx_thread_pinning != nullptr &&
               ext_configure_hpc_context != nullptr;
    }
    bool has_cyber_ext_v4() const noexcept {
        return loaded_ &&
               ext_configure_parallel_hpc != nullptr &&
               ext_fork_shared_prefix != nullptr &&
               ext_batched_parallel_decode != nullptr;
    }
    bool has_cyber_ext_v5() const noexcept {
        return loaded_ &&
               ext_kv_compress_ckv2 != nullptr &&
               ext_kv_restore_ckv2 != nullptr &&
               ext_speculative_verify_step != nullptr &&
               ext_parallel_tree_search != nullptr &&
               ext_latent_think_loop != nullptr &&
               ext_wilson_plaquette_score != nullptr &&
               ext_sample_basin_escape_v2 != nullptr;
    }
    bool has_cyber_ext_v6() const noexcept {
        return loaded_ &&
               ext_sample_contrastive_mobilize != nullptr &&
               ext_adaptive_speculative_step != nullptr &&
               ext_apply_orthogonal_cvec != nullptr;
    }
    bool has_cyber_ext_v7() const noexcept {
        return loaded_ &&
               ext_abi_version != nullptr &&
               ext_abi_version() >= 7 &&
               ext_set_loop_config != nullptr &&
               ext_get_loop_telemetry != nullptr &&
               ext_decide_adaptive_depth != nullptr &&
               ext_sample_loop_contrast != nullptr &&
               ext_compute_vram_parallel_cap != nullptr &&
               ext_check_sleep_window != nullptr;
    }
    /* Number of cyber_llama_ext.h function pointers currently bound (0..36). */
    int32_t ext_symbol_count() const noexcept;
    bool has_cyber_ext_v8() const noexcept {
        return loaded_ &&
               ext_abi_version != nullptr &&
               ext_abi_version() >= 8 &&
               ext_mps_kv_compress_block != nullptr &&
               ext_mps_kv_restore_block != nullptr &&
               ext_kv_compress_mps_snapshot != nullptr &&
               ext_kv_restore_mps_snapshot != nullptr;
    }

    /* Thin fail-closed v7 wrapper methods (return -1 when !has_cyber_ext_v7()). */
    int32_t set_loop_config(llama_context* ctx,
                            int32_t mode,
                            int32_t n_loops,
                            int32_t core_start,
                            int32_t core_end,
                            float alpha_0,
                            float decay_gamma,
                            int32_t norm_match,
                            int32_t hybrid_attn_only) const noexcept;
    int32_t get_loop_telemetry(llama_context* ctx,
                               int32_t* out_mode,
                               int32_t* out_n_loops,
                               int32_t* out_core_start,
                               int32_t* out_core_end,
                               int32_t* out_native_supported,
                               uint64_t* out_total_core_passes) const noexcept;
    int32_t decide_adaptive_depth(double prev_entropy,
                                  double prev_flatness,
                                  double prev_margin,
                                  int32_t min_loops,
                                  int32_t max_loops,
                                  int32_t* out_n_loops) const noexcept;
    int32_t sample_loop_contrast(const float* logits_deep,
                                 const float* logits_shallow,
                                 int32_t n_vocab,
                                 double contrast_beta,
                                 double plausibility_alpha,
                                 double kl_max,
                                 float* out_logits,
                                 double* out_kl,
                                 double* out_entropy_after,
                                 int32_t* out_top_changed) const noexcept;
    int32_t compute_vram_parallel_cap(uint64_t model_weights_bytes,
                                      uint64_t vram_free_bytes,
                                      uint32_t active_ctx_len,
                                      uint64_t kv_bytes_per_token,
                                      uint32_t max_parallel_sessions,
                                      uint32_t* out_parallel_cap) const noexcept;
    int32_t check_sleep_window(int32_t quiet_start_hour,
                               int32_t quiet_end_hour,
                               int32_t force_override,
                               int32_t* out_local_hour,
                               int32_t* out_in_sleep_window,
                               char* out_reason,
                               std::size_t out_reason_cap) const noexcept;

    /* Thin fail-closed v8 MPS-KV seam wrappers (return -1 when
     * !has_cyber_ext_v8()). */
    int32_t mps_kv_compress_block(const float* block,
                                  uint32_t tokens,
                                  uint32_t dim,
                                  const MpsKvParams* params,
                                  uint8_t* dst,
                                  std::size_t dst_cap,
                                  std::size_t* out_wire_bytes,
                                  MpsKvStats* out_stats) const noexcept;
    int32_t mps_kv_restore_block(const uint8_t* src,
                                 std::size_t src_bytes,
                                 float* dst,
                                 std::size_t dst_cap_floats,
                                 uint32_t* out_tokens,
                                 uint32_t* out_dim,
                                 MpsKvStats* out_stats) const noexcept;
    int32_t kv_compress_mps_snapshot(llama_context* ctx,
                                     LlamaSeqId seq_id,
                                     const MpsKvParams* params,
                                     uint8_t* dst,
                                     std::size_t dst_cap,
                                     std::size_t* out_wire_bytes,
                                     MpsKvStats* out_stats) const noexcept;
    int32_t kv_restore_mps_snapshot(llama_context* ctx,
                                    LlamaSeqId dst_seq_id,
                                    const uint8_t* src,
                                    std::size_t src_bytes,
                                    MpsKvStats* out_stats) const noexcept;
    const std::string& loaded_path() const noexcept { return loaded_path_; }
    const std::string& error() const noexcept { return error_; }
    bool all_required_bound(std::string* missing_sym = nullptr) const;
    bool is_gpu_offload_active(int32_t n_gpu_layers) const noexcept;

private:
    void*         handle_ = nullptr;
    bool          loaded_ = false;
    bool          is_mock_ = false;
    /* True only when handle_ is a dlopen handle this object must dlclose.
     * RTLD_DEFAULT is borrowed from the process and is never dlclose'd. */
    bool          owns_handle_ = false;
    LlamaLinkMode link_mode_ = LlamaLinkMode::Unloaded;
    std::string   loaded_path_;
    std::string   error_ = "NODATA:libllama-unavailable:not-loaded";
};

/* ===================== Soft-prefix segmented decode ===================== */

inline constexpr std::size_t kMaxSoftPrefixTokens  = 64;
inline constexpr double      kSoftPrefixNormMin    = 0.85;
inline constexpr double      kSoftPrefixNormMax    = 1.15;
inline constexpr double      kMaxCvecRefRadiusRatio = 0.15;

struct SoftPrefixConfig {
    std::size_t max_k              = kMaxSoftPrefixTokens;
    double      norm_ratio_min     = kSoftPrefixNormMin;
    double      norm_ratio_max     = kSoftPrefixNormMax;
    int32_t     n_pos_per_embd     = 1;
    bool        gpu_offload_active = false;
    LlamaSeqId  seq_id             = 0;
    LlamaToken  bos_override       = kLlamaTokenNull;
};

struct SegmentedDecodeResult {
    bool                     ok = false;
    std::string              status;
    std::vector<std::string> warnings;
    int32_t                  segments_submitted = 0;
    LlamaPos                 next_pos           = 0;
    std::size_t              soft_tokens        = 0;
    std::size_t              soft_pos_slots     = 0;
    int32_t                  n_pos_per_embd     = 1;
    double                   observed_norm_ratio = 0.0;
    int32_t                  last_rc            = 0;
};

double compute_mean_l2_norm(const float* data, std::size_t count_vecs,
                            std::size_t n_embd) noexcept;

bool validate_soft_prefix(std::size_t k_soft_tokens,
                          std::size_t n_embd,
                          const float* soft_embd,
                          double ref_token_embd_norm,
                          const SoftPrefixConfig& cfg,
                          double* out_norm_ratio,
                          std::string* err);

/* Submits three strictly ordered segments:
 *   Segment 0: discrete BOS token at pos = 0 (embd = nullptr)
 *   Segment 1: FP32 soft embeddings (token = nullptr, pos sized k * n_pos_per_embd)
 *   Segment 2: discrete lexical anchors + prompt tokens at pos = 1 + k ..
 */
SegmentedDecodeResult decode_segmented_with_soft_prefix(
    const DlLlamaApi&              api,
    llama_context*                 ctx,
    const llama_model*             model,
    const float*                   soft_embd,
    std::size_t                    k_soft_tokens,
    double                         ref_token_embd_norm,
    const std::vector<LlamaToken>& prompt_tokens,
    const SoftPrefixConfig&        cfg = {});

/* ===================== Steering cvec with RAII guard ==================== */

class CvecGuard {
public:
    CvecGuard() = default;
    CvecGuard(const DlLlamaApi* api, llama_context* ctx,
              int32_t n_embd, int32_t il_start, int32_t il_end) noexcept;
    ~CvecGuard();
    CvecGuard(const CvecGuard&)            = delete;
    CvecGuard& operator=(const CvecGuard&) = delete;
    CvecGuard(CvecGuard&& other) noexcept;
    CvecGuard& operator=(CvecGuard&& other) noexcept;

    bool active() const noexcept { return active_; }
    void release() noexcept;

private:
    const DlLlamaApi* api_      = nullptr;
    llama_context*    ctx_      = nullptr;
    int32_t           n_embd_   = 0;
    int32_t           il_start_ = 0;
    int32_t           il_end_   = 0;
    bool              active_   = false;
};

struct CvecApplyResult {
    bool        ok              = false;
    std::string status;
    double      input_l2_norm   = 0.0;
    double      applied_l2_norm = 0.0;
    double      cap_l2_norm     = 0.0;
    bool        clamped         = false;
    int32_t     rc              = 0;
};

/* Applies a control vector to [il_start, il_end] with L2 norm capped at
 * <= min(max_ratio, 0.15) * ref_radius. If reject_over_cap is true, oversized
 * vectors fail closed with NODATA:cvec-norm-exceeds-cap instead of scaling.
 * Installs an RAII CvecGuard clearing cvec (data = nullptr) on exit. */
CvecApplyResult apply_steering_cvec(const DlLlamaApi&         api,
                                    llama_context*            ctx,
                                    const std::vector<float>& cvec_data,
                                    int32_t                   n_embd,
                                    int32_t                   il_start,
                                    int32_t                   il_end,
                                    double                    ref_radius,
                                    CvecGuard*                out_guard,
                                    double                    max_ratio = kMaxCvecRefRadiusRatio,
                                    bool                      reject_over_cap = false);

/* ===================== Append-only KV checkpoints ======================= */

struct KvSeqCheckpoint {
    uint64_t             id            = 0;
    LlamaSeqId           seq_id        = 0;
    std::vector<uint8_t> bytes;
    std::size_t          expected_size = 0;
    std::string          sha256;

    bool valid() const noexcept {
        return !bytes.empty() && bytes.size() == expected_size && !sha256.empty();
    }
};

/* Captures an immutable KV snapshot using llama_state_seq_get_size/get_data.
 * Never calls llama_memory_seq_rm. */
bool checkpoint_seq_kv(const DlLlamaApi& api,
                       llama_context*    ctx,
                       LlamaSeqId        seq_id,
                       uint64_t          checkpoint_id,
                       KvSeqCheckpoint*  out,
                       std::string*      err = nullptr);

/* Verifies SHA-256 integrity and restores using llama_state_seq_set_data.
 * Never calls llama_memory_seq_rm. */
bool restore_seq_kv(const DlLlamaApi&      api,
                    llama_context*         ctx,
                    const KvSeqCheckpoint& ckpt,
                    LlamaSeqId             dest_seq_id,
                    std::string*           err = nullptr);

class AppendOnlyKvCheckpoints {
public:
    bool append_from(const DlLlamaApi& api,
                     llama_context*    ctx,
                     LlamaSeqId        seq_id,
                     uint64_t*         out_id = nullptr,
                     std::string*      err = nullptr);
    const KvSeqCheckpoint* find(uint64_t checkpoint_id) const noexcept;
    bool restore(const DlLlamaApi& api,
                 llama_context*    ctx,
                 uint64_t          checkpoint_id,
                 LlamaSeqId        dest_seq_id,
                 std::string*      err = nullptr) const;
    std::size_t size() const noexcept { return snapshots_.size(); }
    const std::vector<KvSeqCheckpoint>& all() const noexcept { return snapshots_; }

    /* Additive Plan 39 Tier-A checkpoint hook (REQ-39-07): when a frontier
     * WAL is configured, each successful append_from() persists a chained
     * bridge_kv_checkpoints row via cyber::metrology::persist_bridge_kv_checkpoint.
     * A null WAL (the default) preserves the prior in-memory behavior. */
    void configure_wal_hook(cyber::storage::FrontierWalStore* wal,
                            std::string host_model_sha256,
                            std::string bridge_cal_sha256,
                            std::string blob_path = {},
                            std::string prefix_hash = {},
                            int64_t segment_count = 1,
                            bool bos_pos_zero = true,
                            std::string cvec_sha256 = {});
    void clear_wal_hook() noexcept;
    const std::string& last_wal_status() const noexcept { return last_wal_status_; }
    const std::string& last_wal_checkpoint_sha256() const noexcept {
        return last_wal_checkpoint_sha256_;
    }

private:
    std::vector<KvSeqCheckpoint> snapshots_;
    uint64_t                     next_id_ = 1;
    cyber::storage::FrontierWalStore* wal_ = nullptr;
    std::string wal_host_model_sha256_;
    std::string wal_bridge_cal_sha256_;
    std::string wal_blob_path_;
    std::string wal_prefix_hash_;
    std::string wal_cvec_sha256_;
    int64_t     wal_segment_count_ = 1;
    bool        wal_bos_pos_zero_ = true;
    std::string last_wal_status_;
    std::string last_wal_checkpoint_sha256_;
};

/* ===================== cyber-llama v2 KV & sampling wrappers ============ */

struct KvCompressedSnapshotResult {
    bool                 ok = false;
    std::string          status;
    std::vector<uint8_t> compressed_bytes;
    std::size_t          raw_bytes = 0;
    double               compression_ratio = 0.0;
    std::string          sha256;
};

/* Captures a compressed KV snapshot via cyber_llama_kv_compress_snapshot
 * (two-pass size probe + buffer fill). Returns NODATA:cyber-ext-v2-unavailable
 * when the optional v2 symbol is absent. */
KvCompressedSnapshotResult compress_kv_snapshot(const DlLlamaApi& api,
                                                llama_context*    ctx,
                                                LlamaSeqId        seq_id);

/* Restores a compressed KV snapshot via cyber_llama_kv_restore_snapshot.
 * Fails closed when hook missing, handle null, buffer empty, or restore fails. */
bool restore_kv_snapshot(const DlLlamaApi&           api,
                         llama_context*              ctx,
                         LlamaSeqId                  dst_seq_id,
                         const std::vector<uint8_t>& bytes,
                         std::string*                error_out = nullptr);

struct BasinEscapeResult {
    bool        ok = false;
    std::string status;
    std::string source; /* "cyber_llama_ext_v2" or "harness_cpu_fallback" */
    double      entropy_before = 0.0;
    double      entropy_after  = 0.0;
    bool        basin_trap_detected = false;
    int32_t     rc = 0;
};

/* Applies entropy-gated basin-escape logit adjustment via
 * cyber_llama_sample_basin_escape when bound, or falls back deterministically
 * to a matching pure-C++ Shannon-entropy implementation. */
BasinEscapeResult apply_basin_escape_sampling(
    const DlLlamaApi&              api,
    float*                         logits,
    int32_t                        n_vocab,
    const std::vector<LlamaToken>& prompt_tokens,
    const std::vector<LlamaToken>& bridge_tokens,
    const std::vector<float>&      bridge_weights,
    double                         echo_penalty = 0.75,
    double                         bridge_gain  = 0.50);

/* ===================== Hidden-state extraction ========================== */

bool extract_hidden_state(const DlLlamaApi&   api,
                          llama_context*      ctx,
                          int32_t             token_index,
                          int32_t             n_embd,
                          std::vector<float>* out,
                          std::string*        err = nullptr);

/* ===================== Noisy Coconut Consensus ========================== */

inline constexpr std::size_t kDefaultNoisyCoconutK  = 4;
inline constexpr std::size_t kMaxNoisyCoconutK      = 8;
inline constexpr std::size_t kMaxRecursiveLatentDepth = 4;

struct NoisyCoconutConsensusConfig {
    std::size_t k_samples           = kDefaultNoisyCoconutK; /* capped <= 8 */
    double      noise_scale         = 0.05; /* fraction of ref_radius, capped <= 0.15 */
    double      ref_radius          = 1.0;
    double      agreement_threshold = 0.70;
    double      entropy_threshold   = 2.0;
    int32_t     il_start            = 0;
    int32_t     il_end              = 0;
    int32_t     token_index         = -1;
    uint64_t    seed                = 0x9E3779B97F4A7C15ULL;
    bool        prefer_cyber_ext    = true;
};

struct NoisyCoconutConsensusResult {
    bool                     ok                    = false;
    std::string              status;
    std::size_t              samples_run           = 0;
    double                   max_perturbation_norm = 0.0;
    double                   cap_perturbation_norm = 0.0;
    double                   pairwise_agreement    = 0.0;
    double                   mean_entropy          = 0.0;
    double                   consensus_score       = 0.0;
    bool                     low_confidence        = false;
    bool                     used_cyber_ext        = false;
    bool                     used_ext_entropy      = false;
    std::vector<float>       consensus_state;
    std::vector<std::string> warnings;
};

/* Runs K (default 4, capped <= 8) norm-bounded (<= 0.15 * ref_radius)
 * deterministic latent perturbations via ext_apply_latent_perturbation or
 * set_adapter_cvec with RAII restoration on every step. Computes pairwise
 * cosine agreement and mean entropy, setting low_confidence = true when
 * consensus collapses. */
NoisyCoconutConsensusResult run_noisy_coconut_consensus(
    const DlLlamaApi&                  api,
    llama_context*                     ctx,
    int32_t                            n_embd,
    const NoisyCoconutConsensusConfig& cfg = {});

/* ===================== Recursive Latent Refinement ====================== */

struct RecursiveLatentConfig {
    std::size_t max_depth        = kMaxRecursiveLatentDepth; /* capped <= 4; 0 = flat control */
    double      tol              = 1e-3;
    double      rms_norm_min     = kSoftPrefixNormMin;
    double      rms_norm_max     = kSoftPrefixNormMax;
    double      ref_rms          = 1.0;
    double      ref_radius       = 10.0;
    double      step_gain        = 0.5;
    int32_t     il_start         = 0;
    int32_t     il_end           = 0;
    int32_t     token_index      = -1;
    bool        prefer_cyber_ext = true;
};

struct RecursiveLatentResult {
    bool                     ok                      = false;
    std::string              status;
    std::size_t              steps_executed          = 0;
    bool                     converged               = false;
    bool                     aborted_non_contractive = false;
    bool                     flat_control            = false;
    bool                     used_cyber_ext          = false;
    double                   initial_rms_ratio       = 0.0;
    double                   final_rms_ratio         = 0.0;
    double                   last_delta_rel          = 0.0;
    double                   last_rho                = 0.0;
    std::vector<double>      step_deltas;
    std::vector<double>      step_rhos;
    std::vector<double>      step_rms_ratios;
    std::vector<float>       final_state;
    std::vector<std::string> warnings;
};

/* Bounded (max_depth <= 4) continuous feedback loop with RMSNorm [0.85, 1.15]
 * calibration, Banach contraction check (rho < 1.0, aborts cleanly on
 * non-contractive step), and early stop when relative delta < tol.
 * max_depth == 0 acts as a flat control returning initial_state unchanged. */
RecursiveLatentResult run_recursive_latent_refinement(
    const DlLlamaApi&            api,
    llama_context*               ctx,
    int32_t                      n_embd,
    const std::vector<float>&    initial_state,
    const RecursiveLatentConfig& cfg = {});

/* ===================== In-process inference probe ====================== */

inline constexpr std::string_view kInprocInferenceNotLinked =
    "NODATA:in-process-inference-not-linked";
inline constexpr std::string_view kInprocInferenceLinked =
    "MODEL:in-process-inference-linked";

/* Deterministic evidence for CW_LLAMA_INPROC_ABSENT (Plan 05): distinguishes
 * llama_* model-execution symbols actually linked into the harness process
 * from the dlopen-only bridge (DlLlamaApi). `linked` is true only when every
 * probed model-execution symbol resolves in the process global scope
 * (RTLD_DEFAULT); the bridge's own dlopen is RTLD_LOCAL, so a dlopen-only
 * bridge can never satisfy the probe. A bridge that merely loads is not
 * evidence of in-process linkage and never yields a pass here. */
struct InProcessInferenceProbe {
    bool        linked                       = false;
    int32_t     linked_symbol_count          = 0;
    int32_t     probed_symbol_count          = 0;
    bool        bridge_available             = false;
    bool        bridge_abi_v7                = false;
    int32_t     bridge_abi_version           = -1;
    int32_t     bridge_required_symbol_count = 0;
    int32_t     bridge_ext_symbol_count      = 0;
    std::string bridge_path;
    std::string bridge_error;
    std::string status;
    std::string evidence_sha256;

    /* Canonical deterministic evidence payload (the SHA-256 input). */
    std::string evidence_payload() const;
    /* Deterministic JSON summary (fields in fixed order). */
    std::string to_json() const;
};

/* Probes the process global scope for the 23 required llama_* model-execution
 * symbols, then reports bridge evidence:
 *   - bridge == nullptr: transient RTLD_LOCAL dlopen of libllama
 *     (explicit_lib_path, else the DlLlamaApi candidate search), resolving
 *     required/ext symbols and cyber_llama_ext_abi_version; the handle is
 *     closed before returning.
 *   - bridge != nullptr: that bridge's loaded state, ext ABI version and
 *     bound symbol counts; no second library is opened.
 * Always sets status to kInprocInferenceLinked only when linked, otherwise
 * kInprocInferenceNotLinked, and evidence_sha256 over evidence_payload().
 * Never reports linked = true from dlopen alone; never reports a pass
 * because the bridge loaded. */
InProcessInferenceProbe in_process_inference_probe(
    const DlLlamaApi* bridge = nullptr,
    const std::string& explicit_lib_path = {});

/* Pure process-global-scope fact: true iff all 23 required llama_* symbols
 * are already visible via RTLD_DEFAULT (i.e. libllama is linked into this
 * process). Never dlopens anything, so it cannot be fooled by a runtime
 * library search path. */
bool libllama_linked_in_process() noexcept;

/* Real tier-A whitebox execution probe (Plan 05): load a GGUF model through a
 * loaded DlLlamaApi table (linked or dlopen), initialize a small CPU context,
 * and decode one BOS token. `ok` is true only when load + context init +
 * one-token decode all succeed (decode_rc == 0); load/context alone is never a
 * pass. `error` is a typed NODATA:<reason> on failure. The receipt SHA binds
 * the observed link mode, symbol source, model, dimensions and decode rc. */
struct TierAProbeResult {
    bool        ok                    = false;
    bool        loaded                = false;
    bool        linked_in_process     = false;
    bool        model_loaded          = false;
    bool        context_initialized   = false;
    std::string link_mode;
    std::string loaded_path;
    std::string model_path;
    int32_t     n_embd                = 0;
    int32_t     n_layer               = 0;
    int32_t     n_ctx                 = 128;
    int32_t     bos                   = kLlamaTokenNull;
    int32_t     decode_rc             = -1;
    std::string error;

    std::string evidence_payload() const;
    std::string receipt_sha256() const;
    std::string to_json() const;
};

/* Runs the tier-A probe through an already-loaded bridge table. */
TierAProbeResult run_tier_a_model_probe(DlLlamaApi& api,
                                        const std::string& gguf_path,
                                        uint32_t n_ctx = 128);

/* Loads the bridge itself (linked preferred, dlopen fallback) and probes. */
TierAProbeResult run_tier_a_probe(const std::string& gguf_path,
                                  uint32_t n_ctx = 128);

/* ===================== BridgeExecutor (Tier-A/B/C) ====================== */

enum class BridgeTier {
    TierAWhitebox,
    TierBGraybox,
    TierCBlackbox,
};

const char* bridge_tier_name(BridgeTier tier) noexcept;

struct KvSlotEntry {
    std::string slot_key;
    int32_t     slot_id       = -1;
    std::string prefix_sha256;
    uint64_t    last_used_seq = 0;
};

class KvSlotRegistry {
public:
    explicit KvSlotRegistry(std::size_t max_slots = 16) : max_slots_(max_slots) {}

    int32_t assign(const std::string& slot_key, const std::string& prefix_sha256);
    const KvSlotEntry* find(const std::string& slot_key) const noexcept;
    std::size_t size() const noexcept { return entries_.size(); }
    std::size_t max_slots() const noexcept { return max_slots_; }

private:
    std::size_t                      max_slots_ = 16;
    uint64_t                         seq_       = 0;
    std::map<std::string, KvSlotEntry> entries_;
};

struct BridgeRequest {
    BridgeTier                 preferred_tier = BridgeTier::TierAWhitebox;
    std::string                model_id;
    std::string                base_url;
    bool                       server_supports_embeddings = false;
    bool                       server_supports_gbnf       = false;
    bool                       server_supports_logit_bias = false;
    bool                       server_supports_slots      = false;
    bool                       gpu_offload_active         = false;
    std::string                gbnf_grammar;
    std::map<int32_t, float>   logit_bias;
    std::string                invariant_certificate_id;
};

struct BridgeCapabilities {
    BridgeTier               tier                    = BridgeTier::TierCBlackbox;
    BridgeTier               requested_tier          = BridgeTier::TierCBlackbox;
    bool                     downgraded              = false;
    std::string              downgrade_reason;
    std::string              latent_injection;
    std::string              embedding_endpoint;
    bool                     supports_gbnf           = false;
    bool                     supports_logit_bias     = false;
    bool                     supports_kv_slots       = false;
    bool                     supports_cvec           = false;
    bool                     supports_hidden_extract = false;
    bool                     supports_invariant_cert = false;
    bool                     gpu_offload_active      = false;
    std::string              invariant_certificate_id;
    std::vector<std::string> warnings;
    /* Plan 05 in-process inference honesty (CW_LLAMA_INPROC_ABSENT): filled
     * by BridgeExecutor::resolve and emitted by describe_json. No capability
     * ID is added or renamed. */
    InProcessInferenceProbe inproc_probe;
};

class BridgeExecutor {
public:
    explicit BridgeExecutor(const DlLlamaApi* api = nullptr, std::size_t max_slots = 16);

    void set_api(const DlLlamaApi* api) noexcept { api_ = api; }
    const DlLlamaApi* api() const noexcept { return api_; }

    /* Resolves the active bridge tier honestly. Never silently downgrades:
     * any downgrade sets downgraded = true and populates downgrade_reason
     * with a typed NODATA token. */
    BridgeCapabilities resolve(const BridgeRequest& req) const;

    /* Deterministic JSON summary of resolved capabilities and tier status. */
    std::string describe_json(const BridgeCapabilities& caps) const;

    KvSlotRegistry& kv_slots() noexcept { return slots_; }
    const KvSlotRegistry& kv_slots() const noexcept { return slots_; }

private:
    const DlLlamaApi* api_ = nullptr;
    KvSlotRegistry    slots_;
};

} // namespace cyber::control
