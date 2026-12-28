#include "cyber/core.hpp"
#include "cyber/llama_bridge.hpp"

#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <type_traits>
#include <vector>

namespace {

int g_fail = 0;
int g_checks = 0;

#define CHECK(cond)                                                  \
    do {                                                             \
        ++g_checks;                                                  \
        if (!(cond)) {                                               \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                \
        }                                                            \
    } while (0)

using namespace cyber::control;

struct MockDecodeRecord {
    int32_t             n_tokens = 0;
    bool                has_token = false;
    bool                has_embd = false;
    std::vector<LlamaToken> tokens;
    std::vector<LlamaPos>   pos;
    std::vector<int8_t>     logits;
};

struct MockState {
    int32_t n_embd = 4;
    int32_t n_layer = 2;
    int32_t rope_type = kLlamaRopeTypeNorm;
    LlamaToken bos = 1;
    bool gpu_offload = false;
    std::vector<MockDecodeRecord> decodes;
    std::vector<const float*> cvec_ptrs;
    std::vector<std::vector<float>> cvec_values;
    std::vector<uint8_t> kv_bytes{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
    std::vector<uint8_t> restored_kv;
    std::vector<float> hidden{0.25f, -0.5f, 0.75f, 1.0f};
    bool embeddings_enabled = false;
    int32_t last_embd_index = -999;

    /* Optional cyber_llama_ext.h mock state. */
    int32_t ext_abi = 1;
    uint64_t ext_vram_total = 8ULL * 1024ULL * 1024ULL * 1024ULL;
    uint64_t ext_vram_free  = 6ULL * 1024ULL * 1024ULL * 1024ULL;
    std::vector<const float*> ext_perturb_ptrs;
    std::vector<std::vector<float>> ext_perturb_values;
    int32_t ext_entropy_calls = 0;
    double  ext_entropy_value = 0.5;
    int32_t hidden_mode = 0; /* 0=static, 1=divergent, 2=contractive, 3=non-contractive */
    int32_t hidden_call_idx = 0;
    std::vector<float> hidden_target{0.5f, 0.5f, 0.5f, 0.5f};

    /* Optional cyber_llama_ext.h v2 mock state. */
    std::vector<uint8_t> ext_v2_compressed{0xCA, 0xFE, 0xBA, 0xBE, 0x11, 0x22};
    std::size_t ext_v2_raw_bytes = 24;
    double ext_v2_ratio = 4.0;
    int32_t ext_v2_compress_calls = 0;
    std::vector<uint8_t> ext_v2_restored;
    uint32_t ext_v2_n_ctx = 65536;
    uint64_t ext_v2_state_bytes = 123456;
    uint64_t ext_v2_vram_total = 8ULL * 1024ULL * 1024ULL * 1024ULL;
    uint64_t ext_v2_vram_free = 4ULL * 1024ULL * 1024ULL * 1024ULL;
    int32_t ext_v2_flash_attn = 1;
    int32_t ext_v2_basin_calls = 0;
    int32_t ext_v2_vulkan_calls = 0;
    int32_t ext_v2_last_use_q8 = -1;
};

MockState* g_mock = nullptr;

void mock_backend_init() {}
void mock_backend_free() {}
LlamaModelParams mock_model_default_params() { return LlamaModelParams{}; }
LlamaContextParams mock_context_default_params() { return LlamaContextParams{}; }
llama_model* mock_model_load(const char*, LlamaModelParams) {
    return reinterpret_cast<llama_model*>(0x1000);
}
void mock_model_free(llama_model*) {}
llama_context* mock_init_from_model(llama_model*, LlamaContextParams) {
    return reinterpret_cast<llama_context*>(0x2000);
}
void mock_free(llama_context*) {}
bool mock_supports_gpu() { return g_mock != nullptr && g_mock->gpu_offload; }
const llama_vocab* mock_get_vocab(const llama_model*) {
    return reinterpret_cast<const llama_vocab*>(0x3000);
}
int32_t mock_n_embd(const llama_model*) { return g_mock->n_embd; }
int32_t mock_n_layer(const llama_model*) { return g_mock->n_layer; }
int32_t mock_rope_type(const llama_model*) { return g_mock->rope_type; }
LlamaToken mock_vocab_bos(const llama_vocab*) { return g_mock->bos; }
LlamaBatch mock_batch_init(int32_t, int32_t, int32_t) { return LlamaBatch{}; }
void mock_batch_free(LlamaBatch) {}

int32_t mock_decode(llama_context*, LlamaBatch batch) {
    MockDecodeRecord rec;
    rec.n_tokens  = batch.n_tokens;
    rec.has_token = batch.token != nullptr;
    rec.has_embd  = batch.embd != nullptr;
    if (batch.token != nullptr && batch.n_tokens > 0) {
        rec.tokens.assign(batch.token, batch.token + batch.n_tokens);
    }
    if (batch.pos != nullptr && batch.n_tokens > 0) {
        const int32_t mult = (batch.embd != nullptr && is_mrope_type(g_mock->rope_type)) ? 4 : 1;
        rec.pos.assign(batch.pos, batch.pos + static_cast<std::size_t>(batch.n_tokens) * mult);
    }
    if (batch.logits != nullptr && batch.n_tokens > 0) {
        rec.logits.assign(batch.logits, batch.logits + batch.n_tokens);
    }
    g_mock->decodes.push_back(std::move(rec));
    return 0;
}

int32_t mock_set_cvec(llama_context*, const float* data, std::size_t len,
                      int32_t, int32_t, int32_t) {
    g_mock->cvec_ptrs.push_back(data);
    if (data != nullptr && len > 0) {
        g_mock->cvec_values.emplace_back(data, data + len);
    } else {
        g_mock->cvec_values.emplace_back();
    }
    return 0;
}

std::size_t mock_kv_size(llama_context*, LlamaSeqId) { return g_mock->kv_bytes.size(); }

std::size_t mock_kv_get(llama_context*, uint8_t* dst, std::size_t size, LlamaSeqId) {
    if (dst == nullptr || size < g_mock->kv_bytes.size()) return 0;
    std::memcpy(dst, g_mock->kv_bytes.data(), g_mock->kv_bytes.size());
    return g_mock->kv_bytes.size();
}

std::size_t mock_kv_set(llama_context*, const uint8_t* src, std::size_t size, LlamaSeqId) {
    if (src == nullptr || size == 0) return 0;
    g_mock->restored_kv.assign(src, src + size);
    return size;
}

void mock_set_embeddings(llama_context*, bool enabled) {
    g_mock->embeddings_enabled = enabled;
}

float* mock_get_embeddings_ith(llama_context*, int32_t i) {
    g_mock->last_embd_index = i;
    if (!g_mock->embeddings_enabled) return nullptr;
    const int32_t idx = g_mock->hidden_call_idx++;
    if (g_mock->hidden_mode == 1) {
        /* Divergent orthogonal/opposite vectors per sample to collapse consensus. */
        g_mock->hidden.assign(static_cast<std::size_t>(g_mock->n_embd), 0.0f);
        const std::size_t slot = static_cast<std::size_t>(idx) % static_cast<std::size_t>(g_mock->n_embd);
        g_mock->hidden[slot] = (idx % 2 == 0) ? 1.0f : -1.0f;
    } else if (g_mock->hidden_mode == 2) {
        /* Contractive geometric step toward target: delta shrinks by 0.25x each call. */
        const double factor = std::pow(0.25, static_cast<double>(idx + 1));
        g_mock->hidden.resize(static_cast<std::size_t>(g_mock->n_embd));
        for (int32_t d = 0; d < g_mock->n_embd; ++d) {
            const double base = static_cast<double>(g_mock->hidden_target[static_cast<std::size_t>(d)]);
            const double offset = (d == 0 ? 0.4 : -0.4) * factor;
            g_mock->hidden[static_cast<std::size_t>(d)] = static_cast<float>(base + offset);
        }
    } else if (g_mock->hidden_mode == 3) {
        /* Non-contractive expanding oscillation: delta grows by 2.5x each call. */
        const double amp = 0.2 * std::pow(2.5, static_cast<double>(idx + 1));
        g_mock->hidden.resize(static_cast<std::size_t>(g_mock->n_embd));
        for (int32_t d = 0; d < g_mock->n_embd; ++d) {
            const double sign = ((idx + d) % 2 == 0) ? 1.0 : -1.0;
            g_mock->hidden[static_cast<std::size_t>(d)] =
                static_cast<float>(g_mock->hidden_target[static_cast<std::size_t>(d)] + sign * amp);
        }
    }
    return g_mock->hidden.data();
}

int32_t mock_ext_abi_version() { return g_mock->ext_abi; }

int32_t mock_ext_probe_vulkan_vram(uint64_t* total_bytes, uint64_t* free_bytes) {
    if (total_bytes != nullptr) *total_bytes = g_mock->ext_vram_total;
    if (free_bytes != nullptr) *free_bytes = g_mock->ext_vram_free;
    return 0;
}

int32_t mock_ext_eval_soft_prefix_gpu(llama_context*, LlamaToken, const float*,
                                      int32_t, int32_t, int32_t, LlamaSeqId) {
    return 0;
}

int32_t mock_ext_apply_latent_perturbation(llama_context*, const float* delta,
                                           std::size_t len, int32_t, int32_t, int32_t) {
    g_mock->ext_perturb_ptrs.push_back(delta);
    if (delta != nullptr && len > 0) {
        g_mock->ext_perturb_values.emplace_back(delta, delta + len);
    } else {
        g_mock->ext_perturb_values.emplace_back();
    }
    return 0;
}

int32_t mock_ext_spectral_entropy_logits(const float*, int32_t,
                                         double* out_shannon, double* out_spectral) {
    ++g_mock->ext_entropy_calls;
    if (out_shannon != nullptr) *out_shannon = g_mock->ext_entropy_value;
    if (out_spectral != nullptr) *out_spectral = g_mock->ext_entropy_value * 0.5;
    return 0;
}

int32_t mock_ext_kv_compress_snapshot(llama_context*, int32_t, uint8_t* dst,
                                      std::size_t dst_cap,
                                      std::size_t* out_compressed_bytes,
                                      std::size_t* out_raw_bytes,
                                      double* out_ratio) {
    ++g_mock->ext_v2_compress_calls;
    const std::size_t sz = g_mock->ext_v2_compressed.size();
    if (out_compressed_bytes != nullptr) *out_compressed_bytes = sz;
    if (out_raw_bytes != nullptr) *out_raw_bytes = g_mock->ext_v2_raw_bytes;
    if (out_ratio != nullptr) *out_ratio = g_mock->ext_v2_ratio;
    if (dst == nullptr && dst_cap == 0) {
        return 0;
    }
    if (dst == nullptr || dst_cap < sz) {
        return -1;
    }
    std::memcpy(dst, g_mock->ext_v2_compressed.data(), sz);
    return 0;
}

int32_t mock_ext_kv_restore_snapshot(llama_context*, int32_t, const uint8_t* src,
                                     std::size_t src_bytes) {
    if (src == nullptr || src_bytes != g_mock->ext_v2_compressed.size()) {
        return -1;
    }
    if (std::memcmp(src, g_mock->ext_v2_compressed.data(), src_bytes) != 0) {
        return -2;
    }
    g_mock->ext_v2_restored.assign(src, src + src_bytes);
    return 0;
}

int32_t mock_ext_kv_health_telemetry(llama_context*, uint32_t* n_ctx_total,
                                     uint64_t* state_bytes, uint64_t* vram_total,
                                     uint64_t* vram_free, int32_t* flash_attn_active) {
    if (n_ctx_total != nullptr) *n_ctx_total = g_mock->ext_v2_n_ctx;
    if (state_bytes != nullptr) *state_bytes = g_mock->ext_v2_state_bytes;
    if (vram_total != nullptr) *vram_total = g_mock->ext_v2_vram_total;
    if (vram_free != nullptr) *vram_free = g_mock->ext_v2_vram_free;
    if (flash_attn_active != nullptr) *flash_attn_active = g_mock->ext_v2_flash_attn;
    return 0;
}

double mock_softmax_entropy(const float* logits, int32_t n_vocab) {
    double max_v = static_cast<double>(logits[0]);
    for (int32_t i = 1; i < n_vocab; ++i) max_v = std::max(max_v, static_cast<double>(logits[i]));
    double sum = 0.0;
    for (int32_t i = 0; i < n_vocab; ++i) sum += std::exp(static_cast<double>(logits[i]) - max_v);
    double h = 0.0;
    for (int32_t i = 0; i < n_vocab; ++i) {
        const double p = std::exp(static_cast<double>(logits[i]) - max_v) / sum;
        if (p > 0.0) h -= p * std::log(p);
    }
    return h;
}

int32_t mock_ext_sample_basin_escape(float* logits, int32_t n_vocab,
                                     const int32_t* prompt_tokens, int32_t n_prompt,
                                     const int32_t* bridge_tokens, const float* bridge_weights,
                                     int32_t n_bridge, double echo_penalty, double bridge_gain,
                                     double* out_entropy_before, double* out_entropy_after,
                                     int32_t* out_basin_trap_detected) {
    ++g_mock->ext_v2_basin_calls;
    if (logits == nullptr || n_vocab <= 0) return -1;
    const double h_before = mock_softmax_entropy(logits, n_vocab);
    const bool trapped = h_before < 1.0;
    if (trapped) {
        for (int32_t i = 0; i < n_prompt; ++i) {
            const int32_t t = prompt_tokens[i];
            if (t >= 0 && t < n_vocab) logits[t] -= static_cast<float>(echo_penalty);
        }
        for (int32_t i = 0; i < n_bridge; ++i) {
            const int32_t t = bridge_tokens[i];
            if (t >= 0 && t < n_vocab) {
                logits[t] += static_cast<float>(bridge_gain * static_cast<double>(bridge_weights[i]));
            }
        }
    }
    const double h_after = mock_softmax_entropy(logits, n_vocab);
    if (out_entropy_before != nullptr) *out_entropy_before = h_before;
    if (out_entropy_after != nullptr) *out_entropy_after = h_after;
    if (out_basin_trap_detected != nullptr) *out_basin_trap_detected = trapped ? 1 : 0;
    return 0;
}

int32_t mock_ext_configure_fast_vulkan_params(LlamaContextParams* cparams,
                                              uint32_t n_ctx, uint32_t n_batch,
                                              int32_t use_q8_kv) {
    if (cparams == nullptr) return -1;
    ++g_mock->ext_v2_vulkan_calls;
    g_mock->ext_v2_last_use_q8 = use_q8_kv;
    cparams->n_ctx = n_ctx;
    cparams->n_batch = n_batch;
    cparams->flash_attn_type = 1;
    cparams->type_k = use_q8_kv ? 8 : 1;
    cparams->type_v = use_q8_kv ? 8 : 1;
    return 0;
}

/* Optional cyber_llama_ext.h v3/v4/v5 mocks. */
int32_t mock_ext_probe_cpu_ccx_topology(uint32_t* phys, uint32_t* logical,
                                        uint32_t* ccx, uint32_t* l3_kib) {
    if (phys) *phys = 8;
    if (logical) *logical = 16;
    if (ccx) *ccx = 2;
    if (l3_kib) *l3_kib = 8192;
    return 0;
}
int32_t mock_ext_apply_ccx_thread_pinning(int32_t mode, uint32_t* out_n) {
    if (out_n) *out_n = (mode == 0) ? 4u : (mode == 1 ? 8u : 16u);
    return 0;
}
int32_t mock_ext_configure_hpc_context(LlamaContextParams* cparams, uint32_t n_ctx,
                                       uint32_t n_batch, uint32_t n_ubatch,
                                       int32_t use_q8_kv, int32_t use_fa,
                                       uint32_t n_threads) {
    if (!cparams) return -1;
    cparams->n_ctx = n_ctx;
    cparams->n_batch = n_batch;
    cparams->n_ubatch = n_ubatch;
    cparams->type_k = use_q8_kv ? 8 : 1;
    cparams->type_v = use_q8_kv ? 8 : 1;
    cparams->flash_attn_type = use_fa ? 1 : 0;
    cparams->n_threads = static_cast<int32_t>(n_threads);
    return 0;
}
int32_t mock_ext_configure_parallel_hpc(LlamaContextParams* cparams, uint32_t n_ctx,
                                        uint32_t n_batch, uint32_t n_ubatch,
                                        uint32_t n_seq_max, int32_t use_q8_kv,
                                        int32_t use_fa, int32_t kv_unified,
                                        int32_t swa_full, uint32_t n_threads) {
    if (!cparams) return -1;
    cparams->n_ctx = n_ctx;
    cparams->n_batch = n_batch;
    cparams->n_ubatch = n_ubatch;
    cparams->n_seq_max = n_seq_max;
    cparams->type_k = use_q8_kv ? 8 : 1;
    cparams->type_v = use_q8_kv ? 8 : 1;
    cparams->flash_attn_type = use_fa ? 1 : 0;
    cparams->kv_unified = (kv_unified != 0);
    cparams->swa_full = (swa_full != 0);
    cparams->n_threads = static_cast<int32_t>(n_threads);
    return 0;
}
int32_t mock_ext_fork_shared_prefix(llama_context*, LlamaSeqId src, LlamaSeqId dst,
                                    LlamaPos p0, LlamaPos p1) {
    return (src != dst && p1 > p0) ? 0 : -1;
}
int32_t mock_ext_batched_parallel_decode(llama_context*, const LlamaSeqId*,
                                         const LlamaToken*, const LlamaPos*,
                                         int32_t n_seqs) {
    return n_seqs > 0 ? 0 : -1;
}
int32_t mock_ext_kv_compress_ckv2(llama_context*, LlamaSeqId, uint8_t*,
                                  std::size_t, std::size_t* out_comp,
                                  std::size_t* out_raw, double* out_ratio,
                                  uint32_t* out_cksum) {
    if (out_comp) *out_comp = 16;
    if (out_raw) *out_raw = 64;
    if (out_ratio) *out_ratio = 4.0;
    if (out_cksum) *out_cksum = 0x12345678u;
    return 0;
}
int32_t mock_ext_kv_restore_ckv2(llama_context*, LlamaSeqId, const uint8_t* src,
                                 std::size_t src_bytes) {
    return (src != nullptr && src_bytes > 0) ? 0 : -1;
}
int32_t mock_ext_speculative_verify_step(llama_context*, LlamaSeqId, LlamaPos,
                                         const LlamaToken* draft, int32_t n_draft,
                                         LlamaToken* out_acc, int32_t* out_n_acc,
                                         LlamaToken* out_bonus) {
    if (!draft || n_draft <= 0) return -1;
    if (out_acc) out_acc[0] = draft[0];
    if (out_n_acc) *out_n_acc = 1;
    if (out_bonus) *out_bonus = 7;
    return 0;
}
int32_t mock_ext_parallel_tree_search(llama_context*, LlamaSeqId, LlamaPos,
                                      const LlamaToken* cands, int32_t n_cands,
                                      int32_t, int32_t* best_idx, double* best_score,
                                      LlamaToken* best_path, int32_t* path_len) {
    if (!cands || n_cands <= 0) return -1;
    if (best_idx) *best_idx = 0;
    if (best_score) *best_score = 0.75;
    if (best_path) best_path[0] = cands[0];
    if (path_len) *path_len = 1;
    return 0;
}
int32_t mock_ext_latent_think_loop(llama_context*, const float*, std::size_t,
                                   int32_t, int32_t, int32_t max_steps, int32_t,
                                   double, double* out_delta, int32_t* out_steps) {
    if (out_delta) *out_delta = 1e-4;
    if (out_steps) *out_steps = max_steps > 0 ? 1 : 0;
    return 0;
}
int32_t mock_ext_wilson_plaquette_score(const float*, const float*, const float*,
                                        const float*, int32_t dim, double* out_re,
                                        double* out_phase) {
    if (dim <= 0) return -1;
    if (out_re) *out_re = 1.0;
    if (out_phase) *out_phase = 0.0;
    return 0;
}
int32_t mock_ext_sample_basin_escape_v2(float*, int32_t n_vocab, const LlamaToken*,
                                        int32_t, const LlamaToken*, const float*,
                                        int32_t, double, double, double,
                                        double* h_before, double* h_after,
                                        double* flatness, double* trap_score,
                                        int32_t* trapped) {
    if (n_vocab <= 0) return -1;
    if (h_before) *h_before = 0.3;
    if (h_after) *h_after = 1.4;
    if (flatness) *flatness = 0.6;
    if (trap_score) *trap_score = 0.85;
    if (trapped) *trapped = 1;
    return 0;
}

/* Optional cyber_llama_ext.h v6 mocks. */
int32_t mock_ext_sample_contrastive_mobilize(float* logits_main, const float* logits_basin,
                                             int32_t n_vocab, const LlamaToken* banned_tokens,
                                             int32_t n_banned, double, double, double,
                                             double* out_kl_divergence, double* out_entropy_after,
                                             int32_t* out_masked_count) {
    if (!logits_main || !logits_basin || n_vocab <= 0) return -1;
    int32_t masked = 0;
    for (int32_t i = 0; i < n_banned; ++i) {
        if (banned_tokens && banned_tokens[i] >= 0 && banned_tokens[i] < n_vocab) {
            logits_main[banned_tokens[i]] = -INFINITY;
            ++masked;
        }
    }
    if (out_kl_divergence) *out_kl_divergence = 0.125;
    if (out_entropy_after) *out_entropy_after = 0.25;
    if (out_masked_count) *out_masked_count = masked;
    return 0;
}
int32_t mock_ext_adaptive_speculative_step(llama_context*, LlamaSeqId, LlamaPos,
                                           const LlamaToken* history, int32_t n_history,
                                           int32_t max_draft_k, int32_t* io_adaptive_k,
                                           LlamaToken* out_tokens, int32_t* out_n_emitted,
                                           int32_t* out_n_drafted, int32_t* out_n_accepted) {
    if (!history || n_history <= 0 || max_draft_k <= 0) return -1;
    if (io_adaptive_k) *io_adaptive_k = max_draft_k;
    if (out_tokens) out_tokens[0] = history[0];
    if (out_n_emitted) *out_n_emitted = 1;
    if (out_n_drafted) *out_n_drafted = max_draft_k;
    if (out_n_accepted) *out_n_accepted = std::max(1, max_draft_k - 1);
    return 0;
}
int32_t mock_ext_apply_orthogonal_cvec(llama_context*, const float* specialist_vec,
                                       const float* base_hidden, std::size_t len,
                                       int32_t n_embd, int32_t, int32_t,
                                       double, double* out_ortho_cosine,
                                       double* out_applied_norm) {
    if (!specialist_vec || !base_hidden || len == 0 || n_embd <= 0) return -1;
    if (out_ortho_cosine) *out_ortho_cosine = 0.0;
    if (out_applied_norm) *out_applied_norm = 0.5;
    return 0;
}

/* Optional cyber_llama_ext.h v7 mocks. */
int32_t mock_ext_set_loop_config(llama_context* ctx, int32_t mode, int32_t n_loops,
                                 int32_t core_start, int32_t core_end,
                                 float, float, int32_t, int32_t) {
    if (!ctx || mode < 0 || n_loops < 1 || core_end < core_start) return -1;
    return 0;
}
int32_t mock_ext_get_loop_telemetry(llama_context* ctx, int32_t* out_mode,
                                    int32_t* out_n_loops, int32_t* out_core_start,
                                    int32_t* out_core_end, int32_t* out_native_supported,
                                    uint64_t* out_total_core_passes) {
    if (!ctx) return -1;
    if (out_mode) *out_mode = 1;
    if (out_n_loops) *out_n_loops = 2;
    if (out_core_start) *out_core_start = 4;
    if (out_core_end) *out_core_end = 12;
    if (out_native_supported) *out_native_supported = 1;
    if (out_total_core_passes) *out_total_core_passes = 42;
    return 0;
}
int32_t mock_ext_decide_adaptive_depth(double prev_entropy, double prev_flatness,
                                       double prev_margin, int32_t min_loops,
                                       int32_t max_loops, int32_t* out_n_loops) {
    if (!out_n_loops || min_loops < 1 || max_loops < min_loops) return -1;
    const bool hard = (prev_entropy > 1.0) || (prev_flatness > 0.5) || (prev_margin < 0.5);
    *out_n_loops = hard ? max_loops : min_loops;
    return 0;
}
int32_t mock_ext_sample_loop_contrast(const float* logits_deep, const float* logits_shallow,
                                      int32_t n_vocab, double contrast_beta,
                                      double, double, float* out_logits,
                                      double* out_kl, double* out_entropy_after,
                                      int32_t* out_top_changed) {
    if (!logits_deep || !logits_shallow || !out_logits || n_vocab <= 0) return -1;
    int32_t top_d = 0, top_out = 0;
    for (int32_t i = 0; i < n_vocab; ++i) {
        out_logits[i] = static_cast<float>(
            static_cast<double>(logits_deep[i]) +
            contrast_beta * (static_cast<double>(logits_deep[i]) - static_cast<double>(logits_shallow[i])));
        if (logits_deep[i] > logits_deep[top_d]) top_d = i;
        if (out_logits[i] > out_logits[top_out]) top_out = i;
    }
    if (out_kl) *out_kl = 0.08;
    if (out_entropy_after) *out_entropy_after = 0.9;
    if (out_top_changed) *out_top_changed = (top_out != top_d) ? 1 : 0;
    return 0;
}
int32_t mock_ext_compute_vram_parallel_cap(uint64_t model_weights_bytes,
                                           uint64_t vram_free_bytes,
                                           uint32_t active_ctx_len,
                                           uint64_t kv_bytes_per_token,
                                           uint32_t max_parallel_sessions,
                                           uint32_t* out_parallel_cap) {
    if (!out_parallel_cap || max_parallel_sessions == 0) return -1;
    if (vram_free_bytes <= model_weights_bytes || active_ctx_len == 0 || kv_bytes_per_token == 0) {
        *out_parallel_cap = 1;
        return 0;
    }
    const uint64_t headroom = vram_free_bytes - model_weights_bytes;
    const uint64_t kv_per_session = static_cast<uint64_t>(active_ctx_len) * kv_bytes_per_token;
    uint32_t cap = kv_per_session > 0 ? static_cast<uint32_t>(headroom / kv_per_session) : 1u;
    if (cap < 1u) cap = 1u;
    if (cap > max_parallel_sessions) cap = max_parallel_sessions;
    *out_parallel_cap = cap;
    return 0;
}
int32_t mock_ext_check_sleep_window(int32_t quiet_start_hour, int32_t quiet_end_hour,
                                    int32_t force_override, int32_t* out_local_hour,
                                    int32_t* out_in_sleep_window, char* out_reason,
                                    std::size_t out_reason_cap) {
    const int32_t hour = 14;
    const bool in_q = !force_override &&
        (quiet_start_hour > quiet_end_hour
             ? (hour >= quiet_start_hour || hour < quiet_end_hour)
             : (hour >= quiet_start_hour && hour < quiet_end_hour));
    if (out_local_hour) *out_local_hour = hour;
    if (out_in_sleep_window) *out_in_sleep_window = in_q ? 1 : 0;
    if (out_reason && out_reason_cap > 0) {
        std::snprintf(out_reason, out_reason_cap, "%s", in_q ? "sleep-window-active" : "awake");
    }
    return 0;
}

/* Optional cyber_llama_ext.h v8 MPS-KV seam mocks. */
int32_t mock_ext_mps_kv_compress_block(const float* block, uint32_t tokens,
                                       uint32_t dim, const MpsKvParams* params,
                                       uint8_t* dst, std::size_t dst_cap,
                                       std::size_t* out_wire_bytes,
                                       MpsKvStats* out_stats) {
    if (!block || tokens == 0 || dim == 0 || (!dst && dst_cap > 0)) return -1;
    const std::size_t need = 24;
    if (out_wire_bytes) *out_wire_bytes = need;
    if (out_stats) {
        *out_stats = MpsKvStats{};
        out_stats->status = 0;
        out_stats->codec = 1;
        out_stats->tokens = tokens;
        out_stats->dim = dim;
        out_stats->rank_used = params ? params->max_rank : 1u;
        out_stats->rel_frobenius_error = 0.01;
        out_stats->max_rel_error = params ? params->max_rel_error : 0.05;
        out_stats->compression_ratio = 2.0;
        out_stats->raw_bytes = static_cast<uint64_t>(tokens) * dim * sizeof(float);
        out_stats->wire_bytes = need;
    }
    if (!dst) return 0;
    if (dst_cap < need) return -2;
    std::memset(dst, 0xAB, need);
    return 0;
}
int32_t mock_ext_mps_kv_restore_block(const uint8_t* src, std::size_t src_bytes,
                                      float* dst, std::size_t dst_cap_floats,
                                      uint32_t* out_tokens, uint32_t* out_dim,
                                      MpsKvStats* out_stats) {
    if (!src || src_bytes == 0 || !dst) return -1;
    constexpr std::size_t kElems = 4;
    if (dst_cap_floats < kElems) return -2;
    for (std::size_t i = 0; i < kElems; ++i) dst[i] = static_cast<float>(i) + 0.5f;
    if (out_tokens) *out_tokens = 2;
    if (out_dim) *out_dim = 2;
    if (out_stats) {
        *out_stats = MpsKvStats{};
        out_stats->status = 0;
        out_stats->codec = 1;
        out_stats->tokens = 2;
        out_stats->dim = 2;
    }
    return 0;
}
int32_t mock_ext_kv_compress_mps_snapshot(llama_context* ctx, LlamaSeqId,
                                          const MpsKvParams*, uint8_t* dst,
                                          std::size_t dst_cap,
                                          std::size_t* out_wire_bytes,
                                          MpsKvStats*) {
    if (!ctx) return -1;
    if (out_wire_bytes) *out_wire_bytes = 8;
    if (!dst) return dst_cap == 0 ? 0 : -1;
    if (dst_cap < 8) return -2;
    std::memset(dst, 0xCD, 8);
    return 0;
}
int32_t mock_ext_kv_restore_mps_snapshot(llama_context* ctx, LlamaSeqId,
                                         const uint8_t* src, std::size_t src_bytes,
                                         MpsKvStats*) {
    if (!ctx || !src || src_bytes == 0) return -1;
    return 0;
}

DlLlamaApi make_mock_api(MockState* state, bool with_cyber_ext = false,
                         bool with_cyber_ext_v2 = false,
                         bool with_cyber_ext_v3 = false,
                         bool with_cyber_ext_v4 = false,
                         bool with_cyber_ext_v5 = false,
                         bool with_cyber_ext_v6 = false,
                         bool with_cyber_ext_v7 = false,
                         bool with_cyber_ext_v8 = false) {
    g_mock = state;
    DlLlamaApi raw;
    raw.backend_init           = mock_backend_init;
    raw.backend_free           = mock_backend_free;
    raw.model_default_params   = mock_model_default_params;
    raw.context_default_params = mock_context_default_params;
    raw.model_load_from_file   = mock_model_load;
    raw.model_free             = mock_model_free;
    raw.init_from_model        = mock_init_from_model;
    raw.free                   = mock_free;
    raw.supports_gpu_offload   = mock_supports_gpu;
    raw.model_get_vocab        = mock_get_vocab;
    raw.model_n_embd           = mock_n_embd;
    raw.model_n_layer          = mock_n_layer;
    raw.model_rope_type        = mock_rope_type;
    raw.vocab_bos              = mock_vocab_bos;
    raw.batch_init             = mock_batch_init;
    raw.batch_free             = mock_batch_free;
    raw.decode                 = mock_decode;
    raw.set_adapter_cvec       = mock_set_cvec;
    raw.state_seq_get_size     = mock_kv_size;
    raw.state_seq_get_data     = mock_kv_get;
    raw.state_seq_set_data     = mock_kv_set;
    raw.set_embeddings         = mock_set_embeddings;
    raw.get_embeddings_ith     = mock_get_embeddings_ith;
    if (with_cyber_ext) {
        raw.ext_abi_version               = mock_ext_abi_version;
        raw.ext_probe_vulkan_vram         = mock_ext_probe_vulkan_vram;
        raw.ext_eval_soft_prefix_gpu      = mock_ext_eval_soft_prefix_gpu;
        raw.ext_apply_latent_perturbation = mock_ext_apply_latent_perturbation;
        raw.ext_spectral_entropy_logits   = mock_ext_spectral_entropy_logits;
    }
    if (with_cyber_ext_v2) {
        raw.ext_kv_compress_snapshot         = mock_ext_kv_compress_snapshot;
        raw.ext_kv_restore_snapshot          = mock_ext_kv_restore_snapshot;
        raw.ext_kv_health_telemetry          = mock_ext_kv_health_telemetry;
        raw.ext_sample_basin_escape          = mock_ext_sample_basin_escape;
        raw.ext_configure_fast_vulkan_params = mock_ext_configure_fast_vulkan_params;
    }
    if (with_cyber_ext_v3) {
        raw.ext_probe_cpu_ccx_topology   = mock_ext_probe_cpu_ccx_topology;
        raw.ext_apply_ccx_thread_pinning = mock_ext_apply_ccx_thread_pinning;
        raw.ext_configure_hpc_context    = mock_ext_configure_hpc_context;
    }
    if (with_cyber_ext_v4) {
        raw.ext_configure_parallel_hpc  = mock_ext_configure_parallel_hpc;
        raw.ext_fork_shared_prefix      = mock_ext_fork_shared_prefix;
        raw.ext_batched_parallel_decode = mock_ext_batched_parallel_decode;
    }
    if (with_cyber_ext_v5) {
        raw.ext_kv_compress_ckv2        = mock_ext_kv_compress_ckv2;
        raw.ext_kv_restore_ckv2         = mock_ext_kv_restore_ckv2;
        raw.ext_speculative_verify_step = mock_ext_speculative_verify_step;
        raw.ext_parallel_tree_search    = mock_ext_parallel_tree_search;
        raw.ext_latent_think_loop       = mock_ext_latent_think_loop;
        raw.ext_wilson_plaquette_score  = mock_ext_wilson_plaquette_score;
        raw.ext_sample_basin_escape_v2  = mock_ext_sample_basin_escape_v2;
    }
    if (with_cyber_ext_v6) {
        raw.ext_sample_contrastive_mobilize = mock_ext_sample_contrastive_mobilize;
        raw.ext_adaptive_speculative_step   = mock_ext_adaptive_speculative_step;
        raw.ext_apply_orthogonal_cvec       = mock_ext_apply_orthogonal_cvec;
    }
    if (with_cyber_ext_v7) {
        raw.ext_set_loop_config           = mock_ext_set_loop_config;
        raw.ext_get_loop_telemetry        = mock_ext_get_loop_telemetry;
        raw.ext_decide_adaptive_depth     = mock_ext_decide_adaptive_depth;
        raw.ext_sample_loop_contrast      = mock_ext_sample_loop_contrast;
        raw.ext_compute_vram_parallel_cap = mock_ext_compute_vram_parallel_cap;
        raw.ext_check_sleep_window        = mock_ext_check_sleep_window;
    }
    if (with_cyber_ext_v8) {
        raw.ext_mps_kv_compress_block    = mock_ext_mps_kv_compress_block;
        raw.ext_mps_kv_restore_block     = mock_ext_mps_kv_restore_block;
        raw.ext_kv_compress_mps_snapshot = mock_ext_kv_compress_mps_snapshot;
        raw.ext_kv_restore_mps_snapshot  = mock_ext_kv_restore_mps_snapshot;
    }

    DlLlamaApi api;
    CHECK(api.install_mock_for_test(raw, with_cyber_ext ? "mock-cyber-llama" : "mock-libllama"));
    return api;
}

bool has_warning(const std::vector<std::string>& ws, const std::string& needle) {
    for (const auto& w : ws) {
        if (w.find(needle) != std::string::npos) return true;
    }
    return false;
}

void test_missing_lib_honest_nodata() {
    DlLlamaApi api;
    CHECK(!api.loaded());
    CHECK(!api.load("/nonexistent/path/to/libllama_missing.so"));
    CHECK(!api.loaded());
    CHECK(api.error().rfind("NODATA:libllama-unavailable:", 0) == 0);

    /* Unloaded api must fail closed on Tier-A bridge resolution with explicit reason. */
    BridgeExecutor exec(&api);
    BridgeRequest req;
    req.preferred_tier = BridgeTier::TierAWhitebox;
    const BridgeCapabilities caps = exec.resolve(req);
    CHECK(caps.tier == BridgeTier::TierCBlackbox);
    CHECK(caps.downgraded);
    CHECK(caps.downgrade_reason.rfind("NODATA:libllama-unavailable:", 0) == 0);
    CHECK(caps.latent_injection == "NODATA:blackbox-provider");
}

void test_soft_prefix_validation_and_mrope_stride() {
    MockState state;
    state.n_embd = 4;
    state.rope_type = kLlamaRopeTypeMrope;
    state.gpu_offload = false;
    DlLlamaApi api = make_mock_api(&state);
    auto* model = reinterpret_cast<llama_model*>(0x1000);
    auto* ctx   = reinterpret_cast<llama_context*>(0x2000);

    /* Reject k > 64. */
    std::vector<float> big(65 * 4, 0.5f);
    const auto r_cap = decode_segmented_with_soft_prefix(
        api, ctx, model, big.data(), 65, 1.0, {10, 11});
    CHECK(!r_cap.ok);
    CHECK(r_cap.status.find("NODATA:soft-prefix-k-exceeds-cap:") != std::string::npos);

    /* Reject uncalibrated norm ratio (< 0.85 or > 1.15). */
    std::vector<float> tiny(3 * 4, 0.1f); /* L2 norm = 0.2 vs ref = 1.0 */
    const auto r_low = decode_segmented_with_soft_prefix(
        api, ctx, model, tiny.data(), 3, 1.0, {10});
    CHECK(!r_low.ok);
    CHECK(r_low.status.find("NODATA:soft-prefix-norm-out-of-range:") != std::string::npos);

    std::vector<float> huge(3 * 4, 1.0f); /* L2 norm = 2.0 vs ref = 1.0 */
    const auto r_hi = decode_segmented_with_soft_prefix(
        api, ctx, model, huge.data(), 3, 1.0, {10});
    CHECK(!r_hi.ok);
    CHECK(r_hi.status.find("NODATA:soft-prefix-norm-out-of-range:") != std::string::npos);

    /* Valid calibrated soft prefix (each vector L2 = 1.0, ref = 1.0) on M-RoPE model. */
    std::vector<float> ok_embd(3 * 4, 0.5f); /* sqrt(4 * 0.25) = 1.0 */
    SoftPrefixConfig cfg;
    cfg.gpu_offload_active = false;
    const auto r_ok = decode_segmented_with_soft_prefix(
        api, ctx, model, ok_embd.data(), 3, 1.0, {42, 43}, cfg);
    CHECK(r_ok.ok);
    CHECK(r_ok.segments_submitted == 3);
    CHECK(r_ok.n_pos_per_embd == 4);
    CHECK(r_ok.soft_pos_slots == 12); /* 3 * 4 M-RoPE planes */
    CHECK(r_ok.next_pos == 6);        /* 1 (BOS) + 3 (soft) + 2 (prompt) */
    CHECK(has_warning(r_ok.warnings, "NODATA:cpu-embd-nondeterminism-risk"));
    CHECK(has_warning(r_ok.warnings, "MODEL:mrope-pos-stride-enforced:4"));

    /* Verify exact segment ordering and M-RoPE plane layout. */
    CHECK(state.decodes.size() == 3);
    CHECK(state.decodes[0].has_token && !state.decodes[0].has_embd);
    CHECK(state.decodes[0].tokens.size() == 1 && state.decodes[0].tokens[0] == 1);
    CHECK(state.decodes[0].pos.size() == 1 && state.decodes[0].pos[0] == 0);
    CHECK(!state.decodes[1].has_token && state.decodes[1].has_embd);
    CHECK(state.decodes[1].pos.size() == 12);
    CHECK(state.decodes[1].pos[0] == 1 && state.decodes[1].pos[2] == 3);
    CHECK(state.decodes[1].pos[9] == 1 && state.decodes[1].pos[11] == 3);
    CHECK(state.decodes[2].has_token && !state.decodes[2].has_embd);
    CHECK(state.decodes[2].pos.size() == 2 && state.decodes[2].pos[0] == 4 &&
          state.decodes[2].pos[1] == 5);
}

void test_cvec_norm_cap_and_raii_guard() {
    MockState state;
    DlLlamaApi api = make_mock_api(&state);
    auto* ctx = reinterpret_cast<llama_context*>(0x2000);

    /* Oversized vector (norm = 2.0) vs ref_radius = 10.0 => cap = 1.5. */
    std::vector<float> big{1.0f, 1.0f, 1.0f, 1.0f}; /* L2 = 2.0 */
    {
        CvecGuard guard;
        const auto res = apply_steering_cvec(api, ctx, big, 4, 1, 1, 10.0, &guard);
        CHECK(res.ok);
        CHECK(res.clamped);
        CHECK(std::fabs(res.cap_l2_norm - 1.5) < 1e-6);
        CHECK(std::fabs(res.applied_l2_norm - 1.5) < 1e-5);
        CHECK(guard.active());
        CHECK(state.cvec_ptrs.size() == 1 && state.cvec_ptrs[0] != nullptr);
        double sq = 0.0;
        for (float v : state.cvec_values[0]) sq += static_cast<double>(v) * v;
        CHECK(std::sqrt(sq) <= 1.5001);
    }
    /* On scope exit, RAII CvecGuard MUST clear cvec (data == nullptr). */
    CHECK(state.cvec_ptrs.size() == 2);
    CHECK(state.cvec_ptrs[1] == nullptr);

    /* reject_over_cap = true fails closed without calling set_adapter_cvec. */
    CvecGuard rejected_guard;
    const auto rej = apply_steering_cvec(api, ctx, big, 4, 1, 1, 10.0, &rejected_guard, 0.15, true);
    CHECK(!rej.ok);
    CHECK(rej.status.find("NODATA:cvec-norm-exceeds-cap:") != std::string::npos);
    CHECK(!rejected_guard.active());
    CHECK(state.cvec_ptrs.size() == 2);
}

void test_append_only_kv_and_hidden_state() {
    MockState state;
    DlLlamaApi api = make_mock_api(&state);
    auto* ctx = reinterpret_cast<llama_context*>(0x2000);

    AppendOnlyKvCheckpoints store;
    uint64_t id1 = 0;
    std::string err;
    CHECK(store.append_from(api, ctx, 0, &id1, &err));
    CHECK(id1 == 1 && store.size() == 1);

    /* Mutate live KV and capture second snapshot; first remains immutable. */
    state.kv_bytes.push_back(0x99);
    uint64_t id2 = 0;
    CHECK(store.append_from(api, ctx, 0, &id2, &err));
    CHECK(id2 == 2 && store.size() == 2);

    /* Restore snapshot 1 into seq 1. */
    CHECK(store.restore(api, ctx, id1, 1, &err));
    CHECK(state.restored_kv.size() == 8);

    /* Tamper check fails closed. */
    KvSeqCheckpoint tampered = *store.find(id1);
    tampered.bytes[0] ^= 0xFF;
    CHECK(!restore_seq_kv(api, ctx, tampered, 1, &err));
    CHECK(err == "EIntegrity:kv-checkpoint-sha-mismatch");

    /* Hidden state extraction. */
    std::vector<float> h;
    CHECK(extract_hidden_state(api, ctx, -1, 4, &h, &err));
    CHECK(state.embeddings_enabled);
    CHECK(state.last_embd_index == -1);
    CHECK(h.size() == 4 && std::fabs(h[0] - 0.25f) < 1e-6f);
}

void test_bridge_tiers_and_slots() {
    MockState state;
    state.gpu_offload = true;
    DlLlamaApi api = make_mock_api(&state);
    BridgeExecutor exec(&api, 2);

    /* Tier-A available. */
    BridgeRequest req_a;
    req_a.preferred_tier = BridgeTier::TierAWhitebox;
    req_a.gpu_offload_active = true;
    const auto caps_a = exec.resolve(req_a);
    CHECK(caps_a.tier == BridgeTier::TierAWhitebox);
    CHECK(!caps_a.downgraded);
    CHECK(caps_a.supports_cvec && caps_a.supports_hidden_extract);
    CHECK(caps_a.gpu_offload_active);

    /* Tier-B graybox with embeddings, GBNF, logit_bias, slots. */
    BridgeRequest req_b;
    req_b.preferred_tier = BridgeTier::TierBGraybox;
    req_b.base_url = "http://127.0.0.1:1234";
    req_b.server_supports_embeddings = true;
    req_b.server_supports_gbnf = true;
    req_b.server_supports_logit_bias = true;
    req_b.server_supports_slots = true;
    const auto caps_b = exec.resolve(req_b);
    CHECK(caps_b.tier == BridgeTier::TierBGraybox);
    CHECK(caps_b.embedding_endpoint == "http://127.0.0.1:1234/v1/embeddings");
    CHECK(caps_b.supports_gbnf && caps_b.supports_logit_bias && caps_b.supports_kv_slots);
    CHECK(caps_b.latent_injection == "NODATA:tier-b-http-only");

    /* KvSlotRegistry LRU recycling. */
    CHECK(exec.kv_slots().assign("k0", "sha0") == 0);
    CHECK(exec.kv_slots().assign("k1", "sha1") == 1);
    CHECK(exec.kv_slots().assign("k0", "sha0b") == 0); /* touches k0 */
    CHECK(exec.kv_slots().assign("k2", "sha2") == 1);  /* evicts k1 */
    CHECK(exec.kv_slots().find("k1") == nullptr);
    CHECK(exec.kv_slots().find("k2") != nullptr);

    /* Tier-C black-box invariant certificate. */
    BridgeRequest req_c;
    req_c.preferred_tier = BridgeTier::TierCBlackbox;
    req_c.invariant_certificate_id = "cert-abc";
    const auto caps_c = exec.resolve(req_c);
    CHECK(caps_c.tier == BridgeTier::TierCBlackbox);
    CHECK(caps_c.latent_injection == "NODATA:blackbox-provider");
    CHECK(caps_c.supports_invariant_cert && caps_c.invariant_certificate_id == "cert-abc");
    const std::string json = exec.describe_json(caps_c);
    CHECK(json.find("\"tier\":\"TIER_C_BLACKBOX\"") != std::string::npos);
    CHECK(json.find("\"latent_injection\":\"NODATA:blackbox-provider\"") != std::string::npos);

    /* Missing Tier-A downgrades explicitly to Tier-B when graybox URL present. */
    DlLlamaApi empty_api;
    BridgeExecutor degraded(&empty_api);
    BridgeRequest req_ab = req_b;
    req_ab.preferred_tier = BridgeTier::TierAWhitebox;
    const auto caps_ab = degraded.resolve(req_ab);
    CHECK(caps_ab.tier == BridgeTier::TierBGraybox);
    CHECK(caps_ab.downgraded);
    CHECK(caps_ab.downgrade_reason.rfind("NODATA:libllama-unavailable:", 0) == 0);
}

void test_cyber_ext_optional_hooks_on_off() {
    MockState state_off;
    DlLlamaApi api_off = make_mock_api(&state_off, false);
    CHECK(api_off.loaded());
    CHECK(api_off.all_required_bound());
    CHECK(!api_off.has_cyber_ext());
    CHECK(api_off.ext_abi_version == nullptr);
    CHECK(api_off.ext_apply_latent_perturbation == nullptr);

    MockState state_on;
    DlLlamaApi api_on = make_mock_api(&state_on, true);
    CHECK(api_on.loaded());
    CHECK(api_on.all_required_bound());
    CHECK(api_on.has_cyber_ext());
    CHECK(api_on.ext_abi_version() == 1);
    uint64_t total = 0, free_b = 0;
    CHECK(api_on.ext_probe_vulkan_vram(&total, &free_b) == 0);
    CHECK(total == state_on.ext_vram_total && free_b == state_on.ext_vram_free);
}

void test_noisy_coconut_consensus_differential() {
    auto* ctx = reinterpret_cast<llama_context*>(0x2000);

    /* Ext ON + consistent hidden state -> high agreement, not low_confidence. */
    MockState s_on;
    s_on.hidden = {0.5f, 0.5f, 0.5f, 0.5f};
    s_on.hidden_mode = 0;
    s_on.ext_entropy_value = 0.42;
    DlLlamaApi api_on = make_mock_api(&s_on, true);
    NoisyCoconutConsensusConfig cfg;
    cfg.k_samples = 4;
    cfg.ref_radius = 2.0;
    cfg.noise_scale = 0.50; /* deliberately above 0.15 cap */
    const auto r_on = run_noisy_coconut_consensus(api_on, ctx, 4, cfg);
    CHECK(r_on.ok);
    CHECK(r_on.used_cyber_ext);
    CHECK(r_on.used_ext_entropy);
    CHECK(r_on.samples_run == 4);
    CHECK(r_on.max_perturbation_norm <= 0.15 * 2.0 + 1e-5);
    CHECK(r_on.pairwise_agreement > 0.99);
    CHECK(std::fabs(r_on.mean_entropy - 0.42) < 1e-6);
    CHECK(!r_on.low_confidence);
    CHECK(r_on.status == "MODEL:noisy-coconut-consensus-ok");
    /* Every perturbation must be paired with an RAII nullptr clear. */
    CHECK(s_on.ext_perturb_ptrs.size() == 8);
    CHECK(s_on.ext_perturb_ptrs.back() == nullptr);
    CHECK(s_on.ext_entropy_calls == 4);

    /* Ext OFF -> fallback to set_adapter_cvec with explicit warning. */
    MockState s_off;
    s_off.hidden = {0.5f, 0.5f, 0.5f, 0.5f};
    DlLlamaApi api_off = make_mock_api(&s_off, false);
    const auto r_off = run_noisy_coconut_consensus(api_off, ctx, 4, cfg);
    CHECK(r_off.ok);
    CHECK(!r_off.used_cyber_ext);
    CHECK(!r_off.used_ext_entropy);
    CHECK(has_warning(r_off.warnings, "MODEL:noisy-coconut-fallback-cvec"));
    CHECK(s_off.cvec_ptrs.size() == 8);
    CHECK(s_off.cvec_ptrs.back() == nullptr);

    /* Divergent hidden states -> consensus collapses, abstains with low_confidence. */
    MockState s_div;
    s_div.hidden_mode = 1;
    DlLlamaApi api_div = make_mock_api(&s_div, true);
    const auto r_div = run_noisy_coconut_consensus(api_div, ctx, 4, cfg);
    CHECK(r_div.ok);
    CHECK(r_div.low_confidence);
    CHECK(r_div.pairwise_agreement < cfg.agreement_threshold);
    CHECK(r_div.status == "NODATA:noisy-coconut-consensus-collapsed");

    /* k_samples > 8 is capped to 8; k_samples == 0 fails closed. */
    cfg.k_samples = 12;
    MockState s_cap;
    s_cap.hidden = {0.5f, 0.5f, 0.5f, 0.5f};
    DlLlamaApi api_cap = make_mock_api(&s_cap, false);
    const auto r_cap = run_noisy_coconut_consensus(api_cap, ctx, 4, cfg);
    CHECK(r_cap.ok && r_cap.samples_run == 8);
    CHECK(has_warning(r_cap.warnings, "MODEL:noisy-coconut-k-capped:8"));

    cfg.k_samples = 0;
    const auto r_zero = run_noisy_coconut_consensus(api_cap, ctx, 4, cfg);
    CHECK(!r_zero.ok);
    CHECK(r_zero.status == "NODATA:noisy-coconut-invalid-k");
}

void test_recursive_latent_refinement_differential() {
    auto* ctx = reinterpret_cast<llama_context*>(0x2000);
    const std::vector<float> init{1.0f, 1.0f, 1.0f, 1.0f}; /* RMS = 1.0 */

    /* max_depth == 0 acts as flat control with zero perturbation calls. */
    MockState s_flat;
    DlLlamaApi api_flat = make_mock_api(&s_flat, true);
    RecursiveLatentConfig flat_cfg;
    flat_cfg.max_depth = 0;
    const auto r_flat = run_recursive_latent_refinement(api_flat, ctx, 4, init, flat_cfg);
    CHECK(r_flat.ok);
    CHECK(r_flat.flat_control);
    CHECK(r_flat.steps_executed == 0);
    CHECK(r_flat.final_state == init);
    CHECK(r_flat.status == "MODEL:recursive-latent-flat-control");
    CHECK(s_flat.ext_perturb_ptrs.empty());

    /* Contractive loop (max_depth = 3) moves state with rho < 1.0 and RAII clears. */
    MockState s_conv;
    s_conv.hidden_mode = 2;
    s_conv.hidden_target = {1.0f, 1.0f, 1.0f, 1.0f};
    DlLlamaApi api_conv = make_mock_api(&s_conv, true);
    RecursiveLatentConfig conv_cfg;
    conv_cfg.max_depth = 3;
    conv_cfg.tol = 1e-4;
    const auto r_conv = run_recursive_latent_refinement(api_conv, ctx, 4, init, conv_cfg);
    CHECK(r_conv.ok);
    CHECK(!r_conv.flat_control);
    CHECK(r_conv.used_cyber_ext);
    CHECK(!r_conv.aborted_non_contractive);
    CHECK(r_conv.steps_executed == 3);
    CHECK(!r_conv.step_rhos.empty());
    for (double rho : r_conv.step_rhos) CHECK(rho < 1.0);
    CHECK(r_conv.final_rms_ratio >= 0.85 && r_conv.final_rms_ratio <= 1.15);
    CHECK(s_conv.ext_perturb_ptrs.size() == 6);
    CHECK(s_conv.ext_perturb_ptrs.back() == nullptr);

    /* Ext OFF fallback uses set_adapter_cvec with explicit warning. */
    MockState s_off;
    s_off.hidden_mode = 2;
    s_off.hidden_target = {1.0f, 1.0f, 1.0f, 1.0f};
    DlLlamaApi api_off = make_mock_api(&s_off, false);
    const auto r_off = run_recursive_latent_refinement(api_off, ctx, 4, init, conv_cfg);
    CHECK(r_off.ok && !r_off.used_cyber_ext);
    CHECK(has_warning(r_off.warnings, "MODEL:recursive-latent-fallback-cvec"));
    CHECK(s_off.cvec_ptrs.back() == nullptr);

    /* Non-contractive expanding loop aborts cleanly with rho >= 1.0. */
    MockState s_div;
    s_div.hidden_mode = 3;
    s_div.hidden_target = {1.0f, 1.0f, 1.0f, 1.0f};
    DlLlamaApi api_div = make_mock_api(&s_div, true);
    RecursiveLatentConfig div_cfg;
    div_cfg.max_depth = 4;
    div_cfg.tol = 1e-6;
    const auto r_div = run_recursive_latent_refinement(api_div, ctx, 4, init, div_cfg);
    CHECK(r_div.ok);
    CHECK(r_div.aborted_non_contractive);
    CHECK(!r_div.converged);
    CHECK(r_div.last_rho >= 1.0);
    CHECK(r_div.status == "NODATA:recursive-latent-non-contractive");
    CHECK(s_div.ext_perturb_ptrs.back() == nullptr);

    /* Uncalibrated initial RMS outside [0.85, 1.15] fails closed. */
    const std::vector<float> bad_init{0.2f, 0.2f, 0.2f, 0.2f};
    const auto r_bad = run_recursive_latent_refinement(api_flat, ctx, 4, bad_init, conv_cfg);
    CHECK(!r_bad.ok);
    CHECK(r_bad.status.find("NODATA:recursive-latent-rms-out-of-range:") != std::string::npos);

    /* max_depth > 4 is capped to 4 with warning. */
    MockState s_cap;
    s_cap.hidden_mode = 2;
    s_cap.hidden_target = {1.0f, 1.0f, 1.0f, 1.0f};
    DlLlamaApi api_cap = make_mock_api(&s_cap, true);
    conv_cfg.max_depth = 9;
    const auto r_cap = run_recursive_latent_refinement(api_cap, ctx, 4, init, conv_cfg);
    CHECK(r_cap.ok && r_cap.steps_executed == 4);
    CHECK(has_warning(r_cap.warnings, "MODEL:recursive-latent-depth-capped:4"));
}

void test_cyber_ext_v2_optional_hooks_and_kv_snapshots() {
    auto* ctx = reinterpret_cast<llama_context*>(0x2000);

    /* Stock libllama (no v1, no v2): fails closed with typed NODATA. */
    MockState s_stock;
    DlLlamaApi api_stock = make_mock_api(&s_stock, false, false);
    CHECK(api_stock.loaded());
    CHECK(!api_stock.has_cyber_ext());
    CHECK(!api_stock.has_cyber_ext_v2());
    const auto comp_missing = compress_kv_snapshot(api_stock, ctx, 0);
    CHECK(!comp_missing.ok);
    CHECK(comp_missing.status == "NODATA:cyber-ext-v2-unavailable");
    std::string err;
    CHECK(!restore_kv_snapshot(api_stock, ctx, 1, {0xCA, 0xFE}, &err));
    CHECK(err == "NODATA:cyber-ext-v2-unavailable");

    /* v1-only cyber-llama: has_cyber_ext() stays true, has_cyber_ext_v2() is false. */
    MockState s_v1;
    DlLlamaApi api_v1 = make_mock_api(&s_v1, true, false);
    CHECK(api_v1.has_cyber_ext());
    CHECK(!api_v1.has_cyber_ext_v2());

    /* v2 cyber-llama: compress (two-pass probe + fill), restore, tamper rejection. */
    MockState s_v2;
    DlLlamaApi api_v2_orig = make_mock_api(&s_v2, true, true);
    CHECK(api_v2_orig.has_cyber_ext());
    CHECK(api_v2_orig.has_cyber_ext_v2());

    /* Verify move ctor + move assignment preserve all v2 function pointers. */
    DlLlamaApi api_v2_moved(std::move(api_v2_orig));
    CHECK(!api_v2_orig.has_cyber_ext_v2());
    CHECK(api_v2_moved.has_cyber_ext_v2());
    DlLlamaApi api_v2;
    api_v2 = std::move(api_v2_moved);
    CHECK(!api_v2_moved.has_cyber_ext_v2());
    CHECK(api_v2.has_cyber_ext_v2());

    const auto comp = compress_kv_snapshot(api_v2, ctx, 0);
    CHECK(comp.ok);
    CHECK(comp.status == "MODEL:kv-compressed-snapshot-ok");
    CHECK(s_v2.ext_v2_compress_calls == 2); /* probe + fill */
    CHECK(comp.compressed_bytes == s_v2.ext_v2_compressed);
    CHECK(comp.raw_bytes == 24);
    CHECK(std::fabs(comp.compression_ratio - 4.0) < 1e-6);
    CHECK(comp.sha256.size() == 64);

    /* Intact restore succeeds. */
    CHECK(restore_kv_snapshot(api_v2, ctx, 2, comp.compressed_bytes, &err));
    CHECK(err.empty());
    CHECK(s_v2.ext_v2_restored == comp.compressed_bytes);

    /* Single-byte tamper fails closed. */
    std::vector<uint8_t> tampered = comp.compressed_bytes;
    tampered[2] ^= 0xFF;
    CHECK(!restore_kv_snapshot(api_v2, ctx, 2, tampered, &err));
    CHECK(err.rfind("ELlama:ext-kv-restore:", 0) == 0);

    /* Empty buffer and null handle fail closed. */
    CHECK(!restore_kv_snapshot(api_v2, ctx, 2, {}, &err));
    CHECK(err == "NODATA:kv-restore-empty");
    CHECK(!restore_kv_snapshot(api_v2, nullptr, 2, comp.compressed_bytes, &err));
    CHECK(err == "NODATA:kv-restore-null-handle");
    const auto comp_null = compress_kv_snapshot(api_v2, nullptr, 0);
    CHECK(!comp_null.ok && comp_null.status == "NODATA:kv-compress-null-handle");

    /* Health telemetry & fast Vulkan params hooks. */
    uint32_t n_ctx = 0;
    uint64_t state_b = 0, vram_t = 0, vram_f = 0;
    int32_t fa_active = 0;
    CHECK(api_v2.ext_kv_health_telemetry(ctx, &n_ctx, &state_b, &vram_t, &vram_f, &fa_active) == 0);
    CHECK(n_ctx == 65536 && state_b == 123456 && fa_active == 1);
    CHECK(vram_t == s_v2.ext_v2_vram_total && vram_f == s_v2.ext_v2_vram_free);

    LlamaContextParams cparams{};
    CHECK(api_v2.ext_configure_fast_vulkan_params(&cparams, 32768, 1024, 1) == 0);
    CHECK(s_v2.ext_v2_vulkan_calls == 1 && s_v2.ext_v2_last_use_q8 == 1);
    CHECK(cparams.n_ctx == 32768 && cparams.n_batch == 1024 && cparams.flash_attn_type == 1);
    CHECK(cparams.type_k == 8 && cparams.type_v == 8);
}

void test_basin_escape_v2_and_cpu_fallback() {
    /* Pure-C++ fallback (no v2 hook): trapped vs diffuse + dedup + error paths. */
    MockState s_fb;
    DlLlamaApi api_fb = make_mock_api(&s_fb, false, false);

    std::vector<float> trapped{10.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    const auto r_trap = apply_basin_escape_sampling(
        api_fb, trapped.data(), static_cast<int32_t>(trapped.size()),
        {0, 0, 0}, {3}, {1.0f}, 10.0, 1.0);
    CHECK(r_trap.ok);
    CHECK(r_trap.source == "harness_cpu_fallback");
    CHECK(r_trap.basin_trap_detected);
    CHECK(r_trap.status == "MODEL:basin-escape-applied");
    CHECK(r_trap.entropy_after > r_trap.entropy_before + 1.0);
    CHECK(std::fabs(trapped[0] - 0.0f) < 1e-5f); /* dedup: penalized once by 10.0 */
    CHECK(std::fabs(trapped[3] - 1.0f) < 1e-5f);

    std::vector<float> diffuse{0.1f, 0.2f, 0.0f, 0.15f, 0.05f, 0.12f, 0.08f, 0.18f};
    const std::vector<float> diffuse_orig = diffuse;
    const auto r_diff = apply_basin_escape_sampling(
        api_fb, diffuse.data(), static_cast<int32_t>(diffuse.size()),
        {0, 1}, {3}, {1.0f}, 10.0, 1.0);
    CHECK(r_diff.ok);
    CHECK(r_diff.source == "harness_cpu_fallback");
    CHECK(!r_diff.basin_trap_detected);
    CHECK(r_diff.status == "MODEL:basin-escape-no-trap");
    CHECK(diffuse == diffuse_orig);
    CHECK(std::fabs(r_diff.entropy_after - r_diff.entropy_before) < 1e-12);

    /* Fail-closed validation checks. */
    const auto r_null = apply_basin_escape_sampling(api_fb, nullptr, 8, {}, {}, {});
    CHECK(!r_null.ok && r_null.status == "NODATA:basin-escape-invalid-args");
    std::vector<float> bad_logits{0.0f, NAN, 0.0f, 0.0f};
    const auto r_nan = apply_basin_escape_sampling(api_fb, bad_logits.data(), 4, {}, {}, {});
    CHECK(!r_nan.ok && r_nan.status == "NODATA:basin-escape-nonfinite-logits");
    std::vector<float> ok_logits{1.0f, 1.0f, 1.0f, 1.0f};
    const auto r_mismatch = apply_basin_escape_sampling(
        api_fb, ok_logits.data(), 4, {}, {1, 2}, {0.5f});
    CHECK(!r_mismatch.ok && r_mismatch.status == "NODATA:basin-escape-bridge-mismatch");
    const auto r_neg = apply_basin_escape_sampling(
        api_fb, ok_logits.data(), 4, {}, {}, {}, -1.0, 0.5);
    CHECK(!r_neg.ok && r_neg.status == "NODATA:basin-escape-invalid-params");

    /* v2 hook active: tags source == "cyber_llama_ext_v2" and delegates. */
    MockState s_v2;
    DlLlamaApi api_v2 = make_mock_api(&s_v2, true, true);
    std::vector<float> trapped_v2{10.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    const auto rv2_trap = apply_basin_escape_sampling(
        api_v2, trapped_v2.data(), static_cast<int32_t>(trapped_v2.size()),
        {0}, {2}, {1.0f}, 10.0, 1.5);
    CHECK(rv2_trap.ok);
    CHECK(rv2_trap.source == "cyber_llama_ext_v2");
    CHECK(rv2_trap.basin_trap_detected);
    CHECK(rv2_trap.entropy_after > rv2_trap.entropy_before + 1.0);
    CHECK(s_v2.ext_v2_basin_calls == 1);

    std::vector<float> diffuse_v2 = diffuse_orig;
    const auto rv2_diff = apply_basin_escape_sampling(
        api_v2, diffuse_v2.data(), static_cast<int32_t>(diffuse_v2.size()),
        {0}, {2}, {1.0f}, 10.0, 1.5);
    CHECK(rv2_diff.ok);
    CHECK(rv2_diff.source == "cyber_llama_ext_v2");
    CHECK(!rv2_diff.basin_trap_detected);
    CHECK(s_v2.ext_v2_basin_calls == 2);
}

void test_cyber_ext_v3_v4_v5_optional_hooks() {
    auto* ctx = reinterpret_cast<llama_context*>(0x2000);

    /* Absent on stock libllama and v2-only libllama. */
    MockState s_stock;
    DlLlamaApi api_stock = make_mock_api(&s_stock, false, false, false, false, false);
    CHECK(!api_stock.has_cyber_ext_v3());
    CHECK(!api_stock.has_cyber_ext_v4());
    CHECK(!api_stock.has_cyber_ext_v5());
    CHECK(api_stock.ext_probe_cpu_ccx_topology == nullptr);
    CHECK(api_stock.ext_fork_shared_prefix == nullptr);
    CHECK(api_stock.ext_sample_basin_escape_v2 == nullptr);

    MockState s_v2;
    DlLlamaApi api_v2 = make_mock_api(&s_v2, true, true, false, false, false);
    CHECK(api_v2.has_cyber_ext_v2());
    CHECK(!api_v2.has_cyber_ext_v3());
    CHECK(!api_v2.has_cyber_ext_v4());
    CHECK(!api_v2.has_cyber_ext_v5());

    /* v3 only. */
    MockState s_v3;
    DlLlamaApi api_v3 = make_mock_api(&s_v3, true, true, true, false, false);
    CHECK(api_v3.all_required_bound());
    CHECK(api_v3.has_cyber_ext_v3());
    CHECK(!api_v3.has_cyber_ext_v4());
    CHECK(!api_v3.has_cyber_ext_v5());
    uint32_t phys = 0, logical = 0, ccx = 0, l3 = 0, pinned = 0;
    CHECK(api_v3.ext_probe_cpu_ccx_topology(&phys, &logical, &ccx, &l3) == 0);
    CHECK(phys == 8 && logical == 16 && ccx == 2 && l3 == 8192);
    CHECK(api_v3.ext_apply_ccx_thread_pinning(0, &pinned) == 0 && pinned == 4);
    LlamaContextParams cp3{};
    CHECK(api_v3.ext_configure_hpc_context(&cp3, 32768, 1024, 512, 1, 1, 4) == 0);
    CHECK(cp3.n_ctx == 32768 && cp3.n_threads == 4 && cp3.flash_attn_type == 1);

    /* v4 only (on top of v1-v3). */
    MockState s_v4;
    DlLlamaApi api_v4 = make_mock_api(&s_v4, true, true, true, true, false);
    CHECK(api_v4.has_cyber_ext_v3());
    CHECK(api_v4.has_cyber_ext_v4());
    CHECK(!api_v4.has_cyber_ext_v5());
    LlamaContextParams cp4{};
    CHECK(api_v4.ext_configure_parallel_hpc(&cp4, 65536, 1024, 512, 4, 1, 1, 1, 0, 4) == 0);
    CHECK(cp4.n_seq_max == 4 && cp4.kv_unified && !cp4.swa_full);
    CHECK(api_v4.ext_fork_shared_prefix(ctx, 0, 1, 0, 16) == 0);
    CHECK(api_v4.ext_fork_shared_prefix(ctx, 0, 0, 0, 16) != 0);
    const LlamaSeqId seqs[2] = {0, 1};
    const LlamaToken toks[2] = {10, 11};
    const LlamaPos poss[2] = {16, 16};
    CHECK(api_v4.ext_batched_parallel_decode(ctx, seqs, toks, poss, 2) == 0);

    /* v5 (all v1-v5) + move ctor / move assign / unload clearing. */
    MockState s_v5;
    DlLlamaApi api_v5_orig = make_mock_api(&s_v5, true, true, true, true, true);
    CHECK(api_v5_orig.has_cyber_ext_v3());
    CHECK(api_v5_orig.has_cyber_ext_v4());
    CHECK(api_v5_orig.has_cyber_ext_v5());

    DlLlamaApi api_v5_moved(std::move(api_v5_orig));
    CHECK(!api_v5_orig.has_cyber_ext_v5());
    CHECK(api_v5_moved.has_cyber_ext_v3());
    CHECK(api_v5_moved.has_cyber_ext_v4());
    CHECK(api_v5_moved.has_cyber_ext_v5());

    DlLlamaApi api_v5;
    api_v5 = std::move(api_v5_moved);
    CHECK(!api_v5_moved.has_cyber_ext_v5());
    CHECK(api_v5.has_cyber_ext_v5());

    std::size_t comp_b = 0, raw_b = 0;
    double ratio = 0.0;
    uint32_t cksum = 0;
    uint8_t dummy_buf[4] = {1, 2, 3, 4};
    CHECK(api_v5.ext_kv_compress_ckv2(ctx, 0, dummy_buf, sizeof(dummy_buf), &comp_b, &raw_b, &ratio, &cksum) == 0);
    CHECK(comp_b == 16 && raw_b == 64 && cksum == 0x12345678u);
    CHECK(api_v5.ext_kv_restore_ckv2(ctx, 1, dummy_buf, sizeof(dummy_buf)) == 0);

    LlamaToken draft[2] = {42, 43}, acc[2]{}, bonus = 0;
    int32_t n_acc = 0;
    CHECK(api_v5.ext_speculative_verify_step(ctx, 0, 10, draft, 2, acc, &n_acc, &bonus) == 0);
    CHECK(n_acc == 1 && acc[0] == 42 && bonus == 7);

    int32_t best_idx = -1, path_len = 0;
    double best_score = 0.0;
    LlamaToken best_path[2]{};
    CHECK(api_v5.ext_parallel_tree_search(ctx, 0, 10, draft, 2, 1, &best_idx, &best_score, best_path, &path_len) == 0);
    CHECK(best_idx == 0 && path_len == 1 && std::fabs(best_score - 0.75) < 1e-9);

    float vec[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    double final_delta = 0.0, re = 0.0, phase = 0.0;
    int32_t steps_taken = 0;
    CHECK(api_v5.ext_latent_think_loop(ctx, vec, 4, 0, 1, 3, 0, 1e-3, &final_delta, &steps_taken) == 0);
    CHECK(steps_taken == 1);
    CHECK(api_v5.ext_wilson_plaquette_score(vec, vec, vec, vec, 4, &re, &phase) == 0);
    CHECK(std::fabs(re - 1.0) < 1e-9 && std::fabs(phase) < 1e-9);

    double hb = 0.0, ha = 0.0, flat = 0.0, tscore = 0.0;
    int32_t trap = 0;
    CHECK(api_v5.ext_sample_basin_escape_v2(vec, 4, draft, 2, draft, vec, 2, 0.5, 0.5, 1.0, &hb, &ha, &flat, &tscore, &trap) == 0);
    CHECK(trap == 1 && ha > hb);

    /* Partial table (one missing v5 symbol) reports has_cyber_ext_v5() == false. */
    api_v5.ext_wilson_plaquette_score = nullptr;
    CHECK(!api_v5.has_cyber_ext_v5());

    /* unload() clears all v3/v4/v5 pointers. */
    api_v5.unload();
    CHECK(!api_v5.has_cyber_ext_v3());
    CHECK(!api_v5.has_cyber_ext_v4());
    CHECK(!api_v5.has_cyber_ext_v5());
    CHECK(!api_v5.has_cyber_ext_v6());
    CHECK(api_v5.ext_probe_cpu_ccx_topology == nullptr);
    CHECK(api_v5.ext_configure_parallel_hpc == nullptr);
    CHECK(api_v5.ext_sample_basin_escape_v2 == nullptr);
    CHECK(api_v5.ext_sample_contrastive_mobilize == nullptr);
    CHECK(api_v5.ext_adaptive_speculative_step == nullptr);
    CHECK(api_v5.ext_apply_orthogonal_cvec == nullptr);
}

void test_cyber_ext_v6_optional_hooks() {
    auto* ctx = reinterpret_cast<llama_context*>(0x2000);

    /* Absent on stock libllama and v5-only libllama. */
    MockState s_stock;
    DlLlamaApi api_stock = make_mock_api(&s_stock, false, false, false, false, false, false);
    CHECK(!api_stock.has_cyber_ext_v6());
    CHECK(api_stock.ext_sample_contrastive_mobilize == nullptr);
    CHECK(api_stock.ext_adaptive_speculative_step == nullptr);
    CHECK(api_stock.ext_apply_orthogonal_cvec == nullptr);

    MockState s_v5;
    DlLlamaApi api_v5 = make_mock_api(&s_v5, true, true, true, true, true, false);
    CHECK(api_v5.has_cyber_ext_v5());
    CHECK(!api_v5.has_cyber_ext_v6());

    /* v6 (all v1-v6) + move ctor / move assign / invocation / unload clearing. */
    MockState s_v6;
    DlLlamaApi api_v6_orig = make_mock_api(&s_v6, true, true, true, true, true, true);
    CHECK(api_v6_orig.all_required_bound());
    CHECK(api_v6_orig.has_cyber_ext_v5());
    CHECK(api_v6_orig.has_cyber_ext_v6());

    DlLlamaApi api_v6_moved(std::move(api_v6_orig));
    CHECK(!api_v6_orig.has_cyber_ext_v6());
    CHECK(api_v6_moved.has_cyber_ext_v6());

    DlLlamaApi api_v6;
    api_v6 = std::move(api_v6_moved);
    CHECK(!api_v6_moved.has_cyber_ext_v6());
    CHECK(api_v6.has_cyber_ext_v6());

    float logits_main[4]  = {3.0f, 1.0f, 0.5f, 0.0f};
    const float logits_basin[4] = {2.5f, 0.2f, 0.1f, 0.0f};
    const LlamaToken banned[1] = {0};
    double kl_div = 0.0, entropy_after = 0.0;
    int32_t masked = 0;
    CHECK(api_v6.ext_sample_contrastive_mobilize(
              logits_main, logits_basin, 4, banned, 1, 1.5, 0.01, 0.5,
              &kl_div, &entropy_after, &masked) == 0);
    CHECK(masked == 1);
    CHECK(std::isinf(logits_main[0]) && logits_main[0] < 0.0f);
    CHECK(std::fabs(kl_div - 0.125) < 1e-9 && std::fabs(entropy_after - 0.25) < 1e-9);

    const LlamaToken history[2] = {11, 12};
    LlamaToken out_tokens[4]{};
    int32_t adaptive_k = 2, n_emitted = 0, n_drafted = 0, n_accepted = 0;
    CHECK(api_v6.ext_adaptive_speculative_step(
              ctx, 0, 8, history, 2, 4, &adaptive_k, out_tokens, &n_emitted, &n_drafted, &n_accepted) == 0);
    CHECK(adaptive_k == 4 && n_emitted == 1 && out_tokens[0] == 11 && n_drafted == 4 && n_accepted == 3);

    const float specialist[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float base_hidden[4] = {0.0f, 1.0f, 0.0f, 0.0f};
    double ortho_cosine = 1.0, applied_norm = 0.0;
    CHECK(api_v6.ext_apply_orthogonal_cvec(
              ctx, specialist, base_hidden, 4, 4, 0, 1, 0.5, &ortho_cosine, &applied_norm) == 0);
    CHECK(std::fabs(ortho_cosine) < 1e-9 && std::fabs(applied_norm - 0.5) < 1e-9);

    /* Partial table (one missing v6 symbol) reports has_cyber_ext_v6() == false. */
    api_v6.ext_apply_orthogonal_cvec = nullptr;
    CHECK(!api_v6.has_cyber_ext_v6());

    /* unload() clears all v6 pointers. */
    api_v6.unload();
    CHECK(!api_v6.has_cyber_ext_v6());
    CHECK(api_v6.ext_sample_contrastive_mobilize == nullptr);
    CHECK(api_v6.ext_adaptive_speculative_step == nullptr);
    CHECK(api_v6.ext_apply_orthogonal_cvec == nullptr);
}

void test_cyber_ext_v7_optional_hooks_and_abi_gate() {
    auto* ctx = reinterpret_cast<llama_context*>(0x2000);

    /* Compile-time exact C signature alignment checks matching cyber-llama ABI v7. */
    static_assert(std::is_same_v<
        decltype(&DlLlamaApi::ext_set_loop_config),
        int32_t (*DlLlamaApi::*)(llama_context*, int32_t, int32_t, int32_t, int32_t,
                                 float, float, int32_t, int32_t)>);
    static_assert(std::is_same_v<
        decltype(&DlLlamaApi::ext_get_loop_telemetry),
        int32_t (*DlLlamaApi::*)(llama_context*, int32_t*, int32_t*, int32_t*,
                                 int32_t*, int32_t*, uint64_t*)>);
    static_assert(std::is_same_v<
        decltype(&DlLlamaApi::ext_decide_adaptive_depth),
        int32_t (*DlLlamaApi::*)(double, double, double, int32_t, int32_t, int32_t*)>);
    static_assert(std::is_same_v<
        decltype(&DlLlamaApi::ext_sample_loop_contrast),
        int32_t (*DlLlamaApi::*)(const float*, const float*, int32_t, double, double,
                                 double, float*, double*, double*, int32_t*)>);
    static_assert(std::is_same_v<
        decltype(&DlLlamaApi::ext_compute_vram_parallel_cap),
        int32_t (*DlLlamaApi::*)(uint64_t, uint64_t, uint32_t, uint64_t, uint32_t, uint32_t*)>);
    static_assert(std::is_same_v<
        decltype(&DlLlamaApi::ext_check_sleep_window),
        int32_t (*DlLlamaApi::*)(int32_t, int32_t, int32_t, int32_t*, int32_t*,
                                 char*, std::size_t)>);

    /* Absent on stock and v6-only libllama. */
    MockState s_stock;
    s_stock.ext_abi = 6;
    DlLlamaApi api_stock = make_mock_api(&s_stock, false, false, false, false, false, false, false);
    CHECK(!api_stock.has_cyber_ext_v7());
    CHECK(api_stock.ext_set_loop_config == nullptr);
    CHECK(api_stock.ext_check_sleep_window == nullptr);
    char reason[64]{};
    int32_t lh = -1, in_sw = -1;
    CHECK(api_stock.check_sleep_window(21, 9, 0, &lh, &in_sw, reason, sizeof(reason)) == -1);
    CHECK(std::strcmp(reason, "NODATA:cyber-ext-v7-unavailable") == 0);

    /* ABI v6 with all 6 v7 symbols present must STILL fail closed! */
    MockState s_abi6;
    s_abi6.ext_abi = 6;
    DlLlamaApi api_abi6 = make_mock_api(&s_abi6, true, true, true, true, true, true, true);
    CHECK(api_abi6.has_cyber_ext_v6());
    CHECK(!api_abi6.has_cyber_ext_v7());
    int32_t out_n = 0;
    CHECK(api_abi6.decide_adaptive_depth(2.0, 0.8, 0.1, 1, 4, &out_n) == -1);
    CHECK(api_abi6.set_loop_config(ctx, 1, 2, 4, 12, 0.5f, 0.9f, 1, 0) == -1);
    std::memset(reason, 0, sizeof(reason));
    CHECK(api_abi6.check_sleep_window(21, 9, 0, &lh, &in_sw, reason, sizeof(reason)) == -1);
    CHECK(std::strcmp(reason, "NODATA:cyber-ext-v7-unavailable") == 0);

    /* ABI v7 with all 6 symbols present: move ctor/assign + all wrappers work. */
    MockState s_v7;
    s_v7.ext_abi = 7;
    DlLlamaApi api_v7_orig = make_mock_api(&s_v7, true, true, true, true, true, true, true);
    CHECK(api_v7_orig.all_required_bound());
    CHECK(api_v7_orig.has_cyber_ext_v6());
    CHECK(api_v7_orig.has_cyber_ext_v7());

    DlLlamaApi api_v7_moved(std::move(api_v7_orig));
    CHECK(!api_v7_orig.has_cyber_ext_v7());
    CHECK(api_v7_moved.has_cyber_ext_v7());

    DlLlamaApi api_v7;
    api_v7 = std::move(api_v7_moved);
    CHECK(!api_v7_moved.has_cyber_ext_v7());
    CHECK(api_v7.has_cyber_ext_v7());

    CHECK(api_v7.set_loop_config(ctx, 1, 2, 4, 12, 0.5f, 0.9f, 1, 0) == 0);
    int32_t mode = 0, n_loops = 0, c0 = 0, c1 = 0, native = 0;
    uint64_t passes = 0;
    CHECK(api_v7.get_loop_telemetry(ctx, &mode, &n_loops, &c0, &c1, &native, &passes) == 0);
    CHECK(mode == 1 && n_loops == 2 && c0 == 4 && c1 == 12 && native == 1 && passes == 42);

    int32_t easy_l = 0, hard_l = 0;
    CHECK(api_v7.decide_adaptive_depth(0.1, 0.05, 5.0, 1, 4, &easy_l) == 0);
    CHECK(api_v7.decide_adaptive_depth(3.0, 0.85, 0.05, 1, 4, &hard_l) == 0);
    CHECK(hard_l > easy_l);

    const float deep[4] = {1.0f, 3.0f, 0.2f, 0.0f};
    const float shallow[4] = {2.0f, 1.5f, 0.2f, 0.0f};
    float out_l[4]{};
    double kl = 0.0, ent = 0.0;
    int32_t top_chg = 0;
    CHECK(api_v7.sample_loop_contrast(deep, shallow, 4, 0.5, 0.1, 1.0, out_l, &kl, &ent, &top_chg) == 0);
    CHECK(std::isfinite(kl) && std::isfinite(ent));

    uint32_t cap = 0;
    CHECK(api_v7.compute_vram_parallel_cap(
              5ULL << 30, 7ULL << 30, 8192u, 65536ULL, 4u, &cap) == 0);
    CHECK(cap >= 1u && cap <= 4u);

    std::memset(reason, 0, sizeof(reason));
    CHECK(api_v7.check_sleep_window(21, 9, 0, &lh, &in_sw, reason, sizeof(reason)) == 0);
    CHECK(lh == 14 && in_sw == 0 && std::strcmp(reason, "awake") == 0);

    /* Partial table (one missing v7 symbol) fails closed. */
    api_v7.ext_check_sleep_window = nullptr;
    CHECK(!api_v7.has_cyber_ext_v7());
    CHECK(api_v7.decide_adaptive_depth(2.0, 0.8, 0.1, 1, 4, &out_n) == -1);

    /* unload() clears all v7 pointers. */
    api_v7.unload();
    CHECK(!api_v7.has_cyber_ext_v7());
    CHECK(api_v7.ext_set_loop_config == nullptr);
    CHECK(api_v7.ext_get_loop_telemetry == nullptr);
    CHECK(api_v7.ext_decide_adaptive_depth == nullptr);
    CHECK(api_v7.ext_sample_loop_contrast == nullptr);
    CHECK(api_v7.ext_compute_vram_parallel_cap == nullptr);
    CHECK(api_v7.ext_check_sleep_window == nullptr);
}

void test_cyber_ext_v8_mps_kv_seam_and_abi_gate() {
    auto* ctx = reinterpret_cast<llama_context*>(0x3000);

    /* Exact C signature alignment with cyber_llama_ext.h v8. */
    static_assert(std::is_same_v<
        decltype(&DlLlamaApi::ext_mps_kv_compress_block),
        int32_t (*DlLlamaApi::*)(const float*, uint32_t, uint32_t,
                                 const MpsKvParams*, uint8_t*, std::size_t,
                                 std::size_t*, MpsKvStats*)>);
    static_assert(std::is_same_v<
        decltype(&DlLlamaApi::ext_mps_kv_restore_block),
        int32_t (*DlLlamaApi::*)(const uint8_t*, std::size_t, float*, std::size_t,
                                 uint32_t*, uint32_t*, MpsKvStats*)>);
    static_assert(std::is_same_v<
        decltype(&DlLlamaApi::ext_kv_compress_mps_snapshot),
        int32_t (*DlLlamaApi::*)(llama_context*, LlamaSeqId, const MpsKvParams*,
                                 uint8_t*, std::size_t, std::size_t*, MpsKvStats*)>);
    static_assert(std::is_same_v<
        decltype(&DlLlamaApi::ext_kv_restore_mps_snapshot),
        int32_t (*DlLlamaApi::*)(llama_context*, LlamaSeqId, const uint8_t*,
                                 std::size_t, MpsKvStats*)>);

    /* Frozen ABI v8 layout mirrors the documented C structs. */
    static_assert(sizeof(MpsKvParams) == 64);
    static_assert(sizeof(MpsKvStats) == 80);
    static_assert(offsetof(MpsKvParams, max_rel_error) == 8);
    static_assert(offsetof(MpsKvParams, seed) == 16);
    static_assert(offsetof(MpsKvParams, dim) == 24);
    static_assert(offsetof(MpsKvParams, min_compression_ratio) == 48);
    static_assert(offsetof(MpsKvStats, tokens) == 16);
    static_assert(offsetof(MpsKvStats, rel_frobenius_error) == 40);
    static_assert(offsetof(MpsKvStats, raw_bytes) == 64);

    /* Absent on a v7 library even if pointers were populated. */
    MockState s_v7;
    s_v7.ext_abi = 7;
    DlLlamaApi api_v7 = make_mock_api(&s_v7, true, true, true, true, true, true,
                                     true, true);
    CHECK(!api_v7.has_cyber_ext_v8());
    const float block[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    CHECK(api_v7.mps_kv_compress_block(block, 2, 2, nullptr, nullptr, 0,
                                       nullptr, nullptr) == -1);

    /* ABI v8 with all 4 symbols: gate opens, wrappers delegate. */
    MockState s_v8;
    s_v8.ext_abi = 8;
    DlLlamaApi api_v8_orig = make_mock_api(&s_v8, true, true, true, true, true,
                                          true, true, true);
    CHECK(api_v8_orig.has_cyber_ext_v7()); /* v8 preserves the v7 contract */
    CHECK(api_v8_orig.has_cyber_ext_v8());
    CHECK(api_v8_orig.ext_symbol_count() == 36);

    /* Move ctor / move assignment preserve and clear the v8 pointers. */
    DlLlamaApi api_v8_moved(std::move(api_v8_orig));
    CHECK(!api_v8_orig.has_cyber_ext_v8());
    CHECK(api_v8_moved.has_cyber_ext_v8());
    DlLlamaApi api_v8;
    api_v8 = std::move(api_v8_moved);
    CHECK(!api_v8_moved.has_cyber_ext_v8());
    CHECK(api_v8.has_cyber_ext_v8());

    std::size_t wire_bytes = 0;
    MpsKvStats stats;
    CHECK(api_v8.mps_kv_compress_block(block, 2, 2, nullptr, nullptr, 0,
                                       &wire_bytes, &stats) == 0);
    CHECK(wire_bytes == 24);
    CHECK(stats.codec == 1);
    CHECK(stats.tokens == 2 && stats.dim == 2);
    std::vector<uint8_t> wire(wire_bytes, 0);
    CHECK(api_v8.mps_kv_compress_block(block, 2, 2, nullptr, wire.data(),
                                       wire.size(), &wire_bytes, &stats) == 0);
    CHECK(wire[0] == 0xAB);

    std::vector<float> restored(4, 0.0f);
    uint32_t out_tokens = 0;
    uint32_t out_dim = 0;
    CHECK(api_v8.mps_kv_restore_block(wire.data(), wire.size(), restored.data(),
                                      restored.size(), &out_tokens, &out_dim,
                                      &stats) == 0);
    CHECK(out_tokens == 2 && out_dim == 2);
    CHECK(restored[0] == 0.5f && restored[3] == 3.5f);

    CHECK(api_v8.kv_compress_mps_snapshot(ctx, 0, nullptr, nullptr, 0,
                                          &wire_bytes, nullptr) == 0);
    CHECK(wire_bytes == 8);
    CHECK(api_v8.kv_restore_mps_snapshot(ctx, 0, wire.data(), 8, nullptr) == 0);

    /* Fail-closed negatives: null context, undersized buffer, missing args. */
    CHECK(api_v8.kv_compress_mps_snapshot(nullptr, 0, nullptr, nullptr, 0,
                                          nullptr, nullptr) == -1);
    CHECK(api_v8.kv_restore_mps_snapshot(nullptr, 0, wire.data(), 8, nullptr) == -1);
    CHECK(api_v8.kv_restore_mps_snapshot(ctx, 0, nullptr, 0, nullptr) == -1);
    const uint8_t tiny_dst[2] = {0, 0};
    CHECK(api_v8.kv_compress_mps_snapshot(ctx, 0, nullptr,
                                          const_cast<uint8_t*>(tiny_dst), 2,
                                          nullptr, nullptr) == -2);

    /* Partial table (one missing v8 symbol) fails closed. */
    api_v8.ext_kv_restore_mps_snapshot = nullptr;
    CHECK(!api_v8.has_cyber_ext_v8());
    CHECK(api_v8.kv_compress_mps_snapshot(ctx, 0, nullptr, nullptr, 0,
                                          &wire_bytes, nullptr) == -1);

    /* unload() clears every v8 pointer. */
    api_v8.unload();
    CHECK(!api_v8.has_cyber_ext_v8());
    CHECK(api_v8.ext_mps_kv_compress_block == nullptr);
    CHECK(api_v8.ext_mps_kv_restore_block == nullptr);
    CHECK(api_v8.ext_kv_compress_mps_snapshot == nullptr);
    CHECK(api_v8.ext_kv_restore_mps_snapshot == nullptr);
    CHECK(api_v8.ext_symbol_count() == 0);
}

void test_in_process_inference_probe() {
    /* 1. dlopen-only build: no llama_* model-execution symbol is linked into
     *    the process, so the probe must say linked=false with the typed
     *    NODATA reason - never a pass. */
    const InProcessInferenceProbe p = in_process_inference_probe();
    CHECK(!p.linked);
    CHECK(libllama_linked_in_process() == p.linked);
    CHECK(p.status == "NODATA:in-process-inference-not-linked");
    CHECK(p.probed_symbol_count == 23);
    CHECK(p.linked == (p.linked_symbol_count == p.probed_symbol_count));
    CHECK(p.status == (p.linked ? "MODEL:in-process-inference-linked"
                                : "NODATA:in-process-inference-not-linked"));
    CHECK(p.evidence_sha256.size() == 64);
    const std::string json = p.to_json();
    CHECK(json.find("\"probe\":\"in-process-inference\"") != std::string::npos);
    CHECK(json.find("\"linked\":false") != std::string::npos);
    CHECK(json.find("\"status\":\"NODATA:in-process-inference-not-linked\"") != std::string::npos);

    /* 2. Determinism: repeated probes are byte-identical (JSON + evidence SHA). */
    const InProcessInferenceProbe p2 = in_process_inference_probe();
    CHECK(p.to_json() == p2.to_json());
    CHECK(p.evidence_sha256 == p2.evidence_sha256);
    CHECK(p.evidence_payload() == p2.evidence_payload());

    /* 3. Evidence SHA binds the observed payload; any tamper changes it. */
    CHECK(p.evidence_sha256 == cyber::core::sha256_hex(p.evidence_payload()));
    InProcessInferenceProbe tampered = p;
    tampered.bridge_ext_symbol_count += 1;
    CHECK(cyber::core::sha256_hex(tampered.evidence_payload()) != p.evidence_sha256);
    tampered = p;
    tampered.linked = true; /* forged pass must not keep the honest SHA */
    CHECK(cyber::core::sha256_hex(tampered.evidence_payload()) != p.evidence_sha256);
    CHECK(!p.linked); /* copies never mutate the original */

    /* 4. dlopen-missing explicit path: typed NODATA, no fake availability. */
    const InProcessInferenceProbe missing =
        in_process_inference_probe(nullptr, "/nonexistent/r70/libllama_missing.so");
    CHECK(!missing.linked);
    CHECK(!missing.bridge_available);
    CHECK(missing.bridge_abi_version == -1);
    CHECK(!missing.bridge_abi_v7);
    CHECK(missing.bridge_required_symbol_count == 0);
    CHECK(missing.bridge_ext_symbol_count == 0);
    CHECK(missing.bridge_error.rfind("NODATA:libllama-unavailable:", 0) == 0);
    CHECK(missing.status == "NODATA:in-process-inference-not-linked");
    CHECK(missing.evidence_sha256.size() == 64);

    /* 5. dlopen-present (real libllama if found): report ABI version and
     *    symbol counts honestly. An ABI v7 bridge must expose the full
     *    32-symbol ext surface; dlopen success never implies linked=true. */
    if (p.bridge_available) {
        CHECK(!p.bridge_path.empty());
        CHECK(p.bridge_required_symbol_count >= 1);
        CHECK(p.bridge_required_symbol_count <= 23);
        CHECK(p.bridge_ext_symbol_count <= 36);
        if (p.bridge_abi_version >= 8) {
            CHECK(p.bridge_ext_symbol_count == 36);
            CHECK(p.bridge_abi_v7);
        } else if (p.bridge_abi_version >= 7) {
            CHECK(p.bridge_ext_symbol_count == 32);
            CHECK(p.bridge_abi_v7);
        }
        CHECK(!p.linked);
    }

    /* 6. Supplied loaded bridge (mock, full v7 ext surface): reports ABI v7
     *    and 32 ext symbols, but is still not in-process linkage. */
    MockState s_v7;
    s_v7.ext_abi = 7;
    DlLlamaApi api_v7 = make_mock_api(&s_v7, true, true, true, true, true, true, true);
    const InProcessInferenceProbe mock_probe = in_process_inference_probe(&api_v7);
    CHECK(mock_probe.bridge_available);
    CHECK(mock_probe.bridge_abi_version == 7);
    CHECK(mock_probe.bridge_abi_v7);
    CHECK(mock_probe.bridge_ext_symbol_count == 32);
    CHECK(mock_probe.bridge_required_symbol_count == 23);
    CHECK(!mock_probe.linked);
    CHECK(mock_probe.status == "NODATA:in-process-inference-not-linked");

    /* 6b. Supplied loaded bridge (mock, full v8 ext surface): ABI v8 and 36
     *     ext symbols are reported, still without in-process linkage. */
    MockState s_v8;
    s_v8.ext_abi = 8;
    DlLlamaApi api_v8 = make_mock_api(&s_v8, true, true, true, true, true, true,
                                     true, true);
    const InProcessInferenceProbe mock_probe_v8 = in_process_inference_probe(&api_v8);
    CHECK(mock_probe_v8.bridge_available);
    CHECK(mock_probe_v8.bridge_abi_version == 8);
    CHECK(mock_probe_v8.bridge_abi_v7);
    CHECK(mock_probe_v8.bridge_ext_symbol_count == 36);
    CHECK(mock_probe_v8.bridge_required_symbol_count == 23);
    CHECK(!mock_probe_v8.linked);

    /* 7. Supplied unloaded bridge: its typed error is surfaced verbatim. */
    DlLlamaApi unloaded_api;
    const InProcessInferenceProbe unloaded_probe = in_process_inference_probe(&unloaded_api);
    CHECK(!unloaded_probe.bridge_available);
    CHECK(unloaded_probe.bridge_error == unloaded_api.error());
    CHECK(unloaded_probe.bridge_error.rfind("NODATA:", 0) == 0);
    CHECK(!unloaded_probe.linked);

    /* 8. No secrets: unrelated environment secrets never reach the output. */
    setenv("CYBER_R70_TEST_SECRET", "sk-r70-secret-value", 1);
    const InProcessInferenceProbe p_ns = in_process_inference_probe();
    CHECK(p_ns.to_json().find("sk-r70-secret-value") == std::string::npos);
    CHECK(p_ns.evidence_payload().find("sk-r70-secret-value") == std::string::npos);
    unsetenv("CYBER_R70_TEST_SECRET");

    /* 9. Bridge status output carries the probe (no capability ID change).
     * Re-point the mock dispatcher at the v7 state: later mocks install their
     * own state, and mock_ext_abi_version() reads it through g_mock. */
    g_mock = &s_v7;
    BridgeExecutor exec(&api_v7);
    BridgeRequest req;
    req.preferred_tier = BridgeTier::TierAWhitebox;
    const BridgeCapabilities caps = exec.resolve(req);
    CHECK(caps.tier == BridgeTier::TierAWhitebox);
    CHECK(!caps.inproc_probe.linked);
    CHECK(caps.inproc_probe.status == "NODATA:in-process-inference-not-linked");
    CHECK(caps.inproc_probe.evidence_sha256 == mock_probe.evidence_sha256);
    const std::string caps_json = exec.describe_json(caps);
    CHECK(caps_json.find("\"tier\":\"TIER_A_WHITEBOX\"") != std::string::npos);
    CHECK(caps_json.find("\"inproc_probe\":{\"probe\":\"in-process-inference\"") !=
          std::string::npos);
    CHECK(caps_json.find("\"evidence_sha256\":\"" + caps.inproc_probe.evidence_sha256 + "\"") !=
          std::string::npos);
}

} // namespace

int main() {
    test_missing_lib_honest_nodata();
    test_soft_prefix_validation_and_mrope_stride();
    test_cvec_norm_cap_and_raii_guard();
    test_append_only_kv_and_hidden_state();
    test_bridge_tiers_and_slots();
    test_cyber_ext_optional_hooks_on_off();
    test_noisy_coconut_consensus_differential();
    test_recursive_latent_refinement_differential();
    test_cyber_ext_v2_optional_hooks_and_kv_snapshots();
    test_basin_escape_v2_and_cpu_fallback();
    test_cyber_ext_v3_v4_v5_optional_hooks();
    test_cyber_ext_v6_optional_hooks();
    test_cyber_ext_v7_optional_hooks_and_abi_gate();
    test_cyber_ext_v8_mps_kv_seam_and_abi_gate();
    test_in_process_inference_probe();

    if (g_fail != 0) {
        std::cerr << "\n" << g_fail << " llama-bridge check(s) failed ("
                  << g_checks << " checks)\n";
        return 1;
    }
    std::cout << "\nALL LLAMA BRIDGE TESTS PASSED (" << g_checks << " checks)\n";
    return 0;
}
