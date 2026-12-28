#pragma once

// Plan 37 S1 - Custom llama.cpp Sampler Callback Seam (C-ABI mirror).
//
// The seam is a thin, allocation-free sampler that can be inserted into a
// llama.cpp sampler chain exactly like a built-in sampler.  The harness never
// includes llama headers; the ABI structs below mirror llama.h (sampler
// interface v1) field-for-field and are locked with static_asserts.
//
// Exact seam instructions (no upstream weights or llama.cpp sources change):
//   1. In the host that links libllama, obtain the mirrored iface:
//          const CyberLlamaSamplerIface* iface = cyber_sampler_seam_iface();
//   2. Create the context once per sequence (init-time allocation only):
//          CyberLlamaSampler* s = cyber_sampler_seam_create(&cfg);
//   3. Wrap it with llama.cpp's own factory (the mirrored structs are
//      layout-compatible with llama_sampler / llama_sampler_i):
//          llama_sampler* ls = llama_sampler_init(
//              reinterpret_cast<const llama_sampler_i*>(iface),
//              reinterpret_cast<llama_sampler_context_t>(s));
//   4. Insert it into the chain before the final selector:
//          llama_sampler_chain_add(chain, ls);
//   5. Per token, arm the optional inputs (grammar mask, provider logprobs,
//      Landau (z,v) filter, allocation probe, A7 overrides) through
//          cyber_sampler_seam_arm(s, &token_input);
//      then run the chain; the seam's apply() reads cur_p in place.
//   6. Read telemetry with cyber_sampler_seam_last_result(s).
// When libllama is not present in the process, cyber_sampler_seam_host_probe()
// returns "NODATA:llama-sampler-unavailable" and nothing is claimed.
//
// Hot path (apply/accept): zero heap allocation by construction - every step
// is in-place over the caller's llama_token_data_array (std::sort/nth_element
// are in-place; no vector/string/stream is touched), and the result carries a
// string literal `reason`, never std::string.
//
// The pre-registered per-token budget is kSamplerSeamBudgetMs = 2.0 ms
// (Plan 37 REQ-37-16).  A callback that exceeds it, or whose host-provided
// allocation probe advances, trips "RED:sampler-budget-or-alloc".
//
// A7 e-stop: the seam drives the real cyber::frontier::SequentialEdfl
// empirical-Bernstein e-process with accepted-token probabilities.  Provider
// logprobs (or the softmax p computed by this seam) are required; absent
// logprobs are typed "NODATA:logprobs-absent" and never advance the state.
// The A7 override can force-continue after a stop or force-stop early; both
// are recorded, never silently applied.

#include "cyber/frontier_planner.hpp"  // A7 SequentialEdfl (public Plan 37 API)

#include <cstddef>
#include <cstdint>

namespace cyber::frontier {

// Pre-registered budget (Plan 37 REQ-37-16), milliseconds per token.
inline constexpr double kSamplerSeamBudgetMs = 2.0;
// Candidate cap is not needed: the seam operates in place on the host array.

// ---------------------------------------------------------------------------
// llama.h ABI mirrors (sampler interface v1, token data array).
// ---------------------------------------------------------------------------

using CyberLlamaToken = std::int32_t;

struct CyberLlamaTokenData {
    CyberLlamaToken id;
    float logit;
    float p;
};

struct CyberLlamaTokenDataArray {
    CyberLlamaTokenData* data;
    std::size_t size;
    bool sorted;
};

struct CyberLlamaSampler;
using CyberLlamaSamplerContext = void*;

struct CyberLlamaSamplerIface {
    const char* (*name)(const CyberLlamaSampler*);
    void (*accept)(CyberLlamaSampler*, CyberLlamaToken);
    void (*apply)(CyberLlamaSampler*, CyberLlamaTokenDataArray*);
    void (*reset)(CyberLlamaSampler*);
    void (*clone)(const CyberLlamaSampler*, CyberLlamaSampler*);
    void (*free)(CyberLlamaSampler*);
};

struct CyberLlamaSampler {
    const CyberLlamaSamplerIface* iface;
    CyberLlamaSamplerContext ctx;
};

static_assert(sizeof(CyberLlamaTokenData) == 12,
              "llama_token_data mirror must stay {int32,float,float}");
static_assert(offsetof(CyberLlamaTokenData, p) == 8,
              "llama_token_data.p offset");
static_assert(sizeof(CyberLlamaSampler) == 2 * sizeof(void*),
              "llama_sampler mirror must stay {iface,ctx}");
static_assert(offsetof(CyberLlamaSampler, ctx) == sizeof(void*),
              "llama_sampler.ctx offset");

// ---------------------------------------------------------------------------
// Seam configuration, per-token input and telemetry.
// ---------------------------------------------------------------------------

struct CyberSamplerSeamConfig {
    double budget_ms = kSamplerSeamBudgetMs;
    bool enable_grammar_mask = true;
    bool enable_top_k = false;
    bool enable_top_p = false;
    bool enable_min_p = false;
    bool enable_a7_estop = false;
    std::uint32_t top_k = 0;      // 0 => keep every candidate
    float top_p = 1.0f;
    float min_p = 0.0f;
    float temperature = 1.0f;     // applied before softmax
    double a7_mu0 = 0.5;          // null boundary for the accepted-token p
    double a7_alpha = 0.05;       // Ville threshold 1/alpha
};

// Optional per-token inputs, armed by the host before the chain applies the
// sampler.  The seam stores the pointers; it never copies or owns them.
struct CyberSamplerSeamTokenInput {
    const std::uint32_t* grammar_mask = nullptr;  // bitset, token allowed iff set
    std::size_t grammar_mask_words = 0;
    const float* token_logprobs = nullptr;        // natural log, <= 0 (optional)
    std::size_t n_logprobs = 0;
    // Pluggable logit filter, e.g. Plan 34/37 K2 Landau (z,v).  Runs in place
    // over the AoS candidate array (stride-1 access to logit per entry).
    void (*logit_filter)(void* ctx, CyberLlamaTokenData* data, std::size_t size,
                         std::int32_t n_past) = nullptr;
    void* logit_filter_ctx = nullptr;
    std::int32_t n_past = 0;
    // Host allocation probe (returns a monotonic allocation count).  When set,
    // any advance across apply() trips the RED budget/alloc guard.
    std::uint64_t (*alloc_probe)(void* ctx) = nullptr;
    void* alloc_probe_ctx = nullptr;
    bool a7_override_continue = false;  // ignore an existing A7 stop
    bool a7_override_stop = false;      // force an A7 stop this token
};

struct CyberSamplerSeamResult {
    bool ok = false;
    const char* reason = "NODATA:not-run";  // literal, never allocated
    std::uint32_t tokens_in = 0;
    std::uint32_t tokens_kept = 0;
    std::uint32_t tokens_masked = 0;
    double elapsed_ms = 0.0;
    bool budget_ok = true;
    bool alloc_ok = true;
    bool a7_stopped = false;
    bool a7_ever_stopped = false;
    bool a7_override_applied = false;
    std::uint32_t a7_observed = 0;
    double a7_e_value = 1.0;
    const char* a7_reason = "NODATA:a7-disabled";  // literal, never allocated
};

struct CyberSamplerSeamHostProbe {
    bool llama_sampler_present = false;
    const char* status = "NODATA:llama-sampler-unavailable";
};

// ---------------------------------------------------------------------------
// C++ seam object (also reachable through the C ABI below).
// ---------------------------------------------------------------------------

class SamplerSeam {
public:
    explicit SamplerSeam(const CyberSamplerSeamConfig& cfg = {}) noexcept;
    ~SamplerSeam() = default;
    SamplerSeam(const SamplerSeam&) = delete;
    SamplerSeam& operator=(const SamplerSeam&) = delete;

    // Arms the optional per-token inputs (pointers are borrowed, not owned).
    void arm(const CyberSamplerSeamTokenInput& in) noexcept;
    void disarm() noexcept;

    // In-place llama.cpp sampler apply().  Never allocates.
    void apply(CyberLlamaTokenDataArray* cur_p) noexcept;

    // llama.cpp sampler accept(): feeds the accepted token probability into
    // the A7 e-process when enabled.
    void accept(CyberLlamaToken token) noexcept;

    void reset() noexcept;

    const CyberSamplerSeamConfig& config() const noexcept { return cfg_; }
    const CyberSamplerSeamResult& last_result() const noexcept { return last_; }
    const SequentialEdfl& a7() const noexcept { return edfl_; }

private:
    CyberSamplerSeamConfig cfg_;
    CyberSamplerSeamTokenInput in_{};
    CyberSamplerSeamResult last_{};
    SequentialEdfl edfl_;
    CyberLlamaTokenDataArray* last_cur_p_ = nullptr;
};

// ---------------------------------------------------------------------------
// C ABI (extern "C" so the symbols are callable from llama.cpp hosts).
// ---------------------------------------------------------------------------

extern "C" {

// Static iface mirror; layout-compatible with llama_sampler_i.
const CyberLlamaSamplerIface* cyber_sampler_seam_iface() noexcept;

// Init-time allocation (never on the token hot path).
CyberLlamaSampler* cyber_sampler_seam_create(const CyberSamplerSeamConfig* cfg) noexcept;
void cyber_sampler_seam_destroy(CyberLlamaSampler* s) noexcept;

// Arms the optional inputs for the next apply().
void cyber_sampler_seam_arm(CyberLlamaSampler* s,
                           const CyberSamplerSeamTokenInput* in) noexcept;

// Telemetry of the last apply()/accept() (pointer owned by the seam).
const CyberSamplerSeamResult* cyber_sampler_seam_last_result(
    const CyberLlamaSampler* s) noexcept;

// Probes the process for a real llama.cpp sampler symbol (dlopen-free,
// RTLD_DEFAULT).  Typed NODATA when absent.
CyberSamplerSeamHostProbe cyber_sampler_seam_host_probe() noexcept;

} // extern "C"

} // namespace cyber::frontier
