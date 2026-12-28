// Plan 37 S1 - custom llama.cpp sampler callback seam.
//
// Zero-allocation token hot path: every operation is in-place over the
// caller's llama_token_data_array (std::sort / std::nth_element are in-place),
// and every reason string is a literal.  See the header for the exact seam
// instructions and the pre-registered 2 ms budget.

#include "cyber/frontier_sampler_seam.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <limits>
#include <new>

#if defined(__unix__) || defined(__APPLE__)
#include <dlfcn.h>
#endif

namespace cyber::frontier {

namespace {

using Clock = std::chrono::steady_clock;

double ms_since(Clock::time_point t0) noexcept {
    const auto dt = Clock::now() - t0;
    return std::chrono::duration<double, std::milli>(dt).count();
}

const char* seam_name(const CyberLlamaSampler* s) noexcept {
    (void)s;
    return "cyber-sampler-seam";
}

void seam_accept(CyberLlamaSampler* s, CyberLlamaToken token) noexcept {
    if (s == nullptr || s->ctx == nullptr) return;
    static_cast<SamplerSeam*>(s->ctx)->accept(token);
}

void seam_apply(CyberLlamaSampler* s, CyberLlamaTokenDataArray* cur_p) noexcept {
    if (s == nullptr || s->ctx == nullptr) return;
    static_cast<SamplerSeam*>(s->ctx)->apply(cur_p);
}

void seam_reset(CyberLlamaSampler* s) noexcept {
    if (s == nullptr || s->ctx == nullptr) return;
    static_cast<SamplerSeam*>(s->ctx)->reset();
}

void seam_clone(const CyberLlamaSampler* src, CyberLlamaSampler* dst) noexcept {
    if (src == nullptr || dst == nullptr || src->ctx == nullptr) return;
    const auto* origin = static_cast<const SamplerSeam*>(src->ctx);
    // clone() runs at chain-construction time, never in the token loop.
    dst->ctx = new (std::nothrow) SamplerSeam(origin->config());
}

void seam_free(CyberLlamaSampler* s) noexcept {
    if (s == nullptr) return;
    delete static_cast<SamplerSeam*>(s->ctx);
    s->ctx = nullptr;
}

const CyberLlamaSamplerIface kSeamIface{
    &seam_name, &seam_accept, &seam_apply, &seam_reset, &seam_clone, &seam_free,
};

bool is_finite_logit(float v) noexcept { return std::isfinite(v); }

} // namespace

SamplerSeam::SamplerSeam(const CyberSamplerSeamConfig& cfg) noexcept
    : cfg_(cfg),
      edfl_(SequentialEdflConfig{cfg.a7_mu0, cfg.a7_alpha, 0.5, 100.0, true}) {}

void SamplerSeam::arm(const CyberSamplerSeamTokenInput& in) noexcept { in_ = in; }

void SamplerSeam::disarm() noexcept { in_ = CyberSamplerSeamTokenInput{}; }

void SamplerSeam::reset() noexcept {
    edfl_.reset();
    last_ = CyberSamplerSeamResult{};
    last_cur_p_ = nullptr;
}

void SamplerSeam::apply(CyberLlamaTokenDataArray* cur_p) noexcept {
    last_ = CyberSamplerSeamResult{};
    last_cur_p_ = cur_p;
    if (cur_p == nullptr || cur_p->data == nullptr || cur_p->size == 0) {
        last_.reason = "NODATA:no-candidates";
        return;
    }
    if (!(cfg_.temperature > 0.0f) || !std::isfinite(cfg_.temperature)) {
        last_.reason = "NODATA:invalid-temperature";
        return;
    }
    const std::uint64_t alloc_before =
        in_.alloc_probe != nullptr ? in_.alloc_probe(in_.alloc_probe_ctx) : 0;
    const Clock::time_point t0 = Clock::now();
    const char* nodata = nullptr;

    const std::uint32_t n = static_cast<std::uint32_t>(
        std::min<std::size_t>(cur_p->size, std::numeric_limits<std::uint32_t>::max()));
    last_.tokens_in = n;

    // 1. Grammar / CodeShield mask (fail closed: a short mask is not applied at
    //    all and is reported, so the caller can fall back to its own mask).
    if (cfg_.enable_grammar_mask && in_.grammar_mask != nullptr) {
        const std::size_t need = (static_cast<std::size_t>(n) + 31u) / 32u;
        if (in_.grammar_mask_words < need) {
            nodata = "NODATA:grammar-mask-too-short";
        } else {
            std::uint32_t masked = 0;
            for (std::uint32_t i = 0; i < n; ++i) {
                const std::uint32_t word = in_.grammar_mask[i >> 5u];
                if ((word >> (i & 31u)) & 1u) continue;
                cur_p->data[i].logit = -std::numeric_limits<float>::infinity();
                ++masked;
            }
            last_.tokens_masked = masked;
        }
    }

    // 2. Pluggable logit filter (K2 Landau (z,v), e-process shaping, ...).
    if (nodata == nullptr && in_.logit_filter != nullptr) {
        in_.logit_filter(in_.logit_filter_ctx, cur_p->data, cur_p->size, in_.n_past);
    }

    // 3. Optional truncation + softmax over the (possibly masked) candidates.
    const bool need_sort = cfg_.enable_top_p || cfg_.enable_min_p ||
                           (cfg_.enable_top_k && cfg_.top_k > 0);
    if (need_sort) {
        const auto desc = [](const CyberLlamaTokenData& a,
                             const CyberLlamaTokenData& b) {
            return a.logit > b.logit;
        };
        if (cfg_.enable_top_k && cfg_.top_k > 0 && cfg_.top_k < cur_p->size) {
            std::nth_element(cur_p->data, cur_p->data + cfg_.top_k,
                             cur_p->data + cur_p->size, desc);
            cur_p->size = cfg_.top_k;
        }
        std::sort(cur_p->data, cur_p->data + cur_p->size, desc);
        cur_p->sorted = true;
    }

    if (cfg_.temperature != 1.0f) {
        const float inv_t = 1.0f / cfg_.temperature;
        for (std::size_t i = 0; i < cur_p->size; ++i) {
            cur_p->data[i].logit *= inv_t;
        }
    }

    // Softmax (and therefore the p field) is only computed when a consumer
    // needs it: nucleus truncation or the A7 e-process.  A pure filter pass
    // stays O(V) with no exp and no p writes.
    const bool need_p = cfg_.enable_top_p || cfg_.enable_min_p || cfg_.enable_a7_estop;
    if (need_p) {
        float max_logit = -std::numeric_limits<float>::infinity();
        for (std::size_t i = 0; i < cur_p->size; ++i) {
            if (is_finite_logit(cur_p->data[i].logit)) {
                max_logit = std::max(max_logit, cur_p->data[i].logit);
            }
        }
        if (!std::isfinite(max_logit)) {
            last_.reason = nodata != nullptr ? nodata : "NODATA:all-masked";
            last_.elapsed_ms = ms_since(t0);
            return;
        }
        double psum = 0.0;
        for (std::size_t i = 0; i < cur_p->size; ++i) {
            const float lg = cur_p->data[i].logit;
            const float p =
                is_finite_logit(lg)
                    ? static_cast<float>(std::exp(static_cast<double>(lg - max_logit)))
                    : 0.0f;
            cur_p->data[i].p = p;
            psum += static_cast<double>(p);
        }
        if (!(psum > 0.0)) {
            last_.reason = nodata != nullptr ? nodata : "NODATA:all-masked";
            last_.elapsed_ms = ms_since(t0);
            return;
        }
        for (std::size_t i = 0; i < cur_p->size; ++i) {
            cur_p->data[i].p = static_cast<float>(static_cast<double>(cur_p->data[i].p) / psum);
        }
    }

    std::size_t keep = cur_p->size;
    if (cfg_.enable_min_p && cfg_.min_p > 0.0f) {
        const float thresh = cfg_.min_p * cur_p->data[0].p;
        std::size_t k = 1;
        while (k < keep && cur_p->data[k].p >= thresh) ++k;
        keep = k;
    }
    if (cfg_.enable_top_p && cfg_.top_p < 1.0f) {
        double cum = 0.0;
        std::size_t k = 1;
        for (; k < keep; ++k) {
            cum += static_cast<double>(cur_p->data[k - 1].p);
            if (cum >= static_cast<double>(cfg_.top_p)) break;
        }
        keep = std::min(keep, k);
    }
    // Renormalise the kept nucleus so downstream selectors see a distribution.
    double kept_sum = 0.0;
    for (std::size_t i = 0; i < keep; ++i) kept_sum += static_cast<double>(cur_p->data[i].p);
    if (kept_sum > 0.0 && keep < cur_p->size) {
        for (std::size_t i = 0; i < keep; ++i) {
            cur_p->data[i].p = static_cast<float>(static_cast<double>(cur_p->data[i].p) / kept_sum);
        }
        cur_p->size = keep;
    }
    last_.tokens_kept = static_cast<std::uint32_t>(cur_p->size);

    // 4. A7 e-stop: report an existing stop; overrides are explicit.
    last_.a7_e_value = edfl_.state().e_value;
    last_.a7_ever_stopped = edfl_.stopped();
    if (cfg_.enable_a7_estop) {
        last_.a7_reason = "OK";
        if (in_.a7_override_stop) {
            last_.a7_stopped = true;
            last_.a7_override_applied = true;
        } else if (edfl_.stopped()) {
            if (in_.a7_override_continue) {
                last_.a7_stopped = false;
                last_.a7_override_applied = true;
            } else {
                last_.a7_stopped = true;
            }
        }
    }

    // 5. Budget and allocation guard (pre-registered 2 ms / zero alloc).
    last_.elapsed_ms = ms_since(t0);
    if (in_.alloc_probe != nullptr) {
        last_.alloc_ok = in_.alloc_probe(in_.alloc_probe_ctx) == alloc_before;
    }
    last_.budget_ok = last_.elapsed_ms <= cfg_.budget_ms;
    if (!last_.budget_ok || !last_.alloc_ok) {
        last_.ok = false;
        last_.reason = "RED:sampler-budget-or-alloc";
        return;
    }
    if (nodata != nullptr) {
        last_.ok = false;
        last_.reason = nodata;
        return;
    }
    last_.ok = true;
    last_.reason = "OK";
}

void SamplerSeam::accept(CyberLlamaToken token) noexcept {
    if (!cfg_.enable_a7_estop) {
        last_.a7_reason = "NODATA:a7-disabled";
        return;
    }
    if (last_cur_p_ == nullptr || last_cur_p_->data == nullptr) {
        last_.a7_reason = "NODATA:logprobs-absent";
        return;
    }
    std::size_t index = last_cur_p_->size;
    for (std::size_t i = 0; i < last_cur_p_->size; ++i) {
        if (last_cur_p_->data[i].id == token) {
            index = i;
            break;
        }
    }
    if (index == last_cur_p_->size) {
        last_.a7_reason = "NODATA:logprobs-absent";
        return;
    }
    double x = -1.0;
    if (in_.token_logprobs != nullptr && in_.n_logprobs == last_cur_p_->size) {
        const double lp = static_cast<double>(in_.token_logprobs[index]);
        if (std::isfinite(lp) && lp <= 0.0) x = std::exp(lp);
    } else {
        x = static_cast<double>(last_cur_p_->data[index].p);
    }
    if (!(x > 0.0 && x <= 1.0)) {
        last_.a7_reason = "NODATA:logprobs-absent";
        return;
    }
    edfl_.observe(x);
    ++last_.a7_observed;
    last_.a7_e_value = edfl_.state().e_value;
    last_.a7_ever_stopped = edfl_.stopped();
    last_.a7_reason = "OK";
    if (edfl_.stopped()) {
        if (in_.a7_override_continue) {
            last_.a7_stopped = false;
            last_.a7_override_applied = true;
        } else {
            last_.a7_stopped = true;
        }
    }
    if (in_.a7_override_stop) {
        last_.a7_stopped = true;
        last_.a7_override_applied = true;
    }
}

// ---------------------------------------------------------------------------
// C ABI
// ---------------------------------------------------------------------------

extern "C" {

const CyberLlamaSamplerIface* cyber_sampler_seam_iface() noexcept {
    return &kSeamIface;
}

CyberLlamaSampler* cyber_sampler_seam_create(
    const CyberSamplerSeamConfig* cfg) noexcept {
    auto* s = new (std::nothrow) CyberLlamaSampler{};
    if (s == nullptr) return nullptr;
    auto* seam = new (std::nothrow) SamplerSeam(cfg != nullptr ? *cfg
                                                              : CyberSamplerSeamConfig{});
    if (seam == nullptr) {
        delete s;
        return nullptr;
    }
    s->iface = &kSeamIface;
    s->ctx = seam;
    return s;
}

void cyber_sampler_seam_destroy(CyberLlamaSampler* s) noexcept {
    if (s == nullptr) return;
    delete static_cast<SamplerSeam*>(s->ctx);
    s->ctx = nullptr;
    delete s;
}

void cyber_sampler_seam_arm(CyberLlamaSampler* s,
                           const CyberSamplerSeamTokenInput* in) noexcept {
    if (s == nullptr || s->ctx == nullptr) return;
    auto* seam = static_cast<SamplerSeam*>(s->ctx);
    if (in == nullptr) {
        seam->disarm();
    } else {
        seam->arm(*in);
    }
}

const CyberSamplerSeamResult* cyber_sampler_seam_last_result(
    const CyberLlamaSampler* s) noexcept {
    if (s == nullptr || s->ctx == nullptr) return nullptr;
    return &static_cast<const SamplerSeam*>(s->ctx)->last_result();
}

CyberSamplerSeamHostProbe cyber_sampler_seam_host_probe() noexcept {
    CyberSamplerSeamHostProbe out;
#if defined(__unix__) || defined(__APPLE__)
    const bool present = ::dlsym(RTLD_DEFAULT, "llama_sampler_init") != nullptr ||
                         ::dlsym(RTLD_DEFAULT, "llama_sampler_chain_add") != nullptr;
    out.llama_sampler_present = present;
    out.status = present ? "MODEL:llama-sampler-linked"
                         : "NODATA:llama-sampler-unavailable";
#endif
    return out;
}

} // extern "C"

} // namespace cyber::frontier
