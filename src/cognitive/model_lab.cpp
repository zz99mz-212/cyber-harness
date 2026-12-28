#include "cyber/model_lab.hpp"

#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"
#include "cyber/discovery.hpp"
#include "cyber/physics.hpp"
#include "cyber/proof_engine.hpp"

#include <immintrin.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>

/* Plan 30 REQ-30-29 (RT-4): per-function ISA dispatch. The TU baseline is the
 * scalar reference; the AVX2 kernels below carry their own target attribute so
 * this file still compiles with -mno-avx2. dot_q16() re-checks the attested
 * rung at runtime (std::call_once) and uses the scalar oracle otherwise. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_ML_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_ML_AVX2
#endif

namespace cyber::modellab {

/* ============================================================================
 * Fixed-point kernels
 *
 * Q16: 1.0 == 65536.  The product of two Q16 values is narrowed once by an
 * arithmetic right shift of 16 of the exact 64-bit product.  Summation is in
 * int64, so it is exact: only the per-product narrowing rounds.
 * ========================================================================== */

namespace kernel {

namespace {

/* Runtime rung check, resolved once per process (see bivector_curvature.cpp). */
bool avx2_ok() noexcept {
    static std::once_flag once;
    static bool enabled = false;
    std::call_once(once, [] { enabled = cyber::cognitive::avx2_attested(); });
    return enabled;
}

/* Exact arithmetic right shift by 16 on 4x int64 lanes (== int64_t >> 16). */
CYBER_ML_AVX2 inline __m256i srai64_16(__m256i v) noexcept {
    const __m256i zero = _mm256_setzero_si256();
    const __m256i neg  = _mm256_cmpgt_epi64(zero, v);
    const __m256i lo   = _mm256_srli_epi64(v, 16);
    const __m256i hi   = _mm256_slli_epi64(neg, 48);
    return _mm256_or_si256(lo, hi);
}

} // namespace

CYBER_ML_AVX2 int64_t dot_q16_avx2(const int32_t* a, const int32_t* b, uint32_t n) noexcept {
    if (!avx2_ok()) return dot_q16_scalar(a, b, n);
    __m256i acc = _mm256_setzero_si256();
    uint32_t i = 0;
    for (; i + 4 <= n; i += 4) {
        const __m128i va = _mm_loadu_si128(reinterpret_cast<const __m128i*>(a + i));
        const __m128i vb = _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + i));
        const __m256i a64 = _mm256_cvtepi32_epi64(va);
        const __m256i b64 = _mm256_cvtepi32_epi64(vb);
        const __m256i prod = _mm256_mul_epi32(a64, b64);
        acc = _mm256_add_epi64(acc, srai64_16(prod));
    }
    alignas(32) int64_t lanes[4];
    _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), acc);
    int64_t sum = lanes[0] + lanes[1] + lanes[2] + lanes[3];
    for (; i < n; ++i) {
        sum += (static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[i])) >> 16;
    }
    return sum;
}

/*
 * Independent scalar oracle.  It uses a different accumulation order (two
 * interleaved accumulators, even/odd, then a tail) instead of the AVX2 lane
 * reduction.  Integer addition is associative and exact, so the result must be
 * bit-identical to the AVX2 path.
 */
int64_t dot_q16_scalar(const int32_t* a, const int32_t* b, uint32_t n) noexcept {
    int64_t even = 0;
    int64_t odd  = 0;
    uint32_t i = 0;
    for (; i + 2 <= n; i += 2) {
        even += (static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[i])) >> 16;
        odd  += (static_cast<int64_t>(a[i + 1]) * static_cast<int64_t>(b[i + 1])) >> 16;
    }
    for (; i < n; ++i) {
        even += (static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[i])) >> 16;
    }
    return even + odd;
}

int64_t dot_q16(const int32_t* a, const int32_t* b, uint32_t n) noexcept {
    if (avx2_ok()) return dot_q16_avx2(a, b, n);
    return dot_q16_scalar(a, b, n);
}

} // namespace kernel

/* ============================================================================
 * Internal helpers
 * ========================================================================== */

namespace {

constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();

inline int32_t sat_i32(int64_t v) noexcept {
    constexpr int64_t lo = std::numeric_limits<int32_t>::min();
    constexpr int64_t hi = std::numeric_limits<int32_t>::max();
    if (v < lo) return static_cast<int32_t>(lo);
    if (v > hi) return static_cast<int32_t>(hi);
    return static_cast<int32_t>(v);
}

inline int32_t q16_mul(int32_t a, int32_t b) noexcept {
    return static_cast<int32_t>((static_cast<int64_t>(a) * static_cast<int64_t>(b)) >> 16);
}

inline int32_t q16_add(int32_t a, int32_t b) noexcept {
    return sat_i32(static_cast<int64_t>(a) + static_cast<int64_t>(b));
}

struct Rng {
    uint64_t state = 0;
    uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    /* Uniform-ish integer in [-amp, amp]. */
    int32_t sym(int32_t amp) noexcept {
        const uint64_t span = static_cast<uint64_t>(2) * static_cast<uint64_t>(amp) + 1u;
        return static_cast<int32_t>(static_cast<int64_t>(next() % span) -
                                    static_cast<int64_t>(amp));
    }
};

void fill_block(std::vector<int32_t>& v, Rng& rng, int32_t amp) {
    for (int32_t& x : v) x = rng.sym(amp);
}

void matvec_q16(const int32_t* w, const int32_t* x, int32_t* y, uint32_t rows,
                uint32_t cols) {
    for (uint32_t r = 0; r < rows; ++r) {
        y[r] = sat_i32(kernel::dot_q16(w + static_cast<size_t>(r) * cols, x, cols));
    }
}

void softmax_q16(const int32_t* scores, uint32_t n, int32_t* probs, double beta = 1.0) {
    if (n == 0) return;
    int32_t mx = scores[0];
    for (uint32_t i = 1; i < n; ++i) mx = std::max(mx, scores[i]);
    double sum = 0.0;
    std::vector<double> e(n);
    for (uint32_t i = 0; i < n; ++i) {
        const double diff = static_cast<double>(static_cast<int64_t>(scores[i]) -
                                               static_cast<int64_t>(mx));
        e[i] = std::exp(beta * diff / 65536.0);
        sum += e[i];
    }
    if (!(sum > 0.0)) {
        for (uint32_t i = 0; i < n; ++i) probs[i] = (i == 0) ? 65536 : 0;
        return;
    }
    for (uint32_t i = 0; i < n; ++i) {
        probs[i] = static_cast<int32_t>(std::llround(e[i] / sum * 65536.0));
    }
}

/* Mean negative log-sum-exp (a free-energy proxy) over logit rows. */
double sequence_energy(const std::vector<float>& logits, uint32_t positions,
                       uint32_t vocab) {
    if (positions == 0 || vocab == 0) return 0.0;
    double total = 0.0;
    for (uint32_t t = 0; t < positions; ++t) {
        const float* row = logits.data() + static_cast<size_t>(t) * vocab;
        double mx = row[0];
        for (uint32_t v = 1; v < vocab; ++v) mx = std::max(mx, static_cast<double>(row[v]));
        double sum = 0.0;
        for (uint32_t v = 0; v < vocab; ++v) sum += std::exp(static_cast<double>(row[v]) - mx);
        total += -(mx + std::log(sum));
    }
    return total / static_cast<double>(positions);
}

/* Mean next-token cross-entropy in nats. */
double ce_loss(const std::vector<float>& logits, const std::vector<uint32_t>& tokens,
               uint32_t vocab) {
    const size_t T = tokens.size();
    if (vocab == 0 || T < 2 || logits.size() < (T - 1) * vocab) return kNaN;
    double total = 0.0;
    for (size_t t = 0; t + 1 < T; ++t) {
        const float* row = logits.data() + t * vocab;
        double mx = row[0];
        for (uint32_t v = 1; v < vocab; ++v) mx = std::max(mx, static_cast<double>(row[v]));
        double sum = 0.0;
        for (uint32_t v = 0; v < vocab; ++v) sum += std::exp(static_cast<double>(row[v]) - mx);
        const double lse = mx + std::log(sum);
        const uint32_t target = tokens[t + 1] % vocab;
        total += lse - static_cast<double>(row[target]);
    }
    return total / static_cast<double>(T - 1);
}

template <typename T>
void append_pod(std::string& s, T value) {
    char bytes[sizeof(T)];
    std::memcpy(bytes, &value, sizeof(T));
    s.append(bytes, sizeof(T));
}

/* ============================================================================
 * Shared implementation base
 * ========================================================================== */

class ImplBase : public ModelType {
public:
    explicit ImplBase(const ModelSpec& spec)
        : spec_(spec), rng_{spec.seed ? spec.seed : 0xC1BE2026ULL} {}

    ModelFamily family() const override { return spec_.family; }

    uint64_t parameter_count() const override {
        uint64_t n = fixed_params_;
        for (const std::vector<int32_t>* b : blocks_) n += b->size();
        return n;
    }

    std::string architecture_receipt() const override {
        const std::string d = descriptor();
        std::string blob = d;
        for (const std::vector<int32_t>* b : blocks_) {
            blob.append(reinterpret_cast<const char*>(b->data()),
                        b->size() * sizeof(int32_t));
        }
        return d + ";weights_sha256=" + core::sha256_hex(blob);
    }

    ForwardOutput forward(const std::vector<uint32_t>& tokens) const override {
        ForwardOutput out = eval(tokens);
        out.receipt_sha256 = receipt(out);
        return out;
    }

    bool save_state() override {
        if (blocks_.empty()) return false;
        saved_.clear();
        saved_.reserve(blocks_.size());
        for (const std::vector<int32_t>* b : blocks_) saved_.push_back(*b);
        return true;
    }

    bool load_state() override {
        if (saved_.size() != blocks_.size()) return false;
        for (size_t i = 0; i < blocks_.size(); ++i) *blocks_[i] = saved_[i];
        return true;
    }

    /*
     * Local-credit training (no autograd tape).
     *
     * The gradient is estimated coordinate-wise by central finite differences
     * of the next-token cross-entropy:  g_i = (L(w + eps e_i) - L(w - eps e_i)) / (2 eps).
     * This is zeroth-order credit: each parameter sees only the scalar loss, no
     * back-propagated adjoint.  For d parameters a step costs 2d forward passes,
     * so above kMaxFdParams coordinates are sampled without replacement
     * (reservoir sampling) and the unsampled coordinates get g_i = 0 -- that is
     * the stochastic variant, with estimator variance O(||g||^2 (d/k - 1)).
     *
     * The update is a normalised step w <- w - scale * g / ||g||, and `scale` is
     * halved (backtracking line search) until the loss strictly decreases.  A
     * finite-difference gradient of a continuous loss with a small enough step
     * is a descent direction, so backtracking makes each applied step monotone.
     * Truncation bias is O(eps^2); integer weight rounding adds O(1) LSB noise.
     */
    TrainStepResult train_step(const std::vector<uint32_t>& tokens, double lr) override {
        if (tokens.size() < 2) {
            return TrainStepResult{kNaN, kNaN, false, "NODATA:insufficient-tokens"};
        }
        if (blocks_.empty()) {
            return TrainStepResult{kNaN, kNaN, false, "NODATA:no-trainable-parameters"};
        }
        const double base = ce_loss(eval(tokens).logits, tokens, spec_.vocab);
        if (!std::isfinite(base)) {
            return TrainStepResult{kNaN, kNaN, false, "NODATA:forward-failed"};
        }

        const size_t total = flat_size();
        constexpr size_t kMaxFdParams = 2048;
        std::vector<size_t> coords;
        if (total <= kMaxFdParams) {
            coords.resize(total);
            for (size_t i = 0; i < total; ++i) coords[i] = i;
        } else {
            coords.reserve(kMaxFdParams);
            for (size_t i = 0; i < total; ++i) {
                if (i < kMaxFdParams) {
                    coords.push_back(i);
                } else {
                    const size_t j = static_cast<size_t>(rng_.next() % (i + 1));
                    if (j < kMaxFdParams) coords[j] = i;
                }
            }
        }

        constexpr int32_t kEps = 256; /* Q16: 0.0039 */
        std::vector<double> grad(coords.size(), 0.0);
        double gnorm2 = 0.0;
        for (size_t c = 0; c < coords.size(); ++c) {
            int32_t& w = flat_at(coords[c]);
            w += kEps;
            const double lp = ce_loss(eval(tokens).logits, tokens, spec_.vocab);
            w -= 2 * kEps;
            const double lm = ce_loss(eval(tokens).logits, tokens, spec_.vocab);
            w += kEps;
            const double g = (lp - lm) / (2.0 * kEps);
            grad[c] = g;
            gnorm2 += g * g;
        }
        const double gnorm = std::sqrt(gnorm2);
        if (!(gnorm > 0.0) || !std::isfinite(gnorm)) {
            return TrainStepResult{base, 0.0, false, "NODATA:zero-gradient"};
        }

        double scale = lr > 0.0 ? lr : 1.0;
        for (int attempt = 0; attempt < 10; ++attempt) {
            std::vector<int64_t> delta(coords.size());
            bool any = false;
            for (size_t c = 0; c < coords.size(); ++c) {
                delta[c] = static_cast<int64_t>(std::llround(scale * grad[c] / gnorm));
                if (delta[c] != 0) any = true;
            }
            if (!any) {
                scale *= 2.0; /* step rounds to zero: try a larger step, not smaller */
                continue;
            }
            for (size_t c = 0; c < coords.size(); ++c) {
                int32_t& w = flat_at(coords[c]);
                w = sat_i32(static_cast<int64_t>(w) - delta[c]);
            }
            const double candidate = ce_loss(eval(tokens).logits, tokens, spec_.vocab);
            if (std::isfinite(candidate) && candidate < base) {
                return TrainStepResult{candidate, gnorm, true, ""};
            }
            for (size_t c = 0; c < coords.size(); ++c) {
                int32_t& w = flat_at(coords[c]);
                w = sat_i32(static_cast<int64_t>(w) + delta[c]);
            }
            scale *= 0.5;
        }
        return TrainStepResult{base, gnorm, false, "NODATA:no-decrease"};
    }

    /*
     * Contrastive / DPO-style preference step.
     *
     * The preference objective is the pairwise logistic loss on the
     * sequence-margin  m = CE(negative) - CE(positive)  (m > 0 means the model
     * already prefers the positive sequence):
     *
     *     L = -log sigmoid(beta * m) = softplus(-beta * m).
     *
     * A refuted counterexample is the negative; the matching verified
     * candidate is the positive. As in train_step the gradient is estimated
     * coordinate-wise by central finite differences of L (no autograd tape),
     * and the normalised step backtracks until L strictly decreases. A step is
     * therefore only applied when the preference margin actually improved.
     */
    TrainStepResult contrastive_step(const std::vector<uint32_t>& positive,
                                     const std::vector<uint32_t>& negative,
                                     double lr, double beta = 1.0) {
        if (positive.size() < 2 || negative.size() < 2) {
            return TrainStepResult{kNaN, kNaN, false, "NODATA:insufficient-tokens"};
        }
        if (blocks_.empty()) {
            return TrainStepResult{kNaN, kNaN, false, "NODATA:no-trainable-parameters"};
        }
        const auto margin = [&]() -> double {
            const double lp = ce_loss(eval(positive).logits, positive, spec_.vocab);
            const double ln = ce_loss(eval(negative).logits, negative, spec_.vocab);
            if (!std::isfinite(lp) || !std::isfinite(ln)) return kNaN;
            return ln - lp;
        };
        const auto dpo_loss = [beta](double m) -> double {
            if (!std::isfinite(m)) return std::numeric_limits<double>::infinity();
            const double z = -beta * m;
            return z > 0.0 ? z + std::log1p(std::exp(-z)) : std::log1p(std::exp(z));
        };
        const double m0 = margin();
        const double base = dpo_loss(m0);
        if (!std::isfinite(base)) {
            return TrainStepResult{kNaN, kNaN, false, "NODATA:forward-failed"};
        }

        const size_t total = flat_size();
        constexpr size_t kMaxFdParams = 512;
        std::vector<size_t> coords;
        if (total <= kMaxFdParams) {
            coords.resize(total);
            for (size_t i = 0; i < total; ++i) coords[i] = i;
        } else {
            coords.reserve(kMaxFdParams);
            for (size_t i = 0; i < total; ++i) {
                if (i < kMaxFdParams) {
                    coords.push_back(i);
                } else {
                    const size_t j = static_cast<size_t>(rng_.next() % (i + 1));
                    if (j < kMaxFdParams) coords[j] = i;
                }
            }
        }

        constexpr int32_t kEps = 256;
        std::vector<double> grad(coords.size(), 0.0);
        double gnorm2 = 0.0;
        for (size_t c = 0; c < coords.size(); ++c) {
            int32_t& w = flat_at(coords[c]);
            w += kEps;
            const double lp_plus = dpo_loss(margin());
            w -= 2 * kEps;
            const double lp_minus = dpo_loss(margin());
            w += kEps;
            const double g = (lp_plus - lp_minus) / (2.0 * kEps);
            grad[c] = g;
            gnorm2 += g * g;
        }
        const double gnorm = std::sqrt(gnorm2);
        if (!(gnorm > 0.0) || !std::isfinite(gnorm)) {
            return TrainStepResult{base, 0.0, false, "NODATA:zero-gradient"};
        }

        double scale = lr > 0.0 ? lr : 1.0;
        for (int attempt = 0; attempt < 10; ++attempt) {
            std::vector<int64_t> delta(coords.size());
            bool any = false;
            for (size_t c = 0; c < coords.size(); ++c) {
                delta[c] = static_cast<int64_t>(std::llround(scale * grad[c] / gnorm));
                if (delta[c] != 0) any = true;
            }
            if (!any) {
                scale *= 2.0;
                continue;
            }
            for (size_t c = 0; c < coords.size(); ++c) {
                int32_t& w = flat_at(coords[c]);
                w = sat_i32(static_cast<int64_t>(w) - delta[c]);
            }
            const double candidate = dpo_loss(margin());
            if (std::isfinite(candidate) && candidate < base) {
                return TrainStepResult{candidate, gnorm, true, ""};
            }
            for (size_t c = 0; c < coords.size(); ++c) {
                int32_t& w = flat_at(coords[c]);
                w = sat_i32(static_cast<int64_t>(w) + delta[c]);
            }
            scale *= 0.5;
        }
        return TrainStepResult{base, gnorm, false, "NODATA:no-decrease"};
    }

protected:
    virtual ForwardOutput eval(const std::vector<uint32_t>& tokens) const = 0;

    void add_block(std::vector<int32_t>& block) { blocks_.push_back(&block); }

    std::string descriptor() const {
        std::string s = "model_lab:v1;family=";
        s += family_name(spec_.family);
        s += ";variant=";
        s += spec_.variant.empty() ? "default" : spec_.variant;
        s += ";layers=" + std::to_string(spec_.layers);
        s += ";width=" + std::to_string(spec_.width);
        s += ";heads=" + std::to_string(spec_.heads);
        s += ";vocab=" + std::to_string(spec_.vocab);
        s += ";context=" + std::to_string(spec_.context);
        s += ";seed=" + std::to_string(spec_.seed);
        s += ";params=" + std::to_string(parameter_count());
        return s;
    }

    std::string receipt(const ForwardOutput& out) const {
        std::string blob = descriptor();
        append_pod(blob, out.energy);
        for (int32_t h : out.hidden_q16) append_pod(blob, h);
        for (float f : out.logits) {
            uint32_t bits = 0;
            std::memcpy(&bits, &f, sizeof(bits));
            append_pod(blob, bits);
        }
        return core::sha256_hex(blob);
    }

    size_t flat_size() const {
        size_t n = 0;
        for (const std::vector<int32_t>* b : blocks_) n += b->size();
        return n;
    }

    int32_t& flat_at(size_t idx) {
        for (std::vector<int32_t>* b : blocks_) {
            if (idx < b->size()) return (*b)[idx];
            idx -= b->size();
        }
        /* Unreachable for idx < flat_size(); keep a stable target. */
        static int32_t dummy = 0;
        return dummy;
    }

    ModelSpec spec_;
    Rng rng_;
    std::vector<std::vector<int32_t>*> blocks_;
    std::vector<std::vector<int32_t>> saved_;
    uint64_t fixed_params_ = 0;
};

/* ============================================================================
 * 1. Transformer decoder (causal multi-head attention + MLP)
 * ========================================================================== */

class TransformerModel final : public ImplBase {
public:
    explicit TransformerModel(const ModelSpec& spec) : ImplBase(spec) {
        width_ = spec.width ? spec.width : 1;
        vocab_ = spec.vocab ? spec.vocab : 1;
        context_ = spec.context ? spec.context : 1;
        layers_ = spec.layers ? spec.layers : 1;
        heads_ = spec.heads ? spec.heads : 1;
        if (heads_ > width_) heads_ = width_;
        head_dim_ = width_ / heads_;
        if (head_dim_ == 0) head_dim_ = 1;
        heads_ = width_ / head_dim_;

        const size_t W = width_, L = layers_, V = vocab_, C = context_;
        tok_embed_.resize(V * W);
        pos_embed_.resize(C * W);
        wq_.resize(L * W * W);
        wk_.resize(L * W * W);
        wv_.resize(L * W * W);
        wo_.resize(L * W * W);
        w1_.resize(L * W * W);
        w2_.resize(L * W * W);
        wout_.resize(V * W);

        fill_block(tok_embed_, rng_, 16384);
        fill_block(pos_embed_, rng_, 4096);
        fill_block(wq_, rng_, 8192);
        fill_block(wk_, rng_, 8192);
        fill_block(wv_, rng_, 8192);
        fill_block(wo_, rng_, 8192);
        fill_block(w1_, rng_, 8192);
        fill_block(w2_, rng_, 8192);
        fill_block(wout_, rng_, 16384);

        add_block(tok_embed_);
        add_block(pos_embed_);
        add_block(wq_);
        add_block(wk_);
        add_block(wv_);
        add_block(wo_);
        add_block(w1_);
        add_block(w2_);
        add_block(wout_);
    }

    const char* name() const override { return "transformer-decoder"; }

    /*
     * Local-credit training for the decoder.
     *
     * The readout is linear, so the cross-entropy gradient with respect to it
     * is exact and local to the output layer:
     *   dL/dWout[v][i] = (p[v] - onehot[v]) * h[i] / 65536
     * with p = softmax(Wout h / 65536) and h the Q16 hidden state.  The same
     * output error is fed back to the token and position embeddings through
     * the outgoing readout weights (direct feedback, no adjoint through the
     * attention stack):
     *   e[i] = sum_v (p[v] - onehot[v]) * Wout[v][i] / 65536.
     * This is one layer of credit assignment, not backpropagation through the
     * trunk; the trunk stays frozen and acts as a fixed random feature map.
     * A normalised step with backtracking line search keeps every accepted
     * update monotone, and the inner loop repeats until no further decrease.
     */
    TrainStepResult train_step(const std::vector<uint32_t>& tokens, double lr) override {
        const uint32_t T = static_cast<uint32_t>(tokens.size());
        const uint32_t V = vocab_, W = width_;
        if (T < 2 || V == 0 || W == 0) {
            return TrainStepResult{kNaN, kNaN, false, "NODATA:insufficient-tokens"};
        }
        ForwardOutput out = eval(tokens);
        if (out.logits.size() < static_cast<size_t>(T) * V ||
            out.hidden_q16.size() < static_cast<size_t>(T) * W) {
            return TrainStepResult{kNaN, kNaN, false, "NODATA:forward-failed"};
        }
        double loss = ce_loss(out.logits, tokens, V);
        if (!std::isfinite(loss)) {
            return TrainStepResult{kNaN, kNaN, false, "NODATA:forward-failed"};
        }

        std::vector<double> gwout(static_cast<size_t>(V) * W, 0.0);
        std::vector<double> gtok(tok_embed_.size(), 0.0);
        std::vector<double> gpos(pos_embed_.size(), 0.0);
        std::vector<double> p(V);
        double gnorm2 = 0.0;
        double first_gnorm = kNaN;
        bool applied = false;

        const int kInner = 12;
        for (int inner = 0; inner < kInner; ++inner) {
            std::fill(gwout.begin(), gwout.end(), 0.0);
            std::fill(gtok.begin(), gtok.end(), 0.0);
            std::fill(gpos.begin(), gpos.end(), 0.0);
            gnorm2 = 0.0;
            for (uint32_t t = 0; t + 1 < T; ++t) {
                const float* row = out.logits.data() + static_cast<size_t>(t) * V;
                double mx = row[0];
                for (uint32_t v = 1; v < V; ++v) mx = std::max(mx, static_cast<double>(row[v]));
                double sum = 0.0;
                for (uint32_t v = 0; v < V; ++v) {
                    p[v] = std::exp(static_cast<double>(row[v]) - mx);
                    sum += p[v];
                }
                for (uint32_t v = 0; v < V; ++v) p[v] /= sum;
                const uint32_t target = tokens[t + 1] % V;
                for (uint32_t v = 0; v < V; ++v) p[v] -= (v == target) ? 1.0 : 0.0;

                const int32_t* h = out.hidden_q16.data() + static_cast<size_t>(t) * W;
                const uint32_t tok = tokens[t] % V;
                const uint32_t pos = t % context_;
                for (uint32_t v = 0; v < V; ++v) {
                    const double d = p[v];
                    if (d == 0.0) continue;
                    double* gw = gwout.data() + static_cast<size_t>(v) * W;
                    for (uint32_t i = 0; i < W; ++i) {
                        gw[i] += d * (static_cast<double>(h[i]) / 65536.0);
                    }
                }
                for (uint32_t i = 0; i < W; ++i) {
                    double e = 0.0;
                    for (uint32_t v = 0; v < V; ++v) {
                        e += p[v] * static_cast<double>(wout_[static_cast<size_t>(v) * W + i]);
                    }
                    e /= 65536.0;
                    gtok[tok * W + i] += e;
                    gpos[pos * W + i] += e;
                }
            }
            for (double g : gwout) gnorm2 += g * g;
            for (double g : gtok) gnorm2 += g * g;
            for (double g : gpos) gnorm2 += g * g;
            const double gnorm = std::sqrt(gnorm2);
            if (!(gnorm > 0.0) || !std::isfinite(gnorm)) {
                if (inner == 0) {
                    return TrainStepResult{loss, 0.0, false, "NODATA:zero-gradient"};
                }
                break;
            }
            if (inner == 0) first_gnorm = gnorm;

            double scale = lr > 0.0 ? lr : 1.0;
            bool accepted = false;
            for (int attempt = 0; attempt < 12; ++attempt) {
                bool any = false;
                auto step_block = [&](std::vector<int32_t>& w, const std::vector<double>& g,
                                     size_t lo, size_t hi) {
                    for (size_t i = lo; i < hi; ++i) {
                        const int64_t delta =
                            static_cast<int64_t>(std::llround(scale * g[i] / gnorm));
                        if (delta != 0) any = true;
                        w[i] = sat_i32(static_cast<int64_t>(w[i]) - delta);
                    }
                };
                step_block(wout_, gwout, 0, wout_.size());
                step_block(tok_embed_, gtok, 0, gtok.size());
                step_block(pos_embed_, gpos, 0, gpos.size());
                if (!any) {
                    scale *= 2.0;
                    continue;
                }
                const double candidate = ce_loss(eval(tokens).logits, tokens, V);
                if (std::isfinite(candidate) && candidate < loss) {
                    loss = candidate;
                    out = eval(tokens);
                    applied = true;
                    accepted = true;
                    break;
                }
                auto undo_block = [&](std::vector<int32_t>& w, const std::vector<double>& g,
                                      size_t lo, size_t hi) {
                    for (size_t i = lo; i < hi; ++i) {
                        const int64_t delta =
                            static_cast<int64_t>(std::llround(scale * g[i] / gnorm));
                        w[i] = sat_i32(static_cast<int64_t>(w[i]) + delta);
                    }
                };
                undo_block(wout_, gwout, 0, wout_.size());
                undo_block(tok_embed_, gtok, 0, gtok.size());
                undo_block(pos_embed_, gpos, 0, gpos.size());
                scale *= 0.5;
            }
            if (!accepted) break;
        }
        if (!applied) return TrainStepResult{loss, first_gnorm, false, "NODATA:no-decrease"};
        return TrainStepResult{loss, first_gnorm, true, ""};
    }

    ForwardOutput eval(const std::vector<uint32_t>& tokens) const override {
        ForwardOutput out;
        const uint32_t T = static_cast<uint32_t>(tokens.size());
        const uint32_t W = width_, V = vocab_, C = context_, L = layers_, H = heads_,
                       HD = head_dim_;
        if (T == 0) return out;

        std::vector<int32_t> x(W), q(W), k(W), v(W), ctx(W), ao(W), h1(W), m(W), m2(W);
        std::vector<int32_t> kcache(static_cast<size_t>(L) * T * W);
        std::vector<int32_t> vcache(static_cast<size_t>(L) * T * W);
        std::vector<int32_t> scores(C), probs(C), lg(V);

        out.hidden_q16.reserve(static_cast<size_t>(T) * W);
        out.logits.assign(static_cast<size_t>(T) * V, 0.0f);

        const int32_t attn_scale = static_cast<int32_t>(
            std::llround(65536.0 / std::sqrt(static_cast<double>(HD))));

        for (uint32_t t = 0; t < T; ++t) {
            const uint32_t tok = tokens[t] % V;
            for (uint32_t i = 0; i < W; ++i) {
                x[i] = sat_i32(static_cast<int64_t>(tok_embed_[tok * W + i]) +
                               static_cast<int64_t>(pos_embed_[(t % C) * W + i]));
            }
            for (uint32_t l = 0; l < L; ++l) {
                const int32_t* lwq = wq_.data() + static_cast<size_t>(l) * W * W;
                const int32_t* lwk = wk_.data() + static_cast<size_t>(l) * W * W;
                const int32_t* lwv = wv_.data() + static_cast<size_t>(l) * W * W;
                const int32_t* lwo = wo_.data() + static_cast<size_t>(l) * W * W;
                const int32_t* lw1 = w1_.data() + static_cast<size_t>(l) * W * W;
                const int32_t* lw2 = w2_.data() + static_cast<size_t>(l) * W * W;

                matvec_q16(lwq, x.data(), q.data(), W, W);
                matvec_q16(lwk, x.data(), k.data(), W, W);
                matvec_q16(lwv, x.data(), v.data(), W, W);
                std::memcpy(kcache.data() + (static_cast<size_t>(l) * T + t) * W,
                            k.data(), W * sizeof(int32_t));
                std::memcpy(vcache.data() + (static_cast<size_t>(l) * T + t) * W,
                            v.data(), W * sizeof(int32_t));

                const uint32_t lo = (t + 1 > C) ? (t + 1 - C) : 0;
                const uint32_t n = t - lo + 1;
                for (uint32_t h = 0; h < H; ++h) {
                    for (uint32_t s = 0; s < n; ++s) {
                        const int32_t* ks =
                            kcache.data() + (static_cast<size_t>(l) * T + lo + s) * W + h * HD;
                        const int64_t sc = kernel::dot_q16(q.data() + h * HD, ks, HD);
                        scores[s] = sat_i32((sc * attn_scale) >> 16);
                    }
                    softmax_q16(scores.data(), n, probs.data());
                    for (uint32_t d = 0; d < HD; ++d) {
                        int64_t acc = 0;
                        for (uint32_t s = 0; s < n; ++s) {
                            const int32_t vs =
                                vcache[(static_cast<size_t>(l) * T + lo + s) * W + h * HD + d];
                            acc += (static_cast<int64_t>(probs[s]) * vs) >> 16;
                        }
                        ctx[h * HD + d] = sat_i32(acc);
                    }
                }

                matvec_q16(lwo, ctx.data(), ao.data(), W, W);
                for (uint32_t i = 0; i < W; ++i) {
                    h1[i] = sat_i32(static_cast<int64_t>(x[i]) + ao[i]);
                }
                matvec_q16(lw1, h1.data(), m.data(), W, W);
                for (uint32_t i = 0; i < W; ++i) m[i] = (m[i] > 0) ? m[i] : (m[i] >> 3);
                matvec_q16(lw2, m.data(), m2.data(), W, W);
                for (uint32_t i = 0; i < W; ++i) {
                    x[i] = sat_i32(static_cast<int64_t>(h1[i]) + m2[i]);
                }
            }
            for (uint32_t i = 0; i < W; ++i) out.hidden_q16.push_back(x[i]);
            matvec_q16(wout_.data(), x.data(), lg.data(), V, W);
            for (uint32_t vv = 0; vv < V; ++vv) {
                out.logits[static_cast<size_t>(t) * V + vv] =
                    static_cast<float>(static_cast<double>(lg[vv]) / 65536.0);
            }
        }
        out.energy = sequence_energy(out.logits, T, V);
        return out;
    }

private:
    uint32_t width_ = 1, vocab_ = 1, context_ = 1, layers_ = 1, heads_ = 1, head_dim_ = 1;
    std::vector<int32_t> tok_embed_, pos_embed_;
    std::vector<int32_t> wq_, wk_, wv_, wo_, w1_, w2_, wout_;
};

/* ============================================================================
 * 2. State-space model (diagonal recurrence, per layer)
 * ========================================================================== */

class SsmModel final : public ImplBase {
public:
    explicit SsmModel(const ModelSpec& spec) : ImplBase(spec) {
        width_ = spec.width ? spec.width : 1;
        vocab_ = spec.vocab ? spec.vocab : 1;
        layers_ = spec.layers ? spec.layers : 1;
        const size_t W = width_, L = layers_, V = vocab_;
        tok_embed_.resize(V * W);
        a_.resize(L * W);
        b_.resize(L * W);
        c_.resize(L * W);
        wout_.resize(V * W);

        fill_block(tok_embed_, rng_, 16384);
        for (int32_t& x : a_) x = static_cast<int32_t>(32768 + (rng_.next() % 32768));
        fill_block(b_, rng_, 8192);
        fill_block(c_, rng_, 8192);
        fill_block(wout_, rng_, 16384);

        add_block(tok_embed_);
        add_block(a_);
        add_block(b_);
        add_block(c_);
        add_block(wout_);
    }

    const char* name() const override { return "ssm"; }

    ForwardOutput eval(const std::vector<uint32_t>& tokens) const override {
        ForwardOutput out;
        const uint32_t T = static_cast<uint32_t>(tokens.size());
        const uint32_t W = width_, V = vocab_, L = layers_;
        if (T == 0) return out;

        std::vector<int32_t> state(static_cast<size_t>(L) * W, 0);
        std::vector<int32_t> x(W), y(W), lg(V);
        out.hidden_q16.reserve(static_cast<size_t>(T) * W);
        out.logits.assign(static_cast<size_t>(T) * V, 0.0f);
        double energy = 0.0;

        for (uint32_t t = 0; t < T; ++t) {
            const uint32_t tok = tokens[t] % V;
            for (uint32_t i = 0; i < W; ++i) x[i] = tok_embed_[tok * W + i];
            for (uint32_t l = 0; l < L; ++l) {
                for (uint32_t i = 0; i < W; ++i) {
                    const int32_t st = sat_i32(static_cast<int64_t>(
                        q16_mul(a_[l * W + i], state[l * W + i])) +
                        q16_mul(b_[l * W + i], x[i]));
                    state[l * W + i] = st;
                    y[i] = q16_mul(c_[l * W + i], st);
                }
                x = y;
            }
            for (uint32_t i = 0; i < W; ++i) out.hidden_q16.push_back(x[i]);
            matvec_q16(wout_.data(), x.data(), lg.data(), V, W);
            for (uint32_t vv = 0; vv < V; ++vv) {
                out.logits[static_cast<size_t>(t) * V + vv] =
                    static_cast<float>(static_cast<double>(lg[vv]) / 65536.0);
            }
            for (uint32_t i = 0; i < W; ++i) {
                const double s = static_cast<double>(state[(L - 1) * W + i]) / 65536.0;
                energy -= 0.5 * s * s;
            }
        }
        out.energy = energy / static_cast<double>(T);
        return out;
    }

private:
    uint32_t width_ = 1, vocab_ = 1, layers_ = 1;
    std::vector<int32_t> tok_embed_, a_, b_, c_, wout_;
};

/* ============================================================================
 * 3. HDC / SDM associative memory
 * ========================================================================== */

inline bool hv_bit(const uint64_t* v, uint32_t d) noexcept {
    return ((v[d >> 6] >> (d & 63u)) & 1ull) != 0ull;
}

inline void hv_set(uint64_t* v, uint32_t d, bool bit) noexcept {
    if (bit) v[d >> 6] |= (1ull << (d & 63u));
}

inline uint32_t hv_hamming(const uint64_t* a, const uint64_t* b, uint32_t words) noexcept {
    uint32_t d = 0;
    for (uint32_t w = 0; w < words; ++w) {
        d += static_cast<uint32_t>(__builtin_popcountll(a[w] ^ b[w]));
    }
    return d;
}

void hv_rotate(const uint64_t* src, uint64_t* dst, uint32_t words, uint32_t rot,
               uint32_t dim) {
    for (uint32_t w = 0; w < words; ++w) dst[w] = 0;
    for (uint32_t d = 0; d < dim; ++d) {
        const uint32_t sd = (d + rot) % dim;
        if (hv_bit(src, sd)) hv_set(dst, d, true);
    }
}

class HdcSdmModel final : public ImplBase {
public:
    explicit HdcSdmModel(const ModelSpec& spec) : ImplBase(spec) {
        width_ = spec.width ? spec.width : 1;
        vocab_ = spec.vocab ? spec.vocab : 1;
        context_ = spec.context ? spec.context : 1;
        words_ = std::max<uint32_t>(1, (width_ * 8 + 63) / 64);
        dim_ = words_ * 64;
        locations_ = std::max<uint32_t>(16, width_ * 4);
        radius_ = dim_ / 4;

        const uint32_t V = vocab_, D = dim_, M = locations_;
        token_hv_.resize(static_cast<size_t>(V) * words_);
        for (uint64_t& w : token_hv_) w = rng_.next();
        addresses_.resize(static_cast<size_t>(M) * words_);
        for (uint64_t& w : addresses_) w = rng_.next();
        counters_.assign(static_cast<size_t>(M) * D, 0);
        readout_.resize(static_cast<size_t>(V) * D);
        fill_block(readout_, rng_, 8192);
        add_block(readout_);

        /* Auto-associative seed writes so the memory is non-empty. */
        for (uint32_t v = 0; v < V; ++v) {
            sdm_write(token_hv_.data() + static_cast<size_t>(v) * words_,
                      token_hv_.data() + static_cast<size_t>(v) * words_);
        }
        fixed_params_ = token_hv_.size() + addresses_.size() + counters_.size();
    }

    const char* name() const override { return "hdc-sdm"; }

    ForwardOutput eval(const std::vector<uint32_t>& tokens) const override {
        ForwardOutput out;
        const uint32_t T = static_cast<uint32_t>(tokens.size());
        const uint32_t V = vocab_, D = dim_, C = context_, Wd = words_;
        if (T == 0) return out;

        std::vector<uint64_t> ctx(Wd), perm(Wd);
        std::vector<int32_t> bundle(D), acc(D), retrieved(D), readout_row(D), lg(V);
        out.hidden_q16.reserve(static_cast<size_t>(T) * D);
        out.logits.assign(static_cast<size_t>(T) * V, 0.0f);

        for (uint32_t t = 0; t < T; ++t) {
            const uint32_t lo = (t + 1 > C) ? (t + 1 - C) : 0;
            std::fill(bundle.begin(), bundle.end(), 0);
            for (uint32_t s = lo; s <= t; ++s) {
                const uint32_t tok = tokens[s] % V;
                hv_rotate(token_hv_.data() + static_cast<size_t>(tok) * Wd, perm.data(), Wd,
                          ((s - lo) * 7u) % D, D);
                for (uint32_t d = 0; d < D; ++d) bundle[d] += hv_bit(perm.data(), d) ? 1 : -1;
            }
            for (uint32_t d = 0; d < D; ++d) hv_set(ctx.data(), d, bundle[d] > 0);

            std::fill(acc.begin(), acc.end(), 0);
            for (uint32_t loc = 0; loc < locations_; ++loc) {
                const uint64_t* addr = addresses_.data() + static_cast<size_t>(loc) * Wd;
                if (hv_hamming(ctx.data(), addr, Wd) > radius_) continue;
                const int32_t* ctr = counters_.data() + static_cast<size_t>(loc) * D;
                for (uint32_t d = 0; d < D; ++d) acc[d] = sat_i32(static_cast<int64_t>(acc[d]) + ctr[d]);
            }
            for (uint32_t d = 0; d < D; ++d) {
                const int32_t clamped = std::clamp(acc[d], -32768, 32767);
                out.hidden_q16.push_back(clamped * 2);
                retrieved[d] = (acc[d] > 0) ? 65536 : -65536;
            }
            for (uint32_t v = 0; v < V; ++v) {
                const int64_t s = kernel::dot_q16(
                    readout_.data() + static_cast<size_t>(v) * D, retrieved.data(), D);
                out.logits[static_cast<size_t>(t) * V + v] =
                    static_cast<float>(static_cast<double>(s) / 65536.0);
            }
        }
        out.energy = sequence_energy(out.logits, T, V);
        return out;
    }

private:
    void sdm_write(const uint64_t* addr, const uint64_t* target) {
        const uint32_t D = dim_, Wd = words_;
        for (uint32_t loc = 0; loc < locations_; ++loc) {
            const uint64_t* a = addresses_.data() + static_cast<size_t>(loc) * Wd;
            if (hv_hamming(addr, a, Wd) > radius_) continue;
            int32_t* ctr = counters_.data() + static_cast<size_t>(loc) * D;
            for (uint32_t d = 0; d < D; ++d) {
                const int32_t delta = hv_bit(target, d) ? 1 : -1;
                ctr[d] = std::clamp<int32_t>(ctr[d] + delta, -32768, 32767);
            }
        }
    }

    uint32_t width_ = 1, vocab_ = 1, context_ = 1, words_ = 1, dim_ = 64,
             locations_ = 16, radius_ = 16;
    std::vector<uint64_t> token_hv_, addresses_;
    std::vector<int32_t> counters_;
    std::vector<int32_t> readout_;
};

/* ============================================================================
 * 4. Modern Hopfield energy network
 * ========================================================================== */

class HopfieldModel final : public ImplBase {
public:
    explicit HopfieldModel(const ModelSpec& spec) : ImplBase(spec) {
        width_ = spec.width ? spec.width : 1;
        vocab_ = spec.vocab ? spec.vocab : 1;
        patterns_n_ = std::max<uint32_t>(4, width_ * 4);
        const size_t W = width_, V = vocab_, P = patterns_n_;
        patterns_.resize(P * W);
        tok_embed_.resize(V * W);
        wout_.resize(V * W);

        fill_block(patterns_, rng_, 8192);
        fill_block(tok_embed_, rng_, 16384);
        fill_block(wout_, rng_, 16384);

        add_block(tok_embed_);
        add_block(wout_);
        fixed_params_ = patterns_.size();
    }

    const char* name() const override { return "hopfield"; }

    ForwardOutput eval(const std::vector<uint32_t>& tokens) const override {
        ForwardOutput out;
        const uint32_t T = static_cast<uint32_t>(tokens.size());
        const uint32_t W = width_, V = vocab_, P = patterns_n_;
        if (T == 0) return out;

        constexpr double kBeta = 2.0;
        std::vector<int32_t> s(W), scores(P), probs(P), next(W), lg(V);
        out.hidden_q16.reserve(static_cast<size_t>(T) * W);
        out.logits.assign(static_cast<size_t>(T) * V, 0.0f);
        double energy = 0.0;

        for (uint32_t t = 0; t < T; ++t) {
            const uint32_t tok = tokens[t] % V;
            for (uint32_t i = 0; i < W; ++i) s[i] = tok_embed_[tok * W + i];
            for (uint32_t it = 0; it < 4; ++it) {
                for (uint32_t p = 0; p < P; ++p) {
                    scores[p] = sat_i32(kernel::dot_q16(
                        patterns_.data() + static_cast<size_t>(p) * W, s.data(), W));
                }
                softmax_q16(scores.data(), P, probs.data(), kBeta);
                std::fill(next.begin(), next.end(), 0);
                for (uint32_t p = 0; p < P; ++p) {
                    for (uint32_t i = 0; i < W; ++i) {
                        next[i] = sat_i32(
                            static_cast<int64_t>(next[i]) +
                            ((static_cast<int64_t>(probs[p]) *
                              patterns_[static_cast<size_t>(p) * W + i]) >> 16));
                    }
                }
                s = next;
            }
            for (uint32_t i = 0; i < W; ++i) out.hidden_q16.push_back(s[i]);

            int32_t mx = scores[0];
            for (uint32_t p = 1; p < P; ++p) mx = std::max(mx, scores[p]);
            double z = 0.0;
            for (uint32_t p = 0; p < P; ++p) {
                z += std::exp(kBeta * static_cast<double>(static_cast<int64_t>(scores[p]) - mx) /
                              65536.0);
            }
            const double lse = static_cast<double>(mx) / 65536.0 + std::log(z);
            double norm = 0.0;
            for (uint32_t i = 0; i < W; ++i) {
                const double si = static_cast<double>(s[i]) / 65536.0;
                norm += si * si;
            }
            energy += -lse + 0.5 * norm;

            matvec_q16(wout_.data(), s.data(), lg.data(), V, W);
            for (uint32_t vv = 0; vv < V; ++vv) {
                out.logits[static_cast<size_t>(t) * V + vv] =
                    static_cast<float>(static_cast<double>(lg[vv]) / 65536.0);
            }
        }
        out.energy = energy / static_cast<double>(T);
        return out;
    }

private:
    uint32_t width_ = 1, vocab_ = 1, patterns_n_ = 4;
    std::vector<int32_t> patterns_, tok_embed_, wout_;
};

/* ============================================================================
 * NODATA model for unimplemented families
 * ========================================================================== */

class NodataModel final : public ModelType {
public:
    explicit NodataModel(ModelFamily family) : family_(family) {}

    const char* name() const override { return "nodata"; }
    ModelFamily family() const override { return family_; }
    uint64_t parameter_count() const override { return 0; }

    ForwardOutput forward(const std::vector<uint32_t>&) const override {
        ForwardOutput out;
        out.energy = kNaN;
        out.receipt_sha256 = kNodataFamilyNotImplemented;
        return out;
    }

    TrainStepResult train_step(const std::vector<uint32_t>&, double) override {
        return TrainStepResult{kNaN, kNaN, false, kNodataFamilyNotImplemented};
    }

    std::string architecture_receipt() const override {
        std::string s = "family=";
        s += family_name(family_);
        s += ";";
        s += kNodataFamilyNotImplemented;
        return s;
    }

private:
    ModelFamily family_;
};

/* ============================================================================
 * Registry storage
 * ========================================================================== */

std::map<ModelFamily, Factory>& registry() {
    static std::map<ModelFamily, Factory> r;
    return r;
}

void ensure_builtins() {
    static const bool once = [] {
        auto& reg = registry();
        auto add_if_absent = [&reg](ModelFamily f, Factory factory) {
            if (reg.find(f) == reg.end()) reg.emplace(f, std::move(factory));
        };
        add_if_absent(ModelFamily::TransformerDecoder, [](const ModelSpec& s) {
            return std::make_unique<TransformerModel>(s);
        });
        add_if_absent(ModelFamily::Ssm, [](const ModelSpec& s) {
            return std::make_unique<SsmModel>(s);
        });
        add_if_absent(ModelFamily::HdcSdm, [](const ModelSpec& s) {
            return std::make_unique<HdcSdmModel>(s);
        });
        add_if_absent(ModelFamily::Hopfield, [](const ModelSpec& s) {
            return std::make_unique<HopfieldModel>(s);
        });
        const ModelFamily unimplemented[] = {
            ModelFamily::LinearAttention, ModelFamily::GraphMessagePassing,
            ModelFamily::MixtureOfExperts, ModelFamily::ByteRecurrent,
            ModelFamily::TensorNetworkMps, ModelFamily::Hybrid};
        for (ModelFamily f : unimplemented) {
            add_if_absent(f, [f](const ModelSpec&) { return std::make_unique<NodataModel>(f); });
        }
        return true;
    }();
    (void)once;
}

} // namespace

/* ============================================================================
 * Preference (contrastive / DPO) updates
 *
 * A refuted counterexample is paired with a verified candidate of the same
 * grammar and the model is nudged to prefer the positive sequence. Only the
 * local-credit families (ImplBase) expose trainable weights; anything else is
 * a typed no-op (0 applied), never a fabricated success.
 * ========================================================================== */

std::size_t contrastive_dpo_update(ModelType& model,
                                  const std::vector<uint32_t>& positive,
                                  const std::vector<uint32_t>& negative,
                                  double lr) {
    ImplBase* impl = dynamic_cast<ImplBase*>(&model);
    if (impl == nullptr) return 0;
    const TrainStepResult result = impl->contrastive_step(positive, negative, lr);
    return result.applied ? 1 : 0;
}

/* ============================================================================
 * Public API
 * ========================================================================== */

ModelType::~ModelType() = default;

const char* family_name(ModelFamily family) noexcept {
    switch (family) {
        case ModelFamily::TransformerDecoder: return "transformer-decoder";
        case ModelFamily::Ssm: return "ssm";
        case ModelFamily::LinearAttention: return "linear-attention";
        case ModelFamily::HdcSdm: return "hdc-sdm";
        case ModelFamily::Hopfield: return "hopfield";
        case ModelFamily::GraphMessagePassing: return "graph-message-passing";
        case ModelFamily::MixtureOfExperts: return "mixture-of-experts";
        case ModelFamily::ByteRecurrent: return "byte-recurrent";
        case ModelFamily::TensorNetworkMps: return "tensor-network-mps";
        case ModelFamily::Hybrid: return "hybrid";
        case ModelFamily::Count: break;
    }
    return "unknown";
}

bool family_implemented(ModelFamily family) noexcept {
    switch (family) {
        case ModelFamily::TransformerDecoder:
        case ModelFamily::Ssm:
        case ModelFamily::HdcSdm:
        case ModelFamily::Hopfield:
            return true;
        default:
            return false;
    }
}

void register_family(ModelFamily family, Factory factory) {
    registry()[family] = std::move(factory);
}

std::unique_ptr<ModelType> create(const ModelSpec& spec) {
    ensure_builtins();
    auto& reg = registry();
    const auto it = reg.find(spec.family);
    if (it != reg.end() && it->second) {
        std::unique_ptr<ModelType> model = it->second(spec);
        if (model) return model;
    }
    return std::make_unique<NodataModel>(spec.family);
}

std::vector<ModelFamily> list_families() {
    ensure_builtins();
    std::vector<ModelFamily> out;
    out.reserve(registry().size());
    for (const auto& kv : registry()) out.push_back(kv.first);
    return out;
}

/* ============================================================================
 * Evaluation and matched controls
 * ========================================================================== */

double bits_per_byte(ModelType& model, const std::vector<uint32_t>& corpus,
                     stats::Interval* ci) {
    if (ci) *ci = stats::Interval{};
    const size_t T = corpus.size();
    if (T < 2) return kNaN;
    const ForwardOutput out = model.forward(corpus);
    if (out.logits.empty() || (out.logits.size() % T) != 0) return kNaN;
    const size_t V = out.logits.size() / T;
    if (V == 0) return kNaN;

    std::vector<double> bits;
    bits.reserve(T - 1);
    for (size_t t = 0; t + 1 < T; ++t) {
        const float* row = out.logits.data() + t * V;
        double mx = row[0];
        for (size_t v = 1; v < V; ++v) mx = std::max(mx, static_cast<double>(row[v]));
        double sum = 0.0;
        for (size_t v = 0; v < V; ++v) sum += std::exp(static_cast<double>(row[v]) - mx);
        const double lse = mx + std::log(sum);
        const uint32_t target = corpus[t + 1] % static_cast<uint32_t>(V);
        const double nll_nats = lse - static_cast<double>(row[target]);
        bits.push_back(nll_nats / std::log(2.0));
    }
    if (bits.empty()) return kNaN;

    double mean = 0.0;
    for (double b : bits) mean += b;
    mean /= static_cast<double>(bits.size());

    if (ci && bits.size() >= 2) {
        double m2 = 0.0;
        for (double b : bits) m2 += (b - mean) * (b - mean);
        const double sd = std::sqrt(m2 / static_cast<double>(bits.size() - 1));
        const double se = sd / std::sqrt(static_cast<double>(bits.size()));
        const double z = stats::normal_quantile(0.975);
        double lo = mean - z * se;
        const double hi = mean + z * se;
        if (lo < 0.0) lo = 0.0;
        if (std::isfinite(lo) && std::isfinite(hi)) *ci = stats::Interval{lo, hi, true};
    }
    return mean;
}

double uniform_bpb(uint32_t vocab) {
    if (vocab == 0) return kNaN;
    if (vocab == 1) return 0.0;
    return std::log2(static_cast<double>(vocab));
}

double ngram_bpb(const std::vector<uint32_t>& corpus, uint32_t order) {
    if (order == 0) order = 1;
    if (corpus.size() <= order) return kNaN;

    uint32_t vocab = 0;
    for (uint32_t tok : corpus) vocab = std::max(vocab, tok + 1);
    if (vocab == 0) return kNaN;

    using Ctx = std::vector<uint32_t>;
    std::map<Ctx, std::map<uint32_t, uint32_t>> counts;
    for (size_t t = order - 1; t < corpus.size(); ++t) {
        Ctx ctx(corpus.begin() + static_cast<std::ptrdiff_t>(t - (order - 1)),
                corpus.begin() + static_cast<std::ptrdiff_t>(t));
        ++counts[ctx][corpus[t]];
    }

    double total = 0.0;
    size_t n = 0;
    for (size_t t = order - 1; t < corpus.size(); ++t) {
        Ctx ctx(corpus.begin() + static_cast<std::ptrdiff_t>(t - (order - 1)),
                corpus.begin() + static_cast<std::ptrdiff_t>(t));
        const auto it = counts.find(ctx);
        uint32_t tot = 0;
        uint32_t seen = 0;
        if (it != counts.end()) {
            for (const auto& kv : it->second) tot += kv.second;
            const auto jt = it->second.find(corpus[t]);
            if (jt != it->second.end()) seen = jt->second;
        }
        const double p =
            static_cast<double>(seen + 1) / static_cast<double>(tot + vocab);
        total += -std::log2(p);
        ++n;
    }
    return n ? total / static_cast<double>(n) : kNaN;
}

namespace {

/* Add-k n-gram cross-entropy: counts from `train`, scored on `eval`. */
double ngram_cross_bpb(const std::vector<uint32_t>& train,
                       const std::vector<uint32_t>& eval, uint32_t order,
                       double k) {
    if (order == 0) order = 1;
    if (train.size() < order || eval.size() < order || !(k > 0.0)) return kNaN;

    std::map<uint32_t, uint32_t> index;
    for (uint32_t tok : train) {
        if (index.find(tok) == index.end()) {
            index.emplace(tok, static_cast<uint32_t>(index.size()));
        }
    }
    const uint32_t oov = static_cast<uint32_t>(index.size());
    const uint32_t V = oov + 1;
    auto id = [&](uint32_t tok) {
        const auto it = index.find(tok);
        return it == index.end() ? oov : it->second;
    };

    std::vector<uint32_t> train_ids;
    train_ids.reserve(train.size());
    for (uint32_t tok : train) train_ids.push_back(id(tok));

    using Ctx = std::vector<uint32_t>;
    std::map<Ctx, std::map<uint32_t, uint32_t>> counts;
    for (size_t t = order - 1; t < train_ids.size(); ++t) {
        Ctx ctx(train_ids.begin() + static_cast<std::ptrdiff_t>(t - (order - 1)),
                train_ids.begin() + static_cast<std::ptrdiff_t>(t));
        ++counts[ctx][train_ids[t]];
    }

    double total = 0.0;
    size_t n = 0;
    Ctx ctx(order - 1);
    for (size_t t = order - 1; t < eval.size(); ++t) {
        for (uint32_t j = 0; j + 1 < order; ++j) {
            ctx[j] = id(eval[t - (order - 1) + j]);
        }
        const uint32_t target = id(eval[t]);
        uint32_t tot = 0;
        uint32_t seen = 0;
        const auto it = counts.find(ctx);
        if (it != counts.end()) {
            for (const auto& kv : it->second) tot += kv.second;
            const auto jt = it->second.find(target);
            if (jt != it->second.end()) seen = jt->second;
        }
        const double p = (static_cast<double>(seen) + k) /
                         (static_cast<double>(tot) + k * static_cast<double>(V));
        total += -std::log2(p);
        ++n;
    }
    return n ? total / static_cast<double>(n) : kNaN;
}

/* Mean add-k bpb over contiguous folds of `train` (the scored fold is never in
 * its own counts).  Deterministic. */
double ngram_cv_bpb(const std::vector<uint32_t>& train, uint32_t order, double k,
                    uint32_t folds) {
    if (folds < 2 || train.size() < static_cast<size_t>(order) * 2) return kNaN;
    double total = 0.0;
    size_t used = 0;
    for (uint32_t f = 0; f < folds; ++f) {
        const size_t lo = train.size() * f / folds;
        const size_t hi = train.size() * (f + 1) / folds;
        if (hi - lo < order) continue;
        std::vector<uint32_t> part_train;
        part_train.reserve(train.size() - (hi - lo));
        for (size_t i = 0; i < lo; ++i) part_train.push_back(train[i]);
        for (size_t i = hi; i < train.size(); ++i) part_train.push_back(train[i]);
        if (part_train.size() < order) continue;
        const std::vector<uint32_t> part_eval(
            train.begin() + static_cast<std::ptrdiff_t>(lo),
            train.begin() + static_cast<std::ptrdiff_t>(hi));
        const double v = ngram_cross_bpb(part_train, part_eval, order, k);
        if (std::isfinite(v)) {
            total += v;
            ++used;
        }
    }
    return used ? total / static_cast<double>(used) : kNaN;
}

} // namespace

double ngram_bpb_from(const std::vector<uint32_t>& train,
                      const std::vector<uint32_t>& eval, uint32_t order,
                      double* smoothing_k) {
    if (smoothing_k) *smoothing_k = kNaN;
    if (order == 0) order = 1;
    if (train.size() < order || eval.size() < order) return kNaN;

    static constexpr double kGrid[] = {0.001, 0.01, 0.05, 0.1, 0.25,
                                       0.5,   1.0,  2.0,  5.0, 10.0};
    double best = kNaN;
    double best_k = 1.0;
    for (double k : kGrid) {
        const double cv = ngram_cv_bpb(train, order, k, 5);
        if (std::isfinite(cv) && (!std::isfinite(best) || cv < best)) {
            best = cv;
            best_k = k;
        }
    }
    if (smoothing_k) *smoothing_k = best_k;
    return ngram_cross_bpb(train, eval, order, best_k);
}

/* ============================================================================
 * Grammar: expressions and parameter records
 * ========================================================================== */

namespace grammar {
namespace {

constexpr int kNeedUnbounded = 1 << 24;

bool is_number(uint32_t t) noexcept {
    return t >= kNumberBase && t < kNumberBase + 9u;
}
bool is_variable(uint32_t t) noexcept { return t >= kVarX && t <= kVarT; }
bool is_unary(uint32_t t) noexcept {
    return t == kNeg || t == kSin || t == kCos || t == kExp || t == kSqrt;
}
bool is_binary(uint32_t t) noexcept {
    return t == kAdd || t == kSub || t == kMul || t == kPow;
}
bool is_param_name(uint32_t t) noexcept {
    return t == kParamK || t == kParamM || t == kParamMu;
}
bool is_param_value(uint32_t t) noexcept {
    return t >= kParamValueBase && t < kParamValueBase + kParamLevels;
}

int apply_need(int need, uint32_t t) noexcept {
    if (need <= 0) return (t == kEnd) ? 0 : -1;
    if (is_number(t) || is_variable(t)) return need - 1;
    if (is_unary(t)) return need;
    if (is_binary(t)) return need + 1;
    return -1;
}

int need_of(const std::vector<uint32_t>& tokens, bool* complete) {
    int need = 1;
    bool saw_end = false;
    for (std::size_t i = 0; i < tokens.size(); ++i) {
        const uint32_t t = tokens[i];
        if (i == 0 && t == kBos) continue;
        if (t == kBos) return -1;
        if (t == kEnd) {
            saw_end = true;
            if (need != 0 || i + 1 != tokens.size()) return -1;
            break;
        }
        need = apply_need(need, t);
        if (need < 0) return -1;
        if (need > kNeedUnbounded) return -1;
    }
    if (complete) *complete = saw_end && need == 0;
    return need;
}

const char* op_text(uint32_t t) noexcept {
    switch (t) {
        case kAdd: return "+";
        case kSub: return "-";
        case kMul: return "*";
        case kPow: return "^";
        case kNeg: return "neg";
        case kSin: return "sin";
        case kCos: return "cos";
        case kExp: return "exp";
        case kSqrt: return "sqrt";
        default: return "?";
    }
}

std::optional<Expr> parse_one(std::size_t& i, const std::vector<uint32_t>& toks) {
    if (i >= toks.size()) return std::nullopt;
    const uint32_t t = toks[i++];
    Expr e;
    if (is_number(t)) {
        e.kind = Expr::Kind::Number;
        e.number = static_cast<int64_t>(t - kNumberBase) + kNumberMin;
        return e;
    }
    if (is_variable(t)) {
        e.kind = Expr::Kind::Variable;
        e.var = t - kVarX;
        return e;
    }
    if (is_unary(t)) {
        std::optional<Expr> c = parse_one(i, toks);
        if (!c) return std::nullopt;
        e.kind = Expr::Kind::Unary;
        e.op = t;
        e.children.push_back(std::move(*c));
        return e;
    }
    if (is_binary(t)) {
        std::optional<Expr> a = parse_one(i, toks);
        if (!a) return std::nullopt;
        std::optional<Expr> b = parse_one(i, toks);
        if (!b) return std::nullopt;
        e.kind = Expr::Kind::Binary;
        e.op = t;
        e.children.push_back(std::move(*a));
        e.children.push_back(std::move(*b));
        return e;
    }
    return std::nullopt;
}

struct InfixParser {
    std::string_view s;
    std::size_t i = 0;

    void skip() {
        while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    }
    bool eat(char c) {
        skip();
        if (i < s.size() && s[i] == c) {
            ++i;
            return true;
        }
        return false;
    }
    std::optional<std::string> ident() {
        skip();
        const std::size_t b = i;
        while (i < s.size() &&
               (std::isalpha(static_cast<unsigned char>(s[i])) || s[i] == '_')) {
            ++i;
        }
        if (i == b) return std::nullopt;
        return std::string(s.substr(b, i - b));
    }

    std::optional<Expr> parse_expr() {
        std::optional<Expr> lhs = parse_term();
        if (!lhs) return std::nullopt;
        for (;;) {
            skip();
            uint32_t op = 0;
            if (i < s.size() && s[i] == '+') op = kAdd;
            else if (i < s.size() && s[i] == '-') op = kSub;
            else break;
            ++i;
            std::optional<Expr> rhs = parse_term();
            if (!rhs) return std::nullopt;
            Expr e;
            e.kind = Expr::Kind::Binary;
            e.op = op;
            e.children.push_back(std::move(*lhs));
            e.children.push_back(std::move(*rhs));
            lhs = std::move(e);
        }
        return lhs;
    }

    std::optional<Expr> parse_term() {
        std::optional<Expr> lhs = parse_power();
        if (!lhs) return std::nullopt;
        for (;;) {
            skip();
            uint32_t op = 0;
            if (i < s.size() && s[i] == '*') op = kMul;
            else break;
            ++i;
            std::optional<Expr> rhs = parse_power();
            if (!rhs) return std::nullopt;
            Expr e;
            e.kind = Expr::Kind::Binary;
            e.op = op;
            e.children.push_back(std::move(*lhs));
            e.children.push_back(std::move(*rhs));
            lhs = std::move(e);
        }
        return lhs;
    }

    std::optional<Expr> parse_power() {
        std::optional<Expr> base = parse_atom();
        if (!base) return std::nullopt;
        skip();
        if (i < s.size() && s[i] == '^') {
            ++i;
            std::optional<Expr> exp = parse_power(); /* right associative */
            if (!exp) return std::nullopt;
            Expr e;
            e.kind = Expr::Kind::Binary;
            e.op = kPow;
            e.children.push_back(std::move(*base));
            e.children.push_back(std::move(*exp));
            return e;
        }
        return base;
    }

    std::optional<Expr> parse_atom() {
        skip();
        if (i >= s.size()) return std::nullopt;
        if (s[i] == '(') {
            ++i;
            std::optional<Expr> inner = parse_expr();
            if (!inner) return std::nullopt;
            if (!eat(')')) return std::nullopt;
            return inner;
        }
        if (s[i] == '-' || std::isdigit(static_cast<unsigned char>(s[i]))) {
            bool neg = false;
            if (s[i] == '-') {
                neg = true;
                ++i;
            }
            const std::size_t b = i;
            while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) ++i;
            if (i == b) return std::nullopt;
            const int v = std::stoi(std::string(s.substr(b, i - b)));
            Expr e;
            e.kind = Expr::Kind::Number;
            e.number = neg ? -v : v;
            return e;
        }
        std::optional<std::string> name = ident();
        if (!name) return std::nullopt;
        uint32_t var = 0;
        bool is_var = true;
        if (*name == "x") var = 0;
        else if (*name == "y") var = 1;
        else if (*name == "n") var = 2;
        else if (*name == "t") var = 3;
        else is_var = false;

        uint32_t fn = 0;
        if (*name == "neg") fn = kNeg;
        else if (*name == "sin") fn = kSin;
        else if (*name == "cos") fn = kCos;
        else if (*name == "exp") fn = kExp;
        else if (*name == "sqrt") fn = kSqrt;

        if (is_var) {
            Expr e;
            e.kind = Expr::Kind::Variable;
            e.var = var;
            return e;
        }
        if (fn != 0) {
            if (!eat('(')) return std::nullopt;
            std::optional<Expr> inner = parse_expr();
            if (!inner) return std::nullopt;
            if (!eat(')')) return std::nullopt;
            Expr e;
            e.kind = Expr::Kind::Unary;
            e.op = fn;
            e.children.push_back(std::move(*inner));
            return e;
        }
        return std::nullopt;
    }
};

uint32_t param_name_token(const std::string& name) noexcept {
    if (name == "k") return kParamK;
    if (name == "m") return kParamM;
    if (name == "mu") return kParamMu;
    return kBos;
}

std::string param_token_name(uint32_t t) {
    if (t == kParamK) return "k";
    if (t == kParamM) return "m";
    if (t == kParamMu) return "mu";
    return {};
}

uint32_t quantize(double value, ParamRange range) {
    if (!(range.second > range.first)) return 0;
    double frac = (value - range.first) / (range.second - range.first);
    if (!(frac > 0.0)) frac = 0.0;
    if (frac > 1.0) frac = 1.0;
    const double scaled = frac * static_cast<double>(kParamLevels - 1);
    long level = std::lround(scaled);
    if (level < 0) level = 0;
    if (level > static_cast<long>(kParamLevels - 1)) {
        level = static_cast<long>(kParamLevels - 1);
    }
    return static_cast<uint32_t>(level);
}

double dequantize(uint32_t level, ParamRange range) {
    const double frac =
        static_cast<double>(level) / static_cast<double>(kParamLevels - 1);
    return range.first + frac * (range.second - range.first);
}

} // namespace

const char* token_text(uint32_t token) noexcept {
    static const char* const kNames[kCount] = {
        "<bos>", "</s>", "-4", "-3", "-2", "-1", "0", "1", "2", "3", "4",
        "x", "y", "n", "t", "+", "-", "*", "^", "neg", "sin", "cos", "exp",
        "sqrt", "<p>", "</p>", "k", "m", "mu", "v0", "v1", "v2", "v3", "v4",
        "v5", "v6", "v7", "v8"};
    return token < kCount ? kNames[token] : "?";
}

const std::vector<std::string>& vocabulary() {
    static const std::vector<std::string> v = [] {
        std::vector<std::string> out;
        out.reserve(kCount);
        for (uint32_t i = 0; i < kCount; ++i) out.emplace_back(token_text(i));
        return out;
    }();
    return v;
}

uint32_t vocab_size() noexcept { return kCount; }

const char* variable_name(uint32_t var) noexcept {
    switch (var) {
        case 0: return "x";
        case 1: return "y";
        case 2: return "n";
        case 3: return "t";
        default: return "?";
    }
}

bool prefix_valid(const std::vector<uint32_t>& tokens) {
    bool complete = false;
    return need_of(tokens, &complete) >= 0;
}

bool is_complete(const std::vector<uint32_t>& tokens) {
    bool complete = false;
    const int need = need_of(tokens, &complete);
    return need >= 0 && complete;
}

std::vector<uint32_t> allowed_next(const std::vector<uint32_t>& prefix,
                                  uint32_t remaining) {
    std::vector<uint32_t> out;
    bool complete = false;
    const int need = need_of(prefix, &complete);
    if (need < 0) return out;
    if (need == 0) {
        out.push_back(kEnd);
        return out;
    }
    auto budget_ok = [remaining](int need_after) {
        if (remaining == std::numeric_limits<uint32_t>::max()) return true;
        return need_after >= 0 && need_after <= static_cast<int>(remaining);
    };
    for (uint32_t t = kNumberBase; t < kNumberBase + 9u; ++t) {
        if (budget_ok(need - 1)) out.push_back(t);
    }
    for (uint32_t t = kVarX; t <= kVarT; ++t) {
        if (budget_ok(need - 1)) out.push_back(t);
    }
    for (uint32_t t : {kAdd, kSub, kMul, kPow}) {
        if (budget_ok(need + 1)) out.push_back(t);
    }
    for (uint32_t t : {kNeg, kSin, kCos, kExp, kSqrt}) {
        if (budget_ok(need)) out.push_back(t);
    }
    return out;
}

std::optional<Expr> parse(const std::vector<uint32_t>& tokens) {
    if (!is_complete(tokens)) return std::nullopt;
    std::size_t i = (!tokens.empty() && tokens[0] == kBos) ? 1 : 0;
    std::optional<Expr> e = parse_one(i, tokens);
    if (!e) return std::nullopt;
    if (i >= tokens.size() || tokens[i] != kEnd) return std::nullopt;
    return e;
}

std::vector<uint32_t> serialize(const Expr& expr) {
    std::vector<uint32_t> out;
    out.push_back(kBos);
    std::function<void(const Expr&)> emit = [&](const Expr& e) {
        switch (e.kind) {
            case Expr::Kind::Number:
                out.push_back(kNumberBase +
                              static_cast<uint32_t>(e.number - kNumberMin));
                break;
            case Expr::Kind::Variable:
                out.push_back(kVarX + e.var);
                break;
            case Expr::Kind::Unary:
                out.push_back(e.op);
                emit(e.children.at(0));
                break;
            case Expr::Kind::Binary:
                out.push_back(e.op);
                emit(e.children.at(0));
                emit(e.children.at(1));
                break;
        }
    };
    emit(expr);
    out.push_back(kEnd);
    return out;
}

std::string to_infix(const Expr& expr) {
    switch (expr.kind) {
        case Expr::Kind::Number: return std::to_string(expr.number);
        case Expr::Kind::Variable: return variable_name(expr.var);
        case Expr::Kind::Unary:
            return std::string(op_text(expr.op)) + "(" +
                   to_infix(expr.children.at(0)) + ")";
        case Expr::Kind::Binary:
            return "(" + to_infix(expr.children.at(0)) + " " +
                   op_text(expr.op) + " " + to_infix(expr.children.at(1)) + ")";
    }
    return "?";
}

std::optional<Expr> from_infix(std::string_view text) {
    InfixParser parser{text, 0};
    std::optional<Expr> e = parser.parse_expr();
    if (!e) return std::nullopt;
    parser.skip();
    if (parser.i != text.size()) return std::nullopt;
    return e;
}

double evaluate(const Expr& expr, double x, double y, double n, double t) {
    switch (expr.kind) {
        case Expr::Kind::Number: return static_cast<double>(expr.number);
        case Expr::Kind::Variable:
            switch (expr.var) {
                case 0: return x;
                case 1: return y;
                case 2: return n;
                default: return t;
            }
        case Expr::Kind::Unary: {
            const double a = evaluate(expr.children.at(0), x, y, n, t);
            switch (expr.op) {
                case kNeg: return -a;
                case kSin: return std::sin(a);
                case kCos: return std::cos(a);
                case kExp: return std::exp(a);
                case kSqrt: return a >= 0.0 ? std::sqrt(a) : kNaN;
                default: return kNaN;
            }
        }
        case Expr::Kind::Binary: {
            const double a = evaluate(expr.children.at(0), x, y, n, t);
            const double b = evaluate(expr.children.at(1), x, y, n, t);
            switch (expr.op) {
                case kAdd: return a + b;
                case kSub: return a - b;
                case kMul: return a * b;
                case kPow: return std::pow(a, b);
                default: return kNaN;
            }
        }
    }
    return kNaN;
}

std::vector<uint32_t> encode_params(
    const std::map<std::string, double>& values,
    const std::map<std::string, ParamRange>& ranges) {
    std::vector<uint32_t> out;
    if (ranges.empty()) return out;
    out.push_back(kBos);
    out.push_back(kParamBegin);
    for (const auto& entry : ranges) {
        const uint32_t name = param_name_token(entry.first);
        if (name == kBos) continue;
        double value = 0.5 * (entry.second.first + entry.second.second);
        if (const auto it = values.find(entry.first); it != values.end()) {
            value = it->second;
        }
        out.push_back(name);
        out.push_back(kParamValueBase + quantize(value, entry.second));
    }
    out.push_back(kParamEnd);
    out.push_back(kEnd);
    return out;
}

std::map<std::string, double> decode_params(
    const std::vector<uint32_t>& tokens,
    const std::map<std::string, ParamRange>& ranges) {
    std::map<std::string, double> out;
    for (std::size_t i = 0; i + 1 < tokens.size(); ++i) {
        if (!is_param_name(tokens[i])) continue;
        if (!is_param_value(tokens[i + 1])) continue;
        const std::string name = param_token_name(tokens[i]);
        const auto it = ranges.find(name);
        if (it == ranges.end()) continue;
        out[name] =
            dequantize(tokens[i + 1] - kParamValueBase, it->second);
        ++i;
    }
    return out;
}

} // namespace grammar

/* ============================================================================
 * Generative training, proposal and the propose -> verify -> learn loop
 * ========================================================================== */

namespace {

using grammar::Expr;
using grammar::kAdd;
using grammar::kBos;
using grammar::kEnd;
using grammar::kMul;
using grammar::kParamBegin;
using grammar::kParamEnd;
using grammar::kParamLevels;
using grammar::kPow;
using grammar::kSub;
using grammar::kVarN;

std::vector<uint32_t> flatten(const std::vector<std::vector<uint32_t>>& seqs) {
    std::vector<uint32_t> out;
    for (const auto& s : seqs) out.insert(out.end(), s.begin(), s.end());
    return out;
}

Expr number(int64_t v) {
    Expr e;
    e.kind = Expr::Kind::Number;
    e.number = v;
    return e;
}
Expr variable(uint32_t v) {
    Expr e;
    e.kind = Expr::Kind::Variable;
    e.var = v;
    return e;
}
Expr binary(uint32_t op, Expr a, Expr b) {
    Expr e;
    e.kind = Expr::Kind::Binary;
    e.op = op;
    e.children.push_back(std::move(a));
    e.children.push_back(std::move(b));
    return e;
}
Expr unary(uint32_t op, Expr a) {
    Expr e;
    e.kind = Expr::Kind::Unary;
    e.op = op;
    e.children.push_back(std::move(a));
    return e;
}

/* The parameter-record grammar: <p> (name value)* </p> </s>, sampled with a
 * fixed one-pair template so the proposal is always a complete record. */
uint32_t sample_next(ModelType& model, const std::vector<uint32_t>& prefix,
                     const std::vector<uint32_t>& allowed, Rng& rng);

std::vector<uint32_t> sample_param_tokens(
    ModelType& model, const std::map<std::string, grammar::ParamRange>& ranges,
    Rng& rng) {
    std::vector<uint32_t> prefix{kBos, kParamBegin};
    std::vector<uint32_t> names;
    for (const auto& entry : ranges) {
        if (entry.first == "k") names.push_back(grammar::kParamK);
        else if (entry.first == "m") names.push_back(grammar::kParamM);
        else if (entry.first == "mu") names.push_back(grammar::kParamMu);
    }
    if (names.empty()) return prefix;
    const uint32_t name = sample_next(model, prefix, names, rng);
    prefix.push_back(name);
    std::vector<uint32_t> levels;
    for (uint32_t l = 0; l < kParamLevels; ++l) {
        levels.push_back(grammar::kParamValueBase + l);
    }
    prefix.push_back(sample_next(model, prefix, levels, rng));
    prefix.push_back(kParamEnd);
    prefix.push_back(kEnd);
    return prefix;
}

uint32_t sample_from_logits(const float* row, uint32_t vocab,
                            const std::vector<uint32_t>& allowed, Rng& rng) {
    if (allowed.empty()) return kEnd;
    double mx = -std::numeric_limits<double>::infinity();
    for (uint32_t t : allowed) {
        if (t < vocab) mx = std::max(mx, static_cast<double>(row[t]));
    }
    if (!std::isfinite(mx)) {
        return allowed[static_cast<std::size_t>(rng.next() % allowed.size())];
    }
    double sum = 0.0;
    std::vector<double> w(allowed.size());
    for (std::size_t i = 0; i < allowed.size(); ++i) {
        const uint32_t t = allowed[i];
        w[i] = t < vocab ? std::exp(static_cast<double>(row[t]) - mx) : 1.0;
        sum += w[i];
    }
    if (!(sum > 0.0)) {
        return allowed[static_cast<std::size_t>(rng.next() % allowed.size())];
    }
    const double u = static_cast<double>(rng.next() >> 11) *
                     (1.0 / 9007199254740992.0) * sum;
    double acc = 0.0;
    for (std::size_t i = 0; i < allowed.size(); ++i) {
        acc += w[i];
        if (u <= acc) return allowed[i];
    }
    return allowed.back();
}

uint32_t sample_next(ModelType& model, const std::vector<uint32_t>& prefix,
                     const std::vector<uint32_t>& allowed, Rng& rng) {
    const ForwardOutput out = model.forward(prefix);
    const uint32_t vocab = static_cast<uint32_t>(grammar::vocab_size());
    if (out.logits.size() < static_cast<std::size_t>(prefix.size()) * vocab ||
        prefix.empty()) {
        return allowed[static_cast<std::size_t>(rng.next() % allowed.size())];
    }
    const float* row = out.logits.data() +
                       (prefix.size() - 1) * static_cast<std::size_t>(vocab);
    return sample_from_logits(row, vocab, allowed, rng);
}

double fitness_of(EvidenceRank rank) noexcept {
    switch (rank) {
        case EvidenceRank::CertifiedRestricted: return 1.0;
        case EvidenceRank::InvariantChecked: return 0.6;
        case EvidenceRank::Evidenced: return 0.5;
        case EvidenceRank::Rejected: return 0.25;
        case EvidenceRank::NoData: return 0.05;
    }
    return 0.05;
}

cyber::discovery::Verdict discovery_verdict(EvidenceRank rank) noexcept {
    switch (rank) {
        case EvidenceRank::CertifiedRestricted:
            return cyber::discovery::Verdict::Proven;
        case EvidenceRank::InvariantChecked:
        case EvidenceRank::Evidenced:
            return cyber::discovery::Verdict::Evidenced;
        case EvidenceRank::Rejected:
            return cyber::discovery::Verdict::Refuted;
        case EvidenceRank::NoData:
            return cyber::discovery::Verdict::NoData;
    }
    return cyber::discovery::Verdict::NoData;
}

/*
 * One Plan-25 receipt for a verified ModelLab candidate.  The proposer is the
 * generative model; the judge is the independent verifier that produced the
 * record (the finite-exhaustion proof engine for math, the invariant check for
 * physics).  The certificate text restates exactly what that judge
 * established, so the fabrication gate can review it:
 *   - math certified  -> "exhaustive-domain;...": full-domain evidence,
 *   - rejected        -> "counterexample;...",
 *   - physics checked -> "invariant-drift;...": numerical evidence.  Only a
 *     pass on the disjoint held-out split is positive evidence; a train-only
 *     pass keeps held_out at 0 and the gate flags it SeenOnly.
 * held_out is the sum of the held-out trajectories and neighbouring parameter
 * vectors actually evaluated, never an invented number: each axis is 0 unless
 * its split was constructed and run, and the candidate records them apart.
 */
cyber::discovery::DiscoveryReceipt discovery_receipt(const CandidateRecord& rec) {
    cyber::discovery::DiscoveryReceipt receipt;
    receipt.domain = rec.domain;
    receipt.claim = rec.claim.empty() ? rec.verdict : rec.claim;
    receipt.verdict = discovery_verdict(rec.rank);
    receipt.producer_plane = "model-lab/proposer";
    receipt.judge_plane =
        rec.domain == "physics" ? "physics/invariant-check" : "proof/engine";
    receipt.checks =
        rec.domain == "physics"
            ? std::max<std::size_t>(1, rec.training_checks + rec.held_out_checks +
                                          rec.param_held_out_checks)
            : 1;
    /* held_out is the sum of the two disjoint axes (trajectory + parameter),
     * each of which is recorded and labelled separately on the candidate. */
    receipt.held_out = rec.held_out_checks + rec.param_held_out_checks;
    if (rec.rank == EvidenceRank::NoData) {
        receipt.nodata_reason =
            rec.detail.empty() ? "NODATA:no-evidence" : rec.detail;
        return receipt;
    }
    const char* kind = rec.rank == EvidenceRank::Rejected
                           ? "counterexample"
                           : (rec.domain == "physics" ? "invariant-drift"
                                                      : "exhaustive-domain");
    receipt.certificate = std::string(kind) + ";" + rec.detail +
                          ";sha256=" + rec.certificate_sha256;
    return receipt;
}

/* What happened to one candidate at the archive boundary. */
struct ArchiveDecision {
    bool reviewed = false;            /* passed the fabrication gate */
    bool retained = false;            /* became the cell incumbent */
    bool unreviewed = false;          /* kept on the ungated surface */
    std::string receipt_sha256;
    std::vector<std::string> fabrication_flags;
};

ArchiveDecision archive_candidate(cyber::discovery::DiscoveryArchive& archive,
                                  const CandidateRecord& rec) {
    ArchiveDecision decision;
    cyber::discovery::ArchiveCell cell;
    cell.descriptor = rec.domain + "/" + rec.verdict;
    cell.claim = rec.claim.empty() ? rec.verdict : rec.claim;
    cell.fitness = rec.fitness;
    cell.verdict = discovery_verdict(rec.rank);

    /* A held-out failure is a witness against the candidate, but it is not
     * admissible evidence for the archive: the candidate is rejected and the
     * witness trajectory is kept in the record only. */
    if (rec.held_out_failed) return decision;

    /* A rejection issued before any verification (no claim, no certificate)
     * is a typed refusal, not judged evidence: there is nothing to archive. */
    if (rec.rank == EvidenceRank::Rejected && rec.claim.empty() &&
        rec.certificate_sha256.empty()) {
        return decision;
    }

    /* A vacuous refusal is not judged evidence either: the specification
     * accepted a mutated subject, so the certificate says nothing about this
     * candidate.  It is reported (rank REJECTED, typed reason) but never
     * retained.  Under the cut-wire the audit is SKIPPED and this branch does
     * not fire, which is exactly the old base-only behaviour. */
    if (rec.vacuity_verdict == "VACUOUS") return decision;

    /* A NoData record is a typed absence, not judged evidence.  It stays on
     * the explicit unreviewed surface and is never treated as admissible. */
    if (rec.rank == EvidenceRank::NoData) {
        archive.insert(cell);
        decision.unreviewed = !archive.unreviewed(cell.descriptor).empty();
        return decision;
    }

    cyber::discovery::DiscoveryReceipt receipt = discovery_receipt(rec);
    cyber::discovery::FabricationContext context;
    context.proposer_artifact = receipt.claim;
    decision.retained =
        cyber::discovery::admit_judged(archive, cell, receipt, context);
    decision.fabrication_flags = receipt.fabrication_flags;
    decision.reviewed =
        decision.retained ||
        (receipt.fabrication_flags.empty() || receipt.fabrication_override);
    decision.receipt_sha256 = receipt.receipt_sha256;
    return decision;
}

/* ---- Math subject and its mutants ----------------------------------------
 *
 * The vacuity audit needs the candidate as a SUBJECT (int64 -> int64) plus a
 * SPECIFICATION.  The specification is exactly the certificate's predicate
 * (`value >= 0`), and the subject is the expression's value abstracted to an
 * integer that preserves its SIGN exactly:
 *
 *   v > 0  -> floor(v) + 1 >= 1
 *   v == 0 -> 0
 *   v < 0  -> ceil(v) - 1 <= -1
 *
 * so `code(v) >= 0` <=> `v >= 0`: the audit judges the same specification as
 * the original claim, never a different one.  The abstraction is monotone and
 * magnitude-preserving up to one unit, which is what the mutants need to be
 * distinguishable.  A non-finite value has no sign: it throws, so the base
 * proof reports NODATA:predicate-not-total (typed absence) instead of a pass.
 */
std::int64_t sign_code(double v) {
    if (!std::isfinite(v)) throw std::domain_error("NODATA:subject-not-finite");
    constexpr double kLimit = 9.0e18;
    if (v >= kLimit) return std::numeric_limits<std::int64_t>::max();
    if (v <= -kLimit) return std::numeric_limits<std::int64_t>::min();
    if (v > 0.0) return static_cast<std::int64_t>(std::floor(v)) + 1;
    if (v < 0.0) return static_cast<std::int64_t>(std::ceil(v)) - 1;
    return 0;
}

cyber::proof::Subject math_subject(const Expr& expr) {
    return [expr](std::int64_t n) {
        return sign_code(grammar::evaluate(expr, 0.0, 0.0, static_cast<double>(n), 0.0));
    };
}

Expr number_expr(std::int64_t value) {
    Expr e;
    e.kind   = Expr::Kind::Number;
    e.number = value;
    return e;
}

Expr unary_expr(uint32_t op, Expr child) {
    Expr e;
    e.kind = Expr::Kind::Unary;
    e.op   = op;
    e.children.push_back(std::move(child));
    return e;
}

Expr binary_expr(uint32_t op, Expr lhs, Expr rhs) {
    Expr e;
    e.kind = Expr::Kind::Binary;
    e.op   = op;
    e.children.push_back(std::move(lhs));
    e.children.push_back(std::move(rhs));
    return e;
}

Expr variable_expr(uint32_t var) {
    Expr e;
    e.kind = Expr::Kind::Variable;
    e.var  = var;
    return e;
}

/* Deterministic semantics-changing bug injections into the subject expression:
 *   M1 negate        - the sign of the value is flipped;
 *   M2 off-by-one    - the value is one too small;
 *   M3 linear        - the expression is replaced by n;
 *   M4 domain-shift  - the value is shifted below zero somewhere on [lo,hi].
 * A candidate whose `>= 0` specification cannot see any of them (for example a
 * strictly positive constant, where M2 still satisfies the spec) is VACUOUS:
 * the specification accepted a mutated subject, so the certificate does not
 * pin the candidate down.  Mutants that are equivalent on the scanned domain
 * are dropped by audit_vacuity as NODATA, never counted as killed.
 */
std::vector<cyber::proof::SubjectMutant> math_subject_mutants(const Expr& expr,
                                                             std::int64_t lo,
                                                             std::int64_t hi) {
    std::vector<cyber::proof::SubjectMutant> mutants;
    mutants.push_back(
        {"M1:negate", math_subject(unary_expr(grammar::kNeg, expr)), 0});
    mutants.push_back({"M2:off-by-one",
                       math_subject(binary_expr(grammar::kSub, expr, number_expr(1))),
                       0});
    mutants.push_back({"M3:linear", math_subject(variable_expr(2)), 0});

    /* Domain width in unsigned arithmetic: hi - lo + 1 is exact modulo 2^64
     * for hi >= lo, and the full-domain case wraps to 0. */
    std::int64_t width = 1;
    if (hi >= lo) {
        const std::uint64_t span = static_cast<std::uint64_t>(hi) -
                                  static_cast<std::uint64_t>(lo) + 1ULL;
        width = (span == 0 || span > static_cast<std::uint64_t>(
                                            std::numeric_limits<std::int64_t>::max()))
                    ? std::numeric_limits<std::int64_t>::max()
                    : static_cast<std::int64_t>(span);
    }
    mutants.push_back({"M4:domain-shift",
                       math_subject(binary_expr(grammar::kSub, expr, number_expr(width))),
                       0});
    return mutants;
}

/* One math candidate through the acceptance gate: the base proof must succeed
 * AND the specification must be non-vacuous under subject mutation.  The
 * audit verdict is recorded on the record (and in its detail, which the Plan-25
 * receipt embeds in the certificate text), so a refusal is never a bare
 * REJECTED: it carries the typed reason and names the surviving mutant. */
CandidateRecord verify_math_candidate(const std::vector<uint32_t>& tokens,
                                      std::int64_t lo, std::int64_t hi,
                                      const cyber::proof::VacuityOptions& options) {
    CandidateRecord rec;
    rec.domain = "math";
    rec.tokens = tokens;
    const std::optional<Expr> expr = grammar::parse(tokens);
    if (!expr) {
        rec.verdict = "QUARANTINED";
        rec.rank = EvidenceRank::NoData;
        rec.detail = "NODATA:parse-failed";
        rec.claim = "unparsed";
        rec.fitness = fitness_of(rec.rank);
        return rec;
    }
    rec.claim = grammar::to_infix(*expr) + " >= 0 on [" + std::to_string(lo) +
                "," + std::to_string(hi) + "]";

    cyber::proof::VacuityRequest request;
    request.claim_id = "model-lab-math";
    request.subject  = math_subject(*expr);
    request.spec     = [](std::int64_t, std::int64_t value) { return value >= 0; };
    request.lo       = lo;
    request.hi       = hi;

    cyber::proof::VacuityOptions effective = options;
    effective.preferred = cyber::proof::ProofClass::FiniteExhaustion;
    if (effective.mutants.empty()) {
        effective.mutants = math_subject_mutants(*expr, lo, hi);
    }

    const cyber::proof::ProofAcceptance acceptance =
        cyber::proof::accept_claim(request, effective);
    rec.acceptance       = acceptance.verdict;
    rec.vacuity_verdict  = acceptance.vacuity.verdict;
    rec.vacuity_reason   = acceptance.reason;
    rec.vacuity_sha256   = acceptance.vacuity.sha256;
    rec.certificate_sha256 = acceptance.base.sha256;

    const std::string audit =
        ";vacuity=" + acceptance.vacuity.verdict + ":" + acceptance.vacuity.reason +
        ";vacuity_sha256=" + acceptance.vacuity.sha256;

    if (acceptance.accepted) {
        rec.verdict = "CERTIFIED_RESTRICTED";
        rec.rank = EvidenceRank::CertifiedRestricted;
        rec.detail = "class=FiniteExhaustion domain=[" + std::to_string(lo) +
                     "," + std::to_string(hi) + "] checks=" +
                     std::to_string(acceptance.base.checks) +
                     " (finite-domain proof only)" + audit;
    } else if (acceptance.verdict == "REFUSED") {
        rec.verdict = "REJECTED";
        rec.rank = EvidenceRank::Rejected;
        if (acceptance.base.verdict == "REFUTED") {
            rec.detail = "counterexample=" +
                         std::to_string(acceptance.base.counterexample) +
                         " domain=[" + std::to_string(lo) + "," +
                         std::to_string(hi) + "]" + audit;
        } else {
            /* A vacuous refusal: the typed reason names the survivor. */
            rec.detail = acceptance.reason + audit;
        }
    } else {
        rec.verdict = "QUARANTINED";
        rec.rank = EvidenceRank::NoData;
        rec.detail = acceptance.reason.empty() ? "NODATA:no-proof-class"
                                              : acceptance.reason;
    }
    rec.fitness = fitness_of(rec.rank);
    return rec;
}

CandidateRecord verify_math_candidate(const std::vector<uint32_t>& tokens,
                                      std::int64_t lo, std::int64_t hi) {
    cyber::proof::VacuityOptions options;
    options.preferred       = cyber::proof::ProofClass::FiniteExhaustion;
    options.max_steps       = 64;
    options.mutant_steps    = 16;
    return verify_math_candidate(tokens, lo, hi, options);
}

/*
 * A "trajectory" is exactly one cyber::physics::SimulationRequest: an initial
 * state plus an integration window [t0, t1] and step h, integrated
 * deterministically by RK4 (there is no RNG in the integrator).  The
 * trajectory split varies the initial condition and the integration window,
 * which the proposer never sees.  The split seed is a fixed constant,
 * independent of the proposal, so the held-out set cannot be fitted to the
 * candidate.  The parameter split (below) covers the other axis: the theory
 * parameter vector itself.
 */
struct PhysicsTrajectory {
    std::string label;
    std::vector<double> initial_state;
    double t0 = 0.0;
    double t1 = 0.0;
    double h = 0.0;
};

bool same_physics_trajectory(const PhysicsTrajectory& a,
                             const PhysicsTrajectory& b) {
    return a.t0 == b.t0 && a.t1 == b.t1 && a.h == b.h &&
           a.initial_state == b.initial_state;
}

PhysicsTrajectory canonical_physics_trajectory(
    const cyber::physics::TheoryModel& model) {
    PhysicsTrajectory tr;
    tr.label = "train";
    tr.t0 = 0.0;
    tr.t1 = 2.0 * M_PI;
    tr.h = 1e-3;
    /* Generic initial state: first component of every field is 1, the rest 0. */
    for (const cyber::physics::FieldSpec& field : model.fields()) {
        for (int c = 0; c < field.components; ++c) {
            tr.initial_state.push_back(c == 0 ? 1.0 : 0.0);
        }
    }
    return tr;
}

constexpr std::uint64_t kPhysicsHeldOutSeed = 0x5EEDB206ULL;
constexpr std::size_t kPhysicsHeldOutTrajectories = 4;

std::vector<PhysicsTrajectory> held_out_physics_trajectories(
    const PhysicsTrajectory& train, std::uint64_t seed = kPhysicsHeldOutSeed) {
    std::vector<PhysicsTrajectory> out;
    const std::size_t dim = train.initial_state.size();
    if (dim == 0) return out;
    Rng rng{seed ? seed : kPhysicsHeldOutSeed};
    /* Distinct horizons / steps / amplitudes.  Every member differs from the
     * training tuple in at least one coordinate (asserted below). */
    static const double kHorizons[] = {M_PI, 2.0 * M_PI, 3.0 * M_PI,
                                       4.0 * M_PI};
    static const double kSteps[] = {1e-3, 5e-4, 2e-3, 1e-3};
    static const double kScales[] = {0.5, 0.75, 1.25, 1.5};
    for (std::size_t j = 0; j < kPhysicsHeldOutTrajectories; ++j) {
        PhysicsTrajectory tr;
        tr.label = "held-out-" + std::to_string(j);
        tr.t0 = 0.0;
        tr.t1 = kHorizons[j % 4];
        tr.h = kSteps[j % 4];
        tr.initial_state.resize(dim);
        const double scale = kScales[j % 4];
        for (std::size_t i = 0; i < dim; ++i) {
            tr.initial_state[i] = train.initial_state[i] * scale;
        }
        /* Deterministic excitation drawn from the split seed. */
        const double kick =
            0.1 + 0.5 * static_cast<double>(rng.next() % 1000) / 1000.0;
        bool kicked = false;
        for (std::size_t i = 1; i < dim; i += 2) {
            tr.initial_state[i] += kick * (1.0 + 0.25 * static_cast<double>(i / 2));
            kicked = true;
        }
        if (!kicked) tr.initial_state.back() += kick;
        if (same_physics_trajectory(tr, train)) {
            /* Never let a held-out member alias the training tuple. */
            tr.h *= 0.5;
        }
        bool duplicate = false;
        for (const PhysicsTrajectory& other : out) {
            if (same_physics_trajectory(tr, other)) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) out.push_back(std::move(tr));
    }
    return out;
}

struct PhysicsSplit {
    PhysicsTrajectory train;
    std::vector<PhysicsTrajectory> held_out;
    /*
     * Parameter-space held-out.  The trajectory split stays the precondition:
     * neighbours are integrated over the held-out trajectories only, so a
     * train-only record never gains parameter evidence.
     *
     * parameter_held_out = false disables the parameter axis (count 0).  The
     * record is then archiveable only on the trajectory split's evidence: a
     * passing trajectory held-out can still be admitted, but nothing about
     * the parameter vector was held out.  parameter_neighbours overrides the
     * derived ladder; it is still clamped to the theory's legal range,
     * de-duplicated and stripped of the proposal itself.
     */
    bool parameter_held_out = true;
    std::vector<std::map<std::string, double>> parameter_neighbours;
};

/*
 * Parameter-space held-out split.
 *
 * The trajectory split varies the initial condition and integration window,
 * but never the theory parameter vector: the parameters ARE the proposal, so
 * a candidate could still be overfit to exactly the vector it proposed.  This
 * split derives a deterministic set of neighbouring vectors inside the
 * theory's legal range (the [lower, upper] interval declared by
 * TheoryModel::tunables) and requires the invariants to hold there too.
 *
 * The ladder is fixed (+-5% and +-10% of each coordinate, clamped to the
 * legal range) plus one seeded joint move, so the set is reproducible and
 * independent of where the proposal ranked in the search.  The proposed
 * vector itself is always excluded; clamped no-ops and duplicates are
 * dropped.  A neighbour that cannot be integrated is a typed NODATA, never a
 * pass.
 */
constexpr std::uint64_t kPhysicsParamHeldOutSeed = 0x9A7A5EEDULL;
constexpr double kPhysicsParamDeltas[] = {-0.10, -0.05, 0.05, 0.10};

double clamp_physics_param(double v, double lo, double hi) {
    if (!(hi > lo)) return lo;
    return std::min(std::max(v, lo), hi);
}

/*
 * Typed range validation for a parameter vector about to be instantiated.
 * Every value must be finite and inside the tunable's declared [lower, upper].
 * NaN and +-inf are never in range, even though they compare false against a
 * naive `v >= lo && v <= hi`.  Returns the first violation as
 * "<name>=<v> not in [<lo>,<hi>]", or an empty string when the vector is legal.
 */
std::string physics_param_range_violation(
    const std::vector<cyber::physics::TunableParameter>& tunables,
    const std::map<std::string, double>& params) {
    for (const cyber::physics::TunableParameter& t : tunables) {
        const auto it = params.find(t.name);
        if (it == params.end()) continue;
        const double v = it->second;
        if (std::isfinite(v) && v >= t.lower && v <= t.upper) continue;
        char vbuf[64];
        if (std::isnan(v)) {
            std::snprintf(vbuf, sizeof(vbuf), "nan");
        } else if (std::isinf(v)) {
            std::snprintf(vbuf, sizeof(vbuf), v < 0.0 ? "-inf" : "inf");
        } else {
            std::snprintf(vbuf, sizeof(vbuf), "%.10g", v);
        }
        char buf[192];
        std::snprintf(buf, sizeof(buf), "%s=%s not in [%.10g,%.10g]",
                      t.name.c_str(), vbuf, t.lower, t.upper);
        return buf;
    }
    return {};
}

std::string param_vector_text(const std::map<std::string, double>& v) {
    std::string out;
    char buf[64];
    for (const auto& p : v) {
        if (!out.empty()) out += ",";
        std::snprintf(buf, sizeof(buf), "%s=%.17g", p.first.c_str(), p.second);
        out += buf;
    }
    return out;
}

/* Human-readable, 10 significant digits: exact enough that a 5% neighbour is
 * distinguishable, short enough for a receipt detail. */
std::string param_vector_brief(const std::map<std::string, double>& v) {
    std::string out;
    char buf[64];
    for (const auto& p : v) {
        if (!out.empty()) out += ",";
        std::snprintf(buf, sizeof(buf), "%s=%.10g", p.first.c_str(), p.second);
        out += buf;
    }
    return out;
}

/* sha256 over the canonical text of the tested vector set (order-stable). */
std::string param_vectors_digest(
    const std::vector<std::map<std::string, double>>& vectors) {
    std::string blob = "physics-param-held-out-v1";
    for (const auto& v : vectors) blob += ";" + param_vector_text(v);
    return cyber::core::sha256_hex(blob);
}

std::vector<std::map<std::string, double>> held_out_physics_parameters(
    const std::vector<cyber::physics::TunableParameter>& tunables,
    const std::map<std::string, double>& proposal,
    std::uint64_t seed = kPhysicsParamHeldOutSeed) {
    std::vector<std::map<std::string, double>> out;
    if (tunables.empty()) return out;
    auto base_of = [&proposal](const cyber::physics::TunableParameter& t) {
        const auto it = proposal.find(t.name);
        const double raw = it != proposal.end() ? it->second : t.nominal;
        return clamp_physics_param(raw, t.lower, t.upper);
    };
    auto push_unique = [&proposal, &out](std::map<std::string, double> cand) {
        if (cand == proposal) return; /* never the proposal itself */
        for (const auto& other : out) {
            if (other == cand) return; /* dedupe */
        }
        out.push_back(std::move(cand));
    };
    for (const cyber::physics::TunableParameter& t : tunables) {
        const double base = base_of(t);
        for (double delta : kPhysicsParamDeltas) {
            std::map<std::string, double> cand = proposal;
            cand[t.name] =
                clamp_physics_param(base * (1.0 + delta), t.lower, t.upper);
            push_unique(std::move(cand));
        }
    }
    /* One joint move: every tunable shifts at once, sign and magnitude drawn
     * from the fixed split seed. */
    Rng rng{seed ? seed : kPhysicsParamHeldOutSeed};
    std::map<std::string, double> joint = proposal;
    bool moved = false;
    for (const cyber::physics::TunableParameter& t : tunables) {
        const double base = base_of(t);
        const double magnitude = ((rng.next() & 1u) == 0u) ? 0.05 : 0.10;
        const double sign = ((rng.next() & 1u) == 0u) ? -1.0 : 1.0;
        const double v =
            clamp_physics_param(base * (1.0 + sign * magnitude), t.lower,
                                t.upper);
        const auto it = joint.find(t.name);
        if (it == joint.end() || it->second != v) moved = true;
        joint[t.name] = v;
    }
    if (moved) push_unique(std::move(joint));
    return out;
}

/* Explicit neighbour vectors: clamped to the legal range, deduped and never
 * equal to the proposal. */
std::vector<std::map<std::string, double>> clamp_physics_parameters(
    const std::vector<cyber::physics::TunableParameter>& tunables,
    const std::vector<std::map<std::string, double>>& requested,
    const std::map<std::string, double>& proposal) {
    std::vector<std::map<std::string, double>> out;
    for (std::map<std::string, double> cand : requested) {
        for (const cyber::physics::TunableParameter& t : tunables) {
            const auto it = cand.find(t.name);
            if (it != cand.end()) {
                it->second = clamp_physics_param(it->second, t.lower, t.upper);
            }
        }
        if (cand == proposal) continue;
        bool duplicate = false;
        for (const auto& other : out) {
            if (other == cand) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) out.push_back(std::move(cand));
    }
    return out;
}

cyber::physics::InvariantCheck run_physics_trajectory(
    const cyber::physics::TheoryRegistry& registry, const std::string& key,
    const PhysicsTrajectory& tr, double tolerance) {
    cyber::physics::SimulationRequest request;
    request.model = key;
    request.initial_state = tr.initial_state;
    request.t0 = tr.t0;
    request.t1 = tr.t1;
    request.h = tr.h;
    return cyber::physics::check_invariants(registry, request, tolerance);
}

std::string drift_list(const std::map<std::string, double>& drift) {
    std::string text;
    for (const auto& d : drift) {
        if (!text.empty()) text += ",";
        text += d.first + "=" + std::to_string(d.second);
    }
    return text;
}

std::string state_list(const std::vector<double>& state) {
    std::string text;
    for (double v : state) {
        if (!text.empty()) text += ",";
        text += std::to_string(v);
    }
    return text;
}

CandidateRecord verify_physics_candidate(
    const std::vector<uint32_t>& tokens,
    const std::map<std::string, grammar::ParamRange>& ranges,
    double tolerance, const PhysicsSplit* split_override = nullptr) {
    CandidateRecord rec;
    rec.domain = "physics";
    rec.tokens = tokens;
    const std::map<std::string, double> params =
        grammar::decode_params(tokens, ranges);
    if (params.empty()) {
        rec.verdict = "QUARANTINED";
        rec.rank = EvidenceRank::NoData;
        rec.detail = "NODATA:empty-parameter-vector";
        rec.fitness = fitness_of(rec.rank);
        return rec;
    }

    const cyber::physics::TheoryRegistry registry =
        cyber::physics::standard_registry();

    /*
     * No hardcoded model ceiling: every registered theory whose tunables
     * cover the decoded parameter vector is a candidate. A new theory added
     * to the registry participates without touching this function.
     */
    std::vector<std::string> compatible;
    for (const std::string& candidate_key : registry.list()) {
        const auto candidate = registry.create(candidate_key);
        if (!candidate || candidate->tunables().empty()) continue;
        bool covers = true;
        for (const auto& p : params) {
            bool found = false;
            for (const auto& t : candidate->tunables()) {
                if (t.name == p.first) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                covers = false;
                break;
            }
        }
        if (covers) compatible.push_back(candidate_key);
    }
    if (compatible.empty()) {
        rec.verdict = "QUARANTINED";
        rec.rank = EvidenceRank::NoData;
        rec.detail = "NODATA:no-compatible-model";
        rec.fitness = fitness_of(rec.rank);
        return rec;
    }
    const std::string key = compatible.front();

    const auto model = registry.create(key);
    if (!model) {
        rec.verdict = "QUARANTINED";
        rec.rank = EvidenceRank::NoData;
        rec.detail = "NODATA:unknown-model:" + key;
        rec.fitness = fitness_of(rec.rank);
        return rec;
    }
    /*
     * The proposal is the parameter vector itself, so it is validated against
     * the selected theory's declared range BEFORE any instantiation.  A value
     * outside [lower, upper] (or non-finite) is a typed rejection, never a
     * silent clamp and never fed to with_parameters.
     */
    const std::vector<cyber::physics::TunableParameter> model_tunables =
        model->tunables();
    const std::string range_violation =
        physics_param_range_violation(model_tunables, params);
    if (!range_violation.empty()) {
        rec.verdict = "REJECTED";
        rec.rank = EvidenceRank::Rejected;
        rec.split = "PARAM-RANGE";
        rec.detail = "REJECTED:param-out-of-range:" + range_violation;
        rec.fitness = fitness_of(rec.rank);
        return rec;
    }
    const std::shared_ptr<cyber::physics::TheoryModel> tuned =
        model->with_parameters(params);
    if (!tuned) {
        rec.verdict = "QUARANTINED";
        rec.rank = EvidenceRank::NoData;
        rec.detail = "NODATA:cannot-reparameterize:" + key;
        rec.fitness = fitness_of(rec.rank);
        return rec;
    }
    cyber::physics::TheoryRegistry local;
    local.register_model(key, tuned);

    std::string pstr;
    for (const auto& p : params) {
        if (!pstr.empty()) pstr += ",";
        pstr += p.first + "=" + std::to_string(p.second);
    }

    PhysicsSplit split;
    if (split_override) {
        split = *split_override;
    } else {
        split.train = canonical_physics_trajectory(*tuned);
        split.held_out = held_out_physics_trajectories(split.train);
    }
    if (split.train.initial_state.empty()) {
        split.train = canonical_physics_trajectory(*tuned);
    }
    /* Held-out is only held-out when it is disjoint from the training tuple. */
    std::vector<PhysicsTrajectory> held_out;
    for (const PhysicsTrajectory& tr : split.held_out) {
        if (!same_physics_trajectory(tr, split.train)) {
            held_out.push_back(tr);
        }
    }

    /*
     * Parameter-space held-out set: derived (or clamped explicit) neighbours
     * inside the theory's legal range.  It is derived here so the certificate
     * binds the split design as well as the training drift.
     */
    std::vector<std::map<std::string, double>> param_neighbours;
    if (split.parameter_held_out) {
        const std::vector<cyber::physics::TunableParameter> tunables =
            tuned->tunables();
        param_neighbours =
            split.parameter_neighbours.empty()
                ? held_out_physics_parameters(tunables, params)
                : clamp_physics_parameters(tunables, split.parameter_neighbours,
                                           params);
    }
    const std::string param_digest =
        split.parameter_held_out ? param_vectors_digest(param_neighbours)
                                 : std::string();

    rec.claim = key + " invariant drift <= " + std::to_string(tolerance) +
                " with [" + pstr + "] on a held-out trajectory split" +
                (split.parameter_held_out ? " and parameter split"
                                          : " (parameter split disabled)");

    /* --- training split ------------------------------------------------- */
    const cyber::physics::InvariantCheck train_check =
        run_physics_trajectory(local, key, split.train, tolerance);
    rec.training_checks = 1;
    rec.certificate_sha256 = cyber::core::sha256_hex(
        rec.claim + ";train_maxdrift=" +
        std::to_string(train_check.max_relative_drift) + ";param_split=" +
        (param_digest.empty() ? std::string("disabled") : param_digest));
    if (!train_check.ok) {
        rec.verdict = "QUARANTINED";
        rec.rank = EvidenceRank::NoData;
        rec.split = "NODATA";
        rec.detail = train_check.nodata_reason;
        rec.fitness = fitness_of(rec.rank);
        return rec;
    }
    if (!train_check.within_tolerance) {
        rec.verdict = "REJECTED";
        rec.rank = EvidenceRank::Rejected;
        rec.split = "TRAIN-FAIL";
        rec.detail = "train-drift-exceeds-tolerance max_relative_drift=" +
                     std::to_string(train_check.max_relative_drift) +
                     " drifts{" + drift_list(train_check.drift) + "}";
        rec.fitness = fitness_of(rec.rank);
        return rec;
    }

    /* --- held-out split -------------------------------------------------- */
    if (held_out.empty()) {
        /* A training-only pass is SeenOnly: it stays unarchived. */
        rec.verdict = "INVARIANT_CHECKED";
        rec.rank = EvidenceRank::InvariantChecked;
        rec.split = "TRAIN-ONLY";
        rec.held_out_checks = 0;
        rec.detail = "split=TRAIN-ONLY held_out=0 param_held_out=0 "
                     "train_max_relative_drift=" +
                     std::to_string(train_check.max_relative_drift) +
                     " drifts{" + drift_list(train_check.drift) +
                     "} (numerical evidence only; the parameter split rides "
                     "on the trajectory split)";
        rec.fitness = fitness_of(rec.rank);
        return rec;
    }

    std::size_t held_checked = 0;
    double held_max = 0.0;
    std::string held_drifts;
    for (const PhysicsTrajectory& tr : held_out) {
        const cyber::physics::InvariantCheck check =
            run_physics_trajectory(local, key, tr, tolerance);
        if (!check.ok) {
            /* An uncheckable trajectory is a typed absence, not a pass. */
            rec.verdict = "QUARANTINED";
            rec.rank = EvidenceRank::NoData;
            rec.split = "NODATA";
            rec.held_out_checks = held_checked;
            rec.detail = "NODATA:held-out-uncheckable:" + tr.label + ":" +
                         check.nodata_reason;
            rec.fitness = fitness_of(rec.rank);
            return rec;
        }
        ++held_checked;
        held_max = std::max(held_max, check.max_relative_drift);
        if (!held_drifts.empty()) held_drifts += ";";
        held_drifts += tr.label + "{" + drift_list(check.drift) + "}";
        if (!check.within_tolerance) {
            rec.verdict = "REJECTED";
            rec.rank = EvidenceRank::Rejected;
            rec.held_out_failed = true;
            rec.split = "HELD-OUT FAIL";
            rec.held_out_checks = held_checked;
            rec.detail = "held-out-witness=" + tr.label +
                         " initial_state=[" + state_list(tr.initial_state) +
                         "] window=[" + std::to_string(tr.t0) + "," +
                         std::to_string(tr.t1) + "] h=" + std::to_string(tr.h) +
                         " max_relative_drift=" +
                         std::to_string(check.max_relative_drift) +
                         " > tolerance=" + std::to_string(tolerance) +
                         " drifts{" + drift_list(check.drift) +
                         "} train_max_relative_drift=" +
                         std::to_string(train_check.max_relative_drift);
            rec.fitness = fitness_of(rec.rank);
            return rec;
        }
    }

    /* --- parameter-space held-out --------------------------------------- */
    /*
     * Each neighbour vector is integrated over the same disjoint held-out
     * trajectories.  A neighbour that passes its own parameters but fails here
     * is a witness against the candidate: HELD-OUT FAIL, never a pass.  An
     * unintegrable neighbour is a typed absence (NODATA), never a pass.
     */
    std::size_t param_checked = 0;
    double param_max = 0.0;
    std::string param_drifts;
    rec.param_held_out_digest = param_digest;
    for (const std::map<std::string, double>& neighbour : param_neighbours) {
        const std::string vtext = param_vector_brief(neighbour);
        /*
         * Neighbours are clamped to the legal range when they are derived or
         * requested, so a violation here means the clamped vector is still
         * non-finite (NaN/inf survives a min/max clamp).  That is a typed
         * absence, never an instantiation with an invalid parameter.
         */
        const std::string neighbour_violation =
            physics_param_range_violation(model_tunables, neighbour);
        if (!neighbour_violation.empty()) {
            rec.verdict = "QUARANTINED";
            rec.rank = EvidenceRank::NoData;
            rec.split = "NODATA";
            rec.held_out_checks = held_checked;
            rec.param_held_out_checks = param_checked;
            rec.detail = "NODATA:param-held-out-out-of-range:" + key + ":" +
                         neighbour_violation;
            rec.fitness = fitness_of(rec.rank);
            return rec;
        }
        const std::shared_ptr<cyber::physics::TheoryModel> neighbour_model =
            tuned->with_parameters(neighbour);
        if (!neighbour_model) {
            rec.verdict = "QUARANTINED";
            rec.rank = EvidenceRank::NoData;
            rec.split = "NODATA";
            rec.held_out_checks = held_checked;
            rec.param_held_out_checks = param_checked;
            rec.detail = "NODATA:param-held-out-cannot-reparameterize:" + key +
                         ":" + vtext;
            rec.fitness = fitness_of(rec.rank);
            return rec;
        }
        cyber::physics::TheoryRegistry neighbour_registry;
        neighbour_registry.register_model(key, neighbour_model);
        ++param_checked;
        double vector_max = 0.0;
        std::string vector_max_label;
        for (const PhysicsTrajectory& tr : held_out) {
            const cyber::physics::InvariantCheck check =
                run_physics_trajectory(neighbour_registry, key, tr, tolerance);
            if (!check.ok) {
                rec.verdict = "QUARANTINED";
                rec.rank = EvidenceRank::NoData;
                rec.split = "NODATA";
                rec.held_out_checks = held_checked;
                rec.param_held_out_checks = param_checked;
                rec.detail = "NODATA:param-held-out-uncheckable:" + vtext + ":" +
                             tr.label + ":" + check.nodata_reason;
                rec.fitness = fitness_of(rec.rank);
                return rec;
            }
            if (check.max_relative_drift > vector_max) {
                vector_max = check.max_relative_drift;
                vector_max_label = tr.label;
            }
            if (!check.within_tolerance) {
                rec.verdict = "REJECTED";
                rec.rank = EvidenceRank::Rejected;
                rec.held_out_failed = true;
                rec.split = "HELD-OUT FAIL";
                rec.held_out_checks = held_checked;
                rec.param_held_out_checks = param_checked;
                rec.param_held_out_witness = vtext;
                rec.detail = "param-held-out-witness=" + vtext +
                             " trajectory=" + tr.label +
                             " initial_state=[" +
                             state_list(tr.initial_state) + "] window=[" +
                             std::to_string(tr.t0) + "," +
                             std::to_string(tr.t1) + "] h=" +
                             std::to_string(tr.h) + " max_relative_drift=" +
                             std::to_string(check.max_relative_drift) +
                             " > tolerance=" + std::to_string(tolerance) +
                             " drifts{" + drift_list(check.drift) +
                             "} traj_held_out=" + std::to_string(held_checked) +
                             " param_held_out=" + std::to_string(param_checked) +
                             " param_digest=" + param_digest +
                             " train_max_relative_drift=" +
                             std::to_string(train_check.max_relative_drift);
                rec.fitness = fitness_of(rec.rank);
                return rec;
            }
        }
        param_max = std::max(param_max, vector_max);
        if (!param_drifts.empty()) param_drifts += ";";
        param_drifts += vtext + "@" + vector_max_label + "=" +
                        std::to_string(vector_max);
    }
    rec.param_held_out_checks = param_checked;

    rec.verdict = "INVARIANT_CHECKED";
    rec.rank = EvidenceRank::InvariantChecked;
    rec.split = "HELD-OUT PASS";
    rec.held_out_checks = held_checked;
    rec.detail = "split=HELD-OUT PASS traj_held_out=" +
                 std::to_string(held_checked) + " param_held_out=" +
                 std::to_string(param_checked) + " held_out_total=" +
                 std::to_string(held_checked + param_checked) +
                 (param_digest.empty() ? " param_split=disabled"
                                       : " param_digest=" + param_digest) +
                 " train_max_relative_drift=" +
                 std::to_string(train_check.max_relative_drift) +
                 " traj_max_relative_drift=" + std::to_string(held_max) +
                 " param_max_relative_drift=" + std::to_string(param_max) +
                 " train_drifts{" + drift_list(train_check.drift) +
                 "} traj_drifts{" + held_drifts + "} param_drifts{" +
                 param_drifts + "} (numerical evidence only)";
    rec.fitness = fitness_of(rec.rank);
    return rec;
}

} // namespace

std::vector<std::vector<uint32_t>> seed_expression_corpus() {
    using namespace grammar;
    std::vector<Expr> shapes;
    /* Plan-25 law grammar shapes, expressed over a variable v. */
    auto build = [](uint32_t v) {
        const Expr n = variable(v);
        std::vector<Expr> out;
        out.push_back(binary(kAdd, n, number(2)));          /* linear recurrence */
        out.push_back(binary(kSub, binary(kMul, number(2), n), number(1)));
        out.push_back(binary(kMul, n, binary(kAdd, n, number(1)))); /* polynomial */
        out.push_back(binary(kAdd, binary(kMul, n, n), n));
        out.push_back(binary(kSub, binary(kMul, n, number(3)), number(4))); /* residue */
        out.push_back(binary(kMul, n, n));                    /* monotone */
        out.push_back(unary(kSin, n));
        out.push_back(binary(kPow, binary(kAdd, n, number(1)), number(2)));
        return out;
    };
    std::vector<std::vector<uint32_t>> corpus;
    for (uint32_t v = 0; v < 4; ++v) {
        for (const Expr& e : build(v)) {
            std::vector<uint32_t> tokens = serialize(e);
            bool dup = false;
            for (const auto& other : corpus) {
                if (other == tokens) { dup = true; break; }
            }
            if (!dup) corpus.push_back(std::move(tokens));
        }
    }
    return corpus;
}

const char* evidence_rank_name(EvidenceRank rank) noexcept {
    switch (rank) {
        case EvidenceRank::NoData: return "NODATA";
        case EvidenceRank::Rejected: return "REJECTED";
        case EvidenceRank::Evidenced: return "EVIDENCED";
        case EvidenceRank::InvariantChecked: return "INVARIANT_CHECKED";
        case EvidenceRank::CertifiedRestricted: return "CERTIFIED_RESTRICTED";
    }
    return "NODATA";
}

CandidateRecord verify_math_claim(const std::vector<uint32_t>& tokens,
                                  std::int64_t lo, std::int64_t hi) {
    return verify_math_candidate(tokens, lo, hi);
}

bool archive_verified(CandidateRecord& rec) {
    cyber::discovery::DiscoveryArchive archive;
    const ArchiveDecision decision = archive_candidate(archive, rec);
    rec.archived = decision.retained;
    return decision.retained;
}

CandidateRecord verify_physics_claim(
    const std::vector<uint32_t>& tokens,
    const std::map<std::string, grammar::ParamRange>& ranges,
    double tolerance) {
    return verify_physics_candidate(tokens, ranges, tolerance);
}

namespace {

/*
 * Shared train + evaluate body. The caller owns the model and keeps it after
 * the call: this function never destroys or replaces the weights it trained.
 */
TrainingReport train_and_evaluate(
    ModelType& model_ref, const ModelSpec& spec,
    const std::vector<std::vector<uint32_t>>& sequences, std::size_t steps,
    double lr, std::size_t holdout_sequences,
    std::size_t validation_sequences) {
    ModelType* const model = &model_ref;
    TrainingReport report;
    report.family = spec.family;
    report.steps = steps;
    if (holdout_sequences == 0 ||
        sequences.size() <= holdout_sequences + validation_sequences) {
        report.verdict = "NODATA:insufficient-sequences";
        return report;
    }
    const std::size_t split_held = sequences.size() - holdout_sequences;
    const std::size_t split_val = split_held - validation_sequences;
    std::vector<std::vector<uint32_t>> train(
        sequences.begin(), sequences.begin() + static_cast<std::ptrdiff_t>(split_val));
    std::vector<std::vector<uint32_t>> valid(
        sequences.begin() + static_cast<std::ptrdiff_t>(split_val),
        sequences.begin() + static_cast<std::ptrdiff_t>(split_held));
    std::vector<std::vector<uint32_t>> held(
        sequences.begin() + static_cast<std::ptrdiff_t>(split_held), sequences.end());
    const std::vector<uint32_t> train_flat = flatten(train);
    const std::vector<uint32_t> valid_flat = flatten(valid);
    const std::vector<uint32_t> held_flat = flatten(held);
    report.train_tokens = train_flat.size();
    report.validation_tokens = valid_flat.size();
    report.heldout_tokens = held_flat.size();
    if (train_flat.size() < 2 || held_flat.size() < 2) {
        report.verdict = "NODATA:insufficient-tokens";
        return report;
    }

    report.parameters = model->parameter_count();

    /*
     * Training with optional early stopping on the validation split.  The
     * best validation weights are restored, so the model scored below is the
     * one that minimised validation bpb, not merely the last iterate.  The
     * held-out split is not touched here.
     */
    std::size_t executed = 0;
    if (!valid_flat.empty()) {
        constexpr std::size_t kPatience = 4;
        double best = std::numeric_limits<double>::infinity();
        std::size_t patience = 0;
        bool have_state = false;
        for (std::size_t step = 0; step < steps; ++step) {
            for (const auto& seq : train) model->train_step(seq, lr);
            executed = step + 1;
            const double vb = bits_per_byte(*model, valid_flat);
            if (std::isfinite(vb) && vb < best - 1e-9) {
                best = vb;
                patience = 0;
                if (model->save_state()) have_state = true;
            } else if (++patience >= kPatience) {
                if (have_state) model->load_state();
                break;
            }
        }
        report.validation_bpb = best;
    } else {
        for (std::size_t step = 0; step < steps; ++step) {
            for (const auto& seq : train) model->train_step(seq, lr);
        }
        executed = steps;
    }
    report.steps = executed;

    report.train_bpb = bits_per_byte(*model, train_flat);
    report.heldout_bpb = bits_per_byte(*model, held_flat, &report.heldout_ci);
    report.uniform_control = uniform_bpb(spec.vocab);
    /* Fair control: fit on the training stream only, score the held-out stream. */
    report.ngram_control = ngram_bpb_from(train_flat, held_flat, 2, &report.ngram_smoothing);
    report.beats_uniform = std::isfinite(report.heldout_bpb) &&
                           std::isfinite(report.uniform_control) &&
                           report.heldout_bpb < report.uniform_control;
    report.beats_ngram = std::isfinite(report.heldout_bpb) &&
                         std::isfinite(report.ngram_control) &&
                         report.heldout_bpb < report.ngram_control;
    const bool ci_beats_ngram = report.heldout_ci.valid &&
                                std::isfinite(report.ngram_control) &&
                                report.heldout_ci.hi < report.ngram_control;
    if (!std::isfinite(report.heldout_bpb)) {
        report.verdict = "NODATA:no-logits";
        report.verdict_kind = TrainingReport::Verdict::NoData;
    } else if (ci_beats_ngram) {
        report.verdict = "LEARNS";
        report.verdict_kind = TrainingReport::Verdict::BeatsNgram;
    } else if (report.beats_uniform) {
        report.verdict = "LEARNS";
        report.verdict_kind = TrainingReport::Verdict::BeatsUniform;
    } else {
        report.verdict = "NODATA:does-not-beat-control";
        report.verdict_kind = TrainingReport::Verdict::NoData;
    }
    return report;
}

} // namespace

TrainingReport train_generative(
    const ModelSpec& spec, const std::vector<std::vector<uint32_t>>& sequences,
    std::size_t steps, double lr, std::size_t holdout_sequences,
    std::size_t validation_sequences, std::unique_ptr<ModelType>* trained_model);

TrainingReport train_generative(
    const ModelSpec& spec, const std::vector<std::vector<uint32_t>>& sequences,
    std::size_t steps, double lr, std::size_t holdout_sequences,
    std::size_t validation_sequences) {
    return train_generative(spec, sequences, steps, lr, holdout_sequences,
                            validation_sequences, nullptr);
}

/*
 * Weight-retaining form: the trained model is handed back through
 * `trained_model` so the caller samples from the weights it just trained
 * instead of a fresh random initialization. The model is always returned when
 * `create()` succeeded, even on a NODATA report, so the caller can inspect
 * `report.steps` before using it.
 */
TrainingReport train_generative(
    const ModelSpec& spec, const std::vector<std::vector<uint32_t>>& sequences,
    std::size_t steps, double lr, std::size_t holdout_sequences,
    std::size_t validation_sequences, std::unique_ptr<ModelType>* trained_model) {
    if (trained_model != nullptr) trained_model->reset();
    std::unique_ptr<ModelType> model = create(spec);
    if (!model) {
        TrainingReport report;
        report.family = spec.family;
        report.steps = steps;
        report.verdict = kNodataFamilyNotImplemented;
        return report;
    }
    TrainingReport report =
        train_and_evaluate(*model, spec, sequences, steps, lr,
                           holdout_sequences, validation_sequences);
    if (trained_model != nullptr) *trained_model = std::move(model);
    return report;
}

std::vector<std::vector<uint32_t>> sample_expression_candidates(
    ModelType& model, std::size_t count, std::size_t max_len, uint64_t seed) {
    Rng rng{seed ? seed : 0x9E3779B97F4A7C15ULL};
    std::vector<std::vector<uint32_t>> out;
    for (std::size_t c = 0; c < count; ++c) {
        std::vector<uint32_t> prefix{kBos};
        while (prefix.size() < max_len) {
            const uint32_t remaining = static_cast<uint32_t>(
                max_len - prefix.size() - 1);
            const std::vector<uint32_t> allowed =
                grammar::allowed_next(prefix, remaining);
            if (allowed.empty()) break;
            const uint32_t next = sample_next(model, prefix, allowed, rng);
            prefix.push_back(next);
            if (next == kEnd) break;
        }
        if (grammar::is_complete(prefix)) out.push_back(std::move(prefix));
    }
    return out;
}

LoopReport run_propose_verify_learn(const LoopConfig& config) {
    LoopReport report;
    const std::vector<std::vector<uint32_t>> corpus = seed_expression_corpus();

    /*
     * Weight retention: the proposal sampler is the model that was just
     * trained. It is never replaced by a fresh random initialization.
     */
    std::unique_ptr<ModelType> model;
    report.training = train_generative(config.spec, corpus, config.train_steps,
                                       config.lr, config.holdout_sequences, 0,
                                       &model);
    if (!model) {
        report.verdict = report.training.verdict.empty()
                             ? kNodataFamilyNotImplemented
                             : report.training.verdict;
        return report;
    }
    if (report.training.steps == 0) {
        /* No training happened: refusing to sample is the honest move. */
        report.verdict = report.training.verdict;
        return report;
    }
    Rng rng{config.seed ? config.seed : 0x5EEDULL};

    /* Two theory parameter ranges: harmonic (k, m) and Kepler (mu). */
    std::map<std::string, grammar::ParamRange> harmonic_ranges{
        {"k", {0.1, 10.0}}, {"m", {0.1, 10.0}}};
    std::map<std::string, grammar::ParamRange> kepler_ranges{
        {"mu", {0.1, 10.0}}};

    cyber::discovery::DiscoveryArchive archive;
    std::vector<std::vector<uint32_t>> accepted_tokens;
    std::vector<std::vector<uint32_t>> accepted_math;
    std::vector<std::vector<uint32_t>> accepted_physics;
    std::size_t contrastive_updates = 0;

    for (std::size_t p = 0; p < config.proposals; ++p) {
        const bool physics = (p % 2) == 1;
        CandidateRecord rec;
        if (!physics) {
            const std::vector<std::vector<uint32_t>> sampled =
                sample_expression_candidates(*model, 1, config.max_candidate_len,
                                              rng.next());
            if (sampled.empty()) {
                rec.domain = "math";
                rec.verdict = "QUARANTINED";
                rec.rank = EvidenceRank::NoData;
                rec.detail = "NODATA:no-complete-sample";
                rec.fitness = fitness_of(rec.rank);
            } else {
                cyber::proof::VacuityOptions math_options;
                math_options.enabled      = config.vacuity_enabled;
                math_options.max_steps    = config.vacuity_max_steps;
                math_options.mutant_steps = config.vacuity_mutant_steps;
                math_options.max_mutants  = config.vacuity_max_mutants;
                rec = verify_math_candidate(sampled.front(), config.domain_lo,
                                            config.domain_hi, math_options);
            }
        } else {
            /* Alternate the harmonic (k, m) and Kepler (mu) parameter grammars. */
            const bool kepler = (p % 4) == 3;
            const std::vector<uint32_t> tokens = sample_param_tokens(
                *model, kepler ? kepler_ranges : harmonic_ranges, rng);
            rec = verify_physics_candidate(
                tokens, kepler ? kepler_ranges : harmonic_ranges,
                config.physics_tolerance);
        }

        ++report.proposed;
        switch (rec.rank) {
            case EvidenceRank::CertifiedRestricted: ++report.certified; break;
            case EvidenceRank::InvariantChecked: ++report.invariant_checked; break;
            case EvidenceRank::Rejected: ++report.rejected; break;
            case EvidenceRank::NoData: ++report.quarantined; break;
            case EvidenceRank::Evidenced: ++report.invariant_checked; break;
        }
        const bool accepted = rec.rank == EvidenceRank::CertifiedRestricted ||
                              rec.rank == EvidenceRank::InvariantChecked;
        if (accepted) {
            accepted_tokens.push_back(rec.tokens);
            (rec.domain == "physics" ? accepted_physics : accepted_math)
                .push_back(rec.tokens);
        } else if (rec.rank == EvidenceRank::Rejected &&
                   rec.detail.rfind("counterexample=", 0) == 0) {
            /*
             * A refuted counterexample is a hard negative. Pair it with the
             * most recent verified positive of the same grammar and run one
             * contrastive/DPO update so the next proposal round avoids the
             * falsified region. No positive yet means no pair: skipped.  A
             * vacuous refusal is not a counterexample and is never used as a
             * hard negative.
             */
            const std::vector<std::vector<uint32_t>>& positives =
                rec.domain == "physics" ? accepted_physics : accepted_math;
            if (!positives.empty()) {
                contrastive_updates += contrastive_dpo_update(
                    *model, positives.back(), rec.tokens, config.lr);
                if (contrastive_updates > 0) {
                    rec.detail += ";dpo=applied";
                }
            }
        }
        const ArchiveDecision decision = archive_candidate(archive, rec);
        rec.archived = decision.retained;
        report.records.push_back(std::move(rec));
    }

    report.archived_cells = archive.occupied();
    report.unreviewed_cells = archive.unreviewed_cells();

    std::vector<std::vector<uint32_t>> augmented = corpus;
    augmented.insert(augmented.end(), accepted_tokens.begin(),
                     accepted_tokens.end());
    if (accepted_tokens.empty()) {
        report.retrained = TrainingReport{};
        report.retrained.family = config.spec.family;
        report.retrained.verdict = "NODATA:no-accepted-candidates";
    } else {
        /*
         * Continue training the SAME model on the augmented corpus; the
         * retrained report and the weights stay together.
         */
        report.retrained =
            train_and_evaluate(*model, config.spec, augmented,
                               config.retrain_steps, config.lr,
                               config.holdout_sequences, 0);
    }

    if (report.training.verdict == "LEARNS" &&
        (report.certified + report.invariant_checked) > 0) {
        report.verdict = "LEARNS";
    } else if (report.training.verdict != "LEARNS") {
        report.verdict = report.training.verdict;
    } else {
        report.verdict = "NODATA:no-verified-candidates";
    }
    return report;
}

/* ============================================================================
 * Plan 13 · SDM / Hopfield matched-control harness (REQ-A13-03/04)
 * ========================================================================== */

namespace {

constexpr double p13_nan() noexcept {
    return std::numeric_limits<double>::quiet_NaN();
}

struct P13Rng {
    uint64_t state = 1;
    explicit P13Rng(uint64_t seed) : state(seed ? seed : 1ULL) {}
    uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0);
    }
    double gauss() noexcept {
        double u1 = uniform();
        if (u1 < 1e-12) u1 = 1e-12;
        const double u2 = uniform();
        return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2);
    }
};

inline bool p13_bit(const uint64_t* v, uint32_t bit) noexcept {
    return ((v[bit >> 6] >> (bit & 63u)) & 1ULL) != 0ULL;
}

inline void p13_set_bit(uint64_t* v, uint32_t bit, bool value) noexcept {
    const uint64_t mask = 1ULL << (bit & 63u);
    if (value) {
        v[bit >> 6] |= mask;
    } else {
        v[bit >> 6] &= ~mask;
    }
}

inline uint32_t p13_hamming(const uint64_t* a, const uint64_t* b,
                            uint32_t words) noexcept {
    uint32_t d = 0;
    for (uint32_t w = 0; w < words; ++w) {
        d += static_cast<uint32_t>(__builtin_popcountll(a[w] ^ b[w]));
    }
    return d;
}

inline uint64_t p13_tail_mask(uint32_t bits) noexcept {
    const uint32_t rem = bits & 63u;
    return rem == 0 ? ~0ULL : ((1ULL << rem) - 1ULL);
}

double p13_binomial_cdf(uint32_t n, uint32_t r) noexcept {
    if (n == 0 || r >= n) return 1.0;
    const double log_half_n = -static_cast<double>(n) * std::log(2.0);
    const double log_n_fact = std::lgamma(static_cast<double>(n) + 1.0);
    double cdf = 0.0;
    for (uint32_t k = 0; k <= r; ++k) {
        const double log_pmf = log_n_fact -
                               std::lgamma(static_cast<double>(k) + 1.0) -
                               std::lgamma(static_cast<double>(n - k) + 1.0) +
                               log_half_n;
        cdf += std::exp(log_pmf);
    }
    return std::min(1.0, cdf);
}

uint32_t p13_radius_for_activation(uint32_t locations, uint32_t address_bits,
                                   double target) noexcept {
    if (locations == 0 || address_bits == 0) return 0;
    for (uint32_t r = 0; r <= address_bits; ++r) {
        if (static_cast<double>(locations) * p13_binomial_cdf(address_bits, r) >= target) {
            return r;
        }
    }
    return address_bits;
}

/* Integer Kanerva SDM with int16 saturating counters (Plan 13 §16). */
struct P13Sdm {
    uint32_t address_bits = 0;
    uint32_t data_bits = 0;
    uint32_t locations = 0;
    uint32_t radius = 0;
    uint32_t address_words = 0;
    uint32_t data_words = 0;
    int16_t counter_clamp = 32767;
    std::vector<uint64_t> addresses;
    std::vector<int16_t> counters;
    uint64_t resident_bytes = 0;
    uint64_t work_units = 0;
    bool valid = false;
    std::string nodata;

    bool init(const SdmControlConfig& cfg, uint32_t effective_radius) {
        address_bits = cfg.address_bits;
        data_bits = cfg.data_bits;
        locations = cfg.locations;
        radius = effective_radius;
        counter_clamp = cfg.counter_clamp;
        address_words = (address_bits + 63u) / 64u;
        data_words = (data_bits + 63u) / 64u;
        addresses.resize(static_cast<size_t>(locations) * address_words);
        P13Rng rng(cfg.seed ^ 0x5D3A11ULL);
        for (uint64_t& w : addresses) w = rng.next();
        const uint64_t mask = p13_tail_mask(address_bits);
        for (uint32_t loc = 0; loc < locations; ++loc) {
            addresses[static_cast<size_t>(loc) * address_words + address_words - 1] &= mask;
        }
        counters.assign(static_cast<size_t>(locations) * data_bits, static_cast<int16_t>(0));
        resident_bytes = static_cast<uint64_t>(addresses.size()) * sizeof(uint64_t) +
                         static_cast<uint64_t>(counters.size()) * sizeof(int16_t);
        valid = true;
        return true;
    }

    uint32_t write(const uint64_t* address, const uint64_t* data) {
        if (!valid) return 0;
        uint32_t activated = 0;
        work_units += static_cast<uint64_t>(locations) * address_words;
        for (uint32_t loc = 0; loc < locations; ++loc) {
            const uint64_t* loc_addr =
                addresses.data() + static_cast<size_t>(loc) * address_words;
            if (p13_hamming(address, loc_addr, address_words) > radius) continue;
            ++activated;
            int16_t* ctr = counters.data() + static_cast<size_t>(loc) * data_bits;
            work_units += data_bits;
            for (uint32_t bit = 0; bit < data_bits; ++bit) {
                const int16_t delta = p13_bit(data, bit) ? 1 : -1;
                int value = static_cast<int>(ctr[bit]) + static_cast<int>(delta);
                if (value > static_cast<int>(counter_clamp)) {
                    value = static_cast<int>(counter_clamp);
                } else if (value < -static_cast<int>(counter_clamp)) {
                    value = -static_cast<int>(counter_clamp);
                }
                ctr[bit] = static_cast<int16_t>(value);
            }
        }
        return activated;
    }

    uint32_t read(const uint64_t* address, uint64_t* out) {
        if (!valid) return 0;
        for (uint32_t w = 0; w < data_words; ++w) out[w] = 0;
        std::vector<int64_t> sums(data_bits, 0);
        uint32_t activated = 0;
        work_units += static_cast<uint64_t>(locations) * address_words;
        for (uint32_t loc = 0; loc < locations; ++loc) {
            const uint64_t* loc_addr =
                addresses.data() + static_cast<size_t>(loc) * address_words;
            if (p13_hamming(address, loc_addr, address_words) > radius) continue;
            ++activated;
            const int16_t* ctr =
                counters.data() + static_cast<size_t>(loc) * data_bits;
            work_units += data_bits;
            for (uint32_t bit = 0; bit < data_bits; ++bit) {
                sums[bit] += static_cast<int64_t>(ctr[bit]);
            }
        }
        for (uint32_t bit = 0; bit < data_bits; ++bit) {
            if (sums[bit] > 0) p13_set_bit(out, bit, true);
        }
        return activated;
    }
};

/* IVF/HNSW-like control: coarse centroids + bit-packed address/value records. */
struct P13IvfControl {
    uint32_t address_words = 0;
    uint32_t data_words = 0;
    uint32_t data_bits = 0;
    uint32_t lists = 0;
    uint32_t nprobe = 0;
    uint64_t budget_bytes = 0;
    uint64_t work_units = 0;
    size_t capacity = 0;
    size_t count = 0;
    size_t next_evict = 0;
    std::vector<uint64_t> centroids;
    std::vector<uint64_t> rec_addr;
    std::vector<uint64_t> rec_data;
    std::vector<int32_t> rec_list;
    std::vector<uint8_t> occupied;
    bool valid = false;
    std::string nodata;

    bool init(uint32_t abits, uint32_t aw, uint32_t dw, uint32_t dbits,
              uint32_t nlists, uint32_t probe, uint64_t budget, P13Rng& rng) {
        address_words = aw;
        data_words = dw;
        data_bits = dbits;
        lists = nlists;
        nprobe = std::min(probe, nlists);
        budget_bytes = budget;
        const uint64_t centroid_bytes =
            static_cast<uint64_t>(lists) * address_words * sizeof(uint64_t);
        const uint64_t record_bytes =
            static_cast<uint64_t>(address_words + data_words) * sizeof(uint64_t) + 4u;
        if (budget < centroid_bytes + record_bytes || record_bytes == 0) {
            nodata = "control-too-small";
            return false;
        }
        capacity = static_cast<size_t>((budget - centroid_bytes) / record_bytes);
        centroids.resize(static_cast<size_t>(lists) * address_words);
        for (uint64_t& w : centroids) w = rng.next();
        const uint64_t mask = p13_tail_mask(abits);
        for (uint32_t l = 0; l < lists; ++l) {
            centroids[static_cast<size_t>(l) * address_words + address_words - 1] &= mask;
        }
        rec_addr.assign(capacity * address_words, 0);
        rec_data.assign(capacity * data_words, 0);
        rec_list.assign(capacity, 0);
        occupied.assign(capacity, 0);
        valid = true;
        return true;
    }

    void insert(const uint64_t* addr, const uint64_t* data) {
        if (!valid || capacity == 0) return;
        uint32_t best_list = 0;
        uint32_t best_dist = 0xFFFFFFFFu;
        for (uint32_t l = 0; l < lists; ++l) {
            const uint32_t d = p13_hamming(
                addr, centroids.data() + static_cast<size_t>(l) * address_words,
                address_words);
            work_units += address_words;
            if (d < best_dist) {
                best_dist = d;
                best_list = l;
            }
        }
        size_t slot = 0;
        if (count < capacity) {
            slot = count++;
        } else {
            slot = next_evict;
            next_evict = (next_evict + 1) % capacity;
        }
        uint64_t* dst_addr = rec_addr.data() + slot * address_words;
        for (uint32_t w = 0; w < address_words; ++w) dst_addr[w] = addr[w];
        uint64_t* dst_data = rec_data.data() + slot * data_words;
        for (uint32_t w = 0; w < data_words; ++w) dst_data[w] = data[w];
        dst_data[data_words - 1] &= p13_tail_mask(data_bits);
        rec_list[slot] = static_cast<int32_t>(best_list);
        occupied[slot] = 1;
    }

    bool query(const uint64_t* q, uint64_t* out) {
        if (!valid || count == 0) return false;
        std::vector<uint8_t> chosen(lists, 0);
        const uint32_t probe = std::min(nprobe, lists);
        for (uint32_t p = 0; p < probe; ++p) {
            uint32_t best_list = 0;
            uint32_t best_dist = 0xFFFFFFFFu;
            bool found = false;
            for (uint32_t l = 0; l < lists; ++l) {
                if (chosen[l]) continue;
                const uint32_t d = p13_hamming(
                    q, centroids.data() + static_cast<size_t>(l) * address_words,
                    address_words);
                if (!found || d < best_dist) {
                    found = true;
                    best_dist = d;
                    best_list = l;
                }
            }
            if (!found) break;
            chosen[best_list] = 1;
        }
        uint32_t best_dist = 0xFFFFFFFFu;
        size_t best_slot = capacity;
        for (uint32_t l = 0; l < lists; ++l) {
            if (!chosen[l]) continue;
            for (size_t slot = 0; slot < count; ++slot) {
                if (!occupied[slot] || rec_list[slot] != static_cast<int32_t>(l)) continue;
                const uint32_t d = p13_hamming(
                    q, rec_addr.data() + slot * address_words, address_words);
                work_units += address_words;
                if (best_slot == capacity || d < best_dist) {
                    best_dist = d;
                    best_slot = slot;
                }
            }
        }
        work_units += static_cast<uint64_t>(lists) * address_words;
        if (best_slot == capacity) return false;
        const uint64_t* src = rec_data.data() + best_slot * data_words;
        for (uint32_t w = 0; w < data_words; ++w) out[w] = src[w];
        return true;
    }
};

bool p13_normalize(float* v, uint32_t dim) noexcept {
    double ss = 0.0;
    for (uint32_t i = 0; i < dim; ++i) {
        if (!std::isfinite(v[i])) return false;
        ss += static_cast<double>(v[i]) * static_cast<double>(v[i]);
    }
    if (!(ss > 0.0) || !std::isfinite(ss)) return false;
    const double inv = 1.0 / std::sqrt(ss);
    for (uint32_t i = 0; i < dim; ++i) {
        v[i] = static_cast<float>(static_cast<double>(v[i]) * inv);
        if (!std::isfinite(v[i])) return false;
    }
    return true;
}

double p13_dot(const float* a, const float* b, uint32_t dim) noexcept {
    double s = 0.0;
    for (uint32_t i = 0; i < dim; ++i) {
        s += static_cast<double>(a[i]) * static_cast<double>(b[i]);
    }
    return s;
}

/* Hopfield attractor memory: softmax retrieval and min-attention consolidation. */
struct P13HopfieldMemory {
    uint32_t key_dim = 0;
    size_t capacity = 0;
    size_t size = 0;
    float beta = 8.0f;
    float min_prob = 0.5f;
    std::vector<float> keys;
    std::vector<uint32_t> values;
    std::vector<double> attention;
    std::vector<uint8_t> occupied;
    uint64_t work_units = 0;

    void init(uint32_t dim, size_t cap, float b, float minp) {
        key_dim = dim;
        capacity = cap;
        beta = b;
        min_prob = minp;
        keys.assign(capacity * key_dim, 0.0f);
        values.assign(capacity, 0);
        attention.assign(capacity, 0.0);
        occupied.assign(capacity, 0);
    }

    void insert(const float* key, uint32_t value, double importance) {
        if (capacity == 0) return;
        size_t slot = capacity;
        if (size < capacity) {
            slot = size++;
        } else {
            double worst = std::numeric_limits<double>::infinity();
            for (size_t i = 0; i < capacity; ++i) {
                if (attention[i] < worst) {
                    worst = attention[i];
                    slot = i;
                }
            }
        }
        float* dst = keys.data() + slot * key_dim;
        for (uint32_t i = 0; i < key_dim; ++i) dst[i] = key[i];
        values[slot] = value;
        attention[slot] = importance;
        occupied[slot] = 1;
    }

    bool retrieve(const float* query, uint32_t& out_value) {
        if (size == 0) return false;
        double max_score = -std::numeric_limits<double>::infinity();
        size_t best = capacity;
        std::vector<double> scores(size, 0.0);
        for (size_t i = 0; i < size; ++i) {
            if (!occupied[i]) continue;
            const double dot = p13_dot(keys.data() + i * key_dim, query, key_dim);
            work_units += key_dim;
            const double score = static_cast<double>(beta) * dot;
            scores[i] = score;
            if (best == capacity || score > max_score) {
                max_score = score;
                best = i;
            }
        }
        if (best == capacity || !std::isfinite(max_score)) return false;
        double denom = 0.0;
        double top_e = 0.0;
        for (size_t i = 0; i < size; ++i) {
            if (!occupied[i]) continue;
            const double e = std::exp(scores[i] - max_score);
            denom += e;
            if (i == best) top_e = e;
        }
        if (!(denom > 0.0) || !std::isfinite(denom)) return false;
        const double top_prob = top_e / denom;
        if (!(top_prob >= static_cast<double>(min_prob))) return false;
        out_value = values[best];
        return true;
    }
};

/* LRU / H2O-style KV cache control at equal bytes. */
struct P13KvCache {
    uint32_t key_dim = 0;
    size_t capacity = 0;
    size_t size = 0;
    bool h2o = false;
    uint64_t work_units = 0;
    std::vector<float> keys;
    std::vector<uint32_t> values;
    std::vector<double> scores;
    std::vector<uint8_t> occupied;
    size_t lru_next = 0;

    void init(uint32_t dim, size_t cap, bool heavy_hitter) {
        key_dim = dim;
        capacity = cap;
        h2o = heavy_hitter;
        keys.assign(capacity * key_dim, 0.0f);
        values.assign(capacity, 0);
        scores.assign(capacity, 0.0);
        occupied.assign(capacity, 0);
    }

    void insert(const float* key, uint32_t value, double importance) {
        if (capacity == 0) return;
        size_t slot = 0;
        if (size < capacity) {
            slot = size++;
        } else if (h2o) {
            double worst = std::numeric_limits<double>::infinity();
            for (size_t i = 0; i < capacity; ++i) {
                if (scores[i] < worst) {
                    worst = scores[i];
                    slot = i;
                }
            }
        } else {
            slot = lru_next;
            lru_next = (lru_next + 1) % capacity;
        }
        float* dst = keys.data() + slot * key_dim;
        for (uint32_t i = 0; i < key_dim; ++i) dst[i] = key[i];
        values[slot] = value;
        scores[slot] = importance;
        occupied[slot] = 1;
    }

    bool query(const float* q, float min_cosine, uint32_t& out_value) const {
        if (size == 0) return false;
        double best = -std::numeric_limits<double>::infinity();
        size_t best_i = capacity;
        for (size_t i = 0; i < size; ++i) {
            if (!occupied[i]) continue;
            const double d = p13_dot(keys.data() + i * key_dim, q, key_dim);
            if (best_i == capacity || d > best) {
                best = d;
                best_i = i;
            }
        }
        if (best_i == capacity || !(best >= static_cast<double>(min_cosine))) return false;
        out_value = values[best_i];
        return true;
    }
};

bool p13_stats_finite(const cyber::stats::TostResult& t) noexcept {
    return t.valid && std::isfinite(t.p_lower) && std::isfinite(t.p_upper) &&
           std::isfinite(t.diff) && std::isfinite(t.ci_lo) && std::isfinite(t.ci_hi);
}

} // namespace

SdmControlResult evaluate_sdm_against_control(const SdmControlConfig& config) {
    SdmControlResult result;
    result.sesoi = config.sesoi;
    result.alpha = config.alpha;
    result.claim_tag = kPlan13EpistemicTag;

    const bool config_ok =
        config.address_bits > 0 && config.address_bits <= 1024 &&
        config.data_bits > 0 && config.data_bits <= 1024 &&
        config.locations > 0 && config.locations <= 65536 &&
        config.hamming_radius <= config.address_bits &&
        config.counter_clamp > 0 && config.stored_patterns > 0 &&
        config.trials > 0 && config.control_lists > 0 &&
        config.control_nprobe > 0 && std::isfinite(config.sesoi) &&
        config.sesoi > 0.0 && std::isfinite(config.alpha) &&
        config.alpha > 0.0 && config.alpha < 0.5 && config.min_samples >= 2;
    if (!config_ok) {
        result.verdict = kPlan13NoDataInvalidConfig;
        result.reason = "invalid-sdm-control-config";
        return result;
    }

    const uint32_t aw = (config.address_bits + 63u) / 64u;
    const uint32_t dw = (config.data_bits + 63u) / 64u;
    const uint64_t sdm_bytes =
        static_cast<uint64_t>(config.locations) * aw * sizeof(uint64_t) +
        static_cast<uint64_t>(config.locations) * config.data_bits * sizeof(int16_t);
    const uint64_t control_budget = config.control_byte_budget.value_or(sdm_bytes);
    result.sdm_bytes = sdm_bytes;
    result.control_bytes = control_budget;

    if (!config.control_enabled) {
        result.verdict = kPlan13NoDataControlNotRun;
        result.reason = "control-disabled";
        return result;
    }
    if (control_budget < sdm_bytes) {
        result.bytes_matched = false;
        result.cutwire_red = true;
        result.retire_recommended = true;
        result.verdict = kPlan13RedSdmBytesUnmatched;
        result.reason = "control-bytes-less-than-sdm";
        return result;
    }
    if (control_budget > sdm_bytes) {
        result.bytes_matched = false;
        result.verdict = kPlan13NoDataControlBytesUnmatched;
        result.reason = "control-bytes-greater-than-sdm";
        return result;
    }
    result.bytes_matched = true;

    if (config.trials < config.min_samples) {
        result.verdict = kPlan13NoDataInsufficientSamples;
        result.reason = "trials-below-min-samples";
        return result;
    }

    const uint32_t radius = config.hamming_radius == 0
        ? p13_radius_for_activation(config.locations, config.address_bits, 8.0)
        : config.hamming_radius;

    P13Sdm reference_sdm;
    if (!reference_sdm.init(config, radius)) {
        result.verdict = kPlan13NoDataInvalidConfig;
        result.reason = "sdm-init-failed";
        return result;
    }
    {
        P13Rng probe_rng(config.seed ^ 0xC0FFEEULL);
        P13IvfControl probe_ctrl;
        if (!probe_ctrl.init(config.address_bits, aw, dw, config.data_bits,
                             config.control_lists, config.control_nprobe,
                             control_budget, probe_rng)) {
            result.verdict = kPlan13NoDataControlBytesUnmatched;
            result.reason = probe_ctrl.nodata.empty() ? "control-init-failed"
                                                      : probe_ctrl.nodata;
            return result;
        }
    }

    std::vector<double> per_trial_sdm;
    std::vector<double> per_trial_control;
    per_trial_sdm.reserve(config.trials);
    per_trial_control.reserve(config.trials);
    uint64_t sdm_hits_total = 0;
    uint64_t control_hits_total = 0;
    uint64_t probes_total = 0;
    uint64_t sdm_work_total = 0;
    uint64_t control_work_total = 0;
    double sdm_time_ns = 0.0;
    double control_time_ns = 0.0;
    bool all_finite = true;

    for (uint32_t trial = 0; trial < config.trials; ++trial) {
        P13Rng pattern_rng(config.seed ^ (static_cast<uint64_t>(trial + 1) * 0x9E3779B97F4A7C15ULL));
        std::vector<std::vector<uint64_t>> addresses(
            config.stored_patterns, std::vector<uint64_t>(aw, 0));
        std::vector<std::vector<uint64_t>> data(
            config.stored_patterns, std::vector<uint64_t>(dw, 0));
        const uint64_t addr_mask = p13_tail_mask(config.address_bits);
        const uint64_t data_mask = p13_tail_mask(config.data_bits);
        for (uint32_t i = 0; i < config.stored_patterns; ++i) {
            for (uint32_t w = 0; w < aw; ++w) addresses[i][w] = pattern_rng.next();
            addresses[i][aw - 1] &= addr_mask;
            for (uint32_t w = 0; w < dw; ++w) data[i][w] = pattern_rng.next();
            data[i][dw - 1] &= data_mask;
        }

        P13Sdm sdm;
        sdm.init(config, radius);
        P13Rng ctrl_rng(config.seed ^ 0xA5A5ULL ^ trial);
        P13IvfControl ctrl;
        ctrl.init(config.address_bits, aw, dw, config.data_bits,
                  config.control_lists, config.control_nprobe, control_budget,
                  ctrl_rng);
        for (uint32_t i = 0; i < config.stored_patterns; ++i) {
            sdm.write(addresses[i].data(), data[i].data());
            ctrl.insert(addresses[i].data(), data[i].data());
        }

        uint64_t trial_sdm_hits = 0;
        uint64_t trial_ctrl_hits = 0;
        std::vector<uint64_t> query(aw, 0);
        std::vector<uint64_t> sdm_out(dw, 0);
        std::vector<uint64_t> ctrl_out(dw, 0);
        for (uint32_t i = 0; i < config.stored_patterns; ++i) {
            for (uint32_t w = 0; w < aw; ++w) query[w] = addresses[i][w];
            P13Rng noise_rng(config.seed ^ (static_cast<uint64_t>(trial + 1) << 32) ^
                             static_cast<uint64_t>(i + 1) * 0xD1B54A32D192ED03ULL);
            for (uint32_t f = 0; f < config.noise_flips; ++f) {
                const uint32_t bit = static_cast<uint32_t>(noise_rng.next() %
                                                           config.address_bits);
                query[bit >> 6] ^= (1ULL << (bit & 63u));
            }
            const uint64_t work_before = sdm.work_units;
            const auto t0 = std::chrono::steady_clock::now();
            sdm.read(query.data(), sdm_out.data());
            const auto t1 = std::chrono::steady_clock::now();
            sdm_work_total += sdm.work_units - work_before;
            sdm_time_ns += static_cast<double>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());

            const uint64_t cwork_before = ctrl.work_units;
            const auto c0 = std::chrono::steady_clock::now();
            const bool got = ctrl.query(query.data(), ctrl_out.data());
            const auto c1 = std::chrono::steady_clock::now();
            control_work_total += ctrl.work_units - cwork_before;
            control_time_ns += static_cast<double>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(c1 - c0).count());

            bool sdm_match = true;
            bool ctrl_match = got;
            for (uint32_t w = 0; w < dw; ++w) {
                if (sdm_out[w] != data[i][w]) sdm_match = false;
                if (ctrl_out[w] != data[i][w]) ctrl_match = false;
            }
            if (sdm_match) ++trial_sdm_hits;
            if (ctrl_match) ++trial_ctrl_hits;
        }
        const double denom = static_cast<double>(config.stored_patterns);
        per_trial_sdm.push_back(static_cast<double>(trial_sdm_hits) / denom);
        per_trial_control.push_back(static_cast<double>(trial_ctrl_hits) / denom);
        sdm_hits_total += trial_sdm_hits;
        control_hits_total += trial_ctrl_hits;
        probes_total += config.stored_patterns;
    }

    const size_t n = per_trial_sdm.size();
    const cyber::stats::TostResult tost =
        cyber::stats::tost_paired(per_trial_sdm.data(), per_trial_control.data(),
                                  n, config.sesoi, config.alpha);
    result.tost = tost;
    result.samples = static_cast<uint32_t>(n);
    result.sdm_hits = sdm_hits_total;
    result.control_hits = control_hits_total;
    result.total_probes = probes_total;
    result.sdm_recall = probes_total
        ? static_cast<double>(sdm_hits_total) / static_cast<double>(probes_total)
        : p13_nan();
    result.control_recall = probes_total
        ? static_cast<double>(control_hits_total) / static_cast<double>(probes_total)
        : p13_nan();
    result.mean_recall_diff = tost.valid ? tost.diff : p13_nan();
    result.sdm_work_units_per_query = probes_total
        ? static_cast<double>(sdm_work_total) / static_cast<double>(probes_total)
        : p13_nan();
    result.control_work_units_per_query = probes_total
        ? static_cast<double>(control_work_total) / static_cast<double>(probes_total)
        : p13_nan();
    result.sdm_latency_us_per_query = probes_total
        ? (sdm_time_ns / 1000.0) / static_cast<double>(probes_total)
        : p13_nan();
    result.control_latency_us_per_query = probes_total
        ? (control_time_ns / 1000.0) / static_cast<double>(probes_total)
        : p13_nan();
    const double confidence = 1.0 - config.alpha;
    result.sdm_recall_cp = cyber::stats::clopper_pearson(sdm_hits_total, probes_total,
                                                         confidence);
    result.control_recall_cp = cyber::stats::clopper_pearson(control_hits_total,
                                                             probes_total, confidence);
    all_finite = std::isfinite(result.sdm_recall) &&
                 std::isfinite(result.control_recall) &&
                 std::isfinite(result.mean_recall_diff) &&
                 std::isfinite(result.sdm_work_units_per_query) &&
                 std::isfinite(result.control_work_units_per_query) &&
                 std::isfinite(result.sdm_latency_us_per_query) &&
                 std::isfinite(result.control_latency_us_per_query) &&
                 result.sdm_recall_cp.valid && result.control_recall_cp.valid &&
                 std::isfinite(result.sdm_recall_cp.lo) &&
                 std::isfinite(result.sdm_recall_cp.hi) &&
                 std::isfinite(result.control_recall_cp.lo) &&
                 std::isfinite(result.control_recall_cp.hi) &&
                 p13_stats_finite(tost);
    result.all_finite = all_finite;
    result.evaluated = true;
    result.sdm_valid = true;
    result.control_valid = true;

    if (!tost.valid) {
        result.verdict = kPlan13NoDataInsufficientSamples;
        result.reason = "tost-invalid";
        return result;
    }
    const bool sdm_superior = tost.ci_lo > config.sesoi &&
                              tost.diff > config.sesoi;
    const bool control_superior = tost.ci_hi < -config.sesoi &&
                                  tost.diff < -config.sesoi;
    if (sdm_superior && result.all_finite) {
        result.verdict = "SDM_ADVANTAGE";
        result.reason = "matched-bytes-tost-superior";
        result.advantage_claimed = true;
        result.retire_recommended = false;
    } else if (control_superior) {
        result.verdict = "CONTROL_WINS";
        result.reason = "control-tost-superior-at-equal-bytes";
        result.retire_recommended = true;
    } else if (tost.non_inferior) {
        result.verdict = "TIE_WITHIN_SESOI";
        result.reason = "tost-equivalent-within-sesoi";
        result.retire_recommended = true;
    } else {
        result.verdict = "NO_MATCHED_ADVANTAGE";
        result.reason = "inconclusive-tost";
        result.retire_recommended = true;
    }
    return result;
}

HopfieldControlResult evaluate_hopfield_against_controls(
    const HopfieldControlConfig& config) {
    HopfieldControlResult result;
    result.sesoi = config.sesoi;
    result.alpha = config.alpha;
    result.claim_tag = kPlan13EpistemicTag;

    const bool config_ok =
        config.key_dim > 0 && config.key_dim <= 1024 &&
        config.pattern_slots > 0 && config.pattern_slots <= 65536 &&
        config.stream_length > 0 && config.distinct_items > 0 &&
        config.distinct_items <= 65536 && config.queries > 0 &&
        std::isfinite(config.query_noise) && config.query_noise >= 0.0 &&
        std::isfinite(config.beta) && config.beta > 0.0f &&
        std::isfinite(config.hopfield_min_prob) &&
        config.hopfield_min_prob >= 0.0f && config.hopfield_min_prob <= 1.0f &&
        std::isfinite(config.control_min_cosine) &&
        config.control_min_cosine >= -1.0f && config.control_min_cosine <= 1.0f &&
        std::isfinite(config.sesoi) && config.sesoi > 0.0 &&
        std::isfinite(config.alpha) && config.alpha > 0.0 && config.alpha < 0.5 &&
        config.min_samples >= 2;
    if (!config_ok) {
        result.verdict = kPlan13NoDataInvalidConfig;
        result.reason = "invalid-hopfield-control-config";
        return result;
    }

    const uint64_t slot_bytes =
        static_cast<uint64_t>(config.key_dim) * sizeof(float) + sizeof(uint32_t);
    const uint64_t hopfield_bytes =
        static_cast<uint64_t>(config.pattern_slots) * slot_bytes;
    const uint64_t budget = config.control_byte_budget.value_or(hopfield_bytes);
    const uint64_t base_slots = config.control_slots != 0
        ? config.control_slots
        : budget / slot_bytes;
    const uint64_t lru_slots = config.lru_slots != 0 ? config.lru_slots : base_slots;
    const uint64_t h2o_slots = config.h2o_slots != 0 ? config.h2o_slots : base_slots;
    const uint64_t lru_bytes = lru_slots * slot_bytes;
    const uint64_t h2o_bytes = h2o_slots * slot_bytes;
    result.hopfield_bytes = hopfield_bytes;
    result.lru_bytes = lru_bytes;
    result.h2o_bytes = h2o_bytes;

    if (!config.control_enabled) {
        result.verdict = kPlan13NoDataControlNotRun;
        result.reason = "control-disabled";
        return result;
    }
    if (lru_bytes < hopfield_bytes || h2o_bytes < hopfield_bytes) {
        result.bytes_matched = false;
        result.cutwire_red = true;
        result.retire_recommended = true;
        result.verdict = kPlan13RedHopfieldFreeLunch;
        result.reason = "control-kv-bytes-less-than-hopfield";
        return result;
    }
    if (lru_bytes != hopfield_bytes || h2o_bytes != hopfield_bytes) {
        result.bytes_matched = false;
        result.verdict = kPlan13NoDataControlBytesUnmatched;
        result.reason = "control-kv-bytes-greater-than-hopfield";
        return result;
    }
    result.bytes_matched = true;

    if (config.queries < config.min_samples) {
        result.verdict = kPlan13NoDataInsufficientSamples;
        result.reason = "queries-below-min-samples";
        return result;
    }
    if (lru_slots == 0 || h2o_slots == 0 ||
        lru_slots > 65536 || h2o_slots > 65536) {
        result.verdict = kPlan13NoDataInvalidConfig;
        result.reason = "invalid-control-slot-count";
        return result;
    }

    P13Rng rng(config.seed);
    std::vector<float> items(static_cast<size_t>(config.distinct_items) * config.key_dim,
                             0.0f);
    bool all_finite = true;
    for (uint32_t item = 0; item < config.distinct_items; ++item) {
        float* dst = items.data() + static_cast<size_t>(item) * config.key_dim;
        for (uint32_t d = 0; d < config.key_dim; ++d) {
            dst[d] = static_cast<float>(rng.gauss());
        }
        if (!p13_normalize(dst, config.key_dim)) {
            all_finite = false;
            break;
        }
    }
    if (!all_finite) {
        result.verdict = kPlan13NoDataInvalidConfig;
        result.reason = "non-finite-item-key";
        return result;
    }

    P13HopfieldMemory hopfield;
    hopfield.init(config.key_dim, config.pattern_slots, config.beta,
                  config.hopfield_min_prob);
    P13KvCache lru;
    lru.init(config.key_dim, static_cast<size_t>(lru_slots), false);
    P13KvCache h2o;
    h2o.init(config.key_dim, static_cast<size_t>(h2o_slots), true);

    for (uint32_t i = 0; i < config.stream_length; ++i) {
        const uint32_t item = i % config.distinct_items;
        const float* key = items.data() + static_cast<size_t>(item) * config.key_dim;
        const uint64_t score_bits = rng.next();
        const double importance =
            1.0 + static_cast<double>(score_bits % 1000ULL) / 100.0;
        hopfield.insert(key, item, importance);
        lru.insert(key, item, importance);
        h2o.insert(key, item, importance);
    }

    std::vector<double> per_query_hopfield;
    std::vector<double> per_query_lru;
    std::vector<double> per_query_h2o;
    per_query_hopfield.reserve(config.queries);
    per_query_lru.reserve(config.queries);
    per_query_h2o.reserve(config.queries);
    uint64_t hopfield_hits = 0;
    uint64_t lru_hits = 0;
    uint64_t h2o_hits = 0;
    std::vector<float> query(config.key_dim, 0.0f);

    for (uint32_t q = 0; q < config.queries; ++q) {
        const uint32_t target = q % config.distinct_items;
        const float* base = items.data() + static_cast<size_t>(target) * config.key_dim;
        for (uint32_t d = 0; d < config.key_dim; ++d) query[d] = base[d];
        if (config.query_noise > 0.0) {
            for (uint32_t d = 0; d < config.key_dim; ++d) {
                query[d] = static_cast<float>(
                    static_cast<double>(query[d]) +
                    config.query_noise * rng.gauss());
            }
            if (!p13_normalize(query.data(), config.key_dim)) {
                all_finite = false;
                break;
            }
        }
        uint32_t h_val = std::numeric_limits<uint32_t>::max();
        uint32_t l_val = std::numeric_limits<uint32_t>::max();
        uint32_t o_val = std::numeric_limits<uint32_t>::max();
        const bool h_hit = hopfield.retrieve(query.data(), h_val) && h_val == target;
        const bool l_hit = lru.query(query.data(), config.control_min_cosine, l_val) &&
                           l_val == target;
        const bool o_hit = h2o.query(query.data(), config.control_min_cosine, o_val) &&
                           o_val == target;
        per_query_hopfield.push_back(h_hit ? 1.0 : 0.0);
        per_query_lru.push_back(l_hit ? 1.0 : 0.0);
        per_query_h2o.push_back(o_hit ? 1.0 : 0.0);
        if (h_hit) ++hopfield_hits;
        if (l_hit) ++lru_hits;
        if (o_hit) ++h2o_hits;
    }
    if (!all_finite) {
        result.verdict = kPlan13NoDataInvalidConfig;
        result.reason = "non-finite-query";
        return result;
    }

    const size_t n = per_query_hopfield.size();
    const cyber::stats::TostResult tost_lru =
        cyber::stats::tost_paired(per_query_hopfield.data(), per_query_lru.data(), n,
                                  config.sesoi, config.alpha);
    const cyber::stats::TostResult tost_h2o =
        cyber::stats::tost_paired(per_query_hopfield.data(), per_query_h2o.data(), n,
                                  config.sesoi, config.alpha);
    result.samples = static_cast<uint32_t>(n);
    result.total_queries = static_cast<uint64_t>(n);
    result.hopfield_hits = hopfield_hits;
    result.lru_hits = lru_hits;
    result.h2o_hits = h2o_hits;
    result.tost_vs_lru = tost_lru;
    result.tost_vs_h2o = tost_h2o;
    const double denom = n ? static_cast<double>(n) : 1.0;
    result.hopfield_utility = static_cast<double>(hopfield_hits) / denom;
    result.lru_utility = static_cast<double>(lru_hits) / denom;
    result.h2o_utility = static_cast<double>(h2o_hits) / denom;
    result.mean_diff_vs_lru = tost_lru.valid ? tost_lru.diff : p13_nan();
    result.mean_diff_vs_h2o = tost_h2o.valid ? tost_h2o.diff : p13_nan();
    const double confidence = 1.0 - config.alpha;
    result.hopfield_utility_cp =
        cyber::stats::clopper_pearson(hopfield_hits, n, confidence);
    result.lru_utility_cp = cyber::stats::clopper_pearson(lru_hits, n, confidence);
    result.h2o_utility_cp = cyber::stats::clopper_pearson(h2o_hits, n, confidence);
    all_finite = std::isfinite(result.hopfield_utility) &&
                 std::isfinite(result.lru_utility) &&
                 std::isfinite(result.h2o_utility) &&
                 std::isfinite(result.mean_diff_vs_lru) &&
                 std::isfinite(result.mean_diff_vs_h2o) &&
                 result.hopfield_utility_cp.valid && result.lru_utility_cp.valid &&
                 result.h2o_utility_cp.valid && p13_stats_finite(tost_lru) &&
                 p13_stats_finite(tost_h2o);
    result.all_finite = all_finite;
    result.evaluated = true;
    result.hopfield_valid = true;
    result.lru_valid = true;
    result.h2o_valid = true;

    if (!tost_lru.valid || !tost_h2o.valid) {
        result.verdict = kPlan13NoDataInsufficientSamples;
        result.reason = "tost-invalid";
        return result;
    }
    const bool beats_lru = tost_lru.ci_lo > config.sesoi &&
                           tost_lru.diff > config.sesoi;
    const bool beats_h2o = tost_h2o.ci_lo > config.sesoi &&
                           tost_h2o.diff > config.sesoi;
    if (beats_lru && beats_h2o && result.all_finite) {
        result.verdict = "HOPFIELD_ADVANTAGE";
        result.reason = "matched-kv-bytes-tost-superior";
        result.advantage_claimed = true;
        result.retire_recommended = false;
    } else {
        result.cutwire_red = true;
        result.retire_recommended = true;
        result.verdict = kPlan13RedHopfieldFreeLunch;
        const bool controls_win =
            (tost_lru.ci_hi < -config.sesoi && tost_lru.diff < -config.sesoi) ||
            (tost_h2o.ci_hi < -config.sesoi && tost_h2o.diff < -config.sesoi);
        result.reason = controls_win ? "control-wins-at-equal-kv-bytes"
                                     : "no-tost-significant-gain-at-equal-kv-bytes";
    }
    return result;
}

/* ============================================================================
 * Plan 13 · typed retirement and the production memory-policy selector
 *
 * The matched controls above are the evidence.  The record below is the
 * decision taken from that evidence: SDM ties its equal-byte control within
 * the SESOI and Hopfield is RED:CW_A13_HOPFIELD_FREE_LUNCH at equal KV bytes,
 * so neither mechanism may be selected by a production retrieval or KV
 * eviction path.  The record is the only authority; there is no runtime flag
 * that can turn a retired mechanism back on.
 * ========================================================================== */

const char* plan13_mechanism_name(Plan13Mechanism mechanism) noexcept {
    switch (mechanism) {
        case Plan13Mechanism::Sdm: return "sdm";
        case Plan13Mechanism::Hopfield: return "hopfield";
        case Plan13Mechanism::Count: break;
    }
    return "unknown";
}

const char* plan13_mechanism_state_name(Plan13MechanismState state) noexcept {
    switch (state) {
        case Plan13MechanismState::Retired: return "Retired";
        case Plan13MechanismState::Active: return "Active";
        case Plan13MechanismState::Quarantined: return "Quarantined";
    }
    return "Unknown";
}

Plan13Retirement plan13_retirement(Plan13Mechanism mechanism) noexcept {
    Plan13Retirement r;
    r.mechanism = mechanism;
    r.production_enabled = false;
    r.advantage_allowed = false;
    switch (mechanism) {
        case Plan13Mechanism::Sdm:
            r.state = Plan13MechanismState::Retired;
            r.disable_flag = "CYBER_PLAN13_SDM";
            r.verdict = "TIE_WITHIN_SESOI";
            r.reason = "equal-resident-bytes-tost-equivalent-within-sesoi";
            return r;
        case Plan13Mechanism::Hopfield:
            r.state = Plan13MechanismState::Retired;
            r.disable_flag = "CYBER_PLAN13_HOPFIELD";
            r.verdict = kPlan13RedHopfieldFreeLunch;
            r.reason = "no-tost-significant-gain-at-equal-kv-bytes";
            return r;
        case Plan13Mechanism::Count:
            break;
    }
    r.state = Plan13MechanismState::Quarantined;
    r.disable_flag = "CYBER_PLAN13_UNKNOWN";
    r.verdict = "NODATA:unknown-mechanism";
    r.reason = "mechanism-not-in-plan13-register";
    return r;
}

bool plan13_mechanism_enabled(Plan13Mechanism mechanism) noexcept {
    const Plan13Retirement r = plan13_retirement(mechanism);
    return r.state == Plan13MechanismState::Active && r.production_enabled &&
           r.advantage_allowed;
}

const char* plan13_memory_use_name(Plan13MemoryUse use) noexcept {
    switch (use) {
        case Plan13MemoryUse::EpisodicRetrieval: return "episodic-retrieval";
        case Plan13MemoryUse::KvEviction: return "kv-eviction";
    }
    return "unknown";
}

const char* plan13_memory_backend_name(Plan13MemoryBackend backend) noexcept {
    switch (backend) {
        case Plan13MemoryBackend::None: return "none";
        case Plan13MemoryBackend::Sdm: return "sdm";
        case Plan13MemoryBackend::Hopfield: return "hopfield";
        case Plan13MemoryBackend::IvfHnsw: return "ivf-hnsw";
        case Plan13MemoryBackend::Lru: return "lru";
        case Plan13MemoryBackend::H2o: return "h2o";
    }
    return "unknown";
}

Plan13MemorySelection plan13_select_memory_backend(
    Plan13MemoryUse use, Plan13MemoryBackend requested, bool force_frontier) {
    Plan13MemorySelection selection;
    selection.use = use;
    selection.requested = requested;

    const bool episodic = use == Plan13MemoryUse::EpisodicRetrieval;
    const bool paired =
        episodic
            ? (requested == Plan13MemoryBackend::Sdm ||
               requested == Plan13MemoryBackend::IvfHnsw)
            : (requested == Plan13MemoryBackend::Hopfield ||
               requested == Plan13MemoryBackend::Lru ||
               requested == Plan13MemoryBackend::H2o);
    if (!paired) {
        selection.verdict = "NODATA:invalid-config";
        selection.reason = "backend-does-not-serve-requested-memory-use";
        return selection;
    }

    selection.frontier_requested =
        requested == Plan13MemoryBackend::Sdm ||
        requested == Plan13MemoryBackend::Hopfield;
    if (!selection.frontier_requested) {
        selection.selected = requested;
        selection.verdict = "CONTROL_SELECTED";
        selection.reason = "classical-matched-control";
        return selection;
    }

    const Plan13Mechanism mechanism = requested == Plan13MemoryBackend::Sdm
                                          ? Plan13Mechanism::Sdm
                                          : Plan13Mechanism::Hopfield;
    const Plan13Retirement retirement = plan13_retirement(mechanism);
    selection.disable_flag = retirement.disable_flag;
    selection.retired = retirement.state == Plan13MechanismState::Retired;

    if (retirement.state == Plan13MechanismState::Active &&
        retirement.production_enabled && retirement.advantage_allowed) {
        /* Unreachable in this build: the record above is Retired.  Kept so a
         * future reissued record, not a call site, decides re-enablement. */
        selection.selected = requested;
        selection.frontier_selected = true;
        selection.advantage_claimed = true;
        selection.verdict = "FRONTIER_SELECTED_WITH_RECEIPT";
        selection.reason = "passing-matched-control-receipt";
        return selection;
    }

    if (force_frontier) {
        selection.cutwire_red = true;
        selection.verdict = mechanism == Plan13Mechanism::Hopfield
                                ? kPlan13RedHopfieldFreeLunch
                                : "RED:CW_A13_TOST_UNGATED";
        selection.reason =
            "retired-mechanism-forced-without-passing-matched-control";
        return selection;
    }

    selection.selected = episodic
                             ? Plan13MemoryBackend::IvfHnsw
                             : (requested == Plan13MemoryBackend::H2o
                                    ? Plan13MemoryBackend::H2o
                                    : Plan13MemoryBackend::Lru);
    selection.verdict = "RETIRED";
    selection.reason = retirement.reason;
    return selection;
}

} // namespace cyber::modellab
