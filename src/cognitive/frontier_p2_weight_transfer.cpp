#include "cyber/frontier_p2_weight_transfer.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <numeric>
#include <stdexcept>

namespace cyber {
namespace frontier {
namespace p2w1 {

Rng::Rng(std::uint64_t seed) : state(seed ? seed : 0x9E3779B97F4A7C15ULL) {}

std::uint64_t Rng::next() noexcept {
    std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double Rng::unit() noexcept {
    return static_cast<double>(next() >> 11) / static_cast<double>(1ULL << 53);
}

double Rng::signed_unit() noexcept { return unit() * 2.0 - 1.0; }

double Rng::normal() noexcept {
    double u1 = unit();
    if (u1 < 1e-15) u1 = 1e-15;
    const double u2 = unit();
    constexpr double kTwoPi = 6.283185307179586476925286766559;
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(kTwoPi * u2);
}

std::uint64_t Mlp::param_count() const noexcept {
    std::uint64_t n = 0;
    for (const auto & l : layers) n += static_cast<std::uint64_t>(l.W.size() + l.b.size());
    return n;
}

static std::uint64_t hash64(std::uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

Mlp make_mlp(const std::vector<int> & sizes, Act act, std::uint64_t init_seed) {
    if (sizes.size() < 2) throw std::invalid_argument("make_mlp: need >=2 sizes");
    for (int s : sizes)
        if (s <= 0) throw std::invalid_argument("make_mlp: non-positive size");
    Mlp m;
    m.sizes = sizes;
    m.act = act;
    m.layers.resize(sizes.size() - 1);
    Rng rng(init_seed);
    for (std::size_t l = 0; l + 1 < sizes.size(); ++l) {
        Layer & layer = m.layers[l];
        layer.in = sizes[l];
        layer.out = sizes[l + 1];
        layer.W.resize(static_cast<std::size_t>(layer.in) * layer.out);
        layer.b.assign(layer.out, 0.0);
        // Xavier-like Gaussian init, deterministic.
        const double scale = std::sqrt(2.0 / (layer.in + layer.out));
        for (double & v : layer.W) v = rng.normal() * scale;
        for (double & v : layer.b) v = rng.normal() * 0.01;
    }
    return m;
}

std::vector<double> flatten(const Mlp & model) {
    std::vector<double> out;
    out.reserve(static_cast<std::size_t>(model.param_count()));
    for (const auto & l : model.layers) {
        out.insert(out.end(), l.W.begin(), l.W.end());
        out.insert(out.end(), l.b.begin(), l.b.end());
    }
    return out;
}

Mlp unflatten_like(const Mlp & like, const std::vector<double> & params) {
    if (params.size() != like.param_count()) throw std::invalid_argument("unflatten_like size");
    Mlp out = like;
    std::size_t pos = 0;
    for (auto & l : out.layers) {
        const std::size_t wn = static_cast<std::size_t>(l.in) * l.out;
        std::copy(params.begin() + static_cast<std::ptrdiff_t>(pos),
                  params.begin() + static_cast<std::ptrdiff_t>(pos + wn), l.W.begin());
        pos += wn;
        std::copy(params.begin() + static_cast<std::ptrdiff_t>(pos),
                  params.begin() + static_cast<std::ptrdiff_t>(pos + l.b.size()), l.b.begin());
        pos += l.b.size();
    }
    return out;
}

double param_l2_norm(const Mlp & model) {
    const auto p = flatten(model);
    double s = 0.0;
    for (double v : p) s += v * v;
    return std::sqrt(s);
}

std::uint64_t forward_macs(const Mlp & model) noexcept {
    std::uint64_t macs = 0;
    for (const auto & l : model.layers)
        macs += static_cast<std::uint64_t>(l.in) * static_cast<std::uint64_t>(l.out);
    return macs;
}

static inline double activate(double z, Act act) noexcept {
    if (act == Act::Tanh) return std::tanh(z);
    return z > 0.0 ? z : 0.0;
}

static inline double activation_deriv(double z, Act act) noexcept {
    if (act == Act::Tanh) {
        const double t = std::tanh(z);
        return 1.0 - t * t;
    }
    return z > 0.0 ? 1.0 : 0.0;
}

void forward_cache(const Mlp & model, const std::vector<double> & x, FwdCache & cache) {
    const std::size_t L = model.layers.size();
    cache.pre.resize(L);
    cache.act.resize(L);
    const std::vector<double> * input = &x;
    for (std::size_t l = 0; l < L; ++l) {
        const Layer & layer = model.layers[l];
        auto & z = cache.pre[l];
        z.resize(layer.out);
        for (int o = 0; o < layer.out; ++o) {
            double acc = layer.b[o];
            const double * w = &layer.W[static_cast<std::size_t>(o) * layer.in];
            const double * in = input->data();
            for (int j = 0; j < layer.in; ++j) acc += w[j] * in[j];
            z[o] = acc;
        }
        auto & a = cache.act[l];
        a.resize(layer.out);
        if (l + 1 < L) {
            for (int o = 0; o < layer.out; ++o) a[o] = activate(z[o], model.act);
            input = &a;
        } else {
            a = z; // logits
        }
    }
}

std::vector<double> forward_logits(const Mlp & model, const std::vector<double> & x) {
    FwdCache cache;
    forward_cache(model, x, cache);
    return cache.act.back();
}

std::vector<std::vector<double>> hidden_activations(const Mlp & model,
                                                    const std::vector<double> & x) {
    FwdCache cache;
    forward_cache(model, x, cache);
    std::vector<std::vector<double>> h;
    if (model.layers.empty()) return h;
    h.reserve(model.layers.size() - 1);
    for (std::size_t l = 0; l + 1 < model.layers.size(); ++l) h.push_back(cache.act[l]);
    return h;
}

std::vector<double> softmax(std::vector<double> logits) {
    if (logits.empty()) return logits;
    double mx = logits[0];
    for (double v : logits) mx = std::max(mx, v);
    double sum = 0.0;
    for (double & v : logits) {
        v = std::exp(v - mx);
        sum += v;
    }
    const double inv = sum > 0.0 ? 1.0 / sum : 0.0;
    for (double & v : logits) v *= inv;
    return logits;
}

int argmax(const std::vector<double> & v) {
    if (v.empty()) return -1;
    int best = 0;
    for (std::size_t i = 1; i < v.size(); ++i)
        if (v[i] > v[best]) best = static_cast<int>(i);
    return best;
}

double cross_entropy_from_logits(const std::vector<double> & logits, int label) {
    if (label < 0 || static_cast<std::size_t>(label) >= logits.size())
        throw std::out_of_range("cross_entropy label");
    const auto p = softmax(logits);
    const double v = p[static_cast<std::size_t>(label)];
    return -std::log(std::max(v, 1e-300));
}

Grads zero_grads(const Mlp & model) {
    Grads g;
    g.layers.resize(model.layers.size());
    for (std::size_t l = 0; l < model.layers.size(); ++l) {
        g.layers[l].in = model.layers[l].in;
        g.layers[l].out = model.layers[l].out;
        g.layers[l].W.assign(model.layers[l].W.size(), 0.0);
        g.layers[l].b.assign(model.layers[l].b.size(), 0.0);
    }
    return g;
}

// Fast reusable scratch for backward.
struct BwdScratch {
    std::vector<double> dz;
    std::vector<double> dact;
};

static void backward_impl(const Mlp & model, const std::vector<double> & x,
                          const FwdCache & cache, const std::vector<double> & dlogits,
                          const std::vector<std::vector<double>> & aux_grad_act,
                          Grads & grads, BwdScratch & scratch) {
    const int L = static_cast<int>(model.layers.size());
    scratch.dz.assign(dlogits.begin(), dlogits.end());
    for (int l = L - 1; l >= 0; --l) {
        const Layer & layer = model.layers[l];
        Layer & gl = grads.layers[l];
        const double * input = (l == 0) ? x.data() : cache.act[l - 1].data();
        for (int o = 0; o < layer.out; ++o) {
            const double d = scratch.dz[o];
            gl.b[o] += d;
            if (d == 0.0) continue;
            double * gw = &gl.W[static_cast<std::size_t>(o) * layer.in];
            for (int j = 0; j < layer.in; ++j) gw[j] += d * input[j];
        }
        if (l > 0) {
            scratch.dact.assign(layer.in, 0.0);
            for (int o = 0; o < layer.out; ++o) {
                const double d = scratch.dz[o];
                if (d == 0.0) continue;
                const double * w = &layer.W[static_cast<std::size_t>(o) * layer.in];
                for (int j = 0; j < layer.in; ++j) scratch.dact[j] += d * w[j];
            }
            if (l - 1 < static_cast<int>(aux_grad_act.size())) {
                const auto & aux = aux_grad_act[l - 1];
                if (aux.size() == static_cast<std::size_t>(layer.in))
                    for (int j = 0; j < layer.in; ++j) scratch.dact[j] += aux[j];
            }
            scratch.dz.assign(layer.in, 0.0);
            const auto & pre = cache.pre[l - 1];
            for (int j = 0; j < layer.in; ++j)
                scratch.dz[j] = scratch.dact[j] * activation_deriv(pre[j], model.act);
        }
    }
}

void backward(const Mlp & model, const std::vector<double> & x,
              const FwdCache & cache, const std::vector<double> & dlogits,
              const std::vector<std::vector<double>> & aux_grad_act, Grads & grads) {
    BwdScratch scratch;
    backward_impl(model, x, cache, dlogits, aux_grad_act, grads, scratch);
}

static void adam_update_vec(std::vector<double> & w, const std::vector<double> & g,
                            std::vector<double> & m, std::vector<double> & v,
                            long long step, const TrainConfig & cfg, bool decay) {
    const double b1t = 1.0 - std::pow(cfg.beta1, static_cast<double>(step));
    const double b2t = 1.0 - std::pow(cfg.beta2, static_cast<double>(step));
    for (std::size_t i = 0; i < w.size(); ++i) {
        const double gi = g[i];
        m[i] = cfg.beta1 * m[i] + (1.0 - cfg.beta1) * gi;
        v[i] = cfg.beta2 * v[i] + (1.0 - cfg.beta2) * gi * gi;
        const double mh = m[i] / b1t;
        const double vh = v[i] / b2t;
        double upd = mh / (std::sqrt(vh) + cfg.eps);
        if (decay && cfg.weight_decay > 0.0) upd += cfg.weight_decay * w[i];
        w[i] -= cfg.lr * upd;
    }
}

void adam_update(Mlp & model, const Grads & grads,
                 std::vector<std::vector<double>> & mW,
                 std::vector<std::vector<double>> & vW,
                 std::vector<std::vector<double>> & mb,
                 std::vector<std::vector<double>> & vb,
                 long long step, const TrainConfig & cfg) {
    for (std::size_t l = 0; l < model.layers.size(); ++l) {
        adam_update_vec(model.layers[l].W, grads.layers[l].W, mW[l], vW[l], step, cfg, true);
        adam_update_vec(model.layers[l].b, grads.layers[l].b, mb[l], vb[l], step, cfg, false);
    }
}

static std::vector<std::vector<double>> make_zero_like_weights(const Mlp & m) {
    std::vector<std::vector<double>> out(m.layers.size());
    for (std::size_t l = 0; l < m.layers.size(); ++l) out[l].assign(m.layers[l].W.size(), 0.0);
    return out;
}
static std::vector<std::vector<double>> make_zero_like_biases(const Mlp & m) {
    std::vector<std::vector<double>> out(m.layers.size());
    for (std::size_t l = 0; l < m.layers.size(); ++l) out[l].assign(m.layers[l].b.size(), 0.0);
    return out;
}

TrainStats train_supervised(Mlp & model, const std::vector<Sample> & data,
                            const TrainConfig & cfg) {
    TrainStats stats;
    if (data.empty()) return stats;
    const int L = static_cast<int>(model.layers.size());
    auto mW = make_zero_like_weights(model);
    auto vW = make_zero_like_weights(model);
    auto mb = make_zero_like_biases(model);
    auto vb = make_zero_like_biases(model);
    FwdCache cache;
    BwdScratch scratch;
    std::vector<std::vector<double>> aux; // empty
    const double invN = 1.0 / static_cast<double>(data.size());
    for (int epoch = 0; epoch < cfg.epochs; ++epoch) {
        Grads grads = zero_grads(model);
        for (const auto & s : data) {
            forward_cache(model, s.x, cache);
            scratch.dz = cache.act[L - 1];
            auto & logits = cache.act[L - 1];
            // softmax into dz without mutating cache
            double mx = logits[0];
            for (double v : logits) mx = std::max(mx, v);
            double sum = 0.0;
            for (std::size_t k = 0; k < logits.size(); ++k) {
                scratch.dz[k] = std::exp(logits[k] - mx);
                sum += scratch.dz[k];
            }
            for (double & v : scratch.dz) v /= sum;
            scratch.dz[static_cast<std::size_t>(s.label)] -= 1.0;
            for (double & v : scratch.dz) v *= invN;
            // backward_impl overwrites scratch.dz, pass a copy of grad
            std::vector<double> dlog = scratch.dz;
            backward_impl(model, s.x, cache, dlog, aux, grads, scratch);
        }
        adam_update(model, grads, mW, vW, mb, vb, epoch + 1, cfg);
    }
    // final stats
    double loss = 0.0;
    int correct = 0;
    int total = 0;
    for (const auto & s : data) {
        const auto logits = forward_logits(model, s.x);
        loss += cross_entropy_from_logits(logits, s.label);
        if (argmax(logits) == s.label) ++correct;
        ++total;
    }
    stats.epochs = cfg.epochs;
    stats.final_loss = loss / std::max(1, total);
    stats.final_accuracy = static_cast<double>(correct) / std::max(1, total);
    return stats;
}

TrainStats train_kd(Mlp & student, const Mlp & teacher,
                    const std::vector<std::vector<double>> & features,
                    const std::vector<int> & labels, const KdConfig & cfg) {
    TrainStats stats;
    if (features.empty() || labels.size() != features.size()) return stats;
    const int L = static_cast<int>(student.layers.size());
    const TrainConfig & tc = cfg.base;
    auto mW = make_zero_like_weights(student);
    auto vW = make_zero_like_weights(student);
    auto mb = make_zero_like_biases(student);
    auto vb = make_zero_like_biases(student);
    FwdCache scache;
    BwdScratch scratch;
    std::vector<std::vector<double>> aux;
    // Precompute teacher probabilities.
    std::vector<std::vector<double>> tprob(features.size());
    std::vector<std::vector<double>> tprob_T(features.size());
    for (std::size_t n = 0; n < features.size(); ++n) {
        auto tl = forward_logits(teacher, features[n]);
        tprob[n] = softmax(tl);
        for (double & v : tl) v /= cfg.temperature;
        tprob_T[n] = softmax(tl);
    }
    int n_lab = 0;
    for (int y : labels) if (y >= 0) ++n_lab;
    const double invNall = 1.0 / static_cast<double>(features.size());
    const double invNlab = n_lab > 0 ? 1.0 / static_cast<double>(n_lab) : 0.0;
    const double alpha = cfg.alpha;
    const double hard_w = 1.0 - alpha;
    const double T = cfg.temperature;
    for (int epoch = 0; epoch < tc.epochs; ++epoch) {
        Grads grads = zero_grads(student);
        for (std::size_t n = 0; n < features.size(); ++n) {
            forward_cache(student, features[n], scache);
            const auto & logits = scache.act[L - 1];
            const int K = static_cast<int>(logits.size());
            std::vector<double> dlog(K, 0.0);
            // hard CE gradient
            if (labels[n] >= 0 && hard_w > 0.0) {
                auto p = softmax(logits);
                for (int k = 0; k < K; ++k) dlog[k] += hard_w * (p[k] - (k == labels[n] ? 1.0 : 0.0)) * invNlab;
            }
            // soft KD gradient: alpha * T * (softmax(z/T) - q)
            if (alpha > 0.0) {
                std::vector<double> zt(logits.begin(), logits.end());
                for (double & v : zt) v /= T;
                auto pt = softmax(zt);
                for (int k = 0; k < K; ++k)
                    dlog[k] += alpha * T * (pt[k] - tprob_T[n][k]) * invNall;
            }
            backward_impl(student, features[n], scache, dlog, aux, grads, scratch);
        }
        adam_update(student, grads, mW, vW, mb, vb, epoch + 1, tc);
    }
    // stats on labeled subset (if any) else all
    double loss = 0.0;
    int correct = 0, total = 0;
    for (std::size_t n = 0; n < features.size(); ++n) {
        const auto logits = forward_logits(student, features[n]);
        if (labels[n] >= 0) {
            loss += cross_entropy_from_logits(logits, labels[n]);
            if (argmax(logits) == labels[n]) ++correct;
            ++total;
        }
    }
    stats.epochs = tc.epochs;
    stats.final_loss = total > 0 ? loss / total : 0.0;
    stats.final_accuracy = total > 0 ? static_cast<double>(correct) / total : 0.0;
    return stats;
}

TrainStats train_feature_bridge(Mlp & student, const Mlp & teacher,
                                const std::vector<Sample> & labeled,
                                const std::vector<std::vector<double>> & probe_features,
                                const FeatureBridgeConfig & cfg,
                                std::vector<double> & bridge_out, int & bridge_rows,
                                int & bridge_cols) {
    TrainStats stats;
    if (labeled.empty() || probe_features.empty()) return stats;
    const int L = static_cast<int>(student.layers.size());
    if (L < 2) return stats;
    const TrainConfig & tc = cfg.base;
    const int sh = student.layers[L - 2].out; // last hidden width
    const int th = teacher.layers[teacher.layers.size() - 2].out;
    bridge_rows = th;
    bridge_cols = sh;
    // Precompute teacher hidden on probes.
    std::vector<std::vector<double>> thidden(probe_features.size());
    for (std::size_t n = 0; n < probe_features.size(); ++n) {
        auto h = hidden_activations(teacher, probe_features[n]);
        thidden[n] = h.back();
    }
    // Deterministic small random bridge init.
    std::vector<double> P(static_cast<std::size_t>(th) * sh);
    {
        Rng rng(0xB21D6EULL ^ static_cast<std::uint64_t>(th * 131 + sh));
        const double sc = 0.1 / std::sqrt(static_cast<double>(sh));
        for (double & v : P) v = rng.normal() * sc;
    }
    auto make_zero_w = [&](const Mlp & m) { return make_zero_like_weights(m); };
    auto mW = make_zero_w(student), vW = make_zero_w(student);
    auto mb = make_zero_like_biases(student), vb = make_zero_like_biases(student);
    std::vector<double> mP(P.size(), 0.0), vP(P.size(), 0.0);
    FwdCache scache;
    BwdScratch scratch;
    int n_lab = static_cast<int>(labeled.size());
    const double invNlab = 1.0 / static_cast<double>(n_lab);
    const double invNprobe = 1.0 / static_cast<double>(probe_features.size());
    for (int epoch = 0; epoch < tc.epochs; ++epoch) {
        Grads grads = zero_grads(student);
        std::vector<double> gP(P.size(), 0.0);
        // CE labeled part
        for (const auto & s : labeled) {
            forward_cache(student, s.x, scache);
            const auto & logits = scache.act[L - 1];
            auto p = softmax(logits);
            const int K = static_cast<int>(logits.size());
            std::vector<double> dlog(K);
            for (int k = 0; k < K; ++k) dlog[k] = (p[k] - (k == s.label ? 1.0 : 0.0)) * invNlab;
            std::vector<std::vector<double>> aux(L - 1);
            backward_impl(student, s.x, scache, dlog, aux, grads, scratch);
        }
        // Feature bridge part on probes
        const double lam = cfg.lambda;
        for (std::size_t n = 0; n < probe_features.size(); ++n) {
            forward_cache(student, probe_features[n], scache);
            const auto & h_s = scache.act[L - 2]; // last hidden
            const auto & h_t = thidden[n];
            // err = P h_s - h_t
            std::vector<double> err(th, 0.0);
            for (int r = 0; r < th; ++r) {
                double acc = 0.0;
                for (int c = 0; c < sh; ++c)
                    acc += P[static_cast<std::size_t>(r) * sh + c] * h_s[c];
                err[r] = acc - h_t[r];
            }
            const double w = 2.0 * lam * invNprobe / static_cast<double>(th);
            for (int r = 0; r < th; ++r) {
                const double wr = w * err[r];
                if (wr == 0.0) continue;
                for (int c = 0; c < sh; ++c)
                    gP[static_cast<std::size_t>(r) * sh + c] += wr * h_s[c];
            }
            // grad wrt h_s: sum_r w * err[r] * P[r,c]
            std::vector<double> dh(sh, 0.0);
            for (int r = 0; r < th; ++r) {
                const double wr = w * err[r];
                if (wr == 0.0) continue;
                for (int c = 0; c < sh; ++c)
                    dh[c] += wr * P[static_cast<std::size_t>(r) * sh + c];
            }
            // logits part zero; aux on last hidden layer index L-2
            std::vector<double> dlog(student.layers[L - 1].out, 0.0);
            std::vector<std::vector<double>> aux(L - 1);
            aux[L - 2] = dh;
            backward_impl(student, probe_features[n], scache, dlog, aux, grads, scratch);
        }
        adam_update(student, grads, mW, vW, mb, vb, epoch + 1, tc);
        // P update with same lr config
        const double b1t = 1.0 - std::pow(tc.beta1, static_cast<double>(epoch + 1));
        const double b2t = 1.0 - std::pow(tc.beta2, static_cast<double>(epoch + 1));
        for (std::size_t i = 0; i < P.size(); ++i) {
            mP[i] = tc.beta1 * mP[i] + (1.0 - tc.beta1) * gP[i];
            vP[i] = tc.beta2 * vP[i] + (1.0 - tc.beta2) * gP[i] * gP[i];
            P[i] -= tc.lr * (mP[i] / b1t) / (std::sqrt(vP[i] / b2t) + tc.eps);
        }
    }
    bridge_out = std::move(P);
    // final stats on labeled
    double loss = 0.0;
    int correct = 0, total = 0;
    for (const auto & s : labeled) {
        const auto logits = forward_logits(student, s.x);
        loss += cross_entropy_from_logits(logits, s.label);
        if (argmax(logits) == s.label) ++correct;
        ++total;
    }
    stats.epochs = tc.epochs;
    stats.final_loss = total > 0 ? loss / total : 0.0;
    stats.final_accuracy = total > 0 ? static_cast<double>(correct) / total : 0.0;
    return stats;
}

// ---------------------------------------------------------------------------
// LoRA
// ---------------------------------------------------------------------------
std::uint64_t Lora::trainable_params() const noexcept {
    std::uint64_t n = 0;
    for (const auto & l : layers) n += static_cast<std::uint64_t>(l.A.size() + l.B.size());
    return n;
}

Lora make_lora(const Mlp & base, int rank, std::uint64_t seed) {
    if (rank < 1) throw std::invalid_argument("make_lora rank");
    Lora lo;
    lo.rank = rank;
    lo.layers.resize(base.layers.size());
    Rng rng(seed);
    for (std::size_t l = 0; l < base.layers.size(); ++l) {
        LoraLayer & ll = lo.layers[l];
        ll.in = base.layers[l].in;
        ll.out = base.layers[l].out;
        ll.rank = rank;
        ll.A.resize(static_cast<std::size_t>(rank) * ll.in);
        ll.B.assign(static_cast<std::size_t>(ll.out) * rank, 0.0);
        const double scale = 1.0 / std::sqrt(static_cast<double>(ll.in));
        for (double & v : ll.A) v = rng.normal() * scale;
    }
    return lo;
}

static void apply_lora_delta(const Mlp & base, const Lora & lora, Mlp & out) {
    out = base;
    for (std::size_t l = 0; l < base.layers.size(); ++l) {
        const LoraLayer & ll = lora.layers[l];
        const int r = ll.rank;
        const int in = ll.in, outd = ll.out;
        for (int o = 0; o < outd; ++o) {
            for (int j = 0; j < in; ++j) {
                double delta = 0.0;
                for (int k = 0; k < r; ++k)
                    delta += ll.B[static_cast<std::size_t>(o) * r + k] *
                             ll.A[static_cast<std::size_t>(k) * in + j];
                out.layers[l].W[static_cast<std::size_t>(o) * in + j] += delta;
            }
        }
    }
}

Mlp merge_lora(const Mlp & base, const Lora & lora) {
    Mlp out;
    apply_lora_delta(base, lora, out);
    return out;
}

std::vector<double> lora_delta_vector(const Mlp & base, const Lora & lora) {
    Mlp merged = merge_lora(base, lora);
    auto pm = flatten(merged);
    auto pb = flatten(base);
    for (std::size_t i = 0; i < pm.size(); ++i) pm[i] -= pb[i];
    return pm;
}

Mlp apply_lora_deltas(const Mlp & base, const std::vector<std::vector<double>> & deltas) {
    auto pb = flatten(base);
    for (const auto & d : deltas) {
        if (d.size() != pb.size()) throw std::invalid_argument("apply_lora_deltas size");
        for (std::size_t i = 0; i < pb.size(); ++i) pb[i] += d[i];
    }
    return unflatten_like(base, pb);
}

TrainStats train_lora(const Mlp & base, Lora & lora,
                      const std::vector<Sample> & data, const TrainConfig & cfg) {
    TrainStats stats;
    if (data.empty()) return stats;
    const int L = static_cast<int>(base.layers.size());
    // Adam state per layer for A and B (flattened into per-layer arrays).
    std::vector<std::vector<double>> mA(L), vA(L), mB(L), vB(L);
    for (int l = 0; l < L; ++l) {
        mA[l].assign(lora.layers[l].A.size(), 0.0);
        vA[l].assign(lora.layers[l].A.size(), 0.0);
        mB[l].assign(lora.layers[l].B.size(), 0.0);
        vB[l].assign(lora.layers[l].B.size(), 0.0);
    }
    const double invN = 1.0 / static_cast<double>(data.size());
    FwdCache cache;
    BwdScratch scratch;
    std::vector<std::vector<double>> aux;
    Mlp eff;
    for (int epoch = 0; epoch < cfg.epochs; ++epoch) {
        apply_lora_delta(base, lora, eff);
        Grads grads = zero_grads(eff);
        for (const auto & s : data) {
            forward_cache(eff, s.x, cache);
            const auto & logits = cache.act[L - 1];
            const int K = static_cast<int>(logits.size());
            auto p = softmax(logits);
            std::vector<double> dlog(K);
            for (int k = 0; k < K; ++k)
                dlog[k] = (p[k] - (k == s.label ? 1.0 : 0.0)) * invN;
            backward_impl(eff, s.x, cache, dlog, aux, grads, scratch);
        }
        // Convert dW_eff into dA,dB; update with Adam.
        const double b1t = 1.0 - std::pow(cfg.beta1, static_cast<double>(epoch + 1));
        const double b2t = 1.0 - std::pow(cfg.beta2, static_cast<double>(epoch + 1));
        for (int l = 0; l < L; ++l) {
            const LoraLayer & ll = lora.layers[l];
            const int in = ll.in, outd = ll.out, r = ll.rank;
            const auto & dW = grads.layers[l].W; // out x in
            std::vector<double> gA(static_cast<std::size_t>(r) * in, 0.0);
            std::vector<double> gB(static_cast<std::size_t>(outd) * r, 0.0);
            for (int o = 0; o < outd; ++o) {
                for (int k = 0; k < r; ++k) {
                    const double bo = ll.B[static_cast<std::size_t>(o) * r + k];
                    double acc = 0.0;
                    for (int j = 0; j < in; ++j) {
                        const double dw = dW[static_cast<std::size_t>(o) * in + j];
                        acc += dw * ll.A[static_cast<std::size_t>(k) * in + j];
                        gA[static_cast<std::size_t>(k) * in + j] += dw * bo;
                    }
                    gB[static_cast<std::size_t>(o) * r + k] = acc;
                }
            }
            for (std::size_t i = 0; i < ll.A.size(); ++i) {
                mA[l][i] = cfg.beta1 * mA[l][i] + (1.0 - cfg.beta1) * gA[i];
                vA[l][i] = cfg.beta2 * vA[l][i] + (1.0 - cfg.beta2) * gA[i] * gA[i];
                lora.layers[l].A[i] -= cfg.lr * (mA[l][i] / b1t) / (std::sqrt(vA[l][i] / b2t) + cfg.eps);
            }
            for (std::size_t i = 0; i < ll.B.size(); ++i) {
                mB[l][i] = cfg.beta1 * mB[l][i] + (1.0 - cfg.beta1) * gB[i];
                vB[l][i] = cfg.beta2 * vB[l][i] + (1.0 - cfg.beta2) * gB[i] * gB[i];
                lora.layers[l].B[i] -= cfg.lr * (mB[l][i] / b1t) / (std::sqrt(vB[l][i] / b2t) + cfg.eps);
            }
        }
    }
    // stats on effective training accuracy
    apply_lora_delta(base, lora, eff);
    double loss = 0.0;
    int correct = 0, total = 0;
    for (const auto & s : data) {
        const auto logits = forward_logits(eff, s.x);
        loss += cross_entropy_from_logits(logits, s.label);
        if (argmax(logits) == s.label) ++correct;
        ++total;
    }
    stats.epochs = cfg.epochs;
    stats.final_loss = total > 0 ? loss / total : 0.0;
    stats.final_accuracy = total > 0 ? static_cast<double>(correct) / total : 0.0;
    return stats;
}

// ---------------------------------------------------------------------------
// Weight arithmetic / merging
// ---------------------------------------------------------------------------
std::vector<double> task_vector(const Mlp & target, const Mlp & base) {
    auto t = flatten(target);
    auto b = flatten(base);
    if (t.size() != b.size()) throw std::invalid_argument("task_vector shape");
    for (std::size_t i = 0; i < t.size(); ++i) t[i] -= b[i];
    return t;
}

std::vector<double> task_arithmetic(const Mlp & base,
                                    const std::vector<std::vector<double>> & deltas,
                                    const std::vector<double> & weights) {
    auto b = flatten(base);
    if (!weights.empty() && weights.size() != deltas.size())
        throw std::invalid_argument("task_arithmetic weights");
    for (std::size_t k = 0; k < deltas.size(); ++k) {
        if (deltas[k].size() != b.size()) throw std::invalid_argument("task_arithmetic shape");
        const double w = weights.empty() ? 1.0 : weights[k];
        for (std::size_t i = 0; i < b.size(); ++i) b[i] += w * deltas[k][i];
    }
    return b;
}

std::vector<double> weighted_model_average(const std::vector<Mlp> & models,
                                           const std::vector<double> & weights) {
    if (models.empty()) throw std::invalid_argument("weighted_model_average empty");
    auto out = flatten(models[0]);
    if (!weights.empty() && weights.size() != models.size())
        throw std::invalid_argument("weighted_model_average weights");
    double wsum = 0.0;
    for (std::size_t k = 0; k < models.size(); ++k) wsum += weights.empty() ? 1.0 : weights[k];
    if (wsum == 0.0) throw std::invalid_argument("weighted_model_average zero weights");
    std::fill(out.begin(), out.end(), 0.0);
    for (std::size_t k = 0; k < models.size(); ++k) {
        auto p = flatten(models[k]);
        if (p.size() != out.size()) throw std::invalid_argument("weighted_model_average shape");
        const double w = (weights.empty() ? 1.0 : weights[k]) / wsum;
        for (std::size_t i = 0; i < out.size(); ++i) out[i] += w * p[i];
    }
    return out;
}

std::vector<double> ties_merge(const Mlp & base,
                               const std::vector<std::vector<double>> & deltas,
                               double trim_fraction, double scale) {
    auto out = flatten(base);
    if (deltas.empty()) return out;
    for (const auto & d : deltas)
        if (d.size() != out.size()) throw std::invalid_argument("ties_merge shape");
    const int n = static_cast<int>(deltas.size());
    if (trim_fraction < 0.0) trim_fraction = 0.0;
    if (trim_fraction > 0.9) trim_fraction = 0.9;
    int keep = static_cast<int>(std::ceil((1.0 - trim_fraction) * n));
    keep = std::max(1, std::min(n, keep));
    std::vector<std::pair<double, int>> vals;
    vals.reserve(n);
    for (std::size_t i = 0; i < out.size(); ++i) {
        vals.clear();
        for (int k = 0; k < n; ++k) vals.emplace_back(std::abs(deltas[k][i]), k);
        std::partial_sort(vals.begin(), vals.begin() + keep, vals.end(),
                          [](const auto & a, const auto & b) {
                              if (a.first != b.first) return a.first > b.first;
                              return a.second < b.second;
                          });
        double sum = 0.0;
        for (int t = 0; t < keep; ++t) sum += deltas[vals[t].second][i];
        const double elected = sum > 0.0 ? 1.0 : (sum < 0.0 ? -1.0 : 0.0);
        if (elected == 0.0) continue;
        double acc = 0.0;
        int cnt = 0;
        for (int t = 0; t < keep; ++t) {
            const double v = deltas[vals[t].second][i];
            if (v * elected > 0.0) {
                acc += v;
                ++cnt;
            }
        }
        if (cnt > 0) out[i] += scale * (acc / cnt);
    }
    return out;
}

std::vector<double> dare_merge(const Mlp & base,
                               const std::vector<std::vector<double>> & deltas,
                               double density, double rescale, std::uint64_t seed) {
    auto out = flatten(base);
    if (density <= 0.0 || density > 1.0) throw std::invalid_argument("dare density");
    const bool all_keep = density >= 1.0;
    const double thresh_d = density * 18446744073709551616.0;
    const std::uint64_t threshold = static_cast<std::uint64_t>(std::min(thresh_d, 18446744073709551615.0));
    for (std::size_t k = 0; k < deltas.size(); ++k) {
        if (deltas[k].size() != out.size()) throw std::invalid_argument("dare shape");
        for (std::size_t i = 0; i < out.size(); ++i) {
            const std::uint64_t h = hash64(seed ^ (static_cast<std::uint64_t>(k + 1) * 0x9E3779B97F4A7C15ULL) ^
                                           static_cast<std::uint64_t>(i));
            if (all_keep || h <= threshold) out[i] += rescale * deltas[k][i];
        }
    }
    return out;
}

std::vector<double> slerp(const Mlp & a, const Mlp & b, double t) {
    auto pa = flatten(a);
    auto pb = flatten(b);
    if (pa.size() != pb.size()) throw std::invalid_argument("slerp shape");
    double na = 0.0, nb = 0.0, dot = 0.0;
    for (std::size_t i = 0; i < pa.size(); ++i) {
        na += pa[i] * pa[i];
        nb += pb[i] * pb[i];
        dot += pa[i] * pb[i];
    }
    na = std::sqrt(na);
    nb = std::sqrt(nb);
    if (na < 1e-15 || nb < 1e-15) {
        for (std::size_t i = 0; i < pa.size(); ++i) pa[i] = (1.0 - t) * pa[i] + t * pb[i];
        return pa;
    }
    double cos = dot / (na * nb);
    cos = std::max(-1.0, std::min(1.0, cos));
    if (cos > 0.9995) {
        for (std::size_t i = 0; i < pa.size(); ++i) pa[i] = (1.0 - t) * pa[i] + t * pb[i];
        return pa;
    }
    const double theta = std::acos(cos);
    const double sin_t = std::sin(theta);
    const double wa = std::sin((1.0 - t) * theta) / sin_t;
    const double wb = std::sin(t * theta) / sin_t;
    for (std::size_t i = 0; i < pa.size(); ++i) pa[i] = wa * pa[i] + wb * pb[i];
    return pa;
}

std::vector<double> coordinate_shuffle(const std::vector<double> & params,
                                       std::uint64_t seed) {
    std::vector<int> idx(params.size());
    std::iota(idx.begin(), idx.end(), 0);
    Rng rng(seed);
    for (std::size_t i = idx.size(); i > 1; --i) {
        const std::size_t j = static_cast<std::size_t>(rng.next() % i);
        std::swap(idx[i - 1], idx[j]);
    }
    std::vector<double> out(params.size());
    for (std::size_t i = 0; i < params.size(); ++i) out[i] = params[idx[i]];
    return out;
}

// ---------------------------------------------------------------------------
// Hungarian / permutation alignment
// ---------------------------------------------------------------------------
std::vector<int> hungarian_max(const std::vector<std::vector<double>> & score) {
    const int n = static_cast<int>(score.size());
    if (n == 0) return {};
    // cp-algorithms min-cost assignment on cost = -score.
    const double INF = 1e300;
    std::vector<double> u(n + 1, 0.0), v(n + 1, 0.0);
    std::vector<int> p(n + 1, 0), way(n + 1, 0);
    for (int i = 1; i <= n; ++i) {
        p[0] = i;
        int j0 = 0;
        std::vector<double> minv(n + 1, INF);
        std::vector<char> used(n + 1, false);
        do {
            used[j0] = true;
            const int i0 = p[j0];
            double delta = INF;
            int j1 = 0;
            for (int j = 1; j <= n; ++j) {
                if (used[j]) continue;
                const double cur = -score[i0 - 1][j - 1] - u[i0] - v[j];
                if (cur < minv[j]) {
                    minv[j] = cur;
                    way[j] = j0;
                }
                if (minv[j] < delta) {
                    delta = minv[j];
                    j1 = j;
                }
            }
            for (int j = 0; j <= n; ++j) {
                if (used[j]) {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
        } while (p[j0] != 0);
        do {
            const int j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
        } while (j0 != 0);
    }
    // p[j] = row assigned to column j; convert row -> col.
    std::vector<int> row_to_col(n, -1);
    for (int j = 1; j <= n; ++j) row_to_col[p[j] - 1] = j - 1;
    return row_to_col;
}

std::vector<std::vector<double>> activation_correlation(
    const std::vector<std::vector<double>> & ref_act,
    const std::vector<std::vector<double>> & tgt_act) {
    if (ref_act.empty() || tgt_act.empty()) return {};
    const int n = static_cast<int>(ref_act.size());
    const int hr = static_cast<int>(ref_act[0].size());
    const int ht = static_cast<int>(tgt_act[0].size());
    std::vector<std::vector<double>> score(hr, std::vector<double>(ht, 0.0));
    std::vector<double> mr(hr, 0.0), mt(ht, 0.0);
    for (int s = 0; s < n; ++s) {
        for (int i = 0; i < hr; ++i) mr[i] += ref_act[s][i];
        for (int j = 0; j < ht; ++j) mt[j] += tgt_act[s][j];
    }
    for (int i = 0; i < hr; ++i) mr[i] /= n;
    for (int j = 0; j < ht; ++j) mt[j] /= n;
    std::vector<double> vr(hr, 0.0), vt(ht, 0.0);
    for (int i = 0; i < hr; ++i)
        for (int s = 0; s < n; ++s) {
            const double d = ref_act[s][i] - mr[i];
            vr[i] += d * d;
        }
    for (int j = 0; j < ht; ++j)
        for (int s = 0; s < n; ++s) {
            const double d = tgt_act[s][j] - mt[j];
            vt[j] += d * d;
        }
    for (int i = 0; i < hr; ++i) {
        for (int j = 0; j < ht; ++j) {
            double cov = 0.0;
            for (int s = 0; s < n; ++s)
                cov += (ref_act[s][i] - mr[i]) * (tgt_act[s][j] - mt[j]);
            const double den = std::sqrt(vr[i] * vt[j]);
            score[i][j] = den > 1e-15 ? cov / den : 0.0;
        }
    }
    return score;
}

void apply_hidden_permutation(Mlp & model,
                              const std::vector<std::vector<int>> & perm) {
    const int L = static_cast<int>(model.layers.size());
    if (static_cast<int>(perm.size()) != L - 1)
        throw std::invalid_argument("apply_hidden_permutation layers");
    for (int h = 0; h < L - 1; ++h) {
        const int H = model.layers[h].out;
        if (static_cast<int>(perm[h].size()) != H)
            throw std::invalid_argument("apply_hidden_permutation width");
        // New unit i = old unit j where perm[j] = i.
        std::vector<int> old_for_new(H, -1);
        for (int j = 0; j < H; ++j) {
            const int i = perm[h][j];
            if (i < 0 || i >= H || old_for_new[i] != -1)
                throw std::invalid_argument("apply_hidden_permutation invalid perm");
            old_for_new[i] = j;
        }
        Layer & layer = model.layers[h];
        Layer new_l = layer;
        for (int i = 0; i < H; ++i) {
            const int j = old_for_new[i];
            for (int c = 0; c < layer.in; ++c)
                new_l.W[static_cast<std::size_t>(i) * layer.in + c] =
                    layer.W[static_cast<std::size_t>(j) * layer.in + c];
            new_l.b[i] = layer.b[j];
        }
        layer = std::move(new_l);
        // Next layer columns: new col i = old col j.
        if (h + 1 < L) {
            Layer & next = model.layers[h + 1];
            Layer new_n = next;
            for (int o = 0; o < next.out; ++o) {
                for (int i = 0; i < H; ++i) {
                    const int j = old_for_new[i];
                    new_n.W[static_cast<std::size_t>(o) * next.in + i] =
                        next.W[static_cast<std::size_t>(o) * next.in + j];
                }
            }
            next = std::move(new_n);
        }
    }
}

std::vector<std::vector<int>> align_permutation(
    Mlp & target, const Mlp & reference,
    const std::vector<std::vector<double>> & probes,
    bool random_control, std::uint64_t rand_seed) {
    const int L = static_cast<int>(reference.layers.size());
    if (target.layers.size() != reference.layers.size())
        throw std::invalid_argument("align_permutation layer count");
    for (int l = 0; l < L; ++l)
        if (target.layers[l].in != reference.layers[l].in ||
            target.layers[l].out != reference.layers[l].out)
            throw std::invalid_argument("align_permutation shapes");
    std::vector<std::vector<int>> perms;
    Rng rng(rand_seed);
    for (int h = 0; h < L - 1; ++h) {
        const int H = reference.layers[h].out;
        if (random_control) {
            std::vector<int> perm(H);
            std::iota(perm.begin(), perm.end(), 0);
            for (int i = H; i > 1; --i) {
                const int j = static_cast<int>(rng.next() % static_cast<std::uint64_t>(i));
                std::swap(perm[i - 1], perm[j]);
            }
            apply_hidden_permutation(target, [&]() {
                // Apply layer h only by padding permutations for later layers as identity.
                std::vector<std::vector<int>> all(L - 1);
                for (int x = 0; x < L - 1; ++x) {
                    all[x].resize(reference.layers[x].out);
                    std::iota(all[x].begin(), all[x].end(), 0);
                }
                all[h] = perm;
                return all;
            }());
            perms.push_back(perm);
        } else {
            // Collect activations at hidden layer h for reference and target.
            std::vector<std::vector<double>> ref_act(probes.size());
            std::vector<std::vector<double>> tgt_act(probes.size());
            for (std::size_t s = 0; s < probes.size(); ++s) {
                auto hr = hidden_activations(reference, probes[s]);
                auto ht = hidden_activations(target, probes[s]);
                ref_act[s] = hr[h];
                tgt_act[s] = ht[h];
            }
            auto score = activation_correlation(ref_act, tgt_act);
            auto r2c = hungarian_max(score); // row ref -> col tgt
            // perm[j] = i where j=tgt unit, i=ref unit matched to j.
            std::vector<int> perm(H, -1);
            for (int i = 0; i < H; ++i) perm[r2c[i]] = i;
            std::vector<std::vector<int>> all(L - 1);
            for (int x = 0; x < L - 1; ++x) {
                all[x].resize(reference.layers[x].out);
                std::iota(all[x].begin(), all[x].end(), 0);
            }
            all[h] = perm;
            apply_hidden_permutation(target, all);
            perms.push_back(perm);
        }
    }
    return perms;
}

// ---------------------------------------------------------------------------
// Ridge / Procrustes
// ---------------------------------------------------------------------------
static std::vector<double> solve_linear_system(std::vector<double> A,
                                               std::vector<double> b, int n) {
    // Gaussian elimination with partial pivoting; A row-major n x n.
    for (int col = 0; col < n; ++col) {
        int piv = col;
        double best = std::abs(A[static_cast<std::size_t>(col) * n + col]);
        for (int r = col + 1; r < n; ++r) {
            const double v = std::abs(A[static_cast<std::size_t>(r) * n + col]);
            if (v > best) {
                best = v;
                piv = r;
            }
        }
        if (best < 1e-15) continue;
        if (piv != col) {
            for (int c = 0; c < n; ++c)
                std::swap(A[static_cast<std::size_t>(col) * n + c],
                          A[static_cast<std::size_t>(piv) * n + c]);
            std::swap(b[col], b[piv]);
        }
        const double diag = A[static_cast<std::size_t>(col) * n + col];
        for (int r = col + 1; r < n; ++r) {
            const double f = A[static_cast<std::size_t>(r) * n + col] / diag;
            if (f == 0.0) continue;
            for (int c = col; c < n; ++c)
                A[static_cast<std::size_t>(r) * n + c] -=
                    f * A[static_cast<std::size_t>(col) * n + c];
            b[r] -= f * b[col];
        }
    }
    std::vector<double> x(n, 0.0);
    for (int r = n - 1; r >= 0; --r) {
        double acc = b[r];
        for (int c = r + 1; c < n; ++c)
            acc -= A[static_cast<std::size_t>(r) * n + c] * x[c];
        const double diag = A[static_cast<std::size_t>(r) * n + r];
        x[r] = std::abs(diag) > 1e-15 ? acc / diag : 0.0;
    }
    return x;
}

std::vector<double> fit_ridge(const std::vector<std::vector<double>> & X,
                              const std::vector<std::vector<double>> & Y,
                              double ridge, bool fit_intercept,
                              std::vector<double> * bias_out) {
    if (X.empty() || X.size() != Y.size()) throw std::invalid_argument("fit_ridge samples");
    const int n = static_cast<int>(X.size());
    const int in = static_cast<int>(X[0].size());
    const int outd = static_cast<int>(Y[0].size());
    std::vector<double> mx(in, 0.0), my(outd, 0.0);
    if (fit_intercept) {
        for (int s = 0; s < n; ++s) {
            for (int j = 0; j < in; ++j) mx[j] += X[s][j];
            for (int k = 0; k < outd; ++k) my[k] += Y[s][k];
        }
        for (double & v : mx) v /= n;
        for (double & v : my) v /= n;
    }
    // Gram matrix in x in
    std::vector<double> G(static_cast<std::size_t>(in) * in, 0.0);
    std::vector<double> R(static_cast<std::size_t>(in) * outd, 0.0);
    std::vector<double> xc(in);
    for (int s = 0; s < n; ++s) {
        for (int j = 0; j < in; ++j) xc[j] = X[s][j] - mx[j];
        for (int a = 0; a < in; ++a) {
            for (int b = 0; b < in; ++b)
                G[static_cast<std::size_t>(a) * in + b] += xc[a] * xc[b];
            for (int k = 0; k < outd; ++k)
                R[static_cast<std::size_t>(a) * outd + k] += xc[a] * (Y[s][k] - my[k]);
        }
    }
    for (int a = 0; a < in; ++a) G[static_cast<std::size_t>(a) * in + a] += ridge;
    std::vector<double> bias(outd, 0.0);
    if (fit_intercept) bias = my;
    // Solve for each output column; transpose into W (outd x in).
    std::vector<double> W(static_cast<std::size_t>(outd) * in, 0.0);
    for (int k = 0; k < outd; ++k) {
        std::vector<double> b(in);
        for (int a = 0; a < in; ++a) b[a] = R[static_cast<std::size_t>(a) * outd + k];
        auto sol = solve_linear_system(G, b, in);
        for (int a = 0; a < in; ++a) {
            W[static_cast<std::size_t>(k) * in + a] = sol[a];
            if (fit_intercept) bias[k] -= sol[a] * mx[a];
        }
    }
    if (bias_out) *bias_out = bias;
    return W;
}

double ridge_r2(const std::vector<std::vector<double>> & X,
                const std::vector<std::vector<double>> & Y,
                const std::vector<double> & W, const std::vector<double> & b) {
    if (X.empty() || X.size() != Y.size()) return 0.0;
    const int n = static_cast<int>(X.size());
    const int in = static_cast<int>(X[0].size());
    const int outd = static_cast<int>(Y[0].size());
    std::vector<double> mean(outd, 0.0);
    for (int s = 0; s < n; ++s)
        for (int k = 0; k < outd; ++k) mean[k] += Y[s][k];
    for (double & v : mean) v /= n;
    double sse = 0.0, sst = 0.0;
    for (int s = 0; s < n; ++s) {
        for (int k = 0; k < outd; ++k) {
            double pred = (b.size() == static_cast<std::size_t>(outd)) ? b[k] : 0.0;
            for (int j = 0; j < in; ++j)
                pred += W[static_cast<std::size_t>(k) * in + j] * X[s][j];
            const double e = pred - Y[s][k];
            const double d = Y[s][k] - mean[k];
            sse += e * e;
            sst += d * d;
        }
    }
    if (sst < 1e-15) return sse < 1e-15 ? 1.0 : 0.0;
    return 1.0 - sse / sst;
}

// Symmetric Jacobi eigensolver: returns eigenvectors as columns in V.
static void jacobi_eigen(std::vector<std::vector<double>> A,
                         std::vector<double> & eigvals,
                         std::vector<std::vector<double>> & V) {
    const int n = static_cast<int>(A.size());
    V.assign(n, std::vector<double>(n, 0.0));
    for (int i = 0; i < n; ++i) V[i][i] = 1.0;
    for (int sweep = 0; sweep < 60; ++sweep) {
        double off = 0.0;
        for (int p = 0; p < n; ++p)
            for (int q = p + 1; q < n; ++q) off += A[p][q] * A[p][q];
        if (off < 1e-26) break;
        for (int p = 0; p < n; ++p) {
            for (int q = p + 1; q < n; ++q) {
                const double apq = A[p][q];
                if (std::abs(apq) < 1e-18) continue;
                const double app = A[p][p], aqq = A[q][q];
                const double phi = 0.5 * std::atan2(2.0 * apq, aqq - app);
                const double c = std::cos(phi), s = std::sin(phi);
                for (int k = 0; k < n; ++k) {
                    const double akp = A[k][p], akq = A[k][q];
                    A[k][p] = c * akp - s * akq;
                    A[k][q] = s * akp + c * akq;
                }
                for (int k = 0; k < n; ++k) {
                    const double apk = A[p][k], aqk = A[q][k];
                    A[p][k] = c * apk - s * aqk;
                    A[q][k] = s * apk + c * aqk;
                }
                for (int k = 0; k < n; ++k) {
                    const double vkp = V[k][p], vkq = V[k][q];
                    V[k][p] = c * vkp - s * vkq;
                    V[k][q] = s * vkp + c * vkq;
                }
            }
        }
    }
    eigvals.resize(n);
    for (int i = 0; i < n; ++i) eigvals[i] = A[i][i];
}

std::vector<double> fit_procrustes(const std::vector<std::vector<double>> & X,
                                   const std::vector<std::vector<double>> & Y) {
    if (X.empty() || X.size() != Y.size()) throw std::invalid_argument("fit_procrustes");
    const int n = static_cast<int>(X.size());
    const int d = static_cast<int>(X[0].size());
    if (static_cast<int>(Y[0].size()) != d) throw std::invalid_argument("fit_procrustes dims");
    std::vector<double> mx(d, 0.0), my(d, 0.0);
    for (int s = 0; s < n; ++s)
        for (int i = 0; i < d; ++i) {
            mx[i] += X[s][i];
            my[i] += Y[s][i];
        }
    for (int i = 0; i < d; ++i) {
        mx[i] /= n;
        my[i] /= n;
    }
    // M = Xc^T Yc
    std::vector<std::vector<double>> M(d, std::vector<double>(d, 0.0));
    for (int s = 0; s < n; ++s)
        for (int i = 0; i < d; ++i) {
            const double xv = X[s][i] - mx[i];
            for (int j = 0; j < d; ++j) M[i][j] += xv * (Y[s][j] - my[j]);
        }
    // SVD of M via eigen of M^T M
    std::vector<std::vector<double>> MtM(d, std::vector<double>(d, 0.0));
    for (int i = 0; i < d; ++i)
        for (int j = 0; j < d; ++j) {
            double acc = 0.0;
            for (int k = 0; k < d; ++k) acc += M[k][i] * M[k][j];
            MtM[i][j] = acc;
        }
    std::vector<double> ev;
    std::vector<std::vector<double>> V;
    jacobi_eigen(MtM, ev, V);
    // U[:,i] = M V[:,i] / s_i; fill missing with V columns orthogonalized approximately.
    std::vector<std::vector<double>> U(d, std::vector<double>(d, 0.0));
    for (int i = 0; i < d; ++i) {
        const double s = std::sqrt(std::max(0.0, ev[i]));
        if (s > 1e-12) {
            for (int r = 0; r < d; ++r) {
                double acc = 0.0;
                for (int j = 0; j < d; ++j) acc += M[r][j] * V[j][i];
                U[r][i] = acc / s;
            }
        } else {
            for (int r = 0; r < d; ++r) U[r][i] = V[r][i];
        }
    }
    // R = U V^T
    std::vector<double> R(static_cast<std::size_t>(d) * d, 0.0);
    for (int r = 0; r < d; ++r)
        for (int c = 0; c < d; ++c) {
            double acc = 0.0;
            for (int i = 0; i < d; ++i) acc += U[r][i] * V[c][i];
            R[static_cast<std::size_t>(r) * d + c] = acc;
        }
    return R;
}

} // namespace p2w1
} // namespace frontier
} // namespace cyber
