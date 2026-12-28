#include "cyber/frontier_p2_conditional_experts.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <numeric>
#include <stdexcept>

namespace cyber {
namespace frontier {
namespace p2w2 {

// ---------------------------------------------------------------------------
// Local fast backward mirroring P2-W1 semantics (public header lacks scratch).
// ---------------------------------------------------------------------------
namespace {

double act_deriv(double z, p2w1::Act act) {
    if (act == p2w1::Act::Tanh) {
        const double t = std::tanh(z);
        return 1.0 - t * t;
    }
    return z > 0.0 ? 1.0 : 0.0;
}

struct BwdScratch {
    std::vector<double> dz;
    std::vector<double> dact;
};

void backward_fast(const p2w1::Mlp & model, const std::vector<double> & x,
                   const p2w1::FwdCache & cache,
                   const std::vector<double> & dlogits,
                   const std::vector<std::vector<double>> & aux_grad_act,
                   p2w1::Grads & grads, BwdScratch & scratch) {
    const int L = static_cast<int>(model.layers.size());
    scratch.dz = dlogits;
    for (int l = L - 1; l >= 0; --l) {
        const p2w1::Layer & layer = model.layers[l];
        p2w1::Layer & gl = grads.layers[l];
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
                scratch.dz[j] = scratch.dact[j] * act_deriv(pre[j], model.act);
        }
    }
}

void apply_lora_delta_local(const p2w1::Mlp & base, const p2w1::Lora & lora,
                            p2w1::Mlp & out) {
    out = base;
    for (std::size_t l = 0; l < base.layers.size(); ++l) {
        const p2w1::LoraLayer & ll = lora.layers[l];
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

std::vector<std::vector<double>> zero_like(const p2w1::Mlp & m, bool weights) {
    std::vector<std::vector<double>> out(m.layers.size());
    for (std::size_t l = 0; l < m.layers.size(); ++l)
        out[l].assign(weights ? m.layers[l].W.size() : m.layers[l].b.size(), 0.0);
    return out;
}

} // namespace

// ---------------------------------------------------------------------------
// Gaussian-prototype router
// ---------------------------------------------------------------------------
GaussianRouter fit_gaussian_router(const std::vector<std::vector<double>> & X,
                                   const std::vector<int> & y, int classes) {
    if (X.empty() || X.size() != y.size() || classes <= 0)
        throw std::invalid_argument("fit_gaussian_router input");
    GaussianRouter r;
    r.classes = classes;
    r.dim = static_cast<int>(X[0].size());
    r.mean.assign(static_cast<std::size_t>(classes),
                  std::vector<double>(static_cast<std::size_t>(r.dim), 0.0));
    std::vector<int> counts(static_cast<std::size_t>(classes), 0);
    for (std::size_t i = 0; i < X.size(); ++i) {
        const int c = y[i];
        if (c < 0 || c >= classes) throw std::out_of_range("fit_gaussian label");
        counts[static_cast<std::size_t>(c)]++;
        for (int d = 0; d < r.dim; ++d)
            r.mean[static_cast<std::size_t>(c)][static_cast<std::size_t>(d)] +=
                X[i][static_cast<std::size_t>(d)];
    }
    for (int c = 0; c < classes; ++c)
        if (counts[static_cast<std::size_t>(c)] > 0)
            for (int d = 0; d < r.dim; ++d)
                r.mean[static_cast<std::size_t>(c)][static_cast<std::size_t>(d)] /=
                    static_cast<double>(counts[static_cast<std::size_t>(c)]);
    r.var.assign(static_cast<std::size_t>(r.dim), 0.0);
    for (std::size_t i = 0; i < X.size(); ++i) {
        const int c = y[i];
        for (int d = 0; d < r.dim; ++d) {
            const double e = X[i][static_cast<std::size_t>(d)] -
                             r.mean[static_cast<std::size_t>(c)]
                                   [static_cast<std::size_t>(d)];
            r.var[static_cast<std::size_t>(d)] += e * e;
        }
    }
    const double denom = static_cast<double>(std::max<std::size_t>(1, X.size()));
    for (double & v : r.var) {
        v /= denom;
        if (v < r.var_floor) v = r.var_floor;
    }
    return r;
}

std::vector<double> gaussian_scores(const GaussianRouter & r,
                                    const std::vector<double> & x) {
    std::vector<double> s(static_cast<std::size_t>(r.classes), 0.0);
    for (int c = 0; c < r.classes; ++c) {
        double q = 0.0;
        for (int d = 0; d < r.dim; ++d) {
            const double e = x[static_cast<std::size_t>(d)] -
                             r.mean[static_cast<std::size_t>(c)]
                                   [static_cast<std::size_t>(d)];
            q += e * e / r.var[static_cast<std::size_t>(d)];
        }
        s[static_cast<std::size_t>(c)] = -0.5 * q;
    }
    return s;
}

double min_gaussian_distance(const GaussianRouter & r,
                             const std::vector<double> & x, int * route_out) {
    double best = std::numeric_limits<double>::infinity();
    int best_c = 0;
    for (int c = 0; c < r.classes; ++c) {
        double q = 0.0;
        for (int d = 0; d < r.dim; ++d) {
            const double e = x[static_cast<std::size_t>(d)] -
                             r.mean[static_cast<std::size_t>(c)]
                                   [static_cast<std::size_t>(d)];
            q += e * e / r.var[static_cast<std::size_t>(d)];
        }
        if (q < best) {
            best = q;
            best_c = c;
        }
    }
    if (route_out) *route_out = best_c;
    return std::sqrt(std::max(0.0, best));
}

std::vector<double> gaussian_probs(const GaussianRouter & r,
                                   const std::vector<double> & x) {
    return p2w1::softmax(gaussian_scores(r, x));
}

std::vector<double> centroid_euclid_scores(const GaussianRouter & r,
                                           const std::vector<double> & x) {
    std::vector<double> s(static_cast<std::size_t>(r.classes), 0.0);
    for (int c = 0; c < r.classes; ++c) {
        double q = 0.0;
        for (int d = 0; d < r.dim; ++d) {
            const double e = x[static_cast<std::size_t>(d)] -
                             r.mean[static_cast<std::size_t>(c)]
                                   [static_cast<std::size_t>(d)];
            q += e * e;
        }
        s[static_cast<std::size_t>(c)] = -0.5 * q;
    }
    return s;
}

// ---------------------------------------------------------------------------
// Linear gate
// ---------------------------------------------------------------------------
LinearGate make_linear_gate(int in, int classes, std::uint64_t seed) {
    if (in <= 0 || classes <= 0) throw std::invalid_argument("linear gate shape");
    LinearGate g;
    g.in = in;
    g.classes = classes;
    g.W.resize(static_cast<std::size_t>(in) * classes);
    g.b.assign(static_cast<std::size_t>(classes), 0.0);
    p2w1::Rng rng(seed);
    const double sc = 1.0 / std::sqrt(static_cast<double>(in));
    for (double & v : g.W) v = rng.normal() * sc;
    return g;
}

std::vector<double> linear_gate_logits(const LinearGate & g,
                                       const std::vector<double> & x) {
    std::vector<double> z(static_cast<std::size_t>(g.classes), 0.0);
    for (int o = 0; o < g.classes; ++o) {
        double acc = g.b[static_cast<std::size_t>(o)];
        for (int j = 0; j < g.in; ++j)
            acc += g.W[static_cast<std::size_t>(o) * g.in + j] *
                   x[static_cast<std::size_t>(j)];
        z[static_cast<std::size_t>(o)] = acc;
    }
    return z;
}

LinearGate train_linear_gate(LinearGate gate,
                             const std::vector<p2w1::Sample> & data,
                             const p2w1::TrainConfig & cfg) {
    if (data.empty()) return gate;
    const std::size_t N = data.size();
    const int K = gate.classes;
    const int D = gate.in;
    std::vector<double> mW(gate.W.size(), 0.0), vW(gate.W.size(), 0.0);
    std::vector<double> mb(gate.b.size(), 0.0), vb(gate.b.size(), 0.0);
    std::vector<double> gW(gate.W.size()), gb(gate.b.size());
    const double invN = 1.0 / static_cast<double>(N);
    for (int epoch = 0; epoch < cfg.epochs; ++epoch) {
        std::fill(gW.begin(), gW.end(), 0.0);
        std::fill(gb.begin(), gb.end(), 0.0);
        for (const auto & s : data) {
            auto z = linear_gate_logits(gate, s.x);
            auto p = p2w1::softmax(z);
            for (int o = 0; o < K; ++o) {
                const double d = (p[static_cast<std::size_t>(o)] -
                                  (o == s.label ? 1.0 : 0.0)) *
                                 invN;
                gb[static_cast<std::size_t>(o)] += d;
                for (int j = 0; j < D; ++j)
                    gW[static_cast<std::size_t>(o) * D + j] +=
                        d * s.x[static_cast<std::size_t>(j)];
            }
        }
        const long long step = epoch + 1;
        const double b1t = 1.0 - std::pow(cfg.beta1, static_cast<double>(step));
        const double b2t = 1.0 - std::pow(cfg.beta2, static_cast<double>(step));
        for (std::size_t i = 0; i < gate.W.size(); ++i) {
            mW[i] = cfg.beta1 * mW[i] + (1.0 - cfg.beta1) * gW[i];
            vW[i] = cfg.beta2 * vW[i] + (1.0 - cfg.beta2) * gW[i] * gW[i];
            double upd = (mW[i] / b1t) / (std::sqrt(vW[i] / b2t) + cfg.eps);
            if (cfg.weight_decay > 0.0) upd += cfg.weight_decay * gate.W[i];
            gate.W[i] -= cfg.lr * upd;
        }
        for (std::size_t i = 0; i < gate.b.size(); ++i) {
            mb[i] = cfg.beta1 * mb[i] + (1.0 - cfg.beta1) * gb[i];
            vb[i] = cfg.beta2 * vb[i] + (1.0 - cfg.beta2) * gb[i] * gb[i];
            const double upd = (mb[i] / b1t) / (std::sqrt(vb[i] / b2t) + cfg.eps);
            gate.b[i] -= cfg.lr * upd;
        }
    }
    return gate;
}

// ---------------------------------------------------------------------------
// Augmentation / calibration / scores
// ---------------------------------------------------------------------------
std::vector<p2w1::Sample> augment_gate_data(
    const std::vector<p2w1::Sample> & base, const AugConfig & cfg) {
    std::vector<p2w1::Sample> out = base;
    if (base.empty() || cfg.copies <= 0) return out;
    out.reserve(base.size() * static_cast<std::size_t>(1 + cfg.copies));
    p2w1::Rng rng(cfg.seed ? cfg.seed : 0xA06DA7AULL);
    for (int c = 0; c < cfg.copies; ++c) {
        for (const auto & s : base) {
            p2w1::Sample a = s;
            const double scale =
                cfg.scale_lo + (cfg.scale_hi - cfg.scale_lo) * rng.unit();
            const double sigma =
                cfg.noise_lo + (cfg.noise_hi - cfg.noise_lo) * rng.unit();
            for (double & v : a.x) v = scale * v + rng.normal() * sigma;
            out.push_back(std::move(a));
        }
    }
    return out;
}

double fit_temperature(const std::vector<std::vector<double>> & logits,
                       const std::vector<int> & labels,
                       double label_smoothing) {
    if (logits.empty() || logits.size() != labels.size()) return 1.0;
    const double eps = std::min(0.5, std::max(0.0, label_smoothing));
    double best_T = 1.0;
    double best_nll = std::numeric_limits<double>::infinity();
    for (int step = 5; step <= 100; ++step) { // T = 0.25 .. 5.00 step 0.05
        const double T = 0.05 * static_cast<double>(step);
        double nll = 0.0;
        for (std::size_t i = 0; i < logits.size(); ++i) {
            std::vector<double> z = logits[i];
            for (double & v : z) v /= T;
            auto p = p2w1::softmax(z);
            const std::size_t K = p.size();
            const double q_y = 1.0 - eps + eps / static_cast<double>(K);
            const double q_other = eps / static_cast<double>(K);
            for (std::size_t k = 0; k < K; ++k) {
                const double q = (static_cast<int>(k) == labels[i]) ? q_y : q_other;
                nll -= q * std::log(std::max(p[k], 1e-300));
            }
        }
        nll /= static_cast<double>(logits.size());
        if (nll < best_nll - 1e-15) {
            best_nll = nll;
            best_T = T;
        }
    }
    return best_T;
}

double confidence_max_prob(const std::vector<double> & logits, double T) {
    std::vector<double> z = logits;
    for (double & v : z) v /= T;
    auto p = p2w1::softmax(z);
    double m = 0.0;
    for (double v : p) m = std::max(m, v);
    return m;
}

double predictive_entropy(const std::vector<double> & logits, double T) {
    std::vector<double> z = logits;
    for (double & v : z) v /= T;
    auto p = p2w1::softmax(z);
    double e = 0.0;
    for (double v : p)
        if (v > 0.0) e -= v * std::log(v);
    return e;
}

double energy_score(const std::vector<double> & logits, double T) {
    if (logits.empty()) return 0.0;
    double mx = logits[0];
    for (double v : logits) mx = std::max(mx, v);
    double sum = 0.0;
    for (double v : logits) sum += std::exp((v - mx) / T);
    const double lse = mx + T * std::log(sum);
    return -T * lse;
}

double quantile_linear(std::vector<double> values, double q) {
    if (values.empty()) return 0.0;
    q = std::min(1.0, std::max(0.0, q));
    std::sort(values.begin(), values.end());
    const double pos = q * static_cast<double>(values.size() - 1);
    const std::size_t lo = static_cast<std::size_t>(std::floor(pos));
    const std::size_t hi = static_cast<std::size_t>(std::ceil(pos));
    if (lo == hi) return values[lo];
    const double frac = pos - static_cast<double>(lo);
    return values[lo] * (1.0 - frac) + values[hi] * frac;
}

// ---------------------------------------------------------------------------
// Quantization / pruning
// ---------------------------------------------------------------------------
namespace {

double quantize_row(std::vector<double> & row, int bits) {
    const double max_level = static_cast<double>((1 << (bits - 1)) - 1);
    double mx = 0.0;
    for (double v : row) mx = std::max(mx, std::abs(v));
    const double scale = mx > 0.0 ? mx / max_level : 0.0;
    if (scale <= 1e-300) {
        for (double & v : row) v = 0.0;
        return 0.0;
    }
    for (double & v : row) {
        double q = std::round(v / scale);
        q = std::min(max_level, std::max(-max_level, q));
        v = q * scale;
    }
    return scale;
}

} // namespace

p2w1::Mlp quantize_mlp_rowwise(const p2w1::Mlp & m, int bits,
                               QuantStats * stats) {
    if (bits < 2 || bits > 16) throw std::invalid_argument("quantize bits");
    p2w1::Mlp out = m;
    QuantStats st;
    st.bits = bits;
    for (auto & layer : out.layers) {
        for (int o = 0; o < layer.out; ++o) {
            std::vector<double> row(layer.W.begin() +
                                        static_cast<std::ptrdiff_t>(o) * layer.in,
                                    layer.W.begin() +
                                        static_cast<std::ptrdiff_t>(o + 1) * layer.in);
            quantize_row(row, bits);
            std::copy(row.begin(), row.end(),
                      layer.W.begin() + static_cast<std::ptrdiff_t>(o) * layer.in);
            st.weight_rows++;
        }
        st.weight_count += layer.W.size();
        st.weight_bytes += static_cast<double>(layer.W.size() * bits) / 8.0;
        st.scale_bytes += static_cast<double>(layer.out) * 8.0;
        st.bias_bytes += static_cast<double>(layer.b.size()) * 8.0;
    }
    st.total_bytes = st.weight_bytes + st.scale_bytes + st.bias_bytes;
    if (stats) *stats = st;
    return out;
}

p2w1::Lora quantize_lora_rowwise(const p2w1::Lora & lora, int bits,
                                 QuantStats * stats) {
    if (bits < 2 || bits > 16) throw std::invalid_argument("quantize bits");
    p2w1::Lora out = lora;
    QuantStats st;
    st.bits = bits;
    for (auto & ll : out.layers) {
        const int r = ll.rank;
        for (int k = 0; k < r; ++k) {
            std::vector<double> row(ll.A.begin() +
                                        static_cast<std::ptrdiff_t>(k) * ll.in,
                                    ll.A.begin() +
                                        static_cast<std::ptrdiff_t>(k + 1) * ll.in);
            quantize_row(row, bits);
            std::copy(row.begin(), row.end(),
                      ll.A.begin() + static_cast<std::ptrdiff_t>(k) * ll.in);
            st.weight_rows++;
        }
        for (int o = 0; o < ll.out; ++o) {
            std::vector<double> row(ll.B.begin() +
                                        static_cast<std::ptrdiff_t>(o) * r,
                                    ll.B.begin() +
                                        static_cast<std::ptrdiff_t>(o + 1) * r);
            quantize_row(row, bits);
            std::copy(row.begin(), row.end(),
                      ll.B.begin() + static_cast<std::ptrdiff_t>(o) * r);
            st.weight_rows++;
        }
        st.weight_count += ll.A.size() + ll.B.size();
        st.weight_bytes +=
            static_cast<double>((ll.A.size() + ll.B.size()) * bits) / 8.0;
        st.scale_bytes += static_cast<double>(r + ll.out) * 8.0;
    }
    st.total_bytes = st.weight_bytes + st.scale_bytes + st.bias_bytes;
    if (stats) *stats = st;
    return out;
}

p2w1::Mlp prune_mlp_magnitude(const p2w1::Mlp & m, double fraction,
                              double * nonzero_weight_fraction) {
    p2w1::Mlp out = m;
    struct Entry {
        double absval;
        std::size_t layer;
        std::size_t idx;
    };
    std::vector<Entry> entries;
    for (std::size_t l = 0; l < out.layers.size(); ++l)
        for (std::size_t i = 0; i < out.layers[l].W.size(); ++i)
            entries.push_back({std::abs(out.layers[l].W[i]), l, i});
    const double frac = std::min(1.0, std::max(0.0, fraction));
    std::size_t k = static_cast<std::size_t>(
        std::floor(frac * static_cast<double>(entries.size())));
    std::sort(entries.begin(), entries.end(), [](const Entry & a, const Entry & b) {
        if (a.absval != b.absval) return a.absval < b.absval;
        if (a.layer != b.layer) return a.layer < b.layer;
        return a.idx < b.idx;
    });
    for (std::size_t i = 0; i < k; ++i)
        out.layers[entries[i].layer].W[entries[i].idx] = 0.0;
    std::size_t nonzero = 0;
    for (const auto & layer : out.layers) {
        for (double v : layer.W) if (v != 0.0) ++nonzero;
    }
    if (nonzero_weight_fraction)
        *nonzero_weight_fraction =
            entries.empty() ? 1.0
                            : static_cast<double>(nonzero) /
                                  static_cast<double>(entries.size());
    return out;
}

p2w1::Lora prune_lora_magnitude(const p2w1::Lora & lora, double fraction,
                                double * nonzero_fraction) {
    p2w1::Lora out = lora;
    struct Entry {
        double absval;
        std::size_t layer;
        std::size_t idx;
        bool is_b;
    };
    std::vector<Entry> entries;
    for (std::size_t l = 0; l < out.layers.size(); ++l) {
        const auto & ll = out.layers[l];
        for (std::size_t i = 0; i < ll.A.size(); ++i)
            entries.push_back({std::abs(ll.A[i]), l, i, false});
        for (std::size_t i = 0; i < ll.B.size(); ++i)
            entries.push_back({std::abs(ll.B[i]), l, i, true});
    }
    const double frac = std::min(1.0, std::max(0.0, fraction));
    const std::size_t k = static_cast<std::size_t>(
        std::floor(frac * static_cast<double>(entries.size())));
    std::sort(entries.begin(), entries.end(), [](const Entry & a, const Entry & b) {
        if (a.absval != b.absval) return a.absval < b.absval;
        if (a.layer != b.layer) return a.layer < b.layer;
        if (a.is_b != b.is_b) return a.is_b < b.is_b;
        return a.idx < b.idx;
    });
    for (std::size_t i = 0; i < k; ++i) {
        const auto & e = entries[i];
        if (e.is_b)
            out.layers[e.layer].B[e.idx] = 0.0;
        else
            out.layers[e.layer].A[e.idx] = 0.0;
    }
    std::size_t nonzero = 0;
    for (const auto & ll : out.layers) {
        for (double v : ll.A) if (v != 0.0) ++nonzero;
        for (double v : ll.B) if (v != 0.0) ++nonzero;
    }
    if (nonzero_fraction)
        *nonzero_fraction =
            entries.empty() ? 1.0
                            : static_cast<double>(nonzero) /
                                  static_cast<double>(entries.size());
    return out;
}

std::uint64_t lora_delta_macs(const p2w1::Lora & lora) noexcept {
    std::uint64_t n = 0;
    for (const auto & ll : lora.layers)
        n += static_cast<std::uint64_t>(ll.A.size() + ll.B.size());
    return n;
}

// ---------------------------------------------------------------------------
// Extended distillation
// ---------------------------------------------------------------------------
std::vector<std::vector<double>> teacher_target_probs_T(
    const p2w1::Mlp & teacher,
    const std::vector<std::vector<double>> & features, double T) {
    std::vector<std::vector<double>> out(features.size());
    for (std::size_t n = 0; n < features.size(); ++n) {
        auto z = p2w1::forward_logits(teacher, features[n]);
        for (double & v : z) v /= T;
        out[n] = p2w1::softmax(z);
    }
    return out;
}

std::vector<std::vector<double>> multi_teacher_target_probs_T(
    const std::vector<p2w1::Mlp> & teachers,
    const std::vector<std::vector<double>> & features, double T) {
    if (teachers.empty()) return {};
    std::vector<std::vector<double>> out(features.size());
    for (std::size_t n = 0; n < features.size(); ++n) {
        std::vector<double> acc;
        for (const auto & t : teachers) {
            auto z = p2w1::forward_logits(t, features[n]);
            for (double & v : z) v /= T;
            auto p = p2w1::softmax(z);
            if (acc.empty()) acc = std::move(p);
            else
                for (std::size_t k = 0; k < acc.size(); ++k) acc[k] += p[k];
        }
        double s = 0.0;
        for (double v : acc) s += v;
        if (s > 0.0)
            for (double & v : acc) v /= s;
        out[n] = std::move(acc);
    }
    return out;
}

p2w1::TrainStats train_kd_targets(
    p2w1::Mlp & student, const std::vector<std::vector<double>> & features,
    const std::vector<int> & labels,
    const std::vector<std::vector<double>> & target_probs_T,
    const ExtendedKdConfig & cfg, int consistency_anchors,
    double consistency_sigma, double consistency_lambda,
    std::uint64_t noise_seed) {
    p2w1::TrainStats stats;
    if (features.empty() || labels.size() != features.size()) return stats;
    if (!target_probs_T.empty() && target_probs_T.size() != features.size())
        throw std::invalid_argument("train_kd_targets targets size");
    const int L = static_cast<int>(student.layers.size());
    const p2w1::TrainConfig & tc = cfg.base;
    auto mW = zero_like(student, true);
    auto vW = zero_like(student, true);
    auto mb = zero_like(student, false);
    auto vb = zero_like(student, false);
    p2w1::FwdCache scache;
    BwdScratch scratch;
    std::vector<std::vector<double>> aux;
    int n_lab = 0;
    for (int y : labels) if (y >= 0) ++n_lab;
    const double invNall = 1.0 / static_cast<double>(features.size());
    const double invNlab = n_lab > 0 ? 1.0 / static_cast<double>(n_lab) : 0.0;
    const double alpha = cfg.alpha;
    const double hard_w = 1.0 - alpha;
    const double T = cfg.temperature;
    const int n_cons =
        std::min(std::max(0, consistency_anchors),
                 static_cast<int>(features.size()));
    const double inv_cons = n_cons > 0 ? 1.0 / static_cast<double>(n_cons) : 0.0;
    p2w1::Rng noise_rng(noise_seed ? noise_seed : 0xC0475115ULL);
    std::vector<std::vector<double>> anchor_clean_prob(
        static_cast<std::size_t>(n_cons));
    for (int epoch = 0; epoch < tc.epochs; ++epoch) {
        p2w1::Grads grads = p2w1::zero_grads(student);
        for (std::size_t n = 0; n < features.size(); ++n) {
            p2w1::forward_cache(student, features[n], scache);
            const auto & logits = scache.act[L - 1];
            const int K = static_cast<int>(logits.size());
            std::vector<double> dlog(static_cast<std::size_t>(K), 0.0);
            auto p_clean = p2w1::softmax(logits);
            if (static_cast<int>(n) < n_cons)
                anchor_clean_prob[static_cast<std::size_t>(n)] = p_clean;
            if (labels[n] >= 0 && hard_w > 0.0) {
                for (int k = 0; k < K; ++k)
                    dlog[static_cast<std::size_t>(k)] +=
                        hard_w *
                        (p_clean[static_cast<std::size_t>(k)] -
                         (k == labels[n] ? 1.0 : 0.0)) *
                        invNlab;
            }
            if (alpha > 0.0 && !target_probs_T.empty()) {
                std::vector<double> zt = logits;
                for (double & v : zt) v /= T;
                auto pt = p2w1::softmax(zt);
                for (int k = 0; k < K; ++k)
                    dlog[static_cast<std::size_t>(k)] +=
                        alpha * T *
                        (pt[static_cast<std::size_t>(k)] -
                         target_probs_T[n][static_cast<std::size_t>(k)]) *
                        invNall;
            }
            backward_fast(student, features[n], scache, dlog, aux, grads,
                          scratch);
        }
        if (n_cons > 0 && consistency_lambda > 0.0) {
            for (int a = 0; a < n_cons; ++a) {
                std::vector<double> noisy = features[static_cast<std::size_t>(a)];
                for (double & v : noisy)
                    v += noise_rng.normal() * consistency_sigma;
                p2w1::FwdCache nc;
                p2w1::forward_cache(student, noisy, nc);
                const auto & logits = nc.act[L - 1];
                const int K = static_cast<int>(logits.size());
                auto pn = p2w1::softmax(logits);
                std::vector<double> dlog(static_cast<std::size_t>(K), 0.0);
                const auto & pc = anchor_clean_prob[static_cast<std::size_t>(a)];
                for (int k = 0; k < K; ++k)
                    dlog[static_cast<std::size_t>(k)] =
                        consistency_lambda *
                        (pn[static_cast<std::size_t>(k)] -
                         pc[static_cast<std::size_t>(k)]) *
                        inv_cons;
                backward_fast(student, noisy, nc, dlog, aux, grads, scratch);
            }
        }
        p2w1::adam_update(student, grads, mW, vW, mb, vb, epoch + 1, tc);
    }
    double loss = 0.0;
    int correct = 0, total = 0;
    for (std::size_t n = 0; n < features.size(); ++n) {
        if (labels[n] < 0) continue;
        const auto logits = p2w1::forward_logits(student, features[n]);
        loss += p2w1::cross_entropy_from_logits(logits, labels[n]);
        if (p2w1::argmax(logits) == labels[n]) ++correct;
        ++total;
    }
    stats.epochs = tc.epochs;
    stats.final_loss = total > 0 ? loss / total : 0.0;
    stats.final_accuracy =
        total > 0 ? static_cast<double>(correct) / total : 0.0;
    return stats;
}

p2w1::TrainStats train_relational_gram(
    p2w1::Mlp & student, const p2w1::Mlp & teacher,
    const std::vector<p2w1::Sample> & labeled,
    const std::vector<std::vector<double>> & probe_features,
    const RelationalConfig & cfg) {
    p2w1::TrainStats stats;
    if (labeled.empty() || probe_features.empty()) return stats;
    const int L = static_cast<int>(student.layers.size());
    const int Lt = static_cast<int>(teacher.layers.size());
    if (L < 2 || Lt < 2) return stats;
    const int d_s = student.layers[L - 2].out;
    const int d_t = teacher.layers[Lt - 2].out;
    const int N = std::min(cfg.max_anchors,
                           static_cast<int>(probe_features.size()));
    if (N < 2) return stats;
    std::vector<std::vector<double>> ht(static_cast<std::size_t>(N));
    for (int a = 0; a < N; ++a) {
        p2w1::FwdCache tc;
        p2w1::forward_cache(teacher, probe_features[static_cast<std::size_t>(a)], tc);
        ht[static_cast<std::size_t>(a)] = tc.act[Lt - 2];
    }
    std::vector<std::vector<double>> Gt(static_cast<std::size_t>(N),
                                        std::vector<double>(static_cast<std::size_t>(N)));
    for (int a = 0; a < N; ++a)
        for (int b = 0; b < N; ++b) {
            double dot = 0.0;
            for (int d = 0; d < d_t; ++d)
                dot += ht[static_cast<std::size_t>(a)][static_cast<std::size_t>(d)] *
                       ht[static_cast<std::size_t>(b)][static_cast<std::size_t>(d)];
            Gt[static_cast<std::size_t>(a)][static_cast<std::size_t>(b)] =
                dot / static_cast<double>(d_t);
        }
    const p2w1::TrainConfig & tc = cfg.base;
    auto mW = zero_like(student, true);
    auto vW = zero_like(student, true);
    auto mb = zero_like(student, false);
    auto vb = zero_like(student, false);
    BwdScratch scratch;
    const double invNlab = 1.0 / static_cast<double>(labeled.size());
    std::vector<p2w1::FwdCache> caches(static_cast<std::size_t>(N));
    std::vector<std::vector<double>> hs(static_cast<std::size_t>(N));
    std::vector<std::vector<double>> Gs(static_cast<std::size_t>(N),
                                        std::vector<double>(static_cast<std::size_t>(N)));
    for (int epoch = 0; epoch < tc.epochs; ++epoch) {
        p2w1::Grads grads = p2w1::zero_grads(student);
        // Hard CE on labeled rows.
        {
            std::vector<std::vector<double>> aux;
            p2w1::FwdCache sc;
            for (const auto & s : labeled) {
                p2w1::forward_cache(student, s.x, sc);
                const auto & logits = sc.act[L - 1];
                auto p = p2w1::softmax(logits);
                const int K = static_cast<int>(logits.size());
                std::vector<double> dlog(static_cast<std::size_t>(K));
                for (int k = 0; k < K; ++k)
                    dlog[static_cast<std::size_t>(k)] =
                        (p[static_cast<std::size_t>(k)] -
                         (k == s.label ? 1.0 : 0.0)) *
                        invNlab;
                backward_fast(student, s.x, sc, dlog, aux, grads, scratch);
            }
        }
        if (cfg.lambda > 0.0) {
            for (int a = 0; a < N; ++a) {
                p2w1::forward_cache(student,
                                    probe_features[static_cast<std::size_t>(a)],
                                    caches[static_cast<std::size_t>(a)]);
                hs[static_cast<std::size_t>(a)] =
                    caches[static_cast<std::size_t>(a)].act[L - 2];
            }
            for (int a = 0; a < N; ++a)
                for (int b = 0; b < N; ++b) {
                    double dot = 0.0;
                    for (int d = 0; d < d_s; ++d)
                        dot += hs[static_cast<std::size_t>(a)]
                                  [static_cast<std::size_t>(d)] *
                               hs[static_cast<std::size_t>(b)]
                                 [static_cast<std::size_t>(d)];
                    Gs[static_cast<std::size_t>(a)][static_cast<std::size_t>(b)] =
                        dot / static_cast<double>(d_s);
                }
            const double coef =
                2.0 * cfg.lambda /
                (static_cast<double>(d_s) * static_cast<double>(N));
            std::vector<double> dlog(static_cast<std::size_t>(
                                         student.layers[L - 1].out),
                                     0.0);
            for (int a = 0; a < N; ++a) {
                std::vector<double> dh(static_cast<std::size_t>(d_s), 0.0);
                for (int b = 0; b < N; ++b) {
                    const double diff =
                        Gs[static_cast<std::size_t>(a)]
                          [static_cast<std::size_t>(b)] -
                        Gt[static_cast<std::size_t>(a)]
                          [static_cast<std::size_t>(b)];
                    const double w = coef * diff;
                    for (int d = 0; d < d_s; ++d)
                        dh[static_cast<std::size_t>(d)] +=
                            w * hs[static_cast<std::size_t>(b)]
                                 [static_cast<std::size_t>(d)];
                }
                std::vector<std::vector<double>> aux(static_cast<std::size_t>(L - 1));
                aux[static_cast<std::size_t>(L - 2)] = dh;
                backward_fast(student,
                              probe_features[static_cast<std::size_t>(a)],
                              caches[static_cast<std::size_t>(a)], dlog, aux,
                              grads, scratch);
            }
        }
        p2w1::adam_update(student, grads, mW, vW, mb, vb, epoch + 1, tc);
    }
    double loss = 0.0;
    int correct = 0, total = 0;
    for (const auto & s : labeled) {
        const auto logits = p2w1::forward_logits(student, s.x);
        loss += p2w1::cross_entropy_from_logits(logits, s.label);
        if (p2w1::argmax(logits) == s.label) ++correct;
        ++total;
    }
    stats.epochs = tc.epochs;
    stats.final_loss = total > 0 ? loss / total : 0.0;
    stats.final_accuracy =
        total > 0 ? static_cast<double>(correct) / total : 0.0;
    return stats;
}

p2w1::TrainStats train_lora_kd(
    const p2w1::Mlp & base, p2w1::Lora & lora,
    const std::vector<std::vector<double>> & features,
    const std::vector<int> & labels,
    const std::vector<std::vector<double>> & target_probs_T,
    const ExtendedKdConfig & cfg) {
    p2w1::TrainStats stats;
    if (features.empty() || labels.size() != features.size()) return stats;
    if (!target_probs_T.empty() && target_probs_T.size() != features.size())
        throw std::invalid_argument("train_lora_kd targets size");
    const int L = static_cast<int>(base.layers.size());
    const p2w1::TrainConfig & tc = cfg.base;
    std::vector<std::vector<double>> mA(L), vA(L), mB(L), vB(L);
    for (int l = 0; l < L; ++l) {
        mA[l].assign(lora.layers[l].A.size(), 0.0);
        vA[l].assign(lora.layers[l].A.size(), 0.0);
        mB[l].assign(lora.layers[l].B.size(), 0.0);
        vB[l].assign(lora.layers[l].B.size(), 0.0);
    }
    int n_lab = 0;
    for (int y : labels) if (y >= 0) ++n_lab;
    const double invNall = 1.0 / static_cast<double>(features.size());
    const double invNlab = n_lab > 0 ? 1.0 / static_cast<double>(n_lab) : 0.0;
    const double alpha = cfg.alpha;
    const double hard_w = 1.0 - alpha;
    const double T = cfg.temperature;
    p2w1::FwdCache cache;
    BwdScratch scratch;
    std::vector<std::vector<double>> aux;
    p2w1::Mlp eff;
    for (int epoch = 0; epoch < tc.epochs; ++epoch) {
        apply_lora_delta_local(base, lora, eff);
        p2w1::Grads grads = p2w1::zero_grads(eff);
        for (std::size_t n = 0; n < features.size(); ++n) {
            p2w1::forward_cache(eff, features[n], cache);
            const auto & logits = cache.act[L - 1];
            const int K = static_cast<int>(logits.size());
            std::vector<double> dlog(static_cast<std::size_t>(K), 0.0);
            if (labels[n] >= 0 && hard_w > 0.0) {
                auto p = p2w1::softmax(logits);
                for (int k = 0; k < K; ++k)
                    dlog[static_cast<std::size_t>(k)] +=
                        hard_w *
                        (p[static_cast<std::size_t>(k)] -
                         (k == labels[n] ? 1.0 : 0.0)) *
                        invNlab;
            }
            if (alpha > 0.0 && !target_probs_T.empty()) {
                std::vector<double> zt = logits;
                for (double & v : zt) v /= T;
                auto pt = p2w1::softmax(zt);
                for (int k = 0; k < K; ++k)
                    dlog[static_cast<std::size_t>(k)] +=
                        alpha * T *
                        (pt[static_cast<std::size_t>(k)] -
                         target_probs_T[n][static_cast<std::size_t>(k)]) *
                        invNall;
            }
            backward_fast(eff, features[n], cache, dlog, aux, grads, scratch);
        }
        const double b1t = 1.0 - std::pow(tc.beta1, static_cast<double>(epoch + 1));
        const double b2t = 1.0 - std::pow(tc.beta2, static_cast<double>(epoch + 1));
        for (int l = 0; l < L; ++l) {
            const p2w1::LoraLayer & ll = lora.layers[l];
            const int in = ll.in, outd = ll.out, r = ll.rank;
            const auto & dW = grads.layers[l].W;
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
                mA[l][i] = tc.beta1 * mA[l][i] + (1.0 - tc.beta1) * gA[i];
                vA[l][i] = tc.beta2 * vA[l][i] + (1.0 - tc.beta2) * gA[i] * gA[i];
                lora.layers[l].A[i] -=
                    tc.lr * (mA[l][i] / b1t) /
                    (std::sqrt(vA[l][i] / b2t) + tc.eps);
            }
            for (std::size_t i = 0; i < ll.B.size(); ++i) {
                mB[l][i] = tc.beta1 * mB[l][i] + (1.0 - tc.beta1) * gB[i];
                vB[l][i] = tc.beta2 * vB[l][i] + (1.0 - tc.beta2) * gB[i] * gB[i];
                lora.layers[l].B[i] -=
                    tc.lr * (mB[l][i] / b1t) /
                    (std::sqrt(vB[l][i] / b2t) + tc.eps);
            }
        }
    }
    apply_lora_delta_local(base, lora, eff);
    double loss = 0.0;
    int correct = 0, total = 0;
    for (std::size_t n = 0; n < features.size(); ++n) {
        if (labels[n] < 0) continue;
        const auto logits = p2w1::forward_logits(eff, features[n]);
        loss += p2w1::cross_entropy_from_logits(logits, labels[n]);
        if (p2w1::argmax(logits) == labels[n]) ++correct;
        ++total;
    }
    stats.epochs = tc.epochs;
    stats.final_loss = total > 0 ? loss / total : 0.0;
    stats.final_accuracy =
        total > 0 ? static_cast<double>(correct) / total : 0.0;
    return stats;
}

} // namespace p2w2
} // namespace frontier
} // namespace cyber
