#include "cyber/frontier_p2_conditional_experts2.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <numeric>
#include <stdexcept>

namespace cyber {
namespace frontier {
namespace p2w3 {

namespace {

std::uint64_t seed_mix(std::uint64_t a, std::uint64_t b) {
    std::uint64_t z = a + 0x9E3779B97F4A7C15ULL + (b << 6) + (b >> 2);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

void pack_codes(const std::vector<std::uint32_t> & codes, int bits,
                std::uint8_t * out, std::size_t out_bytes) {
    std::fill(out, out + out_bytes, static_cast<std::uint8_t>(0));
    const std::uint32_t mask = bits >= 32 ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    for (std::size_t i = 0; i < codes.size(); ++i) {
        const std::uint32_t code = codes[i] & mask;
        const std::size_t base = i * static_cast<std::size_t>(bits);
        for (int b = 0; b < bits; ++b) {
            if ((code >> b) & 1u) {
                const std::size_t pos = base + static_cast<std::size_t>(b);
                out[pos >> 3] |= static_cast<std::uint8_t>(1u << (pos & 7));
            }
        }
    }
}

void unpack_codes(const std::uint8_t * in, std::size_t n, int bits,
                  std::vector<std::uint32_t> & out) {
    out.assign(n, 0u);
    for (std::size_t i = 0; i < n; ++i) {
        std::uint32_t code = 0u;
        const std::size_t base = i * static_cast<std::size_t>(bits);
        for (int b = 0; b < bits; ++b) {
            const std::size_t pos = base + static_cast<std::size_t>(b);
            if ((in[pos >> 3] >> (pos & 7)) & 1u) code |= (1u << b);
        }
        out[i] = code;
    }
}

std::size_t bytes_for_bits(std::size_t n, int bits) {
    return (n * static_cast<std::size_t>(bits) + 7u) / 8u;
}

void validate_shape(const p2w1::Mlp & m) {
    if (m.sizes.size() < 2 || m.layers.empty())
        throw std::invalid_argument("mlp must have >=1 layer");
    if (m.layers.size() + 1 != m.sizes.size())
        throw std::invalid_argument("mlp sizes/layers mismatch");
    for (std::size_t l = 0; l < m.layers.size(); ++l) {
        const auto & layer = m.layers[l];
        if (layer.in != m.sizes[l] || layer.out != m.sizes[l + 1])
            throw std::invalid_argument("mlp layer shape mismatch");
        if (layer.W.size() != static_cast<std::size_t>(layer.in) * layer.out)
            throw std::invalid_argument("mlp layer W size mismatch");
        if (layer.b.size() != static_cast<std::size_t>(layer.out))
            throw std::invalid_argument("mlp layer b size mismatch");
    }
}

} // namespace

// ---------------------------------------------------------------------------
// Multi-prototype router
// ---------------------------------------------------------------------------
MultiProtoRouter fit_multiprototype_router(
    const std::vector<std::vector<double>> & X, const std::vector<int> & y,
    int classes, int prototypes_per_class, std::uint64_t seed, int iterations) {
    if (X.empty() || X.size() != y.size() || classes <= 0 ||
        prototypes_per_class <= 0)
        throw std::invalid_argument("fit_multiprototype_router input");
    MultiProtoRouter r;
    r.classes = classes;
    r.prototypes_per_class = prototypes_per_class;
    r.dim = static_cast<int>(X[0].size());
    if (r.dim <= 0) throw std::invalid_argument("empty feature dim");
    const int P = prototypes_per_class;
    r.mean.assign(static_cast<std::size_t>(classes * P * r.dim), 0.0);
    std::vector<std::vector<int>> cls_idx(static_cast<std::size_t>(classes));
    for (std::size_t i = 0; i < X.size(); ++i) {
        if (X[i].size() != static_cast<std::size_t>(r.dim))
            throw std::invalid_argument("ragged X");
        const int c = y[i];
        if (c < 0 || c >= classes)
            throw std::out_of_range("fit_multiprototype_router label");
        cls_idx[static_cast<std::size_t>(c)].push_back(static_cast<int>(i));
    }
    std::vector<int> assign(X.size(), 0);
    r.var.assign(static_cast<std::size_t>(r.dim), 1.0);

    auto dist_to = [&](const std::vector<double> & x, const double * mu,
                       const std::vector<double> & var) {
        double q = 0.0;
        for (int d = 0; d < r.dim; ++d) {
            const double e = x[static_cast<std::size_t>(d)] - mu[d];
            q += e * e / var[static_cast<std::size_t>(d)];
        }
        return q;
    };

    for (int c = 0; c < classes; ++c) {
        const auto & idx = cls_idx[static_cast<std::size_t>(c)];
        if (idx.empty()) throw std::invalid_argument("class with no samples");
        const int n = static_cast<int>(idx.size());
        p2w1::Rng rng(seed_mix(seed, static_cast<std::uint64_t>(c + 1)));
        // Choose deterministic initial exemplar indices per prototype.
        std::vector<int> chosen;
        if (P <= n) {
            // Deterministic partial Fisher-Yates over class members.
            std::vector<int> order(idx.size());
            std::iota(order.begin(), order.end(), 0);
            for (int k = 0; k < P; ++k) {
                const int j = k + static_cast<int>(
                                      rng.next() %
                                      static_cast<std::uint64_t>(n - k));
                std::swap(order[static_cast<std::size_t>(k)],
                          order[static_cast<std::size_t>(j)]);
                chosen.push_back(idx[static_cast<std::size_t>(order[static_cast<std::size_t>(k)])]);
            }
        } else {
            for (int k = 0; k < P; ++k)
                chosen.push_back(idx[static_cast<std::size_t>(k % n)]);
        }
        for (int p = 0; p < P; ++p) {
            const auto & xp = X[static_cast<std::size_t>(chosen[static_cast<std::size_t>(p)])];
            for (int d = 0; d < r.dim; ++d)
                r.mean[static_cast<std::size_t>((c * P + p) * r.dim + d)] =
                    xp[static_cast<std::size_t>(d)];
        }
        for (int it = 0; it < std::max(0, iterations); ++it) {
            // Assign class points to nearest prototype under current var.
            std::vector<int> count(P, 0);
            std::vector<double> sums(static_cast<std::size_t>(P * r.dim), 0.0);
            for (int gi : idx) {
                const auto & x = X[static_cast<std::size_t>(gi)];
                int best = 0;
                double best_q = std::numeric_limits<double>::infinity();
                for (int p = 0; p < P; ++p) {
                    const double * mu = &r.mean[static_cast<std::size_t>((c * P + p) * r.dim)];
                    const double q = dist_to(x, mu, r.var);
                    if (q < best_q) { best_q = q; best = p; }
                }
                assign[static_cast<std::size_t>(gi)] = c * P + best;
                count[static_cast<std::size_t>(best)]++;
                for (int d = 0; d < r.dim; ++d)
                    sums[static_cast<std::size_t>(best * r.dim + d)] +=
                        x[static_cast<std::size_t>(d)];
            }
            for (int p = 0; p < P; ++p) {
                if (count[static_cast<std::size_t>(p)] > 0) {
                    for (int d = 0; d < r.dim; ++d)
                        r.mean[static_cast<std::size_t>((c * P + p) * r.dim + d)] =
                            sums[static_cast<std::size_t>(p * r.dim + d)] /
                            static_cast<double>(count[static_cast<std::size_t>(p)]);
                }
            }
            // Repair any empty cluster deterministically by moving it to the
            // class point farthest from its assigned prototype.
            for (int p = 0; p < P; ++p) {
                if (count[static_cast<std::size_t>(p)] > 0) continue;
                int far_i = idx[0];
                double far_q = -1.0;
                for (int gi : idx) {
                    const auto & x = X[static_cast<std::size_t>(gi)];
                    const int a = assign[static_cast<std::size_t>(gi)];
                    const double * mu = &r.mean[static_cast<std::size_t>(a * r.dim)];
                    const double q = dist_to(x, mu, r.var);
                    if (q > far_q) { far_q = q; far_i = gi; }
                }
                const auto & x = X[static_cast<std::size_t>(far_i)];
                for (int d = 0; d < r.dim; ++d)
                    r.mean[static_cast<std::size_t>((c * P + p) * r.dim + d)] =
                        x[static_cast<std::size_t>(d)];
            }
            // Update shared diagonal variance from assignments.
            std::vector<double> nv(static_cast<std::size_t>(r.dim), 0.0);
            for (std::size_t i = 0; i < X.size(); ++i) {
                const int c_i = y[i];
                if (c_i != c) continue;
                const int a = assign[i];
                const double * mu = &r.mean[static_cast<std::size_t>(a * r.dim)];
                for (int d = 0; d < r.dim; ++d) {
                    const double e = X[i][static_cast<std::size_t>(d)] - mu[d];
                    nv[static_cast<std::size_t>(d)] += e * e;
                }
            }
            const double denom = static_cast<double>(std::max<std::size_t>(1, X.size()));
            for (int d = 0; d < r.dim; ++d)
                r.var[static_cast<std::size_t>(d)] =
                    std::max(r.var_floor, nv[static_cast<std::size_t>(d)] / denom);
        }
    }
    return r;
}

std::vector<double> multiproto_scores(const MultiProtoRouter & r,
                                      const std::vector<double> & x) {
    if (static_cast<int>(x.size()) != r.dim)
        throw std::invalid_argument("multiproto_scores dim");
    std::vector<double> s(static_cast<std::size_t>(r.classes),
                          -std::numeric_limits<double>::infinity());
    const int P = r.prototypes_per_class;
    for (int c = 0; c < r.classes; ++c) {
        double best_q = std::numeric_limits<double>::infinity();
        for (int p = 0; p < P; ++p) {
            double q = 0.0;
            const std::size_t base =
                static_cast<std::size_t>((c * P + p) * r.dim);
            for (int d = 0; d < r.dim; ++d) {
                const double e =
                    x[static_cast<std::size_t>(d)] - r.mean[base + static_cast<std::size_t>(d)];
                q += e * e / r.var[static_cast<std::size_t>(d)];
            }
            if (q < best_q) best_q = q;
        }
        s[static_cast<std::size_t>(c)] = -0.5 * best_q;
    }
    return s;
}

double multiproto_min_distance(const MultiProtoRouter & r,
                               const std::vector<double> & x,
                               int * route_out) {
    if (static_cast<int>(x.size()) != r.dim)
        throw std::invalid_argument("multiproto_min_distance dim");
    double best = std::numeric_limits<double>::infinity();
    int best_c = 0;
    const int P = r.prototypes_per_class;
    for (int c = 0; c < r.classes; ++c) {
        double best_q = std::numeric_limits<double>::infinity();
        for (int p = 0; p < P; ++p) {
            double q = 0.0;
            const std::size_t base =
                static_cast<std::size_t>((c * P + p) * r.dim);
            for (int d = 0; d < r.dim; ++d) {
                const double e =
                    x[static_cast<std::size_t>(d)] - r.mean[base + static_cast<std::size_t>(d)];
                q += e * e / r.var[static_cast<std::size_t>(d)];
            }
            if (q < best_q) best_q = q;
        }
        if (best_q < best) { best = best_q; best_c = c; }
    }
    if (route_out) *route_out = best_c;
    return std::sqrt(std::max(0.0, best));
}

std::uint64_t multiproto_param_count(const MultiProtoRouter & r) noexcept {
    return static_cast<std::uint64_t>(r.classes * r.prototypes_per_class * r.dim +
                                      r.dim);
}

// ---------------------------------------------------------------------------
// Generative LDA/QDA
// ---------------------------------------------------------------------------
GenerativeModel fit_generative_model(const std::vector<std::vector<double>> & X,
                                     const std::vector<int> & y, int classes,
                                     bool per_class_var, double var_floor) {
    if (X.empty() || X.size() != y.size() || classes <= 0)
        throw std::invalid_argument("fit_generative_model input");
    GenerativeModel g;
    g.classes = classes;
    g.per_class_var = per_class_var;
    g.var_floor = std::max(1e-12, var_floor);
    g.dim = static_cast<int>(X[0].size());
    g.mean.assign(static_cast<std::size_t>(classes * g.dim), 0.0);
    g.var.assign(static_cast<std::size_t>((per_class_var ? classes : 1) * g.dim), 0.0);
    g.log_prior.assign(static_cast<std::size_t>(classes), 0.0);
    std::vector<int> counts(static_cast<std::size_t>(classes), 0);
    for (std::size_t i = 0; i < X.size(); ++i) {
        if (X[i].size() != static_cast<std::size_t>(g.dim))
            throw std::invalid_argument("ragged X");
        const int c = y[i];
        if (c < 0 || c >= classes) throw std::out_of_range("generative label");
        counts[static_cast<std::size_t>(c)]++;
        for (int d = 0; d < g.dim; ++d)
            g.mean[static_cast<std::size_t>(c * g.dim + d)] +=
                X[i][static_cast<std::size_t>(d)];
    }
    for (int c = 0; c < classes; ++c) {
        const int n = counts[static_cast<std::size_t>(c)];
        if (n <= 0) throw std::invalid_argument("class with no samples");
        for (int d = 0; d < g.dim; ++d)
            g.mean[static_cast<std::size_t>(c * g.dim + d)] /=
                static_cast<double>(n);
        g.log_prior[static_cast<std::size_t>(c)] =
            std::log(static_cast<double>(n) / static_cast<double>(X.size()));
    }
    if (per_class_var) {
        for (std::size_t i = 0; i < X.size(); ++i) {
            const int c = y[i];
            for (int d = 0; d < g.dim; ++d) {
                const double e =
                    X[i][static_cast<std::size_t>(d)] -
                    g.mean[static_cast<std::size_t>(c * g.dim + d)];
                g.var[static_cast<std::size_t>(c * g.dim + d)] += e * e;
            }
        }
        for (int c = 0; c < classes; ++c)
            for (int d = 0; d < g.dim; ++d)
                g.var[static_cast<std::size_t>(c * g.dim + d)] =
                    std::max(g.var_floor,
                             g.var[static_cast<std::size_t>(c * g.dim + d)] /
                                 static_cast<double>(counts[static_cast<std::size_t>(c)]));
    } else {
        for (std::size_t i = 0; i < X.size(); ++i) {
            const int c = y[i];
            for (int d = 0; d < g.dim; ++d) {
                const double e =
                    X[i][static_cast<std::size_t>(d)] -
                    g.mean[static_cast<std::size_t>(c * g.dim + d)];
                g.var[static_cast<std::size_t>(d)] += e * e;
            }
        }
        for (int d = 0; d < g.dim; ++d)
            g.var[static_cast<std::size_t>(d)] =
                std::max(g.var_floor,
                         g.var[static_cast<std::size_t>(d)] /
                             static_cast<double>(X.size()));
    }
    return g;
}

std::vector<double> generative_logits(const GenerativeModel & g,
                                      const std::vector<double> & x) {
    if (static_cast<int>(x.size()) != g.dim)
        throw std::invalid_argument("generative_logits dim");
    std::vector<double> out(static_cast<std::size_t>(g.classes), 0.0);
    const double log2pi = std::log(2.0 * 3.14159265358979323846);
    for (int c = 0; c < g.classes; ++c) {
        double s = g.log_prior[static_cast<std::size_t>(c)];
        for (int d = 0; d < g.dim; ++d) {
            const double v =
                g.var[static_cast<std::size_t>((g.per_class_var ? c : 0) * g.dim + d)];
            const double e =
                x[static_cast<std::size_t>(d)] -
                g.mean[static_cast<std::size_t>(c * g.dim + d)];
            s += -0.5 * (log2pi + std::log(v) + e * e / v);
        }
        out[static_cast<std::size_t>(c)] = s;
    }
    return out;
}

std::uint64_t generative_param_count(const GenerativeModel & g) noexcept {
    return static_cast<std::uint64_t>(g.classes * g.dim +
                                      (g.per_class_var ? g.classes : 1) * g.dim +
                                      g.classes);
}

// ---------------------------------------------------------------------------
// Bit-packed per-row quantizer
// ---------------------------------------------------------------------------
PackedMlp pack_mlp_bitpack(const p2w1::Mlp & m, int bits, QuantMode mode) {
    if (bits < 2 || bits > 8) throw std::invalid_argument("bitpack bits");
    validate_shape(m);
    PackedMlp p;
    p.bits = bits;
    p.mode = mode;
    p.sizes = m.sizes;
    p.act = m.act;
    const int L = static_cast<int>(m.layers.size());
    const bool asym = mode == QuantMode::AsymmetricPerRow;
    const int sym_max = (1 << (bits - 1)) - 1;
    const int asym_max = (1 << bits) - 1;
    p.bytes_per_row.resize(static_cast<std::size_t>(L));
    p.data.resize(static_cast<std::size_t>(L));
    p.scales.resize(static_cast<std::size_t>(L));
    p.mins.resize(static_cast<std::size_t>(L));
    p.biases.resize(static_cast<std::size_t>(L));
    CodecStats st;
    st.bits = bits;
    st.asymmetric = asym;
    st.header_bytes = 32 + 16 * static_cast<std::uint64_t>(L);
    for (int l = 0; l < L; ++l) {
        const auto & layer = m.layers[static_cast<std::size_t>(l)];
        const int in = layer.in, out = layer.out;
        const int bpr = static_cast<int>(bytes_for_bits(static_cast<std::size_t>(in), bits));
        p.bytes_per_row[static_cast<std::size_t>(l)] = bpr;
        p.data[static_cast<std::size_t>(l)].assign(
            static_cast<std::size_t>(out * bpr), 0);
        p.scales[static_cast<std::size_t>(l)].assign(static_cast<std::size_t>(out), 0.0f);
        if (asym)
            p.mins[static_cast<std::size_t>(l)].assign(static_cast<std::size_t>(out), 0.0f);
        p.biases[static_cast<std::size_t>(l)].resize(static_cast<std::size_t>(out));
        for (int o = 0; o < out; ++o) {
            p.biases[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)] =
                static_cast<float>(layer.b[static_cast<std::size_t>(o)]);
            const double * w = &layer.W[static_cast<std::size_t>(o) * in];
            std::vector<std::uint32_t> codes(static_cast<std::size_t>(in), 0);
            if (!asym) {
                double mx = 0.0;
                for (int j = 0; j < in; ++j) mx = std::max(mx, std::abs(w[j]));
                const double scale = mx > 0.0 ? mx / sym_max : 0.0;
                p.scales[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)] =
                    static_cast<float>(scale);
                for (int j = 0; j < in; ++j) {
                    long q = scale > 0.0 ? std::lround(w[j] / scale) : 0;
                    q = std::max<long>(-sym_max, std::min<long>(sym_max, q));
                    codes[static_cast<std::size_t>(j)] =
                        static_cast<std::uint32_t>(q + sym_max);
                }
            } else {
                double mn = w[0], mx = w[0];
                for (int j = 1; j < in; ++j) {
                    mn = std::min(mn, w[j]);
                    mx = std::max(mx, w[j]);
                }
                const double scale = (mx - mn) > 0.0 ? (mx - mn) / asym_max : 0.0;
                p.mins[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)] =
                    static_cast<float>(mn);
                p.scales[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)] =
                    static_cast<float>(scale);
                for (int j = 0; j < in; ++j) {
                    long q = scale > 0.0 ? std::lround((w[j] - mn) / scale) : 0;
                    q = std::max<long>(0, std::min<long>(asym_max, q));
                    codes[static_cast<std::size_t>(j)] = static_cast<std::uint32_t>(q);
                }
            }
            pack_codes(codes, bits,
                       &p.data[static_cast<std::size_t>(l)]
                              [static_cast<std::size_t>(o * bpr)],
                       static_cast<std::size_t>(bpr));
        }
        st.rows += static_cast<std::uint64_t>(out);
        st.weight_count += static_cast<std::uint64_t>(in) * static_cast<std::uint64_t>(out);
        st.packed_weight_bytes +=
            static_cast<std::uint64_t>(out) * static_cast<std::uint64_t>(bpr);
        st.scale_bytes += static_cast<std::uint64_t>(out) * 4u;
        if (asym) st.min_bytes += static_cast<std::uint64_t>(out) * 4u;
        st.bias_bytes += static_cast<std::uint64_t>(out) * 4u;
    }
    st.total_bytes = st.header_bytes + st.packed_weight_bytes + st.scale_bytes +
                     st.min_bytes + st.bias_bytes;
    p.stats = st;
    return p;
}

p2w1::Mlp unpack_mlp_bitpack(const PackedMlp & p) {
    if (p.bits < 2 || p.bits > 8) throw std::invalid_argument("unpack bits");
    if (p.sizes.size() < 2 || p.sizes.size() != p.data.size() + 1)
        throw std::invalid_argument("unpack shape");
    const int L = static_cast<int>(p.data.size());
    p2w1::Mlp m;
    m.sizes = p.sizes;
    m.act = p.act;
    m.layers.resize(static_cast<std::size_t>(L));
    const bool asym = p.mode == QuantMode::AsymmetricPerRow;
    const int sym_max = (1 << (p.bits - 1)) - 1;
    for (int l = 0; l < L; ++l) {
        const int in = m.sizes[static_cast<std::size_t>(l)];
        const int out = m.sizes[static_cast<std::size_t>(l + 1)];
        auto & layer = m.layers[static_cast<std::size_t>(l)];
        layer.in = in;
        layer.out = out;
        layer.W.assign(static_cast<std::size_t>(in) * out, 0.0);
        layer.b.assign(static_cast<std::size_t>(out), 0.0);
        const int bpr = p.bytes_per_row[static_cast<std::size_t>(l)];
        if (static_cast<int>(p.data[static_cast<std::size_t>(l)].size()) < out * bpr)
            throw std::invalid_argument("unpack data size");
        if (static_cast<int>(p.scales[static_cast<std::size_t>(l)].size()) < out)
            throw std::invalid_argument("unpack scale size");
        if (static_cast<int>(p.biases[static_cast<std::size_t>(l)].size()) < out)
            throw std::invalid_argument("unpack bias size");
        if (asym && static_cast<int>(p.mins[static_cast<std::size_t>(l)].size()) < out)
            throw std::invalid_argument("unpack min size");
        for (int o = 0; o < out; ++o) {
            std::vector<std::uint32_t> codes;
            unpack_codes(&p.data[static_cast<std::size_t>(l)]
                                [static_cast<std::size_t>(o * bpr)],
                         static_cast<std::size_t>(in), p.bits, codes);
            const double scale =
                static_cast<double>(p.scales[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)]);
            const double mn = asym ? static_cast<double>(
                                         p.mins[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)])
                                   : 0.0;
            for (int j = 0; j < in; ++j) {
                const int code = static_cast<int>(codes[static_cast<std::size_t>(j)]);
                double v;
                if (asym) v = mn + static_cast<double>(code) * scale;
                else v = static_cast<double>(code - sym_max) * scale;
                layer.W[static_cast<std::size_t>(o) * in + j] = v;
            }
            layer.b[static_cast<std::size_t>(o)] =
                static_cast<double>(p.biases[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)]);
        }
    }
    return m;
}

// ---------------------------------------------------------------------------
// Bit-packed LoRA adapter codec
// ---------------------------------------------------------------------------
PackedLora pack_lora_bitpack(const p2w1::Lora & lora, int bits, QuantMode mode) {
    if (bits < 2 || bits > 8) throw std::invalid_argument("lora bitpack bits");
    const int L = static_cast<int>(lora.layers.size());
    if (L <= 0) throw std::invalid_argument("lora has no layers");
    PackedLora p;
    p.bits = bits;
    p.mode = mode;
    p.model_rank = lora.rank;
    const bool asym = mode == QuantMode::AsymmetricPerRow;
    const int sym_max = (1 << (bits - 1)) - 1;
    const int asym_max = (1 << bits) - 1;
    p.layer_in.resize(static_cast<std::size_t>(L));
    p.layer_out.resize(static_cast<std::size_t>(L));
    p.layer_rank.resize(static_cast<std::size_t>(L));
    p.a_bytes_per_row.resize(static_cast<std::size_t>(L));
    p.b_bytes_per_row.resize(static_cast<std::size_t>(L));
    p.a_data.resize(static_cast<std::size_t>(L));
    p.b_data.resize(static_cast<std::size_t>(L));
    p.a_scales.resize(static_cast<std::size_t>(L));
    p.b_scales.resize(static_cast<std::size_t>(L));
    p.a_mins.resize(static_cast<std::size_t>(L));
    p.b_mins.resize(static_cast<std::size_t>(L));
    CodecStats st;
    st.bits = bits;
    st.asymmetric = asym;
    st.header_bytes = 32 + 32 * static_cast<std::uint64_t>(L);
    auto encode_rows = [&](const std::vector<double> & mat, int rows, int cols,
                           int bpr, std::vector<std::uint8_t> & data,
                           std::vector<float> & scales, std::vector<float> & mins,
                           bool has_mins) {
        data.assign(static_cast<std::size_t>(rows * bpr), 0);
        scales.assign(static_cast<std::size_t>(rows), 0.0f);
        if (has_mins) mins.assign(static_cast<std::size_t>(rows), 0.0f);
        if (static_cast<int>(mat.size()) != rows * cols)
            throw std::invalid_argument("lora factor shape");
        for (int r = 0; r < rows; ++r) {
            const double * w = &mat[static_cast<std::size_t>(r) * cols];
            std::vector<std::uint32_t> codes(static_cast<std::size_t>(cols), 0);
            if (!asym) {
                double mx = 0.0;
                for (int j = 0; j < cols; ++j) mx = std::max(mx, std::abs(w[j]));
                const double scale = mx > 0.0 ? mx / sym_max : 0.0;
                scales[static_cast<std::size_t>(r)] = static_cast<float>(scale);
                for (int j = 0; j < cols; ++j) {
                    long q = scale > 0.0 ? std::lround(w[j] / scale) : 0;
                    q = std::max<long>(-sym_max, std::min<long>(sym_max, q));
                    codes[static_cast<std::size_t>(j)] =
                        static_cast<std::uint32_t>(q + sym_max);
                }
            } else {
                double mn = w[0], mx = w[0];
                for (int j = 1; j < cols; ++j) {
                    mn = std::min(mn, w[j]);
                    mx = std::max(mx, w[j]);
                }
                const double scale = (mx - mn) > 0.0 ? (mx - mn) / asym_max : 0.0;
                if (has_mins) mins[static_cast<std::size_t>(r)] = static_cast<float>(mn);
                scales[static_cast<std::size_t>(r)] = static_cast<float>(scale);
                for (int j = 0; j < cols; ++j) {
                    long q = scale > 0.0 ? std::lround((w[j] - mn) / scale) : 0;
                    q = std::max<long>(0, std::min<long>(asym_max, q));
                    codes[static_cast<std::size_t>(j)] = static_cast<std::uint32_t>(q);
                }
            }
            if (cols > 0)
                pack_codes(codes, bits,
                           &data[static_cast<std::size_t>(r * bpr)],
                           static_cast<std::size_t>(bpr));
        }
    };
    for (int l = 0; l < L; ++l) {
        const auto & ll = lora.layers[static_cast<std::size_t>(l)];
        if (ll.in <= 0 || ll.out <= 0 || ll.rank < 0)
            throw std::invalid_argument("lora layer shape");
        p.layer_in[static_cast<std::size_t>(l)] = ll.in;
        p.layer_out[static_cast<std::size_t>(l)] = ll.out;
        p.layer_rank[static_cast<std::size_t>(l)] = ll.rank;
        const int abpr = ll.rank > 0
                             ? static_cast<int>(bytes_for_bits(static_cast<std::size_t>(ll.in), bits))
                             : 0;
        const int bbpr = ll.rank > 0
                             ? static_cast<int>(bytes_for_bits(static_cast<std::size_t>(ll.rank), bits))
                             : 0;
        p.a_bytes_per_row[static_cast<std::size_t>(l)] = abpr;
        p.b_bytes_per_row[static_cast<std::size_t>(l)] = bbpr;
        encode_rows(ll.A, ll.rank, ll.in, abpr,
                    p.a_data[static_cast<std::size_t>(l)],
                    p.a_scales[static_cast<std::size_t>(l)],
                    p.a_mins[static_cast<std::size_t>(l)], asym);
        encode_rows(ll.B, ll.out, ll.rank, bbpr,
                    p.b_data[static_cast<std::size_t>(l)],
                    p.b_scales[static_cast<std::size_t>(l)],
                    p.b_mins[static_cast<std::size_t>(l)], asym);
        st.rows += static_cast<std::uint64_t>(ll.rank + ll.out);
        st.weight_count += static_cast<std::uint64_t>(ll.A.size() + ll.B.size());
        st.packed_weight_bytes += p.a_data[static_cast<std::size_t>(l)].size() +
                                  p.b_data[static_cast<std::size_t>(l)].size();
        st.scale_bytes += static_cast<std::uint64_t>(ll.rank + ll.out) * 4u;
        if (asym)
            st.min_bytes += static_cast<std::uint64_t>(ll.rank + ll.out) * 4u;
    }
    st.total_bytes = st.header_bytes + st.packed_weight_bytes + st.scale_bytes +
                     st.min_bytes;
    p.stats = st;
    return p;
}

p2w1::Lora unpack_lora_bitpack(const PackedLora & p) {
    if (p.bits < 2 || p.bits > 8) throw std::invalid_argument("unpack lora bits");
    const int L = static_cast<int>(p.a_data.size());
    if (L <= 0 || p.b_data.size() != static_cast<std::size_t>(L) ||
        p.a_scales.size() != static_cast<std::size_t>(L) ||
        p.b_scales.size() != static_cast<std::size_t>(L))
        throw std::invalid_argument("unpack lora shape");
    const bool asym = p.mode == QuantMode::AsymmetricPerRow;
    const int sym_max = (1 << (p.bits - 1)) - 1;
    p2w1::Lora out;
    out.rank = p.model_rank;
    out.layers.resize(static_cast<std::size_t>(L));
    auto decode_rows = [&](const std::vector<std::uint8_t> & data, int rows,
                           int cols, int bpr, const std::vector<float> & scales,
                           const std::vector<float> & mins,
                           std::vector<double> & mat) {
        mat.assign(static_cast<std::size_t>(rows) * cols, 0.0);
        if (static_cast<int>(data.size()) < rows * bpr)
            throw std::invalid_argument("unpack lora data size");
        if (static_cast<int>(scales.size()) < rows)
            throw std::invalid_argument("unpack lora scale size");
        if (asym && static_cast<int>(mins.size()) < rows)
            throw std::invalid_argument("unpack lora min size");
        for (int r = 0; r < rows; ++r) {
            std::vector<std::uint32_t> codes;
            if (cols > 0)
                unpack_codes(&data[static_cast<std::size_t>(r * bpr)],
                             static_cast<std::size_t>(cols), p.bits, codes);
            const double scale = static_cast<double>(scales[static_cast<std::size_t>(r)]);
            const double mn = asym ? static_cast<double>(mins[static_cast<std::size_t>(r)]) : 0.0;
            for (int j = 0; j < cols; ++j) {
                const int code = static_cast<int>(codes[static_cast<std::size_t>(j)]);
                const double v = asym
                                     ? mn + static_cast<double>(code) * scale
                                     : static_cast<double>(code - sym_max) * scale;
                mat[static_cast<std::size_t>(r) * cols + j] = v;
            }
        }
    };
    for (int l = 0; l < L; ++l) {
        auto & ll = out.layers[static_cast<std::size_t>(l)];
        ll.in = p.layer_in[static_cast<std::size_t>(l)];
        ll.out = p.layer_out[static_cast<std::size_t>(l)];
        ll.rank = p.layer_rank[static_cast<std::size_t>(l)];
        decode_rows(p.a_data[static_cast<std::size_t>(l)], ll.rank, ll.in,
                    p.a_bytes_per_row[static_cast<std::size_t>(l)],
                    p.a_scales[static_cast<std::size_t>(l)],
                    p.a_mins[static_cast<std::size_t>(l)], ll.A);
        decode_rows(p.b_data[static_cast<std::size_t>(l)], ll.out, ll.rank,
                    p.b_bytes_per_row[static_cast<std::size_t>(l)],
                    p.b_scales[static_cast<std::size_t>(l)],
                    p.b_mins[static_cast<std::size_t>(l)], ll.B);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Codebooks
// ---------------------------------------------------------------------------
WeightCodebook fit_weight_codebook(const std::vector<double> & values, int bits,
                                   int iterations) {
    if (values.empty()) throw std::invalid_argument("codebook empty values");
    if (bits < 2 || bits > 8) throw std::invalid_argument("codebook bits");
    const int entries = 1 << bits;
    WeightCodebook cb;
    cb.bits = bits;
    cb.entries = entries;
    cb.centroids.assign(static_cast<std::size_t>(entries), 0.0f);
    std::vector<double> sorted = values;
    std::sort(sorted.begin(), sorted.end());
    const std::size_t n = sorted.size();
    for (int k = 0; k < entries; ++k) {
        const double pos = (static_cast<double>(k) + 0.5) / entries *
                           static_cast<double>(n - 1);
        const std::size_t lo = static_cast<std::size_t>(std::floor(pos));
        const std::size_t hi = static_cast<std::size_t>(std::ceil(pos));
        const double frac = pos - static_cast<double>(lo);
        cb.centroids[static_cast<std::size_t>(k)] =
            static_cast<float>(sorted[lo] * (1.0 - frac) + sorted[hi] * frac);
    }
    std::vector<int> assign(n, 0);
    for (int it = 0; it < std::max(0, iterations); ++it) {
        std::vector<double> sums(static_cast<std::size_t>(entries), 0.0);
        std::vector<int> counts(static_cast<std::size_t>(entries), 0);
        std::vector<double> dmin(n, 0.0);
        for (std::size_t i = 0; i < n; ++i) {
            int best = 0;
            double best_d = std::numeric_limits<double>::infinity();
            for (int k = 0; k < entries; ++k) {
                const double d = std::abs(values[i] -
                                          static_cast<double>(cb.centroids[static_cast<std::size_t>(k)]));
                if (d < best_d) { best_d = d; best = k; }
            }
            assign[i] = best;
            dmin[i] = best_d;
            sums[static_cast<std::size_t>(best)] += values[i];
            counts[static_cast<std::size_t>(best)]++;
        }
        for (int k = 0; k < entries; ++k) {
            if (counts[static_cast<std::size_t>(k)] > 0)
                cb.centroids[static_cast<std::size_t>(k)] =
                    static_cast<float>(sums[static_cast<std::size_t>(k)] /
                                       static_cast<double>(counts[static_cast<std::size_t>(k)]));
        }
        // Re-seed empty clusters with farthest points (deterministic).
        for (int k = 0; k < entries; ++k) {
            if (counts[static_cast<std::size_t>(k)] > 0) continue;
            std::size_t far = 0;
            double far_d = -1.0;
            for (std::size_t i = 0; i < n; ++i) {
                if (dmin[i] > far_d) { far_d = dmin[i]; far = i; }
            }
            cb.centroids[static_cast<std::size_t>(k)] =
                static_cast<float>(values[far]);
            dmin[far] = -1.0;
        }
    }
    std::sort(cb.centroids.begin(), cb.centroids.end());
    return cb;
}

std::uint64_t codebook_storage_bytes(const WeightCodebook & cb) noexcept {
    return 16u + static_cast<std::uint64_t>(cb.entries) * 4u;
}

PackedCodebookMlp pack_mlp_codebook_with_codebook(const p2w1::Mlp & m,
                                                  const WeightCodebook & cb,
                                                  bool include_codebook) {
    if (cb.bits < 2 || cb.bits > 8 ||
        cb.entries != (1 << cb.bits) ||
        cb.centroids.size() != static_cast<std::size_t>(cb.entries))
        throw std::invalid_argument("codebook shape");
    validate_shape(m);
    PackedCodebookMlp p;
    p.bits = cb.bits;
    p.sizes = m.sizes;
    p.act = m.act;
    p.codebook = cb;
    p.owns_codebook = include_codebook;
    const int L = static_cast<int>(m.layers.size());
    p.bytes_per_row.resize(static_cast<std::size_t>(L));
    p.data.resize(static_cast<std::size_t>(L));
    p.biases.resize(static_cast<std::size_t>(L));
    CodecStats st;
    st.bits = cb.bits;
    st.codebook = true;
    st.header_bytes = 32 + 16 * static_cast<std::uint64_t>(L);
    st.codebook_bytes = include_codebook ? codebook_storage_bytes(cb) : 0u;
    for (int l = 0; l < L; ++l) {
        const auto & layer = m.layers[static_cast<std::size_t>(l)];
        const int in = layer.in, out = layer.out;
        const int bpr = static_cast<int>(bytes_for_bits(static_cast<std::size_t>(in), cb.bits));
        p.bytes_per_row[static_cast<std::size_t>(l)] = bpr;
        p.data[static_cast<std::size_t>(l)].assign(
            static_cast<std::size_t>(out * bpr), 0);
        p.biases[static_cast<std::size_t>(l)].resize(static_cast<std::size_t>(out));
        for (int o = 0; o < out; ++o) {
            p.biases[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)] =
                static_cast<float>(layer.b[static_cast<std::size_t>(o)]);
            const double * w = &layer.W[static_cast<std::size_t>(o) * in];
            std::vector<std::uint32_t> codes(static_cast<std::size_t>(in), 0);
            for (int j = 0; j < in; ++j) {
                int best = 0;
                double best_d = std::numeric_limits<double>::infinity();
                for (int k = 0; k < cb.entries; ++k) {
                    const double d = std::abs(
                        w[j] - static_cast<double>(cb.centroids[static_cast<std::size_t>(k)]));
                    if (d < best_d) { best_d = d; best = k; }
                }
                codes[static_cast<std::size_t>(j)] =
                    static_cast<std::uint32_t>(best);
            }
            pack_codes(codes, cb.bits,
                       &p.data[static_cast<std::size_t>(l)]
                              [static_cast<std::size_t>(o * bpr)],
                       static_cast<std::size_t>(bpr));
        }
        st.rows += static_cast<std::uint64_t>(out);
        st.weight_count += static_cast<std::uint64_t>(in) * static_cast<std::uint64_t>(out);
        st.packed_weight_bytes +=
            static_cast<std::uint64_t>(out) * static_cast<std::uint64_t>(bpr);
        st.bias_bytes += static_cast<std::uint64_t>(out) * 4u;
    }
    st.total_bytes = st.header_bytes + st.packed_weight_bytes + st.bias_bytes +
                     st.codebook_bytes;
    p.stats = st;
    return p;
}

PackedCodebookMlp pack_mlp_codebook(const p2w1::Mlp & m, int bits) {
    validate_shape(m);
    std::vector<double> vals;
    for (const auto & layer : m.layers)
        for (double v : layer.W) vals.push_back(v);
    WeightCodebook cb = fit_weight_codebook(vals, bits);
    return pack_mlp_codebook_with_codebook(m, cb, true);
}

p2w1::Mlp unpack_mlp_codebook(const PackedCodebookMlp & p) {
    if (p.sizes.size() < 2 || p.sizes.size() != p.data.size() + 1)
        throw std::invalid_argument("unpack codebook shape");
    if (p.codebook.entries != (1 << p.bits) ||
        p.codebook.centroids.size() != static_cast<std::size_t>(p.codebook.entries))
        throw std::invalid_argument("unpack codebook table");
    const int L = static_cast<int>(p.data.size());
    p2w1::Mlp m;
    m.sizes = p.sizes;
    m.act = p.act;
    m.layers.resize(static_cast<std::size_t>(L));
    for (int l = 0; l < L; ++l) {
        const int in = m.sizes[static_cast<std::size_t>(l)];
        const int out = m.sizes[static_cast<std::size_t>(l + 1)];
        auto & layer = m.layers[static_cast<std::size_t>(l)];
        layer.in = in;
        layer.out = out;
        layer.W.assign(static_cast<std::size_t>(in) * out, 0.0);
        layer.b.assign(static_cast<std::size_t>(out), 0.0);
        const int bpr = p.bytes_per_row[static_cast<std::size_t>(l)];
        if (static_cast<int>(p.data[static_cast<std::size_t>(l)].size()) < out * bpr)
            throw std::invalid_argument("unpack codebook data size");
        for (int o = 0; o < out; ++o) {
            std::vector<std::uint32_t> codes;
            unpack_codes(&p.data[static_cast<std::size_t>(l)]
                                [static_cast<std::size_t>(o * bpr)],
                         static_cast<std::size_t>(in), p.bits, codes);
            for (int j = 0; j < in; ++j) {
                const std::uint32_t code = codes[static_cast<std::size_t>(j)];
                if (code >= static_cast<std::uint32_t>(p.codebook.entries))
                    throw std::invalid_argument("code out of codebook range");
                layer.W[static_cast<std::size_t>(o) * in + j] =
                    static_cast<double>(p.codebook.centroids[static_cast<std::size_t>(code)]);
            }
            layer.b[static_cast<std::size_t>(o)] =
                static_cast<double>(p.biases[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)]);
        }
    }
    return m;
}

// ---------------------------------------------------------------------------
// Sparse codec
// ---------------------------------------------------------------------------
PackedSparseMlp pack_mlp_sparse(const p2w1::Mlp & m, double prune_fraction,
                                int bits) {
    if (bits < 2 || bits > 8) throw std::invalid_argument("sparse bits");
    validate_shape(m);
    const double frac = std::min(1.0, std::max(0.0, prune_fraction));
    struct Entry {
        double absval;
        int layer;
        int o;
        int j;
    };
    std::vector<Entry> entries;
    for (std::size_t l = 0; l < m.layers.size(); ++l) {
        const auto & layer = m.layers[l];
        for (int o = 0; o < layer.out; ++o)
            for (int j = 0; j < layer.in; ++j)
                entries.push_back({std::abs(layer.W[static_cast<std::size_t>(o) * layer.in + j]),
                                   static_cast<int>(l), o, j});
    }
    const std::size_t total = entries.size();
    std::sort(entries.begin(), entries.end(), [](const Entry & a, const Entry & b) {
        if (a.absval != b.absval) return a.absval < b.absval;
        if (a.layer != b.layer) return a.layer < b.layer;
        if (a.o != b.o) return a.o < b.o;
        return a.j < b.j;
    });
    const std::size_t k = static_cast<std::size_t>(
        std::floor(frac * static_cast<double>(total)));
    const int L = static_cast<int>(m.layers.size());
    std::vector<std::vector<std::uint8_t>> pruned(
        static_cast<std::size_t>(L));
    for (int l = 0; l < L; ++l)
        pruned[static_cast<std::size_t>(l)].assign(
            m.layers[static_cast<std::size_t>(l)].W.size(), 0);
    for (std::size_t i = 0; i < k && i < entries.size(); ++i) {
        const auto & e = entries[i];
        const auto & layer = m.layers[static_cast<std::size_t>(e.layer)];
        pruned[static_cast<std::size_t>(e.layer)]
              [static_cast<std::size_t>(e.o) * layer.in + e.j] = 1;
    }
    PackedSparseMlp p;
    p.bits = bits;
    p.sizes = m.sizes;
    p.act = m.act;
    p.prune_fraction = frac;
    p.mask_bytes_per_row.resize(static_cast<std::size_t>(L));
    p.masks.resize(static_cast<std::size_t>(L));
    p.val_bytes_per_row.resize(static_cast<std::size_t>(L));
    p.data.resize(static_cast<std::size_t>(L));
    p.scales.resize(static_cast<std::size_t>(L));
    p.biases.resize(static_cast<std::size_t>(L));
    const int sym_max = (1 << (bits - 1)) - 1;
    CodecStats st;
    st.bits = bits;
    st.sparse = true;
    st.header_bytes = 32 + 16 * static_cast<std::uint64_t>(L);
    std::uint64_t nnz_total = 0;
    for (int l = 0; l < L; ++l) {
        const auto & layer = m.layers[static_cast<std::size_t>(l)];
        const int in = layer.in, out = layer.out;
        const int mbpr = (in + 7) / 8;
        p.mask_bytes_per_row[static_cast<std::size_t>(l)] = mbpr;
        p.masks[static_cast<std::size_t>(l)].assign(
            static_cast<std::size_t>(out * mbpr), 0);
        p.val_bytes_per_row[static_cast<std::size_t>(l)].assign(
            static_cast<std::size_t>(out), 0);
        p.scales[static_cast<std::size_t>(l)].assign(
            static_cast<std::size_t>(out), 0.0f);
        p.biases[static_cast<std::size_t>(l)].resize(static_cast<std::size_t>(out));
        std::vector<std::uint8_t> ldata;
        for (int o = 0; o < out; ++o) {
            p.biases[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)] =
                static_cast<float>(layer.b[static_cast<std::size_t>(o)]);
            std::vector<int> kept_cols;
            std::vector<double> kept_vals;
            for (int j = 0; j < in; ++j) {
                const std::size_t idx =
                    static_cast<std::size_t>(o) * in + j;
                const double v = layer.W[idx];
                if (pruned[static_cast<std::size_t>(l)][idx]) continue;
                if (v == 0.0) continue;
                kept_cols.push_back(j);
                kept_vals.push_back(v);
                std::uint8_t * maskrow =
                    &p.masks[static_cast<std::size_t>(l)]
                            [static_cast<std::size_t>(o * mbpr)];
                maskrow[j >> 3] |= static_cast<std::uint8_t>(1u << (j & 7));
            }
            const std::size_t nrow = kept_cols.size();
            nnz_total += static_cast<std::uint64_t>(nrow);
            double mx = 0.0;
            for (double v : kept_vals) mx = std::max(mx, std::abs(v));
            const double scale = mx > 0.0 ? mx / sym_max : 0.0;
            p.scales[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)] =
                static_cast<float>(scale);
            std::vector<std::uint32_t> codes(nrow, 0u);
            for (std::size_t q = 0; q < nrow; ++q) {
                long code = scale > 0.0 ? std::lround(kept_vals[q] / scale) : 0;
                code = std::max<long>(-sym_max, std::min<long>(sym_max, code));
                codes[q] = static_cast<std::uint32_t>(code + sym_max);
            }
            const int vbytes =
                static_cast<int>(bytes_for_bits(nrow, bits));
            p.val_bytes_per_row[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)] =
                vbytes;
            const std::size_t old_size = ldata.size();
            ldata.resize(old_size + static_cast<std::size_t>(vbytes), 0);
            if (vbytes > 0) {
                std::vector<std::uint8_t> tmp(static_cast<std::size_t>(vbytes));
                pack_codes(codes, bits, tmp.data(), tmp.size());
                std::copy(tmp.begin(), tmp.end(), ldata.begin() + static_cast<std::ptrdiff_t>(old_size));
            }
        }
        p.data[static_cast<std::size_t>(l)] = std::move(ldata);
        st.rows += static_cast<std::uint64_t>(out);
        st.weight_count += static_cast<std::uint64_t>(in) * out;
        st.mask_bytes += static_cast<std::uint64_t>(out) * mbpr;
        st.packed_weight_bytes += p.data[static_cast<std::size_t>(l)].size();
        st.scale_bytes += static_cast<std::uint64_t>(out) * 4u;
        st.bias_bytes += static_cast<std::uint64_t>(out) * 4u;
    }
    p.nnz = nnz_total;
    st.nnz = nnz_total;
    st.nonzero_fraction = total > 0
                              ? static_cast<double>(nnz_total) / static_cast<double>(total)
                              : 1.0;
    st.total_bytes = st.header_bytes + st.mask_bytes + st.packed_weight_bytes +
                     st.scale_bytes + st.bias_bytes;
    p.stats = st;
    return p;
}

p2w1::Mlp unpack_mlp_sparse(const PackedSparseMlp & p) {
    if (p.bits < 2 || p.bits > 8) throw std::invalid_argument("unpack sparse bits");
    if (p.sizes.size() < 2 || p.sizes.size() != p.masks.size() + 1)
        throw std::invalid_argument("unpack sparse shape");
    const int L = static_cast<int>(p.masks.size());
    const int sym_max = (1 << (p.bits - 1)) - 1;
    p2w1::Mlp m;
    m.sizes = p.sizes;
    m.act = p.act;
    m.layers.resize(static_cast<std::size_t>(L));
    for (int l = 0; l < L; ++l) {
        const int in = m.sizes[static_cast<std::size_t>(l)];
        const int out = m.sizes[static_cast<std::size_t>(l + 1)];
        auto & layer = m.layers[static_cast<std::size_t>(l)];
        layer.in = in;
        layer.out = out;
        layer.W.assign(static_cast<std::size_t>(in) * out, 0.0);
        layer.b.assign(static_cast<std::size_t>(out), 0.0);
        const int mbpr = p.mask_bytes_per_row[static_cast<std::size_t>(l)];
        if (static_cast<int>(p.masks[static_cast<std::size_t>(l)].size()) < out * mbpr)
            throw std::invalid_argument("unpack sparse mask size");
        std::size_t off = 0;
        for (int o = 0; o < out; ++o) {
            const std::uint8_t * maskrow =
                &p.masks[static_cast<std::size_t>(l)]
                        [static_cast<std::size_t>(o * mbpr)];
            std::vector<int> cols;
            for (int j = 0; j < in; ++j)
                if ((maskrow[j >> 3] >> (j & 7)) & 1u) cols.push_back(j);
            const int vbytes =
                p.val_bytes_per_row[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)];
            if (off + static_cast<std::size_t>(vbytes) >
                p.data[static_cast<std::size_t>(l)].size())
                throw std::invalid_argument("unpack sparse data size");
            std::vector<std::uint32_t> codes;
            if (vbytes > 0)
                unpack_codes(&p.data[static_cast<std::size_t>(l)][off],
                             cols.size(), p.bits, codes);
            off += static_cast<std::size_t>(vbytes);
            const double scale =
                static_cast<double>(p.scales[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)]);
            for (std::size_t q = 0; q < cols.size(); ++q) {
                const int code = static_cast<int>(codes[q]);
                const double v = static_cast<double>(code - sym_max) * scale;
                layer.W[static_cast<std::size_t>(o) * in +
                        static_cast<std::size_t>(cols[q])] = v;
            }
            layer.b[static_cast<std::size_t>(o)] =
                static_cast<double>(p.biases[static_cast<std::size_t>(l)][static_cast<std::size_t>(o)]);
        }
    }
    return m;
}

// ---------------------------------------------------------------------------
// Weighted multi-teacher targets
// ---------------------------------------------------------------------------
std::vector<std::vector<double>> multi_teacher_target_probs_T_weighted(
    const std::vector<p2w1::Mlp> & teachers,
    const std::vector<double> & weights,
    const std::vector<std::vector<double>> & features, double T) {
    if (teachers.empty()) return {};
    if (!weights.empty() && weights.size() != teachers.size())
        throw std::invalid_argument("teacher weight count mismatch");
    std::vector<double> w(teachers.size(), 1.0);
    if (!weights.empty()) w = weights;
    double wsum = 0.0;
    for (double v : w) {
        if (v < 0.0 || !std::isfinite(v))
            throw std::invalid_argument("teacher weight invalid");
        wsum += v;
    }
    if (wsum <= 0.0) throw std::invalid_argument("teacher weight sum <= 0");
    for (double & v : w) v /= wsum;
    if (T <= 0.0 || !std::isfinite(T))
        throw std::invalid_argument("teacher temperature invalid");
    std::vector<std::vector<double>> out(features.size());
    for (std::size_t n = 0; n < features.size(); ++n) {
        std::vector<double> acc;
        for (std::size_t ti = 0; ti < teachers.size(); ++ti) {
            auto z = p2w1::forward_logits(teachers[ti], features[n]);
            for (double & v : z) v /= T;
            auto p = p2w1::softmax(z);
            if (acc.empty()) acc.assign(p.size(), 0.0);
            if (p.size() != acc.size())
                throw std::invalid_argument("teacher class count mismatch");
            for (std::size_t k = 0; k < acc.size(); ++k)
                acc[k] += w[ti] * p[k];
        }
        double s = 0.0;
        for (double v : acc) s += v;
        if (s > 0.0)
            for (double & v : acc) v /= s;
        out[n] = std::move(acc);
    }
    return out;
}

} // namespace p2w3
} // namespace frontier
} // namespace cyber
