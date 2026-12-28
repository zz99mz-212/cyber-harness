// P2-AL1 Phase-2 R&D primitives: deterministic tiny-model trainer, uncertainty/
// diversity/coverage/curriculum/anti-active selectors, calibration metrics and
// curation-plan seam. See include/cyber/frontier_p2_active_learning.hpp.

#include "cyber/frontier_p2_active_learning.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <limits>
#include <numeric>
#include <sstream>
#include <utility>

namespace cyber {
namespace frontier {
namespace p2al {

namespace {

constexpr double kPi = 3.14159265358979323846;

std::string json_escape(const std::string& s) {
    std::string o = "\"";
    for (char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned>(static_cast<unsigned char>(c)));
                    o += buf;
                } else {
                    o.push_back(c);
                }
        }
    }
    o += "\"";
    return o;
}

std::vector<double> solve_centroid_mean(const std::vector<std::vector<double>>& X,
                                        const std::vector<int>& idx, int dim) {
    std::vector<double> c(static_cast<std::size_t>(dim), 0.0);
    if (idx.empty()) return c;
    for (int i : idx) {
        const auto& x = X[static_cast<std::size_t>(i)];
        for (int d = 0; d < dim && d < static_cast<int>(x.size()); ++d)
            c[static_cast<std::size_t>(d)] += x[static_cast<std::size_t>(d)];
    }
    for (double& v : c) v /= static_cast<double>(idx.size());
    return c;
}

std::vector<int> available_indices(const std::vector<bool>& labeled, int n) {
    std::vector<int> out;
    out.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i)
        if (i >= static_cast<int>(labeled.size()) || !labeled[static_cast<std::size_t>(i)])
            out.push_back(i);
    return out;
}

} // namespace

// ---------------------------------------------------------------------------
// Rng
// ---------------------------------------------------------------------------
Rng::Rng(std::uint64_t seed) : state(seed ? seed : 0x9E3779B97F4A7C15ULL) {}

std::uint64_t Rng::next() noexcept {
    std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double Rng::unit() noexcept {
    // 53-bit uniform in [0,1)
    return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0);
}

double Rng::normal() noexcept {
    double u1 = unit();
    double u2 = unit();
    if (u1 < 1e-300) u1 = 1e-300;
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(2.0 * kPi * u2);
}

// ---------------------------------------------------------------------------
// MLP
// ---------------------------------------------------------------------------
std::size_t mlp_param_count(const Mlp& m) noexcept {
    return m.W1.size() + m.b1.size() + m.W2.size() + m.b2.size();
}

double mlp_macs(const Mlp& m) noexcept {
    return 2.0 * static_cast<double>(m.din) * static_cast<double>(m.hidden) +
           2.0 * static_cast<double>(m.hidden) * static_cast<double>(m.classes);
}

Mlp make_mlp(int din, int hidden, int classes, std::uint64_t init_seed) {
    Mlp m;
    m.din = din;
    m.hidden = hidden;
    m.classes = classes;
    Rng rng(init_seed);
    m.W1.resize(static_cast<std::size_t>(hidden) * static_cast<std::size_t>(din));
    m.b1.assign(static_cast<std::size_t>(hidden), 0.0);
    m.W2.resize(static_cast<std::size_t>(classes) * static_cast<std::size_t>(hidden));
    m.b2.assign(static_cast<std::size_t>(classes), 0.0);
    const double s1 = std::sqrt(1.0 / static_cast<double>(std::max(1, din)));
    const double s2 = std::sqrt(1.0 / static_cast<double>(std::max(1, hidden)));
    for (double& v : m.W1) v = rng.normal() * s1;
    for (double& v : m.W2) v = rng.normal() * s2;
    return m;
}

ForwardResult mlp_forward(const Mlp& m, const std::vector<double>& x,
                          double temperature) {
    ForwardResult r;
    const int H = m.hidden;
    const int K = m.classes;
    r.hidden.assign(static_cast<std::size_t>(H), 0.0);
    r.logits.assign(static_cast<std::size_t>(K), 0.0);
    for (int j = 0; j < H; ++j) {
        double z = m.b1[static_cast<std::size_t>(j)];
        const std::size_t base = static_cast<std::size_t>(j) * static_cast<std::size_t>(m.din);
        const int lim = std::min(m.din, static_cast<int>(x.size()));
        for (int i = 0; i < lim; ++i)
            z += m.W1[base + static_cast<std::size_t>(i)] * x[static_cast<std::size_t>(i)];
        r.hidden[static_cast<std::size_t>(j)] = std::tanh(z);
    }
    for (int c = 0; c < K; ++c) {
        double z = m.b2[static_cast<std::size_t>(c)];
        const std::size_t base = static_cast<std::size_t>(c) * static_cast<std::size_t>(H);
        for (int j = 0; j < H; ++j)
            z += m.W2[base + static_cast<std::size_t>(j)] * r.hidden[static_cast<std::size_t>(j)];
        r.logits[static_cast<std::size_t>(c)] = z;
    }
    const double T = (temperature > 1e-9) ? temperature : 1.0;
    // Softmax for probabilities; logits returned raw (argmax invariant).
    double mx = -std::numeric_limits<double>::infinity();
    for (double v : r.logits) mx = std::max(mx, v / T);
    double sum = 0.0;
    r.probs.assign(static_cast<std::size_t>(K), 0.0);
    for (int c = 0; c < K; ++c) {
        double e = std::exp((r.logits[static_cast<std::size_t>(c)] / T) - mx);
        r.probs[static_cast<std::size_t>(c)] = e;
        sum += e;
    }
    if (!(sum > 0.0) || !std::isfinite(sum)) {
        const double u = 1.0 / static_cast<double>(std::max(1, K));
        std::fill(r.probs.begin(), r.probs.end(), u);
    } else {
        for (double& v : r.probs) v /= sum;
    }
    return r;
}

Mlp train_mlp(const LabeledSet& data, int din, int hidden, int classes,
              std::uint64_t init_seed, const TrainConfig& cfg) {
    Mlp m = make_mlp(din, hidden, classes, init_seed);
    const int N = static_cast<int>(data.X.size());
    if (N <= 0 || din <= 0 || hidden <= 0 || classes <= 0) return m;
    const int epochs = std::max(0, cfg.epochs);
    if (epochs == 0) return m;

    std::vector<double> norm_w(static_cast<std::size_t>(N), 1.0);
    double sum_w = 0.0;
    if (!data.weight.empty()) {
        for (int i = 0; i < N; ++i) {
            norm_w[static_cast<std::size_t>(i)] =
                (i < static_cast<int>(data.weight.size())) ? std::max(0.0, data.weight[static_cast<std::size_t>(i)]) : 1.0;
            sum_w += norm_w[static_cast<std::size_t>(i)];
        }
    } else {
        sum_w = static_cast<double>(N);
    }
    if (!(sum_w > 0.0)) return m;

    const std::size_t P = mlp_param_count(m);
    std::vector<double> m1(P, 0.0), v1(P, 0.0);
    // Parameter view order: W1, b1, W2, b2.
    const std::size_t nW1 = m.W1.size(), nb1 = m.b1.size(), nW2 = m.W2.size();
    auto offset_b1 = nW1;
    auto offset_W2 = offset_b1 + nb1;
    auto offset_b2 = offset_W2 + nW2;
    std::vector<double> g(P, 0.0);
    const double beta1 = 0.9, beta2 = 0.999, eps = 1e-8;

    for (int epoch = 1; epoch <= epochs; ++epoch) {
        std::fill(g.begin(), g.end(), 0.0);
        for (int i = 0; i < N; ++i) {
            const auto& x = data.X[static_cast<std::size_t>(i)];
            ForwardResult f = mlp_forward(m, x, 1.0);
            const double wt = norm_w[static_cast<std::size_t>(i)] / sum_w;
            const double ls = std::min(0.5, std::max(0.0, cfg.label_smoothing));
            const bool has_soft = !data.soft.empty() &&
                                  static_cast<std::size_t>(i) < data.soft.size() &&
                                  static_cast<int>(data.soft[static_cast<std::size_t>(i)].size()) == classes;
            const int y = (i < static_cast<int>(data.y.size())) ? data.y[static_cast<std::size_t>(i)] : 0;
            std::vector<double> dlogit(static_cast<std::size_t>(classes), 0.0);
            for (int c = 0; c < classes; ++c) {
                double q = 0.0;
                if (has_soft) {
                    q = std::max(0.0, data.soft[static_cast<std::size_t>(i)][static_cast<std::size_t>(c)]);
                } else {
                    q = (c == y ? 1.0 : 0.0);
                    q = (1.0 - ls) * q + ls / static_cast<double>(classes);
                }
                dlogit[static_cast<std::size_t>(c)] = (f.probs[static_cast<std::size_t>(c)] - q) * wt;
            }
            for (int c = 0; c < classes; ++c) {
                const double dl = dlogit[static_cast<std::size_t>(c)];
                g[offset_b2 + static_cast<std::size_t>(c)] += dl;
                const std::size_t row = static_cast<std::size_t>(c) * static_cast<std::size_t>(hidden);
                for (int j = 0; j < hidden; ++j)
                    g[offset_W2 + row + static_cast<std::size_t>(j)] +=
                        dl * f.hidden[static_cast<std::size_t>(j)];
            }
            std::vector<double> dh(static_cast<std::size_t>(hidden), 0.0);
            for (int j = 0; j < hidden; ++j) {
                double s = 0.0;
                for (int c = 0; c < classes; ++c)
                    s += m.W2[static_cast<std::size_t>(c) * static_cast<std::size_t>(hidden) +
                              static_cast<std::size_t>(j)] *
                         dlogit[static_cast<std::size_t>(c)];
                const double h = f.hidden[static_cast<std::size_t>(j)];
                dh[static_cast<std::size_t>(j)] = s * (1.0 - h * h);
            }
            for (int j = 0; j < hidden; ++j) {
                const double d = dh[static_cast<std::size_t>(j)];
                g[offset_b1 + static_cast<std::size_t>(j)] += d;
                const std::size_t row = static_cast<std::size_t>(j) * static_cast<std::size_t>(din);
                const int lim = std::min(din, static_cast<int>(x.size()));
                for (int k = 0; k < lim; ++k)
                    g[row + static_cast<std::size_t>(k)] += d * x[static_cast<std::size_t>(k)];
            }
        }
        // Weight decay on weight matrices only.
        if (cfg.weight_decay > 0.0) {
            for (std::size_t p = 0; p < nW1; ++p) g[p] += cfg.weight_decay * m.W1[p];
            for (std::size_t p = 0; p < nW2; ++p)
                g[offset_W2 + p] += cfg.weight_decay * m.W2[p];
        }
        const double bc1 = 1.0 - std::pow(beta1, epoch);
        const double bc2 = 1.0 - std::pow(beta2, epoch);
        for (std::size_t p = 0; p < P; ++p) {
            m1[p] = beta1 * m1[p] + (1.0 - beta1) * g[p];
            v1[p] = beta2 * v1[p] + (1.0 - beta2) * g[p] * g[p];
            const double mh = m1[p] / bc1;
            const double vh = v1[p] / bc2;
            double step = cfg.lr * mh / (std::sqrt(vh) + eps);
            if (!std::isfinite(step)) step = 0.0;
            if (p < nW1) m.W1[p] -= step;
            else if (p < offset_W2) m.b1[p - offset_b1] -= step;
            else if (p < offset_b2) m.W2[p - offset_W2] -= step;
            else m.b2[p - offset_b2] -= step;
        }
    }
    return m;
}

double fit_temperature(const Mlp& m, const std::vector<std::vector<double>>& X,
                       const std::vector<int>& y) {
    if (X.empty()) return 1.0;
    double best_T = 1.0;
    double best_nll = std::numeric_limits<double>::infinity();
    for (int gi = 0; gi <= 75; ++gi) {
        const double T = 0.25 + 0.05 * static_cast<double>(gi);
        double nll = 0.0;
        for (std::size_t i = 0; i < X.size(); ++i) {
            ForwardResult f = mlp_forward(m, X[i], T);
            const int yi = (i < y.size()) ? y[i] : 0;
            double p = 0.0;
            if (yi >= 0 && yi < static_cast<int>(f.probs.size()))
                p = f.probs[static_cast<std::size_t>(yi)];
            nll += -std::log(std::max(p, 1e-12));
        }
        nll /= static_cast<double>(X.size());
        if (nll < best_nll - 1e-12) {
            best_nll = nll;
            best_T = T;
        }
    }
    return best_T;
}

// ---------------------------------------------------------------------------
// Metrics and uncertainty
// ---------------------------------------------------------------------------
int argmax_of(const std::vector<double>& v) noexcept {
    int best = 0;
    for (int i = 1; i < static_cast<int>(v.size()); ++i)
        if (v[static_cast<std::size_t>(i)] > v[static_cast<std::size_t>(best)]) best = i;
    return best;
}

double softmax_ce(const std::vector<double>& probs, int label) noexcept {
    if (label < 0 || label >= static_cast<int>(probs.size())) return 12.0;
    return -std::log(std::max(probs[static_cast<std::size_t>(label)], 1e-12));
}

double predictive_entropy(const std::vector<double>& probs) noexcept {
    double h = 0.0;
    for (double p : probs) {
        if (p > 1e-15) h -= p * std::log(p);
    }
    return h;
}

double margin_score(const std::vector<double>& probs) noexcept {
    if (probs.size() < 2) return probs.empty() ? 0.0 : probs[0];
    double a = -1.0, b = -1.0;
    for (double p : probs) {
        if (p > a) {
            b = a;
            a = p;
        } else if (p > b) {
            b = p;
        }
    }
    return a - b;
}

double least_confidence(const std::vector<double>& probs) noexcept {
    double mx = 0.0;
    for (double p : probs) mx = std::max(mx, p);
    return 1.0 - mx;
}

EvalMetrics evaluate_mlp(const Mlp& m,
                         const std::vector<std::vector<double>>& X,
                         const std::vector<int>& y, double temperature) {
    EvalMetrics e;
    e.n = static_cast<int>(std::min(X.size(), y.size()));
    if (e.n == 0) return e;
    constexpr int kBins = 10;
    std::vector<int> bin_n(kBins, 0);
    std::vector<double> bin_conf(kBins, 0.0), bin_acc(kBins, 0.0);
    int correct = 0;
    double nll = 0.0, conf_sum = 0.0;
    for (int i = 0; i < e.n; ++i) {
        ForwardResult f = mlp_forward(m, X[static_cast<std::size_t>(i)], temperature);
        const int pred = argmax_of(f.probs);
        const int yi = y[static_cast<std::size_t>(i)];
        const bool ok = (pred == yi);
        if (ok) ++correct;
        const double p_y = (yi >= 0 && yi < static_cast<int>(f.probs.size()))
                               ? f.probs[static_cast<std::size_t>(yi)]
                               : 0.0;
        nll += -std::log(std::max(p_y, 1e-12));
        const double conf = f.probs[static_cast<std::size_t>(argmax_of(f.probs))];
        conf_sum += conf;
        int bin = static_cast<int>(conf * kBins);
        if (bin < 0) bin = 0;
        if (bin >= kBins) bin = kBins - 1;
        bin_n[static_cast<std::size_t>(bin)] += 1;
        bin_conf[static_cast<std::size_t>(bin)] += conf;
        bin_acc[static_cast<std::size_t>(bin)] += ok ? 1.0 : 0.0;
    }
    e.acc = static_cast<double>(correct) / static_cast<double>(e.n);
    e.nll = nll / static_cast<double>(e.n);
    e.mean_conf = conf_sum / static_cast<double>(e.n);
    double ece = 0.0;
    for (int b = 0; b < kBins; ++b) {
        if (bin_n[static_cast<std::size_t>(b)] == 0) continue;
        const double bn = static_cast<double>(bin_n[static_cast<std::size_t>(b)]);
        ece += (bn / static_cast<double>(e.n)) *
               std::fabs(bin_acc[static_cast<std::size_t>(b)] / bn -
                         bin_conf[static_cast<std::size_t>(b)] / bn);
    }
    e.ece = ece;
    return e;
}

double bald_score(const std::vector<std::vector<double>>& member_probs) noexcept {
    if (member_probs.empty()) return 0.0;
    const std::size_t E = member_probs.size();
    const std::size_t K = member_probs[0].size();
    if (K == 0) return 0.0;
    std::vector<double> mean(K, 0.0);
    double mean_h = 0.0;
    for (const auto& bp : member_probs) {
        std::vector<double> b(K, 0.0);
        for (std::size_t c = 0; c < K && c < bp.size(); ++c) b[c] = bp[c];
        mean_h += predictive_entropy(b);
        for (std::size_t c = 0; c < K; ++c) mean[c] += b[c] / static_cast<double>(E);
    }
    mean_h /= static_cast<double>(E);
    return std::max(0.0, predictive_entropy(mean) - mean_h);
}

std::vector<double> bald_scores(
    const std::vector<std::vector<std::vector<double>>>& ensemble_probs) {
    std::vector<double> out;
    if (ensemble_probs.empty()) return out;
    const std::size_t E = ensemble_probs.size();
    const std::size_t N = ensemble_probs[0].size();
    out.assign(N, 0.0);
    for (std::size_t i = 0; i < N; ++i) {
        std::vector<std::vector<double>> mp;
        mp.reserve(E);
        for (std::size_t e = 0; e < E; ++e) {
            if (i < ensemble_probs[e].size()) mp.push_back(ensemble_probs[e][i]);
        }
        out[i] = bald_score(mp);
    }
    return out;
}

double eer_proxy_score(const std::vector<double>& probs,
                       const std::vector<double>& hidden) noexcept {
    double var = 0.0;
    for (double p : probs) var += p * (1.0 - p);
    double norm2 = 0.0;
    for (double h : hidden) norm2 += h * h;
    const double leverage = norm2 / (1.0 + norm2);
    return var * leverage;
}

// ---------------------------------------------------------------------------
// Clustering / diversity
// ---------------------------------------------------------------------------
double euclid_sq(const std::vector<double>& a, const std::vector<double>& b) noexcept {
    const std::size_t n = std::min(a.size(), b.size());
    double s = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double d = a[i] - b[i];
        s += d * d;
    }
    return s;
}

KMeans kmeans_fit(const std::vector<std::vector<double>>& X, int k,
                  std::uint64_t seed, int iters) {
    KMeans out;
    const int n = static_cast<int>(X.size());
    if (n == 0) return out;
    const int dim = static_cast<int>(X[0].size());
    out.dim = dim;
    out.k = std::max(1, std::min(k, n));
    out.centers.assign(static_cast<std::size_t>(out.k), std::vector<double>(static_cast<std::size_t>(dim), 0.0));
    out.assignment.assign(static_cast<std::size_t>(n), 0);

    // Deterministic farthest-first init with seeded first center.
    Rng rng(seed);
    std::vector<bool> chosen(static_cast<std::size_t>(n), false);
    int first = static_cast<int>(rng.next() % static_cast<std::uint64_t>(n));
    out.centers[0] = X[static_cast<std::size_t>(first)];
    chosen[static_cast<std::size_t>(first)] = true;
    std::vector<double> min_d(static_cast<std::size_t>(n), std::numeric_limits<double>::infinity());
    for (int c = 1; c < out.k; ++c) {
        int best = 0;
        double best_d = -1.0;
        for (int i = 0; i < n; ++i) {
            if (chosen[static_cast<std::size_t>(i)]) continue;
            double d = euclid_sq(X[static_cast<std::size_t>(i)], out.centers[static_cast<std::size_t>(c - 1)]);
            min_d[static_cast<std::size_t>(i)] = std::min(min_d[static_cast<std::size_t>(i)], d);
            if (min_d[static_cast<std::size_t>(i)] > best_d) {
                best_d = min_d[static_cast<std::size_t>(i)];
                best = i;
            }
        }
        out.centers[static_cast<std::size_t>(c)] = X[static_cast<std::size_t>(best)];
        chosen[static_cast<std::size_t>(best)] = true;
    }

    auto assign_all = [&]() {
        for (int i = 0; i < n; ++i) {
            int best = 0;
            double bd = std::numeric_limits<double>::infinity();
            for (int c = 0; c < out.k; ++c) {
                double d = euclid_sq(X[static_cast<std::size_t>(i)], out.centers[static_cast<std::size_t>(c)]);
                if (d < bd - 1e-15) {
                    bd = d;
                    best = c;
                }
            }
            out.assignment[static_cast<std::size_t>(i)] = best;
        }
    };

    const int max_iters = std::max(1, iters);
    for (int it = 0; it < max_iters; ++it) {
        assign_all();
        std::vector<std::vector<double>> sum(static_cast<std::size_t>(out.k),
                                             std::vector<double>(static_cast<std::size_t>(dim), 0.0));
        std::vector<int> cnt(static_cast<std::size_t>(out.k), 0);
        for (int i = 0; i < n; ++i) {
            const int c = out.assignment[static_cast<std::size_t>(i)];
            cnt[static_cast<std::size_t>(c)] += 1;
            for (int d = 0; d < dim; ++d)
                sum[static_cast<std::size_t>(c)][static_cast<std::size_t>(d)] +=
                    X[static_cast<std::size_t>(i)][static_cast<std::size_t>(d)];
        }
        // Handle empty clusters by moving to the point farthest from its center.
        for (int c = 0; c < out.k; ++c) {
            if (cnt[static_cast<std::size_t>(c)] > 0) {
                for (int d = 0; d < dim; ++d)
                    out.centers[static_cast<std::size_t>(c)][static_cast<std::size_t>(d)] =
                        sum[static_cast<std::size_t>(c)][static_cast<std::size_t>(d)] /
                        static_cast<double>(cnt[static_cast<std::size_t>(c)]);
            } else {
                int far = 0;
                double fd = -1.0;
                for (int i = 0; i < n; ++i) {
                    double d = euclid_sq(X[static_cast<std::size_t>(i)],
                                         out.centers[static_cast<std::size_t>(out.assignment[static_cast<std::size_t>(i)])]);
                    if (d > fd) {
                        fd = d;
                        far = i;
                    }
                }
                out.centers[static_cast<std::size_t>(c)] = X[static_cast<std::size_t>(far)];
            }
        }
    }
    assign_all();
    return out;
}

void shuffle_indices(std::vector<int>& indices, Rng& rng) {
    for (std::size_t i = indices.size(); i > 1; --i) {
        const std::size_t j = static_cast<std::size_t>(rng.next() % static_cast<std::uint64_t>(i));
        std::swap(indices[i - 1], indices[j]);
    }
}

std::vector<int> coreset_ranking(const std::vector<std::vector<double>>& X,
                                 const std::vector<bool>& available,
                                 const std::vector<int>& seed_indices) {
    const int n = static_cast<int>(X.size());
    std::vector<int> avail;
    avail.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i)
        if (i >= static_cast<int>(available.size()) || available[static_cast<std::size_t>(i)])
            avail.push_back(i);
    std::vector<int> ranking;
    if (avail.empty()) return ranking;
    const int dim = static_cast<int>(X[0].size());
    std::vector<double> min_d(static_cast<std::size_t>(n), std::numeric_limits<double>::infinity());
    std::vector<bool> is_seed(static_cast<std::size_t>(n), false);
    int seed_count = 0;
    for (int s : seed_indices) {
        if (s < 0 || s >= n) continue;
        if (!is_seed[static_cast<std::size_t>(s)]) {
            is_seed[static_cast<std::size_t>(s)] = true;
            ++seed_count;
        }
    }
    if (seed_count > 0) {
        for (int i : avail) {
            double best = std::numeric_limits<double>::infinity();
            for (int s : seed_indices) {
                if (s < 0 || s >= n) continue;
                best = std::min(best, euclid_sq(X[static_cast<std::size_t>(i)], X[static_cast<std::size_t>(s)]));
            }
            min_d[static_cast<std::size_t>(i)] = best;
        }
    } else {
        const std::vector<double> center = solve_centroid_mean(X, avail, dim);
        for (int i : avail)
            min_d[static_cast<std::size_t>(i)] = euclid_sq(X[static_cast<std::size_t>(i)], center);
    }
    std::vector<bool> used(static_cast<std::size_t>(n), false);
    for (int step = 0; step < static_cast<int>(avail.size()); ++step) {
        int best = -1;
        double best_d = -1.0;
        for (int i : avail) {
            if (used[static_cast<std::size_t>(i)]) continue;
            if (min_d[static_cast<std::size_t>(i)] > best_d + 1e-15) {
                best_d = min_d[static_cast<std::size_t>(i)];
                best = i;
            }
        }
        if (best < 0) break;
        used[static_cast<std::size_t>(best)] = true;
        ranking.push_back(best);
        for (int i : avail) {
            if (used[static_cast<std::size_t>(i)]) continue;
            const double d = euclid_sq(X[static_cast<std::size_t>(i)], X[static_cast<std::size_t>(best)]);
            if (d < min_d[static_cast<std::size_t>(i)]) min_d[static_cast<std::size_t>(i)] = d;
        }
    }
    return ranking;
}

// ---------------------------------------------------------------------------
// Selectors
// ---------------------------------------------------------------------------
const char* selector_name(Selector sel) noexcept {
    switch (sel) {
        case Selector::Random: return "random";
        case Selector::Uniform: return "uniform";
        case Selector::Stratified: return "stratified";
        case Selector::UncertaintyEntropy: return "uncertainty_entropy";
        case Selector::UncertaintyMargin: return "uncertainty_margin";
        case Selector::LeastConfidence: return "least_confidence";
        case Selector::DiversityCoreset: return "diversity_coreset";
        case Selector::DiversityCluster: return "diversity_cluster";
        case Selector::ExpectedErrorReductionProxy: return "expected_error_reduction_proxy";
        case Selector::BaldEnsemble: return "bald_ensemble";
        case Selector::CurriculumEasyFirst: return "curriculum_easy_first";
        case Selector::CurriculumHardFirst: return "curriculum_hard_first";
        case Selector::CurriculumEasyToHard: return "curriculum_easy_to_hard";
        case Selector::DataPruning: return "data_pruning";
        case Selector::ClassBalanced: return "class_balanced";
        case Selector::SelfTrainVerified: return "self_train_verified";
        case Selector::SelfTrainUnverified: return "self_train_unverified";
        case Selector::SelfTrainVerifiedRandom: return "self_train_verified_random";
        case Selector::NoReplay: return "no_replay";
        case Selector::WorstCase: return "worst_case";
        case Selector::ShuffledLabels: return "shuffled_labels";
        case Selector::KdTeacherSoft: return "kd_teacher_soft";
        case Selector::OracleUtility: return "oracle_utility";
    }
    return "unknown";
}

bool parse_selector(const std::string& name, Selector& out) noexcept {
    for (int i = 0; i <= static_cast<int>(Selector::OracleUtility); ++i) {
        Selector s = static_cast<Selector>(i);
        if (name == selector_name(s)) {
            out = s;
            return true;
        }
    }
    return false;
}

bool selector_is_reference(Selector sel) noexcept {
    return sel == Selector::OracleUtility;
}

bool selector_is_control(Selector sel) noexcept {
    return sel == Selector::Random || sel == Selector::Uniform ||
           sel == Selector::Stratified || sel == Selector::WorstCase ||
           sel == Selector::ShuffledLabels;
}

std::vector<int> greedy_fill(const std::vector<int>& ranking,
                             const std::vector<bool>& labeled,
                             const std::vector<double>& token_cost,
                             int max_items, double max_tokens) {
    std::vector<int> selected;
    if (max_items <= 0 || max_tokens <= 0.0) return selected;
    std::vector<bool> picked(labeled.size(), false);
    double tokens = 0.0;
    for (int idx : ranking) {
        if (static_cast<int>(selected.size()) >= max_items) break;
        if (idx < 0) continue;
        if (idx < static_cast<int>(labeled.size()) && labeled[static_cast<std::size_t>(idx)]) continue;
        if (idx < static_cast<int>(picked.size())) {
            if (picked[static_cast<std::size_t>(idx)]) continue;
            picked[static_cast<std::size_t>(idx)] = true;
        }
        const double tc = (idx < static_cast<int>(token_cost.size()))
                              ? std::max(0.0, token_cost[static_cast<std::size_t>(idx)])
                              : 1.0;
        if (tokens + tc > max_tokens + 1e-9) continue;
        selected.push_back(idx);
        tokens += tc;
    }
    return selected;
}

namespace {

std::vector<int> sort_by_score(const std::vector<int>& avail,
                               const std::vector<double>& score, bool descending) {
    std::vector<int> out = avail;
    std::sort(out.begin(), out.end(), [&](int a, int b) {
        const double sa = (a >= 0 && a < static_cast<int>(score.size())) ? score[static_cast<std::size_t>(a)] : 0.0;
        const double sb = (b >= 0 && b < static_cast<int>(score.size())) ? score[static_cast<std::size_t>(b)] : 0.0;
        if (sa == sb) return a < b;
        return descending ? (sa > sb) : (sa < sb);
    });
    return out;
}

std::vector<int> round_robin_groups(const std::vector<std::vector<int>>& groups) {
    std::vector<int> out;
    std::size_t max_len = 0;
    for (const auto& g : groups) max_len = std::max(max_len, g.size());
    for (std::size_t k = 0; k < max_len; ++k) {
        for (const auto& g : groups) {
            if (k < g.size()) out.push_back(g[k]);
        }
    }
    return out;
}

} // namespace

std::vector<int> select_indices(Selector sel, const SelectionInput& in) {
    const int N = in.n_pool;
    if (N <= 0 || in.max_items <= 0 || in.max_tokens <= 0.0) return {};
    if (in.labeled == nullptr || in.token_cost == nullptr || in.rng == nullptr) return {};
    if (in.model_probs == nullptr && sel != Selector::Random && sel != Selector::Uniform &&
        sel != Selector::DiversityCoreset && sel != Selector::SelfTrainVerifiedRandom) {
        return {};
    }
    if (sel == Selector::OracleUtility) return {}; // computed separately by sealed driver
    const std::vector<int> avail = available_indices(*in.labeled, N);
    if (avail.empty()) return {};
    const auto& labeled = *in.labeled;
    const auto& tc = *in.token_cost;
    const int K = in.classes;

    auto probs_of = [&](int i) -> const std::vector<double>& {
        static const std::vector<double> zero;
        if (i < 0 || i >= static_cast<int>(in.model_probs->size())) return zero;
        return (*in.model_probs)[static_cast<std::size_t>(i)];
    };
    auto pred_of = [&](int i) -> int {
        if (in.predicted_class && i < static_cast<int>(in.predicted_class->size()))
            return (*in.predicted_class)[static_cast<std::size_t>(i)];
        return argmax_of(probs_of(i));
    };
    auto cluster_of = [&](int i) -> int {
        if (in.cluster_id && i < static_cast<int>(in.cluster_id->size()))
            return (*in.cluster_id)[static_cast<std::size_t>(i)];
        return pred_of(i);
    };

    std::vector<int> ranking;
    switch (sel) {
        case Selector::Random:
        case Selector::SelfTrainVerifiedRandom: {
            ranking = avail;
            shuffle_indices(ranking, *in.rng);
            break;
        }
        case Selector::Uniform: {
            std::vector<int> sorted = avail;
            std::sort(sorted.begin(), sorted.end());
            const int m = static_cast<int>(sorted.size());
            const int k = std::min(in.max_items, m);
            std::vector<bool> used(static_cast<std::size_t>(m), false);
            for (int t = 0; t < k; ++t) {
                int idx = (m <= 1) ? 0 : static_cast<int>((static_cast<long long>(t) * (m - 1)) / std::max(1, k - 1));
                while (idx < m && used[static_cast<std::size_t>(idx)]) ++idx;
                if (idx >= m) {
                    idx = 0;
                    while (idx < m && used[static_cast<std::size_t>(idx)]) ++idx;
                }
                if (idx >= m) break;
                used[static_cast<std::size_t>(idx)] = true;
                ranking.push_back(sorted[static_cast<std::size_t>(idx)]);
            }
            // Append remaining sorted items not already ranked (token-budget fallback).
            std::vector<bool> in_rank(static_cast<std::size_t>(N), false);
            for (int idx : ranking) in_rank[static_cast<std::size_t>(idx)] = true;
            for (int idx : sorted)
                if (!in_rank[static_cast<std::size_t>(idx)]) ranking.push_back(idx);
            break;
        }
        case Selector::Stratified: {
            int max_c = 0;
            for (int i : avail) max_c = std::max(max_c, cluster_of(i) + 1);
            std::vector<std::vector<int>> groups(static_cast<std::size_t>(std::max(1, max_c)));
            for (int i : avail) groups[static_cast<std::size_t>(std::max(0, cluster_of(i)))].push_back(i);
            for (auto& g : groups) shuffle_indices(g, *in.rng);
            ranking = round_robin_groups(groups);
            break;
        }
        case Selector::UncertaintyEntropy:
        case Selector::SelfTrainVerified:
        case Selector::SelfTrainUnverified:
        case Selector::NoReplay:
        case Selector::ShuffledLabels:
        case Selector::KdTeacherSoft: {
            std::vector<double> score(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) score[static_cast<std::size_t>(i)] = predictive_entropy(probs_of(i));
            ranking = sort_by_score(avail, score, true);
            break;
        }
        case Selector::UncertaintyMargin: {
            std::vector<double> score(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) score[static_cast<std::size_t>(i)] = margin_score(probs_of(i));
            ranking = sort_by_score(avail, score, false);
            break;
        }
        case Selector::LeastConfidence: {
            std::vector<double> score(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) score[static_cast<std::size_t>(i)] = least_confidence(probs_of(i));
            ranking = sort_by_score(avail, score, true);
            break;
        }
        case Selector::DiversityCoreset: {
            if (in.features == nullptr) return {};
            std::vector<bool> av(static_cast<std::size_t>(N), false);
            for (int i : avail) av[static_cast<std::size_t>(i)] = true;
            std::vector<int> seeds;
            for (int i = 0; i < N; ++i)
                if (i < static_cast<int>(labeled.size()) && labeled[static_cast<std::size_t>(i)])
                    seeds.push_back(i);
            ranking = coreset_ranking(*in.features, av, seeds);
            break;
        }
        case Selector::DiversityCluster: {
            if (in.features == nullptr) return {};
            int max_c = 0;
            for (int i = 0; i < N; ++i) max_c = std::max(max_c, cluster_of(i) + 1);
            std::vector<std::vector<int>> groups(static_cast<std::size_t>(std::max(1, max_c)));
            for (int i : avail) groups[static_cast<std::size_t>(std::max(0, cluster_of(i)))].push_back(i);
            for (auto& g : groups) {
                if (g.empty()) continue;
                std::vector<double> centroid = solve_centroid_mean(*in.features, g, static_cast<int>((*in.features)[0].size()));
                std::sort(g.begin(), g.end(), [&](int a, int b) {
                    const double da = euclid_sq((*in.features)[static_cast<std::size_t>(a)], centroid);
                    const double db = euclid_sq((*in.features)[static_cast<std::size_t>(b)], centroid);
                    if (da == db) return a < b;
                    return da < db;
                });
            }
            ranking = round_robin_groups(groups);
            break;
        }
        case Selector::ExpectedErrorReductionProxy: {
            std::vector<double> score(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) {
                std::vector<double> h;
                if (in.model_hidden && i < static_cast<int>(in.model_hidden->size()))
                    h = (*in.model_hidden)[static_cast<std::size_t>(i)];
                else
                    h = {1.0};
                score[static_cast<std::size_t>(i)] = eer_proxy_score(probs_of(i), h);
            }
            ranking = sort_by_score(avail, score, true);
            break;
        }
        case Selector::BaldEnsemble: {
            if (in.ensemble_probs == nullptr || in.ensemble_probs->empty()) {
                std::vector<double> score(static_cast<std::size_t>(N), 0.0);
                for (int i : avail) score[static_cast<std::size_t>(i)] = predictive_entropy(probs_of(i));
                ranking = sort_by_score(avail, score, true);
                break;
            }
            std::vector<double> mi = bald_scores(*in.ensemble_probs);
            ranking = sort_by_score(avail, mi, true);
            break;
        }
        case Selector::CurriculumEasyFirst:
        case Selector::CurriculumHardFirst:
        case Selector::CurriculumEasyToHard: {
            std::vector<double> diff(static_cast<std::size_t>(N), 0.0);
            for (int i = 0; i < N; ++i) {
                if (in.difficulty && i < static_cast<int>(in.difficulty->size()))
                    diff[static_cast<std::size_t>(i)] = (*in.difficulty)[static_cast<std::size_t>(i)];
                else
                    diff[static_cast<std::size_t>(i)] = predictive_entropy(probs_of(i));
            }
            if (sel == Selector::CurriculumEasyFirst) {
                ranking = sort_by_score(avail, diff, false);
            } else if (sel == Selector::CurriculumHardFirst) {
                ranking = sort_by_score(avail, diff, true);
            } else {
                std::vector<int> by_easy = sort_by_score(avail, diff, false);
                const int m = static_cast<int>(by_easy.size());
                const int R = std::max(1, in.total_rounds);
                const int r = std::max(0, std::min(in.round, R - 1));
                const int lo = (m * r) / R;
                const int hi = (m * (r + 1)) / R;
                std::vector<int> band;
                for (int j = lo; j < hi && j < m; ++j) band.push_back(by_easy[static_cast<std::size_t>(j)]);
                shuffle_indices(band, *in.rng);
                ranking = band;
                // Fill remainder with the rest in easy->hard order starting at hi then wrap.
                for (int j = hi; j < m; ++j) ranking.push_back(by_easy[static_cast<std::size_t>(j)]);
                for (int j = 0; j < lo && j < m; ++j) ranking.push_back(by_easy[static_cast<std::size_t>(j)]);
                std::vector<bool> seen(static_cast<std::size_t>(N), false);
                std::vector<int> uniq;
                for (int idx : ranking) {
                    if (idx < 0 || idx >= N || seen[static_cast<std::size_t>(idx)]) continue;
                    seen[static_cast<std::size_t>(idx)] = true;
                    uniq.push_back(idx);
                }
                ranking = std::move(uniq);
            }
            break;
        }
        case Selector::DataPruning: {
            if (in.features == nullptr) return {};
            std::vector<double> margins(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) margins[static_cast<std::size_t>(i)] = margin_score(probs_of(i));
            std::vector<double> vals;
            vals.reserve(avail.size());
            for (int i : avail) vals.push_back(margins[static_cast<std::size_t>(i)]);
            std::sort(vals.begin(), vals.end());
            const double median = vals.empty() ? 0.0 : vals[vals.size() / 2];
            std::vector<bool> clean_av(static_cast<std::size_t>(N), false);
            std::vector<int> clean, ambiguous;
            for (int i : avail) {
                if (margins[static_cast<std::size_t>(i)] >= median - 1e-15) {
                    clean_av[static_cast<std::size_t>(i)] = true;
                    clean.push_back(i);
                } else {
                    ambiguous.push_back(i);
                }
            }
            std::vector<int> seeds;
            for (int i = 0; i < N; ++i)
                if (i < static_cast<int>(labeled.size()) && labeled[static_cast<std::size_t>(i)])
                    seeds.push_back(i);
            std::vector<int> core = coreset_ranking(*in.features, clean_av, seeds);
            std::vector<int> clean_margin = sort_by_score(clean, margins, true);
            std::vector<int> amb_margin = sort_by_score(ambiguous, margins, true);
            ranking = core;
            ranking.insert(ranking.end(), clean_margin.begin(), clean_margin.end());
            ranking.insert(ranking.end(), amb_margin.begin(), amb_margin.end());
            break;
        }
        case Selector::ClassBalanced: {
            std::vector<std::vector<int>> groups(static_cast<std::size_t>(std::max(1, K)));
            std::vector<double> ent(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) {
                ent[static_cast<std::size_t>(i)] = predictive_entropy(probs_of(i));
                int p = pred_of(i);
                p = std::max(0, std::min(K - 1, p));
                groups[static_cast<std::size_t>(p)].push_back(i);
            }
            for (auto& g : groups) g = sort_by_score(g, ent, true);
            ranking = round_robin_groups(groups);
            break;
        }
        case Selector::WorstCase: {
            std::vector<int> counts(static_cast<std::size_t>(std::max(1, K)), 0);
            for (int i : avail) {
                int p = std::max(0, std::min(K - 1, pred_of(i)));
                counts[static_cast<std::size_t>(p)] += 1;
            }
            int majority = 0;
            for (int c = 1; c < K; ++c)
                if (counts[static_cast<std::size_t>(c)] > counts[static_cast<std::size_t>(majority)])
                    majority = c;
            std::vector<double> conf(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) {
                double mx = 0.0;
                for (double p : probs_of(i)) mx = std::max(mx, p);
                conf[static_cast<std::size_t>(i)] = mx;
            }
            std::vector<int> maj_group, rest;
            for (int i : avail) {
                if (pred_of(i) == majority) maj_group.push_back(i);
                else rest.push_back(i);
            }
            maj_group = sort_by_score(maj_group, conf, true);
            rest = sort_by_score(rest, conf, true);
            ranking = maj_group;
            ranking.insert(ranking.end(), rest.begin(), rest.end());
            break;
        }
        case Selector::OracleUtility:
            return {};
    }
    return greedy_fill(ranking, labeled, tc, in.max_items, in.max_tokens);
}

// ---------------------------------------------------------------------------
// Curation plan
// ---------------------------------------------------------------------------
bool is_sha256_hex(const std::string& s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

std::string CurationPlan::to_json() const {
    std::ostringstream o;
    o << "{\"label_queries\":" << label_queries
      << ",\"max_queries\":" << max_queries
      << ",\"max_tokens\":" << max_tokens
      << ",\"policy\":" << json_escape(policy)
      << ",\"rows\":[";
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        if (i) o << ",";
        o << "{\"item_id\":" << json_escape(r.item_id)
          << ",\"reason\":" << json_escape(r.reason)
          << ",\"round\":" << r.round
          << ",\"source_sha256\":" << json_escape(r.source_sha256)
          << ",\"token_cost\":" << r.token_cost << "}";
    }
    o << "],\"state\":" << json_escape(state)
      << ",\"total_tokens\":" << total_tokens << "}";
    return o.str();
}

CurationPlan build_curation_plan(const std::string& policy,
                                 const std::vector<CurationRow>& rows,
                                 int max_queries, double max_tokens) {
    CurationPlan p;
    p.policy = policy;
    p.max_queries = max_queries;
    p.max_tokens = max_tokens;
    p.rows = rows;
    p.label_queries = static_cast<int>(rows.size());
    bool bad_row = false, bad_sha = false, dup = false;
    double tokens = 0.0;
    std::vector<std::string> seen;
    for (const auto& r : rows) {
        if (r.item_id.empty() || r.reason.empty() || !std::isfinite(r.token_cost) || r.token_cost < 0.0) {
            bad_row = true;
            continue;
        }
        if (!is_sha256_hex(r.source_sha256)) bad_sha = true;
        for (const auto& s : seen)
            if (s == r.item_id) dup = true;
        seen.push_back(r.item_id);
        tokens += r.token_cost;
    }
    p.total_tokens = tokens;
    if (bad_row) p.state = "RED:invalid-row";
    else if (bad_sha) p.state = "RED:invalid-sha256";
    else if (dup) p.state = "RED:duplicate-item";
    else if (rows.empty()) p.state = "NODATA:empty-selection";
    else if (p.label_queries > max_queries || tokens > max_tokens + 1e-9)
        p.state = "RED:budget-exceeded";
    else p.state = "PASS:curation-plan";
    return p;
}

} // namespace p2al
} // namespace frontier
} // namespace cyber
