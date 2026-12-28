// P2-AL2 Phase-2 R&D primitives: extended selectors, alternative tiny
// student models (linear, embedding-centroid, tiny transformer) and
// generic evaluation. Deterministic classical CPU arithmetic only.

#include "cyber/frontier_p2_active_learning2.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace cyber {
namespace frontier {
namespace p2al2 {

namespace {

using p2al::argmax_of;
using p2al::euclid_sq;
using p2al::greedy_fill;
using p2al::margin_score;
using p2al::predictive_entropy;

std::vector<double> softmax_from_logits(std::vector<double> logits, double temperature) {
    const double T = (temperature > 1e-9) ? temperature : 1.0;
    double mx = -std::numeric_limits<double>::infinity();
    for (double v : logits) mx = std::max(mx, v / T);
    double sum = 0.0;
    std::vector<double> probs(logits.size(), 0.0);
    for (std::size_t c = 0; c < logits.size(); ++c) {
        double e = std::exp(logits[c] / T - mx);
        probs[c] = e;
        sum += e;
    }
    if (sum > 0.0)
        for (double& p : probs) p /= sum;
    else if (!probs.empty())
        probs[0] = 1.0;
    return probs;
}

std::vector<int> available_of(const std::vector<bool>& labeled, int n) {
    std::vector<int> avail;
    avail.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i)
        if (i >= static_cast<int>(labeled.size()) || !labeled[static_cast<std::size_t>(i)])
            avail.push_back(i);
    return avail;
}

std::vector<int> sorted_by_score(const std::vector<int>& avail,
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

std::vector<double> initial_min_dist(const std::vector<std::vector<double>>& X,
                                     const std::vector<int>& avail,
                                     const std::vector<int>& seeds) {
    const int n = static_cast<int>(X.size());
    std::vector<double> min_d(static_cast<std::size_t>(n), std::numeric_limits<double>::infinity());
    bool have_seed = false;
    for (int s : seeds) {
        if (s < 0 || s >= n) continue;
        have_seed = true;
        for (int i : avail)
            min_d[static_cast<std::size_t>(i)] =
                std::min(min_d[static_cast<std::size_t>(i)],
                         euclid_sq(X[static_cast<std::size_t>(i)], X[static_cast<std::size_t>(s)]));
    }
    if (!have_seed && !avail.empty()) {
        const int dim = static_cast<int>(X[static_cast<std::size_t>(avail[0])].size());
        std::vector<double> center(static_cast<std::size_t>(dim), 0.0);
        for (int i : avail)
            for (int d = 0; d < dim; ++d)
                center[static_cast<std::size_t>(d)] += X[static_cast<std::size_t>(i)][static_cast<std::size_t>(d)];
        for (double& v : center) v /= static_cast<double>(avail.size());
        for (int i : avail)
            min_d[static_cast<std::size_t>(i)] =
                euclid_sq(X[static_cast<std::size_t>(i)], center);
    } else if (!have_seed) {
        for (int i : avail) min_d[static_cast<std::size_t>(i)] = 0.0;
    }
    return min_d;
}

void update_min_dist(const std::vector<std::vector<double>>& X,
                     std::vector<double>& min_d, int chosen, int n) {
    for (int i = 0; i < n; ++i) {
        if (i == chosen) continue;
        const double d = euclid_sq(X[static_cast<std::size_t>(i)],
                                   X[static_cast<std::size_t>(chosen)]);
        if (d < min_d[static_cast<std::size_t>(i)])
            min_d[static_cast<std::size_t>(i)] = d;
    }
}

std::vector<int> seeds_from_labeled(const p2al::SelectionInput& in) {
    std::vector<int> seeds;
    if (in.labeled == nullptr) return seeds;
    const int n = std::min(in.n_pool, static_cast<int>(in.labeled->size()));
    for (int i = 0; i < n; ++i)
        if ((*in.labeled)[static_cast<std::size_t>(i)]) seeds.push_back(i);
    return seeds;
}

std::vector<double> probs_of(const p2al::SelectionInput& in, int i) {
    if (in.model_probs && i >= 0 && i < static_cast<int>(in.model_probs->size()))
        return (*in.model_probs)[static_cast<std::size_t>(i)];
    return {};
}

double entropy_of(const p2al::SelectionInput& in, int i) {
    auto p = probs_of(in, i);
    if (p.empty()) return 0.0;
    return predictive_entropy(p);
}

double margin_of(const p2al::SelectionInput& in, int i) {
    auto p = probs_of(in, i);
    if (p.empty()) return 0.0;
    return margin_score(p);
}

int pred_of(const p2al::SelectionInput& in, int i) {
    if (in.predicted_class && i >= 0 && i < static_cast<int>(in.predicted_class->size()))
        return (*in.predicted_class)[static_cast<std::size_t>(i)];
    auto p = probs_of(in, i);
    return p.empty() ? 0 : argmax_of(p);
}

std::vector<int> weighted_coreset_ranking(const std::vector<std::vector<double>>& X,
                                          const std::vector<int>& avail,
                                          const std::vector<int>& seeds,
                                          const std::vector<double>& weight,
                                          int limit) {
    const int n = static_cast<int>(X.size());
    std::vector<int> ranking;
    if (avail.empty() || limit <= 0) return ranking;
    std::vector<double> min_d = initial_min_dist(X, avail, seeds);
    std::vector<bool> used(static_cast<std::size_t>(n), false);
    const int steps = std::min(limit, static_cast<int>(avail.size()));
    for (int step = 0; step < steps; ++step) {
        int best = -1;
        double best_score = -1.0;
        for (int i : avail) {
            if (used[static_cast<std::size_t>(i)]) continue;
            const double w = (i < static_cast<int>(weight.size()))
                                 ? std::max(0.01, weight[static_cast<std::size_t>(i)])
                                 : 1.0;
            const double score = min_d[static_cast<std::size_t>(i)] * w;
            if (score > best_score + 1e-15) {
                best_score = score;
                best = i;
            }
        }
        if (best < 0) break;
        used[static_cast<std::size_t>(best)] = true;
        ranking.push_back(best);
        update_min_dist(X, min_d, best, n);
    }
    return ranking;
}

std::vector<int> switch_ranking(const p2al::SelectionInput& in,
                                bool coreset_early) {
    const int N = in.n_pool;
    if (in.features == nullptr) return {};
    const auto& labeled = *in.labeled;
    std::vector<int> avail = available_of(labeled, N);
    if (avail.empty()) return {};
    const int R = std::max(1, in.total_rounds);
    const int r = std::max(0, std::min(in.round, R - 1));
    const bool early = (r * 2 < R);
    const bool use_coreset = coreset_early ? early : !early;
    if (use_coreset) {
        const int limit = std::max(64, in.max_items * 8 + 32);
        return coreset_ranking_limited(*in.features, [&]() {
            std::vector<bool> av(static_cast<std::size_t>(N), false);
            for (int i : avail) av[static_cast<std::size_t>(i)] = true;
            return av;
        }(), seeds_from_labeled(in), limit);
    }
    std::vector<double> score(static_cast<std::size_t>(N), 0.0);
    for (int i : avail) score[static_cast<std::size_t>(i)] = margin_of(in, i);
    return sorted_by_score(avail, score, false);
}

// ------------------------- transformer internals ---------------------------
struct TCache {
    int S = 0, C = 0, D = 0;
    std::vector<std::vector<double>> xs, h, q, k, v, alpha, c, pre, z;
    std::vector<double> pooled, logits, probs;
};

TCache transformer_forward_cache(const TinyTransformer& m,
                                 const std::vector<double>& x,
                                 double temperature) {
    TCache c;
    const int S = std::max(1, m.seq);
    const int C = std::max(1, m.token_dim);
    const int D = std::max(1, m.dmodel);
    const int K = m.classes;
    c.S = S; c.C = C; c.D = D;
    c.xs.assign(static_cast<std::size_t>(S), std::vector<double>(static_cast<std::size_t>(C), 0.0));
    for (int s = 0; s < S; ++s)
        for (int j = 0; j < C; ++j) {
            const int idx = s * C + j;
            if (idx < static_cast<int>(x.size()) && idx < m.din)
                c.xs[static_cast<std::size_t>(s)][static_cast<std::size_t>(j)] = x[static_cast<std::size_t>(idx)];
        }
    c.h.assign(static_cast<std::size_t>(S), std::vector<double>(static_cast<std::size_t>(D), 0.0));
    for (int s = 0; s < S; ++s) {
        for (int d = 0; d < D; ++d) {
            double val = m.be[static_cast<std::size_t>(d)] +
                         m.pos[static_cast<std::size_t>(s * D + d)];
            const std::size_t base = static_cast<std::size_t>(d * C);
            for (int j = 0; j < C; ++j)
                val += m.We[base + static_cast<std::size_t>(j)] *
                       c.xs[static_cast<std::size_t>(s)][static_cast<std::size_t>(j)];
            c.h[static_cast<std::size_t>(s)][static_cast<std::size_t>(d)] = val;
        }
    }
    auto project = [&](const std::vector<double>& W, const std::vector<double>& h) {
        std::vector<double> out(static_cast<std::size_t>(D), 0.0);
        for (int a = 0; a < D; ++a) {
            double z = 0.0;
            const std::size_t base = static_cast<std::size_t>(a * D);
            for (int e = 0; e < D; ++e) z += W[base + static_cast<std::size_t>(e)] * h[static_cast<std::size_t>(e)];
            out[static_cast<std::size_t>(a)] = z;
        }
        return out;
    };
    c.q.assign(static_cast<std::size_t>(S), {});
    c.k.assign(static_cast<std::size_t>(S), {});
    c.v.assign(static_cast<std::size_t>(S), {});
    for (int s = 0; s < S; ++s) {
        c.q[static_cast<std::size_t>(s)] = project(m.Wq, c.h[static_cast<std::size_t>(s)]);
        c.k[static_cast<std::size_t>(s)] = project(m.Wk, c.h[static_cast<std::size_t>(s)]);
        c.v[static_cast<std::size_t>(s)] = project(m.Wv, c.h[static_cast<std::size_t>(s)]);
    }
    c.alpha.assign(static_cast<std::size_t>(S), std::vector<double>(static_cast<std::size_t>(S), 0.0));
    const double inv_sqrt = 1.0 / std::sqrt(static_cast<double>(D));
    for (int s = 0; s < S; ++s) {
        std::vector<double> logits_t(static_cast<std::size_t>(S), 0.0);
        double mx = -std::numeric_limits<double>::infinity();
        for (int t = 0; t < S; ++t) {
            double dot = 0.0;
            for (int e = 0; e < D; ++e)
                dot += c.q[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)] *
                       c.k[static_cast<std::size_t>(t)][static_cast<std::size_t>(e)];
            logits_t[static_cast<std::size_t>(t)] = dot * inv_sqrt;
            mx = std::max(mx, logits_t[static_cast<std::size_t>(t)]);
        }
        double sum = 0.0;
        for (int t = 0; t < S; ++t) {
            const double e = std::exp(logits_t[static_cast<std::size_t>(t)] - mx);
            c.alpha[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)] = e;
            sum += e;
        }
        for (int t = 0; t < S; ++t)
            c.alpha[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)] /= (sum > 0.0 ? sum : 1.0);
    }
    c.c.assign(static_cast<std::size_t>(S), std::vector<double>(static_cast<std::size_t>(D), 0.0));
    for (int s = 0; s < S; ++s)
        for (int t = 0; t < S; ++t) {
            const double a = c.alpha[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)];
            for (int e = 0; e < D; ++e)
                c.c[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)] +=
                    a * c.v[static_cast<std::size_t>(t)][static_cast<std::size_t>(e)];
        }
    c.pre.assign(static_cast<std::size_t>(S), std::vector<double>(static_cast<std::size_t>(D), 0.0));
    c.z.assign(static_cast<std::size_t>(S), std::vector<double>(static_cast<std::size_t>(D), 0.0));
    for (int s = 0; s < S; ++s) {
        for (int d = 0; d < D; ++d) {
            double val = c.h[static_cast<std::size_t>(s)][static_cast<std::size_t>(d)];
            const std::size_t base = static_cast<std::size_t>(d * D);
            for (int e = 0; e < D; ++e)
                val += m.Wo[base + static_cast<std::size_t>(e)] *
                       c.c[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)];
            c.pre[static_cast<std::size_t>(s)][static_cast<std::size_t>(d)] = val;
            c.z[static_cast<std::size_t>(s)][static_cast<std::size_t>(d)] = std::tanh(val);
        }
    }
    c.pooled.assign(static_cast<std::size_t>(D), 0.0);
    for (int s = 0; s < S; ++s)
        for (int d = 0; d < D; ++d)
            c.pooled[static_cast<std::size_t>(d)] += c.z[static_cast<std::size_t>(s)][static_cast<std::size_t>(d)];
    for (double& v : c.pooled) v /= static_cast<double>(S);
    c.logits.assign(static_cast<std::size_t>(K), 0.0);
    for (int k = 0; k < K; ++k) {
        double val = m.bc[static_cast<std::size_t>(k)];
        const std::size_t base = static_cast<std::size_t>(k * D);
        for (int d = 0; d < D; ++d)
            val += m.Wc[base + static_cast<std::size_t>(d)] * c.pooled[static_cast<std::size_t>(d)];
        c.logits[static_cast<std::size_t>(k)] = val;
    }
    c.probs = softmax_from_logits(c.logits, temperature);
    return c;
}

void transformer_zero_grads(const TinyTransformer& m,
                            std::vector<std::vector<double>>& g) {
    g.clear();
    g.resize(11);
    g[0].assign(m.We.size(), 0.0);
    g[1].assign(m.be.size(), 0.0);
    g[2].assign(m.pos.size(), 0.0);
    g[3].assign(m.Wq.size(), 0.0);
    g[4].assign(m.Wk.size(), 0.0);
    g[5].assign(m.Wv.size(), 0.0);
    g[6].assign(m.Wo.size(), 0.0);
    g[7].assign(m.Wc.size(), 0.0);
    g[8].assign(m.bc.size(), 0.0);
}

void transformer_sample_backprop(const TinyTransformer& m,
                                 const std::vector<double>& target,
                                 double weight,
                                 const TCache& c,
                                 std::vector<std::vector<double>>& g) {
    const int S = c.S, C = c.C, D = c.D;
    const int K = m.classes;
    const double inv_sqrt = 1.0 / std::sqrt(static_cast<double>(D));
    std::vector<double> dlogits(static_cast<std::size_t>(K), 0.0);
    for (int k = 0; k < K; ++k) {
        const double q = (k < static_cast<int>(target.size())) ? target[static_cast<std::size_t>(k)] : 0.0;
        dlogits[static_cast<std::size_t>(k)] =
            weight * (c.probs[static_cast<std::size_t>(k)] - q);
    }
    std::vector<double> dpooled(static_cast<std::size_t>(D), 0.0);
    for (int k = 0; k < K; ++k) {
        const double dl = dlogits[static_cast<std::size_t>(k)];
        g[8][static_cast<std::size_t>(k)] += dl;
        const std::size_t base = static_cast<std::size_t>(k * D);
        for (int d = 0; d < D; ++d) {
            g[7][base + static_cast<std::size_t>(d)] += dl * c.pooled[static_cast<std::size_t>(d)];
            dpooled[static_cast<std::size_t>(d)] += m.Wc[base + static_cast<std::size_t>(d)] * dl;
        }
    }
    std::vector<std::vector<double>> dh(static_cast<std::size_t>(S),
                                        std::vector<double>(static_cast<std::size_t>(D), 0.0));
    std::vector<std::vector<double>> dc(static_cast<std::size_t>(S),
                                        std::vector<double>(static_cast<std::size_t>(D), 0.0));
    for (int s = 0; s < S; ++s) {
        std::vector<double> dpre(static_cast<std::size_t>(D), 0.0);
        for (int d = 0; d < D; ++d) {
            const double z = c.z[static_cast<std::size_t>(s)][static_cast<std::size_t>(d)];
            dpre[static_cast<std::size_t>(d)] = (dpooled[static_cast<std::size_t>(d)] / static_cast<double>(S)) *
                                                (1.0 - z * z);
        }
        for (int d = 0; d < D; ++d) {
            const double dp = dpre[static_cast<std::size_t>(d)];
            const std::size_t base = static_cast<std::size_t>(d * D);
            for (int e = 0; e < D; ++e) {
                g[6][base + static_cast<std::size_t>(e)] +=
                    dp * c.c[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)];
                dc[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)] +=
                    m.Wo[base + static_cast<std::size_t>(e)] * dp;
            }
            dh[static_cast<std::size_t>(s)][static_cast<std::size_t>(d)] += dp;
        }
    }
    std::vector<std::vector<double>> dv(static_cast<std::size_t>(S),
                                        std::vector<double>(static_cast<std::size_t>(D), 0.0));
    std::vector<std::vector<double>> dalpha(static_cast<std::size_t>(S),
                                            std::vector<double>(static_cast<std::size_t>(S), 0.0));
    for (int s = 0; s < S; ++s)
        for (int t = 0; t < S; ++t) {
            double da = 0.0;
            for (int e = 0; e < D; ++e)
                da += dc[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)] *
                      c.v[static_cast<std::size_t>(t)][static_cast<std::size_t>(e)];
            dalpha[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)] = da;
            const double a = c.alpha[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)];
            for (int e = 0; e < D; ++e)
                dv[static_cast<std::size_t>(t)][static_cast<std::size_t>(e)] +=
                    a * dc[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)];
        }
    std::vector<std::vector<double>> dq(static_cast<std::size_t>(S),
                                        std::vector<double>(static_cast<std::size_t>(D), 0.0));
    std::vector<std::vector<double>> dk(static_cast<std::size_t>(S),
                                        std::vector<double>(static_cast<std::size_t>(D), 0.0));
    for (int s = 0; s < S; ++s) {
        double sum_ad = 0.0;
        for (int t = 0; t < S; ++t)
            sum_ad += c.alpha[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)] *
                      dalpha[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)];
        for (int t = 0; t < S; ++t) {
            const double a = c.alpha[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)];
            const double ds = a * (dalpha[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)] - sum_ad);
            for (int e = 0; e < D; ++e) {
                dq[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)] +=
                    ds * c.k[static_cast<std::size_t>(t)][static_cast<std::size_t>(e)] * inv_sqrt;
                dk[static_cast<std::size_t>(t)][static_cast<std::size_t>(e)] +=
                    ds * c.q[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)] * inv_sqrt;
            }
        }
    }
    for (int s = 0; s < S; ++s) {
        auto back = [&](const std::vector<double>& W,
                        const std::vector<double>& dout,
                        std::vector<double>& gW) {
            for (int a = 0; a < D; ++a) {
                const double da = dout[static_cast<std::size_t>(a)];
                const std::size_t base = static_cast<std::size_t>(a * D);
                for (int e = 0; e < D; ++e) {
                    gW[base + static_cast<std::size_t>(e)] +=
                        da * c.h[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)];
                    dh[static_cast<std::size_t>(s)][static_cast<std::size_t>(e)] +=
                        W[base + static_cast<std::size_t>(e)] * da;
                }
            }
        };
        back(m.Wq, dq[static_cast<std::size_t>(s)], g[3]);
        back(m.Wk, dk[static_cast<std::size_t>(s)], g[4]);
        back(m.Wv, dv[static_cast<std::size_t>(s)], g[5]);
    }
    for (int s = 0; s < S; ++s) {
        for (int d = 0; d < D; ++d) {
            const double hd = dh[static_cast<std::size_t>(s)][static_cast<std::size_t>(d)];
            g[1][static_cast<std::size_t>(d)] += hd;
            g[2][static_cast<std::size_t>(s * D + d)] += hd;
            const std::size_t base = static_cast<std::size_t>(d * C);
            for (int j = 0; j < C; ++j)
                g[0][base + static_cast<std::size_t>(j)] +=
                    hd * c.xs[static_cast<std::size_t>(s)][static_cast<std::size_t>(j)];
        }
    }
}

double transformer_single_loss(const TinyTransformer& m, const std::vector<double>& x,
                               int y) {
    TCache c = transformer_forward_cache(m, x, 1.0);
    if (y < 0 || y >= static_cast<int>(c.probs.size())) return 12.0;
    return -std::log(std::max(c.probs[static_cast<std::size_t>(y)], 1e-12));
}

} // namespace

// ---------------------------------------------------------------------------
// Names / parse
// ---------------------------------------------------------------------------
const char* selector2_name(Selector2 sel) noexcept {
    switch (sel) {
        case Selector2::Random: return "random";
        case Selector2::Stratified: return "stratified";
        case Selector2::ShuffledLabels: return "shuffled_labels";
        case Selector2::WorstCase: return "worst_case";
        case Selector2::DiversityCoreset: return "diversity_coreset";
        case Selector2::UncertaintyMargin: return "uncertainty_margin";
        case Selector2::ClassBalanced: return "class_balanced";
        case Selector2::DataPruning: return "data_pruning";
        case Selector2::CurriculumEasyFirst: return "curriculum_easy_first";
        case Selector2::CurriculumHardFirst: return "curriculum_hard_first";
        case Selector2::SelfTrainVerified: return "self_train_verified";
        case Selector2::KdTeacherSoft: return "kd_teacher_soft";
        case Selector2::HybridCoresetEntropy: return "hybrid_coreset_entropy";
        case Selector2::HybridCoresetMargin: return "hybrid_coreset_margin";
        case Selector2::HybridCoresetBalance: return "hybrid_coreset_balance";
        case Selector2::HybridCoresetSwitch: return "hybrid_coreset_switch";
        case Selector2::HybridMarginCoresetSwitch: return "hybrid_margin_coreset_switch";
        case Selector2::HybridCoresetPruning: return "hybrid_coreset_pruning";
        case Selector2::CurriculumEasyFirstBalanced: return "curriculum_easy_first_balanced";
        case Selector2::CurriculumEasyToHardDiverse: return "curriculum_easy_to_hard_diverse";
        case Selector2::VerifiedDistillDiverse: return "verified_distill_diverse";
        case Selector2::VerifiedDistillSoft: return "verified_distill_soft";
        case Selector2::UnlabeledOnlyDistill: return "unlabeled_only_distill";
    }
    return "unknown";
}

bool parse_selector2(const std::string& name, Selector2& out) noexcept {
    for (int i = 0; i <= static_cast<int>(Selector2::UnlabeledOnlyDistill); ++i) {
        const Selector2 s = static_cast<Selector2>(i);
        if (name == selector2_name(s)) {
            out = s;
            return true;
        }
    }
    return false;
}

bool selector2_is_control(Selector2 sel) noexcept {
    return sel == Selector2::Random || sel == Selector2::Stratified ||
           sel == Selector2::ShuffledLabels || sel == Selector2::WorstCase;
}

bool selector2_is_mechanism(Selector2 sel) noexcept {
    return !selector2_is_control(sel);
}

bool selector2_uses_teacher(Selector2 sel) noexcept {
    return sel == Selector2::SelfTrainVerified || sel == Selector2::KdTeacherSoft ||
           sel == Selector2::VerifiedDistillDiverse || sel == Selector2::VerifiedDistillSoft ||
           sel == Selector2::UnlabeledOnlyDistill;
}

// ---------------------------------------------------------------------------
// Limited coreset ranking
// ---------------------------------------------------------------------------
std::vector<int> coreset_ranking_limited(
    const std::vector<std::vector<double>>& X,
    const std::vector<bool>& available,
    const std::vector<int>& seed_indices,
    int limit) {
    const int n = static_cast<int>(X.size());
    std::vector<int> avail;
    avail.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i)
        if (i >= static_cast<int>(available.size()) || available[static_cast<std::size_t>(i)])
            avail.push_back(i);
    std::vector<int> ranking;
    if (avail.empty() || limit <= 0) return ranking;
    std::vector<double> min_d = initial_min_dist(X, avail, seed_indices);
    std::vector<bool> used(static_cast<std::size_t>(n), false);
    const int steps = std::min(limit, static_cast<int>(avail.size()));
    for (int step = 0; step < steps; ++step) {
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
        update_min_dist(X, min_d, best, n);
    }
    return ranking;
}

// ---------------------------------------------------------------------------
// Extended selector
// ---------------------------------------------------------------------------
std::vector<int> select_indices2(Selector2 sel, const SelectionInput& in) {
    const int N = in.n_pool;
    if (N <= 0 || in.max_items <= 0 || in.max_tokens <= 0.0) return {};
    if (in.labeled == nullptr || in.token_cost == nullptr || in.rng == nullptr) return {};

    auto delegate = [&](p2al::Selector s) -> std::vector<int> {
        return p2al::select_indices(s, in);
    };
    switch (sel) {
        case Selector2::Random: return delegate(p2al::Selector::Random);
        case Selector2::Stratified: return delegate(p2al::Selector::Stratified);
        case Selector2::ShuffledLabels: return delegate(p2al::Selector::ShuffledLabels);
        case Selector2::WorstCase: return delegate(p2al::Selector::WorstCase);
        case Selector2::UncertaintyMargin: return delegate(p2al::Selector::UncertaintyMargin);
        case Selector2::ClassBalanced: return delegate(p2al::Selector::ClassBalanced);
        case Selector2::DataPruning: return delegate(p2al::Selector::DataPruning);
        case Selector2::CurriculumEasyFirst: return delegate(p2al::Selector::CurriculumEasyFirst);
        case Selector2::CurriculumHardFirst: return delegate(p2al::Selector::CurriculumHardFirst);
        case Selector2::SelfTrainVerified: return delegate(p2al::Selector::SelfTrainVerified);
        case Selector2::KdTeacherSoft: return delegate(p2al::Selector::KdTeacherSoft);
        case Selector2::DiversityCoreset: {
            if (in.features == nullptr || in.model_probs == nullptr) return {};
            const auto& labeled = *in.labeled;
            std::vector<bool> av(static_cast<std::size_t>(N), false);
            for (int i = 0; i < N; ++i)
                if (i >= static_cast<int>(labeled.size()) || !labeled[static_cast<std::size_t>(i)])
                    av[static_cast<std::size_t>(i)] = true;
            // Limited ranking needed for one batch; exact prefix of full ranking.
            const int limit = std::min(N, std::max(128, in.max_items * 12 + 64));
            std::vector<int> ranking = coreset_ranking_limited(*in.features, av, seeds_from_labeled(in), limit);
            return greedy_fill(ranking, labeled, *in.token_cost, in.max_items, in.max_tokens);
        }
        case Selector2::HybridCoresetEntropy: {
            if (in.features == nullptr || in.model_probs == nullptr) return {};
            const auto& labeled = *in.labeled;
            std::vector<int> avail = available_of(labeled, N);
            if (avail.empty()) return {};
            std::vector<double> w(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) w[static_cast<std::size_t>(i)] = 0.10 + entropy_of(in, i);
            const int limit = std::min(static_cast<int>(avail.size()),
                                       std::max(96, in.max_items * 8 + 32));
            std::vector<int> ranking =
                weighted_coreset_ranking(*in.features, avail, seeds_from_labeled(in), w, limit);
            // Complete ordering so greedy_fill can skip over-budget items.
            std::vector<bool> in_rank(static_cast<std::size_t>(N), false);
            for (int idx : ranking) in_rank[static_cast<std::size_t>(idx)] = true;
            std::vector<double> score(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) score[static_cast<std::size_t>(i)] = entropy_of(in, i);
            for (int idx : sorted_by_score(avail, score, true))
                if (!in_rank[static_cast<std::size_t>(idx)]) ranking.push_back(idx);
            return greedy_fill(ranking, labeled, *in.token_cost, in.max_items, in.max_tokens);
        }
        case Selector2::HybridCoresetMargin: {
            if (in.features == nullptr || in.model_probs == nullptr) return {};
            const auto& labeled = *in.labeled;
            std::vector<int> avail = available_of(labeled, N);
            if (avail.empty()) return {};
            std::vector<double> w(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) w[static_cast<std::size_t>(i)] = 0.15 + (1.0 - margin_of(in, i));
            const int limit = std::min(static_cast<int>(avail.size()),
                                       std::max(96, in.max_items * 8 + 32));
            std::vector<int> ranking =
                weighted_coreset_ranking(*in.features, avail, seeds_from_labeled(in), w, limit);
            std::vector<bool> in_rank(static_cast<std::size_t>(N), false);
            for (int idx : ranking) in_rank[static_cast<std::size_t>(idx)] = true;
            std::vector<double> score(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) score[static_cast<std::size_t>(i)] = margin_of(in, i);
            for (int idx : sorted_by_score(avail, score, false))
                if (!in_rank[static_cast<std::size_t>(idx)]) ranking.push_back(idx);
            return greedy_fill(ranking, labeled, *in.token_cost, in.max_items, in.max_tokens);
        }
        case Selector2::HybridCoresetBalance: {
            if (in.features == nullptr || in.model_probs == nullptr) return {};
            const auto& labeled = *in.labeled;
            std::vector<int> avail = available_of(labeled, N);
            if (avail.empty()) return {};
            const int K = std::max(1, in.classes);
            std::vector<int> counts(static_cast<std::size_t>(K), 0);
            std::vector<std::vector<int>> groups(static_cast<std::size_t>(K));
            for (int i = 0; i < N; ++i) {
                int p = std::max(0, std::min(K - 1, pred_of(in, i)));
                if (i < static_cast<int>(labeled.size()) && labeled[static_cast<std::size_t>(i)]) {
                    counts[static_cast<std::size_t>(p)] += 1;
                }
            }
            for (int i : avail) {
                int p = std::max(0, std::min(K - 1, pred_of(in, i)));
                groups[static_cast<std::size_t>(p)].push_back(i);
            }
            std::vector<double> min_d = initial_min_dist(*in.features, avail, seeds_from_labeled(in));
            std::vector<bool> used(static_cast<std::size_t>(N), false);
            std::vector<int> ranking;
            const int limit = std::min(static_cast<int>(avail.size()),
                                       std::max(96, in.max_items * 8 + 32));
            for (int step = 0; step < limit; ++step) {
                int best_class = -1;
                int best_count = 0;
                for (int c = 0; c < K; ++c) {
                    int remaining = 0;
                    for (int idx : groups[static_cast<std::size_t>(c)])
                        if (!used[static_cast<std::size_t>(idx)]) ++remaining;
                    if (remaining == 0) continue;
                    if (best_class < 0 || counts[static_cast<std::size_t>(c)] < best_count) {
                        best_class = c;
                        best_count = counts[static_cast<std::size_t>(c)];
                    }
                }
                if (best_class < 0) break;
                int best = -1;
                double best_score = -1.0;
                for (int idx : groups[static_cast<std::size_t>(best_class)]) {
                    if (used[static_cast<std::size_t>(idx)]) continue;
                    const double score = min_d[static_cast<std::size_t>(idx)] *
                                         (0.25 + entropy_of(in, idx));
                    if (score > best_score + 1e-15) {
                        best_score = score;
                        best = idx;
                    }
                }
                if (best < 0) break;
                used[static_cast<std::size_t>(best)] = true;
                ranking.push_back(best);
                counts[static_cast<std::size_t>(best_class)] += 1;
                update_min_dist(*in.features, min_d, best, N);
            }
            std::vector<bool> in_rank(static_cast<std::size_t>(N), false);
            for (int idx : ranking) in_rank[static_cast<std::size_t>(idx)] = true;
            std::vector<double> score(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) score[static_cast<std::size_t>(i)] = entropy_of(in, i);
            for (int idx : sorted_by_score(avail, score, true))
                if (!in_rank[static_cast<std::size_t>(idx)]) ranking.push_back(idx);
            return greedy_fill(ranking, labeled, *in.token_cost, in.max_items, in.max_tokens);
        }
        case Selector2::HybridCoresetSwitch: {
            auto ranking = switch_ranking(in, true);
            return greedy_fill(ranking, *in.labeled, *in.token_cost, in.max_items, in.max_tokens);
        }
        case Selector2::HybridMarginCoresetSwitch: {
            auto ranking = switch_ranking(in, false);
            return greedy_fill(ranking, *in.labeled, *in.token_cost, in.max_items, in.max_tokens);
        }
        case Selector2::HybridCoresetPruning: {
            if (in.features == nullptr || in.model_probs == nullptr) return {};
            const auto& labeled = *in.labeled;
            std::vector<int> avail = available_of(labeled, N);
            if (avail.empty()) return {};
            std::vector<double> margins(static_cast<std::size_t>(N), 0.0);
            std::vector<double> vals;
            for (int i : avail) {
                margins[static_cast<std::size_t>(i)] = margin_of(in, i);
                vals.push_back(margins[static_cast<std::size_t>(i)]);
            }
            std::sort(vals.begin(), vals.end());
            const std::size_t cut = static_cast<std::size_t>((vals.size() * 20) / 100);
            const double cutoff = vals.empty() ? 0.0 : vals[std::min(cut, vals.size() - 1)];
            std::vector<bool> av(static_cast<std::size_t>(N), false);
            std::vector<int> kept, dropped;
            for (int i : avail) {
                if (margins[static_cast<std::size_t>(i)] >= cutoff - 1e-15) {
                    av[static_cast<std::size_t>(i)] = true;
                    kept.push_back(i);
                } else {
                    dropped.push_back(i);
                }
            }
            const int limit = std::min(static_cast<int>(kept.size()),
                                       std::max(96, in.max_items * 8 + 32));
            std::vector<int> ranking = coreset_ranking_limited(*in.features, av, seeds_from_labeled(in), limit);
            std::vector<bool> in_rank(static_cast<std::size_t>(N), false);
            for (int idx : ranking) in_rank[static_cast<std::size_t>(idx)] = true;
            for (int idx : sorted_by_score(kept, margins, true))
                if (!in_rank[static_cast<std::size_t>(idx)]) ranking.push_back(idx);
            for (int idx : sorted_by_score(dropped, margins, true)) ranking.push_back(idx);
            return greedy_fill(ranking, labeled, *in.token_cost, in.max_items, in.max_tokens);
        }
        case Selector2::CurriculumEasyFirstBalanced: {
            if (in.model_probs == nullptr) return {};
            const auto& labeled = *in.labeled;
            std::vector<int> avail = available_of(labeled, N);
            if (avail.empty()) return {};
            const int K = std::max(1, in.classes);
            std::vector<std::vector<int>> groups(static_cast<std::size_t>(K));
            std::vector<double> diff(static_cast<std::size_t>(N), 0.0);
            for (int i : avail) {
                diff[static_cast<std::size_t>(i)] =
                    (in.difficulty && i < static_cast<int>(in.difficulty->size()))
                        ? (*in.difficulty)[static_cast<std::size_t>(i)]
                        : entropy_of(in, i);
                const int p = std::max(0, std::min(K - 1, pred_of(in, i)));
                groups[static_cast<std::size_t>(p)].push_back(i);
            }
            for (auto& g : groups) g = sorted_by_score(g, diff, false);
            std::vector<int> ranking;
            std::size_t max_len = 0;
            for (const auto& g : groups) max_len = std::max(max_len, g.size());
            for (std::size_t k = 0; k < max_len; ++k)
                for (const auto& g : groups)
                    if (k < g.size()) ranking.push_back(g[k]);
            return greedy_fill(ranking, labeled, *in.token_cost, in.max_items, in.max_tokens);
        }
        case Selector2::CurriculumEasyToHardDiverse: {
            if (in.features == nullptr || in.model_probs == nullptr) return {};
            const auto& labeled = *in.labeled;
            std::vector<int> avail = available_of(labeled, N);
            if (avail.empty()) return {};
            std::vector<double> diff(static_cast<std::size_t>(N), 0.0);
            for (int i : avail)
                diff[static_cast<std::size_t>(i)] =
                    (in.difficulty && i < static_cast<int>(in.difficulty->size()))
                        ? (*in.difficulty)[static_cast<std::size_t>(i)]
                        : entropy_of(in, i);
            std::vector<int> by_easy = sorted_by_score(avail, diff, false);
            const int m = static_cast<int>(by_easy.size());
            const int R = std::max(1, in.total_rounds);
            const int r = std::max(0, std::min(in.round, R - 1));
            const int lo = (m * r) / R;
            const int hi = std::min(m, (m * (r + 1)) / R);
            std::vector<bool> av(static_cast<std::size_t>(N), false);
            for (int j = lo; j < hi; ++j) av[static_cast<std::size_t>(by_easy[static_cast<std::size_t>(j)])] = true;
            const int limit = std::min(std::max(1, hi - lo), std::max(64, in.max_items * 8 + 32));
            std::vector<int> ranking = coreset_ranking_limited(*in.features, av, seeds_from_labeled(in), limit);
            std::vector<bool> seen(static_cast<std::size_t>(N), false);
            for (int idx : ranking) seen[static_cast<std::size_t>(idx)] = true;
            for (int j = lo; j < hi; ++j) {
                const int idx = by_easy[static_cast<std::size_t>(j)];
                if (!seen[static_cast<std::size_t>(idx)]) {
                    seen[static_cast<std::size_t>(idx)] = true;
                    ranking.push_back(idx);
                }
            }
            for (int j = hi; j < m; ++j) {
                const int idx = by_easy[static_cast<std::size_t>(j)];
                if (!seen[static_cast<std::size_t>(idx)]) {
                    seen[static_cast<std::size_t>(idx)] = true;
                    ranking.push_back(idx);
                }
            }
            for (int j = 0; j < lo; ++j) {
                const int idx = by_easy[static_cast<std::size_t>(j)];
                if (!seen[static_cast<std::size_t>(idx)]) {
                    seen[static_cast<std::size_t>(idx)] = true;
                    ranking.push_back(idx);
                }
            }
            return greedy_fill(ranking, labeled, *in.token_cost, in.max_items, in.max_tokens);
        }
        case Selector2::VerifiedDistillDiverse:
        case Selector2::VerifiedDistillSoft:
        case Selector2::UnlabeledOnlyDistill: {
            // Human-batch selection for distill arms: uncertainty entropy
            // (same as P2-AL1 self_train_verified anchor); the pipeline handles
            // teacher/pseudo-label verification and soft targets in the driver.
            return delegate(p2al::Selector::UncertaintyEntropy);
        }
    }
    return {};
}

// ---------------------------------------------------------------------------
// Generic evaluation
// ---------------------------------------------------------------------------
EvalMetrics evaluate_prob_rows(const std::vector<std::vector<double>>& probs,
                               const std::vector<int>& y) {
    EvalMetrics e;
    e.n = static_cast<int>(std::min(probs.size(), y.size()));
    if (e.n == 0) return e;
    constexpr int kBins = 10;
    std::vector<int> bin_n(kBins, 0);
    std::vector<double> bin_conf(kBins, 0.0), bin_acc(kBins, 0.0);
    int correct = 0;
    double nll = 0.0, conf_sum = 0.0;
    for (int i = 0; i < e.n; ++i) {
        const auto& p = probs[static_cast<std::size_t>(i)];
        if (p.empty()) continue;
        const int pred = argmax_of(p);
        const int yi = y[static_cast<std::size_t>(i)];
        const bool ok = (pred == yi);
        if (ok) ++correct;
        const double p_y = (yi >= 0 && yi < static_cast<int>(p.size())) ? p[static_cast<std::size_t>(yi)] : 0.0;
        nll += -std::log(std::max(p_y, 1e-12));
        const double conf = p[static_cast<std::size_t>(pred)];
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

// ---------------------------------------------------------------------------
// Linear model
// ---------------------------------------------------------------------------
std::size_t linear_param_count(const LinearModel& m) noexcept {
    return m.W.size() + m.b.size();
}

double linear_macs(const LinearModel& m) noexcept {
    return static_cast<double>(m.din) * static_cast<double>(m.classes) +
           static_cast<double>(m.classes);
}

LinearModel make_linear(int din, int classes, std::uint64_t init_seed) {
    LinearModel m;
    m.din = din;
    m.classes = classes;
    Rng rng(init_seed);
    m.W.assign(static_cast<std::size_t>(std::max(0, classes)) * static_cast<std::size_t>(std::max(0, din)), 0.0);
    m.b.assign(static_cast<std::size_t>(std::max(0, classes)), 0.0);
    const double s = std::sqrt(1.0 / static_cast<double>(std::max(1, din)));
    for (double& v : m.W) v = rng.normal() * s;
    return m;
}

ForwardResult linear_forward(const LinearModel& m, const std::vector<double>& x,
                             double temperature) {
    ForwardResult r;
    const int K = std::max(0, m.classes);
    r.logits.assign(static_cast<std::size_t>(K), 0.0);
    r.hidden.clear();
    for (int c = 0; c < K; ++c) {
        double z = m.b[static_cast<std::size_t>(c)];
        const std::size_t base = static_cast<std::size_t>(c) * static_cast<std::size_t>(m.din);
        const int lim = std::min(m.din, static_cast<int>(x.size()));
        for (int i = 0; i < lim; ++i)
            z += m.W[base + static_cast<std::size_t>(i)] * x[static_cast<std::size_t>(i)];
        r.logits[static_cast<std::size_t>(c)] = z;
    }
    r.probs = softmax_from_logits(r.logits, temperature);
    return r;
}

LinearModel train_linear(const LabeledSet& data, int din, int classes,
                         std::uint64_t init_seed, const TrainConfig& cfg) {
    LinearModel m = make_linear(din, classes, init_seed);
    const int N = static_cast<int>(data.X.size());
    if (N <= 0 || din <= 0 || classes <= 0) return m;
    const int epochs = std::max(0, cfg.epochs);
    if (epochs == 0) return m;
    std::vector<double> norm_w(static_cast<std::size_t>(N), 1.0);
    double sum_w = 0.0;
    if (!data.weight.empty()) {
        for (int i = 0; i < N; ++i) {
            norm_w[static_cast<std::size_t>(i)] =
                (i < static_cast<int>(data.weight.size()))
                    ? std::max(0.0, data.weight[static_cast<std::size_t>(i)])
                    : 1.0;
            sum_w += norm_w[static_cast<std::size_t>(i)];
        }
    } else {
        sum_w = static_cast<double>(N);
    }
    if (!(sum_w > 0.0)) return m;

    const std::size_t nW = m.W.size();
    const std::size_t P = nW + m.b.size();
    std::vector<double> g(P, 0.0), m1(P, 0.0), v1(P, 0.0);
    const double beta1 = 0.9, beta2 = 0.999, eps = 1e-8;
    for (int epoch = 1; epoch <= epochs; ++epoch) {
        std::fill(g.begin(), g.end(), 0.0);
        for (int i = 0; i < N; ++i) {
            const auto& x = data.X[static_cast<std::size_t>(i)];
            const ForwardResult f = linear_forward(m, x, 1.0);
            const double wt = norm_w[static_cast<std::size_t>(i)] / sum_w;
            const double ls = std::min(0.5, std::max(0.0, cfg.label_smoothing));
            const bool has_soft = !data.soft.empty() &&
                                  static_cast<std::size_t>(i) < data.soft.size() &&
                                  static_cast<int>(data.soft[static_cast<std::size_t>(i)].size()) == classes;
            const int y = (i < static_cast<int>(data.y.size())) ? data.y[static_cast<std::size_t>(i)] : 0;
            for (int c = 0; c < classes; ++c) {
                double q = 0.0;
                if (has_soft) q = std::max(0.0, data.soft[static_cast<std::size_t>(i)][static_cast<std::size_t>(c)]);
                else {
                    q = (c == y ? 1.0 : 0.0);
                    q = (1.0 - ls) * q + ls / static_cast<double>(classes);
                }
                const double dl = (f.probs[static_cast<std::size_t>(c)] - q) * wt;
                g[nW + static_cast<std::size_t>(c)] += dl;
                const std::size_t base = static_cast<std::size_t>(c) * static_cast<std::size_t>(din);
                const int lim = std::min(din, static_cast<int>(x.size()));
                for (int k = 0; k < lim; ++k)
                    g[base + static_cast<std::size_t>(k)] += dl * x[static_cast<std::size_t>(k)];
            }
        }
        if (cfg.weight_decay > 0.0)
            for (std::size_t p = 0; p < nW; ++p) g[p] += cfg.weight_decay * m.W[p];
        const double bc1 = 1.0 - std::pow(beta1, epoch);
        const double bc2 = 1.0 - std::pow(beta2, epoch);
        for (std::size_t p = 0; p < P; ++p) {
            m1[p] = beta1 * m1[p] + (1.0 - beta1) * g[p];
            v1[p] = beta2 * v1[p] + (1.0 - beta2) * g[p] * g[p];
            const double mh = m1[p] / bc1;
            const double vh = v1[p] / bc2;
            double step = cfg.lr * mh / (std::sqrt(vh) + eps);
            if (!std::isfinite(step)) step = 0.0;
            if (p < nW) m.W[p] -= step;
            else m.b[p - nW] -= step;
        }
    }
    return m;
}

EvalMetrics evaluate_linear(const LinearModel& m,
                            const std::vector<std::vector<double>>& X,
                            const std::vector<int>& y, double temperature) {
    std::vector<std::vector<double>> probs;
    probs.reserve(X.size());
    for (const auto& x : X) probs.push_back(linear_forward(m, x, temperature).probs);
    return evaluate_prob_rows(probs, y);
}

// ---------------------------------------------------------------------------
// Embedding-centroid model
// ---------------------------------------------------------------------------
std::size_t centroid_param_count(const CentroidModel& m) noexcept {
    return m.prototypes.size() * static_cast<std::size_t>(m.dim);
}

double centroid_macs(const CentroidModel& m) noexcept {
    return static_cast<double>(m.dim) * static_cast<double>(m.classes);
}

namespace {
std::vector<double> unit_vec(const std::vector<double>& x, int dim) {
    std::vector<double> v(static_cast<std::size_t>(dim), 0.0);
    const int lim = std::min(dim, static_cast<int>(x.size()));
    double n2 = 0.0;
    for (int d = 0; d < lim; ++d) {
        v[static_cast<std::size_t>(d)] = x[static_cast<std::size_t>(d)];
        n2 += v[static_cast<std::size_t>(d)] * v[static_cast<std::size_t>(d)];
    }
    if (n2 > 1e-18) {
        const double inv = 1.0 / std::sqrt(n2);
        for (double& a : v) a *= inv;
    }
    return v;
}
} // namespace

CentroidModel fit_centroid(const LabeledSet& data, int dim, int classes,
                           double temperature) {
    CentroidModel m;
    m.dim = dim;
    m.classes = classes;
    m.temperature = temperature;
    m.prototypes.assign(static_cast<std::size_t>(std::max(0, classes)),
                        std::vector<double>(static_cast<std::size_t>(std::max(0, dim)), 0.0));
    m.counts.assign(static_cast<std::size_t>(std::max(0, classes)), 0);
    if (dim <= 0 || classes <= 0) return m;
    const double ls = 0.0; // centroid model has no label smoothing support
    (void)ls;
    for (std::size_t i = 0; i < data.X.size(); ++i) {
        const double w = (i < data.weight.size()) ? std::max(0.0, data.weight[i]) : 1.0;
        if (w <= 0.0) continue;
        auto v = unit_vec(data.X[i], dim);
        const bool has_soft = !data.soft.empty() && i < data.soft.size() &&
                              static_cast<int>(data.soft[i].size()) == classes;
        if (has_soft) {
            for (int c = 0; c < classes; ++c) {
                const double q = std::max(0.0, data.soft[i][static_cast<std::size_t>(c)]);
                if (q <= 0.0) continue;
                const double a = w * q;
                for (int d = 0; d < dim; ++d)
                    m.prototypes[static_cast<std::size_t>(c)][static_cast<std::size_t>(d)] +=
                        a * v[static_cast<std::size_t>(d)];
                m.counts[static_cast<std::size_t>(c)] += 1;
            }
        } else {
            const int y = (i < data.y.size()) ? data.y[i] : 0;
            if (y < 0 || y >= classes) continue;
            for (int d = 0; d < dim; ++d)
                m.prototypes[static_cast<std::size_t>(y)][static_cast<std::size_t>(d)] +=
                    w * v[static_cast<std::size_t>(d)];
            m.counts[static_cast<std::size_t>(y)] += 1;
        }
    }
    for (auto& p : m.prototypes) {
        double n2 = 0.0;
        for (double a : p) n2 += a * a;
        if (n2 > 1e-18) {
            const double inv = 1.0 / std::sqrt(n2);
            for (double& a : p) a *= inv;
        }
    }
    return m;
}

ForwardResult centroid_forward(const CentroidModel& m, const std::vector<double>& x,
                               double temperature) {
    ForwardResult r;
    const int K = std::max(0, m.classes);
    r.logits.assign(static_cast<std::size_t>(K), 0.0);
    const auto v = unit_vec(x, m.dim);
    for (int c = 0; c < K; ++c) {
        double dot = 0.0;
        const auto& p = m.prototypes[static_cast<std::size_t>(c)];
        for (int d = 0; d < m.dim && d < static_cast<int>(p.size()); ++d)
            dot += p[static_cast<std::size_t>(d)] * v[static_cast<std::size_t>(d)];
        r.logits[static_cast<std::size_t>(c)] = m.temperature * dot;
    }
    r.probs = softmax_from_logits(r.logits, temperature);
    return r;
}

EvalMetrics evaluate_centroid(const CentroidModel& m,
                              const std::vector<std::vector<double>>& X,
                              const std::vector<int>& y, double temperature) {
    std::vector<std::vector<double>> probs;
    probs.reserve(X.size());
    for (const auto& x : X) probs.push_back(centroid_forward(m, x, temperature).probs);
    return evaluate_prob_rows(probs, y);
}

// ---------------------------------------------------------------------------
// Tiny transformer
// ---------------------------------------------------------------------------
std::size_t transformer_param_count(const TinyTransformer& m) noexcept {
    return m.We.size() + m.be.size() + m.pos.size() + m.Wq.size() + m.Wk.size() +
           m.Wv.size() + m.Wo.size() + m.Wc.size() + m.bc.size();
}

double transformer_macs(const TinyTransformer& m) noexcept {
    const double S = static_cast<double>(std::max(1, m.seq));
    const double C = static_cast<double>(std::max(1, m.token_dim));
    const double D = static_cast<double>(std::max(1, m.dmodel));
    const double K = static_cast<double>(std::max(1, m.classes));
    const double embed = S * C * D;
    const double qkv = 3.0 * S * D * D;
    const double attn = S * S * D * 2.0;
    const double out = S * D * D;
    const double head = D * K;
    return embed + qkv + attn + out + head;
}

TinyTransformer make_transformer(int din, int classes, int seq, int dmodel,
                                 std::uint64_t init_seed) {
    TinyTransformer m;
    m.din = din;
    m.classes = classes;
    m.seq = std::max(1, seq);
    m.dmodel = std::max(1, dmodel);
    m.token_dim = std::max(1, (din + m.seq - 1) / m.seq);
    const int S = m.seq, C = m.token_dim, D = m.dmodel, K = std::max(0, classes);
    Rng rng(init_seed);
    m.We.assign(static_cast<std::size_t>(D * C), 0.0);
    m.be.assign(static_cast<std::size_t>(D), 0.0);
    m.pos.assign(static_cast<std::size_t>(S * D), 0.0);
    m.Wq.assign(static_cast<std::size_t>(D * D), 0.0);
    m.Wk.assign(static_cast<std::size_t>(D * D), 0.0);
    m.Wv.assign(static_cast<std::size_t>(D * D), 0.0);
    m.Wo.assign(static_cast<std::size_t>(D * D), 0.0);
    m.Wc.assign(static_cast<std::size_t>(K * D), 0.0);
    m.bc.assign(static_cast<std::size_t>(K), 0.0);
    const double se = std::sqrt(1.0 / static_cast<double>(std::max(1, C)));
    const double sd = std::sqrt(1.0 / static_cast<double>(std::max(1, D)));
    for (double& v : m.We) v = rng.normal() * se;
    for (double& v : m.pos) v = rng.normal() * 0.02;
    for (double& v : m.Wq) v = rng.normal() * sd;
    for (double& v : m.Wk) v = rng.normal() * sd;
    for (double& v : m.Wv) v = rng.normal() * sd;
    for (double& v : m.Wo) v = rng.normal() * sd;
    for (double& v : m.Wc) v = rng.normal() * sd;
    return m;
}

ForwardResult transformer_forward(const TinyTransformer& m,
                                  const std::vector<double>& x,
                                  double temperature) {
    TCache c = transformer_forward_cache(m, x, temperature);
    ForwardResult r;
    r.logits = c.logits;
    r.probs = c.probs;
    r.hidden = c.pooled;
    return r;
}

TinyTransformer train_transformer(const LabeledSet& data, int din, int classes,
                                  int seq, int dmodel, std::uint64_t init_seed,
                                  const TrainConfig& cfg) {
    TinyTransformer m = make_transformer(din, classes, seq, dmodel, init_seed);
    const int N = static_cast<int>(data.X.size());
    if (N <= 0 || din <= 0 || classes <= 0) return m;
    const int epochs = std::max(0, cfg.epochs);
    if (epochs == 0) return m;
    std::vector<double> norm_w(static_cast<std::size_t>(N), 1.0);
    double sum_w = 0.0;
    if (!data.weight.empty()) {
        for (int i = 0; i < N; ++i) {
            norm_w[static_cast<std::size_t>(i)] =
                (i < static_cast<int>(data.weight.size()))
                    ? std::max(0.0, data.weight[static_cast<std::size_t>(i)])
                    : 1.0;
            sum_w += norm_w[static_cast<std::size_t>(i)];
        }
    } else {
        sum_w = static_cast<double>(N);
    }
    if (!(sum_w > 0.0)) return m;

    std::vector<std::vector<double>*> params = {
        &m.We, &m.be, &m.pos, &m.Wq, &m.Wk, &m.Wv, &m.Wo, &m.Wc, &m.bc};
    std::vector<std::vector<double>> g;
    std::vector<std::vector<double>> m1(params.size()), v1(params.size());
    for (std::size_t p = 0; p < params.size(); ++p) {
        m1[p].assign(params[p]->size(), 0.0);
        v1[p].assign(params[p]->size(), 0.0);
    }
    const double beta1 = 0.9, beta2 = 0.999, eps = 1e-8;
    const double ls = std::min(0.5, std::max(0.0, cfg.label_smoothing));
    for (int epoch = 1; epoch <= epochs; ++epoch) {
        transformer_zero_grads(m, g);
        for (int i = 0; i < N; ++i) {
            const auto& x = data.X[static_cast<std::size_t>(i)];
            const double wt = norm_w[static_cast<std::size_t>(i)] / sum_w;
            const bool has_soft = !data.soft.empty() &&
                                  static_cast<std::size_t>(i) < data.soft.size() &&
                                  static_cast<int>(data.soft[static_cast<std::size_t>(i)].size()) == classes;
            const int y = (i < static_cast<int>(data.y.size())) ? data.y[static_cast<std::size_t>(i)] : 0;
            std::vector<double> target(static_cast<std::size_t>(classes), 0.0);
            for (int c = 0; c < classes; ++c) {
                if (has_soft) target[static_cast<std::size_t>(c)] =
                    std::max(0.0, data.soft[static_cast<std::size_t>(i)][static_cast<std::size_t>(c)]);
                else {
                    target[static_cast<std::size_t>(c)] = (c == y ? 1.0 : 0.0);
                    target[static_cast<std::size_t>(c)] =
                        (1.0 - ls) * target[static_cast<std::size_t>(c)] + ls / static_cast<double>(classes);
                }
            }
            TCache c = transformer_forward_cache(m, x, 1.0);
            transformer_sample_backprop(m, target, wt, c, g);
        }
        if (cfg.weight_decay > 0.0) {
            for (int p : {3, 4, 5, 6, 7}) {
                for (std::size_t j = 0; j < g[static_cast<std::size_t>(p)].size(); ++j)
                    g[static_cast<std::size_t>(p)][j] +=
                        cfg.weight_decay * (*params[static_cast<std::size_t>(p)])[j];
            }
        }
        const double bc1 = 1.0 - std::pow(beta1, epoch);
        const double bc2 = 1.0 - std::pow(beta2, epoch);
        for (std::size_t p = 0; p < params.size(); ++p) {
            auto& P = *params[p];
            for (std::size_t j = 0; j < P.size(); ++j) {
                m1[p][j] = beta1 * m1[p][j] + (1.0 - beta1) * g[p][j];
                v1[p][j] = beta2 * v1[p][j] + (1.0 - beta2) * g[p][j] * g[p][j];
                const double mh = m1[p][j] / bc1;
                const double vh = v1[p][j] / bc2;
                double step = cfg.lr * mh / (std::sqrt(vh) + eps);
                if (!std::isfinite(step)) step = 0.0;
                P[j] -= step;
            }
        }
    }
    return m;
}

EvalMetrics evaluate_transformer(const TinyTransformer& m,
                                 const std::vector<std::vector<double>>& X,
                                 const std::vector<int>& y, double temperature) {
    std::vector<std::vector<double>> probs;
    probs.reserve(X.size());
    for (const auto& x : X) probs.push_back(transformer_forward(m, x, temperature).probs);
    return evaluate_prob_rows(probs, y);
}

double transformer_gradient_check(const TinyTransformer& m, const LabeledSet& data,
                                  int samples) {
    if (data.X.empty() || data.y.empty()) return 0.0;
    const int classes = m.classes;
    const auto& x = data.X[0];
    const int y = data.y[0];
    std::vector<double> target(static_cast<std::size_t>(classes), 0.0);
    if (y >= 0 && y < classes) target[static_cast<std::size_t>(y)] = 1.0;
    TCache c = transformer_forward_cache(m, x, 1.0);
    std::vector<std::vector<double>> g;
    transformer_zero_grads(m, g);
    transformer_sample_backprop(m, target, 1.0, c, g);
    std::vector<std::vector<double>*> params = {
        &const_cast<TinyTransformer&>(m).We, &const_cast<TinyTransformer&>(m).be,
        &const_cast<TinyTransformer&>(m).pos, &const_cast<TinyTransformer&>(m).Wq,
        &const_cast<TinyTransformer&>(m).Wk, &const_cast<TinyTransformer&>(m).Wv,
        &const_cast<TinyTransformer&>(m).Wo, &const_cast<TinyTransformer&>(m).Wc,
        &const_cast<TinyTransformer&>(m).bc};
    Rng rng(0xC0FFEEULL);
    double max_rel = 0.0;
    int checked = 0;
    const double eps = 1e-6;
    for (int t = 0; t < samples * 4 && checked < samples; ++t) {
        const int p = static_cast<int>(rng.next() % params.size());
        if (params[static_cast<std::size_t>(p)]->empty()) continue;
        const std::size_t j = static_cast<std::size_t>(rng.next() % params[static_cast<std::size_t>(p)]->size());
        TinyTransformer mp = m, mm = m;
        std::vector<std::vector<double>*> pp = {
            &mp.We, &mp.be, &mp.pos, &mp.Wq, &mp.Wk, &mp.Wv, &mp.Wo, &mp.Wc, &mp.bc};
        std::vector<std::vector<double>*> pm = {
            &mm.We, &mm.be, &mm.pos, &mm.Wq, &mm.Wk, &mm.Wv, &mm.Wo, &mm.Wc, &mm.bc};
        (*pp[static_cast<std::size_t>(p)])[j] += eps;
        (*pm[static_cast<std::size_t>(p)])[j] -= eps;
        const double lp = transformer_single_loss(mp, x, y);
        const double lm = transformer_single_loss(mm, x, y);
        const double num = (lp - lm) / (2.0 * eps);
        const double ana = g[static_cast<std::size_t>(p)][j];
        const double denom = std::max(1e-7, std::fabs(ana) + std::fabs(num));
        const double rel = std::fabs(ana - num) / denom;
        max_rel = std::max(max_rel, rel);
        ++checked;
    }
    return max_rel;
}

} // namespace p2al2
} // namespace frontier
} // namespace cyber
