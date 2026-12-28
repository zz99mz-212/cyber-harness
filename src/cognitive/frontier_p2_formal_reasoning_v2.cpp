/*
 * P2-FORMAL2 — deterministic formal reasoning R&D benchmark v2 (owned module).
 * QBF/FOL, recursive Datalog, linear ranking synthesis, temporal Kripke.
 * R&D only; no production call path.  See header for contracts.
 */
#include "cyber/frontier_p2_formal_reasoning_v2.hpp"

#include <z3++.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <limits>
#include <map>
#include <numeric>
#include <queue>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace cyber::frontier::p2formal2 {

namespace {

struct Rng {
    u64 s;
    explicit Rng(u64 seed) : s(seed ? seed : 0x9E3779B97F4A7C15ULL) {}
    u64 next() {
        s += 0x9E3779B97F4A7C15ULL;
        return splitmix64(s);
    }
    int i(int lo, int hi) { /* inclusive */
        return lo + static_cast<int>(next() % static_cast<u64>(hi - lo + 1));
    }
    bool coin(int pct = 50) { return static_cast<int>(next() % 100) < pct; }
    template <class T>
    void shuffle(std::vector<T>& v) {
        for (std::size_t i = v.size(); i > 1; --i) {
            std::size_t j = next() % i;
            std::swap(v[i - 1], v[j]);
        }
    }
};

double sigmoid(double z) {
    if (z > 30.0) return 1.0;
    if (z < -30.0) return 0.0;
    return 1.0 / (1.0 + std::exp(-z));
}

struct MomentumAdam {
    std::vector<double> m;
    std::vector<double> v;
    int t = 0;
    void init(std::size_t n) { m.assign(n, 0.0); v.assign(n, 0.0); t = 0; }
    void step(std::vector<double>& p, const std::vector<double>& g, double lr) {
        ++t;
        const double b1 = 0.9, b2 = 0.999, eps = 1e-8;
        for (std::size_t i = 0; i < p.size(); ++i) {
            m[i] = b1 * m[i] + (1 - b1) * g[i];
            v[i] = b2 * v[i] + (1 - b2) * g[i] * g[i];
            double mh = m[i] / (1.0 - std::pow(b1, t));
            double vh = v[i] / (1.0 - std::pow(b2, t));
            p[i] -= lr * mh / (std::sqrt(vh) + eps);
        }
    }
};

std::vector<double> rand_init(std::size_t n, u64 seed, double scale) {
    Rng rng(seed);
    std::vector<double> w(n);
    for (std::size_t i = 0; i < n; ++i) {
        double u = static_cast<double>(rng.next() >> 11) /
                   static_cast<double>(1ULL << 53);
        w[i] = (2.0 * u - 1.0) * scale;
    }
    return w;
}

} // namespace

/* ====================================================================== */
/* RNG / tiny deterministic models                                        */
/* ====================================================================== */

u64 splitmix64(u64 x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

u64 derive_seed(u64 master, int family, int split_tag, int index) noexcept {
    u64 x = master ^ (static_cast<u64>(family + 1) * 0x9E3779B97F4A7C15ULL);
    x ^= static_cast<u64>(split_tag + 1) * 0xD1B54A32D192ED03ULL;
    x ^= static_cast<u64>(index + 1) * 0x94D049BB133111EBULL;
    return splitmix64(x);
}

double TinyLinear::score(const std::vector<double>& x) const {
    double z = b;
    std::size_t n = std::min(w.size(), x.size());
    for (std::size_t i = 0; i < n; ++i) z += w[i] * x[i];
    return z;
}

int TinyMLP::param_count() const {
    return static_cast<int>(w1.size() + b1.size() + w2.size() + 1);
}

double TinyMLP::score(const std::vector<double>& x) const {
    double z = b2;
    for (int j = 0; j < hidden; ++j) {
        double a = b1[j];
        const double* row = &w1[static_cast<std::size_t>(j) * din];
        for (int k = 0; k < din; ++k) a += row[k] * (k < static_cast<int>(x.size()) ? x[k] : 0.0);
        z += w2[j] * std::tanh(a);
    }
    return z;
}

TinyLinear train_linear_binary(const std::vector<std::vector<double>>& x,
                               const std::vector<int>& y, int epochs, u64 seed,
                               ModelInfo* info, bool shuffled_labels) {
    TinyLinear m;
    if (x.empty()) return m;
    const int d = static_cast<int>(x[0].size());
    m.w = rand_init(static_cast<std::size_t>(d), seed, 0.05);
    m.b = 0.0;
    std::vector<int> labels = y;
    if (shuffled_labels && labels.size() > 1) {
        Rng rng(seed ^ 0xF00DF00DULL);
        rng.shuffle(labels);
        if (labels == y) std::reverse(labels.begin(), labels.end());
    }
    std::vector<double> params(static_cast<std::size_t>(d) + 1);
    for (int i = 0; i < d; ++i) params[i] = m.w[i];
    params[d] = 0.0;
    MomentumAdam opt;
    opt.init(params.size());
    double loss = 0.0;
    for (int ep = 0; ep < epochs; ++ep) {
        std::vector<double> g(params.size(), 0.0);
        loss = 0.0;
        for (std::size_t s = 0; s < x.size(); ++s) {
            double z = 0.0;
            for (int i = 0; i < d; ++i)
                z += (i < static_cast<int>(x[s].size()) ? params[i] * x[s][i] : 0.0);
            z += params[d];
            double p = sigmoid(z);
            double yy = static_cast<double>(labels[s]);
            loss += (yy > 0.5) ? -std::log(std::max(p, 1e-9)) : -std::log(std::max(1.0 - p, 1e-9));
            double dz = p - yy;
            for (int i = 0; i < d; ++i)
                if (i < static_cast<int>(x[s].size())) g[i] += dz * x[s][i];
            g[d] += dz;
        }
        for (double& gg : g) gg /= static_cast<double>(x.size());
        opt.step(params, g, 0.05);
    }
    for (int i = 0; i < d; ++i) m.w[i] = params[i];
    m.b = params[d];
    if (info) {
        info->params = m.param_count();
        info->examples = static_cast<int>(x.size());
        info->epochs = epochs;
        info->train_loss = loss / static_cast<double>(x.size());
        int correct = 0;
        for (std::size_t s = 0; s < x.size(); ++s) {
            bool pred = m.score(x[s]) >= 0.0;
            if (static_cast<int>(pred) == (labels[s] > 0 ? 1 : 0)) ++correct;
        }
        info->train_accuracy = static_cast<double>(correct) / static_cast<double>(x.size());
        info->mode = shuffled_labels ? "linear-binary-shuffled" : "linear-binary";
    }
    return m;
}

TinyMLP train_mlp_binary(const std::vector<std::vector<double>>& x,
                         const std::vector<int>& y, int hidden, int epochs, u64 seed,
                         ModelInfo* info, bool shuffled_labels) {
    TinyMLP m;
    if (x.empty()) return m;
    m.din = static_cast<int>(x[0].size());
    m.hidden = hidden;
    m.w1 = rand_init(static_cast<std::size_t>(m.hidden) * m.din, seed ^ 0xA11CEULL,
                     1.0 / std::sqrt(static_cast<double>(std::max(1, m.din))));
    m.b1 = rand_init(static_cast<std::size_t>(m.hidden), seed ^ 0xBEEFULL, 0.05);
    m.w2 = rand_init(static_cast<std::size_t>(m.hidden), seed ^ 0xCAFEULL, 0.2);
    m.b2 = 0.0;
    std::vector<int> labels = y;
    if (shuffled_labels && labels.size() > 1) {
        Rng rng(seed ^ 0xF00DF00DULL);
        rng.shuffle(labels);
        if (labels == y) std::reverse(labels.begin(), labels.end());
    }
    std::vector<double> p1 = m.w1, p2 = m.b1, p3 = m.w2;
    double p4 = m.b2;
    MomentumAdam o1, o2, o3;
    o1.init(p1.size());
    o2.init(p2.size());
    o3.init(p3.size());
    double loss = 0.0;
    for (int ep = 0; ep < epochs; ++ep) {
        std::vector<double> g1(p1.size(), 0.0), g2(p2.size(), 0.0), g3(p3.size(), 0.0);
        double g4 = 0.0;
        loss = 0.0;
        for (std::size_t s = 0; s < x.size(); ++s) {
            std::vector<double> h(static_cast<std::size_t>(m.hidden), 0.0);
            double z = p4;
            for (int j = 0; j < m.hidden; ++j) {
                double a = p2[j];
                const double* row = &p1[static_cast<std::size_t>(j) * m.din];
                for (int k = 0; k < m.din; ++k) {
                    double xv = k < static_cast<int>(x[s].size()) ? x[s][k] : 0.0;
                    a += row[k] * xv;
                }
                h[j] = std::tanh(a);
                z += p3[j] * h[j];
            }
            double pr = sigmoid(z);
            double yy = static_cast<double>(labels[s]);
            loss += (yy > 0.5) ? -std::log(std::max(pr, 1e-9)) : -std::log(std::max(1.0 - pr, 1e-9));
            double dz = pr - yy;
            g4 += dz;
            for (int j = 0; j < m.hidden; ++j) {
                g3[j] += dz * h[j];
                double dh = dz * p3[j] * (1.0 - h[j] * h[j]);
                g2[j] += dh;
                double* grow = &g1[static_cast<std::size_t>(j) * m.din];
                for (int k = 0; k < m.din; ++k) {
                    double xv = k < static_cast<int>(x[s].size()) ? x[s][k] : 0.0;
                    grow[k] += dh * xv;
                }
            }
        }
        double inv = 1.0 / static_cast<double>(x.size());
        for (double& v : g1) v *= inv;
        for (double& v : g2) v *= inv;
        for (double& v : g3) v *= inv;
        g4 *= inv;
        o1.step(p1, g1, 0.03);
        o2.step(p2, g2, 0.03);
        o3.step(p3, g3, 0.03);
        p4 -= 0.03 * g4;
    }
    m.w1 = p1;
    m.b1 = p2;
    m.w2 = p3;
    m.b2 = p4;
    if (info) {
        info->params = m.param_count();
        info->examples = static_cast<int>(x.size());
        info->epochs = epochs;
        info->train_loss = loss / static_cast<double>(x.size());
        int correct = 0;
        for (std::size_t s = 0; s < x.size(); ++s) {
            bool pred = m.score(x[s]) >= 0.0;
            if (static_cast<int>(pred) == (labels[s] > 0 ? 1 : 0)) ++correct;
        }
        info->train_accuracy = static_cast<double>(correct) / static_cast<double>(x.size());
        info->mode = shuffled_labels ? "mlp-binary-shuffled" : "mlp-binary";
    }
    return m;
}

/* ====================================================================== */
/* QBF / finite-domain first-order logic                                  */
/* ====================================================================== */

namespace {

bool qbf_atom_eval(const QbfTask& t, int atom_id, const std::vector<int>& assign) {
    const int baseB = t.nunary * t.nvars;
    const int baseE = baseB + t.nvars * t.nvars;
    if (atom_id < baseB) {
        int p = atom_id / t.nvars;
        int v = atom_id % t.nvars;
        return t.unary[p][assign[v]] != 0;
    }
    if (atom_id < baseE) {
        int rem = atom_id - baseB;
        int v1 = rem / t.nvars;
        int v2 = rem % t.nvars;
        return t.binary[assign[v1]][assign[v2]] != 0;
    }
    int rem = atom_id - baseE;
    int v1 = rem / t.nvars;
    int v2 = rem % t.nvars;
    return assign[v1] == assign[v2];
}

bool qbf_matrix_eval(const QbfTask& t, const std::vector<int>& assign) {
    for (const auto& c : t.clauses) {
        bool sat = false;
        for (int lit : c) {
            int id = std::abs(lit) - 1;
            bool v = qbf_atom_eval(t, id, assign);
            if (lit < 0) v = !v;
            if (v) { sat = true; break; }
        }
        if (!sat) return false;
    }
    return true;
}

bool qbf_rec_exact(const QbfTask& t, int idx, std::vector<int>& assign) {
    if (idx == t.nvars) return qbf_matrix_eval(t, assign);
    if (t.quant[idx] == 0) {
        for (int d = 0; d < t.domain; ++d) {
            assign[idx] = d;
            if (!qbf_rec_exact(t, idx + 1, assign)) return false;
        }
        return true;
    }
    for (int d = 0; d < t.domain; ++d) {
        assign[idx] = d;
        if (qbf_rec_exact(t, idx + 1, assign)) return true;
    }
    return false;
}

bool qbf_z3_truth_impl(const QbfTask& t) {
    z3::context ctx;
    std::vector<int> assign(static_cast<std::size_t>(t.nvars), 0);
    std::function<z3::expr(int)> build = [&](int idx) -> z3::expr {
        if (idx == t.nvars) {
            return ctx.bool_val(qbf_matrix_eval(t, assign));
        }
        if (t.quant[idx] == 0) {
            z3::expr_vector v(ctx);
            for (int d = 0; d < t.domain; ++d) {
                assign[idx] = d;
                v.push_back(build(idx + 1));
            }
            return z3::mk_and(v);
        }
        z3::expr_vector v(ctx);
        for (int d = 0; d < t.domain; ++d) {
            assign[idx] = d;
            v.push_back(build(idx + 1));
        }
        return z3::mk_or(v);
    };
    z3::expr e = build(0);
    z3::solver s(ctx);
    s.add(e);
    auto r = s.check();
    if (r == z3::sat) return true;
    if (r == z3::unsat) return false;
    throw std::runtime_error("qbf z3 unknown");
}

std::vector<double> qbf_features(const QbfTask& t, const std::vector<int>& assign,
                                 int idx, int d) {
    const int baseB = t.nunary * t.nvars;
    const int baseE = baseB + t.nvars * t.nvars;
    std::vector<int> a = assign;
    if (idx >= 0 && idx < t.nvars) a[idx] = d;
    int sat = 0, fals = 0, open = 0;
    for (const auto& c : t.clauses) {
        bool c_sat = false, c_fals = true;
        for (int lit : c) {
            int id = std::abs(lit) - 1;
            bool def = true;
            bool val = false;
            if (id < baseB) {
                int v = id % t.nvars;
                if (a[v] < 0) def = false;
                else val = t.unary[id / t.nvars][a[v]] != 0;
            } else if (id < baseE) {
                int rem = id - baseB;
                int v1 = rem / t.nvars, v2 = rem % t.nvars;
                if (a[v1] < 0 || a[v2] < 0) def = false;
                else val = t.binary[a[v1]][a[v2]] != 0;
            } else {
                int rem = id - baseE;
                int v1 = rem / t.nvars, v2 = rem % t.nvars;
                if (a[v1] < 0 || a[v2] < 0) def = false;
                else val = (a[v1] == a[v2]);
            }
            if (!def) { c_fals = false; continue; }
            if (lit < 0) val = !val;
            if (val) { c_sat = true; break; }
        }
        if (c_sat) ++sat;
        else if (c_fals) ++fals;
        else ++open;
    }
    const double nc = static_cast<double>(std::max<std::size_t>(1, t.clauses.size()));
    const double quant = (t.quant[idx] == 1) ? 1.0 : 0.0;
    const double depth = t.nvars > 1 ? static_cast<double>(idx) / (t.nvars - 1) : 0.0;
    const double dnorm = t.domain > 1 ? (2.0 * d / (t.domain - 1)) - 1.0 : 0.0;
    const double d01 = t.domain > 0 ? static_cast<double>(d) / t.domain : 0.0;
    return {quant, depth, dnorm, d01,
            static_cast<double>(sat) / nc, static_cast<double>(fals) / nc,
            static_cast<double>(open) / nc,
            (static_cast<double>(sat) - 1.5 * static_cast<double>(fals)) / nc,
            1.0};
}

double qbf_local_score(const std::vector<double>& f) { return f[7]; }

struct QbfStrategy {
    bool result = false;
    std::map<std::string, int> strat;
};

struct QbfSearch {
    const QbfTask& t;
    int mode = 0; /* 0 systematic,1 random,2 heuristic,3 learned-linear,4 learned-mlp,5 portfolio */
    const QbfModels* models = nullptr;
    Rng rng;
    int budget = 1000000;
    int work = 0;
    bool aborted = false;

    std::vector<int> order(const std::vector<int>& assign, int idx) {
        std::vector<int> ds(static_cast<std::size_t>(t.domain));
        std::iota(ds.begin(), ds.end(), 0);
        if (mode == 1) {
            rng.shuffle(ds);
            return ds;
        }
        if (mode == 0) return ds;
        std::vector<std::pair<double, int>> scored;
        for (int d : ds) {
            auto feat = qbf_features(t, assign, idx, d);
            double score = 0.0;
            if (mode == 2) {
                double des = (t.quant[idx] == 1) ? qbf_local_score(feat) : -qbf_local_score(feat);
                score = des;
            } else if (mode == 3 && models) {
                score = models->linear.score(feat);
            } else if (mode == 4 && models) {
                score = models->mlp.score(feat);
            } else if (mode == 5 && models) {
                double des = (t.quant[idx] == 1) ? qbf_local_score(feat) : -qbf_local_score(feat);
                score = des * 2.0 + 0.5 * models->linear.score(feat) + 0.5 * models->mlp.score(feat);
            }
            scored.push_back({score, d});
        }
        std::stable_sort(scored.begin(), scored.end(),
                         [](const auto& a, const auto& b) {
                             if (a.first != b.first) return a.first > b.first;
                             return a.second < b.second;
                         });
        for (std::size_t i = 0; i < scored.size(); ++i) ds[i] = scored[i].second;
        return ds;
    }

    QbfStrategy rec(int idx, std::vector<int>& assign, const std::string& prefix) {
        QbfStrategy out;
        if (aborted) return out;
        ++work;
        if (work > budget) { aborted = true; return out; }
        if (idx == t.nvars) {
            out.result = qbf_matrix_eval(t, assign);
            return out;
        }
        auto ds = order(assign, idx);
        if (t.quant[idx] == 1) {
            std::map<std::string, int> collected;
            for (int d : ds) {
                assign[idx] = d;
                std::string cp = prefix.empty() ? std::to_string(d) : prefix + "," + std::to_string(d);
                QbfStrategy ch = rec(idx + 1, assign, cp);
                if (aborted) return out;
                if (ch.result) {
                    out.result = true;
                    for (const auto& kv : ch.strat) collected[kv.first] = kv.second;
                    collected[prefix] = d;
                    out.strat = std::move(collected);
                    return out;
                }
                for (const auto& kv : ch.strat) collected[kv.first] = kv.second;
            }
            out.result = false;
            out.strat = std::move(collected);
            return out;
        }
        std::map<std::string, int> collected;
        for (int d : ds) {
            assign[idx] = d;
            std::string cp = prefix.empty() ? std::to_string(d) : prefix + "," + std::to_string(d);
            QbfStrategy ch = rec(idx + 1, assign, cp);
            if (aborted) return out;
            if (!ch.result) {
                out.result = false;
                for (const auto& kv : ch.strat) collected[kv.first] = kv.second;
                collected[prefix] = d;
                out.strat = std::move(collected);
                return out;
            }
            for (const auto& kv : ch.strat) collected[kv.first] = kv.second;
        }
        out.result = true;
        out.strat = std::move(collected);
        return out;
    }
};

std::string qbf_serialize_strategy(bool verdict, const std::map<std::string, int>& strat) {
    std::ostringstream o;
    o << "QBF_STRATEGY " << (verdict ? "TRUE" : "FALSE") << "\n";
    for (const auto& kv : strat) {
        o << "S " << (kv.first.empty() ? "-" : kv.first) << " " << kv.second << "\n";
    }
    return o.str();
}

void qbf_collect_train(const QbfTask& t, int idx, std::vector<int>& assign, const std::string& prefix,
                       std::vector<std::vector<double>>& xs, std::vector<int>& ys) {
    if (idx == t.nvars) return;
    const bool favorable = t.quant[idx] == 1; /* exists prefers true; forall prefers false */
    for (int d = 0; d < t.domain; ++d) {
        assign[idx] = d;
        auto feat = qbf_features(t, assign, idx, d);
        std::vector<int> child_assign = assign;
        bool child = qbf_rec_exact(t, idx + 1, child_assign);
        int label = (child == favorable) ? 1 : 0;
        xs.push_back(feat);
        ys.push_back(label);
        std::string cp = prefix.empty() ? std::to_string(d) : prefix + "," + std::to_string(d);
        qbf_collect_train(t, idx + 1, assign, cp, xs, ys);
    }
}

} // namespace

QbfTask make_qbf_task(u64 seed, int index) {
    const bool target = (index % 2 == 0);
    for (int attempt = 0; attempt < 600; ++attempt) {
        Rng rng(seed ^ splitmix64(static_cast<u64>(attempt + 1) * 0x9E3779B97F4A7C15ULL));
        QbfTask t;
        t.domain = rng.coin(55) ? 3 : 2;
        t.nvars = (t.domain == 2) ? (3 + rng.i(0, 1)) : 3;
        t.nunary = 2;
        t.quant.resize(static_cast<std::size_t>(t.nvars));
        for (int i = 0; i < t.nvars; ++i) t.quant[i] = rng.i(0, 1);
        bool anyF = false, anyE = false;
        for (int q : t.quant) { if (q == 0) anyF = true; else anyE = true; }
        if (!anyF || !anyE) t.quant[rng.i(0, t.nvars - 1)] ^= 1;
        t.unary.assign(static_cast<std::size_t>(t.nunary),
                       std::vector<int>(static_cast<std::size_t>(t.domain), 0));
        for (auto& row : t.unary)
            for (int& v : row) v = rng.i(0, 1);
        t.binary.assign(static_cast<std::size_t>(t.domain),
                        std::vector<int>(static_cast<std::size_t>(t.domain), 0));
        for (auto& row : t.binary)
            for (int& v : row) v = rng.i(0, 1);
        const int n_unary_atoms = t.nunary * t.nvars;
        const int n_bin_atoms = t.nvars * t.nvars;
        const int n_eq_atoms = t.nvars * t.nvars;
        const int n_atoms = n_unary_atoms + n_bin_atoms + n_eq_atoms;
        const int nclauses = rng.i(5, 8);
        t.clauses.clear();
        for (int ci = 0; ci < nclauses; ++ci) {
            int len = rng.i(2, 3);
            std::vector<int> cl;
            for (int li = 0; li < len; ++li) {
                int id;
                int kind = rng.i(0, 99);
                if (kind < 45) {
                    int p = rng.i(0, t.nunary - 1);
                    int v = rng.i(0, t.nvars - 1);
                    id = p * t.nvars + v;
                } else if (kind < 75) {
                    int v1 = rng.i(0, t.nvars - 1);
                    int v2 = rng.i(0, t.nvars - 1);
                    id = n_unary_atoms + v1 * t.nvars + v2;
                } else {
                    int v1 = rng.i(0, t.nvars - 1);
                    int v2 = rng.i(0, t.nvars - 1);
                    id = n_unary_atoms + n_bin_atoms + v1 * t.nvars + v2;
                }
                if (id < 0 || id >= n_atoms) id = 0;
                int lit = (id + 1) * (rng.coin(50) ? 1 : -1);
                bool dup = false;
                for (int old : cl) if (old == lit || old == -lit) dup = true;
                if (!dup) cl.push_back(lit);
            }
            if (cl.empty()) cl.push_back(1);
            t.clauses.push_back(cl);
        }
        bool truth = qbf_truth_exact(t);
        if (truth == target) {
            t.truth = truth;
            return t;
        }
    }
    /* deterministic fallback should not be reached often */
    QbfTask t;
    t.domain = 2; t.nvars = 3; t.nunary = 1;
    t.quant = {0, 1, 0};
    t.unary = {{1, 0}};
    t.binary = {{0, 0}, {0, 0}};
    t.clauses = {{1}, {-1}};
    t.truth = qbf_truth_exact(t);
    return t;
}

bool qbf_truth_exact(const QbfTask& t) {
    std::vector<int> assign(static_cast<std::size_t>(t.nvars), 0);
    return qbf_rec_exact(t, 0, assign);
}

bool qbf_z3_check(const QbfTask& t) {
    bool z = qbf_z3_truth_impl(t);
    return z == qbf_truth_exact(t);
}

bool validate_qbf_certificate(const QbfTask& t, const std::string& cert, std::string& why) {
    std::istringstream is(cert);
    std::string first;
    if (!std::getline(is, first)) { why = "empty cert"; return false; }
    {
        std::istringstream ls(first);
        std::string tag, verdict;
        if (!(ls >> tag >> verdict) || tag != "QBF_STRATEGY" ||
            (verdict != "TRUE" && verdict != "FALSE")) {
            why = "bad header"; return false;
        }
        bool want_true = verdict == "TRUE";
        std::map<std::string, int> strat;
        std::string line;
        while (std::getline(is, line)) {
            if (line.empty()) continue;
            std::istringstream ls3(line);
            std::string tag2, key;
            int choice = -1;
            if (!(ls3 >> tag2 >> key >> choice) || tag2 != "S") { why = "bad S line"; return false; }
            if (choice < 0 || choice >= t.domain) { why = "choice out of range"; return false; }
            if (strat.count(key)) { why = "duplicate key"; return false; }
            if (key != "-") {
                std::istringstream ks(key);
                std::string part;
                int cnt = 0;
                while (std::getline(ks, part, ',')) {
                    if (part.empty()) { why = "bad prefix"; return false; }
                    for (char ch : part) if (ch < '0' || ch > '9') { why = "bad prefix digit"; return false; }
                    int v = std::stoi(part);
                    if (v < 0 || v >= t.domain) { why = "prefix value out of range"; return false; }
                    ++cnt;
                }
                if (cnt < 1 || cnt >= t.nvars) { why = "prefix length bad"; return false; }
            }
            strat[key] = choice;
        }
        std::vector<int> assign(static_cast<std::size_t>(t.nvars), 0);
        std::function<bool(int, const std::string&)> check =
            [&](int idx, const std::string& prefix) -> bool {
            if (idx == t.nvars) {
                bool val = qbf_matrix_eval(t, assign);
                return want_true ? val : !val;
            }
            bool winner_chooses = want_true ? (t.quant[idx] == 1) : (t.quant[idx] == 0);
            if (winner_chooses) {
                std::string key = prefix.empty() ? "-" : prefix;
                auto it = strat.find(key);
                if (it == strat.end()) return false;
                int d = it->second;
                if (d < 0 || d >= t.domain) return false;
                assign[idx] = d;
                std::string cp = prefix.empty() ? std::to_string(d) : prefix + "," + std::to_string(d);
                return check(idx + 1, cp);
            }
            for (int d = 0; d < t.domain; ++d) {
                assign[idx] = d;
                std::string cp = prefix.empty() ? std::to_string(d) : prefix + "," + std::to_string(d);
                if (!check(idx + 1, cp)) return false;
            }
            return true;
        };
        bool ok = check(0, "");
        if (!ok) why = "strategy does not establish verdict";
        return ok;
    }
}

QbfModels train_qbf_models(const std::vector<QbfTask>& dev) {
    QbfModels m;
    std::vector<std::vector<double>> xs;
    std::vector<int> ys;
    for (const auto& t : dev) {
        std::vector<int> assign(static_cast<std::size_t>(t.nvars), 0);
        qbf_collect_train(t, 0, assign, "", xs, ys);
    }
    m.linear = train_linear_binary(xs, ys, 80, 0x101101ULL, &m.lin_info, false);
    m.mlp = train_mlp_binary(xs, ys, 8, 100, 0x202202ULL, &m.mlp_info, false);
    m.shuffled_linear = train_linear_binary(xs, ys, 80, 0x303303ULL, &m.shuf_lin_info, true);
    m.shuffled_mlp = train_mlp_binary(xs, ys, 8, 100, 0x404404ULL, &m.shuf_mlp_info, true);
    return m;
}

std::vector<QbfArm> all_qbf_arms() {
    return {QbfArm::ExactOracle, QbfArm::Z3Oracle, QbfArm::SystematicMinimax,
            QbfArm::RandomMinimax, QbfArm::HeuristicMinimax, QbfArm::LearnedMinimaxLinear,
            QbfArm::LearnedMinimaxMLP, QbfArm::LearnedShuffledControl, QbfArm::Portfolio};
}
const char* qbf_arm_name(QbfArm a) noexcept {
    switch (a) {
        case QbfArm::ExactOracle: return "exact_oracle";
        case QbfArm::Z3Oracle: return "z3_oracle";
        case QbfArm::SystematicMinimax: return "systematic_minimax";
        case QbfArm::RandomMinimax: return "random_minimax";
        case QbfArm::HeuristicMinimax: return "heuristic_minimax";
        case QbfArm::LearnedMinimaxLinear: return "learned_minimax_linear";
        case QbfArm::LearnedMinimaxMLP: return "learned_minimax_mlp";
        case QbfArm::LearnedShuffledControl: return "learned_shuffled_control";
        case QbfArm::Portfolio: return "portfolio";
    }
    return "unknown";
}
bool qbf_arm_is_oracle(QbfArm a) noexcept {
    return a == QbfArm::ExactOracle || a == QbfArm::Z3Oracle;
}

EvalResult solve_qbf(const QbfTask& t, QbfArm arm, const QbfModels& m, u64 seed,
                     int budget) {
    EvalResult r;
    if (arm == QbfArm::Z3Oracle) {
        bool z = qbf_z3_truth_impl(t);
        r.claimed = true;
        r.verdict = z ? "TRUE" : "FALSE";
        r.oracle = true;
        r.status = "ORACLE";
        r.cert_present = false;
        return r;
    }
    if (arm == QbfArm::LearnedShuffledControl) {
        QbfModels m2 = m;
        m2.linear = m.shuffled_linear;
        QbfSearch ss{t, 3, &m2, Rng(seed), budget, 0, false};
        std::vector<int> assign(static_cast<std::size_t>(t.nvars), 0);
        QbfStrategy st = ss.rec(0, assign, "");
        r.steps = ss.work;
        r.work = ss.work;
        if (!ss.aborted) {
            r.claimed = true;
            r.verdict = st.result ? "TRUE" : "FALSE";
            r.cert = qbf_serialize_strategy(st.result, st.strat);
            r.cert_present = true;
            r.status = "SOLVED";
        } else r.status = "BUDGET_EXCEEDED";
        return r;
    }
    QbfSearch s{t, 0, nullptr, Rng(seed), budget, 0, false};
    if (arm == QbfArm::ExactOracle) {
        s.budget = 100000000;
        s.mode = 0;
    } else if (arm == QbfArm::SystematicMinimax) s.mode = 0;
    else if (arm == QbfArm::RandomMinimax) s.mode = 1;
    else if (arm == QbfArm::HeuristicMinimax) s.mode = 2;
    else if (arm == QbfArm::LearnedMinimaxLinear) { s.mode = 3; s.models = &m; }
    else if (arm == QbfArm::LearnedMinimaxMLP) { s.mode = 4; s.models = &m; }
    else if (arm == QbfArm::Portfolio) { s.mode = 5; s.models = &m; }
    std::vector<int> assign(static_cast<std::size_t>(t.nvars), 0);
    QbfStrategy st = s.rec(0, assign, "");
    r.steps = s.work;
    r.work = s.work;
    if (arm == QbfArm::ExactOracle) r.oracle = true;
    if (!s.aborted) {
        r.claimed = true;
        r.verdict = st.result ? "TRUE" : "FALSE";
        r.cert = qbf_serialize_strategy(st.result, st.strat);
        r.cert_present = true;
        r.status = r.oracle ? "ORACLE" : "SOLVED";
    } else {
        r.status = "BUDGET_EXCEEDED";
    }
    return r;
}

/* ====================================================================== */
/* DATALOG / recursive entailment                                         */
/* ====================================================================== */

namespace {

bool d_is_const(const std::string& s) {
    if (s.size() < 2 || s[0] != 'c') return false;
    for (std::size_t i = 1; i < s.size(); ++i)
        if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
    return true;
}

int d_const_idx(const std::string& s) { return std::stoi(s.substr(1)); }

DAtom d_atom(const std::string& p, std::vector<std::string> a) {
    DAtom x; x.pred = p; x.args = std::move(a); return x;
}

std::vector<std::string> d_rule_vars(const DRule& r) {
    std::vector<std::string> v;
    auto add = [&](const DAtom& a) {
        for (const auto& s : a.args)
            if (!d_is_const(s) && std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s);
    };
    add(r.head);
    for (const auto& b : r.body) add(b);
    std::sort(v.begin(), v.end());
    return v;
}

DAtom d_inst_atom(const DAtom& a, const std::map<std::string, std::string>& env) {
    DAtom out = a;
    for (auto& s : out.args) {
        if (!d_is_const(s)) {
            auto it = env.find(s);
            if (it != env.end()) s = it->second;
        }
    }
    return out;
}

struct DGroundInst {
    int rule_idx = 0;
    std::string head;
    std::vector<std::string> body;
    std::string subst; /* x=c0,y=c1 sorted for cert serialization */
};

struct DAllGround {
    std::vector<DGroundInst> insts;
    std::vector<std::string> head_atoms; /* per rule idx index; not used */
};

void d_ground_rule(const DatalogTask& t, int ridx,
                   const std::vector<std::string>& vars, int depth,
                   std::map<std::string, std::string>& env,
                   std::vector<DGroundInst>& out) {
    if (depth == static_cast<int>(vars.size())) {
        const DRule& r = t.rules[static_cast<std::size_t>(ridx)];
        DGroundInst g;
        g.rule_idx = ridx;
        g.head = datalog_atom_str(d_inst_atom(r.head, env));
        for (const auto& b : r.body) g.body.push_back(datalog_atom_str(d_inst_atom(b, env)));
        std::ostringstream ss;
        for (std::size_t i = 0; i < vars.size(); ++i) {
            if (i) ss << ",";
            ss << vars[i] << "=" << env[vars[i]];
        }
        g.subst = vars.empty() ? "-" : ss.str();
        out.push_back(std::move(g));
        return;
    }
    for (int c = 0; c < t.nconst; ++c) {
        env[vars[static_cast<std::size_t>(depth)]] = "c" + std::to_string(c);
        d_ground_rule(t, ridx, vars, depth + 1, env, out);
    }
}

std::vector<DGroundInst> d_ground_all(const DatalogTask& t,
                                      const std::vector<int>& rule_subset) {
    std::vector<DGroundInst> out;
    for (int ridx : rule_subset) {
        if (ridx < 0 || ridx >= static_cast<int>(t.rules.size())) continue;
        auto vars = d_rule_vars(t.rules[static_cast<std::size_t>(ridx)]);
        std::map<std::string, std::string> env;
        d_ground_rule(t, ridx, vars, 0, env, out);
    }
    return out;
}

std::set<std::string> d_fact_atoms(const DatalogTask& t) {
    std::set<std::string> s;
    for (const auto& f : t.facts) s.insert(datalog_atom_str(f.atom));
    return s;
}

std::vector<std::string> d_atom_universe(const DatalogTask& t) {
    std::map<std::string, int> arity;
    auto add = [&](const DAtom& a) { arity[a.pred] = static_cast<int>(a.args.size()); };
    for (const auto& f : t.facts) add(f.atom);
    for (const auto& r : t.rules) {
        add(r.head);
        for (const auto& b : r.body) add(b);
    }
    add(t.query);
    std::vector<std::string> out;
    for (const auto& kv : arity) {
        int ar = kv.second;
        if (ar == 0) {
            out.push_back(kv.first + "()");
        } else if (ar == 1) {
            for (int a = 0; a < t.nconst; ++a)
                out.push_back(kv.first + "(c" + std::to_string(a) + ")");
        } else if (ar == 2) {
            for (int a = 0; a < t.nconst; ++a)
                for (int b = 0; b < t.nconst; ++b)
                    out.push_back(kv.first + "(c" + std::to_string(a) + ",c" + std::to_string(b) + ")");
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

bool d_parse_atom(const std::string& s, int nconst, DAtom& out) {
    auto lp = s.find('(');
    if (lp == std::string::npos || s.empty() || s.back() != ')') return false;
    out.pred = s.substr(0, lp);
    if (out.pred.empty()) return false;
    std::string inner = s.substr(lp + 1, s.size() - lp - 2);
    out.args.clear();
    if (!inner.empty()) {
        std::istringstream is(inner);
        std::string part;
        while (std::getline(is, part, ',')) {
            if (!d_is_const(part)) return false;
            int ci = d_const_idx(part);
            if (ci < 0 || ci >= nconst) return false;
            out.args.push_back(part);
        }
    }
    return true;
}

} // namespace

std::string datalog_atom_str(const DAtom& a) {
    std::ostringstream o;
    o << a.pred << "(";
    for (std::size_t i = 0; i < a.args.size(); ++i) {
        if (i) o << ",";
        o << a.args[i];
    }
    o << ")";
    return o.str();
}

DatalogTask make_datalog_task(u64 seed, int index) {
    const bool target = (index % 2 == 0);
    for (int attempt = 0; attempt < 800; ++attempt) {
        Rng rng(seed ^ splitmix64(static_cast<u64>(attempt + 1) * 0xD1B54A32D192ED03ULL));
        DatalogTask t;
        t.nconst = 6 + rng.i(0, 1);
        const int N = t.nconst;
        std::set<std::pair<int, int>> edge_set;
        auto add_edge = [&](int a, int b) {
            if (a == b || a < 0 || b < 0 || a >= N || b >= N) return;
            edge_set.insert({a, b});
        };
        std::vector<int> C; /* query target constants */
        for (int c = 0; c < N; ++c) if (rng.coin(55)) C.push_back(c);
        rng.shuffle(C);
        while (static_cast<int>(C.size()) < 4) {
            int c = rng.i(0, N - 1);
            if (std::find(C.begin(), C.end(), c) == C.end()) C.push_back(c);
        }
        if (static_cast<int>(C.size()) > 4) C.resize(4);
        std::sort(C.begin(), C.end());
        std::vector<int> tagged;
        for (int c : C) if (rng.coin(55)) tagged.push_back(c);
        if (tagged.empty()) tagged.push_back(C[static_cast<std::size_t>(rng.i(0, 3))]);
        if (static_cast<int>(tagged.size()) == 4) tagged.pop_back();
        int qconst = rng.i(0, N - 1);
        if (target) {
            int tc = tagged[static_cast<std::size_t>(rng.i(0, static_cast<int>(tagged.size()) - 1))];
            /* planted path qconst -> ... -> tc of length 3..5 using distinct extra nodes where possible */
            std::vector<int> mids;
            for (int c = 0; c < N; ++c) if (c != qconst && c != tc) mids.push_back(c);
            rng.shuffle(mids);
            int plen = std::min(3 + rng.i(0, 2), 1 + static_cast<int>(mids.size()));
            int cur = qconst;
            for (int i = 0; i < plen - 1 && i < static_cast<int>(mids.size()); ++i) {
                add_edge(cur, mids[static_cast<std::size_t>(i)]);
                cur = mids[static_cast<std::size_t>(i)];
            }
            add_edge(cur, tc);
            int extra = rng.i(2, 4);
            for (int i = 0; i < extra; ++i) add_edge(rng.i(0, N - 1), rng.i(0, N - 1));
        } else {
            int ne = rng.i(6, 9);
            for (int i = 0; i < ne; ++i) add_edge(rng.i(0, N - 1), rng.i(0, N - 1));
            if (edge_set.empty()) add_edge(0, 1);
        }
        t.facts.clear();
        int fid = 0;
        for (const auto& e : edge_set) {
            DFact f; f.id = fid++;
            f.atom = d_atom("E", {"c" + std::to_string(e.first), "c" + std::to_string(e.second)});
            t.facts.push_back(f);
        }
        for (int c : tagged) {
            DFact f; f.id = fid++;
            f.atom = d_atom("Tag", {"c" + std::to_string(c)});
            t.facts.push_back(f);
        }
        t.rules.clear();
        int rid = 0;
        t.rules.push_back({rid++, d_atom("R", {"x", "y"}), {d_atom("E", {"x", "y"})}});
        t.rules.push_back({rid++, d_atom("R", {"x", "y"}),
                           {d_atom("E", {"x", "z"}), d_atom("R", {"z", "y"})}});
        t.rules.push_back({rid++, d_atom("R", {"x", "y"}),
                           {d_atom("R", {"x", "z"}), d_atom("E", {"z", "y"})}});
        for (int c : C) {
            std::string cc = "c" + std::to_string(c);
            t.rules.push_back({rid++, d_atom("Q", {"x"}),
                               {d_atom("R", {"x", cc}), d_atom("Tag", {cc})}});
        }
        t.rules.push_back({rid++, d_atom("U", {"x"}),
                           {d_atom("E", {"x", "y"}), d_atom("Tag", {"y"})}});
        t.rules.push_back({rid++, d_atom("V", {"x"}),
                           {d_atom("R", {"x", "y"}), d_atom("Tag", {"y"})}});
        t.query = d_atom("Q", {"c" + std::to_string(qconst)});
        bool ent = datalog_closure(t);
        if (ent == target) {
            t.entailed = ent;
            return t;
        }
    }
    DatalogTask t;
    t.nconst = 4;
    t.facts = {{0, d_atom("E", {"c0", "c1"})}, {1, d_atom("Tag", {"c1"})}};
    t.rules = {{0, d_atom("R", {"x", "y"}), {d_atom("E", {"x", "y"})}},
               {1, d_atom("Q", {"x"}), {d_atom("R", {"x", "c1"}), d_atom("Tag", {"c1"})}}};
    t.query = d_atom("Q", {"c0"});
    t.entailed = datalog_closure(t);
    return t;
}

bool datalog_closure(const DatalogTask& t) {
    std::vector<int> all_rules;
    for (int i = 0; i < static_cast<int>(t.rules.size()); ++i) all_rules.push_back(i);
    auto insts = d_ground_all(t, all_rules);
    std::set<std::string> derived = d_fact_atoms(t);
    const std::string qs = datalog_atom_str(t.query);
    if (derived.count(qs)) return true;
    bool changed = true;
    while (changed) {
        changed = false;
        for (const auto& g : insts) {
            if (derived.count(g.head)) continue;
            bool ok = true;
            for (const auto& b : g.body)
                if (!derived.count(b)) { ok = false; break; }
            if (ok) { derived.insert(g.head); changed = true; }
        }
    }
    return derived.count(qs) != 0;
}

namespace {

bool datalog_z3_truth_impl(const DatalogTask& t) {
    /* Exact monotone ground unrolling K = nconst + 3 steps, encoded as a
       deterministic recurrence over Bool variables and solved by Z3. */
    std::vector<int> all_rules;
    for (int i = 0; i < static_cast<int>(t.rules.size()); ++i) all_rules.push_back(i);
    auto insts = d_ground_all(t, all_rules);
    std::set<std::string> atom_set;
    for (const auto& f : t.facts) atom_set.insert(datalog_atom_str(f.atom));
    for (const auto& g : insts) {
        atom_set.insert(g.head);
        for (const auto& b : g.body) atom_set.insert(b);
    }
    atom_set.insert(datalog_atom_str(t.query));
    std::vector<std::string> atoms(atom_set.begin(), atom_set.end());
    std::map<std::string, int> aid;
    for (int i = 0; i < static_cast<int>(atoms.size()); ++i) aid[atoms[static_cast<std::size_t>(i)]] = i;
    /* group ground instances by head atom */
    std::vector<std::vector<int>> by_head(atoms.size());
    for (int gi = 0; gi < static_cast<int>(insts.size()); ++gi) {
        auto it = aid.find(insts[static_cast<std::size_t>(gi)].head);
        if (it != aid.end()) by_head[static_cast<std::size_t>(it->second)].push_back(gi);
    }
    const int K = t.nconst + 3;
    z3::context ctx;
    std::vector<std::vector<z3::expr>> x;
    for (int s = 0; s <= K; ++s) {
        std::vector<z3::expr> row;
        for (int a = 0; a < static_cast<int>(atoms.size()); ++a) {
            std::string nm = "d_" + std::to_string(s) + "_" + std::to_string(a);
            row.push_back(ctx.bool_const(nm.c_str()));
        }
        x.push_back(std::move(row));
    }
    std::set<std::string> facts = d_fact_atoms(t);
    z3::solver solver(ctx);
    for (int a = 0; a < static_cast<int>(atoms.size()); ++a) {
        bool isf = facts.count(atoms[static_cast<std::size_t>(a)]) != 0;
        solver.add(x[0][static_cast<std::size_t>(a)] == ctx.bool_val(isf));
    }
    for (int s = 0; s < K; ++s) {
        for (int a = 0; a < static_cast<int>(atoms.size()); ++a) {
            z3::expr rhs = x[static_cast<std::size_t>(s)][static_cast<std::size_t>(a)];
            z3::expr_vector supp(ctx);
            bool any = false;
            for (int gi : by_head[static_cast<std::size_t>(a)]) {
                const auto& g = insts[static_cast<std::size_t>(gi)];
                z3::expr body(ctx);
                bool first = true;
                for (const auto& b : g.body) {
                    auto it = aid.find(b);
                    if (it == aid.end()) continue;
                    z3::expr v = x[static_cast<std::size_t>(s)][static_cast<std::size_t>(it->second)];
                    if (first) { body = v; first = false; }
                    else body = body && v;
                }
                if (!first) { supp.push_back(body); any = true; }
            }
            if (any) rhs = rhs || z3::mk_or(supp);
            solver.add(x[static_cast<std::size_t>(s + 1)][static_cast<std::size_t>(a)] == rhs);
        }
    }
    auto qit = aid.find(datalog_atom_str(t.query));
    if (qit == aid.end()) return false;
    solver.push();
    solver.add(x[static_cast<std::size_t>(K)][static_cast<std::size_t>(qit->second)]);
    bool ztruth = (solver.check() == z3::sat);
    solver.pop();
    return ztruth;
}

} // namespace

bool datalog_z3_check(const DatalogTask& t) {
    return datalog_z3_truth_impl(t) == datalog_closure(t);
}

bool validate_datalog_certificate(const DatalogTask& t, const std::string& cert,
                                  std::string& why) {
    if (cert.rfind("DATALOG_FALSE_MODEL", 0) == 0) {
        std::set<std::string> F;
        std::istringstream is(cert);
        std::string line;
        std::getline(is, line);
        while (std::getline(is, line)) {
            if (line.empty()) continue;
            DAtom a;
            if (!d_parse_atom(line, t.nconst, a)) { why = "bad false-model atom"; return false; }
            F.insert(line);
        }
        const std::string qs = datalog_atom_str(t.query);
        if (!F.count(qs)) { why = "query not in false model"; return false; }
        for (const auto& f : t.facts) {
            if (F.count(datalog_atom_str(f.atom))) { why = "fact in false model"; return false; }
        }
        for (int ridx = 0; ridx < static_cast<int>(t.rules.size()); ++ridx) {
            const auto& r = t.rules[static_cast<std::size_t>(ridx)];
            auto vars = d_rule_vars(r);
            std::function<bool(int, std::map<std::string, std::string>&)> rec =
                [&](int depth, std::map<std::string, std::string>& env) -> bool {
                if (depth == static_cast<int>(vars.size())) {
                    const std::string hs = datalog_atom_str(d_inst_atom(r.head, env));
                    if (!F.count(hs)) return true;
                    for (const auto& b : r.body) {
                        if (F.count(datalog_atom_str(d_inst_atom(b, env)))) return true;
                    }
                    why = "false model not closed for rule " + std::to_string(ridx);
                    return false;
                }
                for (int c = 0; c < t.nconst; ++c) {
                    env[vars[static_cast<std::size_t>(depth)]] = "c" + std::to_string(c);
                    if (!rec(depth + 1, env)) return false;
                }
                return true;
            };
            std::map<std::string, std::string> env;
            if (!rec(0, env)) return false;
        }
        return true;
    }
    if (cert.rfind("DATALOG_PROOF", 0) != 0) { why = "unknown datalog cert"; return false; }
    std::istringstream is(cert);
    std::string line;
    std::getline(is, line);
    struct Node {
        bool fact = false;
        int fact_idx = -1;
        int rule_idx = -1;
        std::string atom;
        std::vector<int> children;
    };
    std::map<int, Node> nodes;
    int root = -1;
    while (std::getline(is, line)) {
        if (line.empty()) continue;
        std::istringstream ls(line);
        std::string tag;
        ls >> tag;
        if (tag == "ROOT") {
            if (!(ls >> root)) { why = "bad ROOT"; return false; }
        } else if (tag == "NODE") {
            int id = -1;
            std::string kind;
            if (!(ls >> id >> kind)) { why = "bad NODE"; return false; }
            if (nodes.count(id)) { why = "duplicate node"; return false; }
            Node nd;
            if (kind == "FACT") {
                nd.fact = true;
                if (!(ls >> nd.fact_idx)) { why = "bad FACT"; return false; }
                if (nd.fact_idx < 0 || nd.fact_idx >= static_cast<int>(t.facts.size())) {
                    why = "fact index out of range"; return false;
                }
                nd.atom = datalog_atom_str(t.facts[static_cast<std::size_t>(nd.fact_idx)].atom);
            } else if (kind == "RULE") {
                std::string subst, children;
                if (!(ls >> nd.rule_idx >> subst >> children)) { why = "bad RULE line"; return false; }
                if (nd.rule_idx < 0 || nd.rule_idx >= static_cast<int>(t.rules.size())) {
                    why = "rule index out of range"; return false;
                }
                const auto& r = t.rules[static_cast<std::size_t>(nd.rule_idx)];
                std::map<std::string, std::string> env;
                if (subst != "-") {
                    std::istringstream ss(subst);
                    std::string part;
                    while (std::getline(ss, part, ',')) {
                        auto eq = part.find('=');
                        if (eq == std::string::npos) { why = "bad subst"; return false; }
                        std::string var = part.substr(0, eq), val = part.substr(eq + 1);
                        DAtom tmp;
                        if (!d_parse_atom("X(" + val + ")", t.nconst, tmp)) {
                            why = "bad subst constant"; return false;
                        }
                        env[var] = val;
                    }
                }
                auto vars = d_rule_vars(r);
                for (const auto& v : vars)
                    if (!env.count(v)) { why = "missing substitution"; return false; }
                nd.atom = datalog_atom_str(d_inst_atom(r.head, env));
                std::vector<std::string> body_atoms;
                for (const auto& b : r.body) body_atoms.push_back(datalog_atom_str(d_inst_atom(b, env)));
                if (children != "-") {
                    std::istringstream ss(children);
                    std::string part;
                    while (std::getline(ss, part, ',')) {
                        int cid = -1;
                        try { cid = std::stoi(part); } catch (...) { why = "bad child id"; return false; }
                        nd.children.push_back(cid);
                    }
                }
                if (nd.children.size() != body_atoms.size()) { why = "child arity mismatch"; return false; }
                for (const int cid : nd.children) {
                    if (!nodes.count(cid) || cid >= id) { why = "child missing or not earlier"; return false; }
                    (void)body_atoms;
                }
                /* children atom equality is checked after all nodes stored? already earlier */
                for (std::size_t i = 0; i < nd.children.size(); ++i) {
                    if (nodes[nd.children[i]].atom != body_atoms[i]) {
                        why = "child atom mismatch"; return false;
                    }
                }
            } else { why = "unknown node kind"; return false; }
            nodes[id] = nd;
        } else { why = "unknown cert line"; return false; }
    }
    if (root < 0 || !nodes.count(root)) { why = "missing root"; return false; }
    if (nodes[root].atom != datalog_atom_str(t.query)) { why = "root atom != query"; return false; }
    return true;
}

namespace {

std::vector<double> drule_features(const DatalogTask& t, int ridx) {
    const auto& r = t.rules[static_cast<std::size_t>(ridx)];
    const std::string hp = r.head.pred;
    int body_sz = static_cast<int>(r.body.size());
    bool recursive = false;
    for (const auto& b : r.body) if (b.pred == hp) recursive = true;
    bool head_const = false;
    for (const auto& s : r.head.args) if (d_is_const(s)) head_const = true;
    bool body_const = false;
    std::string body_const_val;
    for (const auto& b : r.body) {
        for (const auto& s : b.args) {
            if (d_is_const(s)) { body_const = true; body_const_val = s; }
        }
    }
    bool tagged_const = false;
    if (body_const) {
        std::string atom = "Tag(" + body_const_val + ")";
        for (const auto& f : t.facts) if (datalog_atom_str(f.atom) == atom) tagged_const = true;
    }
    bool has_Q = hp == "Q" || [&] {
        for (const auto& b : r.body) if (b.pred == "Q") return true;
        return false;
    }();
    bool has_R = hp == "R" || [&] {
        for (const auto& b : r.body) if (b.pred == "R") return true;
        return false;
    }();
    double nr = std::max(1, static_cast<int>(t.rules.size()));
    return {
        static_cast<double>(ridx) / nr,
        hp == "Q" ? 1.0 : 0.0,
        hp == "R" ? 1.0 : 0.0,
        hp == "Tag" ? 1.0 : 0.0,
        hp == "U" ? 1.0 : 0.0,
        hp == "V" ? 1.0 : 0.0,
        static_cast<double>(body_sz) / 3.0,
        recursive ? 1.0 : 0.0,
        head_const ? 1.0 : 0.0,
        body_const ? 1.0 : 0.0,
        tagged_const ? 1.0 : 0.0,
        (hp == "Q" && tagged_const) ? 1.0 : 0.0,
        (hp == "Q" && !tagged_const) ? 1.0 : 0.0,
        has_Q ? 1.0 : 0.0,
        has_R ? 1.0 : 0.0,
        static_cast<double>(t.nconst) / 10.0,
        1.0
    };
}

double drule_heuristic(const DatalogTask& t, int ridx) {
    const auto& r = t.rules[static_cast<std::size_t>(ridx)];
    const std::string hp = r.head.pred;
    if (hp == "U" || hp == "V") return -5.0;
    if (hp == "Q") {
        bool tagged = false;
        for (const auto& b : r.body) {
            if (b.pred == "Tag" && !b.args.empty()) {
                std::string at = "Tag(" + b.args[0] + ")";
                for (const auto& f : t.facts)
                    if (datalog_atom_str(f.atom) == at) tagged = true;
            }
        }
        return tagged ? 12.0 : -8.0;
    }
    if (hp == "R") {
        bool rec = false;
        for (const auto& b : r.body) if (b.pred == "R") rec = true;
        return rec ? 6.0 : 8.0;
    }
    return 0.0;
}

void datalog_oracle_used_rules(const DatalogTask& t, std::vector<int>& used) {
    used.clear();
    std::vector<int> all_rules;
    for (int i = 0; i < static_cast<int>(t.rules.size()); ++i) all_rules.push_back(i);
    auto insts = d_ground_all(t, all_rules);
    std::set<std::string> derived = d_fact_atoms(t);
    std::map<std::string, int> via_rule;
    bool changed = true;
    while (changed) {
        changed = false;
        for (const auto& g : insts) {
            if (derived.count(g.head)) continue;
            bool ok = true;
            for (const auto& b : g.body)
                if (!derived.count(b)) { ok = false; break; }
            if (ok) {
                derived.insert(g.head);
                via_rule[g.head] = g.rule_idx;
                changed = true;
            }
        }
    }
    std::string q = datalog_atom_str(t.query);
    if (!derived.count(q)) return;
    std::set<std::string> seen;
    std::vector<std::string> stack{q};
    std::set<int> used_set;
    while (!stack.empty()) {
        std::string cur = stack.back(); stack.pop_back();
        if (seen.count(cur)) continue;
        seen.insert(cur);
        if (!via_rule.count(cur)) continue;
        int ridx = via_rule[cur];
        used_set.insert(ridx);
        const auto& r = t.rules[static_cast<std::size_t>(ridx)];
        auto vars = d_rule_vars(r);
        /* find a ground instance of this rule matching head cur and body derived;
           derive substitution by scanning insts */
        for (const auto& g : insts) {
            if (g.rule_idx != ridx || g.head != cur) continue;
            bool ok = true;
            for (const auto& b : g.body) if (!derived.count(b)) { ok = false; break; }
            if (ok) {
                for (const auto& b : g.body) stack.push_back(b);
                break;
            }
        }
        (void)vars;
    }
    for (int u : used_set) used.push_back(u);
}

} // namespace

DatalogModels train_datalog_models(const std::vector<DatalogTask>& dev, int* top_k_out) {
    DatalogModels m;
    std::vector<std::vector<double>> xs;
    std::vector<int> ys;
    for (const auto& t : dev) {
        if (!t.entailed) continue;
        std::vector<int> used;
        datalog_oracle_used_rules(t, used);
        for (int ridx = 0; ridx < static_cast<int>(t.rules.size()); ++ridx) {
            xs.push_back(drule_features(t, ridx));
            ys.push_back(std::find(used.begin(), used.end(), ridx) != used.end() ? 1 : 0);
        }
    }
    if (xs.empty()) {
        /* deterministic fallback examples: no DEV entailed tasks */
        xs.push_back(std::vector<double>(17, 0.0));
        ys.push_back(0);
    }
    m.linear = train_linear_binary(xs, ys, 80, 0x505505ULL, &m.lin_info, false);
    m.mlp = train_mlp_binary(xs, ys, 8, 100, 0x606606ULL, &m.mlp_info, false);
    m.shuffled_linear = train_linear_binary(xs, ys, 80, 0x707707ULL, &m.shuf_info, true);
    if (top_k_out) *top_k_out = 4;
    return m;
}

std::vector<DatalogArm> all_datalog_arms() {
    return {DatalogArm::FixedpointExact, DatalogArm::Z3UnrollOracle,
            DatalogArm::SemiNaiveFIFO, DatalogArm::RandomForward,
            DatalogArm::HeuristicForward, DatalogArm::LearnedLinearForward,
            DatalogArm::LearnedMLPForward, DatalogArm::LearnedShuffledControl,
            DatalogArm::LearnedPremise, DatalogArm::Portfolio};
}
const char* datalog_arm_name(DatalogArm a) noexcept {
    switch (a) {
        case DatalogArm::FixedpointExact: return "fixedpoint_exact";
        case DatalogArm::Z3UnrollOracle: return "z3_unroll_oracle";
        case DatalogArm::SemiNaiveFIFO: return "semi_naive_fifo";
        case DatalogArm::RandomForward: return "random_forward";
        case DatalogArm::HeuristicForward: return "heuristic_forward";
        case DatalogArm::LearnedLinearForward: return "learned_linear_forward";
        case DatalogArm::LearnedMLPForward: return "learned_mlp_forward";
        case DatalogArm::LearnedShuffledControl: return "learned_shuffled_control";
        case DatalogArm::LearnedPremise: return "learned_premise";
        case DatalogArm::Portfolio: return "portfolio";
    }
    return "unknown";
}
bool datalog_arm_is_oracle(DatalogArm a) noexcept {
    return a == DatalogArm::FixedpointExact || a == DatalogArm::Z3UnrollOracle;
}

namespace {

EvalResult solve_datalog_impl(const DatalogTask& t, DatalogArm arm, const DatalogModels& m,
                              u64 seed, int budget, int top_k, bool shuffle_linear) {
    EvalResult out;
    const bool only = arm == DatalogArm::LearnedPremise;
    std::vector<int> allowed;
    int k = std::max(1, top_k);
    if (only) {
        std::vector<std::pair<double, int>> ranked;
        for (int ridx = 0; ridx < static_cast<int>(t.rules.size()); ++ridx) {
            double sc = m.linear.score(drule_features(t, ridx));
            ranked.push_back({sc, ridx});
        }
        std::stable_sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
            if (a.first != b.first) return a.first > b.first;
            return a.second < b.second;
        });
        for (int i = 0; i < static_cast<int>(ranked.size()) && i < k; ++i)
            allowed.push_back(ranked[i].second);
        std::sort(allowed.begin(), allowed.end());
    } else {
        for (int i = 0; i < static_cast<int>(t.rules.size()); ++i) allowed.push_back(i);
    }
    auto insts = d_ground_all(t, allowed);
    int work = static_cast<int>(insts.size());
    out.work = work;
    if (work > budget) {
        out.status = "BUDGET_EXCEEDED";
        return out;
    }
    std::set<std::string> derived = d_fact_atoms(t);
    struct PNode {
        bool fact = true;
        int fact_idx = -1;
        int rule_idx = -1;
        std::string subst;
        std::vector<int> children;
        std::string atom;
    };
    std::vector<PNode> nodes;
    std::map<std::string, int> atom_node;
    int fidx = 0;
    for (const auto& f : t.facts) {
        std::string at = datalog_atom_str(f.atom);
        if (atom_node.count(at)) { ++fidx; continue; }
        PNode n; n.fact = true; n.fact_idx = fidx; n.atom = at;
        atom_node[at] = static_cast<int>(nodes.size());
        nodes.push_back(n);
        ++fidx;
    }
    const std::string qs = datalog_atom_str(t.query);
    auto make_proof_cert = [&](int root_id) -> std::string {
        /* reachable nodes only */
        std::set<int> keep;
        std::vector<int> st{root_id};
        while (!st.empty()) {
            int u = st.back(); st.pop_back();
            if (keep.count(u)) continue;
            keep.insert(u);
            if (!nodes[static_cast<std::size_t>(u)].fact)
                for (int c : nodes[static_cast<std::size_t>(u)].children) st.push_back(c);
        }
        std::ostringstream o;
        o << "DATALOG_PROOF\n";
        for (int id : keep) {
            const auto& nd = nodes[static_cast<std::size_t>(id)];
            if (nd.fact) o << "NODE " << id << " FACT " << nd.fact_idx << "\n";
            else {
                o << "NODE " << id << " RULE " << nd.rule_idx << " "
                  << (nd.subst.empty() ? "-" : nd.subst) << " ";
                if (nd.children.empty()) o << "-";
                else for (std::size_t i = 0; i < nd.children.size(); ++i) {
                    if (i) o << ",";
                    o << nd.children[i];
                }
                o << "\n";
            }
        }
        o << "ROOT " << root_id << "\n";
        return o.str();
    };
    if (derived.count(qs)) {
        out.claimed = true; out.verdict = "PROVED";
        out.cert = make_proof_cert(atom_node[qs]);
        out.cert_present = true;
        out.steps = 0; out.work = work; out.status = "SOLVED";
        return out;
    }
    /* index atom -> ground instances that mention it in body */
    std::map<std::string, std::vector<int>> index;
    for (int gi = 0; gi < static_cast<int>(insts.size()); ++gi) {
        const auto& g = insts[static_cast<std::size_t>(gi)];
        std::set<std::string> seen_body;
        for (const auto& b : g.body) {
            if (seen_body.insert(b).second) index[b].push_back(gi);
        }
    }
    struct Cand { double key = 0; int tie = 0; int gi = -1; };
    struct CandCmp {
        bool operator()(const Cand& a, const Cand& b) const {
            if (a.key != b.key) return a.key < b.key;
            return a.tie > b.tie;
        }
    };
    std::priority_queue<Cand, std::vector<Cand>, CandCmp> heap;
    std::vector<char> enqueued(insts.size(), 0), fired(insts.size(), 0);
    auto inst_key = [&](const DGroundInst& g, int gi) -> std::pair<double, int> {
        if (arm == DatalogArm::RandomForward) {
            u64 h = splitmix64(seed ^ (static_cast<u64>(gi + 1) * 0x9E3779B97F4A7C15ULL));
            return {static_cast<double>(h >> 11) / static_cast<double>(1ULL << 53), gi};
        }
        if (arm == DatalogArm::HeuristicForward)
            return {drule_heuristic(t, g.rule_idx), gi};
        if (arm == DatalogArm::LearnedLinearForward)
            return {m.linear.score(drule_features(t, g.rule_idx)), gi};
        if (arm == DatalogArm::LearnedMLPForward)
            return {m.mlp.score(drule_features(t, g.rule_idx)), gi};
        if (arm == DatalogArm::LearnedShuffledControl)
            return {m.shuffled_linear.score(drule_features(t, g.rule_idx)), gi};
        if (arm == DatalogArm::Portfolio) {
            double sc = drule_heuristic(t, g.rule_idx) + m.linear.score(drule_features(t, g.rule_idx)) +
                        0.25 * m.mlp.score(drule_features(t, g.rule_idx));
            return {sc, gi};
        }
        (void)shuffle_linear;
        return {-static_cast<double>(gi), gi};
    };
    std::vector<std::string> pending;
    for (const auto& f : t.facts) {
        std::string at = datalog_atom_str(f.atom);
        pending.push_back(at);
    }
    int steps = 0;
    while (true) {
        if (derived.count(qs)) {
            out.claimed = true; out.verdict = "PROVED";
            out.cert = make_proof_cert(atom_node[qs]);
            out.cert_present = true;
            out.steps = steps; out.work = work; out.status = "SOLVED";
            return out;
        }
        /* scan candidates triggered by pending atoms */
        for (const auto& atom : pending) {
            auto it = index.find(atom);
            if (it == index.end()) continue;
            for (int gi : it->second) {
                if (enqueued[static_cast<std::size_t>(gi)] ||
                    fired[static_cast<std::size_t>(gi)]) continue;
                ++work;
                if (work > budget) {
                    out.steps = steps; out.work = work;
                    out.status = "BUDGET_EXCEEDED";
                    return out;
                }
                const auto& g = insts[static_cast<std::size_t>(gi)];
                bool ok = true;
                for (const auto& b : g.body)
                    if (!derived.count(b)) { ok = false; break; }
                if (ok) {
                    enqueued[static_cast<std::size_t>(gi)] = 1;
                    auto [k_, t_] = inst_key(g, gi);
                    heap.push(Cand{k_, t_, gi});
                }
            }
        }
        pending.clear();
        if (heap.empty()) {
            /* closure complete under allowed rules */
            if (only) {
                out.steps = steps; out.work = work; out.status = "UNKNOWN";
                return out;
            }
            out.claimed = true;
            out.verdict = "NOT_ENTAILED";
            std::ostringstream cert;
            cert << "DATALOG_FALSE_MODEL\n";
            auto universe = d_atom_universe(t);
            for (const auto& at : universe)
                if (!derived.count(at)) cert << at << "\n";
            out.cert = cert.str();
            out.cert_present = true;
            out.steps = steps; out.work = work; out.status = "SOLVED";
            return out;
        }
        Cand c = heap.top(); heap.pop();
        if (fired[static_cast<std::size_t>(c.gi)]) continue;
        fired[static_cast<std::size_t>(c.gi)] = 1;
        const auto& g = insts[static_cast<std::size_t>(c.gi)];
        if (derived.count(g.head)) continue;
        std::vector<int> kids;
        bool all_known = true;
        for (const auto& b : g.body) {
            auto it = atom_node.find(b);
            if (it == atom_node.end()) { all_known = false; break; }
            kids.push_back(it->second);
        }
        if (!all_known) continue;
        derived.insert(g.head);
        PNode nd;
        nd.fact = false; nd.rule_idx = g.rule_idx; nd.subst = g.subst;
        nd.children = kids; nd.atom = g.head;
        int id = static_cast<int>(nodes.size());
        nodes.push_back(nd);
        atom_node[g.head] = id;
        pending.push_back(g.head);
        ++steps;
    }
}

} // namespace

EvalResult solve_datalog(const DatalogTask& t, DatalogArm arm, const DatalogModels& m,
                         u64 seed, int budget, int top_k) {
    EvalResult out;
    if (arm == DatalogArm::FixedpointExact) {
        out.claimed = true;
        out.verdict = datalog_closure(t) ? "PROVED" : "NOT_ENTAILED";
        out.oracle = true;
        out.cert_present = false;
        out.status = "ORACLE";
        return out;
    }
    if (arm == DatalogArm::Z3UnrollOracle) {
        bool zt = datalog_z3_truth_impl(t);
        out.claimed = true;
        out.verdict = zt ? "PROVED" : "NOT_ENTAILED";
        out.oracle = true;
        out.cert_present = false;
        out.status = "ORACLE";
        return out;
    }
    return solve_datalog_impl(t, arm, m, seed, budget, top_k, false);
}

/* ====================================================================== */
/* RANK / linear ranking synthesis for guarded affine integer loops       */
/* ====================================================================== */

namespace {

int r_clamp(int v, int R) { return std::max(-R, std::min(R, v)); }

void r_guard_states(const RankTask& t, std::vector<std::pair<int, int>>& out) {
    out.clear();
    for (int x = -t.R; x <= t.R; ++x)
        for (int y = -t.R; y <= t.R; ++y)
            if (rank_guard(t, x, y)) out.push_back({x, y});
}

struct RankCand {
    int p = 0, q = 0, s = 0;
};

std::vector<RankCand> r_all_candidates() {
    std::vector<RankCand> v;
    for (int p = -2; p <= 2; ++p)
        for (int q = -2; q <= 2; ++q)
            for (int s = -12; s <= 12; ++s) v.push_back({p, q, s});
    return v;
}

bool r_check_candidate(const RankTask& t, const std::vector<std::pair<int, int>>& guard_states,
                       int p, int q, int s, int* bad_x = nullptr, int* bad_y = nullptr) {
    for (const auto& [x, y] : guard_states) {
        long long r0 = static_cast<long long>(p) * x + static_cast<long long>(q) * y + s;
        if (r0 < 0) {
            if (bad_x) *bad_x = x;
            if (bad_y) *bad_y = y;
            return false;
        }
        int nx = 0, ny = 0;
        rank_step(t, x, y, nx, ny);
        long long r1 = static_cast<long long>(p) * nx + static_cast<long long>(q) * ny + s;
        if (r1 > r0 - 1) {
            if (bad_x) *bad_x = x;
            if (bad_y) *bad_y = y;
            return false;
        }
    }
    return true;
}

bool r_cycle_lasso_str(const std::vector<std::pair<int, int>>& cyc, std::string& out) {
    if (cyc.size() < 2) return false;
    std::ostringstream o;
    o << "LASSO ";
    for (std::size_t i = 0; i < cyc.size(); ++i) {
        if (i) o << ";";
        o << cyc[i].first << "," << cyc[i].second;
    }
    out = o.str();
    return true;
}

} // namespace

bool rank_guard(const RankTask& t, int x, int y) {
    return static_cast<long long>(t.gx) * x + static_cast<long long>(t.gy) * y <= t.gc;
}

void rank_step(const RankTask& t, int x, int y, int& nx, int& ny) {
    int rx = t.a * x + t.b * y + t.e;
    int ry = t.c * x + t.d * y + t.f;
    nx = r_clamp(rx, t.R);
    ny = r_clamp(ry, t.R);
}

bool rank_exact_terminates(const RankTask& t,
                           std::vector<std::pair<int, int>>* cycle_out) {
    if (cycle_out) cycle_out->clear();
    std::map<std::pair<int, int>, int> color; /* 0 unvisited/absent, 1 on stack, 2 done */
    std::vector<std::pair<int, int>> guard_states;
    r_guard_states(t, guard_states);
    for (const auto& start : guard_states) {
        if (color[start] == 2) continue;
        std::vector<std::pair<int, int>> path;
        std::pair<int, int> cur = start;
        std::map<std::pair<int, int>, int> local_pos;
        while (true) {
            if (!rank_guard(t, cur.first, cur.second)) break;
            auto cit = color.find(cur);
            if (cit != color.end() && cit->second == 2) break;
            auto lit = local_pos.find(cur);
            if (lit != local_pos.end()) {
                /* cycle from path[lit->second] back to cur */
                if (cycle_out) {
                    cycle_out->clear();
                    for (std::size_t i = static_cast<std::size_t>(lit->second); i < path.size(); ++i)
                        cycle_out->push_back(path[i]);
                    cycle_out->push_back(cur);
                }
                return false;
            }
            local_pos[cur] = static_cast<int>(path.size());
            path.push_back(cur);
            int nx = 0, ny = 0;
            rank_step(t, cur.first, cur.second, nx, ny);
            cur = {nx, ny};
        }
        for (const auto& s : path) color[s] = 2;
    }
    return true;
}

bool rank_z3_rank_exists(const RankTask& t) {
    z3::context ctx;
    z3::solver s(ctx);
    z3::expr p = ctx.int_const("p");
    z3::expr q = ctx.int_const("q");
    z3::expr r = ctx.int_const("r");
    s.add(p >= -2 && p <= 2);
    s.add(q >= -2 && q <= 2);
    s.add(r >= -12 && r <= 12);
    std::vector<std::pair<int, int>> guard_states;
    r_guard_states(t, guard_states);
    for (const auto& [x, y] : guard_states) {
        int nx = 0, ny = 0;
        rank_step(t, x, y, nx, ny);
        z3::expr r0 = p * x + q * y + r;
        z3::expr r1 = p * nx + q * ny + r;
        s.add(r0 >= 0);
        s.add(r1 <= r0 - 1);
    }
    auto res = s.check();
    if (res == z3::sat) return true;
    if (res == z3::unsat) return false;
    throw std::runtime_error("rank z3 unknown");
}

bool rank_z3_check(const RankTask& t) {
    bool z = rank_z3_rank_exists(t);
    bool e = rank_exact_terminates(t, nullptr);
    return z == e;
}

bool validate_rank_certificate(const RankTask& t, const std::string& cert, std::string& why) {
    if (cert.rfind("RANK ", 0) == 0) {
        std::istringstream is(cert);
        std::string tag;
        int p = 0, q = 0, s = 0;
        std::string extra;
        if (!(is >> tag >> p >> q >> s) || tag != "RANK" || (is >> extra)) {
            why = "bad RANK format"; return false;
        }
        std::vector<std::pair<int, int>> guard_states;
        r_guard_states(t, guard_states);
        if (guard_states.empty()) { why = "empty guard"; return false; }
        int bx = 0, by = 0;
        if (!r_check_candidate(t, guard_states, p, q, s, &bx, &by)) {
            why = "rank obligation fails at " + std::to_string(bx) + "," + std::to_string(by);
            return false;
        }
        return true;
    }
    if (cert.rfind("LASSO ", 0) == 0) {
        std::string body = cert.substr(6);
        std::vector<std::pair<int, int>> pts;
        std::istringstream is(body);
        std::string part;
        while (std::getline(is, part, ';')) {
            auto comma = part.find(',');
            if (comma == std::string::npos) { why = "bad LASSO pair"; return false; }
            int x = 0, y = 0;
            try {
                x = std::stoi(part.substr(0, comma));
                y = std::stoi(part.substr(comma + 1));
            } catch (...) { why = "bad LASSO int"; return false; }
            if (x < -t.R || x > t.R || y < -t.R || y > t.R) { why = "LASSO state out of box"; return false; }
            pts.push_back({x, y});
        }
        if (pts.size() < 2) { why = "LASSO too short"; return false; }
        const auto& last = pts.back();
        int repeat = -1;
        for (int i = 0; i + 1 < static_cast<int>(pts.size()); ++i)
            if (pts[static_cast<std::size_t>(i)] == last) { repeat = i; break; }
        if (repeat < 0) { why = "LASSO last does not repeat"; return false; }
        for (int i = 0; i + 1 < static_cast<int>(pts.size()); ++i) {
            const auto& cur = pts[static_cast<std::size_t>(i)];
            if (!rank_guard(t, cur.first, cur.second)) { why = "LASSO step outside guard"; return false; }
            int nx = 0, ny = 0;
            rank_step(t, cur.first, cur.second, nx, ny);
            const auto& nxt = pts[static_cast<std::size_t>(i + 1)];
            if (nx != nxt.first || ny != nxt.second) { why = "LASSO transition mismatch"; return false; }
        }
        return true;
    }
    why = "unknown rank cert";
    return false;
}

namespace {

std::vector<double> rank_features(const RankTask& t,
                                  const std::vector<std::pair<int, int>>& guard_states,
                                  int p, int q, int s) {
    int sample_n = std::min<int>(6, static_cast<int>(guard_states.size()));
    int sv = 0;
    double minr = 1e9, maxd = -1e9;
    for (int i = 0; i < sample_n; ++i) {
        const auto& [x, y] = guard_states[static_cast<std::size_t>(i)];
        long long r0 = static_cast<long long>(p) * x + static_cast<long long>(q) * y + s;
        int nx = 0, ny = 0;
        rank_step(t, x, y, nx, ny);
        long long r1 = static_cast<long long>(p) * nx + static_cast<long long>(q) * ny + s;
        if (r0 < 0) ++sv;
        if (r1 > r0 - 1) ++sv;
        minr = std::min(minr, static_cast<double>(r0));
        maxd = std::max(maxd, static_cast<double>(r0 - r1));
    }
    if (sample_n == 0) { minr = 0; maxd = 0; }
    double gs = static_cast<double>(guard_states.size());
    return {
        p / 2.0, q / 2.0, s / 12.0,
        (std::abs(p) + std::abs(q)) / 4.0,
        sv / 6.0,
        minr / 20.0,
        maxd / 20.0,
        gs / static_cast<double>(t.R * t.R),
        (t.gx * p + t.gy * q) / 8.0,
        (t.gy * p - t.gx * q) / 8.0,
        (t.a + t.d + t.b - t.c) / 8.0,
        (t.e + t.f) / 8.0,
        1.0
    };
}

double rank_heuristic_score(const RankTask& t,
                            const std::vector<std::pair<int, int>>& guard_states,
                            const RankCand& c) {
    auto f = rank_features(t, guard_states, c.p, c.q, c.s);
    /* sample violations first, then small coefficients and s */
    return -f[4] * 1000.0 - (std::abs(c.p) + std::abs(c.q)) * 1.0 - std::abs(c.s) * 0.01;
}

RankTask make_rank_task_impl(u64 seed, int index) {
    const bool target = (index % 2 == 0);
    for (int attempt = 0; attempt < 1200; ++attempt) {
        Rng rng(seed ^ splitmix64(static_cast<u64>(attempt + 1) * 0x9E3779B97F4A7C15ULL));
        RankTask t;
        t.R = rng.coin(60) ? 3 : 4;
        /* guard: random half-space with sizeable slice of box */
        bool guard_ok = false;
        for (int gattempt = 0; gattempt < 30 && !guard_ok; ++gattempt) {
            t.gx = rng.i(-2, 2);
            t.gy = rng.i(-2, 2);
            if (t.gx == 0 && t.gy == 0) t.gx = 1;
            int lo = 1000, hi = -1000;
            for (int x = -t.R; x <= t.R; ++x)
                for (int y = -t.R; y <= t.R; ++y) {
                    int v = t.gx * x + t.gy * y;
                    lo = std::min(lo, v);
                    hi = std::max(hi, v);
                }
            t.gc = rng.i(lo, hi);
            int cnt = 0;
            for (int x = -t.R; x <= t.R; ++x)
                for (int y = -t.R; y <= t.R; ++y)
                    if (t.gx * x + t.gy * y <= t.gc) ++cnt;
            int total = (2 * t.R + 1) * (2 * t.R + 1);
            if (cnt >= 6 && cnt <= total - 6) guard_ok = true;
        }
        if (!guard_ok) continue;
        std::vector<std::pair<int, int>> guard_states;
        r_guard_states(t, guard_states);
        if (target) {
            int p0 = 0, q0 = 0;
            do {
                p0 = rng.i(-2, 2);
                q0 = rng.i(-2, 2);
            } while (p0 == 0 && q0 == 0);
            int ortho = rng.i(-1, 1);
            t.a = 1;
            t.b = -ortho * q0;
            t.e = -p0;
            t.c = ortho * p0;
            t.d = 1;
            t.f = -q0;
            /* ensure transition is affine within int bounds */
            bool term = rank_exact_terminates(t, nullptr);
            if (!term) continue;
            bool has_rank = false;
            for (const auto& c : r_all_candidates()) {
                if (r_check_candidate(t, guard_states, c.p, c.q, c.s)) { has_rank = true; break; }
            }
            if (!has_rank) continue;
            t.terminates = true;
            return t;
        }
        /* nonterminating: try random affine first, then planted cyclic maps */
        int mode = rng.i(0, 4);
        if (mode == 0) {
            t.a = 1; t.b = 0; t.e = 0; t.c = 0; t.d = 1; t.f = 0; /* fixed points */
        } else if (mode == 1) {
            t.a = 0; t.b = 1; t.e = 0; t.c = 1; t.d = 0; t.f = 0; /* swap */
        } else if (mode == 2) {
            t.a = -1; t.b = 0; t.e = 0; t.c = 0; t.d = 1; t.f = 0; /* reflect x */
        } else {
            t.a = rng.i(-2, 2); t.b = rng.i(-2, 2); t.e = rng.i(-2, 2);
            t.c = rng.i(-2, 2); t.d = rng.i(-2, 2); t.f = rng.i(-2, 2);
        }
        std::vector<std::pair<int, int>> cyc;
        bool term = rank_exact_terminates(t, &cyc);
        if (term || cyc.size() < 2) continue;
        t.terminates = false;
        return t;
    }
    RankTask t;
    t.R = 3;
    t.a = 1; t.d = 1; t.gx = 1; t.gy = 0; t.gc = 0; /* x <= 0? guard has states */
    t.terminates = false;
    return t;
}

} // namespace

RankTask make_rank_task(u64 seed, int index) { return make_rank_task_impl(seed, index); }

RankModels train_rank_models(const std::vector<RankTask>& dev) {
    RankModels m;
    std::vector<std::vector<double>> xs;
    std::vector<int> ys;
    auto cands = r_all_candidates();
    for (const auto& t : dev) {
        if (!t.terminates) continue;
        std::vector<std::pair<int, int>> guard_states;
        r_guard_states(t, guard_states);
        for (std::size_t ci = 0; ci < cands.size(); ++ci) {
            const auto& c = cands[ci];
            /* include all positives + a deterministic subsample of negatives */
            bool valid = r_check_candidate(t, guard_states, c.p, c.q, c.s);
            if (!valid && (ci % 3 != 0)) continue;
            xs.push_back(rank_features(t, guard_states, c.p, c.q, c.s));
            ys.push_back(valid ? 1 : 0);
        }
    }
    if (xs.empty()) {
        xs.push_back(std::vector<double>(13, 0.0));
        ys.push_back(0);
    }
    m.linear = train_linear_binary(xs, ys, 80, 0x808808ULL, &m.lin_info, false);
    m.mlp = train_mlp_binary(xs, ys, 8, 100, 0x909909ULL, &m.mlp_info, false);
    m.shuffled_linear = train_linear_binary(xs, ys, 80, 0xA0AA0AULL, &m.shuf_info, true);
    return m;
}

std::vector<RankArm> all_rank_arms() {
    return {RankArm::ExactOracle, RankArm::Z3Oracle, RankArm::ExhaustiveTemplate,
            RankArm::RandomTemplate, RankArm::HeuristicTemplate,
            RankArm::LearnedTemplateLinear, RankArm::LearnedTemplateMLP,
            RankArm::LearnedShuffledControl, RankArm::CegisTemplate,
            RankArm::LearnedCegis, RankArm::Portfolio};
}
const char* rank_arm_name(RankArm a) noexcept {
    switch (a) {
        case RankArm::ExactOracle: return "exact_oracle";
        case RankArm::Z3Oracle: return "z3_oracle";
        case RankArm::ExhaustiveTemplate: return "exhaustive_template";
        case RankArm::RandomTemplate: return "random_template";
        case RankArm::HeuristicTemplate: return "heuristic_template";
        case RankArm::LearnedTemplateLinear: return "learned_template_linear";
        case RankArm::LearnedTemplateMLP: return "learned_template_mlp";
        case RankArm::LearnedShuffledControl: return "learned_shuffled_control";
        case RankArm::CegisTemplate: return "cegis_template";
        case RankArm::LearnedCegis: return "learned_cegis";
        case RankArm::Portfolio: return "portfolio";
    }
    return "unknown";
}
bool rank_arm_is_oracle(RankArm a) noexcept {
    return a == RankArm::ExactOracle || a == RankArm::Z3Oracle;
}

EvalResult solve_rank(const RankTask& t, RankArm arm, const RankModels& m, u64 seed,
                      int budget) {
    EvalResult out;
    if (arm == RankArm::ExactOracle) {
        std::vector<std::pair<int, int>> cyc;
        bool term = rank_exact_terminates(t, &cyc);
        out.oracle = true;
        out.claimed = true;
        out.verdict = term ? "TERMINATING" : "NONTERMINATING";
        if (term) {
            std::vector<std::pair<int, int>> gs;
            r_guard_states(t, gs);
            bool found = false;
            for (const auto& c : r_all_candidates()) {
                if (r_check_candidate(t, gs, c.p, c.q, c.s)) {
                    out.cert = "RANK " + std::to_string(c.p) + " " + std::to_string(c.q) + " " +
                               std::to_string(c.s);
                    out.cert_present = true;
                    found = true;
                    break;
                }
            }
            if (!found) { out.claimed = false; out.verdict = "UNKNOWN"; out.status = "ORACLE_NO_TEMPLATE"; return out; }
        } else {
            out.cert = "";
            if (!r_cycle_lasso_str(cyc, out.cert)) { out.claimed = false; out.verdict = "UNKNOWN"; return out; }
            out.cert_present = true;
        }
        out.status = "ORACLE";
        return out;
    }
    if (arm == RankArm::Z3Oracle) {
        bool exists = rank_z3_rank_exists(t);
        out.oracle = true;
        out.claimed = true;
        out.verdict = exists ? "TERMINATING" : "NONTERMINATING";
        out.cert_present = false;
        out.status = "ORACLE";
        return out;
    }
    std::vector<std::pair<int, int>> cyc;
    bool term = rank_exact_terminates(t, &cyc);
    if (!term) {
        out.claimed = true;
        out.verdict = "NONTERMINATING";
        out.cert = "";
        if (!r_cycle_lasso_str(cyc, out.cert)) { out.claimed = false; out.verdict = "UNKNOWN"; return out; }
        out.cert_present = true;
        out.status = "SOLVED";
        out.steps = 0;
        out.work = 0;
        return out;
    }
    std::vector<std::pair<int, int>> gs;
    r_guard_states(t, gs);
    const auto cands = r_all_candidates();
    const int M = static_cast<int>(cands.size());
    const int S = static_cast<int>(gs.size());
    std::vector<double> hscore(static_cast<std::size_t>(M), 0.0);
    std::vector<double> mscore(static_cast<std::size_t>(M), 0.0);
    std::vector<double> lscore(static_cast<std::size_t>(M), 0.0);
    for (int i = 0; i < M; ++i) {
        const auto& c = cands[static_cast<std::size_t>(i)];
        hscore[static_cast<std::size_t>(i)] = rank_heuristic_score(t, gs, c);
        auto f = rank_features(t, gs, c.p, c.q, c.s);
        lscore[static_cast<std::size_t>(i)] = m.linear.score(f);
        mscore[static_cast<std::size_t>(i)] = m.mlp.score(f);
    }
    std::vector<double> shuf_score(static_cast<std::size_t>(M), 0.0);
    for (int i = 0; i < M; ++i) {
        const auto& c = cands[static_cast<std::size_t>(i)];
        auto f = rank_features(t, gs, c.p, c.q, c.s);
        shuf_score[static_cast<std::size_t>(i)] = m.shuffled_linear.score(f);
    }
    int validations = 0;
    auto finish_valid = [&](int idx) {
        const auto& c = cands[static_cast<std::size_t>(idx)];
        out.claimed = true;
        out.verdict = "TERMINATING";
        out.cert = "RANK " + std::to_string(c.p) + " " + std::to_string(c.q) + " " +
                   std::to_string(c.s);
        out.cert_present = true;
        out.status = "SOLVED";
    };
    bool cegis = (arm == RankArm::CegisTemplate || arm == RankArm::LearnedCegis ||
                  arm == RankArm::Portfolio);
    if (cegis) {
        std::vector<std::pair<int, int>> ce;
        std::vector<char> tried(static_cast<std::size_t>(M), 0);
        std::vector<int> order(static_cast<std::size_t>(M));
        std::iota(order.begin(), order.end(), 0);
        auto tie_rank = [&](int i) -> double {
            if (arm == RankArm::LearnedCegis) return lscore[static_cast<std::size_t>(i)];
            if (arm == RankArm::Portfolio)
                return hscore[static_cast<std::size_t>(i)] * 1e-3 +
                       lscore[static_cast<std::size_t>(i)] +
                       0.25 * mscore[static_cast<std::size_t>(i)];
            return hscore[static_cast<std::size_t>(i)];
        };
        std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
            double sa = tie_rank(a), sb = tie_rank(b);
            if (sa != sb) return sa > sb;
            return a < b;
        });
        while (validations < budget) {
            int pick = -1;
            for (int i : order) {
                if (tried[static_cast<std::size_t>(i)]) continue;
                const auto& c = cands[static_cast<std::size_t>(i)];
                bool ok = true;
                for (const auto& [x, y] : ce) {
                    long long r0 = static_cast<long long>(c.p) * x + static_cast<long long>(c.q) * y + c.s;
                    int nx = 0, ny = 0;
                    rank_step(t, x, y, nx, ny);
                    long long r1 = static_cast<long long>(c.p) * nx + static_cast<long long>(c.q) * ny + c.s;
                    if (r0 < 0 || r1 > r0 - 1) { ok = false; break; }
                }
                if (ok) { pick = i; break; }
            }
            if (pick < 0) break;
            tried[static_cast<std::size_t>(pick)] = 1;
            ++validations;
            const auto& c = cands[static_cast<std::size_t>(pick)];
            int bx = 0, by = 0;
            if (r_check_candidate(t, gs, c.p, c.q, c.s, &bx, &by)) {
                out.steps = validations;
                out.work = validations * S;
                finish_valid(pick);
                return out;
            }
            ce.push_back({bx, by});
        }
        out.steps = validations;
        out.work = validations * S;
        out.status = "BUDGET_EXCEEDED";
        return out;
    }
    std::vector<int> order(static_cast<std::size_t>(M));
    std::iota(order.begin(), order.end(), 0);
    if (arm == RankArm::RandomTemplate) {
        Rng rng(seed ^ 0x515151ULL);
        rng.shuffle(order);
    } else if (arm == RankArm::HeuristicTemplate || arm == RankArm::Portfolio) {
        std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
            double sa = hscore[static_cast<std::size_t>(a)];
            double sb = hscore[static_cast<std::size_t>(b)];
            if (sa != sb) return sa > sb;
            return a < b;
        });
    } else if (arm == RankArm::LearnedTemplateLinear) {
        std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
            double sa = lscore[static_cast<std::size_t>(a)];
            double sb = lscore[static_cast<std::size_t>(b)];
            if (sa != sb) return sa > sb;
            return a < b;
        });
    } else if (arm == RankArm::LearnedTemplateMLP) {
        std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
            double sa = mscore[static_cast<std::size_t>(a)];
            double sb = mscore[static_cast<std::size_t>(b)];
            if (sa != sb) return sa > sb;
            return a < b;
        });
    } else if (arm == RankArm::LearnedShuffledControl) {
        std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
            double sa = shuf_score[static_cast<std::size_t>(a)];
            double sb = shuf_score[static_cast<std::size_t>(b)];
            if (sa != sb) return sa > sb;
            return a < b;
        });
    }
    for (int i : order) {
        if (validations >= budget) break;
        const auto& c = cands[static_cast<std::size_t>(i)];
        ++validations;
        if (r_check_candidate(t, gs, c.p, c.q, c.s)) {
            out.steps = validations;
            out.work = validations * S;
            finish_valid(i);
            return out;
        }
    }
    out.steps = validations;
    out.work = validations * S;
    out.status = "BUDGET_EXCEEDED";
    return out;
}

/* ====================================================================== */
/* TEMPORAL / finite Kripke safety and reachability                       */
/* ====================================================================== */

namespace {

bool t_is_witness(const TemporalTask& t, int s) {
    if (t.kind == 0) return (t.labels[static_cast<std::size_t>(s)] & 2) != 0;
    return (t.labels[static_cast<std::size_t>(s)] & 1) != 0;
}

bool t_reach_witness(const TemporalTask& t, bool* found, std::vector<int>* path,
                     std::vector<char>* reachable_out) {
    std::vector<int> parent(static_cast<std::size_t>(t.nstates), -1);
    std::vector<char> vis(static_cast<std::size_t>(t.nstates), 0);
    std::queue<int> q;
    vis[static_cast<std::size_t>(t.init)] = 1;
    q.push(t.init);
    if (t_is_witness(t, t.init)) {
        if (found) *found = true;
        if (path) *path = {t.init};
        if (reachable_out) *reachable_out = vis;
        return true;
    }
    while (!q.empty()) {
        int s = q.front(); q.pop();
        for (int nxt : t.succ[static_cast<std::size_t>(s)]) {
            if (!vis[static_cast<std::size_t>(nxt)]) {
                vis[static_cast<std::size_t>(nxt)] = 1;
                parent[static_cast<std::size_t>(nxt)] = s;
                q.push(nxt);
                if (t_is_witness(t, nxt)) {
                    if (path) {
                        std::vector<int> rev;
                        for (int c = nxt; c != -1; c = parent[static_cast<std::size_t>(c)])
                            rev.push_back(c);
                        std::reverse(rev.begin(), rev.end());
                        *path = rev;
                    }
                    if (found) *found = true;
                    if (reachable_out) *reachable_out = vis;
                    return true;
                }
            }
        }
    }
    if (found) *found = false;
    if (path) path->clear();
    if (reachable_out) *reachable_out = vis;
    return false;
}

bool temporal_z3_truth_impl(const TemporalTask& t) {
    const int N = t.nstates;
    const int T = N - 1;
    z3::context ctx;
    z3::solver solver(ctx);
    std::vector<std::vector<z3::expr>> x;
    for (int ti = 0; ti <= T; ++ti) {
        std::vector<z3::expr> row;
        for (int s = 0; s < N; ++s) {
            std::string nm = "k_" + std::to_string(ti) + "_" + std::to_string(s);
            row.push_back(ctx.bool_const(nm.c_str()));
        }
        x.push_back(std::move(row));
    }
    for (int ti = 0; ti <= T; ++ti) {
        z3::expr_vector any(ctx);
        for (int s = 0; s < N; ++s) any.push_back(x[static_cast<std::size_t>(ti)][static_cast<std::size_t>(s)]);
        solver.add(z3::mk_or(any));
        for (int a = 0; a < N; ++a)
            for (int b = a + 1; b < N; ++b)
                solver.add(!(x[static_cast<std::size_t>(ti)][static_cast<std::size_t>(a)] &&
                             x[static_cast<std::size_t>(ti)][static_cast<std::size_t>(b)]));
    }
    solver.add(x[0][static_cast<std::size_t>(t.init)]);
    for (int ti = 0; ti < T; ++ti) {
        for (int s = 0; s < N; ++s) {
            z3::expr_vector succs(ctx);
            for (int nxt : t.succ[static_cast<std::size_t>(s)])
                succs.push_back(x[static_cast<std::size_t>(ti + 1)][static_cast<std::size_t>(nxt)]);
            if (succs.size() == 0) solver.add(!x[static_cast<std::size_t>(ti)][static_cast<std::size_t>(s)]);
            else solver.add(z3::implies(x[static_cast<std::size_t>(ti)][static_cast<std::size_t>(s)],
                                        z3::mk_or(succs)));
        }
    }
    z3::expr_vector hits(ctx);
    for (int ti = 0; ti <= T; ++ti)
        for (int s = 0; s < N; ++s)
            if (t_is_witness(t, s))
                hits.push_back(x[static_cast<std::size_t>(ti)][static_cast<std::size_t>(s)]);
    if (hits.size() == 0) return t.kind == 0 ? true : false;
    solver.add(z3::mk_or(hits));
    auto res = solver.check();
    if (res != z3::sat && res != z3::unsat) throw std::runtime_error("temporal z3 unknown");
    bool found = (res == z3::sat);
    return t.kind == 0 ? !found : found;
}

std::string t_path_cert(const TemporalTask& t, const std::vector<int>& path) {
    (void)t;
    std::ostringstream o;
    o << "TRACE ";
    for (std::size_t i = 0; i < path.size(); ++i) {
        if (i) o << ",";
        o << path[i];
    }
    return o.str();
}

std::string t_inv_cert(const std::vector<char>& vis) {
    std::ostringstream o;
    o << "INV ";
    bool first = true;
    for (std::size_t i = 0; i < vis.size(); ++i) {
        if (!vis[i]) continue;
        if (!first) o << ",";
        first = false;
        o << i;
    }
    return o.str();
}

std::vector<double> temporal_features(const TemporalTask& t, int s, int depth,
                                      int disc_idx) {
    int wit_bit = (t.kind == 0) ? 2 : 1;
    int wsucc = 0;
    for (int nxt : t.succ[static_cast<std::size_t>(s)])
        if (t.labels[static_cast<std::size_t>(nxt)] & wit_bit) ++wsucc;
    double n = static_cast<double>(std::max(1, t.nstates - 1));
    return {
        s / n,
        depth / static_cast<double>(std::max(1, t.nstates)),
        t.succ[static_cast<std::size_t>(s)].size() / 3.0,
        wsucc / 3.0,
        (t.labels[static_cast<std::size_t>(s)] & wit_bit) ? 1.0 : 0.0,
        (t.labels[static_cast<std::size_t>(s)] & 1) ? 1.0 : 0.0,
        (t.labels[static_cast<std::size_t>(s)] & 2) ? 1.0 : 0.0,
        disc_idx / n,
        static_cast<double>(t.kind),
        1.0
    };
}

double temporal_heuristic(const TemporalTask& t, int s, int depth) {
    auto f = temporal_features(t, s, depth, 0);
    return f[3] * 10.0 + f[2] * 0.5 - f[1] * 0.2;
}

} // namespace

bool temporal_truth_exact(const TemporalTask& t) {
    bool found = false;
    t_reach_witness(t, &found, nullptr, nullptr);
    return t.kind == 0 ? !found : found;
}

bool temporal_z3_check(const TemporalTask& t) {
    bool z = temporal_z3_truth_impl(t);
    bool e = temporal_truth_exact(t);
    return z == e;
}

bool validate_temporal_certificate(const TemporalTask& t, const std::string& cert,
                                   std::string& why) {
    std::istringstream is(cert);
    std::string tag, body;
    if (!(is >> tag >> body)) { why = "empty temporal cert"; return false; }
    if (tag == "TRACE") {
        std::vector<int> path;
        std::istringstream ps(body);
        std::string part;
        while (std::getline(ps, part, ',')) {
            try {
                int s = std::stoi(part);
                if (s < 0 || s >= t.nstates) { why = "TRACE state out of range"; return false; }
                path.push_back(s);
            } catch (...) { why = "bad TRACE state"; return false; }
        }
        if (path.empty() || path[0] != t.init) { why = "TRACE must start at init"; return false; }
        for (std::size_t i = 0; i + 1 < path.size(); ++i) {
            const auto& succ = t.succ[static_cast<std::size_t>(path[i])];
            if (std::find(succ.begin(), succ.end(), path[i + 1]) == succ.end()) {
                why = "TRACE invalid transition"; return false;
            }
        }
        int end = path.back();
        if (t.kind == 0) {
            if ((t.labels[static_cast<std::size_t>(end)] & 2) == 0) {
                why = "TRACE does not end in bad state"; return false;
            }
        } else {
            if ((t.labels[static_cast<std::size_t>(end)] & 1) == 0) {
                why = "TRACE does not end in target state"; return false;
            }
        }
        return true;
    }
    if (tag == "INV") {
        std::set<int> inv;
        std::istringstream ps(body);
        std::string part;
        while (std::getline(ps, part, ',')) {
            try {
                int s = std::stoi(part);
                if (s < 0 || s >= t.nstates) { why = "INV state out of range"; return false; }
                inv.insert(s);
            } catch (...) { why = "bad INV state"; return false; }
        }
        if (!inv.count(t.init)) { why = "INV missing init"; return false; }
        for (int s : inv) {
            if (t.kind == 0 && (t.labels[static_cast<std::size_t>(s)] & 2) != 0) {
                why = "INV contains bad state"; return false;
            }
            if (t.kind == 1 && (t.labels[static_cast<std::size_t>(s)] & 1) != 0) {
                why = "INV contains target state"; return false;
            }
            for (int nxt : t.succ[static_cast<std::size_t>(s)]) {
                if (!inv.count(nxt)) { why = "INV not successor-closed"; return false; }
            }
        }
        return true;
    }
    why = "unknown temporal cert";
    return false;
}

TemporalTask make_temporal_task(u64 seed, int index) {
    const int kind = index % 2; /* 0 safety, 1 reach */
    const bool target = ((index / 2) % 2) == 0;
    for (int attempt = 0; attempt < 600; ++attempt) {
        Rng rng(seed ^ splitmix64(static_cast<u64>(attempt + 1) * 0x9E3779B97F4A7C15ULL));
        TemporalTask t;
        t.nstates = 8 + rng.i(0, 3);
        t.init = 0;
        t.kind = kind;
        int cluster = t.nstates;
        if (!target && rng.coin(60)) cluster = rng.i(4, t.nstates - 1);
        t.succ.assign(static_cast<std::size_t>(t.nstates), {});
        for (int s = 0; s < t.nstates; ++s) {
            int deg = rng.i(1, 3);
            int pool = (s < cluster) ? cluster : t.nstates;
            std::set<int> targets;
            while (static_cast<int>(targets.size()) < std::min(deg, pool)) {
                int nxt = rng.i(0, pool - 1);
                if (s >= cluster && pool == t.nstates) nxt = rng.i(0, t.nstates - 1);
                targets.insert(nxt);
            }
            for (int v : targets) t.succ[static_cast<std::size_t>(s)].push_back(v);
        }
        t.labels.assign(static_cast<std::size_t>(t.nstates), 0);
        for (int s = 0; s < t.nstates; ++s) {
            if (rng.coin(25)) t.labels[static_cast<std::size_t>(s)] |= 1;
            if (rng.coin(25)) t.labels[static_cast<std::size_t>(s)] |= 2;
        }
        /* compute reachable set from init */
        std::vector<char> reach(static_cast<std::size_t>(t.nstates), 0);
        std::queue<int> q;
        reach[static_cast<std::size_t>(t.init)] = 1;
        q.push(t.init);
        while (!q.empty()) {
            int s = q.front(); q.pop();
            for (int nxt : t.succ[static_cast<std::size_t>(s)])
                if (!reach[static_cast<std::size_t>(nxt)]) { reach[static_cast<std::size_t>(nxt)] = 1; q.push(nxt); }
        }
        std::vector<int> reachable;
        for (int s = 0; s < t.nstates; ++s) if (reach[static_cast<std::size_t>(s)]) reachable.push_back(s);
        if (kind == 0) {
            if (target) {
                for (int s : reachable) t.labels[static_cast<std::size_t>(s)] &= ~2;
            } else {
                int pick = reachable[static_cast<std::size_t>(rng.i(0, static_cast<int>(reachable.size()) - 1))];
                t.labels[static_cast<std::size_t>(pick)] |= 2;
                /* ensure reachable bad is reachable (it is) */
            }
        } else {
            if (target) {
                int pick = reachable[static_cast<std::size_t>(rng.i(0, static_cast<int>(reachable.size()) - 1))];
                t.labels[static_cast<std::size_t>(pick)] |= 1;
            } else {
                for (int s : reachable) t.labels[static_cast<std::size_t>(s)] &= ~1;
            }
        }
        bool truth = temporal_truth_exact(t);
        if (truth == target) {
            t.truth = truth;
            return t;
        }
    }
    TemporalTask t;
    t.nstates = 2; t.init = 0; t.kind = 0;
    t.labels = {0, 0};
    t.succ = {{0}, {0}};
    t.truth = true;
    return t;
}

TemporalModels train_temporal_models(const std::vector<TemporalTask>& dev) {
    TemporalModels m;
    std::vector<std::vector<double>> xs;
    std::vector<int> ys;
    for (const auto& t : dev) {
        bool has_witness = (t.kind == 0) ? !t.truth : t.truth;
        if (!has_witness) continue;
        /* BFS distances from init */
        const int INF = 1e9;
        std::vector<int> dist(static_cast<std::size_t>(t.nstates), INF);
        std::queue<int> q;
        dist[static_cast<std::size_t>(t.init)] = 0;
        q.push(t.init);
        while (!q.empty()) {
            int s = q.front(); q.pop();
            for (int nxt : t.succ[static_cast<std::size_t>(s)])
                if (dist[static_cast<std::size_t>(nxt)] == INF) {
                    dist[static_cast<std::size_t>(nxt)] = dist[static_cast<std::size_t>(s)] + 1;
                    q.push(nxt);
                }
        }
        /* reverse BFS distance to any witness */
        std::vector<std::vector<int>> rev(static_cast<std::size_t>(t.nstates));
        for (int s = 0; s < t.nstates; ++s)
            for (int nxt : t.succ[static_cast<std::size_t>(s)]) rev[static_cast<std::size_t>(nxt)].push_back(s);
        std::vector<int> dw(static_cast<std::size_t>(t.nstates), INF);
        std::queue<int> qr;
        for (int s = 0; s < t.nstates; ++s) if (t_is_witness(t, s)) { dw[static_cast<std::size_t>(s)] = 0; qr.push(s); }
        while (!qr.empty()) {
            int s = qr.front(); qr.pop();
            for (int prv : rev[static_cast<std::size_t>(s)])
                if (dw[static_cast<std::size_t>(prv)] == INF) {
                    dw[static_cast<std::size_t>(prv)] = dw[static_cast<std::size_t>(s)] + 1;
                    qr.push(prv);
                }
        }
        int shortest = INF;
        for (int s = 0; s < t.nstates; ++s)
            if (t_is_witness(t, s) && dist[static_cast<std::size_t>(s)] < INF)
                shortest = std::min(shortest, dist[static_cast<std::size_t>(s)]);
        for (int s = 0; s < t.nstates; ++s) {
            if (dist[static_cast<std::size_t>(s)] == INF) continue;
            bool good = shortest < INF && dw[static_cast<std::size_t>(s)] < INF &&
                        dist[static_cast<std::size_t>(s)] + dw[static_cast<std::size_t>(s)] == shortest;
            xs.push_back(temporal_features(t, s, dist[static_cast<std::size_t>(s)], s));
            ys.push_back(good ? 1 : 0);
        }
    }
    if (xs.empty()) {
        xs.push_back(std::vector<double>(10, 0.0));
        ys.push_back(0);
    }
    m.linear = train_linear_binary(xs, ys, 80, 0xB0BB0BULL, &m.lin_info, false);
    m.mlp = train_mlp_binary(xs, ys, 8, 100, 0xC0CC0CULL, &m.mlp_info, false);
    m.shuffled_linear = train_linear_binary(xs, ys, 80, 0xD0DD0DULL, &m.shuf_info, true);
    return m;
}

std::vector<TemporalArm> all_temporal_arms() {
    return {TemporalArm::ExactOracle, TemporalArm::Z3BmcOracle, TemporalArm::BfsSystematic,
            TemporalArm::DfsSystematic, TemporalArm::RandomSearch, TemporalArm::HeuristicSearch,
            TemporalArm::LearnedLinear, TemporalArm::LearnedMLP,
            TemporalArm::LearnedShuffledControl, TemporalArm::Portfolio};
}
const char* temporal_arm_name(TemporalArm a) noexcept {
    switch (a) {
        case TemporalArm::ExactOracle: return "exact_oracle";
        case TemporalArm::Z3BmcOracle: return "z3_bmc_oracle";
        case TemporalArm::BfsSystematic: return "bfs_systematic";
        case TemporalArm::DfsSystematic: return "dfs_systematic";
        case TemporalArm::RandomSearch: return "random_search";
        case TemporalArm::HeuristicSearch: return "heuristic_search";
        case TemporalArm::LearnedLinear: return "learned_linear";
        case TemporalArm::LearnedMLP: return "learned_mlp";
        case TemporalArm::LearnedShuffledControl: return "learned_shuffled_control";
        case TemporalArm::Portfolio: return "portfolio";
    }
    return "unknown";
}
bool temporal_arm_is_oracle(TemporalArm a) noexcept {
    return a == TemporalArm::ExactOracle || a == TemporalArm::Z3BmcOracle;
}

EvalResult solve_temporal(const TemporalTask& t, TemporalArm arm, const TemporalModels& m,
                          u64 seed, int budget) {
    EvalResult out;
    if (arm == TemporalArm::Z3BmcOracle) {
        bool z = temporal_z3_truth_impl(t);
        out.oracle = true;
        out.claimed = true;
        out.verdict = (t.kind == 0) ? (z ? "SAFE" : "UNSAFE") : (z ? "REACHABLE" : "UNREACHABLE");
        out.cert_present = false;
        out.status = "ORACLE";
        return out;
    }
    if (arm == TemporalArm::ExactOracle) {
        bool found = false;
        std::vector<int> path;
        std::vector<char> vis;
        t_reach_witness(t, &found, &path, &vis);
        out.oracle = true;
        out.claimed = true;
        bool truth = (t.kind == 0) ? !found : found;
        out.verdict = (t.kind == 0) ? (truth ? "SAFE" : "UNSAFE")
                                    : (truth ? "REACHABLE" : "UNREACHABLE");
        if (found) {
            out.cert = t_path_cert(t, path);
            out.cert_present = true;
        } else {
            out.cert = t_inv_cert(vis);
            out.cert_present = true;
        }
        out.status = "ORACLE";
        return out;
    }
    /* bounded frontier search with arm-specific priority */
    struct Item {
        int state = 0;
        double key = 0.0;
        int tie = 0;
    };
    struct Cmp {
        bool operator()(const Item& a, const Item& b) const {
            if (a.key != b.key) return a.key < b.key;
            return a.tie > b.tie;
        }
    };
    std::priority_queue<Item, std::vector<Item>, Cmp> pq;
    std::vector<char> visited(static_cast<std::size_t>(t.nstates), 0);
    std::vector<char> expanded(static_cast<std::size_t>(t.nstates), 0);
    std::vector<int> parent(static_cast<std::size_t>(t.nstates), -1);
    std::vector<int> depth(static_cast<std::size_t>(t.nstates), 0);
    auto witness = [&](int s) { return t_is_witness(t, s); };
    auto trace_of = [&](int s) {
        std::vector<int> rev;
        for (int c = s; c != -1; c = parent[static_cast<std::size_t>(c)]) rev.push_back(c);
        std::reverse(rev.begin(), rev.end());
        return rev;
    };
    auto priority_key = [&](int s, int disc) -> double {
        int d = depth[static_cast<std::size_t>(s)];
        if (arm == TemporalArm::BfsSystematic)
            return -d * 100000.0 - static_cast<double>(s);
        if (arm == TemporalArm::DfsSystematic)
            return static_cast<double>(d) * 100000.0 + static_cast<double>(s);
        if (arm == TemporalArm::RandomSearch) {
            u64 h = splitmix64(seed ^ (static_cast<u64>(s + 1) * 0x9E3779B97F4A7C15ULL) ^
                               (static_cast<u64>(disc + 1) * 0xD1B54A32D192ED03ULL));
            return static_cast<double>(h >> 11) / static_cast<double>(1ULL << 53);
        }
        if (arm == TemporalArm::HeuristicSearch)
            return temporal_heuristic(t, s, d) * 1000.0 - static_cast<double>(s) * 1e-3;
        auto f = temporal_features(t, s, d, disc);
        if (arm == TemporalArm::LearnedLinear)
            return m.linear.score(f) * 1000.0 - static_cast<double>(s) * 1e-3;
        if (arm == TemporalArm::LearnedMLP)
            return m.mlp.score(f) * 1000.0 - static_cast<double>(s) * 1e-3;
        if (arm == TemporalArm::LearnedShuffledControl)
            return m.shuffled_linear.score(f) * 1000.0 - static_cast<double>(s) * 1e-3;
        /* portfolio: heuristic lead term + learned + mlp */
        return temporal_heuristic(t, s, d) * 1000.0 + m.linear.score(f) * 200.0 +
               m.mlp.score(f) * 200.0 - static_cast<double>(s) * 1e-3;
    };
    visited[static_cast<std::size_t>(t.init)] = 1;
    if (witness(t.init)) {
        out.claimed = true;
        bool truth = (t.kind == 0) ? false : true;
        out.verdict = (t.kind == 0) ? (truth ? "SAFE" : "UNSAFE")
                                    : (truth ? "REACHABLE" : "UNREACHABLE");
        out.cert = t_path_cert(t, {t.init});
        out.cert_present = true;
        out.steps = 0; out.work = 0; out.status = "SOLVED";
        return out;
    }
    int disc_counter = 0;
    {
        double k0 = priority_key(t.init, disc_counter);
        pq.push(Item{t.init, k0, disc_counter++});
    }
    int expanded_count = 0;
    int edge_checks = 0;
    while (!pq.empty()) {
        Item cur = pq.top(); pq.pop();
        int s = cur.state;
        if (expanded[static_cast<std::size_t>(s)]) continue;
        if (expanded_count >= budget) {
            out.steps = expanded_count;
            out.work = edge_checks;
            out.status = "BUDGET_EXCEEDED";
            return out;
        }
        expanded[static_cast<std::size_t>(s)] = 1;
        ++expanded_count;
        for (int nxt : t.succ[static_cast<std::size_t>(s)]) {
            ++edge_checks;
            if (!visited[static_cast<std::size_t>(nxt)]) {
                visited[static_cast<std::size_t>(nxt)] = 1;
                parent[static_cast<std::size_t>(nxt)] = s;
                depth[static_cast<std::size_t>(nxt)] = depth[static_cast<std::size_t>(s)] + 1;
                if (witness(nxt)) {
                    bool truth = (t.kind == 0) ? false : true;
                    out.claimed = true;
                    out.verdict = (t.kind == 0) ? (truth ? "SAFE" : "UNSAFE")
                                                : (truth ? "REACHABLE" : "UNREACHABLE");
                    out.cert = t_path_cert(t, trace_of(nxt));
                    out.cert_present = true;
                    out.steps = expanded_count;
                    out.work = edge_checks;
                    out.status = "SOLVED";
                    return out;
                }
                double kk = priority_key(nxt, disc_counter);
                pq.push(Item{nxt, kk, disc_counter++});
            }
        }
    }
    /* frontier empty: all reachable states expanded, invariant holds */
    bool truth = (t.kind == 0) ? true : false;
    out.claimed = true;
    out.verdict = (t.kind == 0) ? (truth ? "SAFE" : "UNSAFE")
                                : (truth ? "REACHABLE" : "UNREACHABLE");
    out.cert = t_inv_cert(visited);
    out.cert_present = true;
    out.steps = expanded_count;
    out.work = edge_checks;
    out.status = "SOLVED";
    return out;
}

} // namespace cyber::frontier::p2formal2
