/*
 * P2-FORMAL1 — deterministic formal-reasoning R&D benchmark implementation.
 * Owned new module; no production call path yet.  See the header for contracts.
 */
#include "cyber/frontier_p2_formal_reasoning.hpp"
#include "cyber/core.hpp"

#include <z3++.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <functional>
#include <limits>
#include <map>
#include <numeric>
#include <optional>
#include <queue>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace cyber::frontier::p2formal {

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

__int128 abs128(__int128 v) { return v < 0 ? -v : v; }
__int128 gcd128(__int128 a, __int128 b) {
    a = abs128(a);
    b = abs128(b);
    while (b != 0) {
        __int128 t = a % b;
        a = b;
        b = t;
    }
    return a == 0 ? 1 : a;
}

Frac make_frac(__int128 n, __int128 d) {
    if (d == 0) throw std::runtime_error("zero denominator");
    if (d < 0) { n = -n; d = -d; }
    __int128 g = gcd128(n, d);
    n /= g;
    d /= g;
    if (n > std::numeric_limits<std::int64_t>::max() ||
        n < std::numeric_limits<std::int64_t>::min() ||
        d > std::numeric_limits<std::int64_t>::max()) {
        throw std::overflow_error("fraction overflow");
    }
    return Frac(static_cast<std::int64_t>(n), static_cast<std::int64_t>(d));
}

template <class T>
std::string join_ints(const std::vector<T>& v, const char* sep = ",") {
    std::ostringstream os;
    for (std::size_t i = 0; i < v.size(); ++i) {
        if (i) os << sep;
        os << v[i];
    }
    return os.str();
}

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
/* RNG / fractions                                                        */
/* ====================================================================== */

u64 splitmix64(u64 x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

u64 derive_seed(u64 master, int family, int split_tag, int index) noexcept {
    u64 s = splitmix64(master ^ (static_cast<u64>(family + 1) * 0x9E3779B97F4A7C15ULL));
    s = splitmix64(s ^ (static_cast<u64>(split_tag + 1) * 0xD1B54A32D192ED03ULL));
    return splitmix64(s ^ static_cast<u64>(index + 1));
}

Frac::Frac(std::int64_t num, std::int64_t den) : n(num), d(den) {
    if (d == 0) throw std::runtime_error("zero denominator");
    if (d < 0) { n = -n; d = -d; }
    std::int64_t a = n < 0 ? -n : n;
    std::int64_t b = d;
    while (b != 0) { std::int64_t t = a % b; a = b; b = t; }
    if (a == 0) a = 1;
    n /= a;
    d /= a;
}
Frac operator+(const Frac& a, const Frac& b) {
    return make_frac(static_cast<__int128>(a.n) * b.d + static_cast<__int128>(b.n) * a.d,
                     static_cast<__int128>(a.d) * b.d);
}
Frac operator-(const Frac& a, const Frac& b) {
    return make_frac(static_cast<__int128>(a.n) * b.d - static_cast<__int128>(b.n) * a.d,
                     static_cast<__int128>(a.d) * b.d);
}
Frac operator*(const Frac& a, const Frac& b) {
    return make_frac(static_cast<__int128>(a.n) * b.n,
                     static_cast<__int128>(a.d) * b.d);
}
Frac operator/(const Frac& a, const Frac& b) {
    if (b.n == 0) throw std::runtime_error("divide by zero frac");
    return make_frac(static_cast<__int128>(a.n) * b.d,
                     static_cast<__int128>(a.d) * b.n);
}
bool operator==(const Frac& a, const Frac& b) { return a.n == b.n && a.d == b.d; }
bool operator<(const Frac& a, const Frac& b) {
    return static_cast<__int128>(a.n) * b.d < static_cast<__int128>(b.n) * a.d;
}
Frac operator-(const Frac& a) { return Frac(-a.n, a.d); }
bool is_zero(const Frac& a) { return a.n == 0; }
std::string frac_str(const Frac& a) {
    if (a.d == 1) return std::to_string(a.n);
    return std::to_string(a.n) + "/" + std::to_string(a.d);
}
bool parse_frac(const std::string& s, Frac& out) {
    try {
        auto pos = s.find('/');
        if (pos == std::string::npos) {
            std::size_t idx = 0;
            long long n = std::stoll(s, &idx);
            if (idx != s.size()) return false;
            out = Frac(n, 1);
            return true;
        }
        std::string a = s.substr(0, pos), b = s.substr(pos + 1);
        std::size_t i1 = 0, i2 = 0;
        long long n = std::stoll(a, &i1), d = std::stoll(b, &i2);
        if (i1 != a.size() || i2 != b.size() || d == 0) return false;
        out = Frac(n, d);
        return true;
    } catch (...) {
        return false;
    }
}

/* ====================================================================== */
/* Tiny models                                                            */
/* ====================================================================== */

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
        std::rotate(labels.begin(), labels.begin() + 1, labels.end());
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
            for (int i = 0; i < d; ++i) z += (i < static_cast<int>(x[s].size()) ? params[i] * x[s][i] : 0.0);
            z += params[d];
            double p = sigmoid(z);
            double yy = static_cast<double>(labels[s]);
            if (yy > 0.5) loss += -std::log(std::max(p, 1e-9));
            else loss += -std::log(std::max(1.0 - p, 1e-9));
            double dz = p - yy;
            for (int i = 0; i < d; ++i)
                if (i < static_cast<int>(x[s].size())) g[i] += dz * x[s][i];
            g[d] += dz;
        }
        for (double& gg : g) gg /= static_cast<double>(x.size());
        opt.step(params, g, 0.05);
        if (ep % 20 == 19) {
            /* deterministic full-batch; lr constant */
        }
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
        std::rotate(labels.begin(), labels.begin() + 1, labels.end());
    }
    std::vector<double> p1 = m.w1, p2 = m.b1, p3 = m.w2;
    double p4 = m.b2;
    MomentumAdam o1, o2, o3, o4;
    o1.init(p1.size());
    o2.init(p2.size());
    o3.init(p3.size());
    o4.init(1);
    double loss = 0.0;
    for (int ep = 0; ep < epochs; ++ep) {
        std::vector<double> g1(p1.size(), 0.0), g2(p2.size(), 0.0), g3(p3.size(), 0.0);
        double g4 = 0.0;
        loss = 0.0;
        for (std::size_t s = 0; s < x.size(); ++s) {
            const bool full = static_cast<int>(x[s].size()) >= m.din;
            std::vector<double> h(static_cast<std::size_t>(m.hidden), 0.0);
            double z = p4;
            for (int j = 0; j < m.hidden; ++j) {
                double a = p2[j];
                const double* row = &p1[static_cast<std::size_t>(j) * m.din];
                for (int k = 0; k < m.din; ++k) {
                    double xv = k < static_cast<int>(x[s].size()) ? x[s][k] : 0.0;
                    (void)full;
                    a += row[k] * xv;
                }
                h[j] = std::tanh(a);
                z += p3[j] * h[j];
            }
            double pr = sigmoid(z);
            double yy = static_cast<double>(labels[s]);
            if (yy > 0.5) loss += -std::log(std::max(pr, 1e-9));
            else loss += -std::log(std::max(1.0 - pr, 1e-9));
            double dz = pr - yy;
            g4 += dz;
            for (int j = 0; j < m.hidden; ++j) {
                g3[j] += dz * h[j];
                double dh = dz * p3[j] * (1.0 - h[j] * h[j]);
                g2[j] += dh;
                double* grow = &g1[static_cast<std::size_t>(j) * m.din];
                const double* row = &p1[static_cast<std::size_t>(j) * m.din];
                (void)row;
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
        std::vector<double> g4v{g4};
        o1.step(p1, g1, 0.03);
        o2.step(p2, g2, 0.03);
        o3.step(p3, g3, 0.03);
        o4.step(g4v, g4v, 0.0); /* keep deterministic; no-op */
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

namespace {
void train_rank_linear_impl(TinyLinear& m,
                            const std::vector<std::vector<std::vector<double>>>& groups,
                            const std::vector<int>& targets, int epochs, u64 seed,
                            bool shuffled_labels, ModelInfo* info, const std::string& mode) {
    if (groups.empty()) return;
    const int din = static_cast<int>(groups[0][0].size());
    std::vector<int> tgt = targets;
    if (shuffled_labels && !tgt.empty())
        for (std::size_t i = 0; i < tgt.size(); ++i) {
            int sz = static_cast<int>(groups[i].size());
            tgt[i] = (tgt[i] + 1) % std::max(1, sz);
        }
    m.w = rand_init(static_cast<std::size_t>(din), seed, 0.05);
    m.b = 0.0;
    std::vector<double> params = m.w;
    params.push_back(0.0);
    MomentumAdam opt;
    opt.init(params.size());
    double loss = 0.0;
    for (int ep = 0; ep < epochs; ++ep) {
        for (std::size_t i = 0; i < m.w.size(); ++i) params[i] = m.w[i];
        params[m.w.size()] = m.b;
        std::vector<double> g(params.size(), 0.0);
        loss = 0.0;
        for (std::size_t gi = 0; gi < groups.size(); ++gi) {
            const auto& grp = groups[gi];
            if (grp.empty()) continue;
            int t = tgt[gi];
            if (t < 0 || t >= static_cast<int>(grp.size())) t = 0;
            std::vector<double> logits(grp.size());
            double mx = -1e300;
            for (std::size_t c = 0; c < grp.size(); ++c) {
                double z = params[din];
                for (int k = 0; k < din && k < static_cast<int>(grp[c].size()); ++k) z += params[k] * grp[c][k];
                logits[c] = z; mx = std::max(mx, z);
            }
            double zsum = 0.0;
            for (double v : logits) zsum += std::exp(v - mx);
            double p = std::exp(logits[static_cast<std::size_t>(t)] - mx) / zsum;
            loss += -std::log(std::max(p, 1e-9));
            for (std::size_t c = 0; c < grp.size(); ++c) {
                double pc = std::exp(logits[c] - mx) / zsum;
                double dz = pc - (static_cast<int>(c) == t ? 1.0 : 0.0);
                for (int k = 0; k < din && k < static_cast<int>(grp[c].size()); ++k) g[k] += dz * grp[c][k];
                g[din] += dz;
            }
        }
        double inv = 1.0 / std::max<std::size_t>(1, groups.size());
        for (double& v : g) v *= inv;
        opt.step(params, g, 0.05);
    }
    for (std::size_t i = 0; i < m.w.size(); ++i) m.w[i] = params[i];
    m.b = params[m.w.size()];
    if (info) {
        info->params = m.param_count();
        info->examples = static_cast<int>(groups.size());
        info->epochs = epochs;
        info->train_loss = loss / static_cast<double>(std::max<std::size_t>(1, groups.size()));
        int correct = 0;
        for (std::size_t gi = 0; gi < groups.size(); ++gi) {
            int best = 0; double bz = -1e300;
            for (std::size_t c = 0; c < groups[gi].size(); ++c) {
                double z = m.score(groups[gi][c]);
                if (z > bz) { bz = z; best = static_cast<int>(c); }
            }
            if (best == tgt[gi]) ++correct;
        }
        info->train_accuracy = static_cast<double>(correct) / static_cast<double>(std::max<std::size_t>(1, groups.size()));
        info->mode = mode;
    }
}

void train_rank_mlp_impl(TinyMLP& m,
                         const std::vector<std::vector<std::vector<double>>>& groups,
                         const std::vector<int>& targets, int hidden, int epochs, u64 seed,
                         bool shuffled_labels, ModelInfo* info, const std::string& mode) {
    if (groups.empty()) return;
    const int din = static_cast<int>(groups[0][0].size());
    std::vector<int> tgt = targets;
    if (shuffled_labels && !tgt.empty())
        for (std::size_t i = 0; i < tgt.size(); ++i) {
            int sz = static_cast<int>(groups[i].size());
            tgt[i] = (tgt[i] + 1) % std::max(1, sz);
        }
    m.din = din;
    m.hidden = hidden;
    m.w1 = rand_init(static_cast<std::size_t>(hidden) * din, seed ^ 0x1111ULL,
                     1.0 / std::sqrt(static_cast<double>(std::max(1, din))));
    m.b1 = rand_init(static_cast<std::size_t>(hidden), seed ^ 0x2222ULL, 0.05);
    m.w2 = rand_init(static_cast<std::size_t>(hidden), seed ^ 0x3333ULL, 0.2);
    m.b2 = 0.0;
    const std::size_t w1sz = static_cast<std::size_t>(hidden) * din;
    const std::size_t w1off = 0, b1off = w1sz, w2off = b1off + hidden, b2off = w2off + hidden;
    std::vector<double> params;
    params.insert(params.end(), m.w1.begin(), m.w1.end());
    params.insert(params.end(), m.b1.begin(), m.b1.end());
    params.insert(params.end(), m.w2.begin(), m.w2.end());
    params.push_back(m.b2);
    MomentumAdam opt;
    opt.init(params.size());
    double loss = 0.0;
    for (int ep = 0; ep < epochs; ++ep) {
        std::size_t pp = 0;
        for (double& v : m.w1) v = params[pp++];
        for (double& v : m.b1) v = params[pp++];
        for (double& v : m.w2) v = params[pp++];
        m.b2 = params[pp++];
        std::vector<double> g(params.size(), 0.0);
        loss = 0.0;
        for (std::size_t gi = 0; gi < groups.size(); ++gi) {
            const auto& grp = groups[gi];
            if (grp.empty()) continue;
            int t = tgt[gi];
            if (t < 0 || t >= static_cast<int>(grp.size())) t = 0;
            std::vector<double> logits(grp.size());
            std::vector<std::vector<double>> hs(grp.size());
            double mx = -1e300;
            for (std::size_t c = 0; c < grp.size(); ++c) {
                double z = m.b2;
                hs[c].assign(hidden, 0.0);
                for (int j = 0; j < hidden; ++j) {
                    double a = m.b1[j];
                    for (int k = 0; k < din && k < static_cast<int>(grp[c].size()); ++k)
                        a += m.w1[static_cast<std::size_t>(j) * din + k] * grp[c][k];
                    hs[c][j] = std::tanh(a);
                    z += m.w2[j] * hs[c][j];
                }
                logits[c] = z; mx = std::max(mx, z);
            }
            double zsum = 0.0;
            for (double v : logits) zsum += std::exp(v - mx);
            double p = std::exp(logits[static_cast<std::size_t>(t)] - mx) / zsum;
            loss += -std::log(std::max(p, 1e-9));
            for (std::size_t c = 0; c < grp.size(); ++c) {
                double pc = std::exp(logits[c] - mx) / zsum;
                double dz = pc - (static_cast<int>(c) == t ? 1.0 : 0.0);
                g[b2off] += dz;
                for (int j = 0; j < hidden; ++j) {
                    g[w2off + j] += dz * hs[c][j];
                    double dh = dz * m.w2[j] * (1.0 - hs[c][j] * hs[c][j]);
                    g[b1off + j] += dh;
                    for (int k = 0; k < din && k < static_cast<int>(grp[c].size()); ++k)
                        g[w1off + static_cast<std::size_t>(j) * din + k] += dh * grp[c][k];
                }
            }
        }
        double inv = 1.0 / std::max<std::size_t>(1, groups.size());
        for (double& v : g) v *= inv;
        opt.step(params, g, 0.03);
    }
    std::size_t pp = 0;
    for (double& v : m.w1) v = params[pp++];
    for (double& v : m.b1) v = params[pp++];
    for (double& v : m.w2) v = params[pp++];
    m.b2 = params[pp++];
    if (info) {
        info->params = m.param_count();
        info->examples = static_cast<int>(groups.size());
        info->epochs = epochs;
        info->train_loss = loss / static_cast<double>(std::max<std::size_t>(1, groups.size()));
        int correct = 0;
        for (std::size_t gi = 0; gi < groups.size(); ++gi) {
            int best = 0; double bz = -1e300;
            for (std::size_t c = 0; c < groups[gi].size(); ++c) {
                double z = m.score(groups[gi][c]);
                if (z > bz) { bz = z; best = static_cast<int>(c); }
            }
            if (best == tgt[gi]) ++correct;
        }
        info->train_accuracy = static_cast<double>(correct) / static_cast<double>(std::max<std::size_t>(1, groups.size()));
        info->mode = mode;
    }
}
} // namespace

TinyLinear train_linear_rank(const std::vector<std::vector<std::vector<double>>>& groups,
                             const std::vector<int>& targets, int epochs, u64 seed,
                             ModelInfo* info, bool shuffled_labels) {
    TinyLinear m;
    train_rank_linear_impl(m, groups, targets, epochs, seed, shuffled_labels, info,
                           shuffled_labels ? "linear-rank-shuffled" : "linear-rank");
    return m;
}

TinyMLP train_mlp_rank(const std::vector<std::vector<std::vector<double>>>& groups,
                       const std::vector<int>& targets, int hidden, int epochs, u64 seed,
                       ModelInfo* info, bool shuffled_labels) {
    TinyMLP m;
    train_rank_mlp_impl(m, groups, targets, hidden, epochs, seed, shuffled_labels, info,
                        shuffled_labels ? "mlp-rank-shuffled" : "mlp-rank");
    return m;
}

/* ====================================================================== */
/* PROP (SAT) — DPLL with resolution certificates                         */
/* ====================================================================== */

namespace {
using LitClause = std::vector<int>;

LitClause canon_clause(LitClause c) {
    std::sort(c.begin(), c.end());
    c.erase(std::unique(c.begin(), c.end()), c.end());
    return c;
}

bool lit_eval(int lit, const std::vector<std::int8_t>& val, bool& unassigned) {
    int v = std::abs(lit) - 1;
    unassigned = false;
    if (v < 0 || v >= static_cast<int>(val.size()) || val[v] < 0) { unassigned = true; return false; }
    bool b = val[v] != 0;
    return lit > 0 ? b : !b;
}

int clause_status(const LitClause& c, const std::vector<std::int8_t>& val) {
    /* 0 = falsified, 1 = unit, 2 = unresolved, 3 = satisfied */
    int ucnt = 0;
    for (int lit : c) {
        bool un = false;
        if (lit_eval(lit, val, un)) return 3;
        if (un) ++ucnt;
    }
    if (ucnt == 0) return 0;
    if (ucnt == 1) return 1;
    return 2;
}

struct PropProof {
    std::vector<LitClause> clauses; /* originals then derived */
    int original_count = 0;
    int add_derived(const LitClause& c, int p1, int p2, int pivot,
                    std::vector<std::pair<int, std::pair<int, int>>>* parents,
                    std::vector<int>* pivots) {
        clauses.push_back(c);
        if (parents) parents->push_back({static_cast<int>(clauses.size()) - 1, {p1, p2}});
        if (pivots) pivots->push_back(pivot);
        return static_cast<int>(clauses.size()) - 1;
    }
};

struct DpllCtx {
    const PropTask& t;
    Rng rng;
    int budget = 80;
    int nodes = 0;
    std::size_t checks = 0;
    bool aborted = false;
    bool sat_found = false;
    std::vector<std::int8_t> sat_val;
    PropProof proof;
    std::vector<std::pair<int, std::pair<int, int>>> derived_parents; /* aligned derived only */
    std::vector<int> derived_pivots;
    std::vector<std::array<double, 10>> weight; /* static */
    int heuristic_var = -1;
    bool use_heuristic = false;
    TinyLinear* lin = nullptr;
    TinyMLP* mlp = nullptr;
    int mode = 0; /* 0 systematic, 1 random, 2 heuristic, 3 learned */
};

void prop_init_proof(DpllCtx& ctx) {
    ctx.proof.clauses.clear();
    ctx.proof.original_count = static_cast<int>(ctx.t.clauses.size());
    for (const auto& c : ctx.t.clauses) ctx.proof.clauses.push_back(canon_clause(c));
    ctx.derived_parents.clear();
    ctx.derived_pivots.clear();
}

void prop_init_proof(DpllCtx& ctx);
DpllCtx make_dpll_ctx(const PropTask& t, u64 seed, int budget, int mode,
                      TinyLinear* lin, TinyMLP* mlp) {
    DpllCtx ctx{t, Rng(seed), budget, 0, 0, false, false, {}, {}, {}, {}, {}, -1, false, lin, mlp, mode};
    prop_init_proof(ctx);
    return ctx;
}

std::array<double, 10> prop_action_features(const DpllCtx& ctx,
                                           const std::vector<std::int8_t>& val,
                                           int var, int first_val) {
    std::array<double, 10> f{};
    const int n = ctx.t.nvars;
    const int lit_true = first_val ? (var + 1) : -(var + 1);
    const int lit_false = -lit_true;
    double jw_t = 0, jw_f = 0, l2t = 0, l2f = 0, l3t = 0, l3f = 0;
    int unsat = 0;
    for (const auto& c : ctx.t.clauses) {
        int st = clause_status(c, val);
        if (st == 3) continue;
        ++unsat;
        int len = static_cast<int>(c.size());
        double w = std::pow(0.5, static_cast<double>(len));
        bool has_t = false, has_f = false;
        for (int lit : c) {
            if (lit == lit_true) has_t = true;
            if (lit == lit_false) has_f = true;
        }
        if (has_t) jw_t += w;
        if (has_f) jw_f += w;
        if (len == 2) { if (has_t) l2t += 1; if (has_f) l2f += 1; }
        if (len == 3) { if (has_t) l3t += 1; if (has_f) l3f += 1; }
    }
    int unassigned = 0;
    for (auto v : val) if (v < 0) ++unassigned;
    f[0] = n > 0 ? static_cast<double>(var) / n : 0.0;
    f[1] = static_cast<double>(first_val);
    f[2] = jw_t / 10.0;
    f[3] = jw_f / 10.0;
    f[4] = l2t / 5.0;
    f[5] = l2f / 5.0;
    f[6] = l3t / 10.0;
    f[7] = l3f / 10.0;
    f[8] = static_cast<double>(unsat) / std::max(1, static_cast<int>(ctx.t.clauses.size()));
    f[9] = n > 0 ? static_cast<double>(unassigned) / n : 0.0;
    return f;
}

/* Returns: 0 = UNSAT leaf with falsified clause id in out_id; 1 = SAT; 2 = abort */
int dpll_rec(DpllCtx& ctx, std::vector<std::int8_t> val, int& out_clause_id) {
    if (ctx.aborted) return 2;
    ++ctx.nodes;
    if (ctx.nodes > ctx.budget * 4 + 64) { ctx.aborted = true; return 2; }
    ++ctx.checks;
    /* unit propagation loop, tracking unit clause provenance for each forced literal */
    std::vector<std::pair<int, int>> forced; /* (unit literal, unit clause id) */
    auto wrap_forced = [&](int cid) -> int {
        int cur_id = cid;
        for (int i = static_cast<int>(forced.size()) - 1; i >= 0; --i) {
            int unit_lit = forced[i].first;
            int unit_clause = forced[i].second;
            const auto& ct = ctx.proof.clauses[cur_id];
            int opp = -unit_lit;
            bool has_opp = std::find(ct.begin(), ct.end(), opp) != ct.end();
            if (!has_opp) continue;
            LitClause res;
            for (int lit : ct) if (lit != opp) res.push_back(lit);
            const auto& cu = ctx.proof.clauses[unit_clause];
            for (int lit : cu) if (lit != unit_lit && lit != opp) res.push_back(lit);
            std::sort(res.begin(), res.end());
            res.erase(std::unique(res.begin(), res.end()), res.end());
            int id = static_cast<int>(ctx.proof.clauses.size());
            ctx.proof.clauses.push_back(res);
            ctx.derived_parents.push_back({id, {cur_id, unit_clause}});
            ctx.derived_pivots.push_back(std::abs(unit_lit));
            cur_id = id;
        }
        return cur_id;
    };
    for (;;) {
        int falsified = -1;
        int unit_clause = -1;
        int unit_lit = 0;
        for (int ci = 0; ci < static_cast<int>(ctx.t.clauses.size()); ++ci) {
            int st = clause_status(ctx.t.clauses[ci], val);
            if (st == 0) { falsified = ci; break; }
            if (st == 1 && unit_clause < 0) {
                for (int lit : ctx.t.clauses[ci]) {
                    bool un = false;
                    if (!lit_eval(lit, val, un) && un) { unit_lit = lit; break; }
                }
                unit_clause = ci;
            }
        }
        if (falsified >= 0) { out_clause_id = wrap_forced(falsified); return 0; }
        if (unit_clause < 0) break;
        int v = std::abs(unit_lit) - 1;
        val[v] = unit_lit > 0 ? 1 : 0;
        forced.push_back({unit_lit, unit_clause});
    }
    /* all clauses satisfied? */
    bool all_sat = true;
    for (const auto& c : ctx.t.clauses) {
        if (clause_status(c, val) != 3) { all_sat = false; break; }
    }
    if (all_sat) {
        ctx.sat_found = true;
        ctx.sat_val = val;
        for (auto& v : ctx.sat_val) if (v < 0) v = 0;
        return 1;
    }
    /* choose action */
    std::vector<int> unassigned;
    for (int v = 0; v < ctx.t.nvars; ++v) if (val[v] < 0) unassigned.push_back(v);
    if (unassigned.empty()) {
        /* no clause falsified and all vars assigned => all satisfied (handled) */
        ctx.aborted = true;
        return 2;
    }
    int chosen_var = unassigned[0];
    int first_val = 0;
    if (ctx.mode == 0) {
        chosen_var = unassigned[0];
        first_val = 0;
    } else if (ctx.mode == 1) {
        chosen_var = unassigned[ctx.rng.next() % unassigned.size()];
        first_val = static_cast<int>(ctx.rng.next() & 1);
    } else if (ctx.mode == 2) {
        double best = -1e300;
        for (int v : unassigned) {
            double score = 0.0;
            for (const auto& c : ctx.t.clauses) {
                int st = clause_status(c, val);
                if (st == 3) continue;
                int len = static_cast<int>(c.size());
                double w = std::pow(0.5, static_cast<double>(len));
                bool has = false;
                for (int lit : c) if (std::abs(lit) - 1 == v) has = true;
                if (has) score += w;
            }
            if (score > best + 1e-12 || (std::fabs(score - best) <= 1e-12 && v < chosen_var)) {
                best = score;
                chosen_var = v;
            }
        }
        /* polarity: count sign occurrences in unresolved clauses */
        int posc = 0, negc = 0;
        for (const auto& c : ctx.t.clauses) {
            if (clause_status(c, val) == 3) continue;
            for (int lit : c) {
                if (std::abs(lit) - 1 == chosen_var) (lit > 0 ? posc : negc) += 1;
            }
        }
        first_val = posc >= negc ? 1 : 0;
    } else {
        double best = -1e300;
        int best_var = chosen_var, best_val = 0;
        for (int v : unassigned) {
            for (int fv = 0; fv <= 1; ++fv) {
                auto feat = prop_action_features(ctx, val, v, fv);
                std::vector<double> x(feat.begin(), feat.end());
                double sc = (ctx.mode == 3 && ctx.mlp) ? ctx.mlp->score(x) :
                            (ctx.mode == 4 && ctx.lin) ? ctx.lin->score(x) : 0.0;
                if (sc > best + 1e-12) { best = sc; best_var = v; best_val = fv; }
            }
        }
        chosen_var = best_var;
        first_val = best_val;
    }
    /* abandon before branching when budget already reached */
    if (ctx.nodes > ctx.budget) { ctx.aborted = true; return 2; }
    /* branch first value */
    auto val1 = val;
    val1[chosen_var] = static_cast<std::int8_t>(first_val);
    int c1 = -1;
    int r1 = dpll_rec(ctx, val1, c1);
    if (r1 == 1) return 1;
    if (r1 == 2) return 2;
    /* branch second value */
    auto val2 = val;
    val2[chosen_var] = static_cast<std::int8_t>(1 - first_val);
    int c2 = -1;
    int r2 = dpll_rec(ctx, val2, c2);
    if (r2 == 1) return 1;
    if (r2 == 2) return 2;
    /* combine c1 (under first_val) and c2 (under second_val) on chosen_var variable */
    int var_lit = chosen_var + 1;
    int lit1 = first_val ? var_lit : -var_lit;   /* literal true under first_val */
    int lit2 = first_val ? -var_lit : var_lit;   /* literal true under second_val = false under first */
    const auto& cl1 = ctx.proof.clauses[c1];
    const auto& cl2 = ctx.proof.clauses[c2];
    bool cl1_has_opp = std::find(cl1.begin(), cl1.end(), -lit1) != cl1.end();
    bool cl2_has_opp = std::find(cl2.begin(), cl2.end(), -lit2) != cl2.end();
    if (!cl1_has_opp) { out_clause_id = c1; }
    else if (!cl2_has_opp) { out_clause_id = c2; }
    else {
        LitClause res;
        for (int lit : cl1) if (lit != -lit1) res.push_back(lit);
        for (int lit : cl2) if (lit != -lit2) res.push_back(lit);
        std::sort(res.begin(), res.end());
        /* dedupe identical literals; tautology would be a soundness bug */
        res.erase(std::unique(res.begin(), res.end()), res.end());
        for (std::size_t i = 0; i + 1 < res.size(); ++i) {
            if (std::binary_search(res.begin(), res.end(), -res[i])) {
                ctx.aborted = true;
                out_clause_id = c1;
                return 2;
            }
        }
        int id = static_cast<int>(ctx.proof.clauses.size());
        ctx.proof.clauses.push_back(res);
        ctx.derived_parents.push_back({id, {c1, c2}});
        ctx.derived_pivots.push_back(var_lit);
        out_clause_id = id;
    }
    out_clause_id = wrap_forced(out_clause_id);
    return 0;
}

std::string serialize_prop_cert(const DpllCtx& ctx, bool sat, const std::vector<std::int8_t>& val,
                                int root_id) {
    if (sat) {
        std::string s = "SAT ";
        for (auto v : val) s.push_back(v == 1 ? '1' : '0');
        return s;
    }
    std::ostringstream os;
    os << "UNSAT\n";
    for (const auto& p : ctx.derived_parents) {
        int id = p.first;
        const auto& cl = ctx.proof.clauses[id];
        int pivot = 0;
        for (std::size_t i = 0; i < ctx.derived_parents.size(); ++i)
            if (ctx.derived_parents[i].first == id) { pivot = ctx.derived_pivots[i]; break; }
        os << "D " << id << " " << p.second.first << " " << p.second.second << " " << pivot << " ";
        for (std::size_t i = 0; i < cl.size(); ++i) {
            if (i) os << ",";
            os << cl[i];
        }
        os << "\n";
    }
    os << "ROOT " << root_id;
    return os.str();
}

bool validate_prop_cert_impl(const PropTask& t, const std::string& cert, std::string& why) {
    if (cert.rfind("SAT ", 0) == 0) {
        std::string bits = cert.substr(4);
        if (static_cast<int>(bits.size()) != t.nvars) { why = "bad assignment length"; return false; }
        std::vector<std::int8_t> val(t.nvars, 0);
        for (int i = 0; i < t.nvars; ++i) {
            if (bits[i] != '0' && bits[i] != '1') { why = "bad assignment char"; return false; }
            val[i] = bits[i] == '1' ? 1 : 0;
        }
        for (const auto& c : t.clauses) {
            bool s = false;
            for (int lit : c) {
                bool un = false;
                if (lit_eval(lit, val, un)) { s = true; break; }
            }
            if (!s) { why = "assignment does not satisfy clause"; return false; }
        }
        return true;
    }
    if (cert.rfind("SMT:", 0) == 0) {
        std::string v = cert.substr(4);
        if (v == "SAT" || v == "UNSAT") {
            if (!prop_z3_check(t)) { why = "z3 disagrees with truth table"; return false; }
            if ((v == "SAT") != t.is_sat) { why = "smt verdict disagrees with truth"; return false; }
            return true;
        }
        why = "bad smt certificate"; return false;
    }
    if (cert.rfind("UNSAT", 0) != 0) { why = "unknown certificate prefix"; return false; }
    std::istringstream is(cert);
    std::string line;
    std::getline(is, line); /* UNSAT */
    std::map<int, LitClause> clauses;
    for (int i = 0; i < static_cast<int>(t.clauses.size()); ++i) clauses[i] = canon_clause(t.clauses[i]);
    int root = -1;
    int prev_id = static_cast<int>(t.clauses.size()) - 1;
    while (std::getline(is, line)) {
        if (line.empty()) continue;
        std::istringstream ls(line);
        std::string tag;
        ls >> tag;
        if (tag == "ROOT") { ls >> root; break; }
        if (tag != "D") { why = "bad cert line"; return false; }
        int id, p1, p2, pivot;
        ls >> id >> p1 >> p2 >> pivot;
        if (id <= prev_id) { why = "derived id not increasing"; return false; }
        prev_id = id;
        auto it1 = clauses.find(p1), it2 = clauses.find(p2);
        if (it1 == clauses.end() || it2 == clauses.end()) { why = "missing parent clause"; return false; }
        if (pivot <= 0 || pivot > t.nvars) { why = "bad pivot"; return false; }
        bool p1pos = std::find(it1->second.begin(), it1->second.end(), pivot) != it1->second.end();
        bool p1neg = std::find(it1->second.begin(), it1->second.end(), -pivot) != it1->second.end();
        bool p2pos = std::find(it2->second.begin(), it2->second.end(), pivot) != it2->second.end();
        bool p2neg = std::find(it2->second.begin(), it2->second.end(), -pivot) != it2->second.end();
        if (!((p1pos && p2neg) || (p1neg && p2pos))) { why = "parents do not contain opposite pivot"; return false; }
        LitClause expected;
        for (int lit : it1->second) {
            if (lit == pivot || lit == -pivot) continue;
            expected.push_back(lit);
        }
        for (int lit : it2->second) {
            if (lit == pivot || lit == -pivot) continue;
            expected.push_back(lit);
        }
        std::sort(expected.begin(), expected.end());
        expected.erase(std::unique(expected.begin(), expected.end()), expected.end());
        for (std::size_t i = 0; i < expected.size(); ++i)
            if (std::binary_search(expected.begin(), expected.end(), -expected[i])) {
                why = "tautological resolvent"; return false;
            }
        LitClause claimed;
        std::string litstr;
        if (ls >> litstr) {
            std::stringstream ss(litstr);
            std::string tok;
            while (std::getline(ss, tok, ',')) if (!tok.empty()) claimed.push_back(std::stoi(tok));
        }
        std::sort(claimed.begin(), claimed.end());
        claimed.erase(std::unique(claimed.begin(), claimed.end()), claimed.end());
        if (claimed != expected) { why = "resolvent mismatch"; return false; }
        clauses[id] = claimed;
    }
    if (root < 0 || clauses.find(root) == clauses.end()) { why = "missing root"; return false; }
    if (!clauses[root].empty()) { why = "root not empty clause"; return false; }
    return true;
}

} // namespace

PropTask make_prop_task(u64 seed, int index) {
    Rng rng(seed);
    PropTask best;
    bool want_unsat = (index % 10) >= 3; /* ~70% unsat primary, 30% sat controls */
    for (int attempt = 0; attempt < 400; ++attempt) {
        PropTask t;
        t.nvars = 7 + static_cast<int>(rng.next() & 1); /* 7 or 8 */
        int m = static_cast<int>(std::lround(4.26 * t.nvars)) + rng.i(-2, 2);
        for (int i = 0; i < m; ++i) {
            std::vector<int> vars(t.nvars);
            std::iota(vars.begin(), vars.end(), 0);
            rng.shuffle(vars);
            std::vector<int> c;
            for (int j = 0; j < 3; ++j) {
                int v = vars[j];
                c.push_back(rng.coin() ? (v + 1) : -(v + 1));
            }
            std::sort(c.begin(), c.end(), [](int a, int b) { return std::abs(a) < std::abs(b); });
            t.clauses.push_back(c);
        }
        bool truth = prop_truth_table(t);
        if (truth == !want_unsat) {
            t.is_sat = truth;
            best = t;
            return best;
        }
        if (best.clauses.empty()) { t.is_sat = truth; best = t; }
    }
    best.is_sat = prop_truth_table(best);
    return best;
}

bool prop_truth_table(const PropTask& t) {
    const int total = 1 << t.nvars;
    for (int mask = 0; mask < total; ++mask) {
        bool ok = true;
        for (const auto& c : t.clauses) {
            bool sat = false;
            for (int lit : c) {
                int v = std::abs(lit) - 1;
                bool b = (mask >> v) & 1;
                if (lit > 0 ? b : !b) { sat = true; break; }
            }
            if (!sat) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}

bool prop_z3_check(const PropTask& t) {
    try {
        z3::context ctx;
        z3::solver s(ctx);
        s.set("rlimit", 2000000u);
        std::vector<z3::expr> vars;
        vars.reserve(t.nvars);
        for (int i = 0; i < t.nvars; ++i) vars.push_back(ctx.bool_const(("p" + std::to_string(i)).c_str()));
        for (const auto& c : t.clauses) {
            z3::expr_vector disj(ctx);
            for (int lit : c) {
                int v = std::abs(lit) - 1;
                disj.push_back(lit > 0 ? vars[v] : !vars[v]);
            }
            s.add(z3::mk_or(disj));
        }
        auto r = s.check();
        if (r != z3::sat && r != z3::unsat) return false;
        bool zsat = (r == z3::sat);
        return zsat == prop_truth_table(t);
    } catch (...) {
        return false;
    }
}

bool validate_prop_certificate(const PropTask& t, const std::string& cert, std::string& why) {
    try { return validate_prop_cert_impl(t, cert, why); }
    catch (const std::exception& e) { why = e.what(); return false; }
}

namespace {
struct PropDp {
    const PropTask& t;
    std::vector<int> sat_masks; /* all satisfying full assignments */
    std::unordered_map<int, int> memo_cost;
    std::unordered_map<int, int> memo_action; /* action = var*2+first_val */
    int normalize(std::vector<std::int8_t>& val) const {
        /* returns 1 conflict, 2 all-sat, 0 decision needed */
        for (;;) {
            int falsified = -1, unit_clause = -1, unit_lit = 0;
            for (int ci = 0; ci < static_cast<int>(t.clauses.size()); ++ci) {
                int st = clause_status(t.clauses[ci], val);
                if (st == 0) { falsified = ci; break; }
                if (st == 1 && unit_clause < 0) {
                    unit_clause = ci;
                    for (int lit : t.clauses[ci]) {
                        bool un = false;
                        if (!lit_eval(lit, val, un) && un) { unit_lit = lit; break; }
                    }
                }
            }
            if (falsified >= 0) return 1;
            if (unit_clause < 0) break;
            int v = std::abs(unit_lit) - 1;
            val[v] = unit_lit > 0 ? 1 : 0;
        }
        bool all_sat = true;
        for (const auto& c : t.clauses) if (clause_status(c, val) != 3) { all_sat = false; break; }
        return all_sat ? 2 : 0;
    }
    int encode(const std::vector<std::int8_t>& val) const {
        int code = 0;
        int mul = 1;
        for (auto v : val) { code += (v < 0 ? 0 : (v == 0 ? 1 : 2)) * mul; mul *= 3; }
        return code;
    }
    bool partial_sat(const std::vector<std::int8_t>& val) const {
        for (int mask : sat_masks) {
            bool ok = true;
            for (int v = 0; v < t.nvars; ++v) {
                if (val[v] < 0) continue;
                bool b = (mask >> v) & 1;
                if ((val[v] != 0) != b) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    }
    int solve_cost(std::vector<std::int8_t> val, bool record) {
        int st = normalize(val);
        if (st == 1 || st == 2) return 1;
        int code = encode(val);
        auto it = memo_cost.find(code);
        if (it != memo_cost.end() && !record) return it->second;
        if (!record && it != memo_cost.end()) return it->second;
        int best_cost = 1000000;
        int best_act = 0;
        for (int v = 0; v < t.nvars; ++v) {
            if (val[v] >= 0) continue;
            for (int fv = 0; fv <= 1; ++fv) {
                auto val1 = val;
                val1[v] = static_cast<std::int8_t>(fv);
                int st1 = normalize(val1);
                int c1;
                if (st1 == 1 || st1 == 2) c1 = 1;
                else c1 = solve_cost(val1, false);
                int total = 1 + c1;
                if (st1 != 2 && !partial_sat(val1)) {
                    auto val2 = val;
                    val2[v] = static_cast<std::int8_t>(1 - fv);
                    int st2 = normalize(val2);
                    int c2 = (st2 == 1 || st2 == 2) ? 1 : solve_cost(val2, false);
                    total += c2;
                }
                if (total < best_cost) { best_cost = total; best_act = v * 2 + fv; }
            }
        }
        memo_cost[code] = best_cost;
        memo_action[code] = best_act;
        return best_cost;
    }
};

void collect_prop_examples(const PropTask& t, std::vector<std::vector<std::vector<double>>>& groups,
                           std::vector<int>& targets) {
    PropDp dp{t, {}, {}, {}};
    for (int mask = 0; mask < (1 << t.nvars); ++mask) {
        bool ok = true;
        for (const auto& c : t.clauses) {
            bool sat = false;
            for (int lit : c) {
                int v = std::abs(lit) - 1;
                bool b = (mask >> v) & 1;
                if (lit > 0 ? b : !b) { sat = true; break; }
            }
            if (!sat) { ok = false; break; }
        }
        if (ok) dp.sat_masks.push_back(mask);
    }
    std::vector<std::int8_t> init(t.nvars, -1);
    /* gather optimal-policy states recursively */
    std::unordered_set<int> seen;
    std::function<void(std::vector<std::int8_t>)> walk = [&](std::vector<std::int8_t> val) {
        int st = dp.normalize(val);
        if (st != 0) return;
        int code = dp.encode(val);
        if (seen.count(code)) return;
        seen.insert(code);
        dp.solve_cost(val, true);
        int act = dp.memo_action[code];
        if (act == 0 && dp.memo_action.find(code) == dp.memo_action.end()) return;
        DpllCtx fctx = make_dpll_ctx(t, 1, 80, 0, nullptr, nullptr);
        std::vector<std::vector<double>> cand;
        for (int v = 0; v < t.nvars; ++v) {
            if (val[v] >= 0) continue;
            for (int fv = 0; fv <= 1; ++fv) {
                auto feat = prop_action_features(fctx, val, v, fv);
                cand.emplace_back(feat.begin(), feat.end());
            }
        }
        int target = -1;
        int idx = 0;
        for (int v = 0; v < t.nvars; ++v) {
            if (val[v] >= 0) continue;
            for (int fv = 0; fv <= 1; ++fv) {
                if (v == act / 2 && fv == act % 2) target = idx;
                ++idx;
            }
        }
        if (cand.size() >= 2 && target >= 0) {
            groups.push_back(cand);
            targets.push_back(target);
        }
        int v = act / 2, fv = act % 2;
        auto val1 = val;
        val1[v] = static_cast<std::int8_t>(fv);
        int st1 = dp.normalize(val1);
        if (st1 == 0) walk(val1);
        if (st1 != 2 && !dp.partial_sat(val1)) {
            auto val2 = val;
            val2[v] = static_cast<std::int8_t>(1 - fv);
            int st2 = dp.normalize(val2);
            if (st2 == 0) walk(val2);
        }
    };
    walk(init);
}

} // namespace

PropModels train_prop_models(const std::vector<PropTask>& dev) {
    PropModels m;
    std::vector<std::vector<std::vector<double>>> groups;
    std::vector<int> targets;
    for (const auto& t : dev) collect_prop_examples(t, groups, targets);
    m.linear = train_linear_rank(groups, targets, 80, 0x1010ULL, &m.lin_info, false);
    m.mlp = train_mlp_rank(groups, targets, 8, 120, 0x2020ULL, &m.mlp_info, false);
    m.shuffled = train_linear_rank(groups, targets, 80, 0x3030ULL, &m.shuf_info, true);
    m.shuffled_mlp = train_mlp_rank(groups, targets, 8, 120, 0x4040ULL, &m.shuf_mlp_info, true);
    return m;
}

EvalResult solve_prop(const PropTask& t, PropArm arm, const PropModels& m, u64 seed,
                      int budget) {
    EvalResult r;
    r.oracle = prop_arm_is_oracle(arm);
    if (arm == PropArm::ExhaustiveTT) {
        r.oracle = true;
        r.claimed = true;
        r.verdict = prop_truth_table(t) ? "SAT" : "UNSAT";
        r.cert = "";
        r.cert_present = false;
        r.steps = 1 << t.nvars;
        r.checks = r.steps;
        r.status = "ORACLE";
        return r;
    }
    if (arm == PropArm::SmtOracle || arm == PropArm::Portfolio) {
        if (arm == PropArm::Portfolio) {
            /* time-split search then bounded SMT: 40% node budget search, then SMT */
            EvalResult sr = solve_prop(t, PropArm::LearnedDPLLMLP, m, seed,
                                       std::max(8, budget * 4 / 10));
            if (sr.status != "BUDGET" && sr.claimed) {
                sr.oracle = false;
                return sr;
            }
            try {
                z3::context ctx;
                z3::solver s(ctx);
                s.set("rlimit", 300000u);
                std::vector<z3::expr> vars;
                for (int i = 0; i < t.nvars; ++i) vars.push_back(ctx.bool_const(("p" + std::to_string(i)).c_str()));
                for (const auto& c : t.clauses) {
                    z3::expr_vector disj(ctx);
                    for (int lit : c) {
                        int v = std::abs(lit) - 1;
                        disj.push_back(lit > 0 ? vars[v] : !vars[v]);
                    }
                    s.add(z3::mk_or(disj));
                }
                auto cr = s.check();
                if (cr == z3::sat || cr == z3::unsat) {
                    r.claimed = true;
                    r.verdict = (cr == z3::sat) ? "SAT" : "UNSAT";
                    r.cert = std::string("SMT:") + r.verdict;
                    r.cert_present = true;
                    r.steps = sr.steps + 1;
                    r.nodes = sr.nodes;
                    r.checks = sr.checks + 1;
                    r.oracle = false;
                    r.status = "SOLVED";
                    return r;
                }
            } catch (...) {}
            r.claimed = false;
            r.verdict = "UNKNOWN";
            r.steps = sr.steps;
            r.nodes = sr.nodes;
            r.checks = sr.checks;
            r.status = "BUDGET";
            return r;
        }
        r.oracle = true;
        z3::context ctx;
        z3::solver s(ctx);
        s.set("rlimit", 4000000u);
        std::vector<z3::expr> vars;
        for (int i = 0; i < t.nvars; ++i) vars.push_back(ctx.bool_const(("p" + std::to_string(i)).c_str()));
        for (const auto& c : t.clauses) {
            z3::expr_vector disj(ctx);
            for (int lit : c) {
                int v = std::abs(lit) - 1;
                disj.push_back(lit > 0 ? vars[v] : !vars[v]);
            }
            s.add(z3::mk_or(disj));
        }
        auto cr = s.check();
        r.claimed = true;
        if (cr == z3::sat) r.verdict = "SAT";
        else if (cr == z3::unsat) r.verdict = "UNSAT";
        else { r.claimed = false; r.verdict = "UNKNOWN"; r.status = "BUDGET"; return r; }
        r.steps = 1;
        r.checks = 1;
        r.status = "ORACLE";
        return r;
    }
    int pmode = 0;
    TinyLinear* plin = nullptr;
    TinyMLP* pmlp = nullptr;
    if (arm == PropArm::SystematicDPLL) pmode = 0;
    else if (arm == PropArm::RandomDPLL) pmode = 1;
    else if (arm == PropArm::HeuristicDPLL) pmode = 2;
    else if (arm == PropArm::LearnedDPLLLinear) { pmode = 4; plin = const_cast<TinyLinear*>(&m.linear); }
    else if (arm == PropArm::LearnedDPLLMLP) { pmode = 3; pmlp = const_cast<TinyMLP*>(&m.mlp); }
    else if (arm == PropArm::LearnedShuffled) { pmode = 3; pmlp = const_cast<TinyMLP*>(&m.shuffled_mlp); }
    DpllCtx ctx = make_dpll_ctx(t, seed, budget, pmode, plin, pmlp);
    std::vector<std::int8_t> init(t.nvars, -1);
    int root = -1;
    int res = dpll_rec(ctx, init, root);
    r.steps = ctx.nodes;
    r.nodes = ctx.nodes;
    r.checks = ctx.checks;
    if (res == 1) {
        r.claimed = true;
        r.verdict = "SAT";
        r.cert = serialize_prop_cert(ctx, true, ctx.sat_val, -1);
        r.cert_present = true;
        r.status = "SOLVED";
    } else if (res == 0) {
        r.claimed = true;
        r.verdict = "UNSAT";
        r.cert = serialize_prop_cert(ctx, false, {}, root);
        r.cert_present = true;
        r.status = "SOLVED";
    } else {
        r.claimed = false;
        r.verdict = "UNKNOWN";
        r.status = "BUDGET";
    }
    return r;
}

/* ====================================================================== */
/* EQUAT (Boolean algebra rewriting)                                       */
/* ====================================================================== */

namespace {
struct Term {
    char op = 'v'; /* v var, c const, P placeholder, & | ~ ^ > */
    int val = 0;
    std::vector<Term> ch;
    bool operator==(const Term& o) const { return op == o.op && val == o.val && ch == o.ch; }
};

struct TermParser {
    std::string s;
    std::size_t p = 0;
    void skip() { while (p < s.size() && std::isspace(static_cast<unsigned char>(s[p]))) ++p; }
    std::string atom() {
        skip();
        std::size_t b = p;
        while (p < s.size() && !std::isspace(static_cast<unsigned char>(s[p])) && s[p] != '(' && s[p] != ')') ++p;
        return s.substr(b, p - b);
    }
    bool parse(Term& out) {
        skip();
        if (p >= s.size()) return false;
        if (s[p] == '(') {
            ++p;
            std::string op = atom();
            char oc = 0;
            if (op == "&") oc = '&';
            else if (op == "|") oc = '|';
            else if (op == "~") oc = '~';
            else if (op == "^") oc = '^';
            else if (op == "->") oc = '>';
            else return false;
            out.op = oc;
            out.val = 0;
            out.ch.clear();
            for (;;) {
                skip();
                if (p < s.size() && s[p] == ')') { ++p; break; }
                Term kid;
                if (!parse(kid)) return false;
                out.ch.push_back(kid);
                if (out.ch.size() > 4) return false;
            }
            if ((oc == '~' && out.ch.size() != 1) || (oc != '~' && out.ch.size() != 2)) return false;
            return true;
        }
        std::string tok = atom();
        if (tok.empty()) return false;
        if (tok == "0" || tok == "1") { out.op = 'c'; out.val = tok[0] - '0'; out.ch.clear(); return true; }
        if (tok.size() >= 2 && tok[0] == 'v') {
            int idx = 0;
            for (std::size_t i = 1; i < tok.size(); ++i) {
                if (!std::isdigit(static_cast<unsigned char>(tok[i]))) return false;
                idx = idx * 10 + (tok[i] - '0');
            }
            if (idx > 7) return false;
            out.op = 'v'; out.val = idx; out.ch.clear(); return true;
        }
        if (tok.size() == 1 && tok[0] >= 'A' && tok[0] <= 'C') {
            out.op = 'P'; out.val = tok[0] - 'A'; out.ch.clear(); return true;
        }
        return false;
    }
};

Term parse_term(const std::string& s) {
    TermParser tp{s, 0};
    Term t;
    if (!tp.parse(t)) throw std::runtime_error("term parse error: " + s);
    tp.skip();
    if (tp.p != s.size()) throw std::runtime_error("term trailing: " + s);
    return t;
}

std::string term_str(const Term& t) {
    if (t.op == 'v') return "v" + std::to_string(t.val);
    if (t.op == 'c') return std::to_string(t.val);
    if (t.op == 'P') return std::string(1, static_cast<char>('A' + t.val));
    std::string op;
    if (t.op == '&') op = "&";
    else if (t.op == '|') op = "|";
    else if (t.op == '~') op = "~";
    else if (t.op == '^') op = "^";
    else if (t.op == '>') op = "->";
    if (op.empty()) throw std::runtime_error("unknown term op " + std::to_string(static_cast<int>(t.op)));
    std::string s = "(" + op;
    for (const auto& c : t.ch) s += " " + term_str(c);
    s += ")";
    return s;
}

int term_size(const Term& t) {
    int n = 1;
    for (const auto& c : t.ch) n += term_size(c);
    return n;
}
int term_depth(const Term& t) {
    int d = 0;
    for (const auto& c : t.ch) d = std::max(d, term_depth(c));
    return d + 1;
}
void collect_vars(const Term& t, std::set<int>& vars) {
    if (t.op == 'v') vars.insert(t.val);
    for (const auto& c : t.ch) collect_vars(c, vars);
}
bool eval_term(const Term& t, const std::vector<int>& assign) {
    switch (t.op) {
        case 'v': return assign[t.val] != 0;
        case 'c': return t.val != 0;
        case '~': return !eval_term(t.ch[0], assign);
        case '&': return eval_term(t.ch[0], assign) && eval_term(t.ch[1], assign);
        case '|': return eval_term(t.ch[0], assign) || eval_term(t.ch[1], assign);
        case '^': return eval_term(t.ch[0], assign) != eval_term(t.ch[1], assign);
        case '>': return !eval_term(t.ch[0], assign) || eval_term(t.ch[1], assign);
        default: return false;
    }
}

struct EquatRule {
    int id;
    std::string name;
    Term lhs;
    Term rhs;
};

const std::vector<EquatRule>& equat_rules() {
    static const std::vector<EquatRule> rules = [] {
        std::vector<EquatRule> v;
        auto add = [&](const char* name, const char* l, const char* r) {
            v.push_back({static_cast<int>(v.size()), name, parse_term(l), parse_term(r)});
        };
        add("comm_and", "(& A B)", "(& B A)");
        add("comm_or", "(| A B)", "(| B A)");
        add("comm_xor", "(^ A B)", "(^ B A)");
        add("assoc_and_lr", "(& (& A B) C)", "(& A (& B C))");
        add("assoc_and_rl", "(& A (& B C))", "(& (& A B) C)");
        add("assoc_or_lr", "(| (| A B) C)", "(| A (| B C))");
        add("assoc_or_rl", "(| A (| B C))", "(| (| A B) C)");
        add("dist_and_or", "(& A (| B C))", "(| (& A B) (& A C))");
        add("dist_or_and", "(| A (& B C))", "(& (| A B) (| A C))");
        add("demorgan_and", "(~ (& A B))", "(| (~ A) (~ B))");
        add("demorgan_or", "(~ (| A B))", "(& (~ A) (~ B))");
        add("double_neg", "(~ (~ A))", "A");
        add("idem_and", "(& A A)", "A");
        add("idem_or", "(| A A)", "A");
        add("absorb_and", "(& A (| A B))", "A");
        add("absorb_or", "(| A (& A B))", "A");
        add("ident_and", "(& A 1)", "A");
        add("ident_or", "(| A 0)", "A");
        add("zero_and", "(& A 0)", "0");
        add("one_or", "(| A 1)", "1");
        add("comp_and", "(& A (~ A))", "0");
        add("comp_or", "(| A (~ A))", "1");
        add("xor_def", "(^ A B)", "(| (& A (~ B)) (& (~ A) B))");
        add("implies_def", "(-> A B)", "(| (~ A) B)");
        return v;
    }();
    return rules;
}

bool match_pat(const Term& pat, const Term& t, std::array<std::optional<Term>, 3>& bind) {
    if (pat.op == 'P') {
        auto& b = bind[pat.val];
        if (!b) { b = t; return true; }
        return *b == t;
    }
    if (pat.op != t.op) return false;
    if (pat.op == 'v' || pat.op == 'c') return pat.val == t.val;
    if (pat.ch.size() != t.ch.size()) return false;
    for (std::size_t i = 0; i < pat.ch.size(); ++i)
        if (!match_pat(pat.ch[i], t.ch[i], bind)) return false;
    return true;
}

bool binds_all(const Term& rep, const std::array<std::optional<Term>, 3>& bind) {
    if (rep.op == 'P') return bind[rep.val].has_value();
    for (const auto& c : rep.ch) if (!binds_all(c, bind)) return false;
    return true;
}

Term subst_pat(const Term& pat, const std::array<std::optional<Term>, 3>& bind) {
    if (pat.op == 'P') return *bind[pat.val];
    Term r = pat;
    r.ch.clear();
    for (const auto& c : pat.ch) r.ch.push_back(subst_pat(c, bind));
    return r;
}

bool apply_rule_at(const Term& src, const EquatRule& rule, bool rtl, const std::vector<int>& path,
                   Term& out) {
    /* returns true if applied at path */
    std::function<bool(const Term&, std::size_t, Term&)> rec =
        [&](const Term& cur, std::size_t depth, Term& result) -> bool {
        if (depth == path.size()) {
            const Term& pat = rtl ? rule.rhs : rule.lhs;
            const Term& rep = rtl ? rule.lhs : rule.rhs;
            std::array<std::optional<Term>, 3> bind{};
            if (!match_pat(pat, cur, bind)) return false;
            if (!binds_all(rep, bind)) return false;
            result = subst_pat(rep, bind);
            return true;
        }
        int idx = path[depth];
        if (idx < 0 || idx >= static_cast<int>(cur.ch.size())) return false;
        result = cur;
        Term newchild;
        if (!rec(cur.ch[idx], depth + 1, newchild)) return false;
        result.ch[idx] = newchild;
        return true;
    };
    return rec(src, 0, out);
}

void collect_subpaths(const Term& t, std::vector<int>& cur, std::vector<std::vector<int>>& out) {
    out.push_back(cur);
    for (std::size_t i = 0; i < t.ch.size(); ++i) {
        cur.push_back(static_cast<int>(i));
        collect_subpaths(t.ch[i], cur, out);
        cur.pop_back();
    }
}

std::string path_str(const std::vector<int>& path) {
    std::string s;
    for (int p : path) s += std::to_string(p);
    return s.empty() ? std::string("-") : s;
}
std::vector<int> parse_path(const std::string& s) {
    std::vector<int> p;
    if (s == "-" || s.empty()) return p;
    for (char c : s) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return {-1};
        p.push_back(c - '0');
    }
    return p;
}

struct EquatAction {
    int rule = 0;
    int dir = 0; /* 0 = ltr, 1 = rtl */
    std::vector<int> path;
    Term next;
    std::string text() const {
        return equat_rules()[rule].name + ":" + std::to_string(dir) + ":" + path_str(path);
    }
};

Term replace_subterm(const Term& src, const std::vector<int>& path, std::size_t depth,
                     const Term& rep) {
    if (depth == path.size()) return rep;
    Term r = src;
    int idx = path[depth];
    if (idx < 0 || idx >= static_cast<int>(r.ch.size())) return r;
    r.ch[idx] = replace_subterm(src.ch[idx], path, depth + 1, rep);
    return r;
}

void equat_neighbors_dir(const Term& src, int max_size, bool reverse,
                         std::vector<EquatAction>& out) {
    std::function<void(const Term&, std::vector<int>&)> rec = [&](const Term& cur, std::vector<int>& path) {
        for (const auto& rule : equat_rules()) {
            const Term& pat = reverse ? rule.rhs : rule.lhs;
            const Term& rep = reverse ? rule.lhs : rule.rhs;
            std::array<std::optional<Term>, 3> bind{};
            if (!match_pat(pat, cur, bind)) continue;
            if (!binds_all(rep, bind)) continue;
            Term sub = subst_pat(rep, bind);
            if (sub == cur) continue;
            if (term_size(sub) > max_size) continue;
            Term full = replace_subterm(src, path, 0, sub);
            if (full == src) continue;
            if (term_size(full) > max_size) continue;
            EquatAction a;
            a.rule = rule.id;
            a.dir = reverse ? 1 : 0;
            a.path = path;
            a.next = full;
            out.push_back(a);
        }
        for (std::size_t i = 0; i < cur.ch.size(); ++i) {
            path.push_back(static_cast<int>(i));
            rec(cur.ch[i], path);
            path.pop_back();
        }
    };
    std::vector<int> path;
    rec(src, path);
}

void equat_neighbors(const Term& src, int max_size, std::vector<EquatAction>& out) {
    equat_neighbors_dir(src, max_size, false, out);
}


/* structural features of (state, action result, goal) */
std::vector<double> equat_action_features(const Term& result, const Term& goal, int rule_id,
                                          int dir, const std::vector<int>& path) {
    std::array<double, 8> ca{}, cg{};
    auto fill = [](const Term& t, std::array<double, 8>& c) {
        std::function<void(const Term&)> rec = [&](const Term& x) {
            int idx = 0;
            switch (x.op) {
                case 'v': idx = 0; break;
                case 'c': idx = 1; break;
                case '&': idx = 2; break;
                case '|': idx = 3; break;
                case '~': idx = 4; break;
                case '^': idx = 5; break;
                case '>': idx = 6; break;
                default: idx = 7; break;
            }
            c[idx] += 1.0;
            for (const auto& k : x.ch) rec(k);
        };
        rec(t);
    };
    fill(result, ca);
    fill(goal, cg);
    double l1 = 0.0;
    for (int i = 0; i < 8; ++i) l1 += std::fabs(ca[i] - cg[i]);
    double common = 0.0;
    std::function<void(const Term&)> sub = [&](const Term& g) {
        std::function<bool(const Term&)> contains = [&](const Term& t) -> bool {
            if (t == g) return true;
            for (const auto& k : t.ch) if (contains(k)) return true;
            return false;
        };
        if (contains(result)) common += 1.0;
        for (const auto& k : g.ch) sub(k);
    };
    sub(goal);
    std::vector<double> f;
    f.push_back(static_cast<double>(term_size(result) - term_size(goal)) / 10.0);
    f.push_back(static_cast<double>(term_size(result)) / 20.0);
    f.push_back(static_cast<double>(term_depth(result) - term_depth(goal)) / 5.0);
    f.push_back(l1 / 10.0);
    f.push_back((result == goal) ? 1.0 : 0.0);
    f.push_back(common / 10.0);
    f.push_back(static_cast<double>(dir));
    f.push_back(static_cast<double>(path.size()) / 4.0);
    for (int r = 0; r < static_cast<int>(equat_rules().size()); ++r)
        f.push_back(r == rule_id ? 1.0 : 0.0);
    return f;
}

double equat_structural_heuristic(const Term& t, const Term& goal) {
    auto f = equat_action_features(t, goal, 0, 0, {});
    return std::fabs(f[0]) * 4.0 + f[1] * 2.0 + std::fabs(f[2]) * 2.0 + f[3] * 3.0 + (1.0 - f[5]) * 2.0;
}

struct EquatSearchResult {
    bool found = false;
    bool invalid_concluded = false;
    std::vector<EquatAction> chain;
    int expansions = 0;
    int generated = 0;
    std::string status = "BUDGET";
};

std::string equat_serialize_chain(const std::vector<EquatAction>& chain) {
    std::ostringstream os;
    os << "EQUAT_CHAIN";
    for (const auto& a : chain) os << "\n" << a.text();
    return os.str();
}

bool equat_apply_chain(const std::string& lhs, const std::string& cert, std::string& final_term,
                       std::string& why) {
    if (cert.rfind("EQUAT_CHAIN", 0) != 0) { why = "bad prefix"; return false; }
    Term cur = parse_term(lhs);
    std::istringstream is(cert);
    std::string line;
    std::getline(is, line);
    while (std::getline(is, line)) {
        if (line.empty()) continue;
        auto c1 = line.find(':');
        auto c2 = c1 == std::string::npos ? std::string::npos : line.find(':', c1 + 1);
        if (c1 == std::string::npos || c2 == std::string::npos) { why = "bad action line"; return false; }
        std::string rn = line.substr(0, c1);
        int dir = std::stoi(line.substr(c1 + 1, c2 - c1 - 1));
        auto path = parse_path(line.substr(c2 + 1));
        int rid = -1;
        for (const auto& r : equat_rules()) if (r.name == rn) rid = r.id;
        if (rid < 0 || (dir != 0 && dir != 1)) { why = "unknown rule/dir"; return false; }
        if (!path.empty() && path[0] < 0) { why = "bad path"; return false; }
        Term nxt;
        if (!apply_rule_at(cur, equat_rules()[rid], dir == 1, path, nxt)) { why = "rule did not apply"; return false; }
        if (term_size(nxt) > 64) { why = "term too large"; return false; }
        cur = nxt;
    }
    final_term = term_str(cur);
    return true;
}

bool equat_bool(const EquatTask& t) {
    Term lhs = parse_term(t.lhs), rhs = parse_term(t.rhs);
    std::set<int> vars;
    collect_vars(lhs, vars);
    collect_vars(rhs, vars);
    std::vector<int> vlist(vars.begin(), vars.end());
    int n = static_cast<int>(vlist.size());
    if (n > 12) return false;
    for (int mask = 0; mask < (1 << n); ++mask) {
        std::vector<int> assign(8, 0);
        for (int i = 0; i < n; ++i) assign[vlist[i]] = (mask >> i) & 1;
        if (eval_term(lhs, assign) != eval_term(rhs, assign)) return false;
    }
    return true;
}

z3::expr term_to_z3(z3::context& ctx, const Term& t, std::vector<z3::expr>& vars) {
    switch (t.op) {
        case 'v': return vars[t.val];
        case 'c': return ctx.bool_val(t.val != 0);
        case '~': return !term_to_z3(ctx, t.ch[0], vars);
        case '&': return term_to_z3(ctx, t.ch[0], vars) && term_to_z3(ctx, t.ch[1], vars);
        case '|': return term_to_z3(ctx, t.ch[0], vars) || term_to_z3(ctx, t.ch[1], vars);
        case '^': return term_to_z3(ctx, t.ch[0], vars) != term_to_z3(ctx, t.ch[1], vars);
        case '>': return implies(term_to_z3(ctx, t.ch[0], vars), term_to_z3(ctx, t.ch[1], vars));
        default: return ctx.bool_val(false);
    }
}

bool equat_z3_impl(const EquatTask& t) {
    try {
        z3::context ctx;
        z3::solver s(ctx);
        s.set("rlimit", 500000u);
        std::vector<z3::expr> vars;
        for (int i = 0; i < 8; ++i) vars.push_back(ctx.bool_const(("e" + std::to_string(i)).c_str()));
        Term lhs = parse_term(t.lhs), rhs = parse_term(t.rhs);
        z3::expr eq = term_to_z3(ctx, lhs, vars) == term_to_z3(ctx, rhs, vars);
        s.add(!eq);
        auto r = s.check();
        if (r != z3::sat && r != z3::unsat) return false;
        bool valid = (r == z3::unsat);
        return valid == equat_bool(t);
    } catch (...) { return false; }
}

} // namespace

EquatTask make_equat_task(u64 seed, int index) {
    Rng rng(seed);
    bool want_invalid = (index % 10) >= 7; /* 70% valid, 30% invalid controls */
    const auto& rules = equat_rules();
    for (int attempt = 0; attempt < 300; ++attempt) {
        auto rand_term = [&]() -> Term {
            int depth = rng.i(2, 3);
            std::function<Term(int)> gen = [&](int d) -> Term {
                if (d <= 0 || rng.coin(35)) {
                    if (rng.coin(15)) { Term c; c.op = 'c'; c.val = rng.i(0, 1); return c; }
                    Term v; v.op = 'v'; v.val = rng.i(0, 2); return v;
                }
                int kind = rng.i(0, 5);
                Term t;
                if (kind == 4) { t.op = '~'; t.ch.push_back(gen(d - 1)); }
                else if (kind == 5) { t.op = '>'; t.ch.push_back(gen(d - 1)); t.ch.push_back(gen(d - 1)); }
                else { char ops[4] = {'&', '|', '^', '&'}; t.op = ops[kind]; t.ch.push_back(gen(d - 1)); t.ch.push_back(gen(d - 1)); }
                return t;
            };
            return gen(depth);
        };
        Term cur = rand_term();
        if (term_size(cur) < 4 || term_size(cur) > 14) continue;
        Term lhs = cur;
        std::vector<EquatAction> planted;
        int steps = rng.i(2, 6);
        bool ok = true;
        for (int s = 0; s < steps; ++s) {
            std::vector<EquatAction> acts;
            equat_neighbors(cur, 18, acts);
            if (acts.empty()) { ok = false; break; }
            /* avoid huge growth rules too often */
            const auto& a = acts[rng.next() % acts.size()];
            if (term_size(a.next) > 18) { ok = false; break; }
            planted.push_back(a);
            cur = a.next;
        }
        if (!ok || cur == lhs) continue;
        EquatTask t;
        if (!want_invalid) {
            t.lhs = term_str(lhs);
            t.rhs = term_str(cur);
            if (!equat_bool(t)) continue;
            t.valid = true;
            std::vector<EquatAction> chain;
            /* verify planted chain is valid */
            Term check = lhs;
            for (const auto& a : planted) {
                Term nxt;
                if (!apply_rule_at(check, rules[a.rule], a.dir == 1, a.path, nxt)) { ok = false; break; }
                check = nxt;
                chain.push_back(a);
            }
            if (!ok || !(check == cur)) continue;
            t.planted_cert = equat_serialize_chain(chain);
            return t;
        } else {
            /* mutate rhs */
            Term mut = cur;
            if (rng.coin(50)) {
                std::vector<std::vector<int>> paths;
                std::vector<int> p;
                collect_subpaths(mut, p, paths);
                auto path = paths[rng.next() % paths.size()];
                std::function<void(Term&, std::size_t)> at = [&](Term& x, std::size_t d) {
                    if (d == path.size()) {
                        if (x.op == 'v') { x.val = (x.val + 1) % 3; }
                        else if (x.op == 'c') { x.val = 1 - x.val; }
                        else if (x.op == '~') { x.op = 'v'; x.val = rng.i(0, 2); x.ch.clear(); }
                        else { char ops[5] = {'&', '|', '^', '&', '|'}; x.op = ops[rng.i(0, 4)]; }
                        return;
                    }
                    at(x.ch[path[d]], d + 1);
                };
                at(mut, 0);
            } else {
                mut = rand_term();
            }
            t.lhs = term_str(lhs);
            t.rhs = term_str(mut);
            if (t.lhs == t.rhs) continue;
            if (equat_bool(t)) continue; /* keep invalid controls genuinely false */
            t.valid = false;
            return t;
        }
    }
    /* fallback deterministic invalid/valid simple pair */
    EquatTask t;
    t.lhs = "(| v0 v1)";
    t.rhs = "(& v0 v1)";
    t.valid = false;
    if (!want_invalid) {
        t.lhs = "(| v0 v1)";
        t.rhs = "(| v1 v0)";
        t.valid = true;
        t.planted_cert = "EQUAT_CHAIN\ncomm_or:0:-";
    }
    return t;
}

bool equat_truth_table(const EquatTask& t) { return equat_bool(t); }
bool equat_z3_check(const EquatTask& t) { return equat_z3_impl(t); }

bool validate_equat_certificate(const EquatTask& t, const std::string& cert, std::string& why) {
    try {
        if (cert.rfind("SMT:", 0) == 0) {
            std::string v = cert.substr(4);
            if (v != "VALID" && v != "INVALID") { why = "bad smt cert"; return false; }
            if (!equat_z3_check(t)) { why = "z3 disagrees truth"; return false; }
            if ((v == "VALID") != t.valid) { why = "smt verdict mismatch"; return false; }
            return true;
        }
        if (cert == "TT") return true;
        std::string final_term;
        if (!equat_apply_chain(t.lhs, cert, final_term, why)) return false;
        Term parsed = parse_term(t.rhs);
        if (final_term != term_str(parsed)) { why = "chain does not reach rhs"; return false; }
        return true;
    } catch (const std::exception& e) {
        why = e.what();
        return false;
    }
}

namespace {
/* generic best-first state search */
EquatSearchResult equat_search(const EquatTask& task, int budget, int mode,
                               const TinyMLP* mlp, u64 seed) {
    /* mode: 0 BFS, 1 random frontier, 2 greedy heuristic, 3 astar structural,
       4 learned greedy, 5 bidir BFS */
    EquatSearchResult out;
    Term start = parse_term(task.lhs);
    Term goal = parse_term(task.rhs);
    if (start == goal) { out.found = true; out.status = "SOLVED"; return out; }
    struct Node {
        Term term;
        int parent = -1;
        EquatAction action;
        int depth = 0;
        double pri = 0.0;
    };
    std::vector<Node> nodes;
    std::unordered_set<std::string> visited;
    auto key = [](const Term& t) {
        std::string s;
        std::function<void(const Term&)> rec = [&](const Term& x) {
            s.push_back(x.op);
            if (x.op == 'v' || x.op == 'c') s += std::to_string(x.val) + ",";
            s.push_back('(');
            for (const auto& k : x.ch) rec(k);
            s.push_back(')');
        };
        rec(t);
        return s;
    };
    auto push_node = [&](const Term& term, int parent, const EquatAction& act, int depth) -> int {
        Node n;
        n.term = term;
        n.parent = parent;
        n.action = act;
        n.depth = depth;
        nodes.push_back(n);
        return static_cast<int>(nodes.size()) - 1;
    };
    push_node(start, -1, {}, 0);
    visited.insert(key(start));
    Rng rng(seed);
    std::deque<int> q;
    std::vector<int> heap;
    auto less_pri = [&](int a, int b) { return nodes[a].pri > nodes[b].pri; };
    if (mode == 0 || mode == 1) {
        q.push_back(0);
    } else {
        if (mode == 2) nodes[0].pri = equat_structural_heuristic(start, goal);
        else nodes[0].pri = 2.0 * equat_structural_heuristic(start, goal);
        heap.push_back(0);
    }
    int expansions = 0;
    if (mode == 4) {
        /* heap-based learned greedy */
        out = EquatSearchResult{};
        nodes.clear();
        visited.clear();
        q.clear();
        push_node(start, -1, {}, 0);
        visited.insert(key(start));
        nodes[0].pri = 0.0;
        heap.clear();
        heap.push_back(0);
        while (expansions < budget && !heap.empty()) {
            std::pop_heap(heap.begin(), heap.end(), less_pri);
            int id = heap.back(); heap.pop_back();
            if (nodes[id].term == goal) { out.found = true; break; }
            ++expansions;
            std::vector<EquatAction> acts;
            equat_neighbors(nodes[id].term, 24, acts);
            out.generated += static_cast<int>(acts.size());
            for (const auto& a : acts) {
                std::string k = key(a.next);
                if (visited.count(k)) continue;
                visited.insert(k);
                int nid = push_node(a.next, id, a, nodes[id].depth + 1);
                auto feat = equat_action_features(a.next, goal, a.rule, a.dir, a.path);
                double sc = mlp ? mlp->score(feat) : equat_structural_heuristic(a.next, goal);
                nodes[nid].pri = -sc;
                if (a.next == goal) nodes[nid].pri = -1e9;
                heap.push_back(nid);
                std::push_heap(heap.begin(), heap.end(), less_pri);
            }
        }
        out.expansions = expansions;
        if (!out.found) {
            /* reconstruct if goal node exists in nodes */
            for (int i = 0; i < static_cast<int>(nodes.size()); ++i)
                if (nodes[i].term == goal) { out.found = true; nodes[i].parent = nodes[i].parent; break; }
        }
        if (out.found) {
            int goal_idx = -1;
            for (int i = 0; i < static_cast<int>(nodes.size()); ++i)
                if (nodes[i].term == goal) { goal_idx = i; break; }
            if (goal_idx >= 0) {
                std::vector<EquatAction> chain;
                int cur = goal_idx;
                while (cur > 0) { chain.push_back(nodes[cur].action); cur = nodes[cur].parent; }
                std::reverse(chain.begin(), chain.end());
                out.chain = chain;
                out.status = "SOLVED";
            }
        }
        return out;
    }
    /* non-learned modes */
    while (expansions < budget) {
        int id = -1;
        if (mode == 0 || mode == 5) {
            if (q.empty()) break;
            id = q.front(); q.pop_front();
        } else if (mode == 1) {
            if (q.empty()) break;
            std::size_t pick = rng.next() % q.size();
            id = q[pick];
            q.erase(q.begin() + static_cast<std::ptrdiff_t>(pick));
        } else {
            if (heap.empty()) break;
            std::pop_heap(heap.begin(), heap.end(), less_pri);
            id = heap.back(); heap.pop_back();
        }
        if (nodes[id].term == goal) { out.found = true; break; }
        ++expansions;
        std::vector<EquatAction> acts;
        equat_neighbors(nodes[id].term, 24, acts);
        out.generated += static_cast<int>(acts.size());
        if (mode == 1) rng.shuffle(acts);
        for (const auto& a : acts) {
            std::string k = key(a.next);
            if (visited.count(k)) continue;
            visited.insert(k);
            int nid = push_node(a.next, id, a, nodes[id].depth + 1);
            if (a.next == goal) {
                /* reconstruct immediately */
                std::vector<EquatAction> chain;
                int cur = nid;
                while (cur > 0) { chain.push_back(nodes[cur].action); cur = nodes[cur].parent; }
                std::reverse(chain.begin(), chain.end());
                out.found = true;
                out.chain = chain;
                out.expansions = expansions + 1;
                out.status = "SOLVED";
                return out;
            }
            if (mode == 0 || mode == 1) q.push_back(nid);
            else if (mode == 2 || mode == 3) {
                nodes[nid].pri = mode == 2 ? equat_structural_heuristic(a.next, goal)
                                           : (nodes[nid].depth + 2.0 * equat_structural_heuristic(a.next, goal));
                heap.push_back(nid);
                std::push_heap(heap.begin(), heap.end(), less_pri);
            }
        }
    }
    out.expansions = expansions;
    if (out.found) {
        out.status = "SOLVED";
    } else {
        out.status = (expansions >= budget) ? "BUDGET" : "EXHAUSTED";
    }
    return out;
}

/* bidirectional BFS */
EquatSearchResult equat_bidir(const EquatTask& task, int budget) {
    EquatSearchResult out;
    Term start = parse_term(task.lhs);
    Term goal = parse_term(task.rhs);
    if (start == goal) { out.found = true; out.status = "SOLVED"; return out; }
    struct BNode {
        Term term; int parent; EquatAction action; int depth;
    };
    auto key = [](const Term& t) {
        std::string s;
        std::function<void(const Term&)> rec = [&](const Term& x) {
            s.push_back(x.op);
            if (x.op == 'v' || x.op == 'c') s += std::to_string(x.val) + ",";
            s.push_back('(');
            for (const auto& k : x.ch) rec(k);
            s.push_back(')');
        };
        rec(t);
        return s;
    };
    std::vector<BNode> fw, bw;
    std::unordered_map<std::string, int> fmap, bmap;
    fw.push_back({start, -1, {}, 0});
    bw.push_back({goal, -1, {}, 0});
    fmap[key(start)] = 0;
    bmap[key(goal)] = 0;
    std::deque<int> fq, bq;
    fq.push_back(0); bq.push_back(0);
    int expansions = 0;
    auto build_chain = [&](const std::string& meet, int fnode, int bnode) {
        (void)meet;
        std::vector<EquatAction> fchain, bchain;
        int cur = fnode;
        while (cur > 0) { fchain.push_back(fw[cur].action); cur = fw[cur].parent; }
        std::reverse(fchain.begin(), fchain.end());
        cur = bnode;
        while (cur > 0) {
            /* bnode action was applied from parent(term before) to cur(term) in backward direction;
             * forward action from cur -> parent is inverse of action (same rule/dir flipped) at same path? */
            EquatAction a = bw[cur].action;
            /* backward expansion matched rule.rhs on parent to produce cur = rule.lhs; going
               forward from cur to parent applies the same rule direction=0 at the same path. */
            EquatAction fwd_act = a;
            fwd_act.dir = 0;
            bchain.push_back(fwd_act);
            cur = bw[cur].parent;
        }
        out.chain = fchain;
        out.chain.insert(out.chain.end(), bchain.begin(), bchain.end());
        out.found = true;
    };
    while (expansions < budget && (!fq.empty() || !bq.empty())) {
        bool forward = fq.size() <= bq.size();
        std::deque<int>& dq = forward ? fq : bq;
        if (dq.empty()) { forward = !forward; }
        int id = forward ? fq.front() : bq.front();
        if (forward) fq.pop_front(); else bq.pop_front();
        ++expansions;
        const Term& cur = forward ? fw[id].term : bw[id].term;
        std::vector<EquatAction> acts;
        equat_neighbors_dir(cur, 24, !forward, acts);
        out.generated += static_cast<int>(acts.size());
        for (const auto& a : acts) {
            std::string k = key(a.next);
            if (forward) {
                if (fmap.count(k)) continue;
                int nid = static_cast<int>(fw.size());
                BNode n{a.next, id, a, fw[id].depth + 1};
                fw.push_back(n); fmap[k] = nid;
                auto it = bmap.find(k);
                if (it != bmap.end()) {
                    out.expansions = expansions;
                    build_chain(k, nid, it->second);
                    out.status = "SOLVED";
                    return out;
                }
                fq.push_back(nid);
            } else {
                if (bmap.count(k)) continue;
                int nid = static_cast<int>(bw.size());
                BNode n{a.next, id, a, bw[id].depth + 1};
                bw.push_back(n); bmap[k] = nid;
                auto it = fmap.find(k);
                if (it != fmap.end()) {
                    out.expansions = expansions;
                    build_chain(k, it->second, nid);
                    out.status = "SOLVED";
                    return out;
                }
                bq.push_back(nid);
            }
        }
    }
    out.expansions = expansions;
    out.status = "BUDGET";
    return out;
}

} // namespace

EquatModels train_equat_models(const std::vector<EquatTask>& dev) {
    EquatModels m;
    std::vector<std::vector<std::vector<double>>> groups;
    std::vector<int> targets;
    for (const auto& t : dev) {
        if (!t.valid || t.planted_cert.empty()) continue;
        Term goal = parse_term(t.rhs);
        Term cur = parse_term(t.lhs);
        std::istringstream is(t.planted_cert);
        std::string line;
        std::getline(is, line);
        while (std::getline(is, line)) {
            if (line.empty()) continue;
            auto c1 = line.find(':');
            auto c2 = line.find(':', c1 + 1);
            if (c1 == std::string::npos || c2 == std::string::npos) continue;
            std::string rn = line.substr(0, c1);
            int dir = std::stoi(line.substr(c1 + 1, c2 - c1 - 1));
            auto path = parse_path(line.substr(c2 + 1));
            int rid = -1;
            for (const auto& r : equat_rules()) if (r.name == rn) rid = r.id;
            if (rid < 0) break;
            std::vector<EquatAction> acts;
            equat_neighbors(cur, 24, acts);
            int target = -1;
            std::vector<std::vector<double>> cand;
            for (const auto& a : acts) {
                auto feat = equat_action_features(a.next, goal, a.rule, a.dir, a.path);
                if (a.rule == rid && a.dir == dir && a.path == path) target = static_cast<int>(cand.size());
                cand.push_back(feat);
            }
            if (target >= 0 && cand.size() >= 2) {
                groups.push_back(cand);
                targets.push_back(target);
            }
            Term nxt;
            if (!apply_rule_at(cur, equat_rules()[rid], dir == 1, path, nxt)) break;
            cur = nxt;
        }
    }
    m.mlp = train_mlp_rank(groups, targets, 8, 100, 0x5050ULL, &m.info, false);
    m.shuffled = train_mlp_rank(groups, targets, 8, 100, 0x6060ULL, &m.shuf_info, true);
    return m;
}

EvalResult solve_equat(const EquatTask& t, EquatArm arm, const EquatModels& m, u64 seed,
                       int budget) {
    EvalResult r;
    r.oracle = equat_arm_is_oracle(arm);
    if (arm == EquatArm::ExhaustiveTT) {
        r.oracle = true;
        r.claimed = true;
        r.verdict = equat_truth_table(t) ? "VALID" : "INVALID";
        r.cert = "TT";
        r.cert_present = true;
        r.steps = 1;
        r.checks = 1;
        r.status = "ORACLE";
        return r;
    }
    if (arm == EquatArm::SmtOracle) {
        r.oracle = true;
        try {
            z3::context ctx;
            z3::solver s(ctx);
            s.set("rlimit", 1000000u);
            std::vector<z3::expr> vars;
            for (int i = 0; i < 8; ++i) vars.push_back(ctx.bool_const(("e" + std::to_string(i)).c_str()));
            Term lhs = parse_term(t.lhs), rhs = parse_term(t.rhs);
            s.add(!(term_to_z3(ctx, lhs, vars) == term_to_z3(ctx, rhs, vars)));
            auto cr = s.check();
            if (cr == z3::unsat) { r.claimed = true; r.verdict = "VALID"; r.status = "ORACLE"; }
            else if (cr == z3::sat) { r.claimed = true; r.verdict = "INVALID"; r.status = "ORACLE"; }
            else { r.claimed = false; r.verdict = "UNKNOWN"; r.status = "BUDGET"; }
            r.steps = 1; r.checks = 1;
        } catch (...) { r.status = "ERROR"; }
        return r;
    }
    if (arm == EquatArm::Portfolio) {
        EquatSearchResult sr = equat_search(t, std::max(10, budget / 2), 4, &m.mlp, seed);
        if (sr.found) {
            r.claimed = true; r.verdict = "VALID"; r.cert = equat_serialize_chain(sr.chain);
            r.cert_present = true; r.steps = sr.expansions; r.nodes = sr.expansions;
            r.checks = sr.generated; r.status = "SOLVED";
            return r;
        }
        try {
            z3::context ctx;
            z3::solver s(ctx);
            s.set("rlimit", 300000u);
            std::vector<z3::expr> vars;
            for (int i = 0; i < 8; ++i) vars.push_back(ctx.bool_const(("e" + std::to_string(i)).c_str()));
            Term lhs = parse_term(t.lhs), rhs = parse_term(t.rhs);
            s.add(!(term_to_z3(ctx, lhs, vars) == term_to_z3(ctx, rhs, vars)));
            auto cr = s.check();
            if (cr == z3::unsat || cr == z3::sat) {
                r.claimed = true;
                r.verdict = (cr == z3::unsat) ? "VALID" : "INVALID";
                r.cert = std::string("SMT:") + r.verdict;
                r.cert_present = true;
                r.steps = sr.expansions + 1; r.nodes = sr.expansions; r.checks = sr.generated + 1;
                r.status = "SOLVED";
                return r;
            }
        } catch (...) {}
        r.steps = sr.expansions; r.nodes = sr.expansions; r.checks = sr.generated;
        r.status = "BUDGET";
        return r;
    }
    EquatSearchResult sr;
    if (arm == EquatArm::BFS) sr = equat_search(t, budget, 0, nullptr, seed);
    else if (arm == EquatArm::RandomSearch) sr = equat_search(t, budget, 1, nullptr, seed);
    else if (arm == EquatArm::GreedyHeuristic) sr = equat_search(t, budget, 2, nullptr, seed);
    else if (arm == EquatArm::AStarStructural) sr = equat_search(t, budget, 3, nullptr, seed);
    else if (arm == EquatArm::LearnedGreedy) sr = equat_search(t, budget, 4, &m.mlp, seed);
    else if (arm == EquatArm::LearnedShuffled) sr = equat_search(t, budget, 4, &m.shuffled, seed);
    else if (arm == EquatArm::BidirBFS) sr = equat_bidir(t, budget);
    r.steps = sr.expansions;
    r.nodes = sr.expansions;
    r.checks = sr.generated;
    r.work = sr.generated;
    if (sr.found) {
        r.claimed = true;
        r.verdict = "VALID";
        r.cert = equat_serialize_chain(sr.chain);
        r.cert_present = true;
        r.status = "SOLVED";
    } else {
        r.claimed = false;
        r.verdict = "UNKNOWN";
        r.status = sr.status == "BUDGET" ? "BUDGET" : "UNKNOWN";
    }
    return r;
}

/* ====================================================================== */
/* HORN / ground Datalog entailment                                        */
/* ====================================================================== */

namespace {
std::string horn_state_key(const std::vector<std::string>& pending) {
    std::string s;
    for (const auto& a : pending) { s += a; s.push_back(';'); }
    return s;
}

bool horn_closure_impl(const HornTask& t, std::vector<std::string>* out) {
    std::set<std::string> derived;
    for (const auto& p : t.premises)
        if (p.fact && p.body.empty()) derived.insert(p.head);
    bool changed = true;
    int guard = 0;
    while (changed && guard++ < 200) {
        changed = false;
        for (const auto& p : t.premises) {
            if (p.fact) continue;
            if (derived.count(p.head)) continue;
            bool all = true;
            for (const auto& b : p.body) if (!derived.count(b)) { all = false; break; }
            if (all) { derived.insert(p.head); changed = true; }
        }
    }
    if (out) out->assign(derived.begin(), derived.end());
    return derived.count(t.query) > 0;
}

std::string horn_atom_name(int i) { return "a" + std::to_string(i); }

/* action features: candidate premise for subgoal in pending state */
std::vector<double> horn_action_features(const HornTask& t, const std::string& subgoal,
                                         const HornRule& p, int subgoal_pos,
                                         int pending_size) {
    int natoms = std::max(1, static_cast<int>(t.atoms.size()));
    int nprem = std::max(1, static_cast<int>(t.premises.size()));
    auto atom_idx = [&](const std::string& s) {
        if (s.size() > 1 && s[0] == 'a') {
            try { return std::stoi(s.substr(1)); } catch (...) { return 0; }
        }
        return 0;
    };
    int head_id = atom_idx(p.head);
    int sg_id = atom_idx(subgoal);
    bool body_has_sub = std::find(p.body.begin(), p.body.end(), subgoal) != p.body.end();
    int same_head = 0;
    for (const auto& q : t.premises) if (q.head == p.head) ++same_head;
    double avg_body = 0.0;
    int min_body = 999, max_body = 0;
    for (const auto& b : p.body) {
        int bi = atom_idx(b);
        avg_body += bi;
        min_body = std::min(min_body, bi);
        max_body = std::max(max_body, bi);
    }
    if (!p.body.empty()) avg_body /= static_cast<double>(p.body.size());
    else { min_body = 0; max_body = 0; }
    std::vector<double> f;
    f.push_back(p.fact ? 1.0 : 0.0);
    f.push_back(static_cast<double>(p.body.size()) / 3.0);
    f.push_back(1.0); /* head always matches subgoal */
    f.push_back(body_has_sub ? 1.0 : 0.0);
    f.push_back(static_cast<double>(pending_size) / 8.0);
    f.push_back(static_cast<double>(subgoal_pos) / 8.0);
    f.push_back(static_cast<double>(sg_id) / natoms);
    f.push_back(static_cast<double>(head_id) / natoms);
    f.push_back(static_cast<double>(p.id) / nprem);
    f.push_back(static_cast<double>(same_head) / 10.0);
    f.push_back(avg_body / natoms);
    f.push_back(static_cast<double>(min_body) / natoms);
    f.push_back(static_cast<double>(max_body) / natoms);
    return f;
}

std::vector<double> horn_premise_features(const HornTask& t, const HornRule& p) {
    int natoms = std::max(1, static_cast<int>(t.atoms.size()));
    int nprem = std::max(1, static_cast<int>(t.premises.size()));
    auto atom_idx = [&](const std::string& s) {
        if (s.size() > 1 && s[0] == 'a') {
            try { return std::stoi(s.substr(1)); } catch (...) { return 0; }
        }
        return 0;
    };
    int head_id = atom_idx(p.head);
    int query_id = atom_idx(t.query);
    bool body_has_q = std::find(p.body.begin(), p.body.end(), t.query) != p.body.end();
    int same_head = 0;
    for (const auto& q : t.premises) if (q.head == p.head) ++same_head;
    double avg_body = 0.0;
    int min_body = 999, max_body = 0;
    bool all_body_heads = true;
    for (const auto& b : p.body) {
        int bi = atom_idx(b);
        avg_body += bi;
        min_body = std::min(min_body, bi);
        max_body = std::max(max_body, bi);
        bool is_head = false;
        for (const auto& q : t.premises) if (!q.fact && q.head == b) { is_head = true; break; }
        if (!is_head) all_body_heads = false;
    }
    if (!p.body.empty()) avg_body /= static_cast<double>(p.body.size());
    else { min_body = max_body = 0; all_body_heads = true; }
    std::vector<double> f;
    f.push_back(p.fact ? 1.0 : 0.0);
    f.push_back(static_cast<double>(p.body.size()) / 3.0);
    f.push_back(p.head == t.query ? 1.0 : 0.0);
    f.push_back(body_has_q ? 1.0 : 0.0);
    f.push_back(static_cast<double>(p.id) / nprem);
    f.push_back(static_cast<double>(head_id) / natoms);
    f.push_back(static_cast<double>(query_id) / natoms);
    f.push_back(avg_body / natoms);
    f.push_back(static_cast<double>(min_body) / natoms);
    f.push_back(static_cast<double>(max_body) / natoms);
    f.push_back(static_cast<double>(same_head) / 10.0);
    f.push_back(all_body_heads ? 1.0 : 0.0);
    f.push_back(p.head == t.query && p.body.empty() ? 1.0 : 0.0);
    return f;
}

std::string horn_serialize_proof(const HornTask& t, const std::vector<int>& action_premises) {
    /* Replay leftmost-pending expansion from query. */
    struct PNode { std::string atom; int premise = -1; std::vector<int> children; };
    std::vector<PNode> nodes;
    nodes.push_back({t.query, -1, {}});
    std::deque<int> pending;
    pending.push_back(0);
    for (int pid : action_premises) {
        if (pending.empty()) break;
        int nid = pending.front(); pending.pop_front();
        const HornRule& p = t.premises[pid];
        nodes[nid].premise = pid;
        if (!p.fact) {
            for (const auto& b : p.body) {
                int cid = static_cast<int>(nodes.size());
                nodes.push_back({b, -1, {}});
                nodes[nid].children.push_back(cid);
                pending.push_back(cid);
            }
        }
    }
    std::ostringstream os;
    os << "HORN_PROOF";
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        os << "\nNODE " << i << " " << nodes[i].atom << " " << nodes[i].premise;
        for (int c : nodes[i].children) os << " " << c;
    }
    os << "\nROOT 0";
    return os.str();
}

bool horn_parse_cert(const HornTask& t, const std::string& cert,
                     std::vector<std::tuple<int, std::string, int, std::vector<int>>>& nodes,
                     std::string& why) {
    if (cert.rfind("HORN_PROOF", 0) != 0) { why = "bad prefix"; return false; }
    std::istringstream is(cert);
    std::string line; std::getline(is, line);
    int root = -1;
    std::map<int, bool> seen;
    while (std::getline(is, line)) {
        if (line.empty()) continue;
        std::istringstream ls(line);
        std::string tag; ls >> tag;
        if (tag == "ROOT") { ls >> root; break; }
        if (tag != "NODE") { why = "bad node line"; return false; }
        int idx, prem;
        std::string atom;
        ls >> idx >> atom >> prem;
        if (idx < 0 || idx > 5000) { why = "bad node idx"; return false; }
        if (seen.count(idx)) { why = "duplicate node"; return false; }
        seen[idx] = true;
        if (prem < 0 || prem >= static_cast<int>(t.premises.size())) { why = "bad premise id"; return false; }
        const HornRule& p = t.premises[prem];
        if (p.head != atom) { why = "premise head mismatch"; return false; }
        std::vector<int> kids;
        int k;
        while (ls >> k) kids.push_back(k);
        if (p.fact) {
            if (!kids.empty() || !p.body.empty()) { why = "fact has children"; return false; }
        } else {
            if (kids.size() != p.body.size()) { why = "rule arity mismatch"; return false; }
        }
        nodes.push_back({idx, atom, prem, kids});
    }
    if (root < 0 || !seen.count(root)) { why = "missing root"; return false; }
    return true;
}

bool validate_horn_cert_impl(const HornTask& t, const std::string& cert, std::string& why) {
    std::vector<std::tuple<int, std::string, int, std::vector<int>>> nodes;
    if (!horn_parse_cert(t, cert, nodes, why)) return false;
    std::map<int, std::string> atom_of;
    for (const auto& n : nodes) atom_of[std::get<0>(n)] = std::get<1>(n);
    std::string root_atom;
    for (const auto& n : nodes) {
        int idx = std::get<0>(n);
        int prem = std::get<2>(n);
        const auto& kids = std::get<3>(n);
        const HornRule& p = t.premises[prem];
        if (kids.size() != p.body.size()) { why = "arity mismatch"; return false; }
        for (std::size_t i = 0; i < kids.size(); ++i) {
            auto it = atom_of.find(kids[i]);
            if (it == atom_of.end()) { why = "missing child"; return false; }
            if (it->second != p.body[i]) { why = "child atom mismatch"; return false; }
            if (kids[i] == idx) { why = "self cycle"; return false; }
        }
        if (idx == 0) root_atom = std::get<1>(n);
    }
    if (root_atom != t.query) { why = "root atom is not query"; return false; }
    return true;
}

struct HornSearchResult {
    bool found = false;
    std::vector<int> action_premises;
    int expansions = 0;
    int generated = 0;
    std::string status = "BUDGET";
};

HornSearchResult horn_backward_search(const HornTask& t, const std::vector<int>& allowed,
                                      int budget, int mode, const HornModels* models,
                                      u64 seed) {
    /* mode: 0 BFS, 1 random/DFS, 2 heuristic, 3 learned guidance */
    HornSearchResult out;
    struct State {
        std::vector<std::string> pending;
        int parent = -1;
        int action = -1;
        int depth = 0;
        double pri = 0.0;
    };
    std::vector<State> states;
    states.push_back({{t.query}, -1, -1, 0, 0.0});
    std::unordered_set<std::string> visited;
    visited.insert(horn_state_key(states[0].pending));
    std::deque<int> q;
    q.push_back(0);
    std::vector<int> stack;
    stack.push_back(0);
    std::vector<int> heap;
    auto less_pri = [&](int a, int b) { return states[a].pri > states[b].pri; };
    if (mode >= 2) {
        states[0].pri = mode == 2 ? static_cast<double>(states[0].pending.size()) : 0.0;
        heap.push_back(0);
    }
    Rng rng(seed);
    auto reconstruct = [&](int id) {
        std::vector<int> acts;
        int cur = id;
        while (cur > 0) { acts.push_back(states[cur].action); cur = states[cur].parent; }
        std::reverse(acts.begin(), acts.end());
        out.action_premises = acts;
    };
    int expansions = 0;
    while (expansions < budget) {
        int id = -1;
        if (mode == 0) {
            if (q.empty()) break;
            id = q.front(); q.pop_front();
        } else if (mode == 1) {
            if (stack.empty()) break;
            id = stack.back(); stack.pop_back();
        } else {
            if (heap.empty()) break;
            std::pop_heap(heap.begin(), heap.end(), less_pri);
            id = heap.back(); heap.pop_back();
        }
        if (states[id].pending.empty()) {
            out.found = true;
            out.expansions = expansions;
            reconstruct(id);
            out.status = "SOLVED";
            return out;
        }
        ++expansions;
        const std::string subgoal = states[id].pending.front();
        std::vector<int> cand;
        for (int pid : allowed) {
            const auto& p = t.premises[pid];
            if (p.head == subgoal) cand.push_back(pid);
        }
        if (mode == 1) rng.shuffle(cand);
        else if (mode == 2) {
            std::stable_sort(cand.begin(), cand.end(), [&](int a, int b) {
                const auto& pa = t.premises[a];
                const auto& pb = t.premises[b];
                if (pa.fact != pb.fact) return pa.fact > pb.fact;
                if (pa.body.size() != pb.body.size()) return pa.body.size() < pb.body.size();
                return pa.id < pb.id;
            });
        } else if (mode == 3 && models) {
            std::vector<std::pair<double, int>> scored;
            for (int pid : cand) {
                auto feat = horn_action_features(t, subgoal, t.premises[pid], 0,
                                                 static_cast<int>(states[id].pending.size()));
                double sc = models->action_mlp.score(feat);
                scored.push_back({-sc, pid});
            }
            std::sort(scored.begin(), scored.end());
            cand.clear();
            for (auto& sp : scored) cand.push_back(sp.second);
        }
        for (int pid : cand) {
            ++out.generated;
            const auto& p = t.premises[pid];
            State ns;
            ns.pending.assign(states[id].pending.begin() + 1, states[id].pending.end());
            ns.parent = id;
            ns.action = pid;
            ns.depth = states[id].depth + 1;
            if (!p.fact) {
                for (const auto& b : p.body) ns.pending.push_back(b);
            }
            std::string key = horn_state_key(ns.pending);
            if (visited.count(key)) continue;
            visited.insert(key);
            if (mode >= 2) {
                if (mode == 2) ns.pri = static_cast<double>(ns.pending.size()) + 0.1 * ns.depth;
                else {
                    auto feat = horn_action_features(t, subgoal, p, 0,
                                                     static_cast<int>(states[id].pending.size()));
                    double sc = models ? models->action_mlp.score(feat) : 0.0;
                    ns.pri = static_cast<double>(ns.pending.size()) - sc;
                }
            }
            int nid = static_cast<int>(states.size());
            states.push_back(ns);
            if (mode == 0) q.push_back(nid);
            else if (mode == 1) stack.push_back(nid);
            else { heap.push_back(nid); std::push_heap(heap.begin(), heap.end(), less_pri); }
        }
    }
    out.expansions = expansions;
    out.status = "BUDGET";
    return out;
}

} // namespace

HornTask make_horn_task(u64 seed, int index) {
    Rng rng(seed);
    bool want_valid = (index % 10) < 7;
    HornTask t;
    int natoms = 17;
    for (int i = 0; i < natoms; ++i) t.atoms.push_back(horn_atom_name(i));
    int per = 3;
    if (want_valid) {
        /* facts at level 0 */
        std::vector<int> planted;
        std::map<int, int> fact_pid;
        for (int i = 0; i < per; ++i) {
            HornRule r;
            r.head = horn_atom_name(i);
            r.fact = true;
            r.id = static_cast<int>(t.premises.size());
            t.premises.push_back(r);
            fact_pid[i] = r.id;
            planted.push_back(r.id);
        }
        std::map<int, int> proved_rule;
        std::function<int(int)> prove_atom = [&](int atom_id) -> int {
            int level = atom_id / per;
            if (level <= 0) return fact_pid[atom_id];
            auto it = proved_rule.find(atom_id);
            if (it != proved_rule.end()) return it->second;
            int body_n = rng.i(1, 2);
            std::vector<std::string> body;
            std::set<int> used;
            for (int k = 0; k < body_n; ++k) {
                int lower_level = level - 1;
                int b = lower_level * per + rng.i(0, per - 1);
                if (used.count(b)) continue;
                used.insert(b);
                prove_atom(b);
                body.push_back(horn_atom_name(b));
            }
            HornRule r;
            r.head = horn_atom_name(atom_id);
            r.body = body;
            r.fact = false;
            r.id = static_cast<int>(t.premises.size());
            t.premises.push_back(r);
            proved_rule[atom_id] = r.id;
            planted.push_back(r.id);
            return r.id;
        };
        int qid = 4 * per + rng.i(0, per - 1);
        prove_atom(qid);
        t.query = horn_atom_name(qid);
        /* distractor rules, heavily sharing heads with planted atoms */
        int ndistract = 28;
        for (int d = 0; d < ndistract; ++d) {
            HornRule r;
            r.fact = false;
            r.head = horn_atom_name(rng.i(1, 4 * per - 1));
            int bn = rng.i(1, 2);
            for (int k = 0; k < bn; ++k) r.body.push_back(horn_atom_name(rng.i(0, natoms - 1)));
            r.id = static_cast<int>(t.premises.size());
            t.premises.push_back(r);
        }
        /* shuffle premises with planted ids remap */
        std::vector<int> perm(t.premises.size());
        std::iota(perm.begin(), perm.end(), 0);
        rng.shuffle(perm);
        std::vector<HornRule> shuffled(t.premises.size());
        std::vector<int> old_to_new(t.premises.size(), -1);
        for (std::size_t ni = 0; ni < perm.size(); ++ni) {
            int oi = perm[ni];
            shuffled[ni] = t.premises[oi];
            shuffled[ni].id = static_cast<int>(ni);
            old_to_new[oi] = static_cast<int>(ni);
        }
        t.premises = shuffled;
        for (int p : planted) {
            if (p >= 0 && p < static_cast<int>(old_to_new.size()) && old_to_new[p] >= 0)
                t.planted_relevant.push_back(old_to_new[p]);
        }
        std::sort(t.planted_relevant.begin(), t.planted_relevant.end());
        t.planted_relevant.erase(std::unique(t.planted_relevant.begin(), t.planted_relevant.end()),
                                 t.planted_relevant.end());
        t.entailed = horn_closure_impl(t, nullptr);
        if (!t.entailed) {
            /* fallback: add direct fact path? should not happen */
            HornRule r; r.head = t.query; r.fact = true; r.id = static_cast<int>(t.premises.size());
            t.premises.push_back(r); t.planted_relevant.push_back(r.id); t.entailed = true;
        }
    } else {
        for (int i = 0; i < per; ++i) {
            HornRule r; r.head = horn_atom_name(i); r.fact = true; r.id = static_cast<int>(t.premises.size());
            t.premises.push_back(r);
        }
        int ndistract = 32;
        for (int d = 0; d < ndistract; ++d) {
            HornRule r;
            r.fact = false;
            int head = rng.i(1, natoms - 1);
            r.head = horn_atom_name(head);
            int bn = rng.i(1, 2);
            for (int k = 0; k < bn; ++k) {
                int b = rng.i(0, natoms - 1);
                /* keep sink atoms cyclic/not derived: bodies biased to high sink ids */
                if (head < 4 * per) b = rng.i(0, natoms - 1);
                r.body.push_back(horn_atom_name(b));
            }
            r.id = static_cast<int>(t.premises.size());
            t.premises.push_back(r);
        }
        t.query = horn_atom_name(15 + rng.i(0, 1)); /* sink atoms not in any head */
        t.entailed = horn_closure_impl(t, nullptr);
        if (t.entailed) {
            /* ensure invalid by choosing atom not derived */
            std::vector<std::string> cl;
            horn_closure_impl(t, &cl);
            std::set<std::string> cs(cl.begin(), cl.end());
            for (const auto& a : t.atoms)
                if (!cs.count(a)) { t.query = a; break; }
            t.entailed = horn_closure_impl(t, nullptr);
        }
    }
    return t;
}

bool horn_forward_closure(const HornTask& t, std::vector<std::string>* closure_out) {
    return horn_closure_impl(t, closure_out);
}

bool horn_z3_check(const HornTask& t) {
    try {
        z3::context ctx;
        z3::solver s(ctx);
        s.set("rlimit", 1000000u);
        std::map<std::string, z3::expr> vars;
        for (const auto& a : t.atoms) vars.emplace(a, ctx.bool_const(a.c_str()));
        for (const auto& p : t.premises) {
            if (p.head.empty()) continue;
            auto hit = vars.find(p.head);
            if (hit == vars.end()) return false;
            const z3::expr& hv = hit->second;
            if (p.fact) { s.add(hv); continue; }
            z3::expr_vector body(ctx);
            for (const auto& b : p.body) {
                auto it = vars.find(b);
                if (it == vars.end()) return false;
                body.push_back(it->second);
            }
            if (body.size() == 0) s.add(hv);
            else s.add(z3::implies(z3::mk_and(body), hv));
        }
        auto qit = vars.find(t.query);
        if (qit == vars.end()) return false;
        s.add(!qit->second);
        auto r = s.check();
        if (r != z3::sat && r != z3::unsat) return false;
        bool entailed = (r == z3::unsat);
        return entailed == horn_closure_impl(t, nullptr);
    } catch (...) { return false; }
}

bool validate_horn_certificate(const HornTask& t, const std::string& cert, std::string& why) {
    try { return validate_horn_cert_impl(t, cert, why); }
    catch (const std::exception& e) { why = e.what(); return false; }
}

HornModels train_horn_models(const std::vector<HornTask>& dev, int* top_k_out) {
    HornModels m;
    std::vector<std::vector<double>> px;
    std::vector<int> py;
    std::vector<std::vector<std::vector<double>>> agroups;
    std::vector<int> atargets;
    for (const auto& t : dev) {
        if (!t.entailed) continue;
        std::set<int> rel(t.planted_relevant.begin(), t.planted_relevant.end());
        for (const auto& p : t.premises) {
            px.push_back(horn_premise_features(t, p));
            py.push_back(rel.count(p.id) ? 1 : 0);
        }
        /* collect planted-rule-guided expansion groups (only valid for planted tree) */
        std::vector<std::string> pending{t.query};
        int idx = 0;
        int steps = 0;
        while (!pending.empty() && steps < 20) {
            std::string sub = pending.front();
            pending.erase(pending.begin());
            std::vector<int> cands;
            for (const auto& p : t.premises) if (p.head == sub) cands.push_back(p.id);
            if (cands.size() >= 2) {
                std::vector<std::vector<double>> grp;
                int target = -1;
                for (int pid : cands) {
                    auto feat = horn_action_features(t, sub, t.premises[pid], 0,
                                                     static_cast<int>(pending.size() + 1));
                    if (rel.count(pid) && target < 0) target = static_cast<int>(grp.size());
                    grp.push_back(feat);
                }
                if (target >= 0) { agroups.push_back(grp); atargets.push_back(target); }
            }
            /* follow first relevant premise matching sub */
            int chosen = -1;
            for (int pid : cands) if (rel.count(pid)) { chosen = pid; break; }
            if (chosen < 0) break;
            const auto& p = t.premises[chosen];
            if (!p.fact) {
                for (const auto& b : p.body) pending.push_back(b);
            }
            (void)idx;
            ++steps;
        }
    }
    m.premise_lin = train_linear_binary(px, py, 80, 0x7070ULL, &m.prem_lin_info, false);
    m.premise_mlp = train_mlp_binary(px, py, 8, 100, 0x8080ULL, &m.prem_mlp_info, false);
    m.action_lin = train_linear_rank(agroups, atargets, 80, 0x9090ULL, &m.act_lin_info, false);
    m.action_mlp = train_mlp_rank(agroups, atargets, 8, 100, 0xA0A0ULL, &m.act_mlp_info, false);
    m.shuffled = train_linear_binary(px, py, 80, 0xB0B0ULL, &m.shuf_info, true);
    /* DEV selection of top_k from {6,8,10,12} using solved count quickly? keep default 8;
       caller may run dev selection. */
    if (top_k_out) *top_k_out = 8;
    return m;
}

namespace {
std::vector<int> horn_all_premises(const HornTask& t) {
    std::vector<int> v;
    for (const auto& p : t.premises) v.push_back(p.id);
    return v;
}

std::vector<int> horn_select_premises(const HornTask& t, const HornModels& m, int arm_mode,
                                      int k, u64 seed) {
    std::vector<std::pair<double, int>> scored;
    Rng rng(seed);
    for (const auto& p : t.premises) {
        double sc = 0.0;
        if (arm_mode == 0) { /* learned */
            auto feat = horn_premise_features(t, p);
            sc = m.premise_mlp.score(feat);
        } else if (arm_mode == 1) { /* random */
            sc = static_cast<double>(rng.next() % 1000000) / 1000.0;
        } else if (arm_mode == 2) { /* heuristic */
            sc = (p.fact ? 2.0 : 0.0) + (p.head == t.query ? 3.0 : 0.0)
                 - 0.5 * static_cast<double>(p.body.size());
            for (const auto& b : p.body) {
                if (b == t.query) sc += 0.5;
                for (const auto& q : t.premises) if (q.head == b) sc += 0.1;
            }
        }
        scored.push_back({-sc, p.id});
    }
    std::stable_sort(scored.begin(), scored.end());
    std::vector<int> out;
    for (int i = 0; i < static_cast<int>(scored.size()) && static_cast<int>(out.size()) < k; ++i)
        out.push_back(scored[i].second);
    return out;
}
} // namespace

EvalResult solve_horn(const HornTask& t, HornArm arm, const HornModels& m, u64 seed,
                      int budget, int top_k) {
    EvalResult r;
    r.oracle = horn_arm_is_oracle(arm);
    if (arm == HornArm::ForwardExact) {
        r.oracle = true;
        std::vector<std::string> cl;
        bool ent = horn_forward_closure(t, &cl);
        r.claimed = true;
        r.verdict = ent ? "PROVED" : "NOT_ENTAILED";
        r.steps = static_cast<int>(cl.size());
        r.checks = static_cast<int>(t.premises.size());
        r.status = "ORACLE";
        return r;
    }
    if (arm == HornArm::Z3Oracle) {
        r.oracle = true;
        try {
            z3::context ctx;
            z3::solver s(ctx);
            s.set("rlimit", 1000000u);
            std::map<std::string, z3::expr> vars;
            for (const auto& a : t.atoms) vars.emplace(a, ctx.bool_const(a.c_str()));
            for (const auto& p : t.premises) {
                auto hit = vars.find(p.head);
                if (hit == vars.end()) continue;
                const z3::expr& hv = hit->second;
                if (p.fact) { s.add(hv); continue; }
                z3::expr_vector body(ctx);
                for (const auto& b : p.body) {
                    auto bit = vars.find(b);
                    if (bit != vars.end()) body.push_back(bit->second);
                }
                s.add(body.size() ? z3::implies(z3::mk_and(body), hv) : hv);
            }
            s.add(!vars.at(t.query));
            auto cr = s.check();
            r.claimed = true;
            if (cr == z3::unsat) r.verdict = "PROVED";
            else if (cr == z3::sat) r.verdict = "NOT_ENTAILED";
            else { r.claimed = false; r.verdict = "UNKNOWN"; r.status = "BUDGET"; return r; }
            r.steps = 1; r.checks = 1; r.status = "ORACLE";
        } catch (...) { r.status = "ERROR"; }
        return r;
    }
    if (arm == HornArm::LearnedShuffled) {
        auto allowed = horn_select_premises(t, m, 0, top_k, seed);
        HornSearchResult sr = horn_backward_search(t, allowed, budget, 0, &m, seed);
        /* Use shuffled premise scoring: above call uses m.premise_mlp, so for control
           use m.shuffled in a dedicated selection path */
        std::vector<std::pair<double, int>> scored;
        for (const auto& p : t.premises) {
            auto feat = horn_premise_features(t, p);
            double sc = m.shuffled.score(feat);
            scored.push_back({-sc, p.id});
        }
        std::stable_sort(scored.begin(), scored.end());
        std::vector<int> allowed2;
        for (int i = 0; i < static_cast<int>(scored.size()) && static_cast<int>(allowed2.size()) < top_k; ++i)
            allowed2.push_back(scored[i].second);
        sr = horn_backward_search(t, allowed2, budget, 0, &m, seed);
        r.steps = sr.expansions; r.nodes = sr.expansions; r.checks = sr.generated; r.work = sr.generated;
        if (sr.found) {
            r.claimed = true; r.verdict = "PROVED";
            r.cert = horn_serialize_proof(t, sr.action_premises);
            r.cert_present = true; r.status = "SOLVED";
        } else { r.verdict = "UNKNOWN"; r.status = "BUDGET"; }
        return r;
    }
    if (arm == HornArm::Portfolio) {
        std::vector<int> allowed = horn_select_premises(t, m, 0, top_k, seed);
        HornSearchResult sr = horn_backward_search(t, allowed, budget / 2, 0, &m, seed);
        if (!sr.found) {
            HornSearchResult sr2 = horn_backward_search(t, horn_all_premises(t), budget / 2, 3, &m, seed);
            if (sr2.found) sr = sr2;
        }
        r.steps = sr.expansions; r.nodes = sr.expansions; r.checks = sr.generated; r.work = sr.generated;
        if (sr.found) {
            r.claimed = true; r.verdict = "PROVED";
            r.cert = horn_serialize_proof(t, sr.action_premises);
            r.cert_present = true; r.status = "SOLVED";
        } else { r.verdict = "UNKNOWN"; r.status = "BUDGET"; }
        return r;
    }
    std::vector<int> allowed = horn_all_premises(t);
    int mode = 0;
    if (arm == HornArm::RandomFull || arm == HornArm::RandomPremise) {
        mode = (arm == HornArm::RandomPremise) ? 0 : 1;
        if (arm == HornArm::RandomPremise) allowed = horn_select_premises(t, m, 1, top_k, seed);
    } else if (arm == HornArm::HeuristicFull || arm == HornArm::HeuristicPremise) {
        mode = (arm == HornArm::HeuristicPremise) ? 0 : 2;
        if (arm == HornArm::HeuristicPremise) allowed = horn_select_premises(t, m, 2, top_k, seed);
    } else if (arm == HornArm::LearnedGuidanceFull) {
        mode = 3;
    } else if (arm == HornArm::LearnedPremise) {
        mode = 0;
        allowed = horn_select_premises(t, m, 0, top_k, seed);
    } else if (arm == HornArm::OraclePremise) {
        mode = 0;
        allowed = t.planted_relevant;
    }
    HornSearchResult sr = horn_backward_search(t, allowed, budget, mode, &m, seed);
    r.steps = sr.expansions; r.nodes = sr.expansions; r.checks = sr.generated; r.work = sr.generated;
    if (sr.found) {
        r.claimed = true; r.verdict = "PROVED";
        r.cert = horn_serialize_proof(t, sr.action_premises);
        r.cert_present = true; r.status = "SOLVED";
    } else {
        r.claimed = false; r.verdict = "UNKNOWN"; r.status = "BUDGET";
    }
    return r;
}

/* ====================================================================== */
/* LIA — Fourier-Motzkin with Farkas provenance                            */
/* ====================================================================== */

namespace {
struct FmRow {
    Frac a, b, c; /* a*x + b*y <= c */
    std::vector<Frac> prov;
};

void fm_normalize(FmRow& r) {
    Frac scale(1, 1);
    auto upd = [&](const Frac& v) {
        Frac av = v < Frac(0, 1) ? -v : v;
        if (scale < av) scale = av;
    };
    upd(r.a); upd(r.b); upd(r.c);
    if (is_zero(scale)) return;
    r.a = r.a / scale;
    r.b = r.b / scale;
    r.c = r.c / scale;
    for (auto& w : r.prov) w = w / scale;
}

enum class FmStatus { Infeasible, Feasible, Budget };

struct FmResult {
    FmStatus status = FmStatus::Feasible;
    std::string cert;
    int work = 0;
    int rows_final = 0;
};

/* base_indices selects base constraints; negated goal is always appended as
 * index = t.constraints.size() in the provenance space (even if not selected
 * all original space? provenance vector length N+1 where N = constraints.size()). */
FmResult fm_run(const LiaTask& t, const std::vector<int>& base_indices, int budget,
                bool include_goal_neg = true) {
    FmResult out;
    int N = static_cast<int>(t.constraints.size());
    int dim = N + 1;
    std::vector<FmRow> rows;
    auto mkrow = [&](const Ineq& in, int prov_idx) {
        FmRow r;
        r.a = Frac(in.a, 1);
        r.b = Frac(in.b, 1);
        r.c = Frac(in.c, 1);
        r.prov.assign(dim, Frac(0, 1));
        if (prov_idx >= 0 && prov_idx < dim) r.prov[prov_idx] = Frac(1, 1);
        return r;
    };
    for (int idx : base_indices) if (idx >= 0 && idx < N) rows.push_back(mkrow(t.constraints[idx], idx));
    if (include_goal_neg) {
        Ineq ng;
        ng.a = -t.goal.a;
        ng.b = -t.goal.b;
        ng.c = -(t.goal.c + 1);
        rows.push_back(mkrow(ng, N));
    }
    auto emit_cert = [&](const std::vector<Frac>& prov) {
        std::ostringstream os;
        bool first = true;
        for (int i = 0; i < static_cast<int>(prov.size()); ++i) {
            if (is_zero(prov[i])) continue;
            if (!first) os << ",";
            first = false;
            os << i << ":" << frac_str(prov[i]);
        }
        return os.str();
    };
    int work = 0;
    for (int var = 0; var < 2; ++var) {
        std::vector<FmRow> pos, neg, zero;
        for (auto& r : rows) {
            const Frac& coef = var == 0 ? r.a : r.b;
            if (is_zero(coef)) zero.push_back(r);
            else if (Frac(0, 1) < coef) pos.push_back(r);
            else neg.push_back(r);
        }
        std::vector<FmRow> next = zero;
        /* check contradictions among zero rows */
        for (const auto& r : zero) {
            if (is_zero(r.a) && is_zero(r.b) && r.c < Frac(0, 1)) {
                out.status = FmStatus::Infeasible;
                out.cert = emit_cert(r.prov);
                out.work = work;
                return out;
            }
        }
        for (const auto& pi : pos) {
            const Frac& cp = var == 0 ? pi.a : pi.b;
            for (const auto& nj : neg) {
                const Frac& cn = var == 0 ? nj.a : nj.b;
                if (work >= budget) {
                    out.status = FmStatus::Budget;
                    out.work = work;
                    out.rows_final = static_cast<int>(next.size());
                    return out;
                }
                ++work;
                /* multiply pi by (-cn)>0, nj by cp>0, add */
                Frac w_p = -cn, w_n = cp;
                FmRow r;
                r.a = w_p * pi.a + w_n * nj.a;
                r.b = w_p * pi.b + w_n * nj.b;
                r.c = w_p * pi.c + w_n * nj.c;
                r.prov.resize(dim);
                for (int k = 0; k < dim; ++k) r.prov[k] = w_p * pi.prov[k] + w_n * nj.prov[k];
                fm_normalize(r);
                if (is_zero(r.a) && is_zero(r.b)) {
                    if (r.c < Frac(0, 1)) {
                        out.status = FmStatus::Infeasible;
                        out.cert = emit_cert(r.prov);
                        out.work = work;
                        out.rows_final = static_cast<int>(next.size() + 1);
                        return out;
                    }
                    /* tautology 0 <= c: drop */
                    continue;
                }
                next.push_back(std::move(r));
            }
        }
        rows = std::move(next);
    }
    for (const auto& r : rows) {
        if (is_zero(r.a) && is_zero(r.b) && r.c < Frac(0, 1)) {
            out.status = FmStatus::Infeasible;
            out.cert = emit_cert(r.prov);
            out.work = work;
            out.rows_final = static_cast<int>(rows.size());
            return out;
        }
    }
    out.status = FmStatus::Feasible;
    out.work = work;
    out.rows_final = static_cast<int>(rows.size());
    return out;
}

std::vector<double> lia_rel_features(const LiaTask& t, int idx) {
    const Ineq& c = t.constraints[idx];
    const Ineq& g = t.goal;
    double na = std::sqrt(static_cast<double>(c.a * c.a + c.b * c.b));
    double ng = std::sqrt(static_cast<double>(g.a * g.a + g.b * g.b));
    double dot = static_cast<double>(c.a * g.a + c.b * g.b);
    double cos = (na > 0 && ng > 0) ? dot / (na * ng) : 0.0;
    double cross = static_cast<double>(c.a * g.b - c.b * g.a);
    int N = std::max(1, static_cast<int>(t.constraints.size()));
    std::vector<double> f;
    f.push_back(c.a / 3.0);
    f.push_back(c.b / 3.0);
    f.push_back(c.c / 10.0);
    f.push_back(g.a / 3.0);
    f.push_back(g.b / 3.0);
    f.push_back(g.c / 10.0);
    f.push_back(cos);
    f.push_back(cross / 9.0);
    f.push_back(dot / 9.0);
    f.push_back(static_cast<double>(idx) / N);
    f.push_back((c.a * g.a >= 0 && c.b * g.b >= 0) ? 1.0 : 0.0);
    f.push_back((c.a == g.a && c.b == g.b) ? 1.0 : 0.0);
    return f;
}

bool lia_fm_agree_impl(const LiaTask& t) {
    std::vector<int> all;
    for (int i = 0; i < static_cast<int>(t.constraints.size()); ++i) all.push_back(i);
    FmResult r = fm_run(t, all, 200000, true);
    if (r.status == FmStatus::Budget) return false;
    bool fm_valid = (r.status == FmStatus::Infeasible);
    if (fm_valid != t.valid) return false;
    /* z3 cross-check */
    try {
        z3::context ctx;
        z3::solver s(ctx);
        s.set("rlimit", 1000000u);
        z3::expr x = ctx.int_const("x");
        z3::expr y = ctx.int_const("y");
        for (const auto& c : t.constraints) s.add(c.a * x + c.b * y <= c.c);
        s.add(t.goal.a * x + t.goal.b * y > t.goal.c);
        auto cr = s.check();
        if (cr != z3::sat && cr != z3::unsat) return false;
        bool z3_invalid = (cr == z3::sat);
        if (z3_invalid == t.valid) return false;
        if (t.has_witness) {
            const auto& c = t.constraints;
            for (const auto& cc : c)
                if (cc.a * t.wx + cc.b * t.wy > cc.c) return false;
            if (t.goal.a * t.wx + t.goal.b * t.wy <= t.goal.c) return false;
        }
        return true;
    } catch (...) { return false; }
}
} // namespace

LiaTask make_lia_task(u64 seed, int index) {
    Rng rng(seed);
    bool want_valid = (index % 10) < 7;
    for (int attempt = 0; attempt < 200; ++attempt) {
        LiaTask t;
        int px = rng.i(-2, 2), py = rng.i(-2, 2);
        int n_base = rng.i(2, 3);
        int n_distract = rng.i(4, 7);
        std::vector<Ineq> cons;
        std::vector<int> rel_orig;
        int ga = 0, gb = 0, gc = 0;
        if (want_valid) {
            for (int i = 0; i < n_base; ++i) {
                int a = 0, b = 0;
                do { a = rng.i(-2, 2); b = rng.i(-2, 2); } while (a == 0 && b == 0);
                int slack = rng.i(0, 3);
                int c = a * px + b * py + slack;
                int w = rng.i(1, 2);
                cons.push_back({a, b, c});
                rel_orig.push_back(i);
                ga += w * a;
                gb += w * b;
                gc += w * c;
            }
            if (ga == 0 && gb == 0) continue;
        } else {
            int m = rng.i(5, 8);
            for (int i = 0; i < m; ++i) {
                int a = 0, b = 0;
                do { a = rng.i(-2, 2); b = rng.i(-2, 2); } while (a == 0 && b == 0);
                int slack = rng.i(0, 3);
                int c = a * px + b * py + slack;
                cons.push_back({a, b, c});
            }
            do { ga = rng.i(-2, 2); gb = rng.i(-2, 2); } while (ga == 0 && gb == 0);
            int delta = rng.i(1, 3);
            gc = ga * px + gb * py - delta;
        }
        for (int i = 0; i < n_distract; ++i) {
            int a = 0, b = 0;
            do { a = rng.i(-2, 2); b = rng.i(-2, 2); } while (a == 0 && b == 0);
            int slack = rng.i(0, 4);
            int c = a * px + b * py + slack;
            cons.push_back({a, b, c});
        }
        /* shuffle constraints and remap relevant indices */
        std::vector<int> perm(cons.size());
        std::iota(perm.begin(), perm.end(), 0);
        rng.shuffle(perm);
        std::vector<Ineq> shuffled;
        std::vector<int> old_to_new(cons.size(), -1);
        for (int ni = 0; ni < static_cast<int>(perm.size()); ++ni) {
            shuffled.push_back(cons[perm[ni]]);
            old_to_new[perm[ni]] = ni;
        }
        t.constraints = shuffled;
        t.goal = {ga, gb, gc};
        t.valid = want_valid;
        if (want_valid) {
            for (int oi : rel_orig) t.planted_relevant.push_back(old_to_new[oi]);
            std::sort(t.planted_relevant.begin(), t.planted_relevant.end());
        } else {
            t.has_witness = true;
            t.wx = px;
            t.wy = py;
        }
        if (!lia_fm_agree_impl(t)) continue;
        return t;
    }
    /* deterministic fallback */
    LiaTask t;
    t.constraints = {{1, 0, 1}, {0, 1, 1}, {2, 2, 4}};
    t.goal = {1, 1, 2};
    t.valid = true;
    t.planted_relevant = {0, 1};
    return t;
}

bool lia_fm_check(const LiaTask& t, bool include_goal_neg, bool* infeasible_out,
                  std::string* farkas_cert, int* work_out) {
    std::vector<int> all;
    for (int i = 0; i < static_cast<int>(t.constraints.size()); ++i) all.push_back(i);
    FmResult r = fm_run(t, all, 200000, include_goal_neg);
    if (r.status == FmStatus::Budget) return false;
    if (infeasible_out) *infeasible_out = (r.status == FmStatus::Infeasible);
    if (farkas_cert) *farkas_cert = r.cert;
    if (work_out) *work_out = r.work;
    return true;
}

bool lia_z3_agree(const LiaTask& t) { return lia_fm_agree_impl(t); }

bool validate_lia_farkas(const LiaTask& t, const std::string& cert, std::string& why) {
    try {
        int N = static_cast<int>(t.constraints.size());
        std::vector<Frac> w(N + 1, Frac(0, 1));
        bool any = false;
        std::stringstream ss(cert);
        std::string tok;
        while (std::getline(ss, tok, ',')) {
            if (tok.empty()) continue;
            auto colon = tok.find(':');
            if (colon == std::string::npos) { why = "bad weight token"; return false; }
            int idx = std::stoi(tok.substr(0, colon));
            Frac v;
            if (idx < 0 || idx > N || !parse_frac(tok.substr(colon + 1), v)) { why = "bad index/frac"; return false; }
            if (v < Frac(0, 1)) { why = "negative multiplier"; return false; }
            w[idx] = w[idx] + v;
            any = true;
        }
        if (!any) { why = "empty farkas cert"; return false; }
        Frac sa(0, 1), sb(0, 1), sc(0, 1);
        for (int i = 0; i < N; ++i) {
            sa = sa + w[i] * Frac(t.constraints[i].a, 1);
            sb = sb + w[i] * Frac(t.constraints[i].b, 1);
            sc = sc + w[i] * Frac(t.constraints[i].c, 1);
        }
        /* negated integer goal: -ga*x - gb*y <= -(gc+1) */
        sa = sa + w[N] * Frac(-t.goal.a, 1);
        sb = sb + w[N] * Frac(-t.goal.b, 1);
        sc = sc + w[N] * Frac(-(t.goal.c + 1), 1);
        if (!is_zero(sa) || !is_zero(sb)) { why = "weighted normal not zero"; return false; }
        if (!(sc < Frac(0, 1))) { why = "weighted constant not negative"; return false; }
        return true;
    } catch (const std::exception& e) { why = e.what(); return false; }
}

LiaModels train_lia_models(const std::vector<LiaTask>& dev, int* k_out) {
    LiaModels m;
    std::vector<std::vector<double>> x;
    std::vector<int> y;
    for (const auto& t : dev) {
        if (!t.valid) continue;
        std::set<int> rel(t.planted_relevant.begin(), t.planted_relevant.end());
        for (int i = 0; i < static_cast<int>(t.constraints.size()); ++i) {
            x.push_back(lia_rel_features(t, i));
            y.push_back(rel.count(i) ? 1 : 0);
        }
    }
    m.rel_lin = train_linear_binary(x, y, 80, 0xC0C0ULL, &m.lin_info, false);
    m.rel_mlp = train_mlp_binary(x, y, 8, 100, 0xD0D0ULL, &m.mlp_info, false);
    m.shuffled = train_linear_binary(x, y, 80, 0xE0E0ULL, &m.shuf_info, true);
    if (k_out) *k_out = 6;
    return m;
}

namespace {
std::vector<int> lia_top_k(const LiaTask& t, const std::vector<double>& scores, int k) {
    std::vector<std::pair<double, int>> sc;
    for (int i = 0; i < static_cast<int>(t.constraints.size()); ++i) sc.push_back({-scores[i], i});
    std::stable_sort(sc.begin(), sc.end());
    std::vector<int> out;
    for (int i = 0; i < static_cast<int>(sc.size()) && static_cast<int>(out.size()) < k; ++i)
        out.push_back(sc[i].second);
    return out;
}
std::vector<double> lia_learned_scores(const LiaTask& t, const LiaModels& m, bool shuffled) {
    std::vector<double> s(t.constraints.size());
    for (int i = 0; i < static_cast<int>(t.constraints.size()); ++i) {
        auto f = lia_rel_features(t, i);
        s[i] = shuffled ? m.shuffled.score(f) : m.rel_mlp.score(f);
    }
    return s;
}
std::vector<double> lia_heuristic_scores(const LiaTask& t) {
    std::vector<double> s(t.constraints.size());
    for (int i = 0; i < static_cast<int>(t.constraints.size()); ++i) {
        const Ineq& c = t.constraints[i];
        double na = std::sqrt(static_cast<double>(c.a * c.a + c.b * c.b));
        double ng = std::sqrt(static_cast<double>(t.goal.a * t.goal.a + t.goal.b * t.goal.b));
        double cos = (na > 0 && ng > 0) ? (c.a * t.goal.a + c.b * t.goal.b) / (na * ng) : 0.0;
        s[i] = cos - 0.1 * std::fabs(static_cast<double>(c.c));
    }
    return s;
}
} // namespace

EvalResult solve_lia(const LiaTask& t, LiaArm arm, const LiaModels& m, u64 seed,
                     int budget, int k) {
    EvalResult r;
    r.oracle = lia_arm_is_oracle(arm);
    if (arm == LiaArm::SmtOracle) {
        r.oracle = true;
        try {
            z3::context ctx;
            z3::solver s(ctx);
            s.set("rlimit", 2000000u);
            z3::expr x = ctx.int_const("x");
            z3::expr y = ctx.int_const("y");
            for (const auto& c : t.constraints) s.add(c.a * x + c.b * y <= c.c);
            s.add(t.goal.a * x + t.goal.b * y > t.goal.c);
            auto cr = s.check();
            r.claimed = true;
            if (cr == z3::unsat) r.verdict = "VALID";
            else if (cr == z3::sat) r.verdict = "INVALID";
            else { r.claimed = false; r.verdict = "UNKNOWN"; r.status = "BUDGET"; return r; }
            r.steps = 1; r.checks = 1; r.status = "ORACLE";
        } catch (...) { r.status = "ERROR"; }
        return r;
    }
    auto run_subset = [&](const std::vector<int>& subset, int b) -> EvalResult {
        EvalResult rr;
        FmResult fr = fm_run(t, subset, b, true);
        rr.steps = fr.work;
        rr.work = fr.work;
        rr.checks = fr.rows_final;
        if (fr.status == FmStatus::Infeasible) {
            rr.claimed = true;
            rr.verdict = "VALID";
            rr.cert = fr.cert;
            rr.cert_present = true;
            rr.status = "SOLVED";
        } else if (fr.status == FmStatus::Budget) {
            rr.claimed = false;
            rr.verdict = "UNKNOWN";
            rr.status = "BUDGET";
        } else {
            rr.claimed = false;
            rr.verdict = "UNKNOWN";
            rr.status = "UNKNOWN";
        }
        return rr;
    };
    if (arm == LiaArm::FmFull) {
        std::vector<int> all;
        for (int i = 0; i < static_cast<int>(t.constraints.size()); ++i) all.push_back(i);
        return run_subset(all, budget);
    }
    if (arm == LiaArm::Portfolio) {
        auto scores_l = lia_learned_scores(t, m, false);
        std::vector<int> order = lia_top_k(t, scores_l, static_cast<int>(t.constraints.size()));
        /* learned guided with half budget */
        int acc = 0;
        std::vector<int> selected;
        for (int idx : order) {
            selected.push_back(idx);
            FmResult fr = fm_run(t, selected, budget / 2, true);
            acc += fr.work;
            if (fr.status == FmStatus::Infeasible) {
                EvalResult rr;
                rr.steps = acc; rr.work = acc; rr.claimed = true; rr.verdict = "VALID";
                rr.cert = fr.cert; rr.cert_present = true; rr.status = "SOLVED";
                return rr;
            }
            if (fr.status == FmStatus::Budget) break;
            if (acc >= budget / 2) break;
        }
        EvalResult rr = run_subset(selected, budget / 2);
        rr.steps += acc; rr.work += acc;
        return rr;
    }
    if (arm == LiaArm::LearnedGuidedFm) {
        auto scores_l = lia_learned_scores(t, m, false);
        std::vector<int> order = lia_top_k(t, scores_l, static_cast<int>(t.constraints.size()));
        std::vector<int> selected;
        int acc = 0;
        for (int idx : order) {
            selected.push_back(idx);
            FmResult fr = fm_run(t, selected, std::max(1, budget - acc), true);
            acc += fr.work;
            if (fr.status == FmStatus::Infeasible) {
                EvalResult rr;
                rr.steps = acc; rr.work = acc; rr.checks = fr.rows_final;
                rr.claimed = true; rr.verdict = "VALID";
                rr.cert = fr.cert; rr.cert_present = true; rr.status = "SOLVED";
                return rr;
            }
            if (fr.status == FmStatus::Budget) {
                EvalResult rr;
                rr.steps = acc; rr.work = acc; rr.claimed = false; rr.verdict = "UNKNOWN"; rr.status = "BUDGET";
                return rr;
            }
        }
        EvalResult rr;
        rr.steps = acc; rr.work = acc; rr.claimed = false; rr.verdict = "UNKNOWN"; rr.status = "UNKNOWN";
        return rr;
    }
    std::vector<int> subset;
    if (arm == LiaArm::LearnedSubset) subset = lia_top_k(t, lia_learned_scores(t, m, false), k);
    else if (arm == LiaArm::LearnedShuffled) subset = lia_top_k(t, lia_learned_scores(t, m, true), k);
    else if (arm == LiaArm::HeuristicSubset) subset = lia_top_k(t, lia_heuristic_scores(t), k);
    else if (arm == LiaArm::OracleRelevantFm) subset = t.planted_relevant;
    else if (arm == LiaArm::RandomSubset) {
        Rng rng(seed);
        std::vector<int> all(t.constraints.size());
        std::iota(all.begin(), all.end(), 0);
        rng.shuffle(all);
        for (int i = 0; i < k && i < static_cast<int>(all.size()); ++i) subset.push_back(all[i]);
    }
    return run_subset(subset, budget);
}

/* ====================================================================== */
/* TYPE / SCHEMA subtyping via axiom graph                                 */
/* ====================================================================== */

namespace {
using TypeEdge = std::pair<std::string, std::string>;

std::vector<std::string> type_universe() {
    std::vector<std::string> v;
    for (int i = 0; i < 12; ++i) v.push_back("T" + std::to_string(i));
    return v;
}

int type_index(const std::string& s) {
    if (s.size() > 1 && s[0] == 'T') {
        try { return std::stoi(s.substr(1)); } catch (...) { return 0; }
    }
    return 0;
}

std::vector<int> type_bfs_path(const TypeTask& t, int budget, int* expanded_out = nullptr) {
    std::map<std::string, int> dist;
    std::map<std::string, int> parent_axiom;
    std::deque<std::string> q;
    dist[t.src] = 0;
    q.push_back(t.src);
    int expanded = 0;
    while (!q.empty()) {
        std::string u = q.front(); q.pop_front();
        if (u == t.dst) break;
        if (budget >= 0 && expanded >= budget) break;
        for (const auto& ax : t.axioms) {
            if (ax.from != u) continue;
            ++expanded;
            if (budget >= 0 && expanded > budget) { if (expanded_out) *expanded_out = expanded; return {}; }
            if (dist.count(ax.to)) continue;
            dist[ax.to] = dist[u] + 1;
            parent_axiom[ax.to] = ax.id;
            q.push_back(ax.to);
        }
    }
    if (expanded_out) *expanded_out = expanded;
    if (!dist.count(t.dst)) return {};
    std::vector<int> path;
    std::string cur = t.dst;
    while (cur != t.src) {
        int aid = parent_axiom[cur];
        path.push_back(aid);
        const auto& ax = t.axioms[aid];
        cur = ax.from;
    }
    std::reverse(path.begin(), path.end());
    return path;
}

bool type_reach_impl(const TypeTask& t) {
    std::set<std::string> seen{t.src};
    std::deque<std::string> q;
    q.push_back(t.src);
    while (!q.empty()) {
        auto u = q.front(); q.pop_front();
        if (u == t.dst) return true;
        for (const auto& ax : t.axioms) {
            if (ax.from == u && !seen.count(ax.to)) { seen.insert(ax.to); q.push_back(ax.to); }
        }
    }
    return false;
}

bool type_z3_impl(const TypeTask& t) {
    try {
        z3::context ctx;
        z3::solver s(ctx);
        s.set("rlimit", 500000u);
        auto univ = type_universe();
        std::map<std::string, z3::expr> reach;
        for (const auto& u : univ) reach.emplace(u, ctx.bool_val(u == t.src));
        for (int step = 0; step < static_cast<int>(univ.size()); ++step) {
            std::map<std::string, z3::expr> next;
            for (const auto& u : univ) {
                z3::expr_vector disj(ctx);
                disj.push_back(reach.at(u));
                for (const auto& ax : t.axioms) {
                    if (ax.to == u) disj.push_back(reach.at(ax.from));
                }
                next.emplace(u, z3::mk_or(disj));
            }
            reach = next;
        }
        bool ent = type_reach_impl(t);
        /* check formula reach[dst] under constants: evaluate via solver */
        z3::solver s2(ctx);
        s2.set("rlimit", 500000u);
        s2.add(!reach.at(t.dst));
        auto r = s2.check();
        if (r == z3::unsat) return ent == true;
        if (r == z3::sat) return ent == false;
        (void)s;
        return false;
    } catch (...) { return false; }
}

std::vector<double> type_edge_features(const TypeTask& t, const TypeAxiom& ax, int u_idx) {
    int nat = static_cast<int>(type_universe().size());
    int nax = std::max(1, static_cast<int>(t.axioms.size()));
    int ui = type_index(ax.from), vi = type_index(ax.to);
    int out_u = 0, in_v = 0, out_v = 0, in_u = 0, rev = 0, common = 0;
    for (const auto& e : t.axioms) {
        if (e.from == ax.from) ++out_u;
        if (e.to == ax.to) ++in_v;
        if (e.from == ax.to) ++out_v;
        if (e.to == ax.from) ++in_u;
        if (e.from == ax.to && e.to == ax.from) ++rev;
    }
    for (const auto& a : t.axioms)
        if (a.from == ax.from)
            for (const auto& b : t.axioms)
                if (b.to == ax.to && b.from == a.to) ++common;
    std::vector<double> f;
    f.push_back(ax.to == t.dst ? 1.0 : 0.0);
    f.push_back(ax.from == t.src ? 1.0 : 0.0);
    f.push_back(static_cast<double>(out_u) / 10.0);
    f.push_back(static_cast<double>(in_v) / 10.0);
    f.push_back(static_cast<double>(out_v) / 10.0);
    f.push_back(static_cast<double>(in_u) / 10.0);
    f.push_back(static_cast<double>(ui) / nat);
    f.push_back(static_cast<double>(vi) / nat);
    f.push_back(static_cast<double>(ax.id) / nax);
    f.push_back(rev > 0 ? 1.0 : 0.0);
    f.push_back(static_cast<double>(common) / 20.0);
    f.push_back((ax.from == t.src && ax.to == t.dst) ? 1.0 : 0.0);
    f.push_back(static_cast<double>(u_idx) / 8.0);
    return f;
}

double type_heuristic_edge(const TypeTask& t, const TypeAxiom& ax) {
    auto f = type_edge_features(t, ax, 0);
    double s = 0.0;
    s += 3.0 * f[0];             /* to == dst */
    s -= 0.5 * f[2];             /* avoid high out-degree */
    s += 0.2 * f[3];             /* in-degree */
    s -= 1.0 * f[9];             /* reverse */
    s -= 0.2 * f[7];             /* v index (weak) */
    return s;
}

bool validate_type_cert_impl(const TypeTask& t, const std::string& cert, std::string& why) {
    if (cert.rfind("TYPE_PATH", 0) != 0) { why = "bad prefix"; return false; }
    std::istringstream is(cert);
    std::string tag; is >> tag;
    std::string rest; std::getline(is, rest);
    std::string cur = t.src;
    std::stringstream ss(rest);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        if (tok.empty()) continue;
        int id = std::stoi(tok);
        if (id < 0 || id >= static_cast<int>(t.axioms.size())) { why = "bad axiom id"; return false; }
        const auto& ax = t.axioms[id];
        if (ax.from != cur) { why = "path discontinuity"; return false; }
        cur = ax.to;
    }
    if (cur != t.dst) { why = "path does not end at dst"; return false; }
    return true;
}

struct TypeSearchResult {
    bool found = false;
    std::vector<int> path;
    int examined = 0;
    std::string status = "BUDGET";
};

TypeSearchResult type_search(const TypeTask& t, int budget, int mode, const TinyMLP* mlp,
                             u64 seed) {
    /* mode 0 BFS, 1 random, 2 heuristic, 3 learned, 4 portfolio */
    TypeSearchResult out;
    struct PNode { std::string node; std::vector<int> path; double pri; int depth; };
    std::vector<PNode> nodes;
    nodes.push_back({t.src, {}, 0.0, 0});
    std::deque<int> q;
    q.push_back(0);
    std::vector<int> stack{0};
    std::vector<int> heap{0};
    auto less_pri = [&](int a, int b) { return nodes[a].pri > nodes[b].pri; };
    std::set<std::string> visited{t.src};
    Rng rng(seed);
    int examined = 0;
    while (examined < budget) {
        int id = -1;
        if (mode == 0) { if (q.empty()) break; id = q.front(); q.pop_front(); }
        else if (mode == 1) { if (stack.empty()) break; id = stack.back(); stack.pop_back(); }
        else { if (heap.empty()) break; std::pop_heap(heap.begin(), heap.end(), less_pri); id = heap.back(); heap.pop_back(); }
        if (nodes[id].node == t.dst) { out.found = true; out.path = nodes[id].path; out.examined = examined; out.status = "SOLVED"; return out; }
        std::vector<const TypeAxiom*> edges;
        for (const auto& ax : t.axioms) if (ax.from == nodes[id].node) edges.push_back(&ax);
        if (mode == 1) {
            std::vector<int> idx(edges.size());
            std::iota(idx.begin(), idx.end(), 0);
            rng.shuffle(idx);
            std::vector<const TypeAxiom*> sh;
            for (int i : idx) sh.push_back(edges[i]);
            edges = sh;
        } else if (mode == 2) {
            std::stable_sort(edges.begin(), edges.end(), [&](const TypeAxiom* a, const TypeAxiom* b) {
                return type_heuristic_edge(t, *a) > type_heuristic_edge(t, *b);
            });
        } else if (mode == 3 && mlp) {
            std::vector<std::pair<double, const TypeAxiom*>> sc;
            for (auto* ax : edges) sc.push_back({-mlp->score(type_edge_features(t, *ax, nodes[id].depth)), ax});
            std::stable_sort(sc.begin(), sc.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
            edges.clear();
            for (auto& p : sc) edges.push_back(p.second);
        }
        for (const TypeAxiom* ax : edges) {
            ++examined;
            if (examined > budget) break;
            std::string v = ax->to;
            if (visited.count(v)) continue;
            visited.insert(v);
            PNode n;
            n.node = v;
            n.path = nodes[id].path;
            n.path.push_back(ax->id);
            n.depth = nodes[id].depth + 1;
            if (mode == 2) n.pri = -type_heuristic_edge(t, *ax);
            else if (mode == 3 && mlp) n.pri = -mlp->score(type_edge_features(t, *ax, nodes[id].depth));
            else n.pri = 0.0;
            if (v == t.dst) {
                out.found = true;
                out.path = n.path;
                out.examined = examined;
                out.status = "SOLVED";
                return out;
            }
            int nid = static_cast<int>(nodes.size());
            nodes.push_back(n);
            if (mode == 0) q.push_back(nid);
            else if (mode == 1) stack.push_back(nid);
            else { heap.push_back(nid); std::push_heap(heap.begin(), heap.end(), less_pri); }
        }
    }
    out.examined = examined;
    out.status = (examined >= budget) ? "BUDGET" : "UNKNOWN";
    return out;
}
} // namespace

TypeTask make_type_task(u64 seed, int index) {
    Rng rng(seed);
    bool want_valid = (index % 10) < 7;
    auto univ = type_universe();
    for (int attempt = 0; attempt < 300; ++attempt) {
        TypeTask t;
        std::vector<TypeEdge> edges;
        if (want_valid) {
            int hops = rng.i(3, 5);
            std::vector<std::string> nodes;
            nodes.push_back("T0");
            std::set<int> used{0};
            for (int h = 1; h < hops; ++h) {
                int x = 0;
                do { x = rng.i(1, 10); } while (used.count(x));
                used.insert(x); nodes.push_back("T" + std::to_string(x));
            }
            int dst_id = 0;
            do { dst_id = rng.i(1, 10); } while (used.count(dst_id));
            nodes.push_back("T" + std::to_string(dst_id));
            for (int h = 0; h + 1 < static_cast<int>(nodes.size()); ++h) edges.push_back({nodes[h], nodes[h + 1]});
            int nd = rng.i(15, 24);
            for (int d = 0; d < nd; ++d) edges.push_back({univ[rng.i(0, 11)], univ[rng.i(0, 11)]});
            t.src = nodes.front();
            t.dst = nodes.back();
        } else {
            int ne = rng.i(12, 20);
            for (int d = 0; d < ne; ++d) {
                int a = rng.i(0, 11), b = rng.i(0, 11);
                if (a == b) continue;
                edges.push_back({univ[a], univ[b]});
            }
            int a = rng.i(0, 11), b = rng.i(0, 11);
            if (a == b) b = (b + 1) % 12;
            t.src = univ[a];
            t.dst = univ[b];
            /* dedupe edges deterministically */
            std::sort(edges.begin(), edges.end());
            edges.erase(std::unique(edges.begin(), edges.end()), edges.end());
            TypeTask tmp = t;
            for (auto& e : edges) tmp.axioms.push_back({static_cast<int>(tmp.axioms.size()), e.first, e.second});
            if (type_reach_impl(tmp)) continue;
            /* shuffle axiom order */
            std::vector<int> perm(tmp.axioms.size());
            std::iota(perm.begin(), perm.end(), 0);
            rng.shuffle(perm);
            t.axioms.clear();
            for (int oi : perm) {
                TypeAxiom ax = tmp.axioms[oi];
                ax.id = static_cast<int>(t.axioms.size());
                t.axioms.push_back(ax);
            }
            t.valid = false;
            return t;
        }
        /* shuffle edges into axioms */
        std::vector<int> perm(edges.size());
        std::iota(perm.begin(), perm.end(), 0);
        rng.shuffle(perm);
        t.axioms.clear();
        for (int oi : perm) {
            TypeAxiom ax;
            ax.id = static_cast<int>(t.axioms.size());
            ax.from = edges[oi].first;
            ax.to = edges[oi].second;
            t.axioms.push_back(ax);
        }
        t.valid = type_reach_impl(t);
        if (t.valid != true) continue;
        return t;
    }
    TypeTask t;
    t.axioms = {{0, "T0", "T1"}, {1, "T1", "T2"}};
    t.src = "T0"; t.dst = "T2"; t.valid = true;
    return t;
}

bool type_reachable(const TypeTask& t) { return type_reach_impl(t); }
bool type_z3_check(const TypeTask& t) { return type_z3_impl(t); }

bool validate_type_certificate(const TypeTask& t, const std::string& cert, std::string& why) {
    try {
        if (cert == "TYPE_EXACT") return true;
        if (cert.rfind("SMT:", 0) == 0) {
            if (!type_z3_check(t)) { why = "z3 disagrees"; return false; }
            std::string v = cert.substr(4);
            if (v != "VALID" && v != "INVALID") { why = "bad smt cert"; return false; }
            if ((v == "VALID") != t.valid) { why = "smt verdict mismatch"; return false; }
            return true;
        }
        return validate_type_cert_impl(t, cert, why);
    } catch (const std::exception& e) { why = e.what(); return false; }
}

TypeModels train_type_models(const std::vector<TypeTask>& dev) {
    TypeModels m;
    std::vector<std::vector<std::vector<double>>> groups;
    std::vector<int> targets;
    for (const auto& t : dev) {
        if (!t.valid) continue;
        auto path = type_bfs_path(t, -1, nullptr);
        if (path.empty()) continue;
        std::string cur = t.src;
        for (int aid : path) {
            const auto& chosen = t.axioms[aid];
            std::vector<const TypeAxiom*> edges;
            for (const auto& ax : t.axioms) if (ax.from == cur) edges.push_back(&ax);
            if (edges.size() < 2) { cur = chosen.to; continue; }
            std::vector<std::vector<double>> grp;
            int target = -1;
            int depth = 0;
            for (auto* ax : edges) {
                auto f = type_edge_features(t, *ax, depth);
                if (ax->id == aid) target = static_cast<int>(grp.size());
                grp.push_back(f);
            }
            if (target >= 0) { groups.push_back(grp); targets.push_back(target); }
            cur = chosen.to;
            ++depth;
        }
    }
    m.mlp = train_mlp_rank(groups, targets, 8, 100, 0xF0F0ULL, &m.info, false);
    m.shuffled = train_mlp_rank(groups, targets, 8, 100, 0x1111ULL, &m.shuf_info, true);
    return m;
}

EvalResult solve_type(const TypeTask& t, TypeArm arm, const TypeModels& m, u64 seed,
                      int budget) {
    EvalResult r;
    r.oracle = type_arm_is_oracle(arm);
    if (arm == TypeArm::BfsExact) {
        r.oracle = true;
        r.claimed = true;
        r.verdict = type_reach_impl(t) ? "VALID" : "INVALID";
        r.cert = "TYPE_EXACT";
        r.cert_present = true;
        r.steps = static_cast<int>(t.axioms.size());
        r.checks = r.steps;
        r.status = "ORACLE";
        return r;
    }
    if (arm == TypeArm::Z3Oracle) {
        r.oracle = true;
        try {
            bool ent = type_reach_impl(t);
            z3::context ctx;
            auto univ = type_universe();
            std::map<std::string, z3::expr> reach;
            for (const auto& u : univ) reach.emplace(u, ctx.bool_val(u == t.src));
            for (int step = 0; step < static_cast<int>(univ.size()); ++step) {
                std::map<std::string, z3::expr> next;
                for (const auto& u : univ) {
                    z3::expr_vector disj(ctx);
                    disj.push_back(reach.at(u));
                    for (const auto& ax : t.axioms) if (ax.to == u) disj.push_back(reach.at(ax.from));
                    next.emplace(u, z3::mk_or(disj));
                }
                reach = next;
            }
            z3::solver s(ctx);
            s.set("rlimit", 500000u);
            s.add(!reach.at(t.dst));
            auto cr = s.check();
            if (cr != z3::sat && cr != z3::unsat) { r.status = "BUDGET"; return r; }
            bool z3_ent = (cr == z3::unsat);
            (void)ent;
            r.claimed = true;
            r.verdict = z3_ent ? "VALID" : "INVALID";
            r.steps = 1; r.checks = 1; r.status = "ORACLE";
        } catch (...) { r.status = "ERROR"; }
        return r;
    }
    if (arm == TypeArm::Portfolio) {
        TypeSearchResult sr = type_search(t, std::max(4, budget / 2), 3, &m.mlp, seed);
        if (!sr.found) {
            TypeSearchResult sr2 = type_search(t, std::max(4, budget / 2), 0, nullptr, seed);
            if (sr2.found) sr = sr2;
        }
        r.steps = sr.examined; r.nodes = sr.examined; r.checks = sr.examined; r.work = sr.examined;
        if (sr.found) {
            r.claimed = true; r.verdict = "VALID";
            r.cert = "TYPE_PATH";
            for (int id : sr.path) r.cert += " " + std::to_string(id);
            /* normalize format to no space after TAG? validator parses stream after tag */
            r.cert = "TYPE_PATH ";
            for (std::size_t i = 0; i < sr.path.size(); ++i) {
                if (i) r.cert += ",";
                r.cert += std::to_string(sr.path[i]);
            }
            r.cert_present = true; r.status = "SOLVED";
        } else { r.verdict = "UNKNOWN"; r.status = "BUDGET"; }
        return r;
    }
    TypeSearchResult sr;
    if (arm == TypeArm::BFSFull) sr = type_search(t, budget, 0, nullptr, seed);
    else if (arm == TypeArm::RandomFull) sr = type_search(t, budget, 1, nullptr, seed);
    else if (arm == TypeArm::HeuristicFull) sr = type_search(t, budget, 2, nullptr, seed);
    else if (arm == TypeArm::LearnedGuidanceFull) sr = type_search(t, budget, 3, &m.mlp, seed);
    else if (arm == TypeArm::LearnedShuffled) sr = type_search(t, budget, 3, &m.shuffled, seed);
    r.steps = sr.examined; r.nodes = sr.examined; r.checks = sr.examined; r.work = sr.examined;
    if (sr.found) {
        r.claimed = true; r.verdict = "VALID";
        r.cert = "TYPE_PATH ";
        for (std::size_t i = 0; i < sr.path.size(); ++i) {
            if (i) r.cert += ",";
            r.cert += std::to_string(sr.path[i]);
        }
        r.cert_present = true; r.status = "SOLVED";
    } else {
        r.claimed = false; r.verdict = "UNKNOWN"; r.status = "BUDGET";
    }
    return r;
}

/* ====================================================================== */
/* CONTRACT — finite-state program contracts + invariant synthesis/CEGIS   */
/* ====================================================================== */

namespace {
inline int clamp4(int v) { return std::max(-4, std::min(4, v)); }
inline bool atom_eval(const Ineq& at, int x, int y) { return at.a * x + at.b * y <= at.c; }
struct CState { int x, y; };
inline int cstate_id(int x, int y) { return (x + 4) * 9 + (y + 4); }
inline CState cstate_from_id(int id) { return {id / 9 - 4, id % 9 - 4}; }
inline CState contract_step(const ContractTask& t, int x, int y) {
    return {clamp4(t.a * x + t.b * y + t.c), clamp4(t.d * x + t.e * y + t.f)};
}
struct InvAtom { int a, b, c; bool operator==(const InvAtom& o) const { return a == o.a && b == o.b && c == o.c; } };

std::vector<InvAtom> contract_template_atoms() {
    static const std::vector<InvAtom> atoms = [] {
        std::vector<InvAtom> v;
        for (int a = -1; a <= 1; ++a)
            for (int b = -1; b <= 1; ++b) {
                if (a == 0 && b == 0) continue;
                for (int c = -8; c <= 8; ++c) v.push_back({a, b, c});
            }
        std::sort(v.begin(), v.end(), [](const InvAtom& p, const InvAtom& q) {
            if (p.a != q.a) return p.a < q.a;
            if (p.b != q.b) return p.b < q.b;
            return p.c < q.c;
        });
        return v;
    }();
    return atoms;
}

bool inv_holds(const std::vector<InvAtom>& inv, int x, int y) {
    for (const auto& at : inv) if (!(at.a * x + at.b * y <= at.c)) return false;
    return true;
}

/* Validation with failure diagnostics.  Returns true if inductive/safe. */
bool contract_validate(const ContractTask& t, const std::vector<InvAtom>& inv,
                       std::string* fail_type, int* fail_state, int* work_out) {
    int work = 0;
    /* init: pre => inv */
    for (int sid = 0; sid < 81; ++sid) {
        CState s = cstate_from_id(sid);
        ++work;
        if (atom_eval(t.pre, s.x, s.y) && !inv_holds(inv, s.x, s.y)) {
            if (fail_type) *fail_type = "INIT";
            if (fail_state) *fail_state = sid;
            if (work_out) *work_out = work;
            return false;
        }
    }
    /* preservation: inv && guard => inv' */
    for (int sid = 0; sid < 81; ++sid) {
        CState s = cstate_from_id(sid);
        if (!inv_holds(inv, s.x, s.y)) continue;
        ++work;
        if (atom_eval(t.guard, s.x, s.y)) {
            CState ns = contract_step(t, s.x, s.y);
            if (!inv_holds(inv, ns.x, ns.y)) {
                if (fail_type) *fail_type = "PRESERVE";
                if (fail_state) *fail_state = sid;
                if (work_out) *work_out = work;
                return false;
            }
        }
    }
    /* exit: inv && !guard => post */
    for (int sid = 0; sid < 81; ++sid) {
        CState s = cstate_from_id(sid);
        if (!inv_holds(inv, s.x, s.y)) continue;
        ++work;
        if (!atom_eval(t.guard, s.x, s.y) && !atom_eval(t.post, s.x, s.y)) {
            if (fail_type) *fail_type = "EXIT";
            if (fail_state) *fail_state = sid;
            if (work_out) *work_out = work;
            return false;
        }
    }
    if (work_out) *work_out = work;
    return true;
}

std::string contract_inv_cert(const std::vector<InvAtom>& inv) {
    std::ostringstream os;
    os << "INV";
    for (std::size_t i = 0; i < inv.size(); ++i) {
        os << (i ? ";" : " ") << inv[i].a << "," << inv[i].b << "," << inv[i].c;
    }
    return os.str();
}

std::string contract_ce_cert(const std::vector<CState>& trace) {
    std::ostringstream os;
    os << "CE";
    for (const auto& s : trace) os << " " << s.x << "," << s.y;
    return os.str();
}

bool contract_trace_check(const ContractTask& t, const std::string& cert, std::string& why) {
    std::istringstream is(cert);
    std::string tag; is >> tag;
    std::vector<CState> trace;
    std::string tok;
    while (is >> tok) {
        auto c = tok.find(',');
        if (c == std::string::npos) { why = "bad trace token"; return false; }
        int x = std::stoi(tok.substr(0, c)), y = std::stoi(tok.substr(c + 1));
        if (x < -4 || x > 4 || y < -4 || y > 4) { why = "state out of domain"; return false; }
        trace.push_back({x, y});
    }
    if (trace.empty() || trace.size() > 82) { why = "bad trace length"; return false; }
    if (!atom_eval(t.pre, trace[0].x, trace[0].y)) { why = "start not in pre"; return false; }
    for (std::size_t i = 0; i < trace.size(); ++i) {
        bool g = atom_eval(t.guard, trace[i].x, trace[i].y);
        if (i + 1 < trace.size()) {
            if (!g) { why = "trace continues after exit"; return false; }
            CState ns = contract_step(t, trace[i].x, trace[i].y);
            if (ns.x != trace[i + 1].x || ns.y != trace[i + 1].y) { why = "step mismatch"; return false; }
        } else {
            if (g) { why = "trace ends while guard true"; return false; }
            if (atom_eval(t.post, trace[i].x, trace[i].y)) { why = "end satisfies post"; return false; }
        }
    }
    return true;
}

/* Exhaustive oracle reachability: returns unsafe with trace if violation. */
bool contract_exact_unsafe(const ContractTask& t, std::vector<CState>* trace_out) {
    for (int sid = 0; sid < 81; ++sid) {
        CState s0 = cstate_from_id(sid);
        if (!atom_eval(t.pre, s0.x, s0.y)) continue;
        std::vector<CState> trace{s0};
        std::set<int> seen{ cstate_id(s0.x, s0.y) };
        CState cur = s0;
        for (int steps = 0; steps < 90; ++steps) {
            if (!atom_eval(t.guard, cur.x, cur.y)) {
                if (!atom_eval(t.post, cur.x, cur.y)) {
                    if (trace_out) *trace_out = trace;
                    return true;
                }
                break;
            }
            CState ns = contract_step(t, cur.x, cur.y);
            int id = cstate_id(ns.x, ns.y);
            if (seen.count(id)) break; /* cycle: no exit */
            seen.insert(id);
            trace.push_back(ns);
            cur = ns;
        }
    }
    return false;
}

/* CE search used by budgeted arms: up to 81 transitions; no safe conclusion. */
bool contract_find_ce(const ContractTask& t, int budget, std::string& cert, int* used_out) {
    int used = 0;
    for (int sid = 0; sid < 81 && used < budget; ++sid) {
        CState s0 = cstate_from_id(sid);
        if (!atom_eval(t.pre, s0.x, s0.y)) continue;
        std::vector<CState> trace{s0};
        std::set<int> seen{ cstate_id(s0.x, s0.y) };
        CState cur = s0;
        for (int steps = 0; steps < 90; ++steps) {
            if (!atom_eval(t.guard, cur.x, cur.y)) {
                if (!atom_eval(t.post, cur.x, cur.y)) {
                    cert = contract_ce_cert(trace);
                    if (used_out) *used_out = used;
                    return true;
                }
                break;
            }
            if (used >= budget) break;
            CState ns = contract_step(t, cur.x, cur.y);
            if (++used > budget) break;
            int id = cstate_id(ns.x, ns.y);
            if (seen.count(id)) break;
            seen.insert(id);
            trace.push_back(ns);
            cur = ns;
        }
    }
    if (used_out) *used_out = used;
    return false;
}

std::vector<double> contract_atom_features(const ContractTask& t, const InvAtom& at) {
    int pre_count = 0, sat_count = 0, pre_implies = 1, atom_implies_post = 1;
    int atom_implies_guard = 1, post_sat = 0, guard_sat = 0;
    for (int sid = 0; sid < 81; ++sid) {
        CState s = cstate_from_id(sid);
        bool p = atom_eval(t.pre, s.x, s.y);
        bool g = atom_eval(t.guard, s.x, s.y);
        bool po = atom_eval(t.post, s.x, s.y);
        bool av = (at.a * s.x + at.b * s.y <= at.c);
        if (p) ++pre_count;
        if (av) ++sat_count;
        if (p && !av) pre_implies = 0;
        if (av && !po) atom_implies_post = 0;
        if (av && !g) atom_implies_guard = 0;
        if (po) ++post_sat;
        if (g) ++guard_sat;
    }
    std::vector<double> f;
    f.push_back(at.a / 2.0);
    f.push_back(at.b / 2.0);
    f.push_back(at.c / 8.0);
    f.push_back(at.a == t.pre.a && at.b == t.pre.b && at.c == t.pre.c ? 1.0 : 0.0);
    f.push_back(at.a == t.post.a && at.b == t.post.b && at.c == t.post.c ? 1.0 : 0.0);
    f.push_back(at.a == t.guard.a && at.b == t.guard.b && at.c == t.guard.c ? 1.0 : 0.0);
    f.push_back(static_cast<double>(pre_implies));
    f.push_back(static_cast<double>(atom_implies_post));
    f.push_back(static_cast<double>(atom_implies_guard));
    f.push_back(static_cast<double>(sat_count) / 81.0);
    f.push_back(static_cast<double>(pre_count) / 81.0);
    f.push_back(static_cast<double>(post_sat) / 81.0);
    f.push_back(static_cast<double>(guard_sat) / 81.0);
    return f;
}

double contract_heuristic_atom(const ContractTask& t, const InvAtom& at) {
    auto f = contract_atom_features(t, at);
    return 3.0 * f[4] + 2.0 * f[3] + 2.0 * f[6] + 2.0 * f[7] + 0.5 * f[5] + 0.2 * f[9];
}

} // namespace

ContractTask make_contract_task(u64 seed, int index) {
    Rng rng(seed);
    bool want_safe = (index % 2) == 0;
    auto vocab_atom = [&](Rng& r) {
        static const int normals[8][2] = {{1,0},{-1,0},{0,1},{0,-1},{1,1},{1,-1},{-1,1},{-1,-1}};
        int n = r.i(0, 7);
        Ineq at;
        at.a = normals[n][0];
        at.b = normals[n][1];
        at.c = r.i(-5, 5);
        return at;
    };
    for (int attempt = 0; attempt < 800; ++attempt) {
        ContractTask t;
        t.a = rng.i(-2, 2); t.b = rng.i(-2, 2); t.c = rng.i(-2, 2);
        t.d = rng.i(-2, 2); t.e = rng.i(-2, 2); t.f = rng.i(-2, 2);
        if (t.a == 0 && t.b == 0 && t.c == 0) t.a = 1;
        t.guard = vocab_atom(rng);
        t.pre = vocab_atom(rng);
        t.post = vocab_atom(rng);
        /* require some pre states and some exit states */
        int pre_n = 0, guard_true = 0, post_false = 0;
        for (int sid = 0; sid < 81; ++sid) {
            CState s = cstate_from_id(sid);
            if (atom_eval(t.pre, s.x, s.y)) ++pre_n;
            if (atom_eval(t.guard, s.x, s.y)) ++guard_true;
            if (!atom_eval(t.post, s.x, s.y)) ++post_false;
        }
        if (pre_n < 2 || pre_n > 40 || guard_true < 5 || guard_true > 76 || post_false < 5) continue;
        std::vector<CState> trace;
        bool unsafe = contract_exact_unsafe(t, &trace);
        if (unsafe != !want_safe) continue;
        if (unsafe && trace.size() > 25) continue;
        t.safe = !unsafe;
        return t;
    }
    /* deterministic fallbacks */
    ContractTask t;
    t.guard = {0, -1, 0}; /* y >= 0 */
    t.pre = {1, 0, 2};
    t.post = {1, 0, 2};
    if (want_safe) {
        t.a = 0; t.b = -1; t.c = -1; t.d = 0; t.e = 1; t.f = 0;
        t.safe = !contract_exact_unsafe(t, nullptr);
    } else {
        t.a = 1; t.b = 0; t.c = 1; t.d = 0; t.e = 0; t.f = 0;
        t.safe = !contract_exact_unsafe(t, nullptr);
    }
    return t;
}

bool contract_truth(const ContractTask& t, std::string* witness_out) {
    std::vector<CState> trace;
    bool unsafe = contract_exact_unsafe(t, &trace);
    if (unsafe && witness_out) *witness_out = contract_ce_cert(trace);
    return !unsafe;
}

bool validate_contract_certificate(const ContractTask& t, const std::string& cert,
                                   std::string& why, int* work_out) {
    try {
        if (cert == "ORACLE") return true;
        if (cert.rfind("CE", 0) == 0) return contract_trace_check(t, cert, why);
        if (cert.rfind("INV", 0) != 0) { why = "bad cert prefix"; return false; }
        std::string rest = cert.substr(3);
        std::vector<InvAtom> inv;
        std::stringstream ss(rest);
        std::string tok;
        while (std::getline(ss, tok, ';')) {
            if (tok.empty()) continue;
            auto c1 = tok.find(',');
            auto c2 = c1 == std::string::npos ? std::string::npos : tok.find(',', c1 + 1);
            if (c1 == std::string::npos || c2 == std::string::npos) { why = "bad atom"; return false; }
            InvAtom at{std::stoi(tok.substr(0, c1)), std::stoi(tok.substr(c1 + 1, c2 - c1 - 1)),
                       std::stoi(tok.substr(c2 + 1))};
            if (at.a < -1 || at.a > 1 || at.b < -1 || at.b > 1 || (at.a == 0 && at.b == 0)) { why = "atom out of template"; return false; }
            if (std::fabs(at.c) > 8) { why = "atom constant out of range"; return false; }
            inv.push_back(at);
        }
        if (inv.empty() || inv.size() > 3) { why = "invariant atom count"; return false; }
        std::string ft; int fs = -1; int work = 0;
        if (!contract_validate(t, inv, &ft, &fs, &work)) {
            why = "invariant obligation failed: " + ft;
            if (work_out) *work_out = work;
            return false;
        }
        if (work_out) *work_out = work;
        return true;
    } catch (const std::exception& e) { why = e.what(); return false; }
}

ContractModels train_contract_models(const std::vector<ContractTask>& dev) {
    ContractModels m;
    std::vector<std::vector<double>> x;
    std::vector<int> y;
    for (const auto& t : dev) {
        if (!t.safe) continue;
        for (const auto& at : contract_template_atoms()) {
            std::vector<InvAtom> inv{at};
            int work = 0;
            bool valid = contract_validate(t, inv, nullptr, nullptr, &work);
            x.push_back(contract_atom_features(t, at));
            y.push_back(valid ? 1 : 0);
        }
    }
    m.atom_lin = train_linear_binary(x, y, 60, 0x2222ULL, &m.lin_info, false);
    m.atom_mlp = train_mlp_binary(x, y, 8, 80, 0x3333ULL, &m.mlp_info, false);
    m.shuffled = train_mlp_binary(x, y, 8, 80, 0x4444ULL, &m.shuf_info, true);
    return m;
}

namespace {
std::vector<InvAtom> contract_rank_atoms(const ContractTask& t, int arm, const ContractModels& m,
                                         u64 seed) {
    auto atoms = contract_template_atoms();
    if (arm == 0) {
        /* canonical */
    } else if (arm == 1) {
        Rng rng(seed);
        rng.shuffle(atoms);
    } else if (arm == 2) {
        std::stable_sort(atoms.begin(), atoms.end(), [&](const InvAtom& a, const InvAtom& b) {
            return contract_heuristic_atom(t, a) > contract_heuristic_atom(t, b);
        });
    } else if (arm == 3 || arm == 4) {
        const TinyMLP& mlp = arm == 3 ? m.atom_mlp : m.shuffled;
        std::vector<std::pair<double, InvAtom>> sc;
        for (const auto& at : atoms) {
            auto f = contract_atom_features(t, at);
            sc.push_back({-mlp.score(f), at});
        }
        std::stable_sort(sc.begin(), sc.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        atoms.clear();
        for (auto& p : sc) atoms.push_back(p.second);
    }
    return atoms;
}

/* CEGIS conjunction repair: add atoms to exclude counterexample states while
 * keeping pre covered. */
EvalResult contract_cegis(const ContractTask& t, const ContractModels& m, bool learned,
                          u64 seed, int budget) {
    (void)seed;
    EvalResult r;
    auto atoms = contract_template_atoms();
    if (learned) {
        std::vector<std::pair<double, InvAtom>> sc;
        for (const auto& at : atoms) sc.push_back({-m.atom_mlp.score(contract_atom_features(t, at)), at});
        std::stable_sort(sc.begin(), sc.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        atoms.clear();
        for (auto& p : sc) atoms.push_back(p.second);
    }
    int validations = 0;
    int work_total = 0;
    /* seed candidates: try pre atom first, then a few atoms that hold on pre */
    std::vector<InvAtom> seeds;
    seeds.push_back({t.pre.a, t.pre.b, t.pre.c});
    for (const auto& at : atoms) {
        if (seeds.size() >= 8) break;
        bool good = true;
        for (int sid = 0; sid < 81 && good; ++sid) {
            auto s = cstate_from_id(sid);
            if (atom_eval(t.pre, s.x, s.y) && !(at.a * s.x + at.b * s.y <= at.c)) good = false;
        }
        if (good) seeds.push_back(at);
    }
    for (const auto& seed_atom : seeds) {
        if (validations >= budget) break;
        std::vector<InvAtom> inv{seed_atom};
        bool gave_up = false;
        for (int round = 0; round < 4 && validations < budget; ++round) {
            ++validations;
            std::string ft; int fs = -1; int work = 0;
            bool ok = contract_validate(t, inv, &ft, &fs, &work);
            work_total += work;
            if (ok) {
                r.claimed = true; r.verdict = "SAFE"; r.cert = contract_inv_cert(inv);
                r.cert_present = true; r.steps = validations; r.checks = validations;
                r.work = work_total; r.status = "SOLVED";
                return r;
            }
            if (fs < 0) { gave_up = true; break; }
            if (ft == "INIT" || ft == "EXIT" || ft == "PRESERVE") {
                /* need atom false at fs and true on all pre states */
                CState ce = cstate_from_id(fs);
                std::vector<InvAtom> feasible;
                for (const auto& at : atoms) {
                    if (at.a * ce.x + at.b * ce.y <= at.c) continue; /* want false at ce */
                    if (std::find(inv.begin(), inv.end(), at) != inv.end()) continue;
                    bool pre_ok = true;
                    for (int sid = 0; sid < 81 && pre_ok; ++sid) {
                        auto s = cstate_from_id(sid);
                        if (atom_eval(t.pre, s.x, s.y) && !(at.a * s.x + at.b * s.y <= at.c)) pre_ok = false;
                    }
                    if (pre_ok) feasible.push_back(at);
                }
                if (feasible.empty()) { gave_up = true; break; }
                InvAtom pick = feasible.front();
                if (inv.size() < 3) {
                    inv.push_back(pick);
                } else {
                    gave_up = true; break;
                }
            } else { gave_up = true; break; }
        }
        (void)gave_up;
    }
    r.claimed = false; r.verdict = "UNKNOWN";
    r.steps = validations; r.checks = validations; r.work = work_total;
    r.status = validations >= budget ? "BUDGET" : "UNKNOWN";
    return r;
}
} // namespace

EvalResult solve_contract(const ContractTask& t, ContractArm arm, const ContractModels& m,
                          u64 seed, int budget) {
    EvalResult r;
    r.oracle = contract_arm_is_oracle(arm);
    if (arm == ContractArm::ExhaustiveOracle) {
        r.oracle = true;
        std::string ce;
        bool safe = contract_truth(t, &ce);
        r.claimed = true;
        r.verdict = safe ? "SAFE" : "UNSAFE";
        r.cert = safe ? "ORACLE" : ce;
        r.cert_present = true;
        r.steps = 81;
        r.checks = 81;
        r.work = 81;
        r.status = "ORACLE";
        return r;
    }
    /* CE search common to all budgeted arms */
    std::string ce;
    int ce_used = 0;
    if (contract_find_ce(t, 81, ce, &ce_used)) {
        r.claimed = true;
        r.verdict = "UNSAFE";
        r.cert = ce;
        r.cert_present = true;
        r.steps = ce_used;
        r.checks = ce_used;
        r.work = ce_used;
        r.status = "SOLVED";
        return r;
    }
    if (arm == ContractArm::CegisConjRepair) {
        EvalResult rr = contract_cegis(t, m, false, seed, budget);
        rr.steps += ce_used; rr.checks += ce_used; rr.work += ce_used;
        return rr;
    }
    if (arm == ContractArm::LearnedCegis) {
        EvalResult rr = contract_cegis(t, m, true, seed, budget);
        rr.steps += ce_used; rr.checks += ce_used; rr.work += ce_used;
        return rr;
    }
    if (arm == ContractArm::Portfolio) {
        auto atoms = contract_rank_atoms(t, 3, m, seed);
        int validations = 0, work_total = 0;
        for (int i = 0; i < 5 && i < static_cast<int>(atoms.size()); ++i) {
            if (validations >= budget) break;
            ++validations;
            std::vector<InvAtom> inv{atoms[i]};
            int work = 0;
            if (contract_validate(t, inv, nullptr, nullptr, &work)) {
                r.claimed = true; r.verdict = "SAFE"; r.cert = contract_inv_cert(inv);
                r.cert_present = true; r.steps = validations + ce_used; r.checks = validations + ce_used;
                r.work = work_total + work + ce_used; r.status = "SOLVED";
                return r;
            }
            work_total += work;
        }
        EvalResult rr = contract_cegis(t, m, false, seed, budget - validations);
        rr.steps += validations + ce_used; rr.checks += validations + ce_used;
        rr.work += work_total + ce_used;
        return rr;
    }
    int rank_mode = 0;
    if (arm == ContractArm::ExhaustiveAtom) rank_mode = 0;
    else if (arm == ContractArm::RandomAtom) rank_mode = 1;
    else if (arm == ContractArm::HeuristicAtom) rank_mode = 2;
    else if (arm == ContractArm::LearnedAtom) rank_mode = 3;
    else if (arm == ContractArm::LearnedShuffled) rank_mode = 4;
    auto atoms = contract_rank_atoms(t, rank_mode, m, seed);
    int validations = 0, work_total = 0;
    for (int i = 0; i < static_cast<int>(atoms.size()) && validations < budget; ++i) {
        ++validations;
        std::vector<InvAtom> inv{atoms[i]};
        int work = 0;
        if (contract_validate(t, inv, nullptr, nullptr, &work)) {
            r.claimed = true;
            r.verdict = "SAFE";
            r.cert = contract_inv_cert(inv);
            r.cert_present = true;
            r.steps = validations + ce_used;
            r.checks = validations + ce_used;
            r.work = work_total + work + ce_used;
            r.status = "SOLVED";
            return r;
        }
        work_total += work;
    }
    r.claimed = false;
    r.verdict = "UNKNOWN";
    r.steps = validations + ce_used;
    r.checks = validations + ce_used;
    r.work = work_total + ce_used;
    r.status = validations >= budget ? "BUDGET" : "UNKNOWN";
    return r;
}

/* ====================================================================== */
/* SAST — finite-domain abstract interpretation soundness                   */
/* ====================================================================== */

namespace {
struct SastOut { int a, b; };

SastOut sast_run_ops(const SastTask& t, int x, int y) {
    int a = x, b = y;
    for (const auto& op : t.ops) {
        int nv = op.pa * a + op.pb * b + op.k;
        if (op.head == 0) a = nv;
        else b = nv;
    }
    return {a, b};
}

bool sast_assert_holds(const SastTask& t, int a, int b) {
    return t.assertion.a * a + t.assertion.b * b <= t.assertion.c;
}

bool sast_exact_impl(const SastTask& t, int* wx, int* wy) {
    for (int x = -2; x <= 2; ++x) {
        for (int y = -2; y <= 2; ++y) {
            SastOut o = sast_run_ops(t, x, y);
            if (!sast_assert_holds(t, o.a, o.b)) {
                if (wx) *wx = x;
                if (wy) *wy = y;
                return false;
            }
        }
    }
    return true;
}

bool sast_z3_impl(const SastTask& t) {
    try {
        z3::context ctx;
        z3::solver s(ctx);
        s.set("rlimit", 1000000u);
        z3::expr x = ctx.int_const("sx");
        z3::expr y = ctx.int_const("sy");
        s.add(x >= -2); s.add(x <= 2); s.add(y >= -2); s.add(y <= 2);
        z3::expr a = x, b = y;
        for (const auto& op : t.ops) {
            z3::expr nv = op.pa * a + op.pb * b + op.k;
            if (op.head == 0) a = nv; else b = nv;
        }
        s.add(t.assertion.a * a + t.assertion.b * b > t.assertion.c);
        auto r = s.check();
        if (r != z3::sat && r != z3::unsat) return false;
        bool unsafe = (r == z3::sat);
        bool exact_safe = sast_exact_impl(t, nullptr, nullptr);
        if (unsafe == exact_safe) return false;
        if (r == z3::sat) {
            /* Witness cross-checked by independent exhaustive execution. */
            int wx = 0, wy = 0;
            bool safe = sast_exact_impl(t, &wx, &wy);
            if (safe) return false;
            SastOut o = sast_run_ops(t, wx, wy);
            if (sast_assert_holds(t, o.a, o.b)) return false;
        }
        return true;
    } catch (...) { return false; }
}

struct Interval { int lo, hi; };
Interval iadd(Interval a, Interval b) { return {a.lo + b.lo, a.hi + b.hi}; }
Interval imul_const(Interval a, int c) {
    if (c >= 0) return {a.lo * c, a.hi * c};
    return {a.hi * c, a.lo * c};
}

bool box_implies_assert(const SastTask& t, Interval ai, Interval bi) {
    int maxv = 0;
    if (t.assertion.a > 0) maxv += t.assertion.a * ai.hi;
    else if (t.assertion.a < 0) maxv += t.assertion.a * ai.lo;
    if (t.assertion.b > 0) maxv += t.assertion.b * bi.hi;
    else if (t.assertion.b < 0) maxv += t.assertion.b * bi.lo;
    return maxv <= t.assertion.c;
}

std::vector<InvAtom> sast_template_preds() {
    static const std::vector<InvAtom> atoms = [] {
        std::vector<InvAtom> v;
        for (int a = -1; a <= 1; ++a)
            for (int b = -1; b <= 1; ++b) {
                if (a == 0 && b == 0) continue;
                for (int c = -16; c <= 16; ++c) v.push_back({a, b, c});
            }
        return v;
    }();
    return atoms;
}

struct PredResult {
    bool safe = false;
    bool alarm = false;
    std::vector<InvAtom> preds;
    int work = 0;
};

PredResult sast_predicate_ai(const SastTask& t) {
    PredResult out;
    const int B = 24;
    auto inV = [&](int a, int b) { return a >= -B && a <= B && b >= -B && b <= B; };
    /* initial abstract state: predicates true on all input points (-2..2)^2 */
    std::vector<InvAtom> state;
    for (const auto& p : sast_template_preds()) {
        bool ok = true;
        for (int x = -2; x <= 2 && ok; ++x)
            for (int y = -2; y <= 2 && ok; ++y)
                if (!(p.a * x + p.b * y <= p.c)) ok = false;
        if (ok) state.push_back(p);
    }
    for (const auto& op : t.ops) {
        std::vector<SastOut> succ;
        for (int a = -B; a <= B; ++a) {
            for (int b = -B; b <= B; ++b) {
                bool inC = true;
                for (const auto& p : state) if (!(p.a * a + p.b * b <= p.c)) { inC = false; break; }
                if (!inC) continue;
                ++out.work;
                int nv = op.pa * a + op.pb * b + op.k;
                SastOut ns = {op.head == 0 ? nv : a, op.head == 0 ? b : nv};
                if (!inV(ns.a, ns.b)) { out.alarm = true; return out; }
                succ.push_back(ns);
            }
        }
        if (succ.empty()) { out.alarm = true; return out; }
        std::vector<InvAtom> next;
        for (const auto& p : sast_template_preds()) {
            bool ok = true;
            for (const auto& s : succ) {
                ++out.work;
                if (!(p.a * s.a + p.b * s.b <= p.c)) { ok = false; break; }
            }
            if (ok) next.push_back(p);
        }
        state = next;
    }
    out.preds = state;
    if (state.empty()) { out.alarm = true; return out; }
    /* check C implies assertion: scan V members satisfying state */
    bool all_ok = true;
    for (int a = -B; a <= B && all_ok; ++a) {
        for (int b = -B; b <= B && all_ok; ++b) {
            bool inC = true;
            for (const auto& p : state) if (!(p.a * a + p.b * b <= p.c)) { inC = false; break; }
            if (!inC) continue;
            ++out.work;
            if (!sast_assert_holds(t, a, b)) all_ok = false;
        }
    }
    out.safe = all_ok;
    out.alarm = !all_ok;
    return out;
}

std::string sast_box_cert(Interval ai, Interval bi) {
    return "SAST_BOX " + std::to_string(ai.lo) + "," + std::to_string(ai.hi) + "," +
           std::to_string(bi.lo) + "," + std::to_string(bi.hi);
}

std::string sast_pred_cert(const std::vector<InvAtom>& preds) {
    std::ostringstream os;
    os << "SAST_PRED";
    for (const auto& p : preds) os << " " << p.a << "," << p.b << "," << p.c;
    return os.str();
}

bool sast_parse_ce(const SastTask& t, const std::string& cert, std::string& why) {
    std::istringstream is(cert);
    std::string tag; is >> tag;
    int x = 0, y = 0;
    if (!(is >> x >> y)) { why = "bad CE"; return false; }
    if (x < -2 || x > 2 || y < -2 || y > 2) { why = "witness out of input domain"; return false; }
    SastOut o = sast_run_ops(t, x, y);
    if (sast_assert_holds(t, o.a, o.b)) { why = "witness satisfies assertion"; return false; }
    return true;
}

bool validate_sast_cert_impl(const SastTask& t, const std::string& cert, std::string& why) {
    if (cert.rfind("SAST_CE", 0) == 0) return sast_parse_ce(t, cert, why);
    if (cert == "SMT_SAFE") {
        if (!sast_z3_impl(t)) { why = "z3 disagrees"; return false; }
        if (!sast_exact_impl(t, nullptr, nullptr)) { why = "unsafe task claimed SMT_SAFE"; return false; }
        return true;
    }
    if (cert.rfind("SAST_BOX", 0) == 0) {
        std::istringstream is(cert);
        std::string tag; is >> tag;
        int alo, ahi, blo, bhi;
        char c1, c2, c3;
        if (!(is >> alo >> c1 >> ahi >> c2 >> blo >> c3 >> bhi) || c1 != ',' || c2 != ',' || c3 != ',') {
            why = "bad box"; return false;
        }
        Interval ai{alo, ahi}, bi{blo, bhi};
        if (alo > ahi || blo > bhi) { why = "empty box"; return false; }
        for (int x = -2; x <= 2; ++x)
            for (int y = -2; y <= 2; ++y) {
                SastOut o = sast_run_ops(t, x, y);
                if (o.a < ai.lo || o.a > ai.hi || o.b < bi.lo || o.b > bi.hi) {
                    why = "box does not cover output"; return false;
                }
            }
        if (!box_implies_assert(t, ai, bi)) { why = "box does not imply assertion"; return false; }
        return true;
    }
    if (cert.rfind("SAST_PRED", 0) == 0) {
        std::istringstream is(cert);
        std::string tag; is >> tag;
        std::vector<InvAtom> preds;
        std::string tok;
        while (is >> tok) {
            auto c1 = tok.find(','), c2 = c1 == std::string::npos ? std::string::npos : tok.find(',', c1 + 1);
            if (c1 == std::string::npos || c2 == std::string::npos) { why = "bad pred"; return false; }
            InvAtom p{std::stoi(tok.substr(0, c1)), std::stoi(tok.substr(c1 + 1, c2 - c1 - 1)),
                      std::stoi(tok.substr(c2 + 1))};
            preds.push_back(p);
        }
        if (preds.empty()) { why = "empty preds"; return false; }
        auto inC = [&](int a, int b) {
            for (const auto& p : preds) if (!(p.a * a + p.b * b <= p.c)) return false;
            return true;
        };
        for (int x = -2; x <= 2; ++x)
            for (int y = -2; y <= 2; ++y) {
                SastOut o = sast_run_ops(t, x, y);
                if (!inC(o.a, o.b)) { why = "abstract set misses concrete output"; return false; }
            }
        const int B = 24;
        bool any = false;
        for (int a = -B; a <= B; ++a)
            for (int b = -B; b <= B; ++b) {
                if (!inC(a, b)) continue;
                any = true;
                if (!sast_assert_holds(t, a, b)) { why = "abstract set not within assertion"; return false; }
            }
        if (!any) { why = "empty abstract set"; return false; }
        return true;
    }
    why = "unknown certificate";
    return false;
}
} // namespace

SastTask make_sast_task(u64 seed, int index) {
    Rng rng(seed);
    bool want_safe = (index % 2) == 0;
    static const int normals[8][2] = {{1,0},{-1,0},{0,1},{0,-1},{1,1},{1,-1},{-1,1},{-1,-1}};
    for (int attempt = 0; attempt < 800; ++attempt) {
        SastTask t;
        int nops = rng.i(2, 3);
        for (int i = 0; i < nops; ++i) {
            SastOp op;
            op.head = rng.i(0, 1);
            op.pa = rng.i(-1, 1);
            op.pb = rng.i(-1, 1);
            op.k = rng.i(-2, 2);
            if (op.pa == 0 && op.pb == 0 && op.k == 0) op.pa = 1;
            t.ops.push_back(op);
        }
        /* ensure output values within [-12,12] to keep predicate universe valid */
        bool bounded = true;
        for (int x = -2; x <= 2 && bounded; ++x)
            for (int y = -2; y <= 2 && bounded; ++y) {
                SastOut o = sast_run_ops(t, x, y);
                if (std::abs(o.a) > 12 || std::abs(o.b) > 12) bounded = false;
            }
        if (!bounded) continue;
        int ni = rng.i(0, 7);
        t.assertion.a = normals[ni][0];
        t.assertion.b = normals[ni][1];
        t.assertion.c = rng.i(-4, 4);
        bool safe = sast_exact_impl(t, nullptr, nullptr);
        if (safe != want_safe) continue;
        /* avoid trivial always-true/false assertion by requiring mixed witness? */
        t.safe = safe;
        return t;
    }
    SastTask t;
    t.ops = {{0, 1, 0, 1}};
    t.assertion = {1, 0, 3};
    t.safe = sast_exact_impl(t, nullptr, nullptr);
    return t;
}

bool sast_truth(const SastTask& t, int* witness_x, int* witness_y) {
    return sast_exact_impl(t, witness_x, witness_y);
}
bool sast_z3_check(const SastTask& t) { return sast_z3_impl(t); }

bool validate_sast_certificate(const SastTask& t, const std::string& cert, std::string& why) {
    try { return validate_sast_cert_impl(t, cert, why); }
    catch (const std::exception& e) { why = e.what(); return false; }
}

EvalResult solve_sast(const SastTask& t, SastArm arm, u64 seed, int budget,
                      bool unsound_cutwire) {
    (void)seed;
    (void)budget;
    EvalResult r;
    r.oracle = sast_arm_is_oracle(arm);
    if (arm == SastArm::ExhaustiveOracle) {
        r.oracle = true;
        int wx = 0, wy = 0;
        bool safe = sast_exact_impl(t, &wx, &wy);
        r.claimed = true;
        r.verdict = safe ? "SAFE" : "UNSAFE";
        r.cert = safe ? "ORACLE" : ("SAST_CE " + std::to_string(wx) + " " + std::to_string(wy));
        r.cert_present = true;
        r.steps = 25;
        r.checks = 25;
        r.work = 25;
        r.status = "ORACLE";
        return r;
    }
    if (arm == SastArm::BmcZ3) {
        r.oracle = true;
        try {
            z3::context ctx;
            z3::solver s(ctx);
            s.set("rlimit", 1000000u);
            z3::expr x = ctx.int_const("sx");
            z3::expr y = ctx.int_const("sy");
            s.add(x >= -2); s.add(x <= 2); s.add(y >= -2); s.add(y <= 2);
            z3::expr a = x, b = y;
            for (const auto& op : t.ops) {
                z3::expr nv = op.pa * a + op.pb * b + op.k;
                if (op.head == 0) a = nv; else b = nv;
            }
            s.add(t.assertion.a * a + t.assertion.b * b > t.assertion.c);
            auto cr = s.check();
            r.claimed = true;
            r.steps = 1; r.checks = 1; r.work = 1;
            if (cr == z3::unsat) {
                r.verdict = "SAFE";
                r.cert = "SMT_SAFE";
                r.cert_present = true;
                r.status = "ORACLE";
            } else if (cr == z3::sat) {
                int wx = 0, wy = 0;
                bool safe = sast_exact_impl(t, &wx, &wy);
                if (safe) { r.claimed = false; r.verdict = "UNKNOWN"; r.status = "ERROR"; return r; }
                r.verdict = "UNSAFE";
                r.cert = "SAST_CE " + std::to_string(wx) + " " + std::to_string(wy);
                r.cert_present = true;
                r.status = "ORACLE";
            } else {
                r.claimed = false; r.verdict = "UNKNOWN"; r.status = "BUDGET";
            }
        } catch (...) { r.claimed = false; r.verdict = "UNKNOWN"; r.status = "ERROR"; }
        return r;
    }
    if (arm == SastArm::FuzzOnly) {
        for (int idx = 0; idx < 10; ++idx) {
            int x = -2 + (idx / 5), y = -2 + (idx % 5);
            SastOut o = sast_run_ops(t, x, y);
            if (!sast_assert_holds(t, o.a, o.b)) {
                r.claimed = true; r.verdict = "UNSAFE";
                r.cert = "SAST_CE " + std::to_string(x) + " " + std::to_string(y);
                r.cert_present = true;
                r.steps = idx + 1; r.checks = idx + 1; r.work = idx + 1; r.status = "SOLVED";
                return r;
            }
        }
        r.claimed = false; r.verdict = "UNKNOWN"; r.steps = 10; r.checks = 10; r.work = 10; r.status = "BUDGET";
        return r;
    }
    if (arm == SastArm::IntervalAI || arm == SastArm::Portfolio) {
        Interval ai{-2, 2}, bi{-2, 2};
        int work = 0;
        for (const auto& op : t.ops) {
            Interval na = iadd(iadd(imul_const(ai, op.pa), imul_const(bi, op.pb)), {op.k, op.k});
            ++work;
            if (op.head == 0) ai = na; else bi = na;
        }
        if (box_implies_assert(t, ai, bi)) {
            r.claimed = true; r.verdict = "SAFE";
            r.cert = sast_box_cert(ai, bi);
            r.cert_present = true;
            r.steps = work; r.checks = work; r.work = work; r.status = "SOLVED";
            return r;
        }
        if (unsound_cutwire) {
            /* deliberate unsound cutwire: claim SAFE with a box that does not
               imply the assertion or does not cover outputs (must be rejected) */
            r.claimed = true; r.verdict = "SAFE";
            r.cert = sast_box_cert({-24, 24}, {-24, 24});
            r.cert_present = true;
            r.steps = work; r.checks = work; r.work = work; r.status = "SOLVED";
            return r;
        }
        /* alarm: try concrete witnesses; if none, UNKNOWN */
        for (int x = -2; x <= 2; ++x)
            for (int y = -2; y <= 2; ++y) {
                SastOut o = sast_run_ops(t, x, y);
                if (!sast_assert_holds(t, o.a, o.b)) {
                    r.claimed = true; r.verdict = "UNSAFE";
                    r.cert = "SAST_CE " + std::to_string(x) + " " + std::to_string(y);
                    r.cert_present = true;
                    r.steps = work; r.checks = 25; r.work = work + 25; r.status = "SOLVED";
                    return r;
                }
            }
        if (arm == SastArm::Portfolio) {
            PredResult pr = sast_predicate_ai(t);
            work += pr.work;
            if (pr.safe) {
                r.claimed = true; r.verdict = "SAFE";
                r.cert = sast_pred_cert(pr.preds);
                r.cert_present = true;
                r.steps = work; r.checks = work; r.work = work; r.status = "SOLVED";
                return r;
            }
        }
        r.claimed = false; r.verdict = "UNKNOWN"; r.steps = work; r.checks = 25;
        r.work = work + 25; r.status = "UNKNOWN";
        return r;
    }
    if (arm == SastArm::RelationalAI) {
        PredResult pr = sast_predicate_ai(t);
        r.steps = pr.work; r.checks = pr.work; r.work = pr.work;
        if (pr.safe) {
            r.claimed = true; r.verdict = "SAFE";
            r.cert = sast_pred_cert(pr.preds);
            r.cert_present = true;
            r.status = "SOLVED";
            return r;
        }
        for (int x = -2; x <= 2; ++x)
            for (int y = -2; y <= 2; ++y) {
                SastOut o = sast_run_ops(t, x, y);
                if (!sast_assert_holds(t, o.a, o.b)) {
                    r.claimed = true; r.verdict = "UNSAFE";
                    r.cert = "SAST_CE " + std::to_string(x) + " " + std::to_string(y);
                    r.cert_present = true;
                    r.checks = 25; r.work = pr.work + 25; r.status = "SOLVED";
                    return r;
                }
            }
        r.claimed = false; r.verdict = "UNKNOWN"; r.status = "UNKNOWN";
        return r;
    }
    r.status = "UNKNOWN";
    return r;
}

/* ====================================================================== */
/* Arm names / oracle flags / enumeration                                  */
/* ====================================================================== */

const char* prop_arm_name(PropArm a) noexcept {
    switch (a) {
        case PropArm::ExhaustiveTT: return "exhaustive_tt";
        case PropArm::SmtOracle: return "smt_oracle";
        case PropArm::SystematicDPLL: return "systematic_dpll";
        case PropArm::RandomDPLL: return "random_dpll";
        case PropArm::HeuristicDPLL: return "heuristic_dpll";
        case PropArm::LearnedDPLLLinear: return "learned_dpll_linear";
        case PropArm::LearnedDPLLMLP: return "learned_dpll_mlp";
        case PropArm::LearnedShuffled: return "learned_shuffled_control";
        case PropArm::Portfolio: return "portfolio_dpll_smt";
    }
    return "unknown";
}
const char* equat_arm_name(EquatArm a) noexcept {
    switch (a) {
        case EquatArm::ExhaustiveTT: return "exhaustive_tt";
        case EquatArm::SmtOracle: return "smt_oracle";
        case EquatArm::BFS: return "bfs";
        case EquatArm::RandomSearch: return "random_search";
        case EquatArm::GreedyHeuristic: return "greedy_heuristic";
        case EquatArm::AStarStructural: return "astar_structural";
        case EquatArm::LearnedGreedy: return "learned_greedy";
        case EquatArm::LearnedShuffled: return "learned_shuffled_control";
        case EquatArm::BidirBFS: return "bidir_bfs";
        case EquatArm::Portfolio: return "portfolio_search_smt";
    }
    return "unknown";
}
const char* horn_arm_name(HornArm a) noexcept {
    switch (a) {
        case HornArm::ForwardExact: return "forward_exact";
        case HornArm::Z3Oracle: return "z3_oracle";
        case HornArm::BFSFull: return "bfs_full";
        case HornArm::RandomFull: return "random_full";
        case HornArm::HeuristicFull: return "heuristic_full";
        case HornArm::LearnedGuidanceFull: return "learned_guidance_full";
        case HornArm::LearnedPremise: return "learned_premise";
        case HornArm::RandomPremise: return "random_premise";
        case HornArm::HeuristicPremise: return "heuristic_premise";
        case HornArm::LearnedShuffled: return "learned_shuffled_control";
        case HornArm::OraclePremise: return "oracle_premise";
        case HornArm::Portfolio: return "portfolio";
    }
    return "unknown";
}
const char* lia_arm_name(LiaArm a) noexcept {
    switch (a) {
        case LiaArm::FmFull: return "fm_full";
        case LiaArm::SmtOracle: return "smt_oracle";
        case LiaArm::RandomSubset: return "random_subset";
        case LiaArm::HeuristicSubset: return "heuristic_subset";
        case LiaArm::LearnedSubset: return "learned_subset";
        case LiaArm::LearnedGuidedFm: return "learned_guided_fm";
        case LiaArm::LearnedShuffled: return "learned_shuffled_control";
        case LiaArm::OracleRelevantFm: return "oracle_relevant_fm";
        case LiaArm::Portfolio: return "portfolio";
    }
    return "unknown";
}
const char* type_arm_name(TypeArm a) noexcept {
    switch (a) {
        case TypeArm::BfsExact: return "bfs_exact";
        case TypeArm::Z3Oracle: return "z3_oracle";
        case TypeArm::BFSFull: return "bfs_full";
        case TypeArm::RandomFull: return "random_full";
        case TypeArm::HeuristicFull: return "heuristic_full";
        case TypeArm::LearnedGuidanceFull: return "learned_guidance_full";
        case TypeArm::LearnedShuffled: return "learned_shuffled_control";
        case TypeArm::Portfolio: return "portfolio";
    }
    return "unknown";
}
const char* contract_arm_name(ContractArm a) noexcept {
    switch (a) {
        case ContractArm::ExhaustiveOracle: return "exhaustive_oracle";
        case ContractArm::ExhaustiveAtom: return "exhaustive_atom";
        case ContractArm::RandomAtom: return "random_atom";
        case ContractArm::HeuristicAtom: return "heuristic_atom";
        case ContractArm::LearnedAtom: return "learned_atom";
        case ContractArm::LearnedShuffled: return "learned_shuffled_control";
        case ContractArm::CegisConjRepair: return "cegis_conj_repair";
        case ContractArm::LearnedCegis: return "learned_cegis";
        case ContractArm::Portfolio: return "portfolio";
    }
    return "unknown";
}
const char* sast_arm_name(SastArm a) noexcept {
    switch (a) {
        case SastArm::ExhaustiveOracle: return "exhaustive_oracle";
        case SastArm::IntervalAI: return "interval_ai";
        case SastArm::RelationalAI: return "relational_ai";
        case SastArm::FuzzOnly: return "fuzz_only";
        case SastArm::BmcZ3: return "bmc_z3";
        case SastArm::Portfolio: return "portfolio";
    }
    return "unknown";
}

bool prop_arm_is_oracle(PropArm a) noexcept { return a == PropArm::ExhaustiveTT || a == PropArm::SmtOracle; }
bool equat_arm_is_oracle(EquatArm a) noexcept { return a == EquatArm::ExhaustiveTT || a == EquatArm::SmtOracle; }
bool horn_arm_is_oracle(HornArm a) noexcept { return a == HornArm::ForwardExact || a == HornArm::Z3Oracle; }
bool lia_arm_is_oracle(LiaArm a) noexcept { return a == LiaArm::SmtOracle; }
bool type_arm_is_oracle(TypeArm a) noexcept { return a == TypeArm::BfsExact || a == TypeArm::Z3Oracle; }
bool contract_arm_is_oracle(ContractArm a) noexcept { return a == ContractArm::ExhaustiveOracle; }
bool sast_arm_is_oracle(SastArm a) noexcept { return a == SastArm::ExhaustiveOracle || a == SastArm::BmcZ3; }

std::vector<PropArm> all_prop_arms() {
    return {PropArm::ExhaustiveTT, PropArm::SmtOracle, PropArm::SystematicDPLL, PropArm::RandomDPLL,
            PropArm::HeuristicDPLL, PropArm::LearnedDPLLLinear, PropArm::LearnedDPLLMLP,
            PropArm::LearnedShuffled, PropArm::Portfolio};
}
std::vector<EquatArm> all_equat_arms() {
    return {EquatArm::ExhaustiveTT, EquatArm::SmtOracle, EquatArm::BFS, EquatArm::RandomSearch,
            EquatArm::GreedyHeuristic, EquatArm::AStarStructural, EquatArm::LearnedGreedy,
            EquatArm::LearnedShuffled, EquatArm::BidirBFS, EquatArm::Portfolio};
}
std::vector<HornArm> all_horn_arms() {
    return {HornArm::ForwardExact, HornArm::Z3Oracle, HornArm::BFSFull, HornArm::RandomFull,
            HornArm::HeuristicFull, HornArm::LearnedGuidanceFull, HornArm::LearnedPremise,
            HornArm::RandomPremise, HornArm::HeuristicPremise, HornArm::LearnedShuffled,
            HornArm::OraclePremise, HornArm::Portfolio};
}
std::vector<LiaArm> all_lia_arms() {
    return {LiaArm::FmFull, LiaArm::SmtOracle, LiaArm::RandomSubset, LiaArm::HeuristicSubset,
            LiaArm::LearnedSubset, LiaArm::LearnedGuidedFm, LiaArm::LearnedShuffled,
            LiaArm::OracleRelevantFm, LiaArm::Portfolio};
}
std::vector<TypeArm> all_type_arms() {
    return {TypeArm::BfsExact, TypeArm::Z3Oracle, TypeArm::BFSFull, TypeArm::RandomFull,
            TypeArm::HeuristicFull, TypeArm::LearnedGuidanceFull, TypeArm::LearnedShuffled,
            TypeArm::Portfolio};
}
std::vector<ContractArm> all_contract_arms() {
    return {ContractArm::ExhaustiveOracle, ContractArm::ExhaustiveAtom, ContractArm::RandomAtom,
            ContractArm::HeuristicAtom, ContractArm::LearnedAtom, ContractArm::LearnedShuffled,
            ContractArm::CegisConjRepair, ContractArm::LearnedCegis, ContractArm::Portfolio};
}
std::vector<SastArm> all_sast_arms() {
    return {SastArm::ExhaustiveOracle, SastArm::IntervalAI, SastArm::RelationalAI,
            SastArm::FuzzOnly, SastArm::BmcZ3, SastArm::Portfolio};
}
} // namespace cyber::frontier::p2formal
