/*
 * cyber::causal - structural causality, dynamical influence and time-series
 * causality. See include/cyber/causality.hpp for the contract.
 */

#include "cyber/causality.hpp"

#include "cyber/statistics.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::causal {

namespace {

constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();

/* Kahn topological sort over a parent list. Deterministic: the ready set is
 * ordered by node index (insertion order). Returns false on a cycle. */
bool kahn_order(const std::vector<std::vector<std::size_t>>& parents,
                std::vector<std::size_t>& order) {
    const std::size_t n = parents.size();
    std::vector<std::size_t> indegree(n, 0);
    for (std::size_t v = 0; v < n; ++v) indegree[v] = parents[v].size();

    std::set<std::size_t> ready;
    for (std::size_t v = 0; v < n; ++v) {
        if (indegree[v] == 0) ready.insert(v);
    }
    order.clear();
    order.reserve(n);

    std::vector<std::vector<std::size_t>> children(n);
    for (std::size_t v = 0; v < n; ++v) {
        for (const std::size_t p : parents[v]) children[p].push_back(v);
    }

    while (!ready.empty()) {
        const std::size_t v = *ready.begin();
        ready.erase(ready.begin());
        order.push_back(v);
        for (const std::size_t c : children[v]) {
            if (--indegree[c] == 0) ready.insert(c);
        }
    }
    return order.size() == n;
}

/* Fisher F CDF via the regularized incomplete beta:
 *   P(F <= f) = I_{d1 f / (d1 f + d2)}(d1/2, d2/2). */
double f_cdf(double f, double d1, double d2) {
    if (!(f >= 0.0) || !(d1 > 0.0) || !(d2 > 0.0)) return kNaN;
    if (!std::isfinite(f)) return 1.0;
    if (f == 0.0) return 0.0;
    const double x = d1 * f / (d1 * f + d2);
    return cyber::stats::detail::reg_incomplete_beta(0.5 * d1, 0.5 * d2, x);
}

/* OLS through the normal equations. Returns false on a singular system. */
bool ols(const std::vector<std::vector<double>>& rows,
         const std::vector<double>& y, std::vector<double>& beta,
         double& rss) {
    const std::size_t n = rows.size();
    if (n == 0) return false;
    const std::size_t k = rows[0].size();
    if (k == 0 || n <= k) return false;

    std::vector<double> xtx(k * k, 0.0);
    std::vector<double> xty(k, 0.0);
    for (std::size_t r = 0; r < n; ++r) {
        for (std::size_t a = 0; a < k; ++a) {
            xty[a] += rows[r][a] * y[r];
            for (std::size_t b = 0; b < k; ++b) {
                xtx[a * k + b] += rows[r][a] * rows[r][b];
            }
        }
    }
    const auto solve = cyber::science::lu_solve(xtx, xty, k);
    if (!solve.ok) return false;
    beta = solve.value;

    rss = 0.0;
    for (std::size_t r = 0; r < n; ++r) {
        double pred = 0.0;
        for (std::size_t a = 0; a < k; ++a) pred += rows[r][a] * beta[a];
        const double e = y[r] - pred;
        rss += e * e;
    }
    return std::isfinite(rss);
}

std::size_t bin_index(double x, double lo, double range, std::size_t bins) {
    if (!(range > 0.0)) return 0;
    double t = (x - lo) / range * static_cast<double>(bins);
    if (!(t > 0.0)) return 0;
    std::size_t idx = static_cast<std::size_t>(t);
    if (idx >= bins) idx = bins - 1;
    return idx;
}

} // namespace

/* ------------------------------------------------------------------ */
/* NODATA                                                             */
/* ------------------------------------------------------------------ */

const char* to_string(NoData code) noexcept {
    switch (code) {
        case NoData::None: return "none";
        case NoData::InvalidInput: return "invalid-input";
        case NoData::NotADag: return "not-a-dag";
        case NoData::UnknownNode: return "unknown-node";
        case NoData::DuplicateNode: return "duplicate-node";
        case NoData::Cycle: return "cycle";
        case NoData::Unidentifiable: return "unidentifiable";
        case NoData::Singular: return "singular";
        case NoData::InsufficientData: return "insufficient-data";
        case NoData::NonFinite: return "non-finite";
        case NoData::DimensionMismatch: return "dimension-mismatch";
    }
    return "unknown";
}

std::string nodata_reason(NoData code, const std::string& detail) {
    std::string reason = std::string("NODATA:") + to_string(code);
    if (!detail.empty()) reason += ":" + detail;
    return reason;
}

/* ------------------------------------------------------------------ */
/* Scm                                                                */
/* ------------------------------------------------------------------ */

bool Scm::add_node(
    std::string id, std::function<double(const std::map<std::string, double>&)> fn) {
    if (!fn || index_.find(id) != index_.end()) return false;
    const std::size_t idx = nodes_.size();
    index_.emplace(id, idx);
    parents_.emplace_back();
    children_.emplace_back();
    nodes_.push_back(ScmNode{std::move(id), std::move(fn)});
    return true;
}

bool Scm::reaches_cycle(std::size_t from, std::size_t to) const {
    if (from == to) return true;
    std::vector<char> seen(nodes_.size(), 0);
    std::vector<std::size_t> stack{from};
    seen[from] = 1;
    while (!stack.empty()) {
        const std::size_t v = stack.back();
        stack.pop_back();
        for (const std::size_t c : children_[v]) {
            if (c == to) return true;
            if (!seen[c]) {
                seen[c] = 1;
                stack.push_back(c);
            }
        }
    }
    return false;
}

bool Scm::add_edge(const std::string& parent, const std::string& child,
                   std::string* err) {
    const auto p = index_.find(parent);
    const auto c = index_.find(child);
    if (p == index_.end() || c == index_.end()) {
        if (err) *err = nodata_reason(NoData::UnknownNode, parent + "->" + child);
        return false;
    }
    const std::size_t pi = p->second;
    const std::size_t ci = c->second;
    if (pi == ci || reaches_cycle(ci, pi)) {
        if (err) *err = nodata_reason(NoData::Cycle, parent + "->" + child);
        return false;
    }
    if (std::find(children_[pi].begin(), children_[pi].end(), ci) !=
        children_[pi].end()) {
        return true; /* duplicate edge */
    }
    children_[pi].push_back(ci);
    parents_[ci].push_back(pi);
    return true;
}

bool Scm::has_node(const std::string& id) const {
    return index_.find(id) != index_.end();
}

std::size_t Scm::node_count() const { return nodes_.size(); }

std::vector<std::string> Scm::names(const std::vector<std::size_t>& idx) const {
    std::vector<std::string> out;
    out.reserve(idx.size());
    for (const std::size_t i : idx) out.push_back(nodes_[i].id);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

std::vector<std::string> Scm::node_ids() const {
    std::vector<std::string> out;
    out.reserve(nodes_.size());
    for (const ScmNode& n : nodes_) out.push_back(n.id);
    return out; /* insertion order */
}

bool Scm::is_valid_dag(std::string* err) const {
    std::vector<std::size_t> order;
    if (!kahn_order(parents_, order)) {
        if (err) *err = nodata_reason(NoData::NotADag);
        return false;
    }
    return true;
}

std::vector<std::string> Scm::topological_order(std::string* err) const {
    std::vector<std::size_t> order;
    if (!kahn_order(parents_, order)) {
        if (err) *err = nodata_reason(NoData::NotADag);
        return {};
    }
    std::vector<std::string> out;
    out.reserve(order.size());
    for (const std::size_t i : order) out.push_back(nodes_[i].id);
    return out;
}

std::vector<std::string> Scm::parents(const std::string& id) const {
    const auto it = index_.find(id);
    if (it == index_.end()) return {};
    return names(parents_[it->second]);
}

std::vector<std::string> Scm::ancestors(const std::string& id) const {
    const auto it = index_.find(id);
    if (it == index_.end()) return {};
    std::vector<char> seen(nodes_.size(), 0);
    std::vector<std::size_t> stack{it->second};
    seen[it->second] = 1;
    std::vector<std::size_t> found;
    while (!stack.empty()) {
        const std::size_t v = stack.back();
        stack.pop_back();
        for (const std::size_t p : parents_[v]) {
            if (!seen[p]) {
                seen[p] = 1;
                found.push_back(p);
                stack.push_back(p);
            }
        }
    }
    return names(found);
}

std::vector<std::string> Scm::descendants(const std::string& id) const {
    const auto it = index_.find(id);
    if (it == index_.end()) return {};
    std::vector<char> seen(nodes_.size(), 0);
    std::vector<std::size_t> stack{it->second};
    seen[it->second] = 1;
    std::vector<std::size_t> found;
    while (!stack.empty()) {
        const std::size_t v = stack.back();
        stack.pop_back();
        for (const std::size_t c : children_[v]) {
            if (!seen[c]) {
                seen[c] = 1;
                found.push_back(c);
                stack.push_back(c);
            }
        }
    }
    return names(found);
}

std::map<std::string, double> Scm::evaluate(
    const std::map<std::string, double>& exo) const {
    std::vector<std::size_t> order;
    if (!kahn_order(parents_, order)) return {};

    std::map<std::string, double> env = exo;
    try {
        for (const std::size_t i : order) {
            const ScmNode& node = nodes_[i];
            const double v = node.fn(env);
            if (!std::isfinite(v)) return {};
            env[node.id] = v;
        }
    } catch (...) {
        return {}; /* a mechanism asked for a missing exogenous value */
    }
    return env;
}

std::map<std::string, double> Scm::do_intervene(
    const std::map<std::string, double>& exo, const std::string& var,
    double value) const {
    const auto target = index_.find(var);
    if (target == index_.end()) {
        std::map<std::string, double> env = exo;
        env[var] = value;
        return evaluate(env);
    }
    if (!std::isfinite(value)) return {};

    std::vector<std::size_t> order;
    if (!kahn_order(parents_, order)) return {};

    std::map<std::string, double> env = exo;
    try {
        for (const std::size_t i : order) {
            const ScmNode& node = nodes_[i];
            const double v = (i == target->second) ? value : node.fn(env);
            if (!std::isfinite(v)) return {};
            env[node.id] = v;
        }
    } catch (...) {
        return {};
    }
    return env;
}

bool Scm::d_separated_impl(const std::vector<std::size_t>& x,
                           const std::vector<std::size_t>& y,
                           const std::vector<std::size_t>& z,
                           bool cut_outgoing_of_x) const {
    const std::size_t n = nodes_.size();
    if (x.empty() || y.empty()) return true;

    /* Effective parent lists (optionally with the treatment's outgoing edges
     * removed, which is the mutilated graph used by the backdoor criterion). */
    std::vector<std::vector<std::size_t>> par = parents_;
    if (cut_outgoing_of_x) {
        std::vector<char> is_x(n, 0);
        for (const std::size_t xi : x) is_x[xi] = 1;
        for (std::size_t v = 0; v < n; ++v) {
            auto& pv = par[v];
            pv.erase(std::remove_if(pv.begin(), pv.end(),
                                    [&](std::size_t p) { return is_x[p] != 0; }),
                     pv.end());
        }
    }

    /* Ancestral subgraph of X u Y u Z. */
    std::vector<char> inrel(n, 0);
    std::vector<std::size_t> stack;
    for (const std::size_t s : x) { inrel[s] = 1; stack.push_back(s); }
    for (const std::size_t s : y) { inrel[s] = 1; stack.push_back(s); }
    for (const std::size_t s : z) { inrel[s] = 1; stack.push_back(s); }
    while (!stack.empty()) {
        const std::size_t v = stack.back();
        stack.pop_back();
        for (const std::size_t p : par[v]) {
            if (!inrel[p]) {
                inrel[p] = 1;
                stack.push_back(p);
            }
        }
    }

    /* Moral graph: connect each node to its parents and marry co-parents. */
    std::vector<std::vector<char>> adj(n, std::vector<char>(n, 0));
    for (std::size_t v = 0; v < n; ++v) {
        if (!inrel[v]) continue;
        const auto& pv = par[v];
        for (std::size_t a = 0; a < pv.size(); ++a) {
            const std::size_t pa = pv[a];
            adj[v][pa] = adj[pa][v] = 1;
            for (std::size_t b = a + 1; b < pv.size(); ++b) {
                const std::size_t pb = pv[b];
                adj[pa][pb] = adj[pb][pa] = 1;
            }
        }
    }

    std::vector<char> blocked(n, 0);
    for (const std::size_t zi : z) blocked[zi] = 1;

    /* Connectivity from X to Y after deleting Z. */
    std::vector<char> seen(n, 0);
    std::vector<std::size_t> frontier;
    for (const std::size_t xi : x) {
        if (!blocked[xi] && !seen[xi]) {
            seen[xi] = 1;
            frontier.push_back(xi);
        }
    }
    std::vector<char> is_y(n, 0);
    for (const std::size_t yi : y) is_y[yi] = 1;

    while (!frontier.empty()) {
        const std::size_t v = frontier.back();
        frontier.pop_back();
        if (is_y[v]) return false; /* an open path: not d-separated */
        for (std::size_t w = 0; w < n; ++w) {
            if (adj[v][w] && !blocked[w] && !seen[w]) {
                seen[w] = 1;
                frontier.push_back(w);
            }
        }
    }
    return true;
}

bool Scm::d_separated(const std::vector<std::string>& x,
                      const std::vector<std::string>& y,
                      const std::vector<std::string>& z,
                      std::string* err) const {
    const auto lookup = [&](const std::string& id, std::size_t& out) {
        const auto it = index_.find(id);
        if (it == index_.end()) return false;
        out = it->second;
        return true;
    };
    std::vector<std::size_t> xi;
    std::vector<std::size_t> yi;
    std::vector<std::size_t> zi;
    for (const std::string& id : x) {
        std::size_t v = 0;
        if (!lookup(id, v)) { if (err) *err = nodata_reason(NoData::UnknownNode, id); return false; }
        xi.push_back(v);
    }
    for (const std::string& id : y) {
        std::size_t v = 0;
        if (!lookup(id, v)) { if (err) *err = nodata_reason(NoData::UnknownNode, id); return false; }
        yi.push_back(v);
    }
    for (const std::string& id : z) {
        std::size_t v = 0;
        if (!lookup(id, v)) { if (err) *err = nodata_reason(NoData::UnknownNode, id); return false; }
        zi.push_back(v);
    }
    return d_separated_impl(xi, yi, zi, false);
}

Scm::Backdoor Scm::backdoor_adjustment_set(const std::string& treatment,
                                           const std::string& outcome,
                                           std::size_t max_enumeration) const {
    Backdoor r;
    const auto t = index_.find(treatment);
    const auto o = index_.find(outcome);
    if (t == index_.end() || o == index_.end()) {
        r.code = NoData::UnknownNode;
        r.nodata_reason = nodata_reason(NoData::UnknownNode,
                                        t == index_.end() ? treatment : outcome);
        return r;
    }
    if (t->second == o->second) {
        r.code = NoData::InvalidInput;
        r.nodata_reason = nodata_reason(NoData::InvalidInput, "treatment==outcome");
        return r;
    }

    /* Descendants of the treatment may never be adjusted for. */
    std::vector<char> desc(nodes_.size(), 0);
    {
        std::vector<std::size_t> stack{t->second};
        desc[t->second] = 1;
        while (!stack.empty()) {
            const std::size_t v = stack.back();
            stack.pop_back();
            for (const std::size_t c : children_[v]) {
                if (!desc[c]) { desc[c] = 1; stack.push_back(c); }
            }
        }
    }

    std::vector<std::size_t> candidates;
    for (std::size_t v = 0; v < nodes_.size(); ++v) {
        if (v == t->second || v == o->second || desc[v]) continue;
        candidates.push_back(v);
    }

    const auto valid = [&](const std::vector<std::size_t>& z) {
        return d_separated_impl({t->second}, {o->second}, z, true);
    };
    const auto finish = [&](const std::vector<std::size_t>& z) {
        r.identifiable = true;
        r.adjustment_set = names(z);
        r.code = NoData::None;
        r.nodata_reason.clear();
        return r;
    };

    const std::size_t cap = std::min<std::size_t>(max_enumeration, 20);
    if (candidates.size() <= cap) {
        const std::size_t m = candidates.size();
        const std::uint64_t total = (m >= 63) ? 0 : (std::uint64_t{1} << m);
        for (std::size_t size = 0; size <= m; ++size) {
            for (std::uint64_t mask = 0; mask < total; ++mask) {
                if (static_cast<std::size_t>(__builtin_popcountll(mask)) != size) continue;
                std::vector<std::size_t> z;
                for (std::size_t b = 0; b < m; ++b) {
                    if (mask & (std::uint64_t{1} << b)) z.push_back(candidates[b]);
                }
                if (valid(z)) return finish(z);
            }
        }
    } else {
        /* Greedy fallback: the full candidate pool, then one pass of removal. */
        std::vector<std::size_t> z = candidates;
        if (valid(z)) {
            for (std::size_t i = 0; i < z.size();) {
                std::vector<std::size_t> trial = z;
                trial.erase(trial.begin() + static_cast<std::ptrdiff_t>(i));
                if (valid(trial)) {
                    z = trial;
                } else {
                    ++i;
                }
            }
            return finish(z);
        }
    }

    r.code = NoData::Unidentifiable;
    r.nodata_reason = nodata_reason(NoData::Unidentifiable,
                                    "no valid backdoor set for " + treatment +
                                        "->" + outcome);
    return r;
}

Scm::Counterfactual Scm::counterfactual(
    const std::map<std::string, double>& observation, const std::string& var,
    double value) const {
    Counterfactual r;
    std::vector<std::size_t> order;
    if (!kahn_order(parents_, order)) {
        r.code = NoData::NotADag;
        r.nodata_reason = nodata_reason(NoData::NotADag);
        return r;
    }
    for (const ScmNode& n : nodes_) {
        const auto it = observation.find(n.id);
        if (it == observation.end() || !std::isfinite(it->second)) {
            r.code = NoData::InsufficientData;
            r.nodata_reason = nodata_reason(NoData::InsufficientData, n.id);
            return r;
        }
    }

    /* Abduction: infer the additive exogenous residual of every node. */
    std::map<std::string, double> env = observation;
    try {
        for (const std::size_t i : order) {
            const ScmNode& node = nodes_[i];
            const double f = node.fn(env);
            const double u = observation.at(node.id) - f;
            if (!std::isfinite(u)) {
                r.code = NoData::NonFinite;
                r.nodata_reason = nodata_reason(NoData::NonFinite, node.id);
                return r;
            }
            r.noise[node.id] = u;
        }
    } catch (...) {
        r.code = NoData::InsufficientData;
        r.nodata_reason = nodata_reason(NoData::InsufficientData, "mechanism");
        return r;
    }

    /* Action + prediction. */
    env = observation;
    env[var] = value;
    try {
        for (const std::size_t i : order) {
            const ScmNode& node = nodes_[i];
            if (node.id == var) {
                env[node.id] = value;
                continue;
            }
            const double v = node.fn(env) + r.noise[node.id];
            if (!std::isfinite(v)) {
                r.code = NoData::NonFinite;
                r.nodata_reason = nodata_reason(NoData::NonFinite, node.id);
                return r;
            }
            env[node.id] = v;
        }
    } catch (...) {
        r.code = NoData::InsufficientData;
        r.nodata_reason = nodata_reason(NoData::InsufficientData, "mechanism");
        return r;
    }

    r.world = env;
    r.ok = true;
    return r;
}

/* ------------------------------------------------------------------ */
/* Dynamical causality                                                */
/* ------------------------------------------------------------------ */

InfluenceGraph influence_graph(const Derivative& derivative,
                               const science::Vec& state, double step,
                               double tol) {
    InfluenceGraph g;
    if (!derivative || state.empty()) {
        g.code = NoData::InvalidInput;
        g.nodata_reason = nodata_reason(NoData::InvalidInput);
        return g;
    }
    if (!(step > 0.0) || !(tol >= 0.0) || !std::isfinite(step) ||
        !std::isfinite(tol)) {
        g.code = NoData::InvalidInput;
        g.nodata_reason = nodata_reason(NoData::InvalidInput, "step/tol");
        return g;
    }
    const std::size_t n = state.size();
    const science::Vec f0 = derivative(state);
    if (f0.size() != n) {
        g.code = NoData::DimensionMismatch;
        g.nodata_reason = nodata_reason(NoData::DimensionMismatch, "derivative");
        return g;
    }

    g.n = n;
    g.step = step;
    g.tol = tol;
    g.jacobian.assign(n * n, 0.0);
    g.parents_of.assign(n, {});

    for (std::size_t j = 0; j < n; ++j) {
        const double h = step * (1.0 + std::abs(state[j]));
        science::Vec xp = state;
        science::Vec xm = state;
        xp[j] += h;
        xm[j] -= h;
        const science::Vec fp = derivative(xp);
        const science::Vec fm = derivative(xm);
        if (fp.size() != n || fm.size() != n) {
            g.code = NoData::DimensionMismatch;
            g.nodata_reason = nodata_reason(NoData::DimensionMismatch, "derivative");
            return g;
        }
        for (std::size_t i = 0; i < n; ++i) {
            const double jij = (fp[i] - fm[i]) / (2.0 * h);
            if (!std::isfinite(jij)) {
                g.code = NoData::NonFinite;
                g.nodata_reason = nodata_reason(NoData::NonFinite, "jacobian");
                return g;
            }
            g.jacobian[i * n + j] = jij;
        }
    }

    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j < n; ++j) {
            if (std::abs(g.jacobian[i * n + j]) > tol) {
                g.edges.emplace_back(j, i);
                g.parents_of[i].push_back(j);
            }
        }
    }
    g.ok = true;
    return g;
}

LightConeReport check_light_cone(const InfluenceGraph& influence,
                                 const science::Vec& positions,
                                 double max_signal_speed, double dt) {
    LightConeReport r;
    if (!influence.ok) {
        r.code = influence.code;
        r.nodata_reason = influence.nodata_reason;
        r.verdict = influence.nodata_reason;
        return r;
    }
    if (positions.size() != influence.n) {
        r.code = NoData::DimensionMismatch;
        r.nodata_reason = nodata_reason(NoData::DimensionMismatch, "positions");
        r.verdict = r.nodata_reason;
        return r;
    }
    if (!std::isfinite(max_signal_speed) || max_signal_speed < 0.0 ||
        !std::isfinite(dt) || dt <= 0.0) {
        r.code = NoData::InvalidInput;
        r.nodata_reason = nodata_reason(NoData::InvalidInput, "speed/dt");
        r.verdict = r.nodata_reason;
        return r;
    }
    for (const double p : positions) {
        if (!std::isfinite(p)) {
            r.code = NoData::NonFinite;
            r.nodata_reason = nodata_reason(NoData::NonFinite, "positions");
            r.verdict = r.nodata_reason;
            return r;
        }
    }

    r.max_speed = max_signal_speed;
    r.dt = dt;
    r.max_range = max_signal_speed * dt;
    r.checked_edges = influence.edges.size();
    for (const auto& [j, i] : influence.edges) {
        const double distance = std::abs(positions[i] - positions[j]);
        const double excess = distance - r.max_range;
        if (excess > 1e-12) {
            r.violating_edges.emplace_back(j, i);
            r.worst_excess = std::max(r.worst_excess, excess);
        }
    }
    r.violation = !r.violating_edges.empty();
    r.verdict = r.violation ? "RED:causality-violation" : "CONSISTENT-WITHIN-CONE";
    r.ok = true;
    return r;
}

/* ------------------------------------------------------------------ */
/* Time-series causality                                              */
/* ------------------------------------------------------------------ */

GrangerResult granger_cause(const std::vector<science::Vec>& series,
                            std::size_t cause, std::size_t effect,
                            std::size_t lag, double alpha) {
    GrangerResult r;
    r.cause = cause;
    r.effect = effect;
    r.lag = lag;

    if (series.empty() || lag == 0 || !(alpha > 0.0 && alpha < 1.0)) {
        r.code = NoData::InvalidInput;
        r.nodata_reason = nodata_reason(NoData::InvalidInput);
        return r;
    }
    const std::size_t nvars = series.size();
    if (cause >= nvars || effect >= nvars) {
        r.code = NoData::InvalidInput;
        r.nodata_reason = nodata_reason(NoData::InvalidInput, "variable index");
        return r;
    }
    const std::size_t T = series[0].size();
    for (const science::Vec& s : series) {
        if (s.size() != T) {
            r.code = NoData::DimensionMismatch;
            r.nodata_reason = nodata_reason(NoData::DimensionMismatch, "series length");
            return r;
        }
        for (const double v : s) {
            if (!std::isfinite(v)) {
                r.code = NoData::NonFinite;
                r.nodata_reason = nodata_reason(NoData::NonFinite);
                return r;
            }
        }
    }
    if (T <= lag + 1) {
        r.code = NoData::InsufficientData;
        r.nodata_reason = nodata_reason(NoData::InsufficientData);
        return r;
    }

    const std::size_t nobs = T - lag;
    const std::size_t ku = 1 + lag * nvars;
    if (nobs <= ku) {
        r.code = NoData::InsufficientData;
        r.nodata_reason = nodata_reason(NoData::InsufficientData, "nobs<=k");
        return r;
    }

    std::vector<std::vector<double>> rows_u;
    std::vector<std::vector<double>> rows_r;
    std::vector<double> y;
    rows_u.reserve(nobs);
    rows_r.reserve(nobs);
    y.reserve(nobs);
    for (std::size_t t = lag; t < T; ++t) {
        std::vector<double> ru{1.0};
        std::vector<double> rr{1.0};
        for (std::size_t v = 0; v < nvars; ++v) {
            for (std::size_t l = 1; l <= lag; ++l) {
                ru.push_back(series[v][t - l]);
                if (v != cause) rr.push_back(series[v][t - l]);
            }
        }
        rows_u.push_back(std::move(ru));
        rows_r.push_back(std::move(rr));
        y.push_back(series[effect][t]);
    }

    std::vector<double> beta_u;
    std::vector<double> beta_r;
    double rss_u = 0.0;
    double rss_r = 0.0;
    if (!ols(rows_u, y, beta_u, rss_u) || !ols(rows_r, y, beta_r, rss_r)) {
        r.code = NoData::Singular;
        r.nodata_reason = nodata_reason(NoData::Singular, "normal equations");
        return r;
    }

    r.nobs = nobs;
    r.rss_unrestricted = rss_u;
    r.rss_restricted = rss_r;

    const double q = static_cast<double>(lag);
    const double df2 = static_cast<double>(nobs - ku);
    if (rss_u <= 0.0) {
        if (rss_r > 0.0) {
            r.f_stat = std::numeric_limits<double>::infinity();
            r.p_value = 0.0;
        } else {
            r.f_stat = 0.0;
            r.p_value = 1.0;
        }
    } else {
        double f = ((rss_r - rss_u) / q) / (rss_u / df2);
        if (!(f > 0.0)) f = 0.0;
        r.f_stat = f;
        const double cdf = f_cdf(f, q, df2);
        r.p_value = std::isfinite(cdf) ? std::max(0.0, std::min(1.0, 1.0 - cdf))
                                       : kNaN;
    }
    if (!std::isfinite(r.p_value)) {
        r.code = NoData::NonFinite;
        r.nodata_reason = nodata_reason(NoData::NonFinite, "p-value");
        return r;
    }
    r.detected = r.p_value < alpha;
    r.ok = true;
    return r;
}

TransferEntropy transfer_entropy(const science::Vec& source,
                                 const science::Vec& target,
                                 std::size_t bins, std::size_t lag) {
    TransferEntropy r;
    r.bins = bins;
    r.lag = lag;
    if (source.size() != target.size() || bins < 2 || lag == 0 ||
        source.size() <= lag + 1) {
        r.code = NoData::InvalidInput;
        r.nodata_reason = nodata_reason(NoData::InvalidInput);
        return r;
    }
    const std::size_t T = source.size();
    for (std::size_t t = 0; t < T; ++t) {
        if (!std::isfinite(source[t]) || !std::isfinite(target[t])) {
            r.code = NoData::NonFinite;
            r.nodata_reason = nodata_reason(NoData::NonFinite);
            return r;
        }
    }

    const auto [slo, shi] = std::minmax_element(source.begin(), source.end());
    const auto [tlo, thi] = std::minmax_element(target.begin(), target.end());
    const double srange = *shi - *slo;
    const double trange = *thi - *tlo;

    const std::size_t N = T - lag;
    const std::size_t cells = bins * bins * bins;
    std::vector<std::size_t> c3(cells, 0);
    std::vector<std::size_t> c_ab(bins * bins, 0); /* (y_t, y_prev) */
    std::vector<std::size_t> c_bc(bins * bins, 0); /* (y_prev, x_prev) */
    std::vector<std::size_t> c_b(bins, 0);         /* y_prev */

    for (std::size_t t = lag; t < T; ++t) {
        const std::size_t a = bin_index(target[t], *tlo, trange, bins);
        const std::size_t b = bin_index(target[t - lag], *tlo, trange, bins);
        const std::size_t c = bin_index(source[t - lag], *slo, srange, bins);
        ++c3[a * bins * bins + b * bins + c];
        ++c_ab[a * bins + b];
        ++c_bc[b * bins + c];
        ++c_b[b];
    }

    const double Nd = static_cast<double>(N);
    double te = 0.0;
    for (std::size_t a = 0; a < bins; ++a) {
        for (std::size_t b = 0; b < bins; ++b) {
            for (std::size_t c = 0; c < bins; ++c) {
                const std::size_t n3 = c3[a * bins * bins + b * bins + c];
                if (n3 == 0) continue;
                const std::size_t nab = c_ab[a * bins + b];
                const std::size_t nbc = c_bc[b * bins + c];
                const std::size_t nb = c_b[b];
                if (nab == 0 || nbc == 0 || nb == 0) continue;
                te += (static_cast<double>(n3) / Nd) *
                      std::log2((static_cast<double>(n3) * static_cast<double>(nb)) /
                                (static_cast<double>(nab) * static_cast<double>(nbc)));
            }
        }
    }

    const auto occupied = [](const std::vector<std::size_t>& c) {
        std::size_t m = 0;
        for (const std::size_t v : c) if (v > 0) ++m;
        return m;
    };
    const std::size_t m_abc = occupied(c3);
    const std::size_t m_ab = occupied(c_ab);
    const std::size_t m_bc = occupied(c_bc);
    const std::size_t m_b = occupied(c_b);
    const double correction =
        (static_cast<double>(m_ab) - static_cast<double>(m_b) -
         static_cast<double>(m_abc) + static_cast<double>(m_bc)) /
        (2.0 * Nd);

    r.samples = N;
    r.te_plugin = te;
    r.bias_correction = correction;
    r.te_bits = te + correction;
    r.ok = true;
    return r;
}

/* ================================================================== */
/* U04 - exact-rational Pearl do-calculus (Plan 30 §6.4)              */
/* ================================================================== */

namespace {

using i128 = __int128_t;

std::optional<ExactRational> normalize128(i128 n, i128 d) {
    if (d == 0) return std::nullopt;
    if (d < 0) {
        n = -n;
        d = -d;
    }
    i128 a = n < 0 ? -n : n;
    i128 b = d;
    while (b != 0) {
        const i128 t = a % b;
        a = b;
        b = t;
    }
    const i128 g = (a == 0) ? 1 : a;
    n /= g;
    d /= g;
    constexpr i128 kMin = std::numeric_limits<std::int64_t>::min();
    constexpr i128 kMax = std::numeric_limits<std::int64_t>::max();
    if (n < kMin || n > kMax || d < 1 || d > kMax) return std::nullopt;
    return ExactRational{static_cast<std::int64_t>(n), static_cast<std::int64_t>(d)};
}

std::string edge_key(std::string_view from, std::string_view to) {
    if (to < from) std::swap(from, to);
    return std::string(from) + "<->" + std::string(to);
}

/* Validates the graph shape and the latent declaration ledger. */
CausalRefusal validate_graph(const CausalGraph& graph, std::string& detail) {
    std::string err;
    if (!graph.acyclic(&err)) {
        detail = err.empty() ? "directed cycle" : err;
        return CausalRefusal::GraphCycle;
    }
    for (const std::string& id : graph.variable_ids()) {
        const CausalVariable* v = graph.variable(id);
        if (v != nullptr && v->kind == CausalNodeKind::Latent &&
            !graph.is_latent_declared(id)) {
            detail = "latent node not declared: " + id;
            return CausalRefusal::LatentConfounderUndeclared;
        }
    }
    for (const CausalEdge& e : graph.edges()) {
        if (e.kind != CausalEdgeKind::Bidirected) continue;
        const CausalVariable* a = graph.variable(e.from);
        const CausalVariable* b = graph.variable(e.to);
        const bool latent_node = (a && a->kind == CausalNodeKind::Latent) ||
                                 (b && b->kind == CausalNodeKind::Latent);
        if (!latent_node && !graph.is_latent_declared(edge_key(e.from, e.to))) {
            detail = "latent confounder not declared: " + edge_key(e.from, e.to);
            return CausalRefusal::LatentConfounderUndeclared;
        }
    }
    return CausalRefusal::Ok;
}

/* Kahn order over the directed edges of a causal graph. */
bool causal_topological_order(const CausalGraph& graph, std::vector<std::string>& order) {
    const std::vector<std::string> ids = graph.variable_ids();
    std::map<std::string, std::size_t> index;
    for (std::size_t i = 0; i < ids.size(); ++i) index.emplace(ids[i], i);
    std::vector<std::size_t> indegree(ids.size(), 0);
    std::vector<std::vector<std::size_t>> children(ids.size());
    for (const CausalEdge& e : graph.edges()) {
        if (e.kind != CausalEdgeKind::Directed) continue;
        const auto a = index.find(e.from);
        const auto b = index.find(e.to);
        if (a == index.end() || b == index.end()) continue;
        children[a->second].push_back(b->second);
        ++indegree[b->second];
    }
    std::set<std::size_t> ready;
    for (std::size_t i = 0; i < ids.size(); ++i) {
        if (indegree[i] == 0) ready.insert(i);
    }
    order.clear();
    while (!ready.empty()) {
        const std::size_t v = *ready.begin();
        ready.erase(ready.begin());
        order.push_back(ids[v]);
        for (const std::size_t c : children[v]) {
            if (--indegree[c] == 0) ready.insert(c);
        }
    }
    return order.size() == ids.size();
}

bool node_in(const std::vector<std::string>& set, std::string_view id) {
    return std::find(set.begin(), set.end(), id) != set.end();
}

void sort_unique(std::vector<std::string>& v) {
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
}

} // namespace

const char* to_string(CausalRefusal code) noexcept {
    switch (code) {
        case CausalRefusal::Ok: return "OK";
        case CausalRefusal::VariableIllDefined: return "VARIABLE_ILL_DEFINED";
        case CausalRefusal::GraphCycle: return "GRAPH_CYCLE";
        case CausalRefusal::EdgeUndefined: return "EDGE_UNDEFINED";
        case CausalRefusal::LatentConfounderUndeclared: return "LATENT_CONFOUNDER_UNDECLARED";
        case CausalRefusal::CausalModelUnidentified: return "CAUSAL_MODEL_UNIDENTIFIED";
        case CausalRefusal::AssumptionMissing: return "ASSUMPTION_MISSING";
        case CausalRefusal::CausalClaimUnsupported: return "CAUSAL_CLAIM_UNSUPPORTED";
        case CausalRefusal::CounterfactualUngrounded: return "COUNTERFACTUAL_UNGROUNDED";
        case CausalRefusal::NonManipulable: return "NON_MANIPULABLE";
        case CausalRefusal::IllPosedEstimand: return "ILL_POSED_ESTIMAND";
        case CausalRefusal::InstrumentInvalid: return "INSTRUMENT_INVALID";
        case CausalRefusal::MediationCrossWorldUnsupported:
            return "MEDIATION_CROSS_WORLD_UNSUPPORTED";
        case CausalRefusal::PrecisionUnsupported: return "PRECISION_UNSUPPORTED";
        case CausalRefusal::RecordUnavailable: return "RECORD_UNAVAILABLE";
        case CausalRefusal::ModelUndefined: return "MODEL_UNDEFINED";
    }
    return "MODEL_UNDEFINED";
}

const std::array<CausalRefusal, kCausalRefusalCodeCount>& causal_refusal_codes() {
    static const std::array<CausalRefusal, kCausalRefusalCodeCount> codes{
        CausalRefusal::VariableIllDefined,
        CausalRefusal::GraphCycle,
        CausalRefusal::EdgeUndefined,
        CausalRefusal::LatentConfounderUndeclared,
        CausalRefusal::CausalModelUnidentified,
        CausalRefusal::AssumptionMissing,
        CausalRefusal::CausalClaimUnsupported,
        CausalRefusal::CounterfactualUngrounded,
        CausalRefusal::NonManipulable,
        CausalRefusal::IllPosedEstimand,
        CausalRefusal::InstrumentInvalid,
        CausalRefusal::MediationCrossWorldUnsupported,
        CausalRefusal::PrecisionUnsupported,
        CausalRefusal::RecordUnavailable,
        CausalRefusal::ModelUndefined,
    };
    return codes;
}

/* ---------------- Exact rational ---------------- */

ExactRational ExactRational::make(std::int64_t num, std::int64_t den) {
    if (den == 0 || num == std::numeric_limits<std::int64_t>::min() ||
        den == std::numeric_limits<std::int64_t>::min()) {
        return ExactRational{0, 0}; /* typed invalid */
    }
    if (den < 0) {
        num = -num;
        den = -den;
    }
    std::int64_t a = num < 0 ? -num : num;
    std::int64_t b = den;
    while (b != 0) {
        const std::int64_t t = a % b;
        a = b;
        b = t;
    }
    const std::int64_t g = (a == 0) ? 1 : a;
    return ExactRational{num / g, den / g};
}

bool operator==(const ExactRational& a, const ExactRational& b) noexcept {
    return a.num == b.num && a.den == b.den;
}

bool operator!=(const ExactRational& a, const ExactRational& b) noexcept { return !(a == b); }

bool operator<(const ExactRational& a, const ExactRational& b) noexcept {
    return static_cast<i128>(a.num) * b.den < static_cast<i128>(b.num) * a.den;
}

std::string to_string(const ExactRational& value) {
    if (!value.valid()) return "NODATA:precision-unsupported";
    if (value.den == 1) return std::to_string(value.num);
    return std::to_string(value.num) + "/" + std::to_string(value.den);
}

std::optional<ExactRational> rat_add(const ExactRational& a, const ExactRational& b) {
    if (!a.valid() || !b.valid()) return std::nullopt;
    /* Each product of two int64 values is at most (2^63-1)^2, so the sum is
     * provably inside signed 128-bit; the explicit check enforces that bound
     * and refuses rather than wraps if the representation ever widens. */
    const i128 p1 = static_cast<i128>(a.num) * b.den;
    const i128 p2 = static_cast<i128>(b.num) * a.den;
    i128 sum = 0;
    if (__builtin_add_overflow(p1, p2, &sum)) return std::nullopt;
    return normalize128(sum, static_cast<i128>(a.den) * b.den);
}

std::optional<ExactRational> rat_sub(const ExactRational& a, const ExactRational& b) {
    if (!a.valid() || !b.valid()) return std::nullopt;
    const i128 p1 = static_cast<i128>(a.num) * b.den;
    const i128 p2 = static_cast<i128>(b.num) * a.den;
    i128 diff = 0;
    if (__builtin_sub_overflow(p1, p2, &diff)) return std::nullopt;
    return normalize128(diff, static_cast<i128>(a.den) * b.den);
}

std::optional<ExactRational> rat_mul(const ExactRational& a, const ExactRational& b) {
    if (!a.valid() || !b.valid()) return std::nullopt;
    return normalize128(static_cast<i128>(a.num) * b.num,
                        static_cast<i128>(a.den) * b.den);
}

std::optional<ExactRational> rat_div(const ExactRational& a, const ExactRational& b) {
    if (!a.valid() || !b.valid() || b.num == 0) return std::nullopt;
    return normalize128(static_cast<i128>(a.num) * b.den,
                        static_cast<i128>(a.den) * b.num);
}

const char* to_string(CausalNodeKind kind) noexcept {
    switch (kind) {
        case CausalNodeKind::Observed: return "observed";
        case CausalNodeKind::Latent: return "latent";
        case CausalNodeKind::Selection: return "selection";
    }
    return "observed";
}

const char* to_string(CausalEdgeKind kind) noexcept {
    switch (kind) {
        case CausalEdgeKind::Directed: return "directed";
        case CausalEdgeKind::Bidirected: return "bidirected";
        case CausalEdgeKind::Selection: return "selection";
    }
    return "directed";
}

/* ---------------- CausalGraph ---------------- */

bool CausalGraph::add_variable(CausalVariable var, std::string* err) {
    if (var.id.empty()) {
        if (err) *err = "empty variable id";
        return false;
    }
    if (variable(var.id) != nullptr) {
        if (err) *err = "duplicate variable: " + var.id;
        return false;
    }
    variables_.push_back(std::move(var));
    return true;
}

bool CausalGraph::add_edge(CausalEdge edge, std::string* err) {
    if (variable(edge.from) == nullptr || variable(edge.to) == nullptr) {
        if (err) *err = "edge endpoint undefined: " + edge.from + " -> " + edge.to;
        return false;
    }
    if (edge.from == edge.to) {
        if (err) *err = "self edge: " + edge.from;
        return false;
    }
    if (!edge.coefficient.valid()) {
        if (err) *err = "edge coefficient invalid";
        return false;
    }
    for (const CausalEdge& existing : edges_) {
        if (existing.from == edge.from && existing.to == edge.to &&
            existing.kind == edge.kind) {
            return true; /* duplicate edge is a no-op */
        }
    }
    edges_.push_back(std::move(edge));
    return true;
}

bool CausalGraph::declare_latent(std::string id) {
    if (std::find(declared_latents_.begin(), declared_latents_.end(), id) !=
        declared_latents_.end()) {
        return true;
    }
    declared_latents_.push_back(std::move(id));
    return true;
}

bool CausalGraph::is_latent_declared(std::string_view id) const {
    return std::find(declared_latents_.begin(), declared_latents_.end(), id) !=
           declared_latents_.end();
}

std::size_t CausalGraph::index_of(std::string_view id) const {
    for (std::size_t i = 0; i < variables_.size(); ++i) {
        if (variables_[i].id == id) return i;
    }
    return variables_.size();
}

const CausalVariable* CausalGraph::variable(std::string_view id) const {
    for (const CausalVariable& v : variables_) {
        if (v.id == id) return &v;
    }
    return nullptr;
}

std::vector<std::string> CausalGraph::variable_ids() const {
    std::vector<std::string> out;
    out.reserve(variables_.size());
    for (const CausalVariable& v : variables_) out.push_back(v.id);
    return out;
}

std::vector<std::string> CausalGraph::observed_ids() const {
    std::vector<std::string> out;
    for (const CausalVariable& v : variables_) {
        if (v.kind == CausalNodeKind::Observed) out.push_back(v.id);
    }
    sort_unique(out);
    return out;
}

bool CausalGraph::has_directed_edge(std::string_view from, std::string_view to) const {
    for (const CausalEdge& e : edges_) {
        if (e.kind == CausalEdgeKind::Directed && e.from == from && e.to == to) return true;
    }
    return false;
}

std::vector<std::string> CausalGraph::parents(std::string_view id) const {
    std::vector<std::string> out;
    for (const CausalEdge& e : edges_) {
        if (e.kind == CausalEdgeKind::Directed && e.to == id) out.push_back(e.from);
    }
    sort_unique(out);
    return out;
}

std::vector<std::string> CausalGraph::children(std::string_view id) const {
    std::vector<std::string> out;
    for (const CausalEdge& e : edges_) {
        if (e.kind == CausalEdgeKind::Directed && e.from == id) out.push_back(e.to);
    }
    sort_unique(out);
    return out;
}

std::vector<std::string> CausalGraph::ancestors(std::string_view id) const {
    std::vector<std::string> out;
    std::vector<std::string> stack{std::string(id)};
    std::set<std::string> seen{std::string(id)};
    while (!stack.empty()) {
        const std::string v = stack.back();
        stack.pop_back();
        for (const CausalEdge& e : edges_) {
            if (e.kind != CausalEdgeKind::Directed || e.to != v) continue;
            if (seen.insert(e.from).second) {
                out.push_back(e.from);
                stack.push_back(e.from);
            }
        }
    }
    sort_unique(out);
    return out;
}

std::vector<std::string> CausalGraph::descendants(std::string_view id) const {
    std::vector<std::string> out;
    std::vector<std::string> stack{std::string(id)};
    std::set<std::string> seen{std::string(id)};
    while (!stack.empty()) {
        const std::string v = stack.back();
        stack.pop_back();
        for (const CausalEdge& e : edges_) {
            if (e.kind != CausalEdgeKind::Directed || e.from != v) continue;
            if (seen.insert(e.to).second) {
                out.push_back(e.to);
                stack.push_back(e.to);
            }
        }
    }
    sort_unique(out);
    return out;
}

bool CausalGraph::has_directed_path(std::string_view from, std::string_view to) const {
    std::vector<std::string> stack{std::string(from)};
    std::set<std::string> seen{std::string(from)};
    while (!stack.empty()) {
        const std::string v = stack.back();
        stack.pop_back();
        for (const CausalEdge& e : edges_) {
            if (e.kind != CausalEdgeKind::Directed || e.from != v) continue;
            if (e.to == to) return true;
            if (seen.insert(e.to).second) stack.push_back(e.to);
        }
    }
    return false;
}

bool CausalGraph::acyclic(std::string* err) const {
    std::vector<std::string> order;
    if (!causal_topological_order(*this, order)) {
        if (err) *err = "NODATA:graph-cycle";
        return false;
    }
    return true;
}

bool CausalGraph::d_separated_impl(const std::vector<std::size_t>& x,
                                   const std::vector<std::size_t>& y,
                                   const std::vector<std::size_t>& z,
                                   bool cut_outgoing_of_x) const {
    const std::size_t n = variables_.size();
    if (x.empty() || y.empty()) return true;

    /* Directed parent lists (optionally with the source's out-edges cut). */
    std::vector<std::vector<std::size_t>> par(n);
    std::vector<std::pair<std::size_t, std::size_t>> bidirected;
    std::vector<std::size_t> selection;
    for (const CausalEdge& e : edges_) {
        const std::size_t a = index_of(e.from);
        const std::size_t b = index_of(e.to);
        if (a >= n || b >= n) continue;
        if (e.kind == CausalEdgeKind::Bidirected) {
            bidirected.emplace_back(a, b);
        } else if (e.kind == CausalEdgeKind::Directed) {
            par[b].push_back(a);
        } else {
            par[b].push_back(a); /* selection edge: directed into the selection node */
        }
    }
    if (cut_outgoing_of_x) {
        std::vector<char> is_x(n, 0);
        for (const std::size_t xi : x) is_x[xi] = 1;
        for (std::size_t v = 0; v < n; ++v) {
            auto& pv = par[v];
            pv.erase(std::remove_if(pv.begin(), pv.end(),
                                    [&](std::size_t p) { return is_x[p] != 0; }),
                     pv.end());
        }
    }
    for (std::size_t v = 0; v < n; ++v) {
        if (variables_[v].kind == CausalNodeKind::Selection) selection.push_back(v);
    }

    /* Ancestral subgraph of X u Y u Z (selection nodes are always in Z). */
    std::vector<char> inrel(n, 0);
    std::vector<std::size_t> stack;
    for (const std::size_t s : x) { inrel[s] = 1; stack.push_back(s); }
    for (const std::size_t s : y) { inrel[s] = 1; stack.push_back(s); }
    for (const std::size_t s : z) { inrel[s] = 1; stack.push_back(s); }
    for (const std::size_t s : selection) { inrel[s] = 1; stack.push_back(s); }
    while (!stack.empty()) {
        const std::size_t v = stack.back();
        stack.pop_back();
        for (const std::size_t p : par[v]) {
            if (!inrel[p]) {
                inrel[p] = 1;
                stack.push_back(p);
            }
        }
    }

    /* Moral graph: connect children to parents, marry co-parents, and add a
     * moral edge for every bidirected (latent common cause) edge. */
    std::vector<std::vector<char>> adj(n, std::vector<char>(n, 0));
    for (std::size_t v = 0; v < n; ++v) {
        if (!inrel[v]) continue;
        const auto& pv = par[v];
        for (std::size_t a = 0; a < pv.size(); ++a) {
            const std::size_t pa = pv[a];
            adj[v][pa] = adj[pa][v] = 1;
            for (std::size_t b = a + 1; b < pv.size(); ++b) {
                const std::size_t pb = pv[b];
                adj[pa][pb] = adj[pb][pa] = 1;
            }
        }
    }
    for (const auto& [a, b] : bidirected) {
        if (inrel[a] && inrel[b]) adj[a][b] = adj[b][a] = 1;
    }

    std::vector<char> blocked(n, 0);
    for (const std::size_t zi : z) blocked[zi] = 1;
    for (const std::size_t s : selection) blocked[s] = 1;

    std::vector<char> seen(n, 0);
    std::vector<std::size_t> frontier;
    for (const std::size_t xi : x) {
        if (!blocked[xi] && !seen[xi]) {
            seen[xi] = 1;
            frontier.push_back(xi);
        }
    }
    std::vector<char> is_y(n, 0);
    for (const std::size_t yi : y) is_y[yi] = 1;

    while (!frontier.empty()) {
        const std::size_t v = frontier.back();
        frontier.pop_back();
        if (is_y[v]) return false;
        for (std::size_t w = 0; w < n; ++w) {
            if (adj[v][w] && !blocked[w] && !seen[w]) {
                seen[w] = 1;
                frontier.push_back(w);
            }
        }
    }
    return true;
}

bool CausalGraph::d_separated(const std::vector<std::string>& x,
                              const std::vector<std::string>& y,
                              const std::vector<std::string>& z) const {
    const auto ids = [&](const std::vector<std::string>& in, std::vector<std::size_t>& out) {
        for (const std::string& id : in) {
            const std::size_t i = index_of(id);
            if (i >= variables_.size()) return false;
            out.push_back(i);
        }
        return true;
    };
    std::vector<std::size_t> xi, yi, zi;
    if (!ids(x, xi) || !ids(y, yi) || !ids(z, zi)) return false;
    return d_separated_impl(xi, yi, zi, false);
}

bool CausalGraph::d_separated_backdoor(std::string_view source,
                                       const std::vector<std::string>& y,
                                       const std::vector<std::string>& z) const {
    const std::size_t s = index_of(source);
    if (s >= variables_.size()) return false;
    std::vector<std::size_t> yi, zi;
    for (const std::string& id : y) {
        const std::size_t i = index_of(id);
        if (i >= variables_.size()) return false;
        yi.push_back(i);
    }
    for (const std::string& id : z) {
        const std::size_t i = index_of(id);
        if (i >= variables_.size()) return false;
        zi.push_back(i);
    }
    return d_separated_impl({s}, yi, zi, true);
}

/* ---------------- Identification ---------------- */

const char* to_string(CausalCriterion criterion) noexcept {
    switch (criterion) {
        case CausalCriterion::None: return "NONE";
        case CausalCriterion::Rct: return "RCT";
        case CausalCriterion::Backdoor: return "BACKDOOR";
        case CausalCriterion::Frontdoor: return "FRONTDOOR";
        case CausalCriterion::InstrumentalVariable: return "INSTRUMENTAL_VARIABLE";
        case CausalCriterion::DoCalculus: return "DO_CALCULUS";
    }
    return "NONE";
}

IdentificationOutcome identify_effect(const CausalGraph& graph, std::string_view treatment,
                                      std::string_view outcome, std::size_t max_set_size) {
    IdentificationOutcome r;
    r.treatment = std::string(treatment);
    r.outcome = std::string(outcome);

    const CausalVariable* tv = graph.variable(treatment);
    const CausalVariable* ov = graph.variable(outcome);
    if (tv == nullptr || ov == nullptr) {
        r.status = CausalRefusal::VariableIllDefined;
        r.nodata_reason = std::string("NODATA:variable-ill-defined:") +
                          (tv == nullptr ? r.treatment : r.outcome);
        return r;
    }

    std::string detail;
    const CausalRefusal shape = validate_graph(graph, detail);
    if (shape != CausalRefusal::Ok) {
        r.status = shape;
        r.nodata_reason = std::string("NODATA:") + to_string(shape) + ":" + detail;
        return r;
    }

    if (tv->kind != CausalNodeKind::Observed || ov->kind != CausalNodeKind::Observed) {
        r.status = CausalRefusal::IllPosedEstimand;
        r.nodata_reason = "NODATA:ill-posed-estimand:latent-endpoint";
        r.failing_conditions.push_back("treatment-and-outcome-must-be-observed");
        return r;
    }
    if (!tv->manipulable) {
        r.status = CausalRefusal::IllPosedEstimand;
        r.nodata_reason = "NODATA:ill-posed-estimand:non-manipulable-treatment";
        r.failing_conditions.push_back("treatment-not-manipulable");
        return r;
    }
    if (treatment == outcome) {
        r.status = CausalRefusal::IllPosedEstimand;
        r.nodata_reason = "NODATA:ill-posed-estimand:treatment-equals-outcome";
        return r;
    }

    /* ---- 1. RCT / no incoming association -> empty adjustment set ---- */
    const std::vector<std::string> parents = graph.parents(treatment);
    bool has_incoming_bidirected = false;
    for (const CausalEdge& e : graph.edges()) {
        if (e.kind == CausalEdgeKind::Bidirected &&
            (std::string_view(e.from) == treatment || std::string_view(e.to) == treatment)) {
            has_incoming_bidirected = true;
        }
    }
    if (parents.empty() && !has_incoming_bidirected) {
        r.status = CausalRefusal::Ok;
        r.criterion = CausalCriterion::Rct;
        r.adjustment_set.clear();
        r.estimand = "P(y|do(x)) = P(y|x)";
        return r;
    }

    /* ---- 2. Backdoor: enumerate minimal adjustment sets ---- */
    {
        const std::vector<std::string> descendants = graph.descendants(treatment);
        std::vector<std::string> candidates;
        for (const std::string& id : graph.observed_ids()) {
            if (std::string_view(id) == treatment || std::string_view(id) == outcome) continue;
            if (node_in(descendants, id)) continue;
            candidates.push_back(id);
        }
        const auto valid = [&](const std::vector<std::string>& z) {
            return graph.d_separated_backdoor(treatment, {r.outcome}, z);
        };
        const std::size_t cap = std::min<std::size_t>(max_set_size, 16);
        bool found = false;
        std::vector<std::string> chosen;
        if (candidates.size() <= 20) {
            for (std::size_t size = 0; size <= cap && !found; ++size) {
                /* Deterministic combinations by increasing mask over the pool. */
                const std::size_t m = candidates.size();
                std::uint64_t mask = 0;
                const std::uint64_t limit =
                    (m >= 63) ? 0 : (std::uint64_t{1} << m);
                for (mask = 0; mask < limit && !found; ++mask) {
                    if (static_cast<std::size_t>(__builtin_popcountll(mask)) != size) continue;
                    std::vector<std::string> z;
                    for (std::size_t b = 0; b < m; ++b) {
                        if (mask & (std::uint64_t{1} << b)) z.push_back(candidates[b]);
                    }
                    if (valid(z)) {
                        chosen = std::move(z);
                        found = true;
                    }
                }
            }
        } else {
            std::vector<std::string> z = candidates;
            if (valid(z)) {
                for (std::size_t i = 0; i < z.size();) {
                    std::vector<std::string> trial = z;
                    trial.erase(trial.begin() + static_cast<std::ptrdiff_t>(i));
                    if (valid(trial)) {
                        z = std::move(trial);
                    } else {
                        ++i;
                    }
                }
                chosen = std::move(z);
                found = true;
            }
        }
        if (found) {
            r.status = CausalRefusal::Ok;
            r.criterion = CausalCriterion::Backdoor;
            r.adjustment_set = std::move(chosen);
            r.estimand = "P(y|do(x)) = sum_{z in Z} P(y|x,z) P(z), Z = {" +
                         [&] {
                             std::string joined;
                             for (std::size_t i = 0; i < r.adjustment_set.size(); ++i) {
                                 if (i != 0) joined += ",";
                                 joined += r.adjustment_set[i];
                             }
                             return joined;
                         }() +
                         "}";
            return r;
        }
    }

    /* ---- 3. Front-door: a mediator set M with T->M->Y and no confounding ---- */
    {
        std::vector<std::string> mediators;
        for (const std::string& m : graph.children(treatment)) {
            const CausalVariable* mv = graph.variable(m);
            if (mv == nullptr || mv->kind != CausalNodeKind::Observed) continue;
            if (graph.has_directed_path(m, outcome)) mediators.push_back(m);
        }
        const auto frontdoor_valid = [&](const std::string& m) {
            /* (a) M intercepts every directed path T -> Y. */
            if (graph.has_directed_path(treatment, outcome)) {
                /* Paths that avoid M must not reach Y: check by removing M. */
                std::vector<std::string> stack{std::string(treatment)};
                std::set<std::string> seen{std::string(treatment)};
                bool avoids = false;
                while (!stack.empty()) {
                    const std::string v = stack.back();
                    stack.pop_back();
                    for (const CausalEdge& e : graph.edges()) {
                        if (e.kind != CausalEdgeKind::Directed || e.from != v) continue;
                        if (e.to == m) continue;
                        if (e.to == outcome) avoids = true;
                        if (seen.insert(e.to).second) stack.push_back(e.to);
                    }
                }
                if (avoids) return false;
            }
            /* (b) no unblocked back-door path T -> M. */
            if (!graph.d_separated_backdoor(treatment, {m}, {})) return false;
            /* (c) M -> Y is unconfounded given T. */
            if (!graph.d_separated_backdoor(m, {r.outcome}, {r.treatment})) return false;
            return true;
        };
        for (const std::string& m : mediators) {
            if (!frontdoor_valid(m)) continue;
            r.status = CausalRefusal::Ok;
            r.criterion = CausalCriterion::Frontdoor;
            r.adjustment_set = {m};
            r.estimand = "P(y|do(x)) = sum_m P(m|x) sum_{x'} P(y|x',m) P(x')";
            return r;
        }
    }

    /* ---- 4. Instrumental variable ---- */
    {
        const std::vector<std::string> descendants = graph.descendants(treatment);
        std::vector<std::string> ancestors_t = graph.ancestors(treatment);
        for (const std::string& z : graph.observed_ids()) {
            if (std::string_view(z) == treatment || std::string_view(z) == outcome) continue;
            if (node_in(descendants, z)) continue;
            if (!graph.has_directed_path(z, treatment)) continue;
            if (graph.d_separated({z}, {r.treatment}, {})) continue; /* relevance */
            if (!graph.d_separated({z}, {r.outcome}, {r.treatment})) continue; /* exclusion */

            /* No latent common cause between Z and T: a shared latent ancestor
             * or a bidirected edge between their ancestor sets invalidates it. */
            bool confounded = false;
            std::vector<std::string> ancestors_z = graph.ancestors(z);
            ancestors_z.push_back(z);
            for (const CausalEdge& e : graph.edges()) {
                if (e.kind != CausalEdgeKind::Bidirected) continue;
                const bool z_side = node_in(ancestors_z, e.from) || node_in(ancestors_z, e.to);
                const bool t_side = node_in(ancestors_t, e.from) || node_in(ancestors_t, e.to) ||
                                    e.from == treatment || e.to == treatment;
                if (z_side && t_side) confounded = true;
            }
            for (const std::string& a : ancestors_z) {
                const CausalVariable* av = graph.variable(a);
                if (av != nullptr && av->kind == CausalNodeKind::Latent &&
                    (node_in(ancestors_t, a) || a == treatment)) {
                    confounded = true;
                }
            }
            if (confounded) continue;

            r.status = CausalRefusal::Ok;
            r.criterion = CausalCriterion::InstrumentalVariable;
            r.instruments = {z};
            r.estimand =
                "LATE = (E[Y|Z=1]-E[Y|Z=0]) / (E[X|Z=1]-E[X|Z=0]) with Z = " + z;
            return r;
        }
    }

    r.status = CausalRefusal::CausalModelUnidentified;
    r.nodata_reason = "NODATA:unidentifiable";
    r.failing_conditions = {"no-backdoor-set", "no-frontdoor-set", "no-valid-instrument"};
    return r;
}

/* ---------------- Engine ---------------- */

CausalRefusal ExactDoCalculusEngine::validate(std::string* detail) const {
    std::string local;
    const CausalRefusal status = validate_graph(graph_, local);
    if (detail != nullptr) *detail = local;
    return status;
}

IdentificationOutcome ExactDoCalculusEngine::identify(std::string_view treatment,
                                                      std::string_view outcome,
                                                      std::size_t max_set_size) const {
    return identify_effect(graph_, treatment, outcome, max_set_size);
}

ExactDoCalculusEngine::InterventionOutcome ExactDoCalculusEngine::mutilate_do(
    std::string_view var, const ExactRational& value) const {
    InterventionOutcome r;
    const CausalVariable* v = graph_.variable(var);
    if (v == nullptr) {
        r.status = CausalRefusal::VariableIllDefined;
        r.code = to_string(r.status);
        r.detail = "unknown variable: " + std::string(var);
        return r;
    }
    if (!value.valid()) {
        r.status = CausalRefusal::PrecisionUnsupported;
        r.code = to_string(r.status);
        r.detail = "intervention value is not an exact rational";
        return r;
    }
    std::string cycle_err;
    if (!graph_.acyclic(&cycle_err)) {
        /* do() is a graph operator on a DAG; mutilating a cyclic graph would
         * hand back an edge list with no causal meaning. */
        r.status = CausalRefusal::GraphCycle;
        r.code = to_string(r.status);
        r.detail = cycle_err.empty() ? "directed cycle" : cycle_err;
        return r;
    }
    if (v->kind != CausalNodeKind::Observed) {
        r.status = CausalRefusal::NonManipulable;
        r.code = to_string(r.status);
        r.detail = "latent/selection variable " + std::string(var) + " cannot be manipulated";
        return r;
    }
    if (!v->manipulable) {
        r.status = CausalRefusal::NonManipulable;
        r.code = to_string(r.status);
        r.detail = v->manipulation_note.empty()
                       ? "variable declared non-manipulable: " + std::string(var)
                       : v->manipulation_note;
        return r;
    }

    for (const CausalEdge& e : graph_.edges()) {
        if (e.kind == CausalEdgeKind::Directed && std::string_view(e.to) == var) {
            r.cut_edges.push_back(e.from + "->" + e.to);
        } else if (e.kind == CausalEdgeKind::Bidirected &&
                   (std::string_view(e.from) == var || std::string_view(e.to) == var)) {
            r.cut_edges.push_back(e.from + "<->" + e.to);
        } else {
            r.surviving_edges.push_back(e.from + "->" + e.to);
        }
    }
    r.reachable = graph_.descendants(var);
    r.status = CausalRefusal::Ok;
    r.code = to_string(r.status);
    r.detail = "do(" + std::string(var) + " = " + to_string(value) + ")";
    return r;
}

AttributionResult ExactDoCalculusEngine::attribute_failure(
    const cyber::arch::MacroArchGraph& mag, std::span<const std::string> changed_symbols,
    std::span<const std::string> failed_probes) const {
    AttributionResult r;
    if (mag.empty() || failed_probes.empty()) {
        r.status = CausalRefusal::RecordUnavailable;
        r.nodata_reason = "NODATA:record-unavailable:empty-mag-or-no-failed-probe";
        return r;
    }

    std::map<std::string, std::vector<std::string>> forward;
    std::map<std::string, std::vector<std::string>> backward;
    for (const cyber::arch::Edge* e : mag.edges()) {
        forward[e->from].push_back(e->to);
        backward[e->to].push_back(e->from);
    }

    std::vector<std::string> changed;
    for (const std::string& s : changed_symbols) {
        if (mag.node(s) != nullptr) changed.push_back(s);
    }
    if (changed.empty()) {
        r.status = CausalRefusal::VariableIllDefined;
        r.nodata_reason = std::string("NODATA:variable-ill-defined:") +
                          (changed_symbols.empty() ? "changed-symbols-empty"
                                                   : changed_symbols.front());
        return r;
    }
    std::vector<std::string> probes;
    for (const std::string& p : failed_probes) {
        if (mag.node(p) != nullptr) probes.push_back(p);
    }
    if (probes.empty()) {
        r.status = CausalRefusal::RecordUnavailable;
        r.nodata_reason = "NODATA:record-unavailable:no-failed-probe-in-mag";
        return r;
    }
    sort_unique(changed);
    sort_unique(probes);

    const auto reachable_from = [&](const std::string& start) {
        std::vector<std::string> out;
        std::vector<std::string> stack{start};
        std::set<std::string> seen{start};
        while (!stack.empty()) {
            const std::string v = stack.back();
            stack.pop_back();
            const auto it = forward.find(v);
            if (it == forward.end()) continue;
            for (const std::string& w : it->second) {
                if (!seen.insert(w).second) continue;
                if (node_in(probes, w)) out.push_back(w);
                stack.push_back(w);
            }
        }
        sort_unique(out);
        return out;
    };

    std::string best;
    std::vector<std::string> best_reached;
    for (const std::string& c : changed) {
        std::vector<std::string> reached = reachable_from(c);
        if (reached.size() > best_reached.size()) {
            best = c;
            best_reached = std::move(reached);
        }
    }
    if (best.empty() || best_reached.empty()) {
        r.status = CausalRefusal::CausalClaimUnsupported;
        r.nodata_reason = "NODATA:causal-claim-unsupported:no-changed-symbol-reaches-a-probe";
        return r;
    }

    r.status = CausalRefusal::Ok;
    r.root_cause_symbol = best;
    r.effect_delta = ExactRational::make(static_cast<std::int64_t>(best_reached.size()),
                                        static_cast<std::int64_t>(probes.size()));

    /* Other changed symbols that can explain a probe are held; the root's
     * descendants are symptoms, not controls. */
    const std::vector<std::string> root_desc = graph_.variable(best) != nullptr
                                                   ? graph_.descendants(best)
                                                   : std::vector<std::string>{};
    for (const std::string& c : changed) {
        if (c == best) continue;
        if (node_in(root_desc, c)) continue;
        if (!reachable_from(c).empty()) r.adjustment_set.push_back(c);
    }

    r.steering_directives.push_back("STEER:root-cause:" + best);
    for (const std::string& hold : r.adjustment_set) {
        r.steering_directives.push_back("STEER:hold:" + hold);
    }
    for (const std::string& p : best_reached) {
        r.steering_directives.push_back("STEER:inspect:" + p);
    }
    return r;
}

/* ---------------- Exact counterfactuals ---------------- */

ExactCounterfactual counterfactual_exact(
    const CausalGraph& graph, const std::map<std::string, StructuralEquation>& equations,
    const std::map<std::string, ExactRational>& observation, std::string_view treatment,
    const ExactRational& value, std::string_view outcome) {
    ExactCounterfactual r;
    const CausalVariable* tv = graph.variable(treatment);
    if (tv == nullptr) {
        r.status = CausalRefusal::VariableIllDefined;
        r.nodata_reason = "NODATA:variable-ill-defined:" + std::string(treatment);
        return r;
    }
    if (!value.valid()) {
        r.status = CausalRefusal::PrecisionUnsupported;
        r.nodata_reason = "NODATA:precision-unsupported:intervention-value";
        return r;
    }
    std::string err;
    if (!graph.acyclic(&err)) {
        r.status = CausalRefusal::GraphCycle;
        r.nodata_reason = "NODATA:graph-cycle";
        return r;
    }
    std::vector<std::string> order;
    if (!causal_topological_order(graph, order)) {
        r.status = CausalRefusal::GraphCycle;
        r.nodata_reason = "NODATA:graph-cycle";
        return r;
    }

    const std::vector<std::string> cf_desc = graph.descendants(treatment);
    for (const auto& [id, obs] : observation) {
        (void)obs;
        if (graph.variable(id) == nullptr) {
            r.status = CausalRefusal::VariableIllDefined;
            r.nodata_reason = "NODATA:variable-ill-defined:" + id;
            return r;
        }
        if (equations.find(id) == equations.end()) {
            r.status = CausalRefusal::ModelUndefined;
            r.nodata_reason = "NODATA:model-undefined:mechanism-missing:" + id;
            return r;
        }
    }
    for (const std::string& d : cf_desc) {
        if (equations.find(d) == equations.end() && d != treatment) {
            r.status = CausalRefusal::ModelUndefined;
            r.nodata_reason = "NODATA:model-undefined:mechanism-missing:" + d;
            return r;
        }
    }

    const auto eval_equation = [&](const std::string& id, const std::map<std::string, ExactRational>& world,
                                   ExactRational& out) -> CausalRefusal {
        const auto eq = equations.find(id);
        if (eq == equations.end()) return CausalRefusal::ModelUndefined;
        ExactRational acc = eq->second.intercept;
        for (const auto& [parent, coefficient] : eq->second.coefficients) {
            const auto pv = world.find(parent);
            if (pv == world.end()) return CausalRefusal::CounterfactualUngrounded;
            const auto term = rat_mul(coefficient, pv->second);
            if (!term) return CausalRefusal::PrecisionUnsupported;
            const auto sum = rat_add(acc, *term);
            if (!sum) return CausalRefusal::PrecisionUnsupported;
            acc = *sum;
        }
        out = acc;
        return CausalRefusal::Ok;
    };

    /* Abduction: u_v = obs[v] - f_v(obs[parents]). */
    for (const std::string& id : order) {
        const auto obs = observation.find(id);
        if (obs == observation.end()) continue;
        ExactRational f;
        const CausalRefusal st = eval_equation(id, observation, f);
        if (st != CausalRefusal::Ok) {
            r.status = st;
            r.nodata_reason = std::string("NODATA:") + to_string(st) + ":" + id;
            return r;
        }
        const auto u = rat_sub(obs->second, f);
        if (!u) {
            r.status = CausalRefusal::PrecisionUnsupported;
            r.nodata_reason = "NODATA:precision-unsupported:abduction:" + id;
            return r;
        }
        r.exogenous.emplace(id, *u);
    }

    /* Action + prediction. */
    r.factual_world = observation;
    r.counterfactual_world = observation;
    r.counterfactual_world[std::string(treatment)] = value;
    for (const std::string& id : order) {
        if (id == treatment) continue;
        if (!node_in(cf_desc, id)) continue;
        ExactRational f;
        const CausalRefusal st = eval_equation(id, r.counterfactual_world, f);
        if (st != CausalRefusal::Ok) {
            r.status = st;
            r.nodata_reason = std::string("NODATA:") + to_string(st) + ":" + id;
            return r;
        }
        const auto noise = r.exogenous.find(id);
        if (noise == r.exogenous.end()) {
            r.status = CausalRefusal::CounterfactualUngrounded;
            r.nodata_reason = "NODATA:counterfactual-ungrounded:noise-missing:" + id;
            return r;
        }
        const auto cf = rat_add(f, noise->second);
        if (!cf) {
            r.status = CausalRefusal::PrecisionUnsupported;
            r.nodata_reason = "NODATA:precision-unsupported:prediction:" + id;
            return r;
        }
        r.counterfactual_world[id] = *cf;
    }

    r.grounded = true;
    if (!outcome.empty()) {
        const auto cf = r.counterfactual_world.find(std::string(outcome));
        const auto fact = r.factual_world.find(std::string(outcome));
        if (cf != r.counterfactual_world.end() && fact != r.factual_world.end()) {
            const auto delta = rat_sub(cf->second, fact->second);
            if (!delta) {
                r.status = CausalRefusal::PrecisionUnsupported;
                r.nodata_reason = "NODATA:precision-unsupported:effect-delta";
                r.grounded = false;
                return r;
            }
            r.effect_delta = *delta;
        }
    }
    return r;
}

} // namespace cyber::causal
