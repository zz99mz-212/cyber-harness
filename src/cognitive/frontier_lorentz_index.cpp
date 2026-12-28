#include "cyber/frontier_lorentz_index.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <numeric>
#include <queue>
#include <utility>
#include <vector>

namespace cyber::frontier {
namespace {

constexpr double kPi = 3.14159265358979323846;

uint64_t splitmix64_next(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

using Vec15 = std::array<double, kLorentzSpatialDim>;

double vec15_dot(const Vec15& a, const Vec15& b) noexcept {
    double s = 0.0;
    for (std::size_t i = 0; i < kLorentzSpatialDim; ++i) s += a[i] * b[i];
    return s;
}

double vec15_norm(const Vec15& a) noexcept {
    return std::sqrt(std::max(0.0, vec15_dot(a, a)));
}

void vec15_normalize(Vec15& a) noexcept {
    const double n = vec15_norm(a);
    if (n > 1e-15) {
        const double inv = 1.0 / n;
        for (double& v : a) v *= inv;
    } else {
        a.fill(0.0);
        a[0] = 1.0;
    }
}

// Orthonormal tangent basis in R^{15} perpendicular to unit vector u (Gram-Schmidt).
std::vector<Vec15> tangent_basis_15(const Vec15& u) {
    std::vector<Vec15> basis;
    basis.reserve(kLorentzSpatialDim - 1);
    for (std::size_t axis = 0; axis < kLorentzSpatialDim && basis.size() < kLorentzSpatialDim - 1; ++axis) {
        Vec15 cand{};
        cand[axis] = 1.0;
        const double proj_u = vec15_dot(cand, u);
        for (std::size_t i = 0; i < kLorentzSpatialDim; ++i) cand[i] -= proj_u * u[i];
        for (const Vec15& b : basis) {
            const double proj_b = vec15_dot(cand, b);
            for (std::size_t i = 0; i < kLorentzSpatialDim; ++i) cand[i] -= proj_b * b[i];
        }
        const double n = vec15_norm(cand);
        if (n > 1e-6) {
            const double inv = 1.0 / n;
            for (double& v : cand) v *= inv;
            basis.push_back(cand);
        }
    }
    return basis;
}

// Builds k well-separated unit vectors inside a tangent space of dimension m = basis.size().
std::vector<Vec15> spread_tangent_directions(const std::vector<Vec15>& basis,
                                             std::size_t k,
                                             uint64_t& rng) {
    std::vector<Vec15> dirs;
    dirs.reserve(k);
    if (basis.empty() || k == 0) return dirs;
    const std::size_t m = basis.size();
    if (k <= m) {
        for (std::size_t c = 0; c < k; ++c) {
            dirs.push_back(basis[c]);
        }
        return dirs;
    }
    // Deterministic Fibonacci-sphere-like / golden-phase combination for high branching.
    const double phi_phase = static_cast<double>(splitmix64_next(rng) & 0xffffu) / 65536.0;
    for (std::size_t c = 0; c < k; ++c) {
        Vec15 d{};
        const double angle = 2.0 * kPi * (static_cast<double>(c) / static_cast<double>(k) + 0.01 * phi_phase);
        const std::size_t b0 = c % m;
        const std::size_t b1 = (c + 1) % m;
        const double w0 = std::cos(angle);
        const double w1 = std::sin(angle);
        for (std::size_t i = 0; i < kLorentzSpatialDim; ++i) {
            d[i] = w0 * basis[b0][i] + w1 * basis[b1][i];
        }
        vec15_normalize(d);
        dirs.push_back(d);
    }
    return dirs;
}

void project_double_to_lorentz(double p[16], double kappa) noexcept {
    double s2 = 0.0;
    for (std::size_t i = 1; i < kLorentzAmbientDim; ++i) s2 += p[i] * p[i];
    p[0] = std::sqrt((1.0 / kappa) + s2);
}

// Compute all-pairs shortest paths via BFS for unweighted graph.
std::vector<uint32_t> bfs_distances(uint32_t n,
                                    const std::vector<std::vector<uint32_t>>& adj,
                                    uint32_t src) {
    constexpr uint32_t kInf = std::numeric_limits<uint32_t>::max();
    std::vector<uint32_t> dist(n, kInf);
    std::queue<uint32_t> q;
    dist[src] = 0;
    q.push(src);
    while (!q.empty()) {
        const uint32_t u = q.front();
        q.pop();
        for (uint32_t v : adj[u]) {
            if (dist[v] == kInf) {
                dist[v] = dist[u] + 1;
                q.push(v);
            }
        }
    }
    return dist;
}

} // namespace

void project_to_lorentz(LorentzPoint16& pt, float kappa) noexcept {
    const double k = (kappa > 0.0f && std::isfinite(kappa)) ? static_cast<double>(kappa) : 1.0;
    double s2 = 0.0;
    for (std::size_t i = 1; i < kLorentzAmbientDim; ++i) {
        const double v = static_cast<double>(pt.x[i]);
        s2 += v * v;
    }
    pt.x[0] = static_cast<float>(std::sqrt((1.0 / k) + s2));
}

LorentzPoint16 lorentz_origin(float kappa) noexcept {
    LorentzPoint16 pt{};
    const double k = (kappa > 0.0f && std::isfinite(kappa)) ? static_cast<double>(kappa) : 1.0;
    pt.x[0] = static_cast<float>(1.0 / std::sqrt(k));
    return pt;
}

double lorentz_inner_double(const double a[16], const double b[16]) noexcept {
    double s = -a[0] * b[0];
    for (std::size_t i = 1; i < kLorentzAmbientDim; ++i) s += a[i] * b[i];
    return s;
}

float lorentz_inner(const LorentzPoint16& a, const LorentzPoint16& b) noexcept {
    double s = -static_cast<double>(a.x[0]) * static_cast<double>(b.x[0]);
    for (std::size_t i = 1; i < kLorentzAmbientDim; ++i) {
        s += static_cast<double>(a.x[i]) * static_cast<double>(b.x[i]);
    }
    return static_cast<float>(s);
}

double lorentz_distance_double(const double a[16], const double b[16], double kappa) noexcept {
    if (!(kappa > 0.0) || !std::isfinite(kappa)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    double ds2 = 0.0;
    double dot_diff = 0.0;
    for (std::size_t i = 1; i < kLorentzAmbientDim; ++i) {
        const double diff = a[i] - b[i];
        ds2 += diff * diff;
        dot_diff += diff * (a[i] + b[i]);
    }
    const double denom = a[0] + b[0];
    if (!(denom > 0.0) || !std::isfinite(denom)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    // Algebraic rationalization: a[0] - b[0] = (||a_s||^2 - ||b_s||^2) / (a[0] + b[0]).
    // Avoids catastrophic cancellation when a ~ b near the hyperboloid.
    const double dt = dot_diff / denom;
    const double diff_mink = ds2 - dt * dt;
    // Fail closed on non-finite input: a NaN/inf coordinate must propagate as
    // NaN, never be reported as a zero distance.
    if (!std::isfinite(diff_mink)) return std::numeric_limits<double>::quiet_NaN();
    if (!(diff_mink > 0.0)) return 0.0;
    const double sk = std::sqrt(kappa);
    return (2.0 / sk) * std::asinh(0.5 * sk * std::sqrt(diff_mink));
}

float lorentz_distance(const LorentzPoint16& a, const LorentzPoint16& b, float kappa) noexcept {
    double ad[16]{};
    double bd[16]{};
    for (std::size_t i = 0; i < kLorentzAmbientDim; ++i) {
        ad[i] = static_cast<double>(a.x[i]);
        bd[i] = static_cast<double>(b.x[i]);
    }
    return static_cast<float>(lorentz_distance_double(ad, bd, static_cast<double>(kappa)));
}

double lorentz_manifold_error(const LorentzPoint16& pt, float kappa) noexcept {
    const double k = static_cast<double>(kappa);
    if (!(k > 0.0) || !std::isfinite(k)) return std::numeric_limits<double>::quiet_NaN();
    double d[16]{};
    for (std::size_t i = 0; i < kLorentzAmbientDim; ++i) d[i] = static_cast<double>(pt.x[i]);
    return std::fabs(lorentz_inner_double(d, d) + (1.0 / k));
}

HsdteEmbedding embed_tree_hsdte(
    uint32_t num_nodes,
    std::span<const std::pair<uint32_t, uint32_t>> tree_edges,
    const HsdteEmbedConfig& cfg) {
    HsdteEmbedding out;
    if (num_nodes == 0) {
        out.nodata_reason = "NODATA:empty-tree";
        return out;
    }
    if (!(cfg.kappa > 0.0f) || !std::isfinite(cfg.kappa)) {
        out.nodata_reason = "NODATA:invalid-kappa";
        return out;
    }
    if (!(cfg.edge_scale > 0.0f) || !std::isfinite(cfg.edge_scale)) {
        out.nodata_reason = "NODATA:invalid-edge-scale";
        return out;
    }
    std::vector<std::vector<uint32_t>> adj(num_nodes);
    for (const auto& [u, v] : tree_edges) {
        if (u >= num_nodes || v >= num_nodes) {
            out.nodata_reason = "NODATA:edge-out-of-range";
            return out;
        }
        if (u == v) continue;
        adj[u].push_back(v);
        adj[v].push_back(u);
    }
    for (auto& nbrs : adj) {
        std::sort(nbrs.begin(), nbrs.end());
        nbrs.erase(std::unique(nbrs.begin(), nbrs.end()), nbrs.end());
    }

    const double k = static_cast<double>(cfg.kappa);
    const double sk = std::sqrt(k);
    const double inv_sk = 1.0 / sk;
    uint64_t rng = cfg.seed;

    out.kappa = cfg.kappa;
    out.depth.assign(num_nodes, 0);
    std::vector<char> visited(num_nodes, 0);
    std::vector<Vec15> dir(num_nodes);
    std::vector<std::array<double, 16>> pos(num_nodes);
    std::vector<uint32_t> order;
    order.reserve(num_nodes);

    // Closed-form BFS radial-angular HS-DTE placement.
    for (uint32_t root = 0; root < num_nodes; ++root) {
        if (visited[root]) continue;
        visited[root] = 1;
        out.depth[root] = 0;
        dir[root].fill(0.0);
        dir[root][0] = 1.0;
        pos[root].fill(0.0);
        pos[root][0] = inv_sk;

        std::queue<uint32_t> q;
        q.push(root);
        while (!q.empty()) {
            const uint32_t u = q.front();
            q.pop();
            order.push_back(u);

            std::vector<uint32_t> children;
            for (uint32_t v : adj[u]) {
                if (!visited[v]) {
                    visited[v] = 1;
                    out.depth[v] = out.depth[u] + 1;
                    children.push_back(v);
                    q.push(v);
                }
            }
            if (children.empty()) continue;

            const auto basis = tangent_basis_15(dir[u]);
            const auto tangents = spread_tangent_directions(basis, children.size(), rng);
            const double s_edge = static_cast<double>(cfg.edge_scale);
            const double r_child = static_cast<double>(out.depth[u] + 1) * s_edge;
            // Exact Sarkar-style H^{15}_kappa cone angle so orthogonal children at
            // radius r_child satisfy d(sib_i, sib_j) == 2 * s_edge:
            //   sinh(sk * r_child) * sin(alpha) == sqrt(2) * sinh(sk * s_edge).
            const double sinh_rc = std::sinh(sk * r_child);
            const double sin_alpha = (out.depth[u] == 0)
                                         ? 1.0
                                         : std::clamp(std::sqrt(2.0) * std::sinh(sk * s_edge) /
                                                          std::max(1e-12, sinh_rc),
                                                      0.0, 1.0);
            const double cc = std::sqrt(std::max(0.0, 1.0 - sin_alpha * sin_alpha));
            const double ss = sin_alpha;

            for (std::size_t ci = 0; ci < children.size(); ++ci) {
                const uint32_t v = children[ci];
                const double r = r_child;
                Vec15 dv{};
                if (out.depth[u] == 0 && children.size() <= kLorentzSpatialDim) {
                    // Place root's children along orthogonal axes in R^{15}.
                    dv.fill(0.0);
                    dv[ci] = 1.0;
                } else {
                    for (std::size_t i = 0; i < kLorentzSpatialDim; ++i) {
                        dv[i] = cc * dir[u][i] + ss * tangents[ci][i];
                    }
                    vec15_normalize(dv);
                }
                dir[v] = dv;
                const double sr = inv_sk * std::sinh(sk * r);
                const double cr = inv_sk * std::cosh(sk * r);
                pos[v][0] = cr;
                for (std::size_t i = 0; i < kLorentzSpatialDim; ++i) {
                    pos[v][i + 1] = sr * dv[i];
                }
            }
        }
    }

    // Lightweight exact pullback edge refinement on H^{15}_kappa (spatial chart).
    const double target_d = static_cast<double>(cfg.edge_scale);
    const double lr = static_cast<double>(cfg.refine_lr);
    if (cfg.refine_steps > 0 && !tree_edges.empty() && lr > 0.0) {
        std::vector<std::array<double, kLorentzSpatialDim>> grad(num_nodes);
        const double inv_k = 1.0 / k;
        for (uint32_t step = 0; step < cfg.refine_steps; ++step) {
            for (auto& g : grad) g.fill(0.0);
            for (const auto& [u, v] : tree_edges) {
                if (u == v) continue;
                const double d = lorentz_distance_double(pos[u].data(), pos[v].data(), k);
                if (d < 1e-12) continue;
                const double err = d - target_d;
                const double ip = -lorentz_inner_double(pos[u].data(), pos[v].data());
                const double denom = std::sqrt(std::max(1e-12, k * k * ip * ip - 1.0));
                const double coeff = -err / denom; // d(0.5*(d-target)^2)/d(ip) * (-1)
                const double u0 = pos[u][0];
                const double v0 = pos[v][0];
                for (std::size_t i = 0; i < kLorentzSpatialDim; ++i) {
                    const double dip_du = pos[v][i + 1] - v0 * (pos[u][i + 1] / u0);
                    const double dip_dv = pos[u][i + 1] - u0 * (pos[v][i + 1] / v0);
                    grad[u][i] += coeff * dip_du;
                    grad[v][i] += coeff * dip_dv;
                }
            }
            (void)inv_k;
            const double step_lr = lr / (1.0 + 0.1 * static_cast<double>(step));
            for (uint32_t u = 0; u < num_nodes; ++u) {
                if (out.depth[u] == 0) continue; // anchor root at origin
                double gnorm = 0.0;
                for (std::size_t i = 0; i < kLorentzSpatialDim; ++i) gnorm += grad[u][i] * grad[u][i];
                gnorm = std::sqrt(gnorm);
                const double scale = (gnorm > 1.0) ? (step_lr / gnorm) : step_lr;
                for (std::size_t i = 0; i < kLorentzSpatialDim; ++i) {
                    pos[u][i + 1] -= scale * grad[u][i];
                }
                project_double_to_lorentz(pos[u].data(), k);
            }
        }
    }

    out.points.resize(num_nodes);
    for (uint32_t u = 0; u < num_nodes; ++u) {
        for (std::size_t i = 0; i < kLorentzAmbientDim; ++i) {
            out.points[u].x[i] = static_cast<float>(pos[u][i]);
        }
        project_to_lorentz(out.points[u], cfg.kappa);
    }

    if (!tree_edges.empty()) {
        double sum_err = 0.0;
        std::size_t cnt = 0;
        for (const auto& [u, v] : tree_edges) {
            if (u == v) continue;
            const double d = lorentz_distance_double(pos[u].data(), pos[v].data(), k);
            sum_err += std::fabs(d - target_d);
            ++cnt;
        }
        out.mean_edge_error = (cnt > 0) ? (sum_err / static_cast<double>(cnt)) : 0.0;
    }
    out.ok = true;
    return out;
}

DistortionReport evaluate_lorentz_distortion(
    std::span<const LorentzPoint16> points,
    float kappa,
    std::span<const std::pair<uint32_t, uint32_t>> graph_edges) {
    DistortionReport rep;
    const uint32_t n = static_cast<uint32_t>(points.size());
    if (n < 2 || !(kappa > 0.0f) || !std::isfinite(kappa)) return rep;

    std::vector<std::vector<uint32_t>> adj(n);
    for (const auto& [u, v] : graph_edges) {
        if (u >= n || v >= n || u == v) continue;
        adj[u].push_back(v);
        adj[v].push_back(u);
    }

    std::vector<double> d_emb;
    std::vector<double> d_graph;
    for (uint32_t i = 0; i < n; ++i) {
        const auto gd = bfs_distances(n, adj, i);
        for (uint32_t j = i + 1; j < n; ++j) {
            if (gd[j] == 0 || gd[j] == std::numeric_limits<uint32_t>::max()) continue;
            const double de = static_cast<double>(lorentz_distance(points[i], points[j], kappa));
            d_emb.push_back(de);
            d_graph.push_back(static_cast<double>(gd[j]));
        }
    }
    if (d_emb.empty()) return rep;

    // Optimal scale s minimizing sum (s*d_emb - d_graph)^2.
    double num = 0.0;
    double den = 0.0;
    for (std::size_t i = 0; i < d_emb.size(); ++i) {
        num += d_emb[i] * d_graph[i];
        den += d_emb[i] * d_emb[i];
    }
    const double s = (den > 1e-18) ? (num / den) : 1.0;
    rep.optimal_scale = s;

    double sum_dist = 0.0;
    double max_dist = 0.0;
    double sum_rel = 0.0;
    for (std::size_t i = 0; i < d_emb.size(); ++i) {
        const double de = std::max(1e-12, s * d_emb[i]);
        const double dg = d_graph[i];
        const double ratio = std::max(de / dg, dg / de);
        sum_dist += ratio;
        max_dist = std::max(max_dist, ratio);
        sum_rel += std::fabs(de - dg) / dg;
    }
    const double inv = 1.0 / static_cast<double>(d_emb.size());
    rep.mean_distortion = sum_dist * inv;
    rep.max_distortion = max_dist;
    rep.mean_rel_error = sum_rel * inv;
    rep.pairs_evaluated = d_emb.size();
    rep.ok = true;
    return rep;
}

bool LorentzIndex::build(std::span<const LorentzPoint16> points, float kappa) {
    if (!(kappa > 0.0f) || !std::isfinite(kappa)) return false;
    kappa_ = kappa;
    points_.assign(points.begin(), points.end());
    for (LorentzPoint16& p : points_) project_to_lorentz(p, kappa_);
    return true;
}

void LorentzIndex::clear() noexcept {
    points_.clear();
}

std::vector<LorentzNeighbor> LorentzIndex::query_knn(const LorentzPoint16& query,
                                                     std::size_t k) const {
    std::vector<LorentzNeighbor> out;
    if (k == 0 || points_.empty()) return out;
    out.reserve(points_.size());
    for (std::size_t i = 0; i < points_.size(); ++i) {
        out.push_back(LorentzNeighbor{
            static_cast<uint32_t>(i),
            lorentz_distance(query, points_[i], kappa_),
        });
    }
    const std::size_t keep = std::min(k, out.size());
    std::partial_sort(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(keep), out.end(),
                      [](const LorentzNeighbor& a, const LorentzNeighbor& b) {
                          if (a.distance != b.distance) return a.distance < b.distance;
                          return a.id < b.id;
                      });
    out.resize(keep);
    return out;
}

} // namespace cyber::frontier
