#include "cyber/cellular_sheaf.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <set>
#include <stdexcept>
#include <utility>

namespace cyber::kg {
namespace {

// One-sided Jacobi is O(sweeps * cols^2 * rows); beyond this the dense path is
// refused with a typed NODATA rather than running for minutes.
constexpr uint32_t kMaxSvdCols = 256;

struct SvdResult {
    // Singular values, sorted descending (size = columns).
    std::vector<double> singular_values;
    // Right singular vectors, row-major V[i * n + j] (column j is v_j).
    std::vector<double> v;
    // Rotated matrix B = A * V (row-major m x n); column j is sigma_j * u_j.
    std::vector<double> b;
};

// One-sided Jacobi SVD: orthogonalizes the columns of A by plane rotations,
// accumulating the rotations into V. Works for any m x n (also m < n).
SvdResult one_sided_jacobi(std::vector<double> a, int m, int n) {
    SvdResult r;
    if (n <= 0) return r;
    r.v.assign(static_cast<std::size_t>(n) * static_cast<std::size_t>(n), 0.0);
    for (int j = 0; j < n; ++j) r.v[static_cast<std::size_t>(j) * n + j] = 1.0;

    constexpr double kEps = 1e-15;
    constexpr int kMaxSweeps = 60;
    const auto at = [n](int i, int j) { return static_cast<std::size_t>(i) * n + j; };

    for (int sweep = 0; sweep < kMaxSweeps; ++sweep) {
        double off = 0.0;
        for (int p = 0; p < n; ++p) {
            for (int q = p + 1; q < n; ++q) {
                double alpha = 0.0, beta = 0.0, gamma = 0.0;
                for (int i = 0; i < m; ++i) {
                    const double ap = a[at(i, p)];
                    const double aq = a[at(i, q)];
                    alpha += ap * ap;
                    beta += aq * aq;
                    gamma += ap * aq;
                }
                if (alpha == 0.0 || beta == 0.0) continue;
                const double rel = std::abs(gamma) / (std::sqrt(alpha) * std::sqrt(beta));
                if (!(rel > kEps)) continue;
                if (rel > off) off = rel;
                const double zeta = (beta - alpha) / (2.0 * gamma);
                const double t =
                    zeta == 0.0
                        ? 1.0
                        : (zeta > 0.0 ? 1.0 : -1.0) /
                              (std::abs(zeta) + std::sqrt(1.0 + zeta * zeta));
                const double c = 1.0 / std::sqrt(1.0 + t * t);
                const double s = c * t;
                for (int i = 0; i < m; ++i) {
                    const double ap = a[at(i, p)];
                    const double aq = a[at(i, q)];
                    a[at(i, p)] = c * ap - s * aq;
                    a[at(i, q)] = s * ap + c * aq;
                }
                for (int i = 0; i < n; ++i) {
                    const double vp = r.v[at(i, p)];
                    const double vq = r.v[at(i, q)];
                    r.v[at(i, p)] = c * vp - s * vq;
                    r.v[at(i, q)] = s * vp + c * vq;
                }
            }
        }
        if (off <= kEps) break;
    }

    r.singular_values.resize(n);
    for (int j = 0; j < n; ++j) {
        double norm = 0.0;
        for (int i = 0; i < m; ++i) {
            const double x = a[at(i, j)];
            norm += x * x;
        }
        r.singular_values[j] = std::sqrt(norm);
    }
    // Sort descending while keeping V columns aligned.
    std::vector<int> order(n);
    for (int j = 0; j < n; ++j) order[j] = j;
    std::stable_sort(order.begin(), order.end(), [&](int x, int y) {
        return r.singular_values[x] > r.singular_values[y];
    });
    std::vector<double> sorted(n);
    std::vector<double> vs(static_cast<std::size_t>(n) * n);
    std::vector<double> bs(a.size());
    for (int j = 0; j < n; ++j) {
        sorted[j] = r.singular_values[order[j]];
        for (int i = 0; i < n; ++i) vs[at(i, j)] = r.v[at(i, order[j])];
        for (int i = 0; i < m; ++i) bs[at(i, j)] = a[at(i, order[j])];
    }
    r.singular_values = std::move(sorted);
    r.v = std::move(vs);
    r.b = std::move(bs);
    return r;
}

// gap = smallest accepted nonzero / largest rejected singular value, both
// normalized by the largest singular value. With no rejected value the gap is
// the distance of the smallest accepted value to the tolerance line.
double spectral_gap(const std::vector<double>& sv, double rank_tol) {
    if (sv.empty()) return 1.0 / rank_tol;
    const double smax = sv.front();
    if (!(smax > 0.0)) return 0.0;
    const double thresh = rank_tol * smax;
    double min_accepted = std::numeric_limits<double>::infinity();
    double max_rejected = 0.0;
    for (double s : sv) {
        if (s > thresh) {
            min_accepted = std::min(min_accepted, s);
        } else {
            max_rejected = std::max(max_rejected, s);
        }
    }
    if (!std::isfinite(min_accepted)) return 0.0;  // nothing accepted
    if (max_rejected == 0.0) return (min_accepted / smax) / rank_tol;
    return min_accepted / max_rejected;
}

uint32_t numerical_rank(const std::vector<double>& sv, double rank_tol) {
    if (sv.empty() || !(sv.front() > 0.0)) return 0;
    const double thresh = rank_tol * sv.front();
    uint32_t rank = 0;
    for (double s : sv) {
        if (s > thresh) ++rank;
    }
    return rank;
}

std::string fmt_sci(double v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.3e", v);
    return buf;
}

struct UnionFind {
    std::vector<uint32_t> parent;
    explicit UnionFind(std::size_t n) : parent(n) {
        for (std::size_t i = 0; i < n; ++i) parent[i] = static_cast<uint32_t>(i);
    }
    uint32_t find(uint32_t x) {
        while (parent[x] != x) {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        return x;
    }
    bool unite(uint32_t a, uint32_t b) {
        a = find(a);
        b = find(b);
        if (a == b) return false;
        parent[a] = b;
        return true;
    }
};

} // namespace

// ============================================================================
// Interned storage
// ============================================================================

RestrictionMapId InternedCellularSheaf::intern_map(std::span<const double> matrix_row_major,
                                                   uint16_t rows, uint16_t cols) {
    if (rows == 0 || cols == 0 ||
        matrix_row_major.size() != static_cast<std::size_t>(rows) * cols) {
        throw std::invalid_argument("cellular_sheaf: intern_map shape mismatch");
    }
    // Content key: shape + exact IEEE-754 bit pattern (never a lossy float key).
    std::string key;
    key.reserve(4 + matrix_row_major.size() * sizeof(double));
    key.push_back(static_cast<char>(rows & 0xffu));
    key.push_back(static_cast<char>(rows >> 8));
    key.push_back(static_cast<char>(cols & 0xffu));
    key.push_back(static_cast<char>(cols >> 8));
    for (double d : matrix_row_major) {
        std::uint64_t bits = 0;
        std::memcpy(&bits, &d, sizeof(bits));
        for (int k = 0; k < 8; ++k) key.push_back(static_cast<char>((bits >> (8 * k)) & 0xffu));
    }
    if (const auto it = map_ids_.find(key); it != map_ids_.end()) return it->second;
    Map map;
    map.rows = rows;
    map.cols = cols;
    map.data.assign(matrix_row_major.begin(), matrix_row_major.end());
    const auto id = static_cast<RestrictionMapId>(maps_.size());
    maps_.push_back(std::move(map));
    map_ids_.emplace(std::move(key), id);
    ++assembly_ops_;
    return id;
}

uint32_t InternedCellularSheaf::intern_node(std::string id, std::string plane, uint16_t dim) {
    if (const auto it = node_ids_.find(id); it != node_ids_.end()) {
        NodeInfo& info = nodes_[it->second];
        if (info.dim < dim) info.dim = dim;
        if (info.plane.empty() && !plane.empty()) info.plane = std::move(plane);
        return it->second;
    }
    const auto node = static_cast<uint32_t>(nodes_.size());
    nodes_.push_back(NodeInfo{std::move(id), std::move(plane), dim});
    node_ids_.emplace(nodes_.back().id, node);
    ++assembly_ops_;
    return node;
}

void InternedCellularSheaf::add_edge(const SheafEdge& e) { add_edge(e, {}); }

void InternedCellularSheaf::add_edge(const SheafEdge& e, std::string label) {
    if (e.rho_src >= maps_.size() || e.rho_dst >= maps_.size()) {
        throw std::invalid_argument("cellular_sheaf: add_edge unknown restriction map");
    }
    const Map& ms = maps_[e.rho_src];
    const Map& md = maps_[e.rho_dst];
    if (ms.rows != md.rows) {
        throw std::invalid_argument("cellular_sheaf: add_edge maps land in different edge stalks");
    }
    const auto ensure = [this](uint32_t id, uint16_t dim) {
        while (nodes_.size() <= id) {
            const std::string placeholder = "#" + std::to_string(nodes_.size());
            nodes_.push_back(NodeInfo{placeholder, {}, 0});
            node_ids_.emplace(placeholder, static_cast<uint32_t>(nodes_.size() - 1));
        }
        if (nodes_[id].dim < dim) nodes_[id].dim = dim;
    };
    ensure(e.src_node, ms.cols);
    ensure(e.dst_node, md.cols);
    edges_.push_back(StoredEdge{e, std::move(label)});
    ++assembly_ops_;
}

const std::string& InternedCellularSheaf::node_label(uint32_t node) const {
    static const std::string kEmpty;
    return node < nodes_.size() ? nodes_[node].id : kEmpty;
}

const std::string& InternedCellularSheaf::node_plane(uint32_t node) const {
    static const std::string kEmpty;
    return node < nodes_.size() ? nodes_[node].plane : kEmpty;
}

uint16_t InternedCellularSheaf::node_dim(uint32_t node) const {
    return node < nodes_.size() ? nodes_[node].dim : 0;
}

const std::string& InternedCellularSheaf::edge_label(std::size_t edge) const {
    static const std::string kEmpty;
    return edge < edges_.size() ? edges_[edge].label : kEmpty;
}

// ============================================================================
// Cohomology
// ============================================================================

SheafCohomologyReport InternedCellularSheaf::compute_cohomology(double rank_tol) const {
    SheafCohomologyReport report;
    report.rank_tol = rank_tol;

    const auto finish_receipt = [&report]() {
        std::string canonical = "sheaf/v1;h0=" + std::to_string(report.dim_h0) +
                                ";h1=" + std::to_string(report.dim_h1) +
                                ";tol=" + fmt_sci(report.rank_tol) +
                                ";gap0=" + fmt_sci(report.gap0) +
                                ";gap1=" + fmt_sci(report.gap1) +
                                ";cerr=" + fmt_sci(report.complex_error) +
                                ";clamped=" + (report.h1_clamped ? "1" : "0") + ";w=";
        for (std::size_t i = 0; i < report.obstruction_witnesses.size(); ++i) {
            if (i != 0) canonical += ',';
            canonical += report.obstruction_witnesses[i];
        }
        canonical += ";nodata=" + report.nodata_reason;
        report.receipt_sha256 = cyber::core::sha256_hex(std::string_view(canonical));
    };

    const std::size_t nv = nodes_.size();
    const std::size_t ne = edges_.size();

    std::vector<uint32_t> node_off(nv + 1, 0);
    for (std::size_t i = 0; i < nv; ++i) node_off[i + 1] = node_off[i] + nodes_[i].dim;
    const uint32_t n = node_off.back();

    std::vector<uint32_t> edge_off(ne + 1, 0);
    for (std::size_t k = 0; k < ne; ++k) {
        edge_off[k + 1] = edge_off[k] + maps_[edges_[k].edge.rho_src].rows;
    }
    const uint32_t m = edge_off.back();

    // The dense solve is capped before any 2-cell is built: assembly is always
    // linear, but a graph too large for the SVD is a typed NODATA, not an OOM.
    const std::size_t entries =
        static_cast<std::size_t>(m) * static_cast<std::size_t>(n);
    if (entries > kMaxDenseEntries || n > kMaxSvdCols) {
        report.h1_clamped = true;
        report.nodata_reason = "NODATA:sheaf-dense-cap:entries=" + std::to_string(entries) +
                               ",cols=" + std::to_string(n) + ",cap_entries=" +
                               std::to_string(kMaxDenseEntries) + ",cap_cols=" +
                               std::to_string(kMaxSvdCols);
        finish_receipt();
        return report;
    }

    // -- 2-cells: one fundamental cycle per non-tree edge (self-loops excluded
    //    because a loop's CW boundary is 0; its edge stays in ker d1).
    UnionFind uf(nv);
    std::vector<std::vector<std::pair<uint32_t, uint32_t>>> tree(nv);  // neighbor, edge
    std::vector<std::vector<std::pair<uint32_t, int>>> faces;          // edge, sign
    for (std::size_t k = 0; k < ne; ++k) {
        const uint32_t u = edges_[k].edge.src_node;
        const uint32_t v = edges_[k].edge.dst_node;
        if (u >= nv || v >= nv) continue;
        if (u != v && uf.unite(u, v)) {
            tree[u].emplace_back(v, static_cast<uint32_t>(k));
            tree[v].emplace_back(u, static_cast<uint32_t>(k));
            continue;
        }
        if (u == v) continue;  // a loop is already a 1-cycle, no 2-cell
        // BFS in the spanning tree from u to v.
        std::vector<uint32_t> parent_node(nv, std::numeric_limits<uint32_t>::max());
        std::vector<uint32_t> parent_edge(nv, std::numeric_limits<uint32_t>::max());
        std::vector<uint32_t> queue;
        queue.push_back(u);
        parent_node[u] = u;
        bool found = false;
        for (std::size_t head = 0; head < queue.size() && !found; ++head) {
            const uint32_t x = queue[head];
            for (const auto& [y, e] : tree[x]) {
                if (parent_node[y] != std::numeric_limits<uint32_t>::max()) continue;
                parent_node[y] = x;
                parent_edge[y] = e;
                if (y == v) {
                    found = true;
                    break;
                }
                queue.push_back(y);
            }
        }
        if (!found) continue;
        // Walk v -> u, then reverse so the path reads u -> v.
        std::vector<std::pair<uint32_t, int>> path;
        for (uint32_t x = v; x != u; x = parent_node[x]) {
            const uint32_t e = parent_edge[x];
            const uint32_t a = parent_node[x];  // traversal a -> x
            const int sign = (edges_[e].edge.src_node == a && edges_[e].edge.dst_node == x) ? 1 : -1;
            path.emplace_back(e, sign);
        }
        std::reverse(path.begin(), path.end());
        // Close the cycle v -> u over edge k.
        const int close_sign =
            (edges_[k].edge.src_node == v && edges_[k].edge.dst_node == u) ? 1 : -1;
        path.emplace_back(static_cast<uint32_t>(k), close_sign);
        faces.push_back(std::move(path));
    }

    std::vector<uint32_t> face_off(faces.size() + 1, 0);
    std::vector<uint32_t> face_dim(faces.size(), 0);
    for (std::size_t f = 0; f < faces.size(); ++f) {
        uint32_t dim = 0;
        for (const auto& [e, sign] : faces[f]) {
            (void)sign;
            dim = std::max<uint32_t>(dim, maps_[edges_[e].edge.rho_src].rows);
        }
        face_dim[f] = dim;
        face_off[f + 1] = face_off[f] + dim;
    }
    const uint32_t fdim = face_off.back();

    // -- d0: m x n.
    std::vector<double> d0(entries, 0.0);
    const auto d0at = [n](uint32_t row, uint32_t col) {
        return static_cast<std::size_t>(row) * n + col;
    };
    for (std::size_t k = 0; k < ne; ++k) {
        const SheafEdge& e = edges_[k].edge;
        const Map& ms = maps_[e.rho_src];
        const Map& md = maps_[e.rho_dst];
        const uint32_t s_off = node_off[e.src_node];
        const uint32_t t_off = node_off[e.dst_node];
        const uint32_t row0 = edge_off[k];
        for (uint16_t r = 0; r < ms.rows; ++r) {
            const uint32_t row = row0 + r;
            for (uint16_t c = 0; c < ms.cols; ++c) {
                d0[d0at(row, s_off + c)] -= ms.data[static_cast<std::size_t>(r) * ms.cols + c];
            }
            for (uint16_t c = 0; c < md.cols; ++c) {
                d0[d0at(row, t_off + c)] += md.data[static_cast<std::size_t>(r) * md.cols + c];
            }
        }
    }

    // -- d1: fdim x m (edge -> face, identity embeds).
    std::vector<double> d1(static_cast<std::size_t>(fdim) * m, 0.0);
    const auto d1at = [m](uint32_t row, uint32_t col) {
        return static_cast<std::size_t>(row) * m + col;
    };
    for (std::size_t f = 0; f < faces.size(); ++f) {
        const uint32_t row0 = face_off[f];
        const uint32_t dim = face_dim[f];
        for (const auto& [e, sign] : faces[f]) {
            const uint32_t de = maps_[edges_[e].edge.rho_src].rows;
            const uint32_t col0 = edge_off[e];
            const uint32_t lim = std::min(dim, de);
            for (uint32_t r = 0; r < lim; ++r) {
                d1[d1at(row0 + r, col0 + r)] += static_cast<double>(sign);
            }
        }
    }

    // -- complex_error = ||d1 d0||_max (exploits d1 = signed identity blocks).
    double complex_error = 0.0;
    for (std::size_t f = 0; f < faces.size(); ++f) {
        const uint32_t dim = face_dim[f];
        for (uint32_t r = 0; r < dim; ++r) {
            for (uint32_t c = 0; c < n; ++c) {
                double acc = 0.0;
                for (const auto& [e, sign] : faces[f]) {
                    const uint32_t de = maps_[edges_[e].edge.rho_src].rows;
                    if (r >= de) continue;
                    acc += static_cast<double>(sign) * d0[d0at(edge_off[e] + r, c)];
                }
                complex_error = std::max(complex_error, std::abs(acc));
            }
        }
    }

    // -- ranks and gaps.
    const SvdResult s0 = one_sided_jacobi(d0, static_cast<int>(m), static_cast<int>(n));
    const uint32_t rank0 = numerical_rank(s0.singular_values, rank_tol);
    report.gap0 = spectral_gap(s0.singular_values, rank_tol);
    report.dim_h0 = n - rank0;

    uint32_t rank1 = 0;
    if (fdim > 0 && m > 0) {
        const SvdResult s1 = one_sided_jacobi(d1, static_cast<int>(fdim), static_cast<int>(m));
        rank1 = numerical_rank(s1.singular_values, rank_tol);
        report.gap1 = spectral_gap(s1.singular_values, rank_tol);
    } else {
        report.gap1 = 1.0 / rank_tol;
    }
    const uint32_t ker1 = m - rank1;
    report.dim_h1 = ker1 > rank0 ? ker1 - rank0 : 0;
    report.complex_error = complex_error;
    report.h1_clamped = report.gap0 < 10.0 || report.gap1 < 10.0 || complex_error > 1e-10;

    // -- obstruction witnesses: a harmonic 1-cochain y in ker(d1) that is not a
    //    coboundary. Its per-edge energy is the residual ||(d0 x)_e||^2 for the
    //    best-fit vertex assignment x = pinv(d0) y. Candidates come from a
    //    spanning set of ker(d1): one free coordinate per face row (e_j minus
    //    the pivot column), plus every edge coordinate no face touches.
    if (report.dim_h1 > 0 && m > 0 && m <= 4096 && rank0 > 0) {
        std::vector<double> residual;
        const auto project = [&](const std::vector<double>& y) {
            std::vector<double> r = y;
            for (uint32_t i = 0; i < rank0; ++i) {
                const double sigma = s0.singular_values[i];
                if (!(sigma > 0.0)) continue;
                double dot = 0.0;
                for (uint32_t j = 0; j < m; ++j) dot += s0.b[static_cast<std::size_t>(j) * n + i] * y[j];
                dot /= (sigma * sigma);
                for (uint32_t j = 0; j < m; ++j) {
                    r[j] -= dot * s0.b[static_cast<std::size_t>(j) * n + i];
                }
            }
            return r;
        };
        const auto accept = [&](std::vector<double> y) {
            double norm2 = 0.0;
            for (double v : y) norm2 += v * v;
            if (!(norm2 > 0.0)) return false;
            const double inv = 1.0 / std::sqrt(norm2);
            for (double& v : y) v *= inv;
            std::vector<double> r = project(y);
            double rn = 0.0;
            for (double v : r) rn += v * v;
            if (!(rn > 1e-12)) return false;  // it is a coboundary: not an obstruction
            residual = std::move(r);
            return true;
        };

        std::vector<char> covered(m, 0);
        for (const auto& face : faces) {
            for (const auto& [e, sign] : face) {
                (void)sign;
                const uint32_t de = maps_[edges_[e].edge.rho_src].rows;
                for (uint32_t r = 0; r < de; ++r) covered[edge_off[e] + r] = 1;
            }
        }

        bool found = false;
        std::size_t tried = 0;
        constexpr std::size_t kMaxTried = 512;
        for (const auto& face : faces) {
            if (found || tried >= kMaxTried) break;
            uint32_t fd = 0;
            for (const auto& [e, sign] : face) {
                (void)sign;
                fd = std::max<uint32_t>(fd, maps_[edges_[e].edge.rho_src].rows);
            }
            for (uint32_t r = 0; r < fd && !found && tried < kMaxTried; ++r) {
                uint32_t pivot = std::numeric_limits<uint32_t>::max();
                double pivot_sign = 1.0;
                for (const auto& [e, sign] : face) {
                    if (maps_[edges_[e].edge.rho_src].rows > r) {
                        pivot = e;
                        pivot_sign = sign;
                        break;
                    }
                }
                if (pivot == std::numeric_limits<uint32_t>::max()) continue;
                for (const auto& [e, sign] : face) {
                    if (e == pivot || maps_[edges_[e].edge.rho_src].rows <= r) continue;
                    std::vector<double> y(m, 0.0);
                    y[edge_off[pivot] + r] = pivot_sign;
                    y[edge_off[e] + r] = -sign;
                    ++tried;
                    if (accept(std::move(y))) {
                        found = true;
                        break;
                    }
                }
            }
        }
        for (uint32_t j = 0; j < m && !found && tried < kMaxTried; ++j) {
            if (covered[j]) continue;
            std::vector<double> y(m, 0.0);
            y[j] = 1.0;
            ++tried;
            if (accept(std::move(y))) found = true;
        }

        if (found) {
            struct Witness {
                double energy;
                std::string text;
            };
            std::vector<Witness> witnesses;
            double max_energy = 0.0;
            std::vector<double> energy(ne, 0.0);
            for (std::size_t k = 0; k < ne; ++k) {
                double e_energy = 0.0;
                for (uint32_t r = edge_off[k]; r < edge_off[k + 1]; ++r) {
                    e_energy += residual[r] * residual[r];
                }
                energy[k] = e_energy;
                max_energy = std::max(max_energy, e_energy);
            }
            for (std::size_t k = 0; k < ne; ++k) {
                if (!(energy[k] > 1e-12 * max_energy)) continue;
                const SheafEdge& e = edges_[k].edge;
                const std::string& pa = node_plane(e.src_node);
                const std::string& pb = node_plane(e.dst_node);
                std::string text = "plane_a=" + (pa.empty() ? std::string("-") : pa) +
                                   "|plane_b=" + (pb.empty() ? std::string("-") : pb) +
                                   "|node_a=" + node_label(e.src_node) +
                                   "|node_b=" + node_label(e.dst_node) +
                                   "|edge=" + (edges_[k].label.empty()
                                                   ? node_label(e.src_node) + "->" +
                                                         node_label(e.dst_node)
                                                   : edges_[k].label) +
                                   "|residual=" + fmt_sci(energy[k]);
                witnesses.push_back(Witness{energy[k], std::move(text)});
            }
            std::sort(witnesses.begin(), witnesses.end(), [](const Witness& a, const Witness& b) {
                if (a.energy != b.energy) return a.energy > b.energy;
                return a.text < b.text;
            });
            for (std::size_t i = 0; i < witnesses.size() && i < 8; ++i) {
                report.obstruction_witnesses.push_back(std::move(witnesses[i].text));
            }
        }
    }

    finish_receipt();
    return report;
}

// ============================================================================
// MAG projection
// ============================================================================

SheafCohomologyReport compute_mag_cohomology(const arch::MacroArchGraph& mag,
                                             double rank_tol) {
    InternedCellularSheaf sheaf;
    std::map<std::string, uint32_t, std::less<>> ids;
    for (const arch::Node* node : mag.nodes()) {
        ids[node->id] = sheaf.intern_node(node->id, node->master_plane, 1);
    }
    const std::array<double, 1> kOne{1.0};
    const std::array<double, 1> kZero{0.0};
    const RestrictionMapId map_one = sheaf.intern_map(kOne, 1, 1);
    const RestrictionMapId map_zero = sheaf.intern_map(kZero, 1, 1);
    for (const arch::Edge* edge : mag.edges()) {
        const auto from = ids.find(edge->from);
        const auto to = ids.find(edge->to);
        if (from == ids.end() || to == ids.end()) continue;
        const arch::Node* a = mag.node(edge->from);
        const arch::Node* b = mag.node(edge->to);
        const bool obs_a = a != nullptr && a->evidence == arch::EvidenceState::Observed;
        const bool obs_b = b != nullptr && b->evidence == arch::EvidenceState::Observed;
        SheafEdge se;
        se.src_node = from->second;
        se.dst_node = to->second;
        se.rho_src = obs_a ? map_one : map_zero;
        se.rho_dst = obs_b ? map_one : map_zero;
        sheaf.add_edge(se, edge->from + "->" + edge->to);
    }
    return sheaf.compute_cohomology(rank_tol);
}

// ============================================================================
// Workspace interface sheaf
// ============================================================================
namespace {

// Effective channel identifications of a link: the declared relation, or the
// identity on every coordinate when the relation is implicit (plain include).
std::vector<std::pair<uint16_t, uint16_t>> effective_pairs(
    uint16_t d, const std::vector<std::pair<uint16_t, uint16_t>>& declared) {
    if (!declared.empty()) return declared;
    std::vector<std::pair<uint16_t, uint16_t>> id;
    id.reserve(d);
    for (uint16_t k = 0; k < d; ++k) id.emplace_back(k, k);
    return id;
}

struct LocalLink {
    uint32_t from{0};
    uint32_t to{0};
    std::string label;
    std::vector<std::pair<uint16_t, uint16_t>> pairs;  // effective, non-empty
};

struct LocalSolve {
    uint32_t node_coords{0};
    uint32_t edge_coords{0};
    uint32_t rank_d0{0};
    uint32_t rank_d1{0};
    uint32_t dim_h0{0};
    uint32_t dim_h1{0};
    uint32_t copy_components{0};
    bool exact{true};
    std::vector<std::vector<uint32_t>> broken_links;  // fundamental cycles that twist
};

// Exact sparse solve of one connected component of the sheaf complex.
//   rank d0 = (#coordinate copies) - (#components of the copy graph), because
//   every d0 row has exactly one +1 and one -1 (an oriented incidence row);
//   rank d1 = number of face rows, each independent through its unique non-tree
//   edge coordinate and injective by construction.
LocalSolve solve_local(uint16_t d, uint32_t nv, const std::vector<LocalLink>& links) {
    LocalSolve s;
    s.node_coords = nv * d;
    const std::size_t copies = static_cast<std::size_t>(nv) * d;
    UnionFind uf(copies);
    for (const LocalLink& l : links) {
        s.edge_coords += static_cast<uint32_t>(l.pairs.size());
        for (const auto& [a, b] : l.pairs) {
            if (a >= d || b >= d) {
                s.exact = false;
                continue;
            }
            uf.unite(l.from * d + a, l.to * d + b);
        }
    }
    uint32_t comps = 0;
    for (std::size_t i = 0; i < copies; ++i) {
        if (uf.find(static_cast<uint32_t>(i)) == i) ++comps;
    }
    s.copy_components = comps;
    s.rank_d0 = static_cast<uint32_t>(copies) - comps;
    s.dim_h0 = comps;

    // Spanning forest of the base graph, then one fundamental cycle per
    // non-tree edge.
    UnionFind base(nv);
    std::vector<std::vector<std::pair<uint32_t, uint32_t>>> tree(nv);  // neighbor, link
    std::vector<uint32_t> non_tree;
    for (uint32_t i = 0; i < links.size(); ++i) {
        const uint32_t u = links[i].from;
        const uint32_t v = links[i].to;
        if (u != v && base.unite(u, v)) {
            tree[u].emplace_back(v, i);
            tree[v].emplace_back(u, i);
        } else {
            non_tree.push_back(i);
        }
    }

    constexpr uint32_t kNone = std::numeric_limits<uint32_t>::max();
    for (const uint32_t k : non_tree) {
        const uint32_t u = links[k].from;
        const uint32_t v = links[k].to;
        if (u == v) continue;  // a loop's CW boundary is 0: it stays in ker d1
        std::vector<uint32_t> parent(nv, kNone);
        std::vector<uint32_t> parent_link(nv, kNone);
        std::vector<uint32_t> queue;
        queue.push_back(u);
        parent[u] = u;
        bool found = false;
        for (std::size_t head = 0; head < queue.size() && !found; ++head) {
            const uint32_t x = queue[head];
            for (const auto& [y, e] : tree[x]) {
                if (parent[y] != kNone) continue;
                parent[y] = x;
                parent_link[y] = e;
                if (y == v) {
                    found = true;
                    break;
                }
                queue.push_back(y);
            }
        }
        if (!found) {
            s.exact = false;
            continue;
        }
        // Tree path in u -> v order.
        std::vector<std::pair<uint32_t, uint32_t>> path;  // node at the start, link
        for (uint32_t x = v; x != u; x = parent[x]) path.emplace_back(parent[x], parent_link[x]);
        std::reverse(path.begin(), path.end());

        std::vector<uint32_t> cycle_links;
        cycle_links.reserve(path.size() + 1);
        for (const auto& [x, e] : path) {
            (void)x;
            cycle_links.push_back(e);
        }
        cycle_links.push_back(k);

        std::vector<uint32_t> broken_coords;
        for (uint16_t c = 0; c < d; ++c) {
            int b = -1;
            for (const auto& [a, bb] : links[k].pairs) {
                if (a == c) {
                    b = bb;
                    break;
                }
            }
            if (b < 0) continue;  // closing edge does not constrain this coordinate
            int cur = c;
            bool transported = true;
            for (const auto& [x, e] : path) {
                int nxt = -1;
                for (const auto& [a, bb] : links[e].pairs) {
                    if (links[e].from == x && a == cur) {
                        nxt = bb;
                        break;
                    }
                    if (links[e].to == x && bb == cur) {
                        nxt = a;
                        break;
                    }
                }
                if (nxt < 0) {
                    transported = false;
                    break;
                }
                cur = nxt;
            }
            if (!transported) continue;
            if (cur == b) {
                ++s.rank_d1;  // a genuine 2-cell: d1 d0 == 0 on this row
            } else {
                broken_coords.push_back(c);
            }
        }
        if (!broken_coords.empty()) s.broken_links.push_back(std::move(cycle_links));
    }

    const uint32_t ker1 = s.edge_coords - s.rank_d1;
    if (ker1 < s.rank_d0) {
        // A face was built that is not in ker d1: never round this to zero.
        s.exact = false;
        s.dim_h1 = 0;
    } else {
        s.dim_h1 = ker1 - s.rank_d0;
    }
    return s;
}

// H1 of the sub-sheaf spanned by a subset of links (endpoints re-indexed).
uint32_t h1_of_subset(uint16_t d, const std::vector<LocalLink>& links,
                     const std::vector<uint32_t>& subset) {
    std::map<uint32_t, uint32_t> idx;
    for (const uint32_t e : subset) {
        for (const uint32_t n : {links[e].from, links[e].to}) {
            if (idx.find(n) == idx.end()) idx.emplace(n, static_cast<uint32_t>(idx.size()));
        }
    }
    std::vector<LocalLink> sub;
    sub.reserve(subset.size());
    for (const uint32_t e : subset) {
        LocalLink l = links[e];
        l.from = idx[l.from];
        l.to = idx[l.to];
        sub.push_back(std::move(l));
    }
    const LocalSolve r = solve_local(d, static_cast<uint32_t>(idx.size()), sub);
    return r.exact ? r.dim_h1 : 0;
}

// Greedy support minimization: drop one link at a time while H1 stays nonzero.
// Exact for the returned set (every proper one-link deletion was tested), but
// only over the cycle it started from; a leftover of the original cycle is not
// re-examined. Sets longer than the cap are returned whole and not minimal.
std::vector<uint32_t> minimize_links(uint16_t d, const std::vector<LocalLink>& links,
                                    std::vector<uint32_t> support, uint32_t max_links,
                                    bool* minimal) {
    *minimal = true;
    if (support.size() > max_links) {
        *minimal = false;
        return support;
    }
    if (h1_of_subset(d, links, support) == 0) {
        *minimal = false;
        return support;
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (std::size_t i = 0; i < support.size(); ++i) {
            std::vector<uint32_t> candidate = support;
            candidate.erase(candidate.begin() + static_cast<std::ptrdiff_t>(i));
            if (h1_of_subset(d, links, candidate) > 0) {
                support = std::move(candidate);
                changed = true;
                break;
            }
        }
    }
    return support;
}

std::string join_sorted(std::vector<std::string> items) {
    std::sort(items.begin(), items.end());
    items.erase(std::unique(items.begin(), items.end()), items.end());
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out += ',';
        out += items[i];
    }
    return out;
}

} // namespace

WorkspaceSheaf::WorkspaceSheaf(uint16_t stalk_dim) : stalk_dim_(stalk_dim) {
    if (stalk_dim_ == 0) {
        throw std::invalid_argument("workspace_sheaf: stalk dimension must be positive");
    }
}

void WorkspaceSheaf::set_node(FileInterfaceFacts facts) {
    if (facts.file.empty()) throw std::invalid_argument("workspace_sheaf: node without id");
    if (facts.facets.size() != stalk_dim_) {
        throw std::invalid_argument("workspace_sheaf: facet vector must have stalk_dim entries");
    }
    Node& n = nodes_[facts.file];
    n.module = std::move(facts.module);
    n.facets = std::move(facts.facets);
    n.revision = ++revision_;
}

bool WorkspaceSheaf::remove_node(const std::string& file) {
    const auto it = nodes_.find(file);
    if (it == nodes_.end()) return false;
    nodes_.erase(it);
    for (auto l = links_.begin(); l != links_.end();) {
        if (l->second.from == file || l->second.to == file) {
            l = links_.erase(l);
        } else {
            ++l;
        }
    }
    ++revision_;
    return true;
}

void WorkspaceSheaf::set_link(InterfaceLink link) {
    if (link.label.empty()) throw std::invalid_argument("workspace_sheaf: link without label");
    if (link.from.empty() || link.to.empty()) {
        throw std::invalid_argument("workspace_sheaf: link without endpoints");
    }
    std::vector<int> seen(stalk_dim_, -1);
    for (const auto& [a, b] : link.pairs) {
        if (a >= stalk_dim_ || b >= stalk_dim_) {
            throw std::invalid_argument("workspace_sheaf: channel pair out of range");
        }
        if (seen[a] >= 0) {
            throw std::invalid_argument("workspace_sheaf: duplicate from-coordinate in link");
        }
        seen[a] = b;
    }
    const std::string endpoints[2] = {link.from, link.to};
    for (const std::string& id : endpoints) {
        if (nodes_.find(id) == nodes_.end()) {
            Node n;
            n.facets.assign(stalk_dim_, 0);
            n.revision = ++revision_;
            nodes_.emplace(id, std::move(n));
        }
    }
    Link& l = links_[link.label];
    l.from = std::move(link.from);
    l.to = std::move(link.to);
    l.pairs = std::move(link.pairs);
    l.revision = ++revision_;
}

bool WorkspaceSheaf::remove_link(const std::string& label) {
    const auto it = links_.find(label);
    if (it == links_.end()) return false;
    links_.erase(it);
    ++revision_;
    return true;
}

void WorkspaceSheaf::clear() {
    nodes_.clear();
    links_.clear();
    cache_.clear();
    ++revision_;
}

WorkspaceSheafUndo WorkspaceSheaf::apply(const WorkspaceSheafPatch& patch) {
    WorkspaceSheafUndo undo;
    undo.revision = revision_;

    std::map<std::string, char, std::less<>> node_keys;
    std::map<std::string, char, std::less<>> link_keys;
    std::map<std::string, char, std::less<>> removed_nodes;
    for (const FileInterfaceFacts& f : patch.upsert_nodes) node_keys[f.file] = 1;
    for (const std::string& id : patch.remove_nodes) {
        node_keys[id] = 1;
        removed_nodes[id] = 1;
    }
    for (const InterfaceLink& l : patch.upsert_links) {
        node_keys[l.from] = 1;
        node_keys[l.to] = 1;
        link_keys[l.label] = 1;
    }
    for (const std::string& label : patch.remove_links) link_keys[label] = 1;
    for (const auto& entry : links_) {
        if (removed_nodes.find(entry.second.from) != removed_nodes.end() ||
            removed_nodes.find(entry.second.to) != removed_nodes.end()) {
            link_keys[entry.first] = 1;
        }
    }

    for (const auto& entry : node_keys) {
        const auto it = nodes_.find(entry.first);
        if (it == nodes_.end()) {
            undo.nodes_that_were_absent.push_back(entry.first);
        } else {
            undo.restore_nodes.push_back(
                FileInterfaceFacts{entry.first, it->second.module, it->second.facets});
        }
    }
    for (const auto& entry : link_keys) {
        const auto it = links_.find(entry.first);
        if (it == links_.end()) {
            undo.links_that_were_absent.push_back(entry.first);
        } else {
            undo.restore_links.push_back(
                InterfaceLink{it->second.from, it->second.to, entry.first, it->second.pairs});
        }
    }

    for (const std::string& id : patch.remove_nodes) (void)remove_node(id);
    for (const std::string& label : patch.remove_links) (void)remove_link(label);
    for (const FileInterfaceFacts& f : patch.upsert_nodes) set_node(f);
    for (const InterfaceLink& l : patch.upsert_links) set_link(l);
    return undo;
}

void WorkspaceSheaf::revert(const WorkspaceSheafUndo& undo) {
    for (const std::string& label : undo.links_that_were_absent) links_.erase(label);
    for (const InterfaceLink& l : undo.restore_links) {
        links_[l.label] = Link{l.from, l.to, l.pairs, 0};
    }
    for (const std::string& id : undo.nodes_that_were_absent) nodes_.erase(id);
    for (const FileInterfaceFacts& f : undo.restore_nodes) {
        nodes_[f.file] = Node{f.module, f.facets, 0};
    }
    revision_ = undo.revision;
}

WorkspaceSheafReport WorkspaceSheaf::report() const { return compute(true); }

WorkspaceSheafReport WorkspaceSheaf::full_report() const { return compute(false); }

WorkspaceSheafReport WorkspaceSheaf::update_seam_incremental(
    const WorkspaceSheafPatch& patch) {
    (void)apply(patch);
    WorkspaceSheafReport inc = report();
    const WorkspaceSheafReport batch = full_report();
    const bool parity_ok =
        inc.dim_h0 == batch.dim_h0 &&
        inc.dim_h1 == batch.dim_h1 &&
        inc.rank_d0 == batch.rank_d0 &&
        inc.rank_d1 == batch.rank_d1 &&
        inc.face_count == batch.face_count &&
        inc.edge_coords == batch.edge_coords &&
        inc.node_coords == batch.node_coords &&
        inc.components == batch.components &&
        inc.exact == batch.exact &&
        inc.euler_verified == batch.euler_verified &&
        inc.receipt_sha256 == batch.receipt_sha256;
    if (!parity_ok) {
        inc.exact = false;
        inc.nodata_reason = "RED:sheaf-incremental-parity-mismatch";
    }
    return inc;
}

WorkspaceSheafReport WorkspaceSheaf::compute(bool use_cache) const {
    WorkspaceSheafReport report;
    report.stalk_dim = stalk_dim_;
    report.incremental = use_cache;

    std::vector<std::string> ids;
    std::vector<const Node*> recs;
    std::map<std::string, uint32_t, std::less<>> index;
    for (const auto& entry : nodes_) {
        index.emplace(entry.first, static_cast<uint32_t>(ids.size()));
        ids.push_back(entry.first);
        recs.push_back(&entry.second);
    }
    const uint32_t nv = static_cast<uint32_t>(ids.size());

    UnionFind base(nv);
    for (const auto& entry : links_) {
        const auto a = index.find(entry.second.from);
        const auto b = index.find(entry.second.to);
        if (a != index.end() && b != index.end()) base.unite(a->second, b->second);
    }
    std::map<uint32_t, std::vector<uint32_t>> groups;
    for (uint32_t i = 0; i < nv; ++i) groups[base.find(i)].push_back(i);
    report.components = static_cast<uint32_t>(groups.size());

    bool exact = true;
    std::string nodata;
    // One pass over the links: each lands in the component of its source.
    std::map<uint32_t, std::vector<std::pair<std::string, const Link*>>> group_links;
    for (const auto& entry : links_) {
        const auto a = index.find(entry.second.from);
        const auto b = index.find(entry.second.to);
        if (a == index.end()) continue;
        if (b == index.end()) {
            exact = false;
            if (nodata.empty()) nodata = "NODATA:workspace-sheaf:dangling-link";
            continue;
        }
        group_links[base.find(a->second)].emplace_back(entry.first, &entry.second);
    }
    std::map<std::string, CachedComponent, std::less<>> next_cache;
    const std::vector<std::pair<std::string, const Link*>> no_links;

    for (const auto& group : groups) {
        const std::vector<uint32_t>& members = group.second;
        std::map<std::string, uint32_t, std::less<>> local;
        for (const uint32_t g : members) local.emplace(ids[g], static_cast<uint32_t>(local.size()));

        const auto found = group_links.find(group.first);
        const std::vector<std::pair<std::string, const Link*>>& comp_links =
            found == group_links.end() ? no_links : found->second;

        std::uint64_t stamp = 1469598103934665603ull;
        const auto mix = [&stamp](const std::string& text) {
            for (const unsigned char c : text) {
                stamp ^= c;
                stamp *= 1099511628211ull;
            }
        };
        const auto mix_num = [&stamp](std::uint64_t v) {
            for (int k = 0; k < 8; ++k) {
                stamp ^= (v >> (8 * k)) & 0xffu;
                stamp *= 1099511628211ull;
            }
        };
        for (const uint32_t g : members) {
            mix(ids[g]);
            mix_num(recs[g]->revision);
        }
        for (const auto& entry : comp_links) {
            mix(entry.first);
            mix_num(entry.second->revision);
        }

        const std::string key = ids[members.front()];
        CachedComponent cc;
        const auto cached = cache_.find(key);
        if (use_cache && cached != cache_.end() && cached->second.stamp == stamp) {
            cc = cached->second;
            ++report.components_reused;
        } else {
            ++report.components_recomputed;
            std::vector<LocalLink> local_links;
            local_links.reserve(comp_links.size());
            for (const auto& entry : comp_links) {
                const Link& l = *entry.second;
                local_links.push_back(LocalLink{local[l.from], local[l.to], entry.first,
                                                effective_pairs(stalk_dim_, l.pairs)});
            }
            const LocalSolve ls =
                solve_local(stalk_dim_, static_cast<uint32_t>(members.size()), local_links);
            cc.stamp = stamp;
            cc.dim_h0 = ls.dim_h0;
            cc.dim_h1 = ls.dim_h1;
            cc.rank_d0 = ls.rank_d0;
            cc.rank_d1 = ls.rank_d1;
            cc.faces = ls.rank_d1;
            cc.edge_coords = ls.edge_coords;
            cc.exact = ls.exact;
            for (const std::vector<uint32_t>& support : ls.broken_links) {
                bool minimal = true;
                const std::vector<uint32_t> reduced =
                    minimize_links(stalk_dim_, local_links, support, kMaxMinimizeLinks, &minimal);
                BrokenCycle bc;
                for (const uint32_t e : reduced) {
                    bc.links.push_back(local_links[e].label);
                    bc.files.push_back(ids[members[local_links[e].from]]);
                    bc.files.push_back(ids[members[local_links[e].to]]);
                }
                std::sort(bc.files.begin(), bc.files.end());
                bc.files.erase(std::unique(bc.files.begin(), bc.files.end()), bc.files.end());
                bc.minimal = minimal;
                bc.detail = "h1=" + std::to_string(h1_of_subset(stalk_dim_, local_links, reduced)) +
                            ";links=" + std::to_string(reduced.size()) +
                            ";minimal=" + (minimal ? "1" : "0");
                cc.broken.push_back(std::move(bc));
            }
        }

        report.node_coords += static_cast<uint32_t>(members.size()) * stalk_dim_;
        report.edge_coords += cc.edge_coords;
        report.rank_d0 += cc.rank_d0;
        report.rank_d1 += cc.rank_d1;
        report.face_count += cc.faces;
        report.dim_h0 += cc.dim_h0;
        report.dim_h1 += cc.dim_h1;
        for (const BrokenCycle& bc : cc.broken) report.broken_cycles.push_back(bc);
        if (!cc.exact) {
            exact = false;
            if (nodata.empty()) nodata = "NODATA:workspace-sheaf:non-exact-component";
        }
        next_cache.emplace(key, std::move(cc));
    }
    cache_ = std::move(next_cache);

    report.node_count = static_cast<std::uint32_t>(nodes_.size());
    report.link_count = static_cast<std::uint32_t>(links_.size());
    report.exact = exact;
    const int64_t euler_cohom =
        static_cast<int64_t>(report.dim_h0) - static_cast<int64_t>(report.dim_h1);
    const int64_t euler_complex =
        static_cast<int64_t>(report.node_coords) -
        static_cast<int64_t>(report.edge_coords) +
        static_cast<int64_t>(report.face_count);
    report.euler_verified = report.exact && (euler_cohom == euler_complex);
    if (report.exact && !report.euler_verified) {
        report.exact = false;
        nodata = "RED:sheaf-euler-mismatch";
    }
    report.nodata_reason = report.exact ? std::string() : nodata;
    std::sort(report.broken_cycles.begin(), report.broken_cycles.end(),
              [](const BrokenCycle& a, const BrokenCycle& b) {
                  return join_sorted(a.files) < join_sorted(b.files);
              });

    std::string canonical = "workspace-sheaf/v1;d=" + std::to_string(stalk_dim_) +
                            ";v=" + std::to_string(report.node_count) +
                            ";e=" + std::to_string(report.link_count) +
                            ";n=" + std::to_string(report.node_coords) +
                            ";m=" + std::to_string(report.edge_coords) +
                            ";r0=" + std::to_string(report.rank_d0) +
                            ";r1=" + std::to_string(report.rank_d1) +
                            ";f=" + std::to_string(report.face_count) +
                            ";h0=" + std::to_string(report.dim_h0) +
                            ";h1=" + std::to_string(report.dim_h1) +
                            ";c=" + std::to_string(report.components) +
                            ";ex=" + (report.exact ? "1" : "0") +
                            ";eu=" + (report.euler_verified ? "1" : "0") +
                            ";nd=" + report.nodata_reason + ";b=";
    for (const BrokenCycle& bc : report.broken_cycles) {
        canonical += join_sorted(bc.files) + "[" + join_sorted(bc.links) + "]" +
                     (bc.minimal ? "m" : "n") + ";";
    }
    report.receipt_sha256 = cyber::core::sha256_hex(std::string_view(canonical));
    return report;
}

WorkspacePatchVerdict WorkspaceSheaf::gate(const WorkspaceSheafPatch& patch,
                                           std::uint32_t max_named_cycles) const {
    WorkspaceSheaf scratch(*this);
    (void)scratch.apply(patch);
    const SheafExactGateVerdict exact = scratch.gate_exact();
    const WorkspaceSheafReport& r = exact.report;

    WorkspacePatchVerdict verdict;
    verdict.report = r;
    if (exact.status == SheafGateStatus::NoData) {
        verdict.accepted = false;
        const std::string nd = exact.nodata_reason.empty()
                                   ? (exact.reason.empty() ? std::string("NODATA:sheaf-gate")
                                                           : exact.reason)
                                   : exact.nodata_reason;
        verdict.reason = "REFUSE:" + nd;
        return verdict;
    }
    if (exact.status == SheafGateStatus::Contradiction || r.dim_h1 > 0) {
        if (exact.status != SheafGateStatus::Contradiction) {
            /* Defensive: exact H^1 > 0 without a verified certificate is never
             * accepted as a proof; fail closed as typed NODATA. */
            verdict.accepted = false;
            verdict.reason = "REFUSE:NODATA:sheaf-certificate-missing";
            return verdict;
        }
        verdict.accepted = false;
        verdict.broken_cycles = r.broken_cycles;
        std::string reason = "REFUSE:sheaf-h1:dim_h1=" + std::to_string(r.dim_h1) +
                             ":certificates_verified=" +
                             std::to_string(exact.certificates_verified);
        const std::size_t named = std::min<std::size_t>(max_named_cycles, r.broken_cycles.size());
        for (std::size_t i = 0; i < named; ++i) {
            reason += ";cycle[" + std::to_string(i) + "]=" + join_sorted(r.broken_cycles[i].files) +
                      (r.broken_cycles[i].minimal ? "(LOCALLY_SHORTENED)" : "(bounded)");
        }
        verdict.reason = std::move(reason);
        return verdict;
    }
    if (exact.status != SheafGateStatus::Pass || !r.exact || !r.euler_verified) {
        verdict.accepted = false;
        verdict.reason = "REFUSE:NODATA:sheaf-gate-not-pass";
        return verdict;
    }
    verdict.accepted = true;
    verdict.reason = "ACCEPT:sheaf-h1=0:dim_h0=" + std::to_string(r.dim_h0) +
                     ":components=" + std::to_string(r.components);
    return verdict;
}

namespace {

void append_le_u64(std::string& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<char>((v >> (8 * i)) & 0xffu));
    }
}

struct CanonicalC1Coord {
    uint32_t from{0};
    uint32_t to{0};
    uint16_t a{0};
    uint16_t b{0};
    std::string label;
};

struct CanonicalWorkspaceComplex {
    uint16_t d{0};
    uint32_t nv{0};
    bool ok{true};
    std::vector<CanonicalC1Coord> coords;
    std::vector<std::vector<std::pair<uint32_t, int>>> faces;  // (coord_idx, sign)
    std::vector<uint32_t> candidate_broken_coords;
};

template <typename NodeMap, typename LinkMap>
CanonicalWorkspaceComplex build_canonical_complex(uint16_t d, const NodeMap& nodes,
                                                  const LinkMap& links) {
    CanonicalWorkspaceComplex out;
    out.d = d;
    std::map<std::string, uint32_t, std::less<>> node_idx;
    for (const auto& entry : nodes) {
        node_idx.emplace(entry.first, static_cast<uint32_t>(node_idx.size()));
    }
    out.nv = static_cast<uint32_t>(node_idx.size());

    struct FlatLink {
        uint32_t from{0};
        uint32_t to{0};
        std::vector<std::pair<uint16_t, uint16_t>> pairs;
        uint32_t coord_base{0};
    };
    std::vector<FlatLink> flat;
    flat.reserve(links.size());
    for (const auto& entry : links) {
        const auto a = node_idx.find(entry.second.from);
        const auto b = node_idx.find(entry.second.to);
        if (a == node_idx.end() || b == node_idx.end()) {
            out.ok = false;
            return out;
        }
        FlatLink fl;
        fl.from = a->second;
        fl.to = b->second;
        fl.pairs = effective_pairs(d, entry.second.pairs);
        fl.coord_base = static_cast<uint32_t>(out.coords.size());
        for (const auto& [pa, pb] : fl.pairs) {
            if (pa >= d || pb >= d) {
                out.ok = false;
                return out;
            }
            out.coords.push_back(CanonicalC1Coord{fl.from, fl.to, pa, pb, entry.first});
        }
        flat.push_back(std::move(fl));
    }

    UnionFind base(out.nv);
    std::vector<std::vector<std::pair<uint32_t, uint32_t>>> tree(out.nv);
    std::vector<uint32_t> non_tree;
    for (uint32_t i = 0; i < flat.size(); ++i) {
        if (flat[i].from != flat[i].to && base.unite(flat[i].from, flat[i].to)) {
            tree[flat[i].from].emplace_back(flat[i].to, i);
            tree[flat[i].to].emplace_back(flat[i].from, i);
        } else {
            non_tree.push_back(i);
        }
    }

    constexpr uint32_t kNone = std::numeric_limits<uint32_t>::max();
    for (const uint32_t k : non_tree) {
        const uint32_t u = flat[k].from;
        const uint32_t v = flat[k].to;
        if (u == v) {
            // Self-loop: CW boundary is 0, so every pair stays in ker(d1).
            for (uint32_t p = 0; p < flat[k].pairs.size(); ++p) {
                out.candidate_broken_coords.push_back(flat[k].coord_base + p);
            }
            continue;
        }
        std::vector<uint32_t> parent(out.nv, kNone);
        std::vector<uint32_t> parent_link(out.nv, kNone);
        std::vector<uint32_t> queue;
        queue.push_back(u);
        parent[u] = u;
        bool found = false;
        for (std::size_t head = 0; head < queue.size() && !found; ++head) {
            const uint32_t x = queue[head];
            for (const auto& [y, e] : tree[x]) {
                if (parent[y] != kNone) continue;
                parent[y] = x;
                parent_link[y] = e;
                if (y == v) {
                    found = true;
                    break;
                }
                queue.push_back(y);
            }
        }
        if (!found) {
            out.ok = false;
            return out;
        }
        std::vector<std::pair<uint32_t, uint32_t>> path;
        for (uint32_t x = v; x != u; x = parent[x]) {
            path.emplace_back(parent[x], parent_link[x]);
        }
        std::reverse(path.begin(), path.end());

        for (uint16_t c = 0; c < d; ++c) {
            int b = -1;
            uint32_t close_pair_idx = 0;
            for (uint32_t p = 0; p < flat[k].pairs.size(); ++p) {
                if (flat[k].pairs[p].first == c) {
                    b = flat[k].pairs[p].second;
                    close_pair_idx = p;
                    break;
                }
            }
            if (b < 0) continue;
            const uint32_t close_coord = flat[k].coord_base + close_pair_idx;
            int cur = c;
            bool transported = true;
            std::vector<std::pair<uint32_t, int>> face_terms;
            face_terms.reserve(path.size() + 1);
            for (const auto& [x, e] : path) {
                int nxt = -1;
                int sign = 1;
                uint32_t step_pair_idx = 0;
                for (uint32_t p = 0; p < flat[e].pairs.size(); ++p) {
                    const auto [a, bb] = flat[e].pairs[p];
                    if (flat[e].from == x && a == cur) {
                        nxt = bb;
                        sign = 1;
                        step_pair_idx = p;
                        break;
                    }
                    if (flat[e].to == x && bb == cur) {
                        nxt = a;
                        sign = -1;
                        step_pair_idx = p;
                        break;
                    }
                }
                if (nxt < 0) {
                    transported = false;
                    break;
                }
                face_terms.emplace_back(flat[e].coord_base + step_pair_idx, sign);
                cur = nxt;
            }
            if (!transported) continue;
            if (cur == b) {
                // d1(d0 x) = (x_{v,b} - x_{u,c}) - (x_{v,b} - x_{u,c}) = 0.
                face_terms.emplace_back(close_coord, -1);
                out.faces.push_back(std::move(face_terms));
            } else {
                out.candidate_broken_coords.push_back(close_coord);
            }
        }
    }
    return out;
}

} // namespace

std::string sheaf_dual_certificate_sha256(const SheafDualCertificate& cert) {
    std::string buf = "workspace-sheaf-dual-cert/v1;";
    append_le_u64(buf, static_cast<uint64_t>(cert.cocycle_y.size()));
    for (int64_t v : cert.cocycle_y) append_le_u64(buf, static_cast<uint64_t>(v));
    append_le_u64(buf, static_cast<uint64_t>(cert.dual_phi.size()));
    for (int64_t v : cert.dual_phi) append_le_u64(buf, static_cast<uint64_t>(v));
    append_le_u64(buf, static_cast<uint64_t>(cert.minimality_label.size()));
    buf += cert.minimality_label;
    return cyber::core::sha256_hex(std::string_view(buf));
}

bool verify_dual_certificate(const WorkspaceSheaf& s, const SheafDualCertificate& cert) {
    if (cert.minimality_label != "LOCALLY_SHORTENED" &&
        cert.minimality_label != "PROVEN_MINIMUM") {
        return false;
    }
    if (cert.is_proven_minimum != (cert.minimality_label == "PROVEN_MINIMUM")) {
        return false;
    }
    if (!cert.certificate_sha256.empty() &&
        cert.certificate_sha256 != sheaf_dual_certificate_sha256(cert)) {
        return false;
    }
    const CanonicalWorkspaceComplex complex =
        build_canonical_complex(s.stalk_dim_, s.nodes_, s.links_);
    if (!complex.ok) return false;
    const std::size_t m = complex.coords.size();
    if (m == 0 || cert.cocycle_y.size() != m || cert.dual_phi.size() != m) return false;

    const std::size_t n = static_cast<std::size_t>(complex.nv) * complex.d;
    // 1. Exact check: phi o d0 == 0 at every vertex stalk coordinate.
    std::vector<__int128> cobound(n, 0);
    for (std::size_t i = 0; i < m; ++i) {
        const __int128 phi_i = static_cast<__int128>(cert.dual_phi[i]);
        if (phi_i == 0) continue;
        const CanonicalC1Coord& c = complex.coords[i];
        const std::size_t src = static_cast<std::size_t>(c.from) * complex.d + c.a;
        const std::size_t dst = static_cast<std::size_t>(c.to) * complex.d + c.b;
        if (__builtin_add_overflow(cobound[dst], phi_i, &cobound[dst])) return false;
        if (__builtin_sub_overflow(cobound[src], phi_i, &cobound[src])) return false;
    }
    for (__int128 v : cobound) {
        if (v != 0) return false;
    }

    // 2. Exact check: phi(cocycle_y) == 1.
    __int128 pairing = 0;
    for (std::size_t i = 0; i < m; ++i) {
        __int128 term = 0;
        if (__builtin_mul_overflow(static_cast<__int128>(cert.dual_phi[i]),
                                   static_cast<__int128>(cert.cocycle_y[i]), &term)) {
            return false;
        }
        if (__builtin_add_overflow(pairing, term, &pairing)) return false;
    }
    if (pairing != 1) return false;

    // 3. Exact check: d1(cocycle_y) == 0 on every genuine 2-cell.
    for (const auto& face : complex.faces) {
        __int128 acc = 0;
        for (const auto& [coord_idx, sign] : face) {
            const __int128 term =
                static_cast<__int128>(cert.cocycle_y[coord_idx]) * static_cast<__int128>(sign);
            if (__builtin_add_overflow(acc, term, &acc)) return false;
        }
        if (acc != 0) return false;
    }
    return true;
}

std::vector<SheafDualCertificate> WorkspaceSheaf::dual_certificates() const {
    std::vector<SheafDualCertificate> certs;
    const CanonicalWorkspaceComplex complex =
        build_canonical_complex(stalk_dim_, nodes_, links_);
    if (!complex.ok || complex.coords.empty() || complex.candidate_broken_coords.empty()) {
        return certs;
    }

    const std::size_t m = complex.coords.size();
    const std::size_t n = static_cast<std::size_t>(complex.nv) * complex.d;
    struct CopyAdj {
        uint32_t next{0};
        uint32_t coord_idx{0};
        int8_t sign{1};
    };
    std::vector<std::vector<CopyAdj>> adj(n);
    for (uint32_t i = 0; i < m; ++i) {
        const CanonicalC1Coord& c = complex.coords[i];
        const uint32_t u = c.from * complex.d + c.a;
        const uint32_t v = c.to * complex.d + c.b;
        adj[u].push_back(CopyAdj{v, i, 1});
        adj[v].push_back(CopyAdj{u, i, -1});
    }

    constexpr uint32_t kNone = std::numeric_limits<uint32_t>::max();
    for (const uint32_t close_idx : complex.candidate_broken_coords) {
        const CanonicalC1Coord& close = complex.coords[close_idx];
        const uint32_t start = close.to * complex.d + close.b;
        const uint32_t target = close.from * complex.d + close.a;

        std::vector<uint32_t> parent(n, kNone);
        std::vector<uint32_t> parent_coord(n, kNone);
        std::vector<int8_t> parent_sign(n, 0);
        std::vector<uint32_t> queue;
        queue.push_back(start);
        parent[start] = start;
        bool found = (start == target);
        for (std::size_t head = 0; head < queue.size() && !found; ++head) {
            const uint32_t cur = queue[head];
            for (const CopyAdj& edge : adj[cur]) {
                if (edge.coord_idx == close_idx) continue;
                if (parent[edge.next] != kNone) continue;
                parent[edge.next] = cur;
                parent_coord[edge.next] = edge.coord_idx;
                parent_sign[edge.next] = edge.sign;
                if (edge.next == target) {
                    found = true;
                    break;
                }
                queue.push_back(edge.next);
            }
        }
        if (!found) continue;

        SheafDualCertificate cert;
        cert.cocycle_y.assign(m, 0);
        cert.dual_phi.assign(m, 0);
        cert.cocycle_y[close_idx] = 1;
        cert.dual_phi[close_idx] = 1;
        for (uint32_t x = target; x != start; x = parent[x]) {
            cert.dual_phi[parent_coord[x]] += static_cast<int64_t>(parent_sign[x]);
        }
        cert.minimality_label = "LOCALLY_SHORTENED";
        cert.is_proven_minimum = false;
        std::set<std::string> cycle_labels;
        for (std::size_t i = 0; i < m; ++i) {
            if (cert.cocycle_y[i] != 0 || cert.dual_phi[i] != 0) {
                cycle_labels.insert(complex.coords[i].label);
            }
        }
        cert.witness_cycle.assign(cycle_labels.begin(), cycle_labels.end());
        cert.certificate_sha256 = sheaf_dual_certificate_sha256(cert);
        cert.exact_verified = verify_dual_certificate(*this, cert);
        if (cert.exact_verified) certs.push_back(std::move(cert));
    }
    return certs;
}

const char* sheaf_gate_status_name(SheafGateStatus status) noexcept {
    switch (status) {
        case SheafGateStatus::Pass:          return "PASS";
        case SheafGateStatus::Contradiction: return "CONTRADICTION";
        case SheafGateStatus::NoData:        return "NODATA";
    }
    return "NODATA";
}

SheafExactGateVerdict WorkspaceSheaf::gate_exact() const {
    const std::vector<SheafDualCertificate> derived = dual_certificates();
    return gate_exact(std::span<const SheafDualCertificate>(derived.data(), derived.size()));
}

SheafExactGateVerdict WorkspaceSheaf::gate_exact(
    std::span<const SheafDualCertificate> supplied_certificates) const {
    SheafExactGateVerdict v;
    v.report = full_report();
    v.report.incremental = false;
    v.status = SheafGateStatus::NoData;
    v.status_tag = "NODATA";

    auto nodata = [&](const std::string& reason) {
        v.status = SheafGateStatus::NoData;
        v.accepted = false;
        v.status_tag = "NODATA";
        v.nodata_reason = reason;
        v.reason = reason;
        return v;
    };

    if (!v.report.exact) {
        return nodata(v.report.nodata_reason.empty()
                          ? std::string("NODATA:sheaf-report-not-exact")
                          : "NODATA:" + v.report.nodata_reason);
    }
    if (!v.report.euler_verified) {
        return nodata("NODATA:sheaf-euler-audit-failed");
    }

    if (v.report.dim_h1 == 0) {
        v.status = SheafGateStatus::Pass;
        v.accepted = true;
        v.status_tag = "PASS";
        v.reason = "PASS:sheaf-h1=0:dim_h0=" + std::to_string(v.report.dim_h0) +
                   ":components=" + std::to_string(v.report.components) +
                   ":euler_verified=true";
        v.certificate_sha256 = v.report.receipt_sha256;
        return v;
    }

    /* Exact H^1 > 0: a CONTRADICTION verdict requires at least one exact
     * integer dual certificate that independently verifies against this sheaf. */
    if (supplied_certificates.empty()) {
        return nodata("NODATA:sheaf-certificate-missing");
    }
    std::uint32_t verified = 0;
    for (const SheafDualCertificate& cert : supplied_certificates) {
        if (!cert.exact_verified) {
            return nodata("NODATA:sheaf-certificate-not-exact");
        }
        if (!verify_dual_certificate(*this, cert)) {
            return nodata("NODATA:sheaf-certificate-invalid");
        }
        ++verified;
        if (v.certificate_sha256.empty()) {
            v.certificate_sha256 = cert.certificate_sha256.empty()
                                       ? sheaf_dual_certificate_sha256(cert)
                                       : cert.certificate_sha256;
        }
        v.certificates.push_back(cert);
    }
    if (verified == 0) {
        return nodata("NODATA:sheaf-certificate-missing");
    }

    v.certificates_verified = verified;
    v.status = SheafGateStatus::Contradiction;
    v.accepted = false;
    v.status_tag = "CONTRADICTION";
    v.reason = "CONTRADICTION:sheaf-h1:dim_h1=" +
               std::to_string(v.report.dim_h1) +
               ":certificates_verified=" + std::to_string(verified);
    v.nodata_reason.clear();
    return v;
}

SheafAdmmReport sheaf_admm_consensus(const WorkspaceSheaf& s,
                                     std::span<const double> initial_x,
                                     const SheafAdmmConfig& cfg) {
    SheafAdmmReport out;
    out.advisory_only = true;

    if (!(cfg.rho > 0.0) || !std::isfinite(cfg.rho) ||
        !(cfg.abs_tol >= 0.0) || !std::isfinite(cfg.abs_tol) ||
        !(cfg.rel_tol >= 0.0) || !std::isfinite(cfg.rel_tol)) {
        out.override_blocked = true;
        out.status = "NODATA:invalid-admm-config";
        return out;
    }

    const WorkspaceSheafReport exact = s.full_report();
    if (!exact.exact) {
        out.override_blocked = true;
        out.status = exact.nodata_reason.empty() ? std::string("NODATA:non-exact-sheaf")
                                                 : exact.nodata_reason;
        return out;
    }
    out.exact_dim_h1 = exact.dim_h1;
    out.exact_h1_zero = (exact.dim_h1 == 0);

    const CanonicalWorkspaceComplex complex =
        build_canonical_complex(s.stalk_dim_, s.nodes_, s.links_);
    if (!complex.ok) {
        out.override_blocked = true;
        out.status = "NODATA:invalid-sheaf-complex";
        return out;
    }

    const std::size_t n = static_cast<std::size_t>(complex.nv) * complex.d;
    const std::size_t m = complex.coords.size();
    if (!initial_x.empty() && initial_x.size() != n) {
        out.override_blocked = true;
        out.status = "NODATA:initial-x-size-mismatch";
        return out;
    }

    std::vector<double> x0(n, 0.0);
    if (!initial_x.empty()) {
        for (std::size_t i = 0; i < n; ++i) {
            if (!std::isfinite(initial_x[i])) {
                out.override_blocked = true;
                out.status = "NODATA:initial-x-nonfinite";
                return out;
            }
            x0[i] = initial_x[i];
        }
    }

    // Closed-form edge-consensus ADMM over the copy graph:
    //   min_x 0.5*||x - x0||^2  s.t.  z_{i,src} == z_{i,dst}, z_{i,src}=x_{src_i}, z_{i,dst}=x_{dst_i}.
    std::vector<double> x = x0;
    std::vector<double> deg(n, 0.0);
    std::vector<std::size_t> src_idx(m, 0);
    std::vector<std::size_t> dst_idx(m, 0);
    for (std::size_t i = 0; i < m; ++i) {
        const CanonicalC1Coord& c = complex.coords[i];
        src_idx[i] = static_cast<std::size_t>(c.from) * complex.d + c.a;
        dst_idx[i] = static_cast<std::size_t>(c.to) * complex.d + c.b;
        deg[src_idx[i]] += 1.0;
        deg[dst_idx[i]] += 1.0;
    }

    std::vector<double> z0(m, 0.0);
    std::vector<double> z1(m, 0.0);
    std::vector<double> u0(m, 0.0);
    std::vector<double> u1(m, 0.0);
    for (std::size_t i = 0; i < m; ++i) {
        const double avg = 0.5 * (x[src_idx[i]] + x[dst_idx[i]]);
        z0[i] = avg;
        z1[i] = avg;
    }

    std::vector<double> rhs(n, 0.0);
    const double rho = cfg.rho;
    for (uint32_t it = 1; it <= cfg.max_iters; ++it) {
        out.iters = it;
        // x-update: (1 + rho * deg[k]) * x[k] = x0[k] + rho * sum_{inc} (z - u).
        rhs = x0;
        for (std::size_t i = 0; i < m; ++i) {
            rhs[src_idx[i]] += rho * (z0[i] - u0[i]);
            rhs[dst_idx[i]] += rho * (z1[i] - u1[i]);
        }
        for (std::size_t k = 0; k < n; ++k) {
            x[k] = rhs[k] / (1.0 + rho * deg[k]);
        }

        // z-update (consensus projection) + dual residual.
        double s2 = 0.0;
        double r2 = 0.0;
        double xz_norm2 = 0.0;
        double u_norm2 = 0.0;
        for (std::size_t i = 0; i < m; ++i) {
            const double prev0 = z0[i];
            const double prev1 = z1[i];
            const double avg = 0.5 * ((x[src_idx[i]] + u0[i]) + (x[dst_idx[i]] + u1[i]));
            z0[i] = avg;
            z1[i] = avg;
            const double dz0 = avg - prev0;
            const double dz1 = avg - prev1;
            s2 += dz0 * dz0 + dz1 * dz1;

            const double r0 = x[src_idx[i]] - avg;
            const double r1 = x[dst_idx[i]] - avg;
            u0[i] += r0;
            u1[i] += r1;
            r2 += r0 * r0 + r1 * r1;
            xz_norm2 += x[src_idx[i]] * x[src_idx[i]] + x[dst_idx[i]] * x[dst_idx[i]] +
                        2.0 * avg * avg;
            u_norm2 += u0[i] * u0[i] + u1[i] * u1[i];
        }

        out.primal_residual = std::sqrt(r2);
        out.dual_residual = rho * std::sqrt(s2);
        const double eps_pri =
            std::sqrt(static_cast<double>(2 * m)) * cfg.abs_tol + cfg.rel_tol * std::sqrt(xz_norm2);
        const double eps_dual =
            std::sqrt(static_cast<double>(2 * m)) * cfg.abs_tol +
            cfg.rel_tol * rho * std::sqrt(u_norm2);
        if (out.primal_residual <= eps_pri && out.dual_residual <= eps_dual) {
            out.converged = true;
            break;
        }
    }

    double obj = 0.0;
    for (std::size_t k = 0; k < n; ++k) {
        const double d = x[k] - x0[k];
        obj += 0.5 * d * d;
    }
    out.objective = obj;
    out.consensus_x = std::move(x);

    // Strictly subordinate to exact integer cohomology: ADMM can NEVER override H^1 > 0.
    if (exact.dim_h1 > 0) {
        out.override_blocked = true;
        out.exact_h1_zero = false;
        out.status = "BLOCKED_BY_EXACT_H1";
    } else {
        out.override_blocked = false;
        out.exact_h1_zero = true;
        out.status = out.converged ? "ADVISORY_CONVERGED" : "ADVISORY_NONCONVERGED";
    }
    return out;
}

// ============================================================================
// Workspace interface extraction
// ============================================================================
namespace {

std::string_view trim_view(std::string_view s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return s.substr(b, e - b);
}

std::string trim_copy(std::string_view s) { return std::string(trim_view(s)); }

bool ident_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

std::size_t matching_index(std::string_view s, std::size_t open, char o, char c) {
    int depth = 0;
    for (std::size_t i = open; i < s.size(); ++i) {
        if (s[i] == o) {
            ++depth;
        } else if (s[i] == c && --depth == 0) {
            return i;
        }
    }
    return std::string_view::npos;
}

bool is_balanced(std::string_view s) {
    int p = 0;
    int b = 0;
    for (const char c : s) {
        if (c == '(') ++p;
        else if (c == ')' && --p < 0) return false;
        else if (c == '[') ++b;
        else if (c == ']' && --b < 0) return false;
    }
    return p == 0 && b == 0;
}

// Blanks comments and string/char literal bodies while keeping every byte
// offset and newline, so line numbers stay exact.
std::string sanitize_cpp(std::string_view raw) {
    std::string out(raw);
    bool in_block = false;
    char quote = 0;
    for (std::size_t i = 0; i < out.size(); ++i) {
        char& c = out[i];
        if (in_block) {
            if (c == '*' && i + 1 < out.size() && out[i + 1] == '/') {
                out[i] = ' ';
                out[i + 1] = ' ';
                ++i;
                in_block = false;
            } else if (c != '\n') {
                c = ' ';
            }
            continue;
        }
        if (quote != 0) {
            if (c == '\\' && i + 1 < out.size()) {
                out[i] = ' ';
                out[i + 1] = ' ';
                ++i;
                continue;
            }
            if (c == quote) quote = 0;
            if (c != '\n') c = ' ';
            continue;
        }
        if (c == '/' && i + 1 < out.size() && out[i + 1] == '/') {
            while (i < out.size() && out[i] != '\n') out[i++] = ' ';
            if (i >= out.size()) break;
            --i;  // the loop re-examines the newline
            continue;
        }
        if (c == '/' && i + 1 < out.size() && out[i + 1] == '*') {
            out[i] = ' ';
            out[i + 1] = ' ';
            ++i;
            in_block = true;
            continue;
        }
        if (c == '"' || c == '\'') {
            quote = c;
            c = ' ';
        }
    }
    return out;
}

// Removes preprocessor directives (including backslash continuations).  A
// macro body is never guessed into a declaration.
std::string strip_preprocessor(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    bool continuation = false;
    std::size_t start = 0;
    while (start <= in.size()) {
        std::size_t end = in.find('\n', start);
        if (end == std::string::npos) end = in.size();
        const std::string_view line(in.data() + start, end - start);
        bool directive = continuation;
        if (!directive) {
            const std::size_t p = line.find_first_not_of(" \t\r");
            directive = p != std::string_view::npos && line[p] == '#';
        }
        if (directive) {
            out.append(line.size(), ' ');
            continuation = !line.empty() && line.back() == '\\';
        } else {
            out.append(line);
            continuation = false;
        }
        if (end < in.size()) out.push_back('\n');
        start = end + 1;
    }
    return out;
}

std::string strip_attributes(std::string s) {
    for (;;) {
        const std::size_t open = s.find("[[");
        if (open == std::string::npos) break;
        const std::size_t close = s.find("]]", open + 2);
        if (close == std::string::npos) break;
        s.erase(open, close + 2 - open);
    }
    for (const char* kw : {"__attribute__", "__declspec", "alignas"}) {
        const std::size_t len = std::strlen(kw);
        for (;;) {
            const std::size_t p = s.find(kw);
            if (p == std::string::npos) break;
            std::size_t q = p + len;
            while (q < s.size() && std::isspace(static_cast<unsigned char>(s[q])) != 0) ++q;
            if (q >= s.size() || s[q] != '(') {
                s.erase(p, len);
                continue;
            }
            const std::size_t close = matching_index(s, q, '(', ')');
            if (close == std::string::npos) break;
            s.erase(p, close + 1 - p);
        }
    }
    return s;
}

std::string strip_template_prefix(std::string s) {
    std::string_view v = trim_view(s);
    while (v.rfind("template", 0) == 0) {
        const std::size_t lt = v.find('<');
        if (lt == std::string_view::npos) break;
        const std::size_t gt = matching_index(v, lt, '<', '>');
        if (gt == std::string_view::npos) break;
        v = trim_view(v.substr(gt + 1));
    }
    return std::string(v);
}

std::string normalize_type(std::string_view raw) {
    std::string out;
    bool pending_space = false;
    for (const char c : trim_view(raw)) {
        if (std::isspace(static_cast<unsigned char>(c)) != 0) {
            pending_space = true;
            continue;
        }
        if (pending_space && !out.empty()) out.push_back(' ');
        pending_space = false;
        out.push_back(c);
    }
    for (const char* kw : {"struct ", "class ", "enum ", "union "}) {
        const std::size_t len = std::strlen(kw);
        if (out.rfind(kw, 0) == 0) {
            out.erase(0, len);
            break;
        }
    }
    // Annotation macros (`CYBER_API`, `CYBER_GNN_AVX2`, ...) decorate a
    // definition but not its declaration.  An ALL_CAPS_WITH_UNDERSCORES
    // leading token is a macro, never a type name.
    for (;;) {
        const std::size_t sp = out.find(' ');
        const std::string_view head(out.data(), sp == std::string::npos ? out.size() : sp);
        bool macro = head.size() >= 2 && head.find('_') != std::string_view::npos;
        for (const char c : head) {
            if (std::islower(static_cast<unsigned char>(c)) != 0) {
                macro = false;
                break;
            }
        }
        if (!macro) break;
        if (sp == std::string::npos) {
            out.clear();
            break;
        }
        out.erase(0, sp + 1);
    }
    // Formatting is not interface: `std::string &` and `std::string&` are the
    // same type, so the canonical form carries no whitespace at all.
    std::string compact;
    compact.reserve(out.size());
    for (const char c : out) {
        if (std::isspace(static_cast<unsigned char>(c)) == 0) compact.push_back(c);
    }
    // <cstdint>/<cstddef> put the same types in std:: and the global namespace.
    static const char* kStdAliases[] = {"size_t",   "ptrdiff_t", "int8_t",  "uint8_t",
                                       "int16_t",  "uint16_t",  "int32_t", "uint32_t",
                                       "int64_t",  "uint64_t",  "intptr_t", "uintptr_t"};
    for (const char* name : kStdAliases) {
        const std::string from = std::string("std::") + name;
        for (std::size_t p = compact.find(from); p != std::string::npos;
             p = compact.find(from, p)) {
            compact.replace(p, from.size(), name);
        }
    }
    return compact;
}

bool is_type_word(std::string_view t) {
    static const std::set<std::string, std::less<>> kWords = {
        "void",     "bool",     "char",      "short",    "int",       "long",
        "float",    "double",   "unsigned",  "signed",   "auto",      "const",
        "volatile", "size_t",   "ssize_t",   "wchar_t",  "char8_t",   "char16_t",
        "char32_t", "uint8_t",  "uint16_t",  "uint32_t", "uint64_t",  "int8_t",
        "int16_t",  "int32_t",  "int64_t",   "std",      "string",    "vector",
        "map",      "set",      "pair",      "optional", "span",      "string_view",
        "function", "unique_ptr", "shared_ptr", "weak_ptr", "array", "tuple",
        "variant",  "expected", "chrono",    "filesystem", "thread",  "mutex",
        "atomic",   "byte",     "nullptr_t", "ptrdiff_t", "intptr_t", "uintptr_t"};
    return kWords.find(t) != kWords.end();
}

// Drops a default argument and a trailing parameter name.  Kept conservative:
// when the trailing token can be part of the type it is kept, so the same text
// on both sides always compares equal.
std::string strip_param_name(std::string_view raw) {
    std::string_view v = trim_view(raw);
    if (v.empty()) return {};
    int angle = 0;
    int paren = 0;
    int bracket = 0;
    for (std::size_t i = 0; i < v.size(); ++i) {
        const char c = v[i];
        if (c == '<') {
            ++angle;
        } else if (c == '>' && angle > 0) {
            --angle;
        } else if (c == '(') {
            ++paren;
        } else if (c == ')' && paren > 0) {
            --paren;
        } else if (c == '[') {
            ++bracket;
        } else if (c == ']' && bracket > 0) {
            --bracket;
        } else if (c == '=' && angle == 0 && paren == 0 && bracket == 0) {
            v = trim_view(v.substr(0, i));
            break;
        }
    }
    if (v == "void") return {};
    const std::size_t e = v.size();
    std::size_t b = e;
    while (b > 0 && ident_char(v[b - 1])) --b;
    if (b == e || b == 0) return std::string(v);
    const std::string token(v.substr(b));
    std::size_t q = b;
    while (q > 0 && std::isspace(static_cast<unsigned char>(v[q - 1])) != 0) --q;
    const char prev = q > 0 ? v[q - 1] : '\0';
    if (prev == '*' || prev == '&') {
        // `Type* name` / `Type& name`: the trailing token is the name when a
        // type precedes the declarator.  `Foo*` alone keeps its type token.
        std::size_t q2 = q;
        while (q2 > 0 && (v[q2 - 1] == '*' || v[q2 - 1] == '&')) --q2;
        const bool has_type_before = q2 > 0;
        if (has_type_before && !is_type_word(token) && !(q > 0 && v[q - 1] == ':')) {
            return trim_copy(v.substr(0, b));
        }
        return std::string(v);
    }
    if (prev == '>' || prev == ':' || prev == ',' || prev == '[') return std::string(v);
    if (is_type_word(token)) return std::string(v);
    return trim_copy(v.substr(0, b));
}

struct ScannedFn {
    bool ok{false};
    std::string name;
    std::string ret;
    std::vector<std::string> params;
    bool is_const{false};
    bool is_noexcept{false};
    std::string qualifiers;
};

bool ends_with_operator(std::string_view s) {
    return s.size() >= 8 && s.compare(s.size() - 8, 8, "operator") == 0;
}

bool contains_word(std::string_view text, std::string_view word) {
    for (std::size_t p = text.find(word); p != std::string_view::npos;
         p = text.find(word, p + 1)) {
        const bool left = p == 0 || !ident_char(text[p - 1]);
        const bool right = p + word.size() >= text.size() || !ident_char(text[p + word.size()]);
        if (left && right) return true;
    }
    return false;
}

ScannedFn parse_function_statement(std::string stmt) {
    ScannedFn r;
    stmt = strip_attributes(std::move(stmt));
    for (;;) {
        const std::string_view v = trim_view(stmt);
        bool stripped = false;
        for (const char* kw : {"public:", "private:", "protected:"}) {
            if (v.rfind(kw, 0) == 0) {
                stmt = trim_copy(v.substr(std::strlen(kw)));
                stripped = true;
                break;
            }
        }
        if (!stripped) break;
    }
    stmt = strip_template_prefix(std::move(stmt));

    static const std::set<std::string, std::less<>> kNotFunctions = {
        "if",       "for",     "while",   "switch",  "catch",  "return", "sizeof",
        "alignof",  "decltype", "static_assert", "requires", "noexcept", "throw",
        "case",     "do",      "else",    "new",     "delete", "co_await", "co_return",
        "co_yield", "defined"};
    static const std::set<std::string, std::less<>> kStorage = {
        "virtual", "static",  "inline",  "constexpr", "consteval", "constinit",
        "explicit", "friend", "extern",  "mutable",   "thread_local", "register",
        "CYBER_API", "CYBER_EXPORT", "CYBER_HIDDEN"};

    int angle = 0;
    int bracket = 0;
    for (std::size_t i = 0; i < stmt.size(); ++i) {
        const char c = stmt[i];
        if (c == '[') {
            ++bracket;
            continue;
        }
        if (c == ']') {
            if (bracket > 0) --bracket;
            continue;
        }
        if (c == '<' && bracket == 0) {
            if (!ends_with_operator(trim_view(stmt.substr(0, i)))) ++angle;
            continue;
        }
        if (c == '>' && bracket == 0) {
            if (!ends_with_operator(trim_view(stmt.substr(0, i))) && angle > 0) --angle;
            continue;
        }
        if (c != '(' || angle != 0 || bracket != 0) continue;
        const std::size_t close = matching_index(stmt, i, '(', ')');
        if (close == std::string_view::npos) continue;
        const std::string prefix = trim_copy(stmt.substr(0, i));
        if (prefix.empty() || !is_balanced(prefix)) {
            i = close;
            continue;
        }
        if (prefix.find('=') != std::string::npos &&
            prefix.find("operator") == std::string::npos) {
            i = close;
            continue;
        }

        std::string name;
        std::string ret;
        const std::size_t op = prefix.rfind("operator");
        if (op != std::string::npos && (op == 0 || !ident_char(prefix[op - 1]))) {
            const std::string tail = trim_copy(prefix.substr(op + 8));
            if (tail.empty()) {  // operator() / operator[]: keep scanning
                i = close;
                continue;
            }
            name = "operator" + tail;
            ret = trim_copy(prefix.substr(0, op));
        } else {
            std::size_t b = prefix.size();
            while (b > 0 && (ident_char(prefix[b - 1]) || prefix[b - 1] == ':' ||
                             prefix[b - 1] == '~')) {
                --b;
            }
            if (b == prefix.size()) {
                i = close;
                continue;
            }
            name = prefix.substr(b);
            ret = trim_copy(prefix.substr(0, b));
        }
        if (kNotFunctions.find(name) != kNotFunctions.end()) {
            i = close;
            continue;
        }
        // A bare ALL_CAPS_WITH_UNDERSCORES token followed by '(' is a macro
        // invocation, not a function.
        if (name.find('_') != std::string::npos) {
            bool macro_like = true;
            for (const char nc : name) {
                if (std::islower(static_cast<unsigned char>(nc)) != 0) {
                    macro_like = false;
                    break;
                }
            }
            if (macro_like) {
                i = close;
                continue;
            }
        }

        const std::string suffix = trim_copy(stmt.substr(close + 1));
        r.is_const = contains_word(suffix, "const");
        r.is_noexcept = contains_word(suffix, "noexcept") || suffix.find("throw()") != std::string::npos;
        {
            std::string quals;
            if (contains_word(suffix, "volatile")) quals += "volatile ";
            if (suffix.find("&&") != std::string::npos) {
                quals += "&&";
            } else if (suffix.find('&') != std::string::npos) {
                quals += "&";
            }
            r.qualifiers = trim_copy(quals);
        }
        const std::size_t arrow = suffix.find("->");
        if (arrow != std::string::npos) {
            std::string trailing = trim_copy(suffix.substr(arrow + 2));
            for (const char* stop : {" requires ", " override", " final", " = "}) {
                const std::size_t p = trailing.find(stop);
                if (p != std::string::npos) trailing = trim_copy(trailing.substr(0, p));
            }
            if (!trailing.empty()) ret = trailing;
        }

        // Strip storage keywords from the return type.
        for (bool changed = true; changed;) {
            changed = false;
            const std::string_view rv = trim_view(ret);
            for (const std::string& kw : kStorage) {
                if (rv.rfind(kw, 0) == 0 &&
                    (rv.size() == kw.size() ||
                     !ident_char(rv[kw.size()]))) {
                    ret = trim_copy(rv.substr(kw.size()));
                    changed = true;
                    break;
                }
            }
            if (changed) continue;
            ret = std::string(rv);
        }

        // A definition may qualify the return type with the class it defines
        // (`Scope::Type Scope::f()`); the in-class declaration writes `Type`.
        const std::size_t name_sep = name.rfind("::");
        if (name_sep != std::string::npos) {
            const std::string scope = name.substr(0, name_sep + 2);
            if (ret.rfind(scope, 0) == 0) ret = ret.substr(scope.size());
        }

        // Parameters: split on top-level commas.
        const std::string_view content = std::string_view(stmt).substr(i + 1, close - i - 1);
        int a2 = 0;
        int p2 = 0;
        int b2 = 0;
        std::string cur;
        const auto push = [&r, &cur] {
            std::string p = strip_param_name(cur);
            if (!p.empty()) r.params.push_back(normalize_type(p));
            cur.clear();
        };
        for (const char cc : content) {
            if (cc == '<') {
                ++a2;
            } else if (cc == '>' && a2 > 0) {
                --a2;
            } else if (cc == '(') {
                ++p2;
            } else if (cc == ')' && p2 > 0) {
                --p2;
            } else if (cc == '[') {
                ++b2;
            } else if (cc == ']' && b2 > 0) {
                --b2;
            }
            if (cc == ',' && a2 == 0 && p2 == 0 && b2 == 0) {
                push();
                continue;
            }
            cur.push_back(cc);
        }
        push();

        r.name = name;
        r.ret = normalize_type(ret);
        r.ok = true;
        return r;
    }
    return r;
}

struct Scope {
    char kind;  // 'n' namespace, 't' type, 'o' other
    std::string name;
};

// Recognises `namespace N {`, `class X {`, `struct X {`, ... and returns the
// scope name.  Returns false for anything that is not a named scope.
bool scope_name(std::string_view raw, char* kind, std::string* name) {
    std::string s = strip_template_prefix(strip_attributes(std::string(raw)));
    std::string_view v = trim_view(s);
    while (v.rfind("inline ", 0) == 0) v = trim_view(v.substr(7));
    for (const char* kw : {"namespace", "class", "struct", "union", "enum"}) {
        const std::size_t len = std::strlen(kw);
        if (v.rfind(kw, 0) != 0) continue;
        if (v.size() > len && ident_char(v[len])) continue;
        std::string_view rest = trim_view(v.substr(len));
        if (std::string_view(kw) == "enum") {
            if (rest.rfind("class", 0) == 0) rest = trim_view(rest.substr(5));
            else if (rest.rfind("struct", 0) == 0) rest = trim_view(rest.substr(6));
        }
        if (std::string_view(kw) == "namespace") {
            *kind = 'n';
            *name = rest.empty() ? "(anonymous)" : std::string(rest);
            return true;
        }
        const std::size_t colon = rest.find(':');
        if (colon != std::string_view::npos) rest = trim_view(rest.substr(0, colon));
        if (rest.size() >= 5 && rest.compare(rest.size() - 5, 5, "final") == 0) {
            rest = trim_view(rest.substr(0, rest.size() - 5));
        }
        const std::size_t lt = rest.find('<');
        if (lt != std::string_view::npos) rest = trim_view(rest.substr(0, lt));
        std::size_t e = rest.size();
        while (e > 0 && !ident_char(rest[e - 1])) --e;
        std::size_t b = e;
        while (b > 0 && ident_char(rest[b - 1])) --b;
        *kind = 't';
        *name = b == e ? "(anonymous)" : std::string(rest.substr(b, e - b));
        return true;
    }
    return false;
}

void record_function(std::vector<InterfaceSymbol>& out, const ScannedFn& fn,
                     const std::vector<Scope>& scopes, std::string_view file,
                     std::uint32_t line, bool definition) {
    std::string qname;
    for (const Scope& sc : scopes) {
        if (sc.kind != 'n' && sc.kind != 't') continue;
        if (!qname.empty()) qname += "::";
        qname += sc.name;
    }
    if (!qname.empty()) qname += "::";
    qname += fn.name;
    InterfaceSymbol sym;
    sym.qname = std::move(qname);
    sym.kind = definition ? "definition" : "declaration";
    sym.file = std::string(file);
    sym.line = line;
    sym.return_type = fn.ret;
    sym.param_types = fn.params;
    sym.is_const = fn.is_const;
    sym.is_noexcept = fn.is_noexcept;
    sym.qualifiers = fn.qualifiers;
    out.push_back(std::move(sym));
}

void handle_declaration(const std::string& stmt, std::uint32_t line,
                        const std::vector<Scope>& scopes, std::string_view file,
                        std::vector<InterfaceSymbol>& out) {
    if (trim_view(stmt).empty()) return;
    const ScannedFn fn = parse_function_statement(stmt);
    if (fn.ok) record_function(out, fn, scopes, file, line, false);
}

void handle_open(std::string& stmt, std::uint32_t line, std::vector<Scope>& scopes,
                 std::string_view file, std::vector<InterfaceSymbol>& out, int* skip_depth,
                 int brace) {
    const ScannedFn fn = parse_function_statement(stmt);
    if (fn.ok) {
        record_function(out, fn, scopes, file, line, true);
        *skip_depth = brace + 1;  // ignore the whole body
        return;
    }
    Scope sc;
    if (scope_name(stmt, &sc.kind, &sc.name)) {
        scopes.push_back(std::move(sc));
    } else {
        scopes.push_back(Scope{'o', {}});
    }
}

std::vector<InterfaceSymbol> scan_cpp(std::string_view file_text, std::string_view file) {
    std::vector<InterfaceSymbol> out;
    const std::string text = strip_preprocessor(sanitize_cpp(file_text));
    std::vector<Scope> scopes;
    std::string stmt;
    std::uint32_t stmt_line = 1;
    std::uint32_t line = 1;
    int paren = 0;
    int brace = 0;
    int skip_depth = -1;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '\n') {
            ++line;
            if (skip_depth < 0 && !stmt.empty()) stmt.push_back(' ');
            continue;
        }
        if (skip_depth >= 0) {
            if (c == '{') {
                ++brace;
            } else if (c == '}') {
                --brace;
                if (brace < skip_depth) {
                    skip_depth = -1;
                    stmt.clear();
                }
            }
            continue;
        }
        if (c == '{' && paren == 0) {
            handle_open(stmt, stmt_line, scopes, file, out, &skip_depth, brace);
            ++brace;
            stmt.clear();
            continue;
        }
        if (c == '}' && paren == 0) {
            if (!scopes.empty()) scopes.pop_back();
            if (brace > 0) --brace;
            stmt.clear();
            continue;
        }
        if (c == ';' && paren == 0) {
            handle_declaration(stmt, stmt_line, scopes, file, out);
            stmt.clear();
            continue;
        }
        if (c == '(') ++paren;
        else if (c == ')' && paren > 0) --paren;
        if (stmt.empty() && std::isspace(static_cast<unsigned char>(c)) != 0) continue;
        if (stmt.empty()) stmt_line = line;
        stmt.push_back(c);
    }
    return out;
}

std::uint64_t fnv1a64(std::string_view text) {
    std::uint64_t h = 1469598103934665603ull;
    for (const unsigned char c : text) {
        h ^= c;
        h *= 1099511628211ull;
    }
    return h;
}

std::string parent_of(const std::string& path) {
    const std::size_t p = path.find_last_of("/\\");
    return p == std::string::npos ? std::string() : path.substr(0, p);
}

bool has_ext(const std::string& path, std::initializer_list<const char*> exts) {
    for (const char* e : exts) {
        const std::size_t n = std::strlen(e);
        if (path.size() >= n && path.compare(path.size() - n, n, e) == 0) return true;
    }
    return false;
}

bool is_header_path(const std::string& p) {
    return has_ext(p, {".h", ".hpp", ".hh", ".hxx", ".h++", ".inl", ".ipp", ".tpp"});
}

bool is_source_path(const std::string& p) {
    return has_ext(p, {".cpp", ".cc", ".cxx", ".c++", ".c"});
}

std::string hex64(std::uint64_t v) {
    static const char* kHex = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<std::size_t>(i)] = kHex[v & 0xfull];
        v >>= 4;
    }
    return out;
}

/* ------------------------------------------------------------- alias scan
 *
 * A lexical alias collector over sanitized source: `using X = Y;`,
 * `typedef Y X;` and `namespace x = y;`.  It never guesses a target: a
 * statement it cannot read is skipped.  A spelling declared with two different
 * targets is recorded as ambiguous, not last-writer-wins. */
bool is_ident_path(std::string_view s) {
    if (s.empty()) return false;
    for (const char c : s) {
        if (!(ident_char(c) || c == ':')) return false;
    }
    return true;
}

void add_alias_decl(TypeAliasTable& out, std::string lhs, std::string rhs,
                    bool is_namespace) {
    lhs = normalize_type(lhs);
    rhs = normalize_type(rhs);
    if (!is_ident_path(lhs) || rhs.empty() || lhs == rhs) return;
    if (is_namespace) out.namespace_aliases.insert(lhs);
    const auto [it, inserted] = out.aliases.emplace(lhs, rhs);
    if (!inserted && it->second != rhs) out.ambiguous.insert(lhs);
}

void collect_alias_statement(std::string_view raw, TypeAliasTable& out) {
    std::string s = trim_copy(raw);
    if (s.empty()) return;
    const std::size_t ns = s.find("namespace ");
    if (ns != std::string::npos) {
        const std::string rest = trim_copy(s.substr(ns + 10));
        const std::size_t eq = rest.find('=');
        if (eq != std::string::npos) {
            add_alias_decl(out, rest.substr(0, eq), rest.substr(eq + 1), true);
            return;
        }
    }
    const std::size_t u = s.find("using ");
    if (u != std::string::npos) {
        const std::string rest = trim_copy(s.substr(u + 6));
        if (rest.rfind("namespace ", 0) == 0) return;
        const std::size_t eq = rest.find('=');
        if (eq != std::string::npos) {
            add_alias_decl(out, rest.substr(0, eq), rest.substr(eq + 1), false);
        }
        return;
    }
    const std::size_t td = s.find("typedef ");
    if (td != std::string::npos) {
        const std::string rest = trim_copy(s.substr(td + 8));
        if (rest.find('(') != std::string::npos) return;  // function pointer form
        std::size_t e = rest.size();
        while (e > 0 && !ident_char(rest[e - 1])) --e;
        std::size_t b = e;
        while (b > 0 && (ident_char(rest[b - 1]) || rest[b - 1] == ':')) --b;
        if (b == e || b == 0) return;
        add_alias_decl(out, rest.substr(b, e - b), rest.substr(0, b), false);
    }
}

void collect_aliases_from_text(std::string_view text, TypeAliasTable& out) {
    std::string stmt;
    stmt.reserve(128);
    for (const char c : text) {
        if (c == '{' || c == '}' || c == ';') {
            collect_alias_statement(stmt, out);
            stmt.clear();
        } else {
            stmt.push_back(c);
        }
    }
    collect_alias_statement(stmt, out);
}

} // namespace

TypeAliasTable WorkspaceAliasIndex::for_file(std::string_view file) const {
    TypeAliasTable out = global;
    const auto it = per_file.find(std::string(file));
    if (it == per_file.end()) return out;
    /* Local declarations win over the workspace-wide namespace aliases. */
    for (const auto& [k, v] : it->second.aliases) {
        out.aliases[k] = v;
        out.ambiguous.erase(k);
    }
    for (const std::string& k : it->second.ambiguous) out.ambiguous.insert(k);
    for (const std::string& k : it->second.namespace_aliases) out.namespace_aliases.insert(k);
    return out;
}

void collect_type_aliases(std::string_view file_text, TypeAliasTable& out) {
    const std::string text = strip_preprocessor(sanitize_cpp(file_text));
    collect_aliases_from_text(text, out);
}

WorkspaceAliasIndex collect_workspace_aliases(
    std::span<const std::pair<std::string, std::string>> files) {
    WorkspaceAliasIndex out;
    bool has_filesystem = false;
    for (const auto& [file, text] : files) {
        TypeAliasTable t;
        collect_type_aliases(text, t);
        if (text.find("<filesystem>") != std::string::npos ||
            text.find("\"filesystem\"") != std::string::npos) {
            has_filesystem = true;
        }
        out.per_file.emplace(file, std::move(t));
    }
    /* A namespace alias names a namespace, so it is shared across the
     * workspace; local declarations still win in for_file(). */
    for (const auto& [file, table] : out.per_file) {
        for (const std::string& ns : table.namespace_aliases) {
            const auto it = table.aliases.find(ns);
            if (it == table.aliases.end()) continue;
            const auto [pos, inserted] = out.global.aliases.emplace(ns, it->second);
            if (!inserted && pos->second != it->second) out.global.ambiguous.insert(ns);
        }
    }
    if (has_filesystem) out.global.aliases.emplace("fs", "std::filesystem");
    return out;
}

std::string resolve_type_aliases(std::string_view type, const TypeAliasTable& aliases,
                                std::string* unresolved) {
    if (unresolved != nullptr) unresolved->clear();
    std::string cur = normalize_type(type);
    if (cur.empty() || aliases.aliases.empty()) return cur;
    std::set<std::string> seen;
    std::string failed;
    for (int iter = 0; iter < 64; ++iter) {
        if (!seen.insert(cur).second) {
            failed = cur;  // cycle: the same spelling reappeared
            break;
        }
        const std::string* key = nullptr;
        std::size_t pos = 0;
        for (const auto& [k, v] : aliases.aliases) {
            (void)v;
            if (k.empty() || k.size() < (key == nullptr ? 1 : key->size())) continue;
            for (std::size_t p = cur.find(k); p != std::string::npos; p = cur.find(k, p + 1)) {
                const bool left = p == 0 || (!ident_char(cur[p - 1]) && cur[p - 1] != ':');
                const std::size_t e = p + k.size();
                const bool right =
                    e == cur.size() || (!ident_char(cur[e]) && (cur[e] != ':' ||
                                                               (e + 1 < cur.size() &&
                                                                cur[e + 1] == ':')));
                if (left && right) {
                    if (key == nullptr || k.size() > key->size()) {
                        key = &k;
                        pos = p;
                    }
                    break;
                }
            }
        }
        if (key == nullptr) break;
        if (aliases.ambiguous.count(*key) != 0) {
            failed = *key;
            break;
        }
        cur.replace(pos, key->size(), aliases.aliases.at(*key));
        cur = normalize_type(cur);
    }
    if (!failed.empty()) {
        if (unresolved != nullptr) *unresolved = failed;
        return "NODATA:alias-unresolved:" + failed;
    }
    return cur;
}

namespace {

std::string canonical_interface_impl(const InterfaceSymbol& symbol,
                                     const TypeAliasTable* aliases,
                                     std::string* unresolved) {
    if (unresolved != nullptr) unresolved->clear();
    auto norm = [&](const std::string& t) {
        if (aliases == nullptr) return normalize_type(t);
        std::string u;
        std::string r = resolve_type_aliases(t, *aliases, &u);
        if (!u.empty() && unresolved != nullptr && unresolved->empty()) *unresolved = u;
        return r;
    };
    std::string out;
    out += "q=";
    out += symbol.qname;
    out += ";r=";
    out += norm(symbol.return_type);
    out += ";p=";
    for (const std::string& p : symbol.param_types) {
        out += norm(p);
        out += ',';
    }
    out += ";c=";
    out += symbol.is_const ? '1' : '0';
    out += ";n=";
    out += symbol.is_noexcept ? '1' : '0';
    out += ";k=";
    out += symbol.contract_id;
    out += ";a=";
    out += hex64(symbol.abi_fingerprint);
    out += ";t=";
    out += hex64(symbol.type_size);
    return out;
}

} // namespace

std::string canonical_interface(const InterfaceSymbol& symbol) {
    return canonical_interface_impl(symbol, nullptr, nullptr);
}

std::string canonical_interface(const InterfaceSymbol& symbol, const TypeAliasTable& aliases,
                                std::string* unresolved) {
    return canonical_interface_impl(symbol, &aliases, unresolved);
}

std::vector<InterfaceSymbol> parse_interface_symbols(std::string_view file_text,
                                                     std::string_view file) {
    return scan_cpp(file_text, file);
}

InterfaceSheafBuild build_interface_sheaf(
    std::span<const InterfaceSymbol> symbols,
    std::span<const std::pair<std::string, std::string>> includes) {
    return build_interface_sheaf(symbols, includes, WorkspaceAliasIndex{});
}

InterfaceSheafBuild build_interface_sheaf(
    std::span<const InterfaceSymbol> symbols,
    std::span<const std::pair<std::string, std::string>> includes,
    const WorkspaceAliasIndex& aliases) {
    InterfaceSheafBuild out;

    std::map<std::string, std::vector<std::string>, std::less<>> include_adj;
    for (const auto& [from, to] : includes) {
        if (!from.empty() && !to.empty()) include_adj[from].push_back(to);
    }
    auto build_file_alias_table = [&](const std::string& file) -> TypeAliasTable {
        TypeAliasTable out = aliases.global;
        /* Merge type aliases declared in headers directly or transitively
         * included by this file so .cpp and .hpp resolve the same names. */
        std::set<std::string> visited;
        std::vector<std::string> queue;
        if (const auto ait = include_adj.find(file); ait != include_adj.end()) {
            for (const std::string& h : ait->second) {
                if (visited.insert(h).second) queue.push_back(h);
            }
        }
        std::map<std::string, std::string> inc_aliases;
        std::set<std::string> inc_ambiguous;
        std::set<std::string> inc_ns;
        for (std::size_t qi = 0; qi < queue.size(); ++qi) {
            const std::string cur = queue[qi];
            if (const auto pit = aliases.per_file.find(cur); pit != aliases.per_file.end()) {
                for (const auto& [k, v] : pit->second.aliases) {
                    const auto [pos, inserted] = inc_aliases.emplace(k, v);
                    if (!inserted && pos->second != v) inc_ambiguous.insert(k);
                }
                for (const std::string& k : pit->second.ambiguous) inc_ambiguous.insert(k);
                for (const std::string& k : pit->second.namespace_aliases) inc_ns.insert(k);
            }
            if (const auto ait = include_adj.find(cur); ait != include_adj.end()) {
                for (const std::string& h : ait->second) {
                    if (visited.insert(h).second) queue.push_back(h);
                }
            }
        }
        for (const auto& [k, v] : inc_aliases) {
            if (inc_ambiguous.count(k) != 0) continue;
            out.aliases[k] = v;
            out.ambiguous.erase(k);
        }
        for (const std::string& k : inc_ambiguous) out.ambiguous.insert(k);
        for (const std::string& k : inc_ns) out.namespace_aliases.insert(k);
        /* Local declarations always win over included and global aliases. */
        if (const auto pit = aliases.per_file.find(file); pit != aliases.per_file.end()) {
            for (const auto& [k, v] : pit->second.aliases) {
                out.aliases[k] = v;
                out.ambiguous.erase(k);
            }
            for (const std::string& k : pit->second.ambiguous) out.ambiguous.insert(k);
            for (const std::string& k : pit->second.namespace_aliases) {
                out.namespace_aliases.insert(k);
            }
        }
        return out;
    };

    std::map<std::string, TypeAliasTable, std::less<>> alias_tables;
    std::map<std::string, std::map<std::string, std::vector<std::string>>> grouped;
    std::map<std::string, std::map<std::string, std::uint32_t>> first_line;
    for (const InterfaceSymbol& s : symbols) {
        if (s.file.empty() || s.qname.empty()) continue;
        const auto table_it = alias_tables.find(s.file);
        const TypeAliasTable& table =
            table_it != alias_tables.end()
                ? table_it->second
                : alias_tables.emplace(s.file, build_file_alias_table(s.file)).first->second;
        std::string unresolved;
        const std::string canon = canonical_interface(s, table, &unresolved);
        if (!unresolved.empty()) {
            ++out.alias_unresolved_symbols;
            if (out.alias_nodata.size() < 256) {
                out.alias_nodata.push_back(s.file + ":" + std::to_string(s.line) + ":" +
                                           s.qname + ":NODATA:alias-unresolved:" + unresolved);
            }
            continue;  // never compared, never declared equal
        }
        if (canon != canonical_interface(s)) ++out.alias_resolved_symbols;
        grouped[s.file][s.qname].push_back(canon);
        auto& line = first_line[s.file][s.qname];
        if (line == 0 || (s.line != 0 && s.line < line)) line = s.line;
    }

    struct FileEntry {
        std::vector<std::string> keys;  // sorted qnames
        std::map<std::string, std::vector<std::string>> values;  // sorted canonicals
        std::map<std::string, std::string> canonical;             // joined (digest input)
        std::map<std::string, std::uint32_t> line;                // first declaration line
        std::map<std::string, std::uint32_t> index;
        std::string module;
    };
    std::map<std::string, FileEntry> files;
    std::size_t max_entries = 0;
    for (auto& [file, by_name] : grouped) {
        FileEntry fe;
        fe.module = parent_of(file);
        for (auto& [qname, values] : by_name) {
            std::sort(values.begin(), values.end());
            values.erase(std::unique(values.begin(), values.end()), values.end());
            std::string joined;
            for (const std::string& v : values) {
                joined += v;
                joined += '\n';
            }
            fe.canonical[qname] = std::move(joined);
            fe.values[qname] = std::move(values);
            fe.line[qname] = first_line[file][qname];
            fe.keys.push_back(qname);
        }
        for (std::uint32_t k = 0; k < fe.keys.size(); ++k) {
            fe.index[fe.keys[k]] = k;
        }
        max_entries = std::max(max_entries, fe.keys.size());
        files.emplace(file, std::move(fe));
    }

    // Plan the relations first so canaries can be allocated globally and
    // uniquely (one per mismatched symbol).
    struct Plan {
        std::string label;
        std::string from;
        std::string to;
        std::vector<std::pair<std::uint32_t, std::uint32_t>> fixed;
        std::vector<std::uint32_t> canary_identity;  // decl side
        struct Swap {
            std::uint32_t from;
            std::uint32_t to;
            std::uint32_t canary;
        };
        std::vector<Swap> swaps;  // def side
    };
    std::vector<Plan> plans;
    std::uint32_t canary_count = 0;

    for (const auto& [from, to] : includes) {
        const auto fa = files.find(from);
        const auto fb = files.find(to);
        if (fa == files.end() || fb == files.end()) {
            ++out.skipped_includes;
            continue;
        }
        const FileEntry& A = fa->second;
        const FileEntry& B = fb->second;
        std::vector<std::string> shared;
        for (const std::string& q : A.keys) {
            if (B.index.find(q) != B.index.end()) shared.push_back(q);
        }
        if (shared.empty()) {
            ++out.skipped_includes;
            continue;
        }
        out.shared_symbols += static_cast<std::uint32_t>(shared.size());
        if (is_source_path(from) && is_header_path(to)) {
            // Two parallel relations: the header declares what the source
            // defines.  A mismatched coordinate is transported onto a canary.
            Plan decl;
            decl.label = "decl:" + to + "->" + from;
            decl.from = to;
            decl.to = from;
            Plan def;
            def.label = "def:" + from + "->" + to;
            def.from = from;
            def.to = to;
            for (const std::string& q : shared) {
                const std::uint32_t i = B.index.at(q);  // header
                const std::uint32_t j = A.index.at(q);  // source
                decl.fixed.emplace_back(i, j);
                // The source may define a subset of the header's overloads (the
                // rest live in other translation units); a definition the header
                // does not declare, or a disagreeing component, is a mismatch.
                const std::vector<std::string>& declared = B.values.at(q);
                const std::vector<std::string>& defined = A.values.at(q);
                if (std::includes(declared.begin(), declared.end(), defined.begin(),
                                  defined.end())) {
                    def.fixed.emplace_back(j, i);
                } else {
                    ++out.mismatched_symbols;
                    if (out.mismatch_details.size() < InterfaceSheafBuild::kMaxMismatchDetails) {
                        InterfaceMismatch m;
                        m.header = to;
                        m.source = from;
                        m.header_line = B.line.count(q) != 0 ? B.line.at(q) : 0;
                        m.source_line = A.line.count(q) != 0 ? A.line.at(q) : 0;
                        m.qname = q;
                        for (const std::string& d : declared) {
                            m.declared += d;
                            m.declared += '\n';
                        }
                        for (const std::string& d : defined) {
                            m.defined += d;
                            m.defined += '\n';
                        }
                        out.mismatch_details.push_back(std::move(m));
                    }
                    const std::uint32_t canary = canary_count++;
                    decl.canary_identity.push_back(canary);
                    def.swaps.push_back(Plan::Swap{j, i, canary});
                }
            }
            plans.push_back(std::move(decl));
            plans.push_back(std::move(def));
        } else {
            Plan inc;
            inc.label = "inc:" + from + "->" + to;
            inc.from = from;
            inc.to = to;
            for (const std::string& q : shared) {
                if (A.canonical.at(q) == B.canonical.at(q)) {
                    inc.fixed.emplace_back(A.index.at(q), B.index.at(q));
                }
            }
            if (inc.fixed.empty()) {
                ++out.skipped_includes;
                continue;
            }
            ++out.include_links;
            plans.push_back(std::move(inc));
        }
    }

    const std::size_t dim = max_entries + canary_count;
    if (dim > 0xffffu) {
        out.exact = false;
        out.nodata_reason = "NODATA:workspace-interface:stalk-overflow";
        return out;
    }
    out.stalk_dim = static_cast<std::uint16_t>(dim == 0 ? 1 : dim);
    const std::uint32_t d = out.stalk_dim;

    for (auto& [file, fe] : files) {
        FileInterfaceFacts facts;
        facts.file = file;
        facts.module = fe.module;
        facts.facets.assign(d, 0);
        for (std::uint32_t k = 0; k < fe.keys.size(); ++k) {
            facts.facets[k] = fnv1a64(fe.canonical.at(fe.keys[k]));
        }
        out.patch.upsert_nodes.push_back(std::move(facts));
        ++out.files;
    }

    for (const Plan& p : plans) {
        InterfaceLink link;
        link.from = p.from;
        link.to = p.to;
        link.label = p.label;
        link.pairs.reserve(p.fixed.size() + p.canary_identity.size() + 2 * p.swaps.size());
        for (const auto& [a, b] : p.fixed) {
            link.pairs.emplace_back(static_cast<std::uint16_t>(a),
                                    static_cast<std::uint16_t>(b));
        }
        for (const std::uint32_t c : p.canary_identity) {
            const std::uint32_t canary = static_cast<std::uint32_t>(max_entries) + c;
            link.pairs.emplace_back(static_cast<std::uint16_t>(canary),
                                    static_cast<std::uint16_t>(canary));
        }
        for (const Plan::Swap& sw : p.swaps) {
            const std::uint32_t canary = static_cast<std::uint32_t>(max_entries) + sw.canary;
            link.pairs.emplace_back(static_cast<std::uint16_t>(sw.from),
                                    static_cast<std::uint16_t>(canary));
            link.pairs.emplace_back(static_cast<std::uint16_t>(canary),
                                    static_cast<std::uint16_t>(sw.to));
        }
        out.patch.upsert_links.push_back(std::move(link));
    }
    return out;
}

} // namespace cyber::kg
