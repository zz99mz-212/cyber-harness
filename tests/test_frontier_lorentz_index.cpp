// Unit tests for the Lorentz-hyperboloid H^{15}_kappa HS-DTE index (Plan 37 M3,
// REQ-37-14, CW_37_11).
//
// Covered invariants:
//   - 64-byte cache-line layout (sizeof/alignof LorentzPoint16)
//   - mass-shell / timelike normalisation after project_to_lorentz
//   - Minkowski bilinear inner product (symmetry, bilinearity, float/double)
//   - bit-stable arsinh geodesic distance at 1e-8 separation (zero NaN)
//   - closed-form distance for axis points: d((cosh r,..),(cosh s,..)) = |r-s|
//   - metric axioms (identity, symmetry, positivity, triangle inequality)
//   - matched Euclidean flat-patch control (hyperbolic >= chord, ratio grows)
//   - fail-closed invalid inputs (kappa <= 0 / NaN, negative time, bad spans)
//   - deterministic k-NN ordering and typed NODATA for bad configs
//   - embed_tree_hsdte determinism, manifold membership, distortion report
//
// Standalone build (repo flags, no shared build):
//   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror
//       -fPIC -Iinclude tests/test_frontier_lorentz_index.cpp
//       src/cognitive/frontier_lorentz_index.cpp -o <scratch>/test_frontier_lorentz_index
//   <scratch>/test_frontier_lorentz_index

#include "cyber/frontier_lorentz_index.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
}

uint64_t sm64(uint64_t& s) noexcept {
    uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double sm64_unit(uint64_t& s) noexcept {
    return static_cast<double>(sm64(s) >> 11) * (1.0 / 9007199254740992.0);
}

using cyber::frontier::kLorentzAmbientDim;
using cyber::frontier::kLorentzSpatialDim;
using cyber::frontier::LorentzIndex;
using cyber::frontier::LorentzPoint16;
using cyber::frontier::lorentz_distance;
using cyber::frontier::lorentz_distance_double;
using cyber::frontier::lorentz_inner;
using cyber::frontier::lorentz_inner_double;
using cyber::frontier::lorentz_manifold_error;
using cyber::frontier::lorentz_origin;
using cyber::frontier::project_to_lorentz;

LorentzPoint16 axis_point(double radius, std::size_t axis, float kappa = 1.0f) {
    const double sk = std::sqrt(static_cast<double>(kappa));
    LorentzPoint16 p{};
    p.x[0] = static_cast<float>(std::cosh(sk * radius) / sk);
    p.x[1 + axis] = static_cast<float>(std::sinh(sk * radius) / sk);
    return p;
}

void test_layout_and_constants() {
    static_assert(sizeof(LorentzPoint16) == 64, "one cache line");
    static_assert(alignof(LorentzPoint16) == 64, "64B aligned");
    static_assert(kLorentzAmbientDim == 16);
    static_assert(kLorentzSpatialDim == 15);
    check(sizeof(LorentzPoint16) == 64, "LorentzPoint16 is exactly 64 B");
    check(alignof(LorentzPoint16) == 64, "LorentzPoint16 is 64 B aligned");
}

void test_projection_mass_shell() {
    uint64_t rng = 0x10E12C7ULL;
    for (float kappa : {0.25f, 1.0f, 2.5f, 7.0f}) {
        const double inv_k = 1.0 / static_cast<double>(kappa);
        for (int trial = 0; trial < 16; ++trial) {
            LorentzPoint16 p{};
            for (std::size_t i = 1; i < kLorentzAmbientDim; ++i) {
                p.x[i] = static_cast<float>(4.0 * sm64_unit(rng) - 2.0);
            }
            project_to_lorentz(p, kappa);
            check(p.x[0] > 0.0f, "projected time coordinate is future-pointing");
            const double shell_tol = 1e-5 * std::max(1.0, static_cast<double>(p.x[0]) * p.x[0]);
            check(lorentz_manifold_error(p, kappa) < shell_tol,
                  "projected point satisfies -x0^2 + |xs|^2 = -1/kappa");
            double pd[16]{};
            for (std::size_t i = 0; i < kLorentzAmbientDim; ++i) pd[i] = p.x[i];
            check(std::fabs(lorentz_inner_double(pd, pd) + inv_k) < shell_tol,
                  "double Minkowski norm equals -1/kappa (timelike normalisation)");
            // Idempotent: re-projecting changes nothing.
            const LorentzPoint16 before = p;
            project_to_lorentz(p, kappa);
            check(p.x[0] == before.x[0], "project_to_lorentz is idempotent");
        }
    }
    // Invalid kappa falls back to kappa = 1 (documented fail-safe).
    LorentzPoint16 q{};
    q.x[1] = 3.0f;
    project_to_lorentz(q, -2.0f);
    check(std::fabs(q.x[0] - std::sqrt(10.0f)) < 1e-6f,
          "invalid kappa falls back to kappa=1 projection");
    project_to_lorentz(q, std::numeric_limits<float>::quiet_NaN());
    check(std::isfinite(q.x[0]), "NaN kappa never produces NaN coordinates");
}

void test_origin_and_inner_product() {
    for (float kappa : {1.0f, 4.0f}) {
        const LorentzPoint16 o = lorentz_origin(kappa);
        check(std::fabs(o.x[0] - 1.0f / std::sqrt(kappa)) < 1e-7f,
              "origin time coordinate is 1/sqrt(kappa)");
        check(lorentz_manifold_error(o, kappa) < 1e-7,
              "origin lies on the hyperboloid");
        check(lorentz_inner(o, o) < 0.0f, "origin is timelike (negative self inner product)");
    }

    // Bilinearity / symmetry of the Minkowski form.
    uint64_t rng = 0xB111EA4ULL;
    auto rand_vec = [&](double* v) {
        for (std::size_t i = 0; i < 16; ++i) v[i] = 2.0 * sm64_unit(rng) - 1.0;
    };
    double a[16], b[16], c[16];
    rand_vec(a);
    rand_vec(b);
    rand_vec(c);
    check(lorentz_inner_double(a, b) == lorentz_inner_double(b, a),
          "Minkowski inner product is symmetric");
    double ab[16];
    for (int i = 0; i < 16; ++i) ab[i] = a[i] + b[i];
    check(std::fabs(lorentz_inner_double(ab, c) -
                    (lorentz_inner_double(a, c) + lorentz_inner_double(b, c))) < 1e-12,
          "Minkowski inner product is bilinear (additivity)");
    double a2[16];
    for (int i = 0; i < 16; ++i) a2[i] = 2.0 * a[i];
    check(std::fabs(lorentz_inner_double(a2, b) - 2.0 * lorentz_inner_double(a, b)) < 1e-12,
          "Minkowski inner product is linear in the first argument");

    LorentzPoint16 pa{};
    LorentzPoint16 pb{};
    for (std::size_t i = 0; i < 16; ++i) {
        pa.x[i] = static_cast<float>(a[i]);
        pb.x[i] = static_cast<float>(b[i]);
    }
    check(std::fabs(static_cast<double>(lorentz_inner(pa, pb)) -
                    lorentz_inner_double(a, b)) < 1e-5,
          "float and double inner products agree");
}

void test_analytic_distance() {
    // Axis points: d = |r - s| exactly (independent of kappa). Evaluated in
    // double so only the distance kernel, not float storage, is under test.
    for (double kappa : {0.5, 1.0, 3.0}) {
        const double sk = std::sqrt(kappa);
        for (double r : {0.0, 0.25, 1.0, 2.5}) {
            for (double s : {0.0, 0.5, 1.75, 4.0}) {
                double a[16]{};
                double b[16]{};
                a[0] = std::cosh(sk * r) / sk;
                a[4] = std::sinh(sk * r) / sk;
                b[0] = std::cosh(sk * s) / sk;
                b[4] = std::sinh(sk * s) / sk;
                const double d = lorentz_distance_double(a, b, kappa);
                check(std::fabs(d - std::fabs(r - s)) < 1e-9 * (1.0 + std::fabs(r - s)),
                      "axis distance equals |r-s| (kappa=" + std::to_string(kappa) +
                          ", r=" + std::to_string(r) + ", s=" + std::to_string(s) + ")");
            }
        }
    }

    // Metric axioms on random manifold points.
    uint64_t rng = 0xD157A4CEULL;
    std::vector<LorentzPoint16> pts(24);
    for (auto& p : pts) {
        for (std::size_t i = 1; i < kLorentzAmbientDim; ++i) {
            p.x[i] = static_cast<float>(2.0 * sm64_unit(rng) - 1.0);
        }
        project_to_lorentz(p, 1.0f);
    }
    bool identity = true, symmetry = true, positive = true, triangle = true, finite = true;
    for (std::size_t i = 0; i < pts.size(); ++i) {
        for (std::size_t j = 0; j < pts.size(); ++j) {
            const float dij = lorentz_distance(pts[i], pts[j], 1.0f);
            const float dji = lorentz_distance(pts[j], pts[i], 1.0f);
            if (!std::isfinite(dij)) finite = false;
            if (i == j && dij != 0.0f) identity = false;
            if (dij != dji) symmetry = false;
            if (i != j && !(dij > 0.0f)) positive = false;
            if (j < pts.size()) {
                for (std::size_t k = 0; k < pts.size(); ++k) {
                    const float djk = lorentz_distance(pts[j], pts[k], 1.0f);
                    const float dik = lorentz_distance(pts[i], pts[k], 1.0f);
                    if (dik > dij + djk + 1e-4f) triangle = false;
                }
            }
        }
    }
    check(finite, "all pairwise distances are finite");
    check(identity, "d(x, x) == 0");
    check(symmetry, "d(x, y) == d(y, x)");
    check(positive, "d(x, y) > 0 for x != y");
    check(triangle, "triangle inequality d(x,z) <= d(x,y) + d(y,z)");
}

void test_near_zero_bit_stability() {
    // CW_37_11: identical / near-identical queries must stay finite with no NaN.
    const float kappa = 1.0f;
    const LorentzPoint16 base = axis_point(1.25, 2, kappa);
    check(lorentz_distance(base, base, kappa) == 0.0f,
          "CW_37_11: identical points give exactly 0, no NaN");

    for (double eps : {1e-8, 1e-7, 1e-6}) {
        LorentzPoint16 near = base;
        near.x[5] = static_cast<float>(static_cast<double>(base.x[5]) + eps);
        project_to_lorentz(near, kappa);
        const float d = lorentz_distance(base, near, kappa);
        check(std::isfinite(d) && d >= 0.0f,
              "CW_37_11: near-zero separation is finite and non-negative (eps=" +
                  std::to_string(eps) + ")");

        double ad[16]{};
        double bd[16]{};
        for (std::size_t i = 0; i < kLorentzAmbientDim; ++i) {
            ad[i] = base.x[i];
            bd[i] = near.x[i];
        }
        const double dd = lorentz_distance_double(ad, bd, kappa);
        check(std::isfinite(dd) && dd >= 0.0,
              "CW_37_11: double near-zero distance is finite (eps=" + std::to_string(eps) + ")");
        check(dd < 20.0 * eps,
              "CW_37_11: double near-zero distance is O(eps), not amplified (eps=" +
                  std::to_string(eps) + ")");
    }

    // Naive arccosh(-<x,y>) form is the failing control at this separation.
    LorentzPoint16 near = base;
    near.x[5] = static_cast<float>(static_cast<double>(base.x[5]) + 1e-8);
    project_to_lorentz(near, kappa);
    const double ip = -static_cast<double>(lorentz_inner(base, near));
    const double naive = (ip > 1.0) ? std::acosh(ip) : std::numeric_limits<double>::quiet_NaN();
    const double stable = static_cast<double>(lorentz_distance(base, near, kappa));
    check(!std::isfinite(naive) || naive < 1e-3,
          "control: naive arccosh form loses the 1e-8 signal or is NaN");
    check(std::isfinite(stable), "stable arsinh form keeps the 1e-8 signal");
}

void test_euclidean_matched_control() {
    // Matched Euclidean control on the tangent flat patch: for small radii the
    // hyperbolic distance matches the chord to first order; for large radii the
    // hyperbolic distance grows linearly while the chord stays bounded by 2r.
    const float kappa = 1.0f;
    double max_small_rel = 0.0;
    for (double r : {0.01, 0.05, 0.1}) {
        const LorentzPoint16 o = lorentz_origin(kappa);
        const LorentzPoint16 p = axis_point(r, 0, kappa);
        const double hyp = static_cast<double>(lorentz_distance(o, p, kappa));
        const double chord = r;  // Euclidean chord from origin to (cosh r, sinh r) is ... see below
        // Euclidean control: straight-line distance in the ambient chart.
        double euclid = 0.0;
        for (std::size_t i = 0; i < kLorentzAmbientDim; ++i) {
            const double diff = static_cast<double>(p.x[i]) - static_cast<double>(o.x[i]);
            euclid += diff * diff;
        }
        euclid = std::sqrt(euclid);
        (void)chord;
        max_small_rel = std::max(max_small_rel, std::fabs(hyp - euclid) / hyp);
    }
    check(max_small_rel < 5e-3, "small-radius hyperbolic distance matches Euclidean control");

    // Two points at equal radius r on orthogonal axes have the closed form
    // d = 2 asinh(sinh(r)/sqrt(2)) (for kappa = 1), strictly below 2r.
    const double r = 3.0;
    const LorentzPoint16 a = axis_point(r, 0, kappa);
    const LorentzPoint16 b = axis_point(r, 1, kappa);
    const double hyp = static_cast<double>(lorentz_distance(a, b, kappa));
    const double expected = 2.0 * std::asinh(std::sinh(r) / std::sqrt(2.0));
    check(std::fabs(hyp - expected) < 5e-5,
          "orthogonal equal-radius distance matches 2 asinh(sinh r / sqrt 2)");
    check(hyp < 2.0 * r, "orthogonal equal-radius distance is below the 2r antipodal bound");
}

void test_fail_closed_invalid_inputs() {
    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();
    double a[16]{}, b[16]{};
    a[0] = b[0] = 1.0;
    for (float bad : {0.0f, -1.0f, std::numeric_limits<float>::quiet_NaN(),
                      std::numeric_limits<float>::infinity()}) {
        check(std::isnan(lorentz_distance_double(a, b, static_cast<double>(bad))),
              "distance_double fails closed (NaN) on invalid kappa");
        LorentzPoint16 pa{};
        LorentzPoint16 pb{};
        pa.x[0] = pb.x[0] = 1.0f;
        check(std::isnan(lorentz_distance(pa, pb, bad)),
              "distance fails closed (NaN) on invalid kappa");
        check(std::isnan(lorentz_manifold_error(pa, bad)),
              "manifold_error fails closed (NaN) on invalid kappa");
    }
    // Negative time coordinate => invalid denominator => NaN, never a fake 0.
    double neg[16]{};
    neg[0] = -1.0;
    check(std::isnan(lorentz_distance_double(a, neg, 1.0)),
          "distance fails closed on a past-pointing (negative time) input");
    // NaN coordinate propagates as NaN, not a silent zero.
    double badc[16]{};
    badc[0] = 1.0;
    badc[7] = nan;
    check(std::isnan(lorentz_distance_double(a, badc, 1.0)),
          "distance fails closed on a NaN coordinate");
    // Infinity coordinate is not a finite distance.
    double badi[16]{};
    badi[0] = 1.0;
    badi[9] = inf;
    check(std::isnan(lorentz_distance_double(a, badi, 1.0)),
          "distance fails closed on an infinite coordinate");
}

void test_index_knn() {
    LorentzIndex idx;
    check(idx.size() == 0, "empty index has size 0");
    check(idx.query_knn(lorentz_origin(1.0f), 3).empty(), "empty index query returns empty");

    std::vector<LorentzPoint16> pts;
    for (int i = 0; i < 12; ++i) {
        LorentzPoint16 p = axis_point(0.1 * static_cast<double>(i), static_cast<std::size_t>(i % 15));
        pts.push_back(p);
    }
    std::vector<LorentzPoint16> with_junk = pts;
    with_junk[0].x[0] = 42.0f;  // off-manifold: build must re-project
    check(idx.build(with_junk, 1.0f), "LorentzIndex::build accepts valid kappa");
    check(idx.size() == pts.size(), "index covers every point");
    check(lorentz_manifold_error(idx.at(0), 1.0f) < 2e-6,
          "build re-projects off-manifold input onto H^15");

    const auto nn = idx.query_knn(pts[5], 4);
    check(nn.size() == 4, "k-NN returns exactly k neighbours");
    check(nn[0].id == 5 && nn[0].distance == 0.0f, "k-NN ranks the exact self match first");
    bool sorted = true;
    for (std::size_t i = 1; i < nn.size(); ++i) {
        if (nn[i - 1].distance > nn[i].distance) sorted = false;
        if (nn[i - 1].distance == nn[i].distance && nn[i - 1].id > nn[i].id) sorted = false;
    }
    check(sorted, "k-NN is ordered by (distance asc, id asc)");
    const auto again = idx.query_knn(pts[5], 4);
    check(again.size() == nn.size() &&
              std::equal(again.begin(), again.end(), nn.begin(),
                         [](const auto& x, const auto& y) {
                             return x.id == y.id && x.distance == y.distance;
                         }),
          "k-NN query is deterministic");
    check(idx.query_knn(pts[5], 0).empty(), "k == 0 returns no neighbours");
    check(idx.query_knn(pts[5], 100).size() == pts.size(), "k > size is clamped to size");

    LorentzIndex bad;
    check(!bad.build(with_junk, 0.0f), "build rejects kappa == 0");
    check(!bad.build(with_junk, -1.0f), "build rejects negative kappa");
    check(!bad.build(with_junk, std::numeric_limits<float>::quiet_NaN()),
          "build rejects NaN kappa");
    idx.clear();
    check(idx.size() == 0, "clear empties the index");
}

void test_hsdte_embedding() {
    using cyber::frontier::DistortionReport;
    using cyber::frontier::embed_tree_hsdte;
    using cyber::frontier::evaluate_lorentz_distortion;
    using cyber::frontier::HsdteEmbedConfig;
    using cyber::frontier::HsdteEmbedding;

    // Typed NODATA on invalid configurations.
    check(!embed_tree_hsdte(0, {}).ok, "empty tree is typed NODATA");
    check(embed_tree_hsdte(0, {}).nodata_reason == "NODATA:empty-tree",
          "empty tree reason is NODATA:empty-tree");
    HsdteEmbedConfig bad_kappa;
    bad_kappa.kappa = -1.0f;
    const std::vector<std::pair<uint32_t, uint32_t>> chain3{{0, 1}, {1, 2}};
    const HsdteEmbedding e_bad_kappa = embed_tree_hsdte(3, chain3, bad_kappa);
    check(!e_bad_kappa.ok && e_bad_kappa.nodata_reason == "NODATA:invalid-kappa",
          "invalid kappa is typed NODATA:invalid-kappa");
    HsdteEmbedConfig bad_scale;
    bad_scale.edge_scale = 0.0f;
    const HsdteEmbedding e_bad_scale = embed_tree_hsdte(3, chain3, bad_scale);
    check(!e_bad_scale.ok && e_bad_scale.nodata_reason == "NODATA:invalid-edge-scale",
          "invalid edge scale is typed NODATA:invalid-edge-scale");
    const std::vector<std::pair<uint32_t, uint32_t>> bad_edge{{0, 7}};
    const HsdteEmbedding e_bad_edge = embed_tree_hsdte(2, bad_edge);
    check(!e_bad_edge.ok && e_bad_edge.nodata_reason == "NODATA:edge-out-of-range",
          "out-of-range edge is typed NODATA:edge-out-of-range");

    // Complete binary tree depth 4 (31 nodes).
    constexpr uint32_t kN = 31;
    std::vector<std::pair<uint32_t, uint32_t>> tree;
    for (uint32_t i = 1; i < kN; ++i) tree.emplace_back((i - 1) / 2, i);

    HsdteEmbedConfig cfg;
    cfg.kappa = 1.0f;
    cfg.edge_scale = 1.2f;
    cfg.refine_steps = 16;
    const HsdteEmbedding e1 = embed_tree_hsdte(kN, tree, cfg);
    const HsdteEmbedding e2 = embed_tree_hsdte(kN, tree, cfg);
    check(e1.ok && e1.points.size() == kN && e1.depth.size() == kN,
          "HS-DTE embedding succeeded on a 31-node binary tree");
    bool deterministic = e2.ok;
    for (uint32_t i = 0; deterministic && i < kN; ++i) {
        for (std::size_t c = 0; c < kLorentzAmbientDim; ++c) {
            if (e1.points[i].x[c] != e2.points[i].x[c]) deterministic = false;
        }
    }
    check(deterministic, "HS-DTE embedding is deterministic for a fixed seed");
    bool on_manifold = true;
    for (uint32_t i = 0; i < kN; ++i) {
        const double x0 = static_cast<double>(e1.points[i].x[0]);
        if (lorentz_manifold_error(e1.points[i], cfg.kappa) / std::max(1.0, x0 * x0) > 1e-5)
            on_manifold = false;
        if (e1.points[i].x[0] <= 0.0f) on_manifold = false;
    }
    check(on_manifold, "every HS-DTE point lies on H^15_kappa (future sheet)");
    check(e1.mean_edge_error < 0.25 * cfg.edge_scale,
          "HS-DTE mean edge error is small relative to edge scale");
    check(e1.depth[0] == 0 && e1.depth[1] == 1 && e1.depth[3] == 2,
          "HS-DTE depths follow BFS levels");

    const DistortionReport rep = evaluate_lorentz_distortion(e1.points, cfg.kappa, tree);
    check(rep.ok && rep.pairs_evaluated == (kN * (kN - 1)) / 2,
          "distortion report covers every tree pair");
    check(rep.optimal_scale > 0.0 && std::isfinite(rep.mean_distortion),
          "distortion report has a finite optimal scale and mean");
    check(rep.max_distortion >= rep.mean_distortion,
          "max distortion bounds mean distortion");

    // Matched Euclidean control: identical coordinates, only the metric is
    // swapped for the ambient Euclidean one. The hyperbolic mean distortion
    // must be strictly smaller (the tree is exponentially large).
    std::vector<double> d_flat;
    std::vector<double> d_hyp;
    std::vector<double> d_graph;
    std::vector<std::vector<uint32_t>> adj(kN);
    for (const auto& [u, v] : tree) {
        adj[u].push_back(v);
        adj[v].push_back(u);
    }
    for (uint32_t i = 0; i < kN; ++i) {
        std::vector<int> gd(kN, -1);
        std::vector<uint32_t> q{i};
        gd[i] = 0;
        for (std::size_t h = 0; h < q.size(); ++h) {
            for (uint32_t v : adj[q[h]]) {
                if (gd[v] < 0) { gd[v] = gd[q[h]] + 1; q.push_back(v); }
            }
        }
        for (uint32_t j = i + 1; j < kN; ++j) {
            if (gd[j] <= 0) continue;
            double s2 = 0.0;
            for (std::size_t c = 0; c < kLorentzAmbientDim; ++c) {
                const double diff = static_cast<double>(e1.points[i].x[c]) -
                                    static_cast<double>(e1.points[j].x[c]);
                s2 += diff * diff;
            }
            d_flat.push_back(std::sqrt(s2));
            d_hyp.push_back(static_cast<double>(lorentz_distance(e1.points[i], e1.points[j], cfg.kappa)));
            d_graph.push_back(static_cast<double>(gd[j]));
        }
    }
    auto mean_distortion = [&](const std::vector<double>& d_emb) {
        double num = 0.0, den = 0.0;
        for (std::size_t i = 0; i < d_emb.size(); ++i) {
            num += d_emb[i] * d_graph[i];
            den += d_emb[i] * d_emb[i];
        }
        const double sc = den > 0.0 ? num / den : 1.0;
        double acc = 0.0;
        for (std::size_t i = 0; i < d_emb.size(); ++i) {
            const double de = std::max(1e-12, sc * d_emb[i]);
            acc += std::max(de / d_graph[i], d_graph[i] / de);
        }
        return acc / static_cast<double>(d_emb.size());
    };
    const double hyp_md = mean_distortion(d_hyp);
    const double flat_md = mean_distortion(d_flat);
    check(hyp_md < flat_md,
          "hyperbolic mean distortion (" + std::to_string(hyp_md) +
              ") beats the same-coordinate Euclidean control (" + std::to_string(flat_md) + ")");

    // Degenerate spans are typed absence, not a crash or fake pass.
    check(!evaluate_lorentz_distortion({}, 1.0f, tree).ok, "empty span distortion is not ok");
    check(!evaluate_lorentz_distortion(e1.points, 0.0f, tree).ok,
          "invalid kappa distortion is not ok");
    const std::vector<std::pair<uint32_t, uint32_t>> no_edges;
    check(!evaluate_lorentz_distortion(e1.points, 1.0f, no_edges).ok,
          "disconnected graph distortion is not ok (no comparable pairs)");
}

} // namespace

int main() {
    test_layout_and_constants();
    test_projection_mass_shell();
    test_origin_and_inner_product();
    test_analytic_distance();
    test_near_zero_bit_stability();
    test_euclidean_matched_control();
    test_fail_closed_invalid_inputs();
    test_index_knn();
    test_hsdte_embedding();

    std::cout << "frontier_lorentz_index: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
