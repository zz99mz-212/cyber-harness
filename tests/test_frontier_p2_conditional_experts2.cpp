// Unit tests + cutwires for P2-W3 frontier_p2_conditional_experts2 module.
// Deterministic tiny checks only; no filesystem/network/time/thread/GPU access.

#include "cyber/frontier_p2_conditional_experts2.hpp"
#include "cyber/frontier_p2_weight_transfer.hpp"

#include <cmath>
#include <cstdio>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

using namespace cyber::frontier;
namespace p2w1 = cyber::frontier::p2w1;
namespace p2w2 = cyber::frontier::p2w2;
namespace p2w3 = cyber::frontier::p2w3;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool ok, const std::string & name) {
    if (ok) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("FAIL: %s\n", name.c_str());
    }
}

template <typename Fn>
bool throws_invalid(Fn fn) {
    try {
        fn();
        return false;
    } catch (const std::invalid_argument &) {
        return true;
    } catch (const std::out_of_range &) {
        return true;
    } catch (...) {
        return false;
    }
}

double max_abs_weight_diff(const p2w1::Mlp & a, const p2w1::Mlp & b) {
    if (a.layers.size() != b.layers.size()) return 1e300;
    double m = 0.0;
    for (std::size_t l = 0; l < a.layers.size(); ++l) {
        if (a.layers[l].W.size() != b.layers[l].W.size()) return 1e300;
        if (a.layers[l].b.size() != b.layers[l].b.size()) return 1e300;
        for (std::size_t i = 0; i < a.layers[l].W.size(); ++i)
            m = std::max(m, std::abs(a.layers[l].W[i] - b.layers[l].W[i]));
        for (std::size_t i = 0; i < a.layers[l].b.size(); ++i)
            m = std::max(m, std::abs(a.layers[l].b[i] - b.layers[l].b[i]));
    }
    return m;
}

bool vectors_close(const std::vector<double> & a, const std::vector<double> & b,
                   double tol) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (std::abs(a[i] - b[i]) > tol) return false;
    return true;
}

void test_multiproto() {
    // Two well-separated classes in 2D; two prototypes each around each class.
    std::vector<std::vector<double>> X;
    std::vector<int> y;
    for (int c = 0; c < 2; ++c) {
        for (int p = 0; p < 2; ++p) {
            const double cx = c == 0 ? -3.0 : 3.0;
            const double cy = p == 0 ? -1.0 : 1.0;
            for (int i = 0; i < 8; ++i) {
                X.push_back({cx + 0.1 * ((i % 3) - 1), cy + 0.1 * ((i % 5) - 2)});
                y.push_back(c);
            }
        }
    }
    auto r1 = p2w3::fit_multiprototype_router(X, y, 2, 2, 42, 10);
    auto r2 = p2w3::fit_multiprototype_router(X, y, 2, 2, 42, 10);
    check(r1.dim == 2 && r1.classes == 2 && r1.prototypes_per_class == 2,
          "multiproto shape");
    check(r1.mean == r2.mean && r1.var == r2.var, "multiproto deterministic");
    check(r1.mean.size() == 8 && r1.var.size() == 2, "multiproto storage");
    check(p2w3::multiproto_param_count(r1) == 10, "multiproto param count");
    auto s_pos = p2w3::multiproto_scores(r1, {3.0, 1.0});
    auto s_neg = p2w3::multiproto_scores(r1, {-3.0, -1.0});
    check(s_pos.size() == 2 && s_pos[1] > s_pos[0], "multiproto score positive");
    check(s_neg.size() == 2 && s_neg[0] > s_neg[1], "multiproto score negative");
    int route = -1;
    const double d = p2w3::multiproto_min_distance(r1, {3.0, 1.0}, &route);
    check(route == 1 && d >= 0.0 && std::isfinite(d), "multiproto route/dist");
    check(p2w3::multiproto_min_distance(r1, {3.0, 1.0}, nullptr) == d,
          "multiproto dist null out");
    // Prototype count > class size still yields valid deterministic router.
    std::vector<std::vector<double>> Xs = {{0.0, 0.0}, {0.2, 0.1}};
    std::vector<int> ys = {0, 0};
    auto rs = p2w3::fit_multiprototype_router(Xs, ys, 1, 4, 7, 4);
    check(rs.mean.size() == 8 && std::isfinite(rs.var[0]), "multiproto overprovisioned");
    check(throws_invalid([&] {
              p2w3::fit_multiprototype_router({}, {}, 2, 1, 0);
          }), "multiproto empty throws");
    check(throws_invalid([&] {
              p2w3::fit_multiprototype_router(Xs, {2, 2}, 2, 1, 0);
          }), "multiproto bad label throws");
    check(throws_invalid([&] {
              p2w3::fit_multiprototype_router({{0.0, 0.0}}, {0}, 2, 1, 0);
          }), "multiproto empty class throws");
}

void test_generative() {
    std::vector<std::vector<double>> X;
    std::vector<int> y;
    for (int c = 0; c < 3; ++c) {
        for (int i = 0; i < 20; ++i) {
            const double b = -2.0 + 2.0 * c;
            X.push_back({b + 0.05 * (i % 4), 0.5 * c + 0.02 * (i % 3)});
            y.push_back(c);
        }
    }
    auto lda = p2w3::fit_generative_model(X, y, 3, false, 1e-3);
    auto qda = p2w3::fit_generative_model(X, y, 3, true, 1e-3);
    check(lda.classes == 3 && lda.dim == 2 && !lda.per_class_var, "lda shape");
    check(qda.classes == 3 && qda.dim == 2 && qda.per_class_var, "qda shape");
    check(lda.var.size() == 2 && qda.var.size() == 6, "generative var storage");
    check(p2w3::generative_param_count(lda) == 6 + 2 + 3, "lda param count");
    check(p2w3::generative_param_count(qda) == 6 + 6 + 3, "qda param count");
    auto s = p2w3::generative_logits(lda, {2.02, 1.01});
    check(s.size() == 3 && s[2] > s[1] && s[2] > s[0], "lda score argmax");
    auto q = p2w3::generative_logits(qda, {-1.98, 0.01});
    check(q.size() == 3 && q[0] > q[1] && q[0] > q[2], "qda score argmax");
    auto lda2 = p2w3::fit_generative_model(X, y, 3, false, 1e-3);
    check(lda.mean == lda2.mean && lda.var == lda2.var &&
              lda.log_prior == lda2.log_prior, "generative deterministic");
    check(throws_invalid([&] { p2w3::fit_generative_model({}, {}, 2, true); }),
          "generative empty throws");
    check(throws_invalid([&] {
              p2w3::generative_logits(lda, {0.0});
          }), "generative dim throws");
    check(throws_invalid([&] {
              p2w3::fit_generative_model({{0.0}}, {1}, 1, true);
          }), "generative label throws");
}

void test_bitpack_codec() {
    p2w1::Mlp m = p2w1::make_mlp({4, 6, 3}, p2w1::Act::Tanh, 11);
    const std::size_t total_bytes_fp64 =
        (static_cast<std::size_t>(4 * 6 + 6 + 6 * 3 + 3)) * 8u;
    (void)total_bytes_fp64;
    for (int bits : {2, 4, 8}) {
        for (auto mode : {p2w3::QuantMode::SymmetricPerRow,
                          p2w3::QuantMode::AsymmetricPerRow}) {
            const bool asym = mode == p2w3::QuantMode::AsymmetricPerRow;
            auto p = p2w3::pack_mlp_bitpack(m, bits, mode);
            const std::uint64_t bpr0 = (4 * bits + 7) / 8;
            const std::uint64_t bpr1 = (6 * bits + 7) / 8;
            const std::uint64_t weight_count = 4 * 6 + 6 * 3;
            const std::uint64_t packed = 6 * bpr0 + 3 * bpr1;
            const std::uint64_t rows = 9;
            const std::uint64_t header = 32 + 16 * 2;
            const std::uint64_t scale = rows * 4;
            const std::uint64_t mins = asym ? rows * 4 : 0;
            const std::uint64_t bias = (6 + 3) * 4;
            const std::uint64_t expect_total =
                header + packed + scale + mins + bias;
            const std::string tag =
                std::string("bitpack b") + std::to_string(bits) +
                (asym ? " asym" : " sym");
            check(p.stats.bits == bits && p.stats.asymmetric == asym,
                  tag + " stats flags");
            check(p.stats.weight_count == weight_count, tag + " weight count");
            check(p.stats.rows == rows, tag + " rows");
            check(p.stats.packed_weight_bytes == packed, tag + " packed bytes");
            check(p.stats.scale_bytes == scale, tag + " scale bytes");
            check(p.stats.min_bytes == mins, tag + " min bytes");
            check(p.stats.bias_bytes == bias, tag + " bias bytes");
            check(p.stats.header_bytes == header, tag + " header bytes");
            check(p.stats.total_bytes == expect_total,
                  tag + " total bytes identity");
            auto u = p2w3::unpack_mlp_bitpack(p);
            check(u.sizes == m.sizes && u.act == m.act, tag + " shape roundtrip");
            const double err = max_abs_weight_diff(m, u);
            check(std::isfinite(err), tag + " finite err");
            if (bits == 8)
                check(err < 0.05, tag + " bits8 err < 0.05");
            else if (bits == 4)
                check(err < 0.8, tag + " bits4 err < 0.8");
            else
                check(err < 3.0, tag + " bits2 err < 3.0");
            auto x = std::vector<double>{0.7, -0.4, 0.2, 1.1};
            auto l0 = p2w1::forward_logits(m, x);
            auto l1 = p2w1::forward_logits(u, x);
            check(l0.size() == 3 && l1.size() == 3, tag + " logit size");
            bool fin = true;
            for (double v : l1) fin = fin && std::isfinite(v);
            check(fin, tag + " logits finite");
            // Bookkeeping sum matches total.
            auto s = p.stats;
            check(s.header_bytes + s.packed_weight_bytes + s.scale_bytes +
                      s.min_bytes + s.bias_bytes == s.total_bytes,
                  tag + " stats add up");
        }
    }
    auto p8 = p2w3::pack_mlp_bitpack(m, 8, p2w3::QuantMode::SymmetricPerRow);
    auto u8a = p2w3::unpack_mlp_bitpack(p8);
    auto tampered = p8;
    tampered.data[0][0] ^= 0x80u;
    auto u8b = p2w3::unpack_mlp_bitpack(tampered);
    check(max_abs_weight_diff(u8a, u8b) > 1e-6, "cutwire bitpack payload bit flip");
    auto bust = p8;
    bust.scales[0][0] *= 2.0f;
    check(max_abs_weight_diff(u8a, p2w3::unpack_mlp_bitpack(bust)) > 1e-6,
          "cutwire bitpack scale mutation");
    check(throws_invalid([&] {
              p2w3::pack_mlp_bitpack(m, 1, p2w3::QuantMode::SymmetricPerRow);
          }), "bitpack bits<2 throws");
    check(throws_invalid([&] {
              p2w3::pack_mlp_bitpack(m, 9, p2w3::QuantMode::SymmetricPerRow);
          }), "bitpack bits>8 throws");
    auto bad = p8;
    bad.data[0].pop_back();
    check(throws_invalid([&] { p2w3::unpack_mlp_bitpack(bad); }),
          "bitpack truncated payload throws");
}

void test_lora_codec() {
    p2w1::Mlp base = p2w1::make_mlp({4, 6, 3}, p2w1::Act::Tanh, 29);
    p2w1::Lora lora = p2w1::make_lora(base, 2, 31);
    // B is zero-initialised by make_lora; populate deterministic values so a
    // codec payload mutation is observable in merged weights.
    for (auto & ll : lora.layers)
        for (std::size_t i = 0; i < ll.B.size(); ++i)
            ll.B[i] = 0.1 * static_cast<double>(static_cast<int>(i % 5) - 2);
    auto merged = p2w1::merge_lora(base, lora);
    for (int bits : {4, 8}) {
        for (auto mode : {p2w3::QuantMode::SymmetricPerRow,
                          p2w3::QuantMode::AsymmetricPerRow}) {
            const bool asym = mode == p2w3::QuantMode::AsymmetricPerRow;
            auto p = p2w3::pack_lora_bitpack(lora, bits, mode);
            const std::uint64_t abpr0 = (4 * bits + 7) / 8;
            const std::uint64_t bbpr0 = (2 * bits + 7) / 8;
            const std::uint64_t abpr1 = (6 * bits + 7) / 8;
            const std::uint64_t bbpr1 = (2 * bits + 7) / 8;
            const std::uint64_t packed = 2 * abpr0 + 6 * bbpr0 + 2 * abpr1 + 3 * bbpr1;
            const std::uint64_t header = 32 + 32 * 2;
            const std::uint64_t scale = 13 * 4;
            const std::uint64_t mins = asym ? 13 * 4 : 0;
            const std::string tag = "lora b" + std::to_string(bits) +
                                    (asym ? " asym" : " sym");
            check(p.stats.packed_weight_bytes == packed, tag + " packed bytes");
            check(p.stats.header_bytes == header, tag + " header bytes");
            check(p.stats.scale_bytes == scale, tag + " scale bytes");
            check(p.stats.min_bytes == mins, tag + " min bytes");
            check(p.stats.total_bytes == header + packed + scale + mins,
                  tag + " total bytes identity");
            check(p.stats.weight_count == lora.trainable_params(),
                  tag + " weight count");
            auto ul = p2w3::unpack_lora_bitpack(p);
            check(ul.rank == lora.rank && ul.layers.size() == lora.layers.size(),
                  tag + " shape");
            auto um = p2w1::merge_lora(base, ul);
            const double err = max_abs_weight_diff(merged, um);
            check(std::isfinite(err), tag + " finite");
            if (bits == 8) check(err < 0.05, tag + " bits8 err");
            else check(err < 0.6, tag + " bits4 err");
            auto tampered = p;
            tampered.a_data[0][0] ^= 0x01u;
            auto ut = p2w3::unpack_lora_bitpack(tampered);
            auto umt = p2w1::merge_lora(base, ut);
            check(max_abs_weight_diff(um, umt) > 1e-6,
                  tag + " cutwire payload mutation");
        }
    }
    auto p = p2w3::pack_lora_bitpack(lora, 4, p2w3::QuantMode::SymmetricPerRow);
    auto bad = p;
    bad.a_data[0].pop_back();
    check(throws_invalid([&] { p2w3::unpack_lora_bitpack(bad); }),
          "lora truncated data throws");
    check(throws_invalid([&] {
              p2w3::pack_lora_bitpack(lora, 1, p2w3::QuantMode::SymmetricPerRow);
          }), "lora bits<2 throws");
}

void test_codebook_codec() {
    std::vector<double> vals;
    for (int i = 0; i < 200; ++i)
        vals.push_back(-1.0 + 2.0 * static_cast<double>(i) / 199.0);
    auto cb = p2w3::fit_weight_codebook(vals, 4, 12);
    auto cb2 = p2w3::fit_weight_codebook(vals, 4, 12);
    check(cb.bits == 4 && cb.entries == 16 && cb.centroids.size() == 16,
          "codebook shape");
    check(cb.centroids == cb2.centroids, "codebook deterministic");
    bool sorted = true;
    for (std::size_t i = 1; i < cb.centroids.size(); ++i)
        sorted = sorted && (cb.centroids[i] >= cb.centroids[i - 1]);
    check(sorted, "codebook centroids sorted");
    check(p2w3::codebook_storage_bytes(cb) == 16 + 16 * 4,
          "codebook storage bytes");
    auto cb2bit = p2w3::fit_weight_codebook(vals, 2, 10);
    check(cb2bit.entries == 4 && cb2bit.centroids.size() == 4,
          "codebook 2bit shape");
    check(p2w3::codebook_storage_bytes(cb2bit) == 16 + 4 * 4,
          "codebook 2bit storage bytes");

    p2w1::Mlp m = p2w1::make_mlp({4, 6, 3}, p2w1::Act::Relu, 17);
    for (int bits : {2, 4}) {
        auto p = p2w3::pack_mlp_codebook(m, bits);
        const std::uint64_t bpr0 = (4 * bits + 7) / 8;
        const std::uint64_t bpr1 = (6 * bits + 7) / 8;
        const std::uint64_t packed = 6 * bpr0 + 3 * bpr1;
        const std::uint64_t header = 32 + 16 * 2;
        const std::uint64_t bias = (6 + 3) * 4;
        const std::uint64_t cbbytes = p2w3::codebook_storage_bytes(p.codebook);
        const std::string tag = std::string("codebook b") + std::to_string(bits);
        check(p.stats.codebook && p.stats.header_bytes == header,
              tag + " stats flags");
        check(p.stats.codebook_bytes == cbbytes, tag + " codebook bytes");
        check(p.stats.packed_weight_bytes == packed, tag + " packed bytes");
        check(p.stats.bias_bytes == bias, tag + " bias bytes");
        check(p.stats.total_bytes == header + packed + bias + cbbytes,
              tag + " total bytes identity");
        auto u = p2w3::unpack_mlp_codebook(p);
        check(u.sizes == m.sizes && u.act == m.act, tag + " roundtrip shape");
        const double err = max_abs_weight_diff(m, u);
        check(std::isfinite(err) && err < 0.6, tag + " reconstruction err");
        // Shared codebook packing omits codebook bytes and decodes identically.
        auto ps = p2w3::pack_mlp_codebook_with_codebook(m, p.codebook, false);
        check(ps.stats.codebook_bytes == 0, tag + " shared no cb bytes");
        check(ps.stats.total_bytes == header + packed + bias,
              tag + " shared total bytes");
        auto us = p2w3::unpack_mlp_codebook(ps);
        check(max_abs_weight_diff(u, us) == 0.0, tag + " shared identical decode");
        // Cutwire: centroid mutation changes decoded weights.
        auto pt = p;
        pt.codebook.centroids[0] += 0.5f;
        auto ut = p2w3::unpack_mlp_codebook(pt);
        check(max_abs_weight_diff(u, ut) > 1e-6,
              tag + " cutwire centroid mutation");
    }
    auto p4 = p2w3::pack_mlp_codebook(m, 4);
    auto bad = p4;
    bad.codebook.entries = 15;
    check(throws_invalid([&] { p2w3::unpack_mlp_codebook(bad); }),
          "codebook bad entries throws");
    check(throws_invalid([&] { p2w3::fit_weight_codebook({}, 4); }),
          "codebook empty throws");
    check(throws_invalid([&] { p2w3::fit_weight_codebook(vals, 1); }),
          "codebook bits<2 throws");
    auto badcb = cb;
    badcb.entries = 4;
    check(throws_invalid([&] {
              p2w3::pack_mlp_codebook_with_codebook(m, badcb, true);
          }), "codebook mismatch throws");
}

void test_sparse_codec() {
    p2w1::Mlp m = p2w1::make_mlp({4, 6, 3}, p2w1::Act::Tanh, 23);
    const std::uint64_t dense_fp64 =
        static_cast<std::uint64_t>(4 * 6 + 6 + 6 * 3 + 3) * 8u;
    for (double frac : {0.0, 0.5, 0.75, 0.9}) {
        for (int bits : {8, 4}) {
            auto p = p2w3::pack_mlp_sparse(m, frac, bits);
            const std::string tag = "sparse f" + std::to_string(frac) +
                                    " b" + std::to_string(bits);
            const std::uint64_t header = 32 + 16 * 2;
            const std::uint64_t masks = 6 * ((4 + 7) / 8) + 3 * ((6 + 7) / 8);
            check(p.stats.sparse && p.stats.header_bytes == header,
                  tag + " stats flags");
            check(p.stats.mask_bytes == masks, tag + " mask bytes");
            check(p.stats.scale_bytes == 9 * 4, tag + " scale bytes");
            check(p.stats.bias_bytes == 9 * 4, tag + " bias bytes");
            check(p.stats.total_bytes ==
                      header + masks + p.stats.packed_weight_bytes +
                          p.stats.scale_bytes + p.stats.bias_bytes,
                  tag + " total bytes identity");
            check(p.stats.nnz == p.nnz, tag + " nnz stats");
            check(p.stats.total_bytes < dense_fp64, tag + " < dense fp64 bytes");
            auto u = p2w3::unpack_mlp_sparse(p);
            check(u.sizes == m.sizes && u.act == m.act, tag + " roundtrip shape");
            const double err = max_abs_weight_diff(m, u);
            check(std::isfinite(err), tag + " finite");
            if (bits == 8 && frac == 0.0)
                check(err < 0.05, tag + " near-lossless err");
            if (frac >= 0.5)
                check(err > 1e-6, tag + " pruned differs");
        }
    }
    auto p50 = p2w3::pack_mlp_sparse(m, 0.5, 8);
    const std::uint64_t total_w = 4 * 6 + 6 * 3;
    check(p50.nnz == total_w - static_cast<std::uint64_t>(std::floor(0.5 * total_w)),
          "sparse prune50 exact kept count");
    check(std::abs(p50.stats.nonzero_fraction - 0.5) < 1e-9,
          "sparse prune50 fraction");
    auto u50 = p2w3::unpack_mlp_sparse(p50);
    auto tampered = p50;
    tampered.masks[0][0] ^= 0x01u;
    auto ut = p2w3::unpack_mlp_sparse(tampered);
    check(max_abs_weight_diff(u50, ut) > 1e-6, "cutwire sparse mask mutation");
    // Tamper a packed value byte (ensure nonempty payload).
    bool found_byte = false;
    for (const auto & layer_data : p50.data) {
        if (!layer_data.empty()) {
            found_byte = true;
            break;
        }
    }
    check(found_byte, "sparse payload present");
    auto pv = p50;
    for (auto & layer_data : pv.data) {
        if (!layer_data.empty()) {
            layer_data[0] ^= 0x01u;
            break;
        }
    }
    auto uv = p2w3::unpack_mlp_sparse(pv);
    check(max_abs_weight_diff(u50, uv) > 1e-6,
          "cutwire sparse payload mutation");
    check(throws_invalid([&] { p2w3::pack_mlp_sparse(m, 0.5, 1); }),
          "sparse bits<2 throws");
    check(throws_invalid([&] { p2w3::pack_mlp_sparse(m, 0.5, 9); }),
          "sparse bits>8 throws");
    auto bad = p50;
    bad.masks[0].pop_back();
    check(throws_invalid([&] { p2w3::unpack_mlp_sparse(bad); }),
          "sparse truncated mask throws");
}

void test_weighted_multi_teacher() {
    p2w1::Mlp t0 = p2w1::make_mlp({4, 5, 3}, p2w1::Act::Tanh, 1);
    p2w1::Mlp t1 = p2w1::make_mlp({4, 5, 3}, p2w1::Act::Tanh, 2);
    p2w1::Mlp t2 = p2w1::make_mlp({4, 5, 3}, p2w1::Act::Tanh, 3);
    std::vector<std::vector<double>> X = {{0.1, -0.2, 0.3, 0.0},
                                          {1.0, 0.5, -0.5, 0.2},
                                          {-0.7, 0.4, 0.1, -0.3}};
    const double T = 2.0;
    auto ref = p2w2::teacher_target_probs_T(t0, X, T);
    auto w0 = p2w3::multi_teacher_target_probs_T_weighted({t0, t1, t2},
                                                          {1.0, 0.0, 0.0}, X, T);
    check(w0.size() == X.size(), "weighted multi size");
    bool same = true;
    for (std::size_t i = 0; i < X.size(); ++i)
        same = same && vectors_close(w0[i], ref[i], 1e-12);
    check(same, "weighted one-hot equals single teacher");
    auto uni = p2w3::multi_teacher_target_probs_T_weighted({t0, t1, t2}, {}, X, T);
    auto refu = p2w2::multi_teacher_target_probs_T({t0, t1, t2}, X, T);
    bool same_u = true;
    for (std::size_t i = 0; i < X.size(); ++i)
        same_u = same_u && vectors_close(uni[i], refu[i], 1e-12);
    check(same_u, "weighted uniform equals p2w2 uniform");
    bool sums = true;
    for (const auto & p : uni) {
        double s = 0.0;
        for (double v : p) s += v;
        sums = sums && std::abs(s - 1.0) < 1e-12;
    }
    check(sums, "weighted probabilities sum to 1");
    auto w2 = p2w3::multi_teacher_target_probs_T_weighted({t0, t1}, {2.0, 2.0}, X, T);
    auto w2b = p2w3::multi_teacher_target_probs_T_weighted({t0, t1}, {1.0, 1.0}, X, T);
    bool same_w = true;
    for (std::size_t i = 0; i < X.size(); ++i)
        same_w = same_w && vectors_close(w2[i], w2b[i], 1e-12);
    check(same_w, "weighted scale invariance");
    check(throws_invalid([&] {
              p2w3::multi_teacher_target_probs_T_weighted({t0, t1}, {1.0}, X, T);
          }), "weighted weight mismatch throws");
    check(throws_invalid([&] {
              p2w3::multi_teacher_target_probs_T_weighted({t0}, {0.0}, X, T);
          }), "weighted zero weights throws");
    check(throws_invalid([&] {
              p2w3::multi_teacher_target_probs_T_weighted({t0}, {1.0}, X, 0.0);
          }), "weighted bad temperature throws");
}

} // namespace

int main() {
    test_multiproto();
    test_generative();
    test_bitpack_codec();
    test_lora_codec();
    test_codebook_codec();
    test_sparse_codec();
    test_weighted_multi_teacher();
    std::printf("test_frontier_p2_conditional_experts2: %d passed, %d failed\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
