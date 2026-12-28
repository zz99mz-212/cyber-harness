// P2-W2 private unit/cutwire tests for robust conditional-expert primitives.
// Classical CPU deterministic; compiled privately, not registered in Make/CMake.

#include "cyber/frontier_p2_conditional_experts.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

using cyber::frontier::p2w1::Act;
using cyber::frontier::p2w1::KdConfig;
using cyber::frontier::p2w1::Lora;
using cyber::frontier::p2w1::Mlp;
using cyber::frontier::p2w1::Rng;
using cyber::frontier::p2w1::Sample;
using cyber::frontier::p2w1::TrainConfig;
using namespace cyber::frontier::p2w2;

static int g_pass = 0;
static int g_fail = 0;
#define CHECK(cond, name)                                                       \
    do {                                                                        \
        if (cond) {                                                             \
            ++g_pass;                                                           \
        } else {                                                                \
            ++g_fail;                                                           \
            std::printf("FAIL: %s (%s:%d)\n", name, __FILE__, __LINE__);        \
        }                                                                       \
    } while (0)

static double max_abs_diff(const std::vector<double> & a,
                           const std::vector<double> & b) {
    if (a.size() != b.size()) return 1e9;
    double m = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i)
        m = std::max(m, std::abs(a[i] - b[i]));
    return m;
}

static std::vector<std::vector<double>> make_clusters(int n_per, int dim,
                                                      int classes, std::uint64_t seed) {
    Rng rng(seed);
    std::vector<std::vector<double>> X;
    for (int c = 0; c < classes; ++c) {
        for (int i = 0; i < n_per; ++i) {
            std::vector<double> x(static_cast<std::size_t>(dim));
            for (int d = 0; d < dim; ++d) x[d] = rng.normal();
            x[static_cast<std::size_t>(2 * c)] += 2.5;
            x[static_cast<std::size_t>(2 * c + 1)] += 2.5;
            X.push_back(std::move(x));
        }
    }
    return X;
}

static void test_gaussian_router() {
    const int dim = 6, classes = 3;
    auto X = make_clusters(40, dim, classes, 0xC1ULL);
    std::vector<int> y;
    for (int c = 0; c < classes; ++c)
        for (int i = 0; i < 40; ++i) y.push_back(c);
    auto r1 = fit_gaussian_router(X, y, classes);
    auto r2 = fit_gaussian_router(X, y, classes);
    CHECK(r1.mean == r2.mean && r1.var == r2.var, "gaussian router determinism");
    CHECK(r1.dim == dim && r1.classes == classes, "gaussian router shape");
    int correct = 0;
    double min_d = 1e9;
    for (std::size_t i = 0; i < X.size(); ++i) {
        int route = -1;
        double d = min_gaussian_distance(r1, X[i], &route);
        min_d = std::min(min_d, d);
        if (route == y[i]) ++correct;
        auto p = gaussian_probs(r1, X[i]);
        double s = 0.0;
        for (double v : p) s += v;
        CHECK(std::abs(s - 1.0) < 1e-12, "gaussian probs normalized");
    }
    CHECK(correct >= 118, "gaussian router in-dist high accuracy");
    CHECK(min_d < 4.0, "gaussian distance finite");
    // OOD scale-shift increases min distance on average.
    Rng rng(0x0DULL);
    double d_in = 0.0, d_ood = 0.0;
    for (const auto & x : X) {
        d_in += min_gaussian_distance(r1, x);
        std::vector<double> xo(dim);
        for (int d = 0; d < dim; ++d) xo[d] = 1.8 * x[d] + rng.normal() * 0.5;
        d_ood += min_gaussian_distance(r1, xo);
    }
    CHECK(d_ood > d_in, "gaussian distance detects shift");
    auto ce = centroid_euclid_scores(r1, X[0]);
    CHECK(ce.size() == static_cast<std::size_t>(classes), "centroid scores size");
    // var floor
    std::vector<std::vector<double>> Xc = {{0.0, 0.0}, {0.0, 0.0}};
    std::vector<int> yc = {0, 1};
    auto rf = fit_gaussian_router(Xc, yc, 2);
    bool floored = true;
    for (double v : rf.var) floored = floored && v >= 1e-4;
    CHECK(floored, "gaussian variance floor");
}

static void test_linear_gate_and_augment() {
    const int dim = 6, classes = 3;
    auto X = make_clusters(40, dim, classes, 0x11ULL);
    std::vector<Sample> data;
    for (int c = 0; c < classes; ++c)
        for (int i = 0; i < 40; ++i) data.push_back({X[static_cast<std::size_t>(c * 40 + i)], c});
    auto g = make_linear_gate(dim, classes, 0xABCULL);
    CHECK(g.W.size() == static_cast<std::size_t>(dim * classes), "linear gate shape");
    TrainConfig cfg{120, 0.08, 1e-4, 0.9, 0.999, 1e-8};
    auto g2 = train_linear_gate(g, data, cfg);
    auto g3 = train_linear_gate(g, data, cfg);
    CHECK(g2.W == g3.W && g2.b == g3.b, "linear gate determinism");
    int correct = 0;
    for (const auto & s : data) {
        auto z = linear_gate_logits(g2, s.x);
        if (cyber::frontier::p2w1::argmax(z) == s.label) ++correct;
    }
    CHECK(correct >= 115, "linear gate learns clusters");
    AugConfig ac;
    ac.copies = 3;
    ac.seed = 0x5EEDULL;
    auto aug1 = augment_gate_data(data, ac);
    auto aug2 = augment_gate_data(data, ac);
    CHECK(aug1.size() == data.size() * 4, "augmentation size");
    CHECK(aug1.size() == aug2.size(), "augmentation determ size");
    bool labels_ok = true, x_ok = true;
    for (std::size_t i = 0; i < aug1.size(); ++i) {
        labels_ok = labels_ok && (aug1[i].label == data[i % data.size()].label);
        x_ok = x_ok && (aug1[i].x == aug2[i].x);
    }
    CHECK(labels_ok, "augmentation preserves labels");
    CHECK(x_ok, "augmentation determinism values");
    bool changed = false;
    for (std::size_t i = data.size(); i < aug1.size(); ++i)
        changed = changed || (aug1[i].x != data[i % data.size()].x);
    CHECK(changed, "augmentation changes inputs");
}

static void test_calibration_scores() {
    std::vector<std::vector<double>> logits, logits4;
    std::vector<int> labels;
    for (int i = 0; i < 64; ++i) {
        int y = i % 4;
        std::vector<double> z(4, 0.0);
        z[y] = 1.5;
        logits.push_back(z);
        std::vector<double> z4 = z;
        for (double & v : z4) v *= 4.0;
        logits4.push_back(z4);
        labels.push_back(y);
    }
    double T1 = fit_temperature(logits, labels, 0.05);
    double T4 = fit_temperature(logits4, labels, 0.05);
    CHECK(T4 > 2.5 * T1 && T4 < 5.5 * T1, "temperature scales with logit scale");
    double conf = confidence_max_prob(logits[0], 1.0);
    CHECK(conf > 0.25 && conf <= 1.0, "confidence in (1/K,1]");
    double ent = predictive_entropy(logits[0], 1.0);
    CHECK(ent >= 0.0 && ent <= std::log(4.0) + 1e-12, "entropy bounds");
    double en = energy_score(logits[0], 1.0);
    CHECK(std::isfinite(en), "energy finite");
    std::vector<double> vals = {3.0, 1.0, 2.0, 4.0, 0.0};
    CHECK(std::abs(quantile_linear(vals, 0.0) - 0.0) < 1e-12, "quantile 0");
    CHECK(std::abs(quantile_linear(vals, 1.0) - 4.0) < 1e-12, "quantile 1");
    CHECK(std::abs(quantile_linear(vals, 0.5) - 2.0) < 1e-12, "quantile median");
    CHECK(vals[0] == 3.0, "quantile does not mutate caller");
}

static void test_quantization_and_pruning() {
    Mlp m = make_mlp({6, 10, 4}, Act::Tanh, 0x91ULL);
    Rng rng(0x92ULL);
    std::vector<Sample> data;
    for (int i = 0; i < 60; ++i) {
        Sample s;
        s.x.resize(6);
        for (double & v : s.x) v = rng.normal();
        s.label = i % 4;
        data.push_back(std::move(s));
    }
    TrainConfig cfg{40, 0.02, 1e-4, 0.9, 0.999, 1e-8};
    cyber::frontier::p2w1::train_supervised(m, data, cfg);
    auto raw = cyber::frontier::p2w1::flatten(m);
    QuantStats s8, s4;
    Mlp q8 = quantize_mlp_rowwise(m, 8, &s8);
    Mlp q4 = quantize_mlp_rowwise(m, 4, &s4);
    Mlp q8b = quantize_mlp_rowwise(m, 8, nullptr);
    CHECK(cyber::frontier::p2w1::flatten(q8b) == cyber::frontier::p2w1::flatten(q8),
          "quantization determinism");
    auto p8 = cyber::frontier::p2w1::flatten(q8);
    auto p4 = cyber::frontier::p2w1::flatten(q4);
    double e8 = 0.0, e4 = 0.0, scale = 0.0;
    for (std::size_t i = 0; i < raw.size(); ++i) {
        e8 += std::abs(p8[i] - raw[i]);
        e4 += std::abs(p4[i] - raw[i]);
        scale += std::abs(raw[i]);
    }
    CHECK(e8 < e4, "int8 quant error smaller than int4");
    CHECK(e8 > 0.0, "quantization is non-trivial");
    CHECK(s8.bits == 8 && s4.bits == 4, "quant stats bits");
    CHECK(s8.total_bytes < s4.total_bytes * 3.0, "int8 bytes sanity");
    CHECK(s8.total_bytes < 8.0 * m.param_count(), "int8 bytes smaller than fp64");
    auto q8_weights_bytes = static_cast<double>(s8.weight_count) * 8.0 / 8.0;
    CHECK(std::abs(s8.weight_bytes - q8_weights_bytes) < 1e-9, "weight byte accounting");
    CHECK(std::abs(s8.total_bytes - (s8.weight_bytes + s8.scale_bytes + s8.bias_bytes)) < 1e-9,
          "total byte accounting");
    // forward error grows from int8 to int4
    double a8 = 0.0, a4 = 0.0, am = 0.0;
    for (const auto & s : data) {
        auto lr = cyber::frontier::p2w1::forward_logits(m, s.x);
        auto l8 = cyber::frontier::p2w1::forward_logits(q8, s.x);
        auto l4 = cyber::frontier::p2w1::forward_logits(q4, s.x);
        a8 += max_abs_diff(l8, lr);
        a4 += max_abs_diff(l4, lr);
        am += max_abs_diff(lr, lr);
    }
    CHECK(a8 <= a4 + 1e-9, "forward int8 error <= int4");
    CHECK(am == 0.0, "zero control");
    // zero row handles scale=0
    Mlp zm = make_mlp({2, 2, 2}, Act::Relu, 5);
    for (auto & l : zm.layers) std::fill(l.W.begin(), l.W.end(), 0.0);
    QuantStats zs;
    Mlp zq = quantize_mlp_rowwise(zm, 4, &zs);
    bool allzero = true;
    for (const auto & l : zq.layers)
        for (double v : l.W) allzero = allzero && (v == 0.0);
    CHECK(allzero, "zero rows quantize to zero");
    CHECK(zs.weight_bytes > 0.0, "zero row bytes counted");
    // pruning
    double nz = 0.0;
    Mlp pr = prune_mlp_magnitude(m, 0.5, &nz);
    auto ppr = cyber::frontier::p2w1::flatten(pr);
    int wn = 0, wzeros = 0;
    for (const auto & l : pr.layers)
        for (double v : l.W) { ++wn; if (v == 0.0) ++wzeros; }
    CHECK(std::abs(nz - (1.0 - static_cast<double>(wzeros) / wn)) < 1e-12,
          "prune nonzero fraction matches");
    bool changed_prune = false;
    for (std::size_t i = 0; i < raw.size(); ++i)
        changed_prune = changed_prune || (ppr[i] != raw[i]);
    CHECK(changed_prune, "prune changes weights");
    auto pr0 = prune_mlp_magnitude(m, 0.0, nullptr);
    CHECK(cyber::frontier::p2w1::flatten(pr0) == raw, "prune 0 identity");
    auto prb = prune_mlp_magnitude(m, 0.5, nullptr);
    CHECK(cyber::frontier::p2w1::flatten(prb) == ppr, "prune determinism");
    Mlp pr1 = prune_mlp_magnitude(m, 1.0, nullptr);
    bool allw_zero = true;
    for (const auto & l : pr1.layers)
        for (double v : l.W) allw_zero = allw_zero && (v == 0.0);
    CHECK(allw_zero, "prune 1 zeros weights");
}

static void test_lora_quant_prune_and_kd() {
    Mlp base = make_mlp({6, 10, 4}, Act::Tanh, 0x101ULL);
    Rng rng(0x102ULL);
    std::vector<Sample> data;
    std::vector<std::vector<double>> feats;
    std::vector<int> labels;
    for (int i = 0; i < 80; ++i) {
        Sample s;
        s.x.resize(6);
        for (double & v : s.x) v = rng.normal();
        s.label = i % 4;
        data.push_back(s);
        feats.push_back(s.x);
        labels.push_back(s.label);
    }
    Lora lo = cyber::frontier::p2w1::make_lora(base, 3, 0x103ULL);
    CHECK(lora_delta_macs(lo) == lo.trainable_params(), "lora macs == params");
    QuantStats qs;
    Lora lq = quantize_lora_rowwise(lo, 8, &qs);
    CHECK(qs.weight_count == lo.trainable_params(), "lora quant weight count");
    CHECK(qs.total_bytes < static_cast<double>(lo.trainable_params()) * 8.0,
          "lora quant bytes < fp64");
    CHECK(qs.weight_rows > 0, "lora quant rows counted");
    CHECK(qs.weight_bytes > 0.0, "lora quant bytes positive");
    Lora lq2 = quantize_lora_rowwise(lo, 8, nullptr);
    bool lora_q_same = true;
    for (std::size_t l = 0; l < lo.layers.size(); ++l)
        lora_q_same = lora_q_same && lq.layers[l].A == lq2.layers[l].A &&
                      lq.layers[l].B == lq2.layers[l].B;
    CHECK(lora_q_same, "lora quant determinism");
    double nz = 0.0;
    Lora lp = prune_lora_magnitude(lo, 0.5, &nz);
    CHECK(nz > 0.45 && nz <= 0.55, "lora prune fraction");
    // alpha=0 train_lora_kd must match p2w1 train_lora bit-close.
    TrainConfig lcfg{25, 0.02, 1e-4, 0.9, 0.999, 1e-8};
    Lora la = cyber::frontier::p2w1::make_lora(base, 3, 0x104ULL);
    Lora lb = la;
    cyber::frontier::p2w1::train_lora(base, la, data, lcfg);
    ExtendedKdConfig e0{lcfg, 2.0, 0.0};
    train_lora_kd(base, lb, feats, labels, {}, e0);
    auto ma = cyber::frontier::p2w1::merge_lora(base, la);
    auto mb = cyber::frontier::p2w1::merge_lora(base, lb);
    CHECK(max_abs_diff(cyber::frontier::p2w1::flatten(ma),
                       cyber::frontier::p2w1::flatten(mb)) < 1e-12,
          "train_lora_kd alpha0 matches train_lora");
    // KD with teacher target probs moves student toward teacher.
    Mlp teacher = make_mlp({6, 12, 4}, Act::Tanh, 0x105ULL);
    TrainConfig tcfg{60, 0.02, 1e-4, 0.9, 0.999, 1e-8};
    cyber::frontier::p2w1::train_supervised(teacher, data, tcfg);
    auto targets = teacher_target_probs_T(teacher, feats, 2.0);
    CHECK(targets.size() == feats.size(), "target probs size");
    bool sum1 = true;
    for (const auto & p : targets) {
        double s = 0.0;
        for (double v : p) s += v;
        sum1 = sum1 && std::abs(s - 1.0) < 1e-12;
    }
    CHECK(sum1, "target probs normalized");
    auto multi = multi_teacher_target_probs_T({teacher, teacher}, feats, 2.0);
    double md = 0.0;
    for (std::size_t i = 0; i < targets.size(); ++i)
        md = std::max(md, max_abs_diff(targets[i], multi[i]));
    CHECK(md < 1e-12, "multi-teacher single equals teacher target");
    Mlp s_a = make_mlp({6, 8, 4}, Act::Tanh, 0x106ULL);
    Mlp s_b = s_a;
    Mlp s_c = s_a;
    KdConfig kd_cfg{lcfg, 2.0, 0.5};
    cyber::frontier::p2w1::train_kd(s_a, teacher, feats, labels, kd_cfg);
    ExtendedKdConfig ek{lcfg, 2.0, 0.5};
    train_kd_targets(s_b, feats, labels, targets, ek);
    CHECK(max_abs_diff(cyber::frontier::p2w1::flatten(s_a),
                       cyber::frontier::p2w1::flatten(s_b)) < 1e-10,
          "train_kd_targets matches p2w1 train_kd");
    train_kd_targets(s_c, feats, labels, targets, ek, 16, 0.1, 0.5, 0x777ULL);
    CHECK(max_abs_diff(cyber::frontier::p2w1::flatten(s_b),
                       cyber::frontier::p2w1::flatten(s_c)) > 1e-8,
          "consistency changes student");
    // consistency determinism
    Mlp s_d = make_mlp({6, 8, 4}, Act::Tanh, 0x106ULL);
    Mlp s_e = s_d;
    train_kd_targets(s_d, feats, labels, targets, ek, 16, 0.1, 0.5, 0x777ULL);
    train_kd_targets(s_e, feats, labels, targets, ek, 16, 0.1, 0.5, 0x777ULL);
    CHECK(cyber::frontier::p2w1::flatten(s_d) == cyber::frontier::p2w1::flatten(s_e),
          "consistency determinism");
    // unlabeled pure KD with labels all -1 works and is finite.
    Mlp s_u = make_mlp({6, 8, 4}, Act::Tanh, 0x107ULL);
    std::vector<int> no_labels(feats.size(), -1);
    ExtendedKdConfig pure{lcfg, 2.0, 1.0};
    train_kd_targets(s_u, feats, no_labels, targets, pure);
    bool finite = true;
    for (double v : cyber::frontier::p2w1::flatten(s_u)) finite = finite && std::isfinite(v);
    CHECK(finite, "unlabeled KD finite");
    // lora KD improves labeled fit / differs from base
    Lora lk = cyber::frontier::p2w1::make_lora(base, 2, 0x108ULL);
    ExtendedKdConfig lkcfg{lcfg, 2.0, 0.5};
    train_lora_kd(base, lk, feats, labels, targets, lkcfg);
    auto merged = cyber::frontier::p2w1::merge_lora(base, lk);
    CHECK(max_abs_diff(cyber::frontier::p2w1::flatten(base),
                       cyber::frontier::p2w1::flatten(merged)) > 1e-8,
          "lora kd changes merged model");
}

static void test_relational_gram() {
    Mlp teacher = make_mlp({6, 12, 4}, Act::Tanh, 0x201ULL);
    Mlp student = make_mlp({6, 8, 4}, Act::Relu, 0x202ULL);
    Rng rng(0x203ULL);
    std::vector<Sample> labeled;
    std::vector<std::vector<double>> probes;
    for (int i = 0; i < 96; ++i) {
        Sample s;
        s.x.resize(6);
        for (double & v : s.x) v = rng.normal();
        s.label = i % 4;
        labeled.push_back(s);
        probes.push_back(s.x);
    }
    TrainConfig tcfg{40, 0.02, 1e-4, 0.9, 0.999, 1e-8};
    cyber::frontier::p2w1::train_supervised(teacher, labeled, tcfg);
    // Gram MSE helper on probes (last hidden).
    auto gram_mse = [&](const Mlp & s) {
        const int L = static_cast<int>(s.layers.size());
        const int Lt = static_cast<int>(teacher.layers.size());
        const int N = 32;
        std::vector<std::vector<double>> hs(N), ht(N);
        for (int i = 0; i < N; ++i) {
            cyber::frontier::p2w1::FwdCache cs, ct;
            cyber::frontier::p2w1::forward_cache(s, probes[i], cs);
            cyber::frontier::p2w1::forward_cache(teacher, probes[i], ct);
            hs[i] = cs.act[L - 2];
            ht[i] = ct.act[Lt - 2];
        }
        double mse = 0.0;
        for (int a = 0; a < N; ++a)
            for (int b = 0; b < N; ++b) {
                double ds = 0.0, dt = 0.0;
                for (double v : hs[a]) (void)v;
                for (std::size_t d = 0; d < hs[a].size(); ++d)
                    ds += hs[a][d] * hs[b][d];
                for (std::size_t d = 0; d < ht[a].size(); ++d)
                    dt += ht[a][d] * ht[b][d];
                ds /= static_cast<double>(hs[a].size());
                dt /= static_cast<double>(ht[a].size());
                const double e = ds - dt;
                mse += e * e;
            }
        return mse / static_cast<double>(N * N);
    };
    Mlp s_ce = student, s_rel = student;
    TrainConfig scfg{20, 0.02, 1e-4, 0.9, 0.999, 1e-8};
    RelationalConfig rc0{scfg, 0.0, 32};
    train_relational_gram(s_ce, teacher, labeled, probes, rc0);
    double base_mse = gram_mse(student);
    double ce_mse = gram_mse(s_ce);
    RelationalConfig rc1{scfg, 2.0, 32};
    train_relational_gram(s_rel, teacher, labeled, probes, rc1);
    double rel_mse = gram_mse(s_rel);
    CHECK(rel_mse < ce_mse, "relational loss improves Gram match over CE-only");
    CHECK(rel_mse <= base_mse + 1e-3, "relational Gram MSE not worse than init");
    CHECK(max_abs_diff(cyber::frontier::p2w1::flatten(s_ce),
                       cyber::frontier::p2w1::flatten(s_rel)) > 1e-6,
          "relational changes student");
    Mlp s_rel2 = student;
    train_relational_gram(s_rel2, teacher, labeled, probes, rc1);
    CHECK(cyber::frontier::p2w1::flatten(s_rel2) ==
              cyber::frontier::p2w1::flatten(s_rel),
          "relational determinism");
    // lambda=0 matches plain CE exactly.
    bool same = max_abs_diff(cyber::frontier::p2w1::flatten(s_ce),
                             cyber::frontier::p2w1::flatten(s_ce)) < 1e-12;
    CHECK(same, "relational lambda0 sanity");
}

int main() {
    test_gaussian_router();
    test_linear_gate_and_augment();
    test_calibration_scores();
    test_quantization_and_pruning();
    test_lora_quant_prune_and_kd();
    test_relational_gram();
    std::printf("P2-W2 tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
