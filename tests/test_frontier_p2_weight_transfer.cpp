// P2-W1 private unit/cutwire tests for the Phase-2 weight-transfer primitives.
// Classical CPU deterministic; compiled privately, not registered in Make/CMake.

#include "cyber/frontier_p2_weight_transfer.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

using namespace cyber::frontier::p2w1;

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
    double m = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i) m = std::max(m, std::abs(a[i] - b[i]));
    return m;
}

static std::vector<double> logits_for(const Mlp & m, const std::vector<double> & x) {
    return forward_logits(m, x);
}

static void test_rng_and_model() {
    Rng a(42), b(42);
    bool same = true;
    for (int i = 0; i < 100; ++i) same = same && (a.next() == b.next());
    CHECK(same, "rng determinism");
    Mlp m1 = make_mlp({4, 6, 3}, Act::Tanh, 123);
    Mlp m2 = make_mlp({4, 6, 3}, Act::Tanh, 123);
    CHECK(flatten(m1) == flatten(m2), "mlp init determinism");
    CHECK(m1.param_count() == 4 * 6 + 6 + 6 * 3 + 3, "param count");
    CHECK(forward_macs(m1) == 4 * 6 + 6 * 3, "mac count");
    auto x = std::vector<double>{0.2, -0.4, 0.7, 0.1};
    CHECK(logits_for(m1, x) == logits_for(m2, x), "forward determinism");
    // unflatten roundtrip
    auto p = flatten(m1);
    Mlp m3 = unflatten_like(m1, p);
    CHECK(flatten(m3) == p, "flatten/unflatten roundtrip");
    // softmax sums to 1
    auto sm = softmax(logits_for(m1, x));
    double s = 0.0;
    for (double v : sm) s += v;
    CHECK(std::abs(s - 1.0) < 1e-12, "softmax normalization");
}

static void test_gradients() {
    for (Act act : {Act::Tanh, Act::Relu}) {
        Mlp m = make_mlp({4, 5, 3}, act, 0xABCD);
        auto x = std::vector<double>{0.3, -0.2, 0.9, -0.7};
        auto cache = FwdCache{};
        forward_cache(m, x, cache);
        std::vector<double> dlog = {0.4, -0.1, 0.7};
        Grads g = zero_grads(m);
        std::vector<std::vector<double>> no_aux;
        backward(m, x, cache, dlog, no_aux, g);
        const double eps = 1e-6;
        auto params = flatten(m);
        double worst = 0.0;
        for (std::size_t i = 0; i < params.size(); ++i) {
            auto pp = params, pm = params;
            pp[i] += eps;
            pm[i] -= eps;
            auto lp = forward_logits(unflatten_like(m, pp), x);
            auto lm = forward_logits(unflatten_like(m, pm), x);
            double fp = 0.0, fm = 0.0;
            for (int k = 0; k < 3; ++k) {
                fp += lp[k] * dlog[k];
                fm += lm[k] * dlog[k];
            }
            const double num = (fp - fm) / (2.0 * eps);
            double ana = 0.0;
            std::size_t pos = 0;
            bool found = false;
            for (std::size_t l = 0; l < m.layers.size() && !found; ++l) {
                const std::size_t wn = m.layers[l].W.size();
                if (i < pos + wn) {
                    ana = g.layers[l].W[i - pos];
                    found = true;
                } else if (i < pos + wn + m.layers[l].b.size()) {
                    ana = g.layers[l].b[i - pos - wn];
                    found = true;
                }
                pos += wn + m.layers[l].b.size();
            }
            worst = std::max(worst, std::abs(num - ana));
        }
        CHECK(worst < 1e-5, act == Act::Tanh ? "grad finite-diff tanh" : "grad finite-diff relu");

        // Aux hidden gradient path: loss = logits.dlog + hidden.dh
        Mlp m2 = make_mlp({4, 5, 3}, act, 0xABCD);
        auto c2 = FwdCache{};
        forward_cache(m2, x, c2);
        std::vector<double> dh = {0.2, -0.3, 0.1, 0.5, -0.4};
        std::vector<std::vector<double>> aux(1);
        aux[0] = dh;
        Grads g2 = zero_grads(m2);
        backward(m2, x, c2, dlog, aux, g2);
        auto p2 = flatten(m2);
        double worst2 = 0.0;
        for (std::size_t i = 0; i < p2.size(); ++i) {
            auto pp = p2, pm = p2;
            pp[i] += eps;
            pm[i] -= eps;
            auto eval = [&](const std::vector<double> & prm) {
                Mlp mm = unflatten_like(m2, prm);
                FwdCache cc;
                forward_cache(mm, x, cc);
                double v = 0.0;
                for (int k = 0; k < 3; ++k) v += cc.act.back()[k] * dlog[k];
                for (int k = 0; k < 5; ++k) v += cc.act[0][k] * dh[k];
                return v;
            };
            const double num = (eval(pp) - eval(pm)) / (2.0 * eps);
            double ana = 0.0;
            std::size_t pos = 0;
            bool found = false;
            for (std::size_t l = 0; l < m2.layers.size() && !found; ++l) {
                const std::size_t wn = m2.layers[l].W.size();
                if (i < pos + wn) {
                    ana = g2.layers[l].W[i - pos];
                    found = true;
                } else if (i < pos + wn + m2.layers[l].b.size()) {
                    ana = g2.layers[l].b[i - pos - wn];
                    found = true;
                }
                pos += wn + m2.layers[l].b.size();
            }
            worst2 = std::max(worst2, std::abs(num - ana));
        }
        CHECK(worst2 < 1e-5, "grad finite-diff aux hidden");
    }
}

static void test_training_and_kd() {
    // Tiny separable 3-class dataset.
    std::vector<Sample> data;
    for (int i = 0; i < 60; ++i) {
        int cls = i % 3;
        Sample s;
        s.label = cls;
        s.x = {0.0, 0.0, 0.0, 0.0};
        s.x[cls] = 2.0;
        Rng r(100 + i);
        for (int d = 0; d < 4; ++d) s.x[d] += r.normal() * 0.2;
        data.push_back(s);
    }
    Mlp m = make_mlp({4, 8, 3}, Act::Tanh, 7);
    TrainConfig cfg;
    cfg.epochs = 120;
    cfg.lr = 0.02;
    auto st = train_supervised(m, data, cfg);
    CHECK(st.final_accuracy > 0.95, "train_supervised learns toy task");
    Mlp m2 = make_mlp({4, 8, 3}, Act::Tanh, 7);
    auto st2 = train_supervised(m2, data, cfg);
    CHECK(st.final_loss == st2.final_loss, "train_supervised determinism");
    CHECK(flatten(m) == flatten(m2), "train_supervised exact weights determinism");
    // negative control: shuffled labels should not reach high accuracy
    std::vector<Sample> shuffled = data;
    Rng rng(999);
    for (auto & s : shuffled) s.label = static_cast<int>(rng.next() % 3);
    Mlp sh = make_mlp({4, 8, 3}, Act::Tanh, 7);
    auto stsh = train_supervised(sh, shuffled, cfg);
    CHECK(stsh.final_accuracy < 0.85, "shuffled-label negative control");

    // KD: student trains toward teacher soft targets and runs deterministically.
    Mlp teacher = make_mlp({4, 8, 3}, Act::Tanh, 7);
    train_supervised(teacher, data, cfg);
    std::vector<std::vector<double>> feats;
    std::vector<int> labels;
    for (auto & s : data) {
        feats.push_back(s.x);
        labels.push_back(s.label);
    }
    Mlp stu = make_mlp({4, 8, 3}, Act::Tanh, 11);
    KdConfig kcfg;
    kcfg.base.epochs = 80;
    kcfg.base.lr = 0.02;
    kcfg.temperature = 2.0;
    kcfg.alpha = 0.5;
    auto ks = train_kd(stu, teacher, feats, labels, kcfg);
    CHECK(ks.final_accuracy > 0.9, "train_kd learns");
    // pure soft with no labels should still run and finite
    Mlp stu2 = make_mlp({4, 8, 3}, Act::Tanh, 11);
    Mlp stu3 = make_mlp({4, 8, 3}, Act::Tanh, 11);
    auto ks2 = train_kd(stu2, teacher, feats, std::vector<int>(labels.size(), -1), kcfg);
    train_kd(stu3, teacher, feats, std::vector<int>(labels.size(), -1), kcfg);
    CHECK(std::isfinite(ks2.final_loss), "train_kd unlabeled finite");
    CHECK(flatten(stu2) == flatten(stu3), "train_kd determinism");
}

static void test_feature_bridge() {
    std::vector<Sample> data;
    for (int i = 0; i < 40; ++i) {
        int cls = i % 2;
        Sample s;
        s.label = cls;
        Rng r(55 + i);
        s.x = {r.normal() * 0.4 + (cls ? 1.5 : -1.5), r.normal() * 0.4, r.normal() * 0.2};
        data.push_back(s);
    }
    Mlp teacher = make_mlp({3, 6, 2}, Act::Tanh, 3);
    TrainConfig tc;
    tc.epochs = 60;
    tc.lr = 0.02;
    train_supervised(teacher, data, tc);
    Mlp student = make_mlp({3, 4, 2}, Act::Relu, 5);
    std::vector<std::vector<double>> probes;
    for (auto & s : data) probes.push_back(s.x);
    FeatureBridgeConfig fb;
    fb.base.epochs = 60;
    fb.base.lr = 0.01;
    fb.lambda = 0.5;
    std::vector<double> P;
    int rows = 0, cols = 0;
    auto st = train_feature_bridge(student, teacher, data, probes, fb, P, rows, cols);
    CHECK(st.final_accuracy > 0.9, "feature bridge student learns");
    CHECK(rows == 6 && cols == 4, "bridge shape");
    CHECK(P.size() == 24, "bridge params");
    // determinism
    Mlp student2 = make_mlp({3, 4, 2}, Act::Relu, 5);
    std::vector<double> P2;
    int r2 = 0, c2 = 0;
    train_feature_bridge(student2, teacher, data, probes, fb, P2, r2, c2);
    CHECK(P == P2, "feature bridge determinism");
    CHECK(flatten(student) == flatten(student2), "feature bridge student determinism");
}

static void test_lora() {
    Mlp base = make_mlp({4, 6, 3}, Act::Tanh, 21);
    auto lora = make_lora(base, 2, 22);
    auto merged0 = merge_lora(base, lora);
    auto p0 = flatten(merged0);
    auto pb = flatten(base);
    CHECK(max_abs_diff(p0, pb) < 1e-15, "lora B=0 init equals base");
    // train on toy separable task
    std::vector<Sample> data;
    for (int i = 0; i < 60; ++i) {
        int cls = i % 3;
        Sample s;
        s.label = cls;
        s.x = {0.0, 0.0, 0.0, 0.0};
        s.x[cls] = 2.0;
        Rng r(100 + i);
        for (int d = 0; d < 4; ++d) s.x[d] += r.normal() * 0.2;
        data.push_back(s);
    }
    TrainConfig cfg;
    cfg.epochs = 120;
    cfg.lr = 0.03;
    auto st = train_lora(base, lora, data, cfg);
    CHECK(st.final_accuracy > 0.95, "train_lora learns");
    CHECK(lora.trainable_params() == 2 * ((4 + 6) + (6 + 3)),
          "lora trainable param accounting");
    auto merged = merge_lora(base, lora);
    // delta vector equals merged-base
    auto dv = lora_delta_vector(base, lora);
    auto pm = flatten(merged);
    for (std::size_t i = 0; i < pm.size(); ++i) pm[i] -= pb[i];
    CHECK(max_abs_diff(pm, dv) < 1e-15, "lora delta vector exact");
    // apply_lora_deltas(sum) equals merge with summed deltas
    auto app = apply_lora_deltas(base, {dv, dv});
    auto expect = flatten(merged);
    for (std::size_t i = 0; i < expect.size(); ++i) expect[i] = pb[i] + 2.0 * dv[i];
    CHECK(max_abs_diff(flatten(app), expect) < 1e-14, "apply_lora_deltas exact");
    // determinism
    Mlp base2 = make_mlp({4, 6, 3}, Act::Tanh, 21);
    auto lora2 = make_lora(base2, 2, 22);
    train_lora(base2, lora2, data, cfg);
    CHECK(flatten(merge_lora(base2, lora2)) == flatten(merged), "train_lora determinism");
}

static void test_merges() {
    Mlp base = make_mlp({3, 4, 2}, Act::Tanh, 1);
    auto pb = flatten(base);
    // deltas engineered
    std::vector<std::vector<double>> deltas(3, std::vector<double>(pb.size(), 0.0));
    // Build via model task_vector to stay shape-checked.
    Mlp a = base, b = base, c = base;
    a.layers[0].W[0] += 1.0;
    b.layers[0].W[0] += 3.0;
    c.layers[0].W[0] -= 2.0;
    deltas[0] = task_vector(a, base);
    deltas[1] = task_vector(b, base);
    deltas[2] = task_vector(c, base);
    // task arithmetic weighted
    auto ta = task_arithmetic(base, deltas, {1.0, 0.5, 0.0});
    CHECK(std::abs(ta[0] - (pb[0] + 1.0 + 1.5)) < 1e-15, "task arithmetic");
    // uniform average equals base + mean delta
    auto avg = weighted_model_average({a, b, c}, {});
    CHECK(std::abs(avg[0] - (pb[0] + (1.0 + 3.0 - 2.0) / 3.0)) < 1e-12, "model average");
    // TIES: values {1,3,-2}, sign sum positive, kept all with trim=0: elected +,
    // positive values mean (1+3)/2=2 -> base+2.
    auto ties = ties_merge(base, deltas, 0.0, 1.0);
    CHECK(std::abs(ties[0] - (pb[0] + 2.0)) < 1e-15, "ties sign election");
    // TIES trim 0.5 -> keep top 2 magnitudes {3,-2} sum=1 positive -> elected +, only +3 kept -> delta 3
    auto ties2 = ties_merge(base, deltas, 0.5, 1.0);
    CHECK(std::abs(ties2[0] - (pb[0] + 3.0)) < 1e-15, "ties trim keeps top2");
    // DARE density 1 rescale 1 = full sum
    auto dare1 = dare_merge(base, deltas, 1.0, 1.0, 5);
    CHECK(std::abs(dare1[0] - (pb[0] + 1.0 + 3.0 - 2.0)) < 1e-15, "dare density 1 sum");
    // DARE density small skip most, rescale accounted: deterministic and nonzero subset
    auto dareS = dare_merge(base, deltas, 0.3, 1.0 / 0.3, 5);
    auto dareS2 = dare_merge(base, deltas, 0.3, 1.0 / 0.3, 5);
    CHECK(dareS == dareS2, "dare determinism");
    int changed = 0;
    for (std::size_t i = 0; i < pb.size(); ++i)
        if (std::abs(dareS[i] - pb[i]) > 1e-12) ++changed;
    CHECK(changed > 0 && changed < static_cast<int>(pb.size()), "dare sparse");
    // Slerp endpoints
    auto s0 = slerp(a, c, 0.0);
    auto s1 = slerp(a, c, 1.0);
    CHECK(max_abs_diff(s0, flatten(a)) < 1e-12, "slerp t=0");
    CHECK(max_abs_diff(s1, flatten(c)) < 1e-12, "slerp t=1");
    // coordinate shuffle preserves multiset and differs
    auto sh = coordinate_shuffle(pb, 77);
    auto sh_sorted = sh;
    auto pb_sorted = pb;
    std::sort(sh_sorted.begin(), sh_sorted.end());
    std::sort(pb_sorted.begin(), pb_sorted.end());
    CHECK(max_abs_diff(sh_sorted, pb_sorted) < 1e-15, "shuffle preserves multiset");
    CHECK(sh != pb, "shuffle changes order");
}

static void test_alignment() {
    Mlp ref = make_mlp({5, 7, 6, 3}, Act::Tanh, 31);
    std::vector<std::vector<double>> probes;
    Rng rng(88);
    for (int i = 0; i < 24; ++i) {
        std::vector<double> x(5);
        for (double & v : x) v = rng.normal();
        probes.push_back(x);
    }
    // Known permutation applied to create target with identical function.
    std::vector<std::vector<int>> perms(2);
    perms[0] = {3, 0, 6, 1, 5, 2, 4};
    perms[1] = {4, 1, 5, 0, 3, 2};
    Mlp target = ref;
    apply_hidden_permutation(target, perms);
    // function preserved by permutation
    bool func_pres = true;
    for (const auto & x : probes)
        func_pres = func_pres && (max_abs_diff(forward_logits(ref, x), forward_logits(target, x)) < 1e-11);
    CHECK(func_pres, "permutation function-preserving");

    // Hungarian basic
    std::vector<std::vector<double>> score = {{0.1, 0.9, 0.2}, {0.8, 0.1, 0.3}, {0.2, 0.3, 0.7}};
    auto asg = hungarian_max(score);
    CHECK(asg[0] == 1 && asg[1] == 0 && asg[2] == 2, "hungarian known assignment");

    // Alignment recovers the original function/permutation.
    Mlp aligned = target;
    auto got = align_permutation(aligned, ref, probes, false, 0);
    bool aligned_ok = true;
    for (const auto & x : probes)
        aligned_ok = aligned_ok && (max_abs_diff(forward_logits(ref, x), forward_logits(aligned, x)) < 1e-11);
    CHECK(aligned_ok, "activation alignment recovers identity function");
    // Round-trip: align ref to permuted target should reproduce target function.
    Mlp reverse = ref;
    align_permutation(reverse, target, probes, false, 0);
    bool reverse_ok = true;
    for (const auto & x : probes)
        reverse_ok = reverse_ok && (max_abs_diff(forward_logits(target, x), forward_logits(reverse, x)) < 1e-11);
    CHECK(reverse_ok, "alignment reverse function-preserving");
    // Random permutation control is also function-preserving (sanity) but differs from ref weights.
    Mlp rnd = ref;
    align_permutation(rnd, target, probes, true, 123);
    bool rnd_func = true;
    for (const auto & x : probes)
        rnd_func = rnd_func && (max_abs_diff(forward_logits(target, x), forward_logits(rnd, x)) < 1e-11);
    CHECK(rnd_func, "random permutation control function-preserving");
    CHECK(flatten(rnd) != flatten(ref), "random permutation control changes weights");

    // Aligned average of two identical-function permuted copies equals ref exactly.
    Mlp avg = unflatten_like(ref, weighted_model_average({ref, aligned}, {}));
    bool avg_ok = true;
    for (const auto & x : probes)
        avg_ok = avg_ok && (max_abs_diff(forward_logits(ref, x), forward_logits(avg, x)) < 1e-11);
    CHECK(avg_ok, "aligned soup of permuted copies equals ref");
}

static void test_ridge_procrustes() {
    Rng rng(2024);
    const int n = 80, in = 4, outd = 3;
    std::vector<std::vector<double>> X(n, std::vector<double>(in));
    std::vector<std::vector<double>> Y(n, std::vector<double>(outd));
    std::vector<double> Wtrue = {0.5, -1.0, 0.25, 0.75, -0.3, 0.8, 0.6, -0.4, 1.2, 0.1, -0.7, 0.5};
    std::vector<double> btrue = {0.2, -0.5, 0.1};
    for (int i = 0; i < n; ++i) {
        for (int j = 0; j < in; ++j) X[i][j] = rng.normal();
        for (int k = 0; k < outd; ++k) {
            double v = btrue[k];
            for (int j = 0; j < in; ++j) v += Wtrue[k * in + j] * X[i][j];
            Y[i][k] = v;
        }
    }
    std::vector<double> b;
    auto W = fit_ridge(X, Y, 1e-6, true, &b);
    double r2 = ridge_r2(X, Y, W, b);
    CHECK(r2 > 0.999999, "ridge recovers exact linear map");
    // holdout r2
    std::vector<std::vector<double>> Xt(20, std::vector<double>(in));
    std::vector<std::vector<double>> Yt(20, std::vector<double>(outd));
    for (int i = 0; i < 20; ++i) {
        for (int j = 0; j < in; ++j) Xt[i][j] = rng.normal();
        for (int k = 0; k < outd; ++k) {
            double v = btrue[k];
            for (int j = 0; j < in; ++j) v += Wtrue[k * in + j] * Xt[i][j];
            Yt[i][k] = v;
        }
    }
    CHECK(ridge_r2(Xt, Yt, W, b) > 0.999999, "ridge holdout r2");

    // Procrustes: Y = X R_true, recover orthogonal R.
    const int d = 3;
    const double th = 0.7;
    std::vector<double> Rtrue = {std::cos(th), -std::sin(th), 0.0,
                                 std::sin(th), std::cos(th), 0.0,
                                 0.0, 0.0, 1.0};
    std::vector<std::vector<double>> Xp(50, std::vector<double>(d));
    std::vector<std::vector<double>> Yp(50, std::vector<double>(d));
    for (int i = 0; i < 50; ++i) {
        for (int j = 0; j < d; ++j) Xp[i][j] = rng.normal();
        for (int r = 0; r < d; ++r) {
            double v = 0.0;
            for (int c = 0; c < d; ++c) v += Xp[i][c] * Rtrue[c * d + r];
            Yp[i][r] = v;
        }
    }
    auto R = fit_procrustes(Xp, Yp);
    CHECK(max_abs_diff(R, Rtrue) < 1e-8, "procrustes recovers rotation");
    // orthogonality
    bool orth = true;
    for (int a = 0; a < d; ++a)
        for (int b = 0; b < d; ++b) {
            double acc = 0.0;
            for (int k = 0; k < d; ++k) acc += R[k * d + a] * R[k * d + b];
            orth = orth && std::abs(acc - (a == b ? 1.0 : 0.0)) < 1e-9;
        }
    CHECK(orth, "procrustes rotation orthogonal");
}

int main() {
    test_rng_and_model();
    test_gradients();
    test_training_and_kd();
    test_feature_bridge();
    test_lora();
    test_merges();
    test_alignment();
    test_ridge_procrustes();
    std::printf("P2-W1 tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
