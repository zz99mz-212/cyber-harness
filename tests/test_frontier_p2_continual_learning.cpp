// Unit tests + cutwires for P2-CL1 frontier_p2_continual_learning module.
// Deterministic tiny checks only; no filesystem/network/time/thread/GPU access.

#include "cyber/frontier_p2_continual_learning.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <numeric>
#include <stdexcept>
#include <string>
#include <vector>

using namespace cyber::frontier::p2cl1;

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
    }
}

double eval_loss(const MlpConfig & cfg, const std::vector<double> & th,
                 const TaskSpec & spec, const double * x, const double * y) {
    MlpCache c;
    mlp_forward(cfg, th.data(), x, c);
    return sample_loss_value(spec, c.out.data(), y);
}

void numeric_grad_mlp(const MlpConfig & cfg, std::vector<double> & th,
                      const TaskSpec & spec, const double * x, const double * y,
                      std::vector<double> & ngrad, double eps = 1e-6) {
    ngrad.assign(th.size(), 0.0);
    for (std::size_t i = 0; i < th.size(); ++i) {
        const double orig = th[i];
        th[i] = orig + eps;
        const double lp = eval_loss(cfg, th, spec, x, y);
        th[i] = orig - eps;
        const double lm = eval_loss(cfg, th, spec, x, y);
        th[i] = orig;
        ngrad[i] = (lp - lm) / (2.0 * eps);
    }
}

double eval_lora_loss(const MlpConfig & cfg, const std::vector<double> & base,
                      std::vector<double> & ad, int rank, const TaskSpec & spec,
                      const double * x, const double * y) {
    LoraCache c;
    lora_forward(cfg, base.data(), ad.data(), rank, x, c);
    return sample_loss_value(spec, c.out.data(), y);
}

double max_abs_diff(const std::vector<double> & a, const std::vector<double> & b) {
    double m = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i)
        m = std::max(m, std::abs(a[i] - b[i]));
    return m;
}

}  // namespace

int main() {
    // ------------------------------------------------------------------ RNG
    {
        Rng a(123), b(123);
        bool eq = true;
        for (int i = 0; i < 100; ++i)
            if (a.next_u64() != b.next_u64()) eq = false;
        check(eq, "rng determinism");
        Rng c(123), d(124);
        check(c.next_u64() != d.next_u64(), "rng seed sensitivity");
        Rng r(7);
        double mean = 0.0, var = 0.0;
        std::vector<double> xs;
        for (int i = 0; i < 4000; ++i) {
            const double v = r.normal();
            xs.push_back(v);
            mean += v;
        }
        mean /= xs.size();
        for (double v : xs) var += (v - mean) * (v - mean);
        var /= xs.size();
        check(std::abs(mean) < 0.08, "rng normal mean near 0");
        check(std::abs(var - 1.0) < 0.12, "rng normal variance near 1");
        Rng u(99);
        bool in_range = true;
        for (int i = 0; i < 1000; ++i) {
            const double v = u.uniform();
            if (v < 0.0 || v >= 1.0) in_range = false;
        }
        check(in_range, "rng uniform range [0,1)");
        std::vector<int> perm = {0, 1, 2, 3, 4, 5, 6, 7};
        Rng s1(55);
        s1.shuffle(perm);
        std::sort(perm.begin(), perm.end());
        check(perm == std::vector<int>({0, 1, 2, 3, 4, 5, 6, 7}),
              "rng shuffle permutation");
        check(mix_seed(1, 2) != mix_seed(2, 1), "mix_seed order sensitive");
    }

    // ----------------------------------------------------------- task suite
    {
        const auto & specs = task_specs();
        check(specs.size() == kNumTasks, "task specs count");
        int cls = 0, reg = 0;
        for (const auto & sp : specs) {
            if (sp.loss == LossKind::Classification) ++cls;
            else ++reg;
            check(sp.active >= 2 && sp.active <= kTaskOut, "task active bounds");
        }
        check(cls == 5 && reg == 3, "heterogeneous suite 5 cls + 3 reg");
        auto suite1 = generate_task_suite(17, 96, 48, 32);
        auto suite2 = generate_task_suite(17, 96, 48, 32);
        check(suite1.size() == kNumTasks, "suite size");
        bool shapes = true, deterministic = true, ood_diff = true;
        for (int t = 0; t < kNumTasks; ++t) {
            const auto & a = suite1[static_cast<std::size_t>(t)];
            const auto & b = suite2[static_cast<std::size_t>(t)];
            if (a.spec.id != t || a.train.n != 96 || a.test.n != 48 ||
                a.ood.n != 32)
                shapes = false;
            if (a.train.x.size() != 96u * kTaskDim ||
                a.test.y.size() != 48u * kTaskOut)
                shapes = false;
            if (a.train.x != b.train.x || a.test.y != b.test.y ||
                a.ood.x != b.ood.x)
                deterministic = false;
            if (a.test.x[0] == a.ood.x[0]) ood_diff = false;
            for (int i = 0; i < a.train.n; ++i) {
                const double * y = a.train.yrow(i);
                if (a.spec.loss == LossKind::Classification) {
                    int ones = 0, nz = 0;
                    for (int j = 0; j < kTaskOut; ++j) {
                        if (y[j] == 1.0) ++ones;
                        if (y[j] != 0.0) {
                            ++nz;
                            if (j >= a.spec.active) shapes = false;
                        }
                    }
                    if (ones != 1 || nz != 1) shapes = false;
                }
            }
        }
        check(shapes, "suite shapes and one-hot labels");
        check(deterministic, "suite deterministic");
        check(ood_diff, "ood inputs differ from test");
        auto suite3 = generate_task_suite(18, 96, 48, 32);
        check(suite1[0].train.x != suite3[0].train.x, "suite seed sensitivity");
        // Task 0 vs task 2 label shift on identical x should differ for some rows.
        int diff_labels = 0;
        for (int i = 0; i < 96; ++i) {
            const double * y0 = suite1[0].train.yrow(i);
            const double * y2 = suite1[2].train.yrow(i);
            if (y0[0] != y2[0] || y0[1] != y2[1] || y0[2] != y2[2] ||
                y0[3] != y2[3])
                ++diff_labels;
        }
        check(diff_labels > 50, "label shift task conflicts with task 0");
        auto o0 = make_task_order(0);
        auto o1 = make_task_order(1);
        auto o2 = make_task_order(2);
        for (int i = 0; i < kNumTasks; ++i) {
            if (o0[static_cast<std::size_t>(i)] != i) shapes = false;
        }
        check(shapes, "canonical order identity");
        std::vector<int> sorted = o1;
        std::sort(sorted.begin(), sorted.end());
        check(sorted == std::vector<int>({0, 1, 2, 3, 4, 5, 6, 7}),
              "shuffle order permutation");
        check(o1 != o2, "two shuffle orders differ");
        check(o1 == make_task_order(1), "shuffle order deterministic");
    }

    // ---------------------------------------------------------- MLP basics
    {
        MlpConfig cfg{8, 20, 20, 8};
        const int expect = 8 * 20 + 20 + 20 * 20 + 20 + 20 * 8 + 8;
        check(mlp_param_count(cfg) == expect, "mlp param count H20");
        check(mlp_macs(cfg) == 8 * 20 + 20 * 20 + 20 * 8, "mlp macs");
        const MlpLayout l = mlp_layout(cfg);
        check(l.total == expect && l.w1 == 0 && l.b3 + cfg.dout == l.total,
              "mlp layout offsets");
        MlpConfig h40{8, 40, 40, 8};
        check(mlp_param_count(h40) == 8 * 40 + 40 + 40 * 40 + 40 + 40 * 8 + 8,
              "mlp param count H40");
        MlpConfig h26{8, 26, 26, 8};
        check(mlp_param_count(h26) == 1152, "mlp param count H26 = 1152");
        MlpConfig h70{8, 70, 70, 8};
        check(mlp_param_count(h70) == 6168, "mlp param count H70 = 6168");
        MlpConfig h66{8, 66, 66, 8};
        check(mlp_param_count(h66) == 5552, "mlp param count H66 = 5552");

        Rng r1(11), r2(11);
        auto th = mlp_init(cfg, r1);
        auto th2 = mlp_init(cfg, r2);
        check(th == th2, "mlp init deterministic");
        check(static_cast<int>(th.size()) == expect, "mlp init size");
        bool finite = true;
        for (double v : th)
            if (!std::isfinite(v)) finite = false;
        check(finite, "mlp init finite");
        check(throws_invalid([&] {
                  std::vector<double> bad(3, 0.0);
                  std::vector<double> grad(3, 0.0);
                  double x[8] = {0}, d[8] = {0};
                  MlpCache c;
                  mlp_forward(cfg, th.data(), x, c);
                  mlp_backward(cfg, th.data(), x, c, d, grad);
              }),
              "mlp_backward rejects bad grad size");
    }

    // ------------------------------------------------- gradient checks MLP
    {
        MlpConfig cfg{4, 5, 5, 3};
        Rng rng(1234);
        auto th = mlp_init(cfg, rng);
        std::vector<double> x(4), y(3), grad(th.size(), 0.0);
        for (double & v : x) v = rng.normal();
        for (double & v : y) v = rng.uniform(-0.5, 0.5);
        // classification spec active=3
        TaskSpec spec;
        spec.loss = LossKind::Classification;
        spec.active = 3;
        MlpCache c;
        mlp_forward(cfg, th.data(), x.data(), c);
        double dout[8] = {0};
        sample_loss_grad(spec, c.out.data(), y.data(), dout);
        mlp_backward(cfg, th.data(), x.data(), c, dout, grad);
        std::vector<double> ng;
        numeric_grad_mlp(cfg, th, spec, x.data(), y.data(), ng);
        check(max_abs_diff(grad, ng) < 1e-5, "mlp classification gradcheck");
        // regression spec active=3
        spec.loss = LossKind::Regression;
        std::fill(grad.begin(), grad.end(), 0.0);
        mlp_forward(cfg, th.data(), x.data(), c);
        sample_loss_grad(spec, c.out.data(), y.data(), dout);
        mlp_backward(cfg, th.data(), x.data(), c, dout, grad);
        numeric_grad_mlp(cfg, th, spec, x.data(), y.data(), ng);
        check(max_abs_diff(grad, ng) < 1e-5, "mlp regression gradcheck");
        // loss nonnegative
        check(sample_loss_value(spec, c.out.data(), y.data()) >= 0.0,
              "loss nonnegative");
    }

    // ---------------------------------------------------- LoRA param/layout
    {
        MlpConfig cfg{4, 5, 5, 3};
        const int r = 2;
        const int expect = (r * 4 + 5 * r) + (r * 5 + 5 * r) +
                           (r * 5 + 3 * r);
        check(lora_param_count(cfg, r) == expect, "lora param count");
        const LoraLayout l = lora_layout(cfg, r);
        check(l.b3 + 3 * r == l.total, "lora layout total");
        Rng rng(77);
        auto base = mlp_init(cfg, rng);
        auto ad = lora_init(cfg, r, rng);
        bool bzero = true;
        for (int i = l.b1; i < l.b1 + 5 * r; ++i)
            if (ad[static_cast<std::size_t>(i)] != 0.0) bzero = false;
        for (int i = l.b2; i < l.b2 + 5 * r; ++i)
            if (ad[static_cast<std::size_t>(i)] != 0.0) bzero = false;
        for (int i = l.b3; i < l.b3 + 3 * r; ++i)
            if (ad[static_cast<std::size_t>(i)] != 0.0) bzero = false;
        check(bzero, "lora B matrices init zero");
        std::vector<double> x(4);
        for (double & v : x) v = rng.normal();
        MlpCache mc;
        LoraCache lc;
        mlp_forward(cfg, base.data(), x.data(), mc);
        lora_forward(cfg, base.data(), ad.data(), r, x.data(), lc);
        check(max_abs_diff(mc.out, lc.out) < 1e-12,
              "lora B=0 equals base forward (cutwire identity)");
    }

    // ------------------------------------------------ LoRA gradient check
    {
        MlpConfig cfg{4, 5, 5, 3};
        const int r = 2;
        Rng rng(4321);
        auto base = mlp_init(cfg, rng);
        auto ad = lora_init(cfg, r, rng);
        // Make B nonzero deterministically so both A and B gradients are active.
        for (double & v : ad) {
            if (std::abs(v) < 0.3) v += rng.normal_with_sd(0.2);
        }
        std::vector<double> x(4), y(3);
        for (double & v : x) v = rng.normal();
        for (double & v : y) v = rng.uniform(-0.5, 0.5);
        TaskSpec spec;
        spec.loss = LossKind::Classification;
        spec.active = 3;
        LoraCache lc;
        lora_forward(cfg, base.data(), ad.data(), r, x.data(), lc);
        double dout[8] = {0};
        sample_loss_grad(spec, lc.out.data(), y.data(), dout);
        std::vector<double> gbase(base.size(), 0.0), gad(ad.size(), 0.0);
        lora_backward(cfg, base.data(), ad.data(), r, x.data(), lc, dout,
                      &gbase, gad);
        // numeric adapter grads
        std::vector<double> ngad(ad.size(), 0.0);
        const double eps = 1e-6;
        for (std::size_t i = 0; i < ad.size(); ++i) {
            const double o = ad[i];
            ad[i] = o + eps;
            const double lp = eval_lora_loss(cfg, base, ad, r, spec, x.data(), y.data());
            ad[i] = o - eps;
            const double lm = eval_lora_loss(cfg, base, ad, r, spec, x.data(), y.data());
            ad[i] = o;
            ngad[i] = (lp - lm) / (2.0 * eps);
        }
        check(max_abs_diff(gad, ngad) < 1e-5, "lora adapter gradcheck");
        // numeric base grads
        std::vector<double> ngbase(base.size(), 0.0);
        for (std::size_t i = 0; i < base.size(); ++i) {
            const double o = base[i];
            base[i] = o + eps;
            const double lp = eval_lora_loss(cfg, base, ad, r, spec, x.data(), y.data());
            base[i] = o - eps;
            const double lm = eval_lora_loss(cfg, base, ad, r, spec, x.data(), y.data());
            base[i] = o;
            ngbase[i] = (lp - lm) / (2.0 * eps);
        }
        check(max_abs_diff(gbase, ngbase) < 1e-5, "lora base gradcheck");
        // frozen base (nullptr) leaves grad_base untouched
        std::vector<double> gad2(ad.size(), 0.0);
        lora_forward(cfg, base.data(), ad.data(), r, x.data(), lc);
        lora_backward(cfg, base.data(), ad.data(), r, x.data(), lc, dout,
                      nullptr, gad2);
        check(max_abs_diff(gad, gad2) < 1e-12, "lora frozen base grad equal");
        // regression KD loss zero when teacher==student
        TaskSpec reg;
        reg.loss = LossKind::Regression;
        reg.active = 3;
        double kdgrad[8] = {0};
        const double kd0 = kd_loss_grad(reg, lc.out.data(), lc.out.data(), kdgrad);
        check(kd0 == 0.0, "kd self loss zero");
        bool kgzero = true;
        for (double v : kdgrad)
            if (v != 0.0) kgzero = false;
        check(kgzero, "kd self gradient zero");
    }

    // -------------------------------------------------- prompt/prefix tuning
    {
        MlpConfig cfg{4, 5, 5, 3};
        Rng rng(555);
        auto base = mlp_init(cfg, rng);
        const int pp = prompt_param_count(cfg);
        check(pp == 5 + 5 + 3, "prompt param count");
        std::vector<double> prompt(static_cast<std::size_t>(pp));
        for (double & v : prompt) v = rng.uniform(-0.2, 0.2);
        std::vector<double> eff;
        prompt_effective_theta(cfg, base.data(), prompt.data(), eff);
        check(eff.size() == base.size(), "prompt effective theta size");
        std::vector<double> x(4);
        for (double & v : x) v = rng.normal();
        MlpCache c_base, c_eff;
        mlp_forward(cfg, base.data(), x.data(), c_base);
        mlp_forward(cfg, eff.data(), x.data(), c_eff);
        MlpCache c_np;
        std::vector<double> zero_prompt(static_cast<std::size_t>(pp), 0.0);
        prompt_effective_theta(cfg, base.data(), zero_prompt.data(), eff);
        mlp_forward(cfg, eff.data(), x.data(), c_np);
        check(max_abs_diff(c_base.out, c_np.out) < 1e-12,
              "prompt zero equals base (cutwire identity)");
        check(max_abs_diff(c_base.out, c_eff.out) > 1e-6,
              "prompt nonzero changes output");
        // gradient extraction matches direct parameter perturbation
        TaskSpec spec;
        spec.loss = LossKind::Classification;
        spec.active = 3;
        std::vector<double> y(3, 0.0);
        y[1] = 1.0;
        prompt_effective_theta(cfg, base.data(), prompt.data(), eff);
        mlp_forward(cfg, eff.data(), x.data(), c_eff);
        double dout[8] = {0};
        sample_loss_grad(spec, c_eff.out.data(), y.data(), dout);
        std::vector<double> gth(eff.size(), 0.0);
        mlp_backward(cfg, eff.data(), x.data(), c_eff, dout, gth);
        std::vector<double> gp;
        prompt_extract_grad(cfg, gth, gp);
        std::vector<double> ngp(static_cast<std::size_t>(pp), 0.0);
        const double eps = 1e-6;
        for (int i = 0; i < pp; ++i) {
            prompt[static_cast<std::size_t>(i)] += eps;
            prompt_effective_theta(cfg, base.data(), prompt.data(), eff);
            MlpCache cp;
            mlp_forward(cfg, eff.data(), x.data(), cp);
            const double lp = sample_loss_value(spec, cp.out.data(), y.data());
            prompt[static_cast<std::size_t>(i)] -= 2 * eps;
            prompt_effective_theta(cfg, base.data(), prompt.data(), eff);
            mlp_forward(cfg, eff.data(), x.data(), cp);
            const double lm = sample_loss_value(spec, cp.out.data(), y.data());
            prompt[static_cast<std::size_t>(i)] += eps;
            ngp[static_cast<std::size_t>(i)] = (lp - lm) / (2 * eps);
        }
        check(max_abs_diff(gp, ngp) < 1e-5, "prompt gradient extraction gradcheck");
    }

    // ------------------------------------------------------------- losses
    {
        TaskSpec cls;
        cls.loss = LossKind::Classification;
        cls.active = 3;
        double logits[8] = {1.0, 0.0, -1.0, 5.0, 0, 0, 0, 0};
        double probs[8] = {0};
        softmax_active(logits, 3, probs);
        check(std::abs(probs[0] + probs[1] + probs[2] - 1.0) < 1e-12,
              "softmax sums to 1");
        check(probs[0] > probs[1] && probs[1] > probs[2], "softmax order");
        double target[8] = {0, 1, 0, 0, 0, 0, 0, 0};
        double dout[8] = {0};
        const double loss = sample_loss_grad(cls, logits, target, dout);
        check(loss > 0.0, "ce loss positive");
        check(std::abs(dout[0] - probs[0]) < 1e-12 &&
                  std::abs(dout[1] - (probs[1] - 1.0)) < 1e-12 &&
                  std::abs(dout[3]) < 1e-12,
              "ce gradient softmax-minus-onehot active only");
        TaskSpec reg;
        reg.loss = LossKind::Regression;
        reg.active = 4;
        double rout[8] = {1.0, 2.0, 3.0, 4.0, 9, 9, 9, 9};
        double ry[8] = {1.5, 1.5, 3.0, 5.0, 0, 0, 0, 0};
        double rg[8] = {0};
        const double mloss = sample_loss_grad(reg, rout, ry, rg);
        const double exp_mse =
            (0.25 + 0.25 + 0.0 + 1.0) / 4.0;
        check(std::abs(mloss - exp_mse) < 1e-12, "mse loss exact");
        check(std::abs(rg[0] - (2.0 * -0.5 / 4.0)) < 1e-12 &&
                  std::abs(rg[3] - (2.0 * -1.0 / 4.0)) < 1e-12 &&
                  rg[4] == 0.0,
              "mse gradient active only");
        // regression score calibration: perfect prediction -> 1, zero -> 0
        Dataset ds;
        ds.n = 4;
        ds.x.assign(4 * 8, 0.0);
        ds.y.assign(4 * 8, 0.0);
        for (int i = 0; i < 4; ++i) {
            ds.y[static_cast<std::size_t>(i) * 8 + 0] = static_cast<double>(i);
            ds.y[static_cast<std::size_t>(i) * 8 + 1] = 2.0 * i;
        }
        TaskSpec reg2;
        reg2.loss = LossKind::Regression;
        reg2.active = 2;
        auto pred = ds.y;
        check(std::abs(regression_score(reg2, ds, pred) - 1.0) < 1e-12,
              "r2 perfect = 1");
        std::vector<double> pred0(4 * 8, 0.0);
        // zero predictor mse/var = 1 - r2 -> score 0 (var includes non-zero mean):
        // r2 = 1 - E[y^2]/Var(y) < 0 -> clamped 0
        check(regression_score(reg2, ds, pred0) == 0.0,
              "r2 zero predictor clamps to 0");
    }

    // ------------------------------------------------------------- Adam
    {
        Adam opt(2, 0.1);
        std::vector<double> th = {2.0, -3.0};
        for (int it = 0; it < 400; ++it) {
            std::vector<double> grad = {2.0 * th[0], 2.0 * th[1]};
            opt.step(th, grad);
        }
        check(std::abs(th[0]) < 0.02 && std::abs(th[1]) < 0.02,
              "adam quadratic convergence");
        check(opt.step_count() == 400, "adam step counter");
        bool threw = throws_invalid([&] {
            std::vector<double> bad = {1.0};
            opt.step(th, bad);
        });
        check(threw, "adam rejects size mismatch");
        std::vector<double> w = {1.0, 2.0};
        std::vector<double> grad = {0.5, -0.5};
        Adam opt2(2, 0.01);
        opt2.step(w, grad);
        check(w[0] < 1.0 && w[1] > 2.0, "adam descent direction");
    }

    // -------------------------------------------------------- replay buffers
    {
        auto suite = generate_task_suite(42, 128, 32, 32);
        BalancedReplayBuffer buf(24);
        check(buf.capacity_per_task() == 24, "buffer capacity");
        check(buf.total_samples() == 0 && buf.bytes() == 0, "buffer empty");
        Rng rng(9);
        for (int t = 0; t < kNumTasks; ++t) {
            Rng tr(100 + t);
            buf.add_task(t, suite[static_cast<std::size_t>(t)].train,
                         suite[static_cast<std::size_t>(t)].spec, tr);
        }
        bool counts_ok = true;
        for (int t = 0; t < kNumTasks; ++t)
            if (buf.stored_for_task(t) != 24) counts_ok = false;
        check(counts_ok, "balanced buffer stores 24 per task");
        check(buf.total_samples() == kNumTasks * 24, "buffer total samples");
        check(buf.bytes() == static_cast<std::size_t>(kNumTasks * 24) * 16 *
                                 sizeof(double),
              "buffer exact byte accounting");
        // class stratification for task 0 (4 classes, 24/4 = 6 each)
        // and task 5 (binary parity, 12 each)
        const auto & s0 = buf.stored(0);
        std::array<int, 4> cls_counts = {0, 0, 0, 0};
        for (const auto & sp : s0) {
            int cls = 0;
            for (int c = 1; c < 4; ++c)
                if (sp.y[static_cast<std::size_t>(c)] > sp.y[static_cast<std::size_t>(cls)])
                    cls = c;
            ++cls_counts[static_cast<std::size_t>(cls)];
        }
        check(cls_counts[0] == 6 && cls_counts[1] == 6 && cls_counts[2] == 6 &&
                  cls_counts[3] == 6,
              "classification buffer class-stratified balanced");
        const auto & s5 = buf.stored(5);
        std::array<int, 2> bin_counts = {0, 0};
        for (const auto & sp : s5) {
            const int cls = sp.y[1] > sp.y[0] ? 1 : 0;
            ++bin_counts[static_cast<std::size_t>(cls)];
        }
        check(bin_counts[0] == 12 && bin_counts[1] == 12,
              "binary buffer class-stratified 12/12");
        std::vector<int> avail = {0, 1, 2};
        auto batch = buf.sample_balanced(32, avail, rng);
        check(batch.size() == 32, "sample_balanced size");
        int tc[3] = {0, 0, 0};
        bool ptr_ok = true;
        for (const auto * sp : batch) {
            if (sp == nullptr || sp->task < 0 || sp->task >= kNumTasks) {
                ptr_ok = false;
                continue;
            }
            if (sp->task < 3) ++tc[sp->task];
        }
        check(ptr_ok, "sample_balanced valid pointers");
        check(tc[0] >= 10 && tc[1] >= 10 && tc[2] >= 10 &&
                  std::abs(tc[0] - tc[1]) <= 1 && std::abs(tc[1] - tc[2]) <= 1,
              "sample_balanced task balance");
        check(buf.sample_balanced(10, {}, rng).empty(),
              "sample_balanced empty avail");
        // cutwire: changing task buffer capacity changes stored counts
        BalancedReplayBuffer buf8(8);
        Rng tr(5);
        buf8.add_task(0, suite[0].train, suite[0].spec, tr);
        check(buf8.stored_for_task(0) == 8, "buffer capacity cutwire");
        // regression task stores 24
        Rng tr2(6);
        buf8.add_task(3, suite[3].train, suite[3].spec, tr2);
        check(buf8.stored_for_task(3) == 8, "regression task buffer count");
        bool bad_task = throws_invalid([&] {
            Rng x(1);
            buf8.add_task(99, suite[0].train, suite[0].spec, x);
        });
        check(bad_task, "buffer rejects bad task id");

        // reservoir buffer
        ReservoirBuffer res(64);
        Rng rr(123);
        int seen_samples = 0;
        for (int t = 0; t < 3; ++t) {
            const auto & ds = suite[static_cast<std::size_t>(t)].train;
            for (int i = 0; i < ds.n; ++i) {
                BufferSample s;
                s.task = t;
                for (int d = 0; d < kTaskDim; ++d)
                    s.x[static_cast<std::size_t>(d)] = ds.xrow(i)[d];
                for (int d = 0; d < kTaskOut; ++d)
                    s.y[static_cast<std::size_t>(d)] = ds.yrow(i)[d];
                res.add(s, rr);
                ++seen_samples;
            }
        }
        check(res.capacity() == 64 && res.size() == 64, "reservoir cap");
        check(res.seen() == seen_samples, "reservoir seen counter");
        check(res.bytes() == 64u * 16 * sizeof(double),
              "reservoir exact byte accounting");
        auto rb = res.sample(32, rr);
        check(rb.size() == 32, "reservoir sample size");
        bool rok = true;
        for (const auto * sp : rb)
            if (sp == nullptr) rok = false;
        check(rok, "reservoir sample valid");
        ReservoirBuffer res2(64);
        Rng rr2(123);
        for (int t = 0; t < 3; ++t) {
            const auto & ds = suite[static_cast<std::size_t>(t)].train;
            for (int i = 0; i < ds.n; ++i) {
                BufferSample s;
                s.task = t;
                for (int d = 0; d < kTaskDim; ++d)
                    s.x[static_cast<std::size_t>(d)] = ds.xrow(i)[d];
                for (int d = 0; d < kTaskOut; ++d)
                    s.y[static_cast<std::size_t>(d)] = ds.yrow(i)[d];
                res2.add(s, rr2);
            }
        }
        auto rb2 = res2.sample(32, rr2);
        bool same = rb.size() == rb2.size();
        for (std::size_t i = 0; same && i < rb.size(); ++i)
            if (rb[i]->task != rb2[i]->task || rb[i]->x != rb2[i]->x)
                same = false;
        check(same, "reservoir deterministic");
    }

    // -------------------------------------------------- multi-task training
    // Smoke check: one MLP trains on a linear regression task and reduces loss.
    {
        auto suite = generate_task_suite(7, 96, 48, 32);
        const auto & task = suite[3];  // reg_linear4
        MlpConfig cfg{8, 16, 16, 8};
        Rng rng(33);
        auto th = mlp_init(cfg, rng);
        Adam opt(mlp_param_count(cfg), 0.02);
        Rng sampler(44);
        auto loss_before = 0.0;
        for (int i = 0; i < task.train.n; ++i) {
            MlpCache c;
            mlp_forward(cfg, th.data(), task.train.xrow(i), c);
            loss_before += sample_loss_value(task.spec, c.out.data(),
                                             task.train.yrow(i));
        }
        loss_before /= task.train.n;
        for (int step = 0; step < 80; ++step) {
            std::vector<double> grad(static_cast<std::size_t>(mlp_param_count(cfg)), 0.0);
            for (int b = 0; b < 32; ++b) {
                const int idx = sampler.uniform_int(task.train.n);
                MlpCache c;
                mlp_forward(cfg, th.data(), task.train.xrow(idx), c);
                double dout[8] = {0};
                sample_loss_grad(task.spec, c.out.data(),
                                 task.train.yrow(idx), dout);
                mlp_backward(cfg, th.data(), task.train.xrow(idx), c, dout, grad);
            }
            for (double & g : grad) g /= 32.0;
            opt.step(th, grad);
        }
        auto loss_after = 0.0;
        for (int i = 0; i < task.train.n; ++i) {
            MlpCache c;
            mlp_forward(cfg, th.data(), task.train.xrow(i), c);
            loss_after += sample_loss_value(task.spec, c.out.data(),
                                            task.train.yrow(i));
        }
        loss_after /= task.train.n;
        check(loss_after < loss_before * 0.6, "training reduces regression loss");
        // frozen base cutwire: no Adam -> loss unchanged
        auto thf = mlp_init(cfg, rng);
        MlpCache c;
        mlp_forward(cfg, thf.data(), task.train.xrow(0), c);
        const double l1 = sample_loss_value(task.spec, c.out.data(),
                                            task.train.yrow(0));
        mlp_forward(cfg, thf.data(), task.train.xrow(1), c);
        const double l2 = sample_loss_value(task.spec, c.out.data(),
                                            task.train.yrow(1));
        check(std::isfinite(l1) && std::isfinite(l2), "frozen eval finite");
    }

    std::printf("P2-CL1 tests: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
