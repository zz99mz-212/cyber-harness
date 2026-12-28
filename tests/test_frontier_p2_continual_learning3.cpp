// Unit tests + cutwires for P2-CL3 frontier_p2_continual_learning3 module.
// Deterministic checks; scratch files only under /tmp/cyber_harness.

#include "cyber/frontier_p2_continual_learning3.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

using namespace cyber::frontier;
using namespace cyber::frontier::p2cl1;
using namespace cyber::frontier::p2cl2;
using namespace cyber::frontier::p2cl3;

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

void make_blocks(std::vector<std::array<double, kTaskDim>> & out, Rng & rng,
                 int blocks, int per_block, const double * scales,
                 double sep) {
    for (int b = 0; b < blocks; ++b) {
        for (int i = 0; i < per_block; ++i) {
            std::array<double, kTaskDim> x{};
            for (int d = 0; d < kTaskDim; ++d) {
                const double mean = sep * ((b % 2) ? 1.0 : -1.0) *
                                    ((d % 2) ? 1.0 : 0.5);
                x[static_cast<std::size_t>(d)] =
                    (mean + rng.normal()) * scales[d];
            }
            out.push_back(x);
        }
    }
}

}  // namespace

int main() {
    // ---------------------------------------------------- AdaptiveBoundaryDetector
    {
        const double scales1[8] = {1, 1, 1, 1, 1, 1, 1, 1};
        const double scales2[8] = {0.01, 100.0, 5.0, 0.2, 10.0, 0.001, 50.0, 1.5};
        Rng r1(123), r2(123);
        std::vector<std::array<double, kTaskDim>> s1, s2;
        make_blocks(s1, r1, 4, 60, scales1, 2.0);
        make_blocks(s2, r2, 4, 60, scales2, 2.0);
        check(s1.size() == s2.size() && s1.size() == 240, "adaptive stream shape");
        AdaptiveBoundaryDetector d1(16, 4, 14.0, 16, 0.25);
        AdaptiveBoundaryDetector d2(16, 4, 14.0, 16, 0.25);
        std::vector<int> b1, b2;
        for (const auto & row : s1)
            if (d1.observe(row.data())) b1.push_back(d1.boundary_index());
        for (const auto & row : s2)
            if (d2.observe(row.data())) b2.push_back(d2.boundary_index());
        check(b1.size() >= 3, "adaptive detects >=3 blocks");
        check(b1 == b2, "adaptive scale-invariant detections identical");
        check(d1.seen() == 240 && d2.seen() == 240, "adaptive seen count");
        check(d2.last_statistic() >= 0.0, "adaptive last stat nonnegative");
        check(d2.bytes() > 0, "adaptive bytes positive");
        // Boundaries near true transitions at 60,120,180 within tolerance 32.
        const int truths[3] = {60, 120, 180};
        int matched = 0;
        for (int t : truths) {
            for (int b : b1)
                if (std::abs(b - t) <= 32) { ++matched; break; }
        }
        check(matched == 3, "adaptive matches all 3 transitions");

        // High threshold cut-wire: suppress detections on same stream.
        AdaptiveBoundaryDetector hi(16, 4, 1e12, 16, 0.25);
        int hi_det = 0;
        for (const auto & row : s1)
            if (hi.observe(row.data())) ++hi_det;
        check(hi_det == 0, "adaptive high threshold cutwire zero detections");

        // Stationary stream false positives <= 1.
        std::vector<std::array<double, kTaskDim>> flat;
        Rng r3(456);
        for (int i = 0; i < 240; ++i) {
            std::array<double, kTaskDim> row{};
            for (int d = 0; d < kTaskDim; ++d) row[d] = r3.normal();
            flat.push_back(row);
        }
        AdaptiveBoundaryDetector df(16, 4, 25.0, 16, 0.25);
        int fdet = 0;
        for (const auto & row : flat)
            if (df.observe(row.data())) ++fdet;
        check(fdet <= 1, "adaptive stationary false positives <=1");
        check(!df.observe(nullptr), "adaptive null ignored");
        df.reset();
        check(df.seen() == 0 && df.detections() == 0 && df.boundary_index() == -1,
              "adaptive reset");
        // Constructor clamping.
        AdaptiveBoundaryDetector dc(-5, -2, 10.0, 1, -1.0);
        check(dc.window() == 2 && dc.hop() == 1 && dc.min_segment() == 4 &&
                  dc.var_floor() > 0.0,
              "adaptive constructor clamps");
        // Constant feature stream stays finite.
        AdaptiveBoundaryDetector dz(8, 2, 10.0, 8, 0.25);
        std::array<double, kTaskDim> zrow{};
        bool any = false;
        for (int i = 0; i < 64; ++i) any = dz.observe(zrow.data()) || any;
        check(std::isfinite(dz.last_statistic()), "adaptive constant stream finite");
        (void)any;
    }

    // ---------------------------------------------------- MixtureShiftRouter
    {
        PrototypeModel proto;
        const double centers[3][8] = {
            {2.0, -1.0, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0},
            {-1.5, 2.0, -0.5, 0.5, 0.0, 0.0, 0.0, 0.0},
            {0.5, 0.5, 3.0, -1.0, 0.0, 0.0, 0.0, 0.0}};
        Rng rng(777);
        for (int t = 0; t < 3; ++t) {
            for (int i = 0; i < 300; ++i) {
                double x[8];
                for (int d = 0; d < kTaskDim; ++d)
                    x[d] = centers[t][d] + rng.normal_with_sd(0.05);
                proto.observe(t, x);
            }
        }
        std::array<double, kTaskDim> shift_true{};
        shift_true = {0.3, -0.2, 0.1, 0.05, 0.0, 0.0, 0.0, 0.0};
        std::vector<std::array<double, kTaskDim>> seg_means;
        std::vector<int> seg_sizes;
        // Imbalanced but exact segment means (+ tiny deterministic noise).
        const int counts[3] = {80, 15, 5};
        for (int t = 0; t < 3; ++t) {
            std::array<double, kTaskDim> m{};
            for (int d = 0; d < kTaskDim; ++d)
                m[d] = centers[t][d] + shift_true[d] + 0.001 * (t - 1);
            seg_means.push_back(m);
            seg_sizes.push_back(counts[t]);
        }
        MixtureShiftRouter router;
        const auto fit = router.fit(proto, {0, 1, 2}, seg_means, seg_sizes,
                                    0.05, 60, 1e-10);
        check(fit.valid, "em fit valid");
        check(fit.iters > 0, "em iterations >0");
        double shift_err = 0.0;
        for (int d = 0; d < kTaskDim; ++d)
            shift_err = std::max(shift_err,
                                 std::abs(fit.shift[static_cast<std::size_t>(d)] -
                                          shift_true[static_cast<std::size_t>(d)]));
        check(shift_err < 0.02, "em recovers shared shift");
        check(std::abs(fit.weights[0] - 0.8) < 0.02 &&
                  std::abs(fit.weights[1] - 0.15) < 0.02 &&
                  std::abs(fit.weights[2] - 0.05) < 0.02,
              "em recovers imbalanced mixture weights");
        double wsum = fit.weights[0] + fit.weights[1] + fit.weights[2];
        check(std::abs(wsum - 1.0) < 1e-6, "em weights sum to 1");
        check(fit.weights[3] == 0.0 && fit.weights[7] == 0.0,
              "em unseen weights zero");
        check(std::isfinite(fit.loglik), "em loglik finite");

        // Deterministic refit.
        const auto fit2 = router.fit(proto, {0, 1, 2}, seg_means, seg_sizes,
                                     0.05, 60, 1e-10);
        bool same_fit = fit.valid == fit2.valid && fit.iters == fit2.iters;
        for (int d = 0; d < kTaskDim; ++d)
            same_fit = same_fit && fit.shift[d] == fit2.shift[d];
        for (int t = 0; t < kNumTasks; ++t)
            same_fit = same_fit && fit.weights[t] == fit2.weights[t];
        check(same_fit, "em deterministic");

        // Routing and confidence/margin.
        for (int t = 0; t < 3; ++t) {
            double conf = 0.0, margin = 0.0;
            const int pred = router.predict(proto, fit, {0, 1, 2},
                                            seg_means[t].data(), counts[t],
                                            0.05, &conf, &margin);
            check(pred == t, "em routes segment correctly");
            check(conf > 0.4 && conf <= 1.0000001, "em confidence in range");
            check(margin > 0.0 && margin <= 1.0, "em margin in range");
        }
        // Empty seen / segments NODATA (-1, invalid).
        const auto empty_fit = router.fit(proto, {}, {}, {});
        check(!empty_fit.valid, "em empty fit invalid");
        const auto no_seg = router.fit(proto, {0, 1}, {}, {});
        check(!no_seg.valid, "em no-segment fit invalid");
        double c0 = 7.0, m0 = 7.0;
        check(router.predict(proto, empty_fit, {0}, seg_means[0].data(), 10,
                            0.05, &c0, &m0) == -1,
              "em invalid fit predict -1");
        check(c0 == 0.0 && m0 == 0.0, "em invalid predict zero conf/margin");
        check(router.predict(proto, fit, {0, 1, 2}, nullptr, 10) == -1,
              "em null mean predict -1");

        // Zero-shift balanced segments recover near-zero shift.
        std::vector<std::array<double, kTaskDim>> bal;
        std::vector<int> bsz;
        for (int t = 0; t < 3; ++t) {
            std::array<double, kTaskDim> m{};
            for (int d = 0; d < kTaskDim; ++d) m[d] = centers[t][d];
            bal.push_back(m);
            bsz.push_back(20);
        }
        const auto fit0 = router.fit(proto, {0, 1, 2}, bal, bsz, 0.05, 60, 1e-10);
        double zshift = 0.0;
        for (int d = 0; d < 6; ++d) zshift = std::max(zshift, std::abs(fit0.shift[d]));
        check(fit0.valid && zshift < 0.01, "em zero-shift balanced recovered");
        // Same-domain identical prototypes -> ~zero distance margin.
        PrototypeModel same;
        for (int i = 0; i < 100; ++i) {
            double x[8];
            for (int d = 0; d < kTaskDim; ++d) x[d] = rng.normal();
            for (int t = 0; t < 3; ++t) same.observe(t, x);
        }
        std::vector<std::array<double, kTaskDim>> same_segs;
        std::vector<int> same_sz;
        for (int t = 0; t < 3; ++t) {
            std::array<double, kTaskDim> m{};
            m.fill(0.0);
            same_segs.push_back(m);
            same_sz.push_back(10);
        }
        const auto sfit = router.fit(same, {0, 1, 2}, same_segs, same_sz,
                                     1.0, 30, 1e-10);
        double smargin = 0.0;
        router.predict(same, sfit, {0, 1, 2}, same_segs[0].data(), 10, 1.0,
                       nullptr, &smargin);
        check(sfit.valid && smargin < 0.1, "em same-domain margin near zero");
        check(MixtureShiftRouter().bytes() ==
                  static_cast<std::size_t>(kTaskDim + kNumTasks) * sizeof(double),
              "em bytes exact");
    }

    // ---------------------------------------------------- FullCovGenerativeReplay
    {
        FullCovGenerativeReplay gm;
        check(gm.bytes() == 54592, "fullcov bytes exact");
        check(!gm.has_task(0) && gm.count(0) == 0, "fullcov empty state");
        TaskSpec spec;
        spec.id = 0;
        spec.loss = LossKind::Classification;
        spec.active = 2;
        Rng rng(321);
        // Correlated two classes: x0,x1 strongly positively correlated.
        std::vector<std::array<double, 2>> obs{{1.0, 1.0}, {-1.0, -1.0}};
        for (int i = 0; i < 400; ++i) {
            const int cls = i % 2;
            const double sign = cls == 0 ? 1.0 : -1.0;
            const double z0 = rng.normal();
            const double z1 = 0.85 * z0 + 0.5268 * rng.normal();
            double x[8] = {0}, y[8] = {0};
            x[0] = sign + 0.3 * z0;
            x[1] = sign + 0.3 * z1;
            x[2] = (i % 5) * 0.01;
            y[cls] = 1.0;
            gm.observe(0, spec, x, y);
            if (i < 8) (void)obs;
        }
        check(gm.has_task(0) && gm.count(0) == 400, "fullcov observe count");
        check(!gm.has_task(1), "fullcov unseen task absent");
        // Deterministic sampling.
        Rng sa(55), sb(55);
        bool same = true;
        double c0 = 0.0, n0 = 0.0, sx = 0.0, sy = 0.0, sxx = 0.0, syy = 0.0, sxy = 0.0;
        for (int i = 0; i < 400; ++i) {
            double xa[8], ya[8], xb[8], yb[8];
            gm.sample(0, spec, sa, xa, ya);
            gm.sample(0, spec, sb, xb, yb);
            for (int d = 0; d < kTaskOut; ++d)
                same = same && ya[d] == yb[d];
            for (int d = 0; d < kTaskDim; ++d) same = same && xa[d] == xb[d];
            for (int d = 0; d < kTaskDim; ++d)
                same = same && std::isfinite(xa[d]);
            double sumy = 0.0;
            for (int d = 0; d < kTaskOut; ++d) sumy += ya[d];
            check(sumy == 1.0, "fullcov onehot label");
            if (ya[0] == 1.0) ++c0;
            ++n0;
            sx += xa[0];
            sy += xa[1];
            sxx += xa[0] * xa[0];
            syy += xa[1] * xa[1];
            sxy += xa[0] * xa[1];
        }
        check(same, "fullcov deterministic sample");
        check(c0 / n0 > 0.35 && c0 / n0 < 0.65, "fullcov class balance");
        const double mx = sx / n0, my = sy / n0;
        const double covxy = sxy / n0 - mx * my;
        const double vx = sxx / n0 - mx * mx;
        const double vy = syy / n0 - my * my;
        check(covxy > 0.15 && vx > 0.05 && vy > 0.05,
              "fullcov preserves positive correlation");
        // Regression joint observation/sample.
        TaskSpec rspec;
        rspec.id = 1;
        rspec.loss = LossKind::Regression;
        rspec.active = 2;
        Rng r2(99);
        for (int i = 0; i < 200; ++i) {
            double x[8] = {0}, y[8] = {0};
            for (int d = 0; d < kTaskDim; ++d) x[d] = r2.normal();
            y[0] = 0.5 * x[0] - 0.3 * x[1];
            y[1] = x[2] + 0.2;
            gm.observe(1, rspec, x, y);
        }
        check(gm.has_task(1) && gm.count(1) == 200, "fullcov regression count");
        Rng r3(100), r4(100);
        bool same_r = true;
        for (int i = 0; i < 50; ++i) {
            double xa[8], ya[8], xb[8], yb[8];
            gm.sample(1, rspec, r3, xa, ya);
            gm.sample(1, rspec, r4, xb, yb);
            for (int d = 0; d < kTaskDim; ++d)
                same_r = same_r && xa[d] == xb[d] && std::isfinite(xa[d]);
            for (int d = 0; d < kTaskOut; ++d)
                same_r = same_r && ya[d] == yb[d] && std::isfinite(ya[d]);
        }
        check(same_r, "fullcov regression deterministic finite");
        // Empty task sample zeros, null pointers safe.
        double x0[8], y0[8];
        for (int d = 0; d < kTaskDim; ++d) x0[d] = 9.0;
        for (int d = 0; d < kTaskOut; ++d) y0[d] = 9.0;
        gm.sample(5, spec, r3, x0, y0);
        bool zeroed = true;
        for (int d = 0; d < kTaskDim; ++d) zeroed = zeroed && x0[d] == 0.0;
        for (int d = 0; d < kTaskOut; ++d) zeroed = zeroed && y0[d] == 0.0;
        check(zeroed, "fullcov empty task zeros output");
        gm.sample(0, spec, r3, nullptr, nullptr);
        gm.sample(99, spec, r3, x0, y0);
        check(throws_invalid([&]() {
            double x[8] = {0}, y[8] = {0};
            gm.observe(99, spec, x, y);
        }), "fullcov invalid task throws");
        check(throws_invalid([&]() {
            double x[8] = {0};
            gm.observe(0, spec, nullptr, x);
        }), "fullcov null throws");
    }

    // ---------------------------------------------------- Feature TSV loader
    {
        const std::string path = "/tmp/cyber_harness_p2cl3_test_features.tsv";
        {
            std::ofstream f(path);
            f << "# comment line\n";
            for (int t = 0; t < 2; ++t) {
                for (int split = 0; split < 3; ++split) {
                    for (int c = 0; c < 2; ++c) {
                        const char * sp = split == 0 ? "train" : (split == 1 ? "test" : "ood");
                        f << t << "\t" << c << "\t" << sp;
                        for (int d = 0; d < kTaskDim; ++d)
                            f << "\t" << (t + 1) * 0.1 + c * 0.5 + d * 0.01 + split * 0.001;
                        f << "\n";
                    }
                }
            }
        }
        std::vector<FeatureRow> rows;
        std::string err;
        check(load_feature_tsv(path, rows, err), "feature loader ok");
        check(rows.size() == 12, "feature loader rows");
        for (const auto & r : rows) {
            check(r.task >= 0 && r.task < 2 && r.label >= 0 && r.label < 2 &&
                      r.split >= 0 && r.split <= 2,
                  "feature loaded row fields");
            for (double v : r.feat) check(std::isfinite(v), "feature finite");
        }
        const auto tasks = build_feature_tasks(rows);
        check(tasks.size() == static_cast<std::size_t>(kNumTasks),
              "feature build tasks size 8");
        for (int t = 0; t < 2; ++t) {
            const Task & task = tasks[static_cast<std::size_t>(t)];
            check(task.spec.active == 2 && task.spec.loss == LossKind::Classification,
                  "feature build spec");
            check(task.train.n == 2 && task.test.n == 2 && task.ood.n == 2,
                  "feature build splits");
            const auto & y = task.train.y;
            bool onehot = true;
            for (int i = 0; i < task.train.n; ++i) {
                double s = 0.0;
                for (int c = 0; c < kTaskOut; ++c) s += y[static_cast<std::size_t>(i) * kTaskOut + static_cast<std::size_t>(c)];
                onehot = onehot && s == 1.0;
            }
            check(onehot, "feature build onehot");
        }
        // Invalid variants rejected.
        auto write_case = [&](const std::string & line) {
            std::ofstream f(path, std::ios::trunc);
            f << line << "\n";
        };
        write_case("0\t0\ttrain\t1\t2\t3\t4\t5\t6\t7");  // missing column
        check(!load_feature_tsv(path, rows, err) && !err.empty(),
              "feature loader missing col rejected");
        write_case("0\t0\ttrain\t1\t2\t3\t4\t5\t6\t7\tnan");
        check(!load_feature_tsv(path, rows, err), "feature loader nan rejected");
        write_case("9\t0\ttrain\t1\t2\t3\t4\t5\t6\t7\t8");
        check(!load_feature_tsv(path, rows, err), "feature loader bad task rejected");
        write_case("0\t8\ttrain\t1\t2\t3\t4\t5\t6\t7\t8");
        check(!load_feature_tsv(path, rows, err), "feature loader bad label rejected");
        write_case("0\t0\tbogus\t1\t2\t3\t4\t5\t6\t7\t8");
        check(!load_feature_tsv(path, rows, err), "feature loader bad split rejected");
        write_case("0\tx\ttrain\t1\t2\t3\t4\t5\t6\t7\t8");
        check(!load_feature_tsv(path, rows, err), "feature loader bad int rejected");
        check(!load_feature_tsv("/tmp/cyber_harness_p2cl3_missing_file.tsv", rows, err),
              "feature loader missing file rejected");
        std::remove(path.c_str());
        // Numeric split ids accepted.
        write_case("3\t1\t0\t1\t2\t3\t4\t5\t6\t7\t8");
        check(load_feature_tsv(path, rows, err) && rows.size() == 1 &&
                  rows[0].task == 3 && rows[0].label == 1 && rows[0].split == 0,
              "feature loader numeric split");
        std::remove(path.c_str());
    }

    // ---------------------------------------------------- inherited cutwire
    {
        // Confirm P2CL2 PrototypeModel still exposes centroid for EM (no edit).
        PrototypeModel pm;
        Rng r(5);
        for (int i = 0; i < 50; ++i) {
            double x[8];
            for (int d = 0; d < kTaskDim; ++d) x[d] = 1.25 + 0.01 * r.normal();
            pm.observe(4, x);
        }
        double c[8] = {0};
        check(pm.centroid(4, c) && std::abs(c[0] - 1.25) < 0.05,
              "inherited P2CL2 centroid read-only");
        check(pm.bytes() == 1024, "inherited P2CL2 proto bytes");
    }

    std::printf("P2CL3 tests: passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
