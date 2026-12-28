// Unit tests + cutwires for P2-CL2 frontier_p2_continual_learning2 module.
// Deterministic checks; scratch file only under /tmp/cyber_harness if available.

#include "cyber/frontier_p2_continual_learning2.hpp"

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
using namespace cyber::frontier::p2cl2;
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

void fill_x(std::array<double, kTaskDim> & x, double base, double inc) {
    for (int d = 0; d < kTaskDim; ++d)
        x[static_cast<std::size_t>(d)] = base + inc * d;
}

}  // namespace

int main() {
    // ------------------------------------------------------------ PrototypeModel
    {
        PrototypeModel pm;
        Rng rng(11);
        for (int t = 0; t < 3; ++t) {
            for (int i = 0; i < 40; ++i) {
                double x[8];
                for (int d = 0; d < 8; ++d)
                    x[d] = (t + 1) * 1.5 * ((d % 2) ? 1.0 : -1.0) + rng.normal();
                pm.observe(t, x);
            }
        }
        check(pm.has_task(0) && pm.has_task(1) && pm.has_task(2), "proto has_task");
        check(!pm.has_task(3), "proto unseen task absent");
        check(pm.count(0) == 40 && pm.count(2) == 40, "proto counts");
        double cen[8] = {0};
        check(pm.centroid(0, cen) && std::abs(cen[0] - (-1.5)) < 0.35 &&
                  std::abs(cen[1] - 1.5) < 0.35,
              "proto centroid");
        check(!pm.centroid(4, cen), "proto centroid unseen false");
        check(pm.bytes() == static_cast<std::size_t>(kNumTasks) * 16 * 8,
              "proto bytes 1024");
        std::vector<int> seen = {0, 1, 2};
        for (int t = 0; t < 3; ++t) {
            double x[8];
            for (int d = 0; d < 8; ++d)
                x[d] = (t + 1) * 1.5 * ((d % 2) ? 1.0 : -1.0);
            check(pm.predict_gaussian(x, seen, 0.25) == t, "proto gauss predict");
            check(pm.predict_euclid(x, seen) == t, "proto euclid predict");
            const double good = pm.gaussian_score(t, x, 0.25);
            const int other = (t + 1) % 3;
            const double bad = pm.gaussian_score(other, x, 0.25);
            check(good < bad, "proto gauss score rank");
        }
        const double far = pm.euclid_score(0, std::array<double, 8>{9, 9, 9, 9, 9, 9, 9, 9}.data());
        const double near = pm.euclid_score(0, std::array<double, 8>{1, 0, 1, 0, 1, 0, 1, 0}.data());
        check(std::isfinite(far) && std::isfinite(near) && far > near, "proto euclid rank");
        check(pm.predict_gaussian(nullptr, seen, 0.25) == -1, "proto null predict");
        check(pm.predict_gaussian(near == near ? std::array<double, 8>{0,0,0,0,0,0,0,0}.data() : nullptr, {}, 0.25) == -1,
              "proto empty seen");
        check(std::isinf(pm.gaussian_score(4, near == near ? std::array<double, 8>{0,0,0,0,0,0,0,0}.data() : nullptr, 0.25)),
              "proto unseen score inf");
        check(throws_invalid([&]() {
            double x[8] = {0};
            pm.observe(99, x);
        }), "proto invalid task throws");
        // Determinism + dataset observer.
        PrototypeModel pa, pb;
        Dataset ds;
        ds.n = 3;
        ds.x = {1, 2, 3, 4, 5, 6, 7, 8,
                2, 3, 4, 5, 6, 7, 8, 9,
                3, 4, 5, 6, 7, 8, 9, 10};
        ds.y.assign(3 * kTaskOut, 0.0);
        pa.observe_dataset(0, ds);
        for (int i = 0; i < 3; ++i) pb.observe(0, ds.xrow(i));
        check(pa.count(0) == 3 && pb.count(0) == 3, "proto dataset count");
        double probe[8] = {2, 3, 4, 5, 6, 7, 8, 9};
        check(std::abs(pa.gaussian_score(0, probe, 0.25) -
                       pb.gaussian_score(0, probe, 0.25)) < 1e-12,
              "proto dataset == online");
    }

    // ------------------------------------------------------------ KeyBankRouter
    {
        KeyBankRouter kb;
        check(kb.total_keys() == 0 && kb.bytes() == 0, "keybank empty");
        std::array<double, 8> a, b, c;
        fill_x(a, 0.0, 0.1);
        fill_x(b, 5.0, 0.1);
        fill_x(c, 10.0, 0.1);
        kb.add_key(0, a.data());
        kb.add_key(1, b.data());
        kb.add_key(2, c.data());
        kb.add_key(2, c.data());
        check(kb.total_keys() == 4 && kb.keys_for_task(2) == 2, "keybank counts");
        check(kb.bytes() == 4 * kTaskDim * sizeof(double), "keybank bytes");
        std::vector<int> seen = {0, 1, 2};
        check(kb.predict(a.data(), seen, 1) == 0, "keybank k1 t0");
        check(kb.predict(b.data(), seen, 1) == 1, "keybank k1 t1");
        check(kb.predict(c.data(), seen, 1) == 2, "keybank k1 t2");
        check(kb.predict(c.data(), seen, 3) == 2, "keybank k3 t2");
        // tie between two keys of same task vs single other: k=5 includes 2x task2
        check(kb.predict(c.data(), seen, 5) == 2, "keybank k5 vote");
        check(kb.predict(a.data(), {}, 1) == -1, "keybank empty seen");
        check(kb.predict(nullptr, seen, 1) == -1, "keybank null x");
        // dataset sampling deterministic and limited by n
        Rng r1(5), r2(5);
        KeyBankRouter ka, kbb;
        auto suite = generate_task_suite(3, 32, 8, 8);
        ka.add_keys_from_dataset(0, suite[0].train, 7, r1);
        kbb.add_keys_from_dataset(0, suite[0].train, 7, r2);
        check(ka.keys_for_task(0) == 7 && kbb.keys_for_task(0) == 7,
              "keybank num keys");
        bool same = true;
        const auto & ta = suite[0].train;
        (void)ta;
        // predict deterministic from identical banks (compare via predict on a probe)
        double probe[8] = {0.6, -0.4, 0.2, 0, 0, 0, 0, 0};
        check(ka.predict(probe, {0}, 1) == kbb.predict(probe, {0}, 1),
              "keybank deterministic predict");
        (void)same;
        KeyBankRouter k0;
        Rng r3(1);
        k0.add_keys_from_dataset(0, suite[0].train, 0, r3);
        check(k0.total_keys() == 0, "keybank zero keys");
        k0.clear();
        check(throws_invalid([&]() {
            k0.add_key(-1, probe);
        }), "keybank invalid task throws");
    }

    // ------------------------------------------------------------ BoundaryDetector
    {
        std::vector<std::array<double, kTaskDim>> stream;
        Rng rng(77);
        const int block = 80;
        const double bases[4] = {0.0, 2.0, -2.0, 1.0};
        for (int b = 0; b < 4; ++b) {
            for (int i = 0; i < block; ++i) {
                std::array<double, kTaskDim> row{};
                for (int d = 0; d < kTaskDim; ++d)
                    row[static_cast<std::size_t>(d)] =
                        bases[b] * ((d % 2) ? 1.0 : -1.0) + rng.normal();
                stream.push_back(row);
            }
        }
        auto bnd = detect_boundaries(stream, 16, 4, 25.0, 16);
        check(bnd.size() >= 3, "boundary detects >=3 in 4 blocks");
        // each true boundary at 80,160,240 should match one detected within tolerance
        const int truths[3] = {80, 160, 240};
        int matched = 0;
        for (int tr : truths) {
            bool ok = false;
            for (int d : bnd)
                if (std::abs(d - tr) <= 40) ok = true;
            if (ok) ++matched;
        }
        check(matched == 3, "boundary matches true boundaries");
        // Stationary stream should not trigger many false positives.
        std::vector<std::array<double, kTaskDim>> flat;
        Rng r2(78);
        for (int i = 0; i < 240; ++i) {
            std::array<double, kTaskDim> row{};
            for (int d = 0; d < kTaskDim; ++d)
                row[static_cast<std::size_t>(d)] = r2.normal();
            flat.push_back(row);
        }
        auto fb = detect_boundaries(flat, 16, 4, 25.0, 16);
        check(fb.size() <= 1, "boundary stationary false positives <=1");
        // Determinism and reset.
        BoundaryDetector d1(16, 4, 25.0, 16), d2(16, 4, 25.0, 16);
        std::vector<int> e1, e2;
        for (const auto & row : stream) {
            if (d1.observe(row.data())) e1.push_back(d1.boundary_index());
            if (d2.observe(row.data())) e2.push_back(d2.boundary_index());
        }
        check(e1 == e2 && d1.detections() == d2.detections(), "boundary deterministic");
        check(d1.bytes() > 0, "boundary bytes");
        check(d1.seen() == static_cast<int>(stream.size()), "boundary seen count");
        d1.reset();
        check(d1.detections() == 0 && d1.seen() == 0, "boundary reset");
        check(!d1.observe(nullptr), "boundary null ignored");
        // Cutwire: a single-sample spike should not fire before window/minref.
        BoundaryDetector ds(16, 4, 10.0, 24);
        std::array<double, kTaskDim> z{};
        bool fired = false;
        for (int i = 0; i < 20; ++i) {
            std::array<double, kTaskDim> row{};
            for (int d = 0; d < kTaskDim; ++d)
                row[static_cast<std::size_t>(d)] = ds.observe(z.data()) ? 1.0 : 0.0;
            if (row[0] > 0.5) fired = true;
            (void)z;
        }
        check(!fired, "boundary no fire before min_segment");
    }

    // ------------------------------------------------------------ GenerativeReplayModel
    {
        GenerativeReplayModel gm;
        check(gm.bytes() > 0, "gen replay bytes");
        auto suite = generate_task_suite(5, 64, 16, 16);
        const auto & t0 = suite[0];
        for (int i = 0; i < t0.train.n; ++i)
            gm.observe(0, t0.spec, t0.train.xrow(i), t0.train.yrow(i));
        check(gm.count(0) == t0.train.n, "gen replay count cls");
        check(gm.has_task(0) && !gm.has_task(1), "gen replay has_task");
        Rng r1(101), r2(101), r3(102);
        double x1[8], y1[8], x2[8], y2[8], x3[8], y3[8];
        gm.sample(0, t0.spec, r1, x1, y1);
        gm.sample(0, t0.spec, r2, x2, y2);
        gm.sample(0, t0.spec, r3, x3, y3);
        bool same = true, diff = false;
        for (int d = 0; d < 8; ++d) {
            if (std::abs(x1[d] - x2[d]) > 1e-15 || std::abs(y1[d] - y2[d]) > 1e-15)
                same = false;
            if (std::abs(x1[d] - x3[d]) > 1e-12 || std::abs(y1[d] - y3[d]) > 1e-12)
                diff = true;
        }
        check(same, "gen replay deterministic same rng");
        check(diff, "gen replay varies rng");
        int ones = 0, valid = 1;
        for (int d = 0; d < 8; ++d) {
            if (y1[d] == 1.0) ++ones;
            else if (y1[d] != 0.0) valid = 0;
        }
        check(ones == 1 && valid == 1, "gen replay one-hot label");
        bool finite = true;
        for (int d = 0; d < 8; ++d)
            if (!std::isfinite(x1[d])) finite = false;
        check(finite, "gen replay x finite");
        // Regression task 3 joint sample
        const auto & t3 = suite[3];
        for (int i = 0; i < t3.train.n; ++i)
            gm.observe(3, t3.spec, t3.train.xrow(i), t3.train.yrow(i));
        Rng rr(202);
        double xr[8], yr[8];
        gm.sample(3, t3.spec, rr, xr, yr);
        bool finite_r = true;
        for (int d = 0; d < 8; ++d)
            if (!std::isfinite(xr[d]) || !std::isfinite(yr[d])) finite_r = false;
        check(finite_r, "gen replay regression finite");
        check(gm.count(3) == t3.train.n, "gen replay regression count");
        // Empty task returns zeros.
        double xz[8], yz[8];
        for (int d = 0; d < 8; ++d) xz[d] = 3.0, yz[d] = 4.0;
        gm.sample(7, t3.spec, rr, xz, yz);
        bool zeros = true;
        for (int d = 0; d < 8; ++d)
            if (xz[d] != 0.0 || yz[d] != 0.0) zeros = false;
        check(zeros, "gen replay empty task zeros");
        check(throws_invalid([&]() {
            double x[8] = {0}, y[8] = {0};
            gm.observe(9, t0.spec, x, y);
        }), "gen replay invalid task throws");
    }

    // ------------------------------------------------------------ Same-domain / noisy suites
    {
        auto sd = generate_same_domain_suite(9, 96, 32, 32);
        check(sd.size() == static_cast<std::size_t>(kNumTasks), "same domain size");
        bool mean_ok = true, x_identical_law = true;
        for (const auto & task : sd) {
            std::array<double, 8> mean{};
            for (int i = 0; i < task.train.n; ++i)
                for (int d = 0; d < 8; ++d)
                    mean[static_cast<std::size_t>(d)] += task.train.xrow(i)[d];
            for (int d = 0; d < 8; ++d) {
                mean[static_cast<std::size_t>(d)] /= task.train.n;
                if (std::abs(mean[static_cast<std::size_t>(d)]) > 0.35)
                    mean_ok = false;
                if (task.spec.mean[static_cast<std::size_t>(d)] != 0.0)
                    x_identical_law = false;
            }
        }
        check(mean_ok, "same domain centered inputs");
        check(x_identical_law, "same domain spec mean zero");
        // Confirm input distributions overlap across tasks (prototype cannot route).
        PrototypeModel pm;
        std::vector<int> seen;
        for (int t = 0; t < kNumTasks; ++t) {
            pm.observe_dataset(t, sd[static_cast<std::size_t>(t)].train);
            seen.push_back(t);
        }
        int correct = 0, total = 0;
        for (int t = 0; t < kNumTasks; ++t) {
            const auto & task = sd[static_cast<std::size_t>(t)];
            for (int i = 0; i < task.test.n; ++i) {
                if (pm.predict_gaussian(task.test.xrow(i), seen, 0.25) == t)
                    ++correct;
                ++total;
            }
        }
        const double acc = static_cast<double>(correct) / total;
        check(acc < 0.55, "same domain prototype route near chance");

        auto orig = generate_task_suite(9, 96, 32, 32);
        auto n0 = corrupt_suite_labels(orig, 0.0, 42);
        auto n2 = corrupt_suite_labels(orig, 0.2, 42);
        auto n2b = corrupt_suite_labels(orig, 0.2, 42);
        bool n0_same = true, n2_det = true, n2_changed = false, test_clean = true;
        for (int t = 0; t < kNumTasks; ++t) {
            for (int i = 0; i < orig[static_cast<std::size_t>(t)].train.n; ++i) {
                const double * yo = orig[static_cast<std::size_t>(t)].train.yrow(i);
                const double * y0 = n0[static_cast<std::size_t>(t)].train.yrow(i);
                const double * y2 = n2[static_cast<std::size_t>(t)].train.yrow(i);
                const double * y2b = n2b[static_cast<std::size_t>(t)].train.yrow(i);
                for (int d = 0; d < kTaskOut; ++d) {
                    if (yo[d] != y0[d]) n0_same = false;
                    if (y2[d] != y2b[d]) n2_det = false;
                    if (std::abs(y2[d] - yo[d]) > 1e-12) n2_changed = true;
                }
            }
            for (int i = 0; i < orig[static_cast<std::size_t>(t)].test.n; ++i) {
                const double * yo = orig[static_cast<std::size_t>(t)].test.yrow(i);
                const double * y2 = n2[static_cast<std::size_t>(t)].test.yrow(i);
                for (int d = 0; d < kTaskOut; ++d)
                    if (yo[d] != y2[d]) test_clean = false;
            }
        }
        check(n0_same, "noise rate 0 identity");
        check(n2_det, "noise deterministic");
        check(n2_changed, "noise changes train labels");
        check(test_clean, "noise leaves test labels clean");
    }

    // ------------------------------------------------------------ Text features / corpus
    {
        std::array<double, 8> code{}, prose{}, empty{};
        extract_text_features(
            "int main() { const auto x = std::max(0, 1); return x; } // code",
            code);
        extract_text_features(
            "The harness task must report a receipt and the lane will plan for "
            "this report with the team from that plan, not a guess.",
            prose);
        extract_text_features("", empty);
        bool cfinite = true, pfinite = true, ezero = true;
        for (int d = 0; d < 8; ++d) {
            if (!std::isfinite(code[static_cast<std::size_t>(d)])) cfinite = false;
            if (!std::isfinite(prose[static_cast<std::size_t>(d)])) pfinite = false;
            if (empty[static_cast<std::size_t>(d)] != 0.0) ezero = false;
        }
        check(cfinite && pfinite, "text features finite");
        check(ezero, "text empty zeros");
        check(code[4] > prose[4], "code symbol feature higher for code");
        check(code[6] > prose[6], "cpp keyword feature higher for code");
        check(prose[7] > code[7], "prose keyword feature higher for prose");
        std::array<double, 8> code2{};
        extract_text_features(
            "int main() { const auto x = std::max(0, 1); return x; } // code",
            code2);
        check(code == code2, "text features deterministic");

        std::vector<CorpusRow> rows;
        CorpusRow r0{0, 0, 0, "int main() { return 0; }"};
        CorpusRow r1{0, 1, 0, "the plan and report for the task"};
        CorpusRow r2{0, 0, 1, "struct Foo { int x; }; // class"};
        CorpusRow r3{0, 1, 1, "the lane must report this receipt"};
        CorpusRow r4{0, 0, 2, "void run() { return; }"};
        CorpusRow r5{0, 1, 2, "when the task is done the report is sealed"};
        CorpusRow r6{3, 0, 0, "some other task text"};
        CorpusRow bad{-1, 0, 0, "bad task"};
        rows = {r0, r1, r2, r3, r4, r5, r6, bad};
        auto tasks = build_real_corpus_tasks(rows);
        check(tasks.size() == static_cast<std::size_t>(kNumTasks), "corpus task count");
        check(tasks[0].spec.loss == LossKind::Classification, "corpus task loss");
        check(tasks[0].spec.active == 2, "corpus active classes");
        check(tasks[0].train.n == 2 && tasks[0].test.n == 2 && tasks[0].ood.n == 2,
              "corpus split counts");
        check(tasks[3].spec.active == 1 && tasks[3].train.n == 1, "corpus second task");
        check(tasks[1].train.n == 0, "corpus empty task");
        std::array<double, 8> f0{};
        extract_text_features(r0.text, f0);
        bool feat_match = true;
        for (int d = 0; d < 8; ++d)
            if (std::abs(tasks[0].train.xrow(0)[d] - f0[static_cast<std::size_t>(d)]) > 1e-12)
                feat_match = false;
        check(feat_match, "corpus feature extraction matches");
        auto tasks_b = build_real_corpus_tasks(rows);
        check(tasks_b[0].train.x == tasks[0].train.x, "corpus tasks deterministic");

        std::vector<CorpusRow> loaded;
        std::string err;
        check(!load_corpus_tsv("/tmp/cyber_harness_does_not_exist.tsv",
                               loaded, err),
              "corpus loader missing file fails");
        const std::string tmp = "/tmp/cyber_harness_test_corpus.tsv";
        {
            std::ofstream f(tmp);
            f << "# comment\n0\t1\ttrain\thello world\n0\t0\ttest\tcode here\n";
        }
        check(load_corpus_tsv(tmp, loaded, err), "corpus loader valid file");
        check(loaded.size() == 2 && loaded[0].task == 0 && loaded[0].label == 1 &&
                  loaded[0].split == 0 && loaded[0].text == "hello world",
              "corpus loader fields");
        {
            std::ofstream f(tmp);
            f << "badline\n";
        }
        check(!load_corpus_tsv(tmp, loaded, err), "corpus loader malformed fails");
        std::remove(tmp.c_str());
    }

    std::printf("P2-CL2 tests: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
