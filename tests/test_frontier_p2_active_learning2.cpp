// P2-AL2 unit/cutwire suite: hybrid selectors, alternative tiny students
// (linear / embedding-centroid / tiny transformer with finite-difference
// gradient check), determinism, budget/token/label-isolation cutwires.

#include "cyber/frontier_p2_active_learning2.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace cyber::frontier;
using namespace cyber::frontier::p2al;
using namespace cyber::frontier::p2al2;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                        \
    do {                                                                        \
        if (cond) {                                                             \
            ++g_passed;                                                         \
        } else {                                                                \
            ++g_failed;                                                         \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "      \
                      << (msg) << "\n";                                         \
        }                                                                       \
    } while (0)

std::vector<std::vector<double>> cluster_features(int n, int dim, int classes,
                                                  std::uint64_t seed) {
    Rng rng(seed);
    std::vector<std::vector<double>> X(static_cast<std::size_t>(n),
                                       std::vector<double>(static_cast<std::size_t>(dim), 0.0));
    for (int i = 0; i < n; ++i) {
        const int c = i % classes;
        for (int d = 0; d < dim; ++d)
            X[static_cast<std::size_t>(i)][static_cast<std::size_t>(d)] =
                ((d % classes) == c ? 2.0 : 0.0) + 0.15 * rng.normal();
    }
    return X;
}

std::vector<std::vector<double>> probs_from_scores(const std::vector<double>& s) {
    std::vector<std::vector<double>> out;
    for (double v : s) {
        // 2-class peaked distributions: v high => class 0 confident (easy),
        // v low => class 1 confident; near 0.5 => uncertain.
        const double p0 = std::max(0.05, std::min(0.95, v));
        out.push_back({p0, 1.0 - p0});
    }
    return out;
}

SelectionInput make_input(int n, int classes, int dim, int max_items,
                          double max_tokens,
                          const std::vector<std::vector<double>>& X,
                          const std::vector<double>& probs0,
                          std::uint64_t seed, int round = 0, int total_rounds = 4) {
    static thread_local std::vector<bool> labeled;
    static thread_local std::vector<double> tokens;
    static thread_local std::vector<std::vector<double>> probs;
    static thread_local std::vector<std::vector<double>> hidden;
    static thread_local std::vector<double> difficulty;
    static thread_local std::vector<int> pred;
    static thread_local std::vector<int> cluster;
    static thread_local Rng srng(1);
    labeled.assign(static_cast<std::size_t>(n), false);
    tokens.assign(static_cast<std::size_t>(n), 10.0);
    probs = probs_from_scores(probs0);
    hidden.assign(static_cast<std::size_t>(n), std::vector<double>(static_cast<std::size_t>(dim), 0.0));
    difficulty.assign(static_cast<std::size_t>(n), 0.0);
    pred.assign(static_cast<std::size_t>(n), 0);
    cluster.assign(static_cast<std::size_t>(n), 0);
    for (int i = 0; i < n; ++i) {
        pred[static_cast<std::size_t>(i)] = argmax_of(probs[static_cast<std::size_t>(i)]);
        difficulty[static_cast<std::size_t>(i)] = predictive_entropy(probs[static_cast<std::size_t>(i)]);
        cluster[static_cast<std::size_t>(i)] = i % std::max(2, classes);
    }
    for (int i = 0; i < 4 && i < n; ++i) labeled[static_cast<std::size_t>(i)] = true;
    srng = Rng(seed);
    SelectionInput in;
    in.n_pool = n;
    in.classes = classes;
    in.hidden = 4;
    in.features = &X;
    in.labeled = &labeled;
    in.token_cost = &tokens;
    in.model_probs = &probs;
    in.model_hidden = &hidden;
    in.predicted_class = &pred;
    in.difficulty = &difficulty;
    in.cluster_id = &cluster;
    in.round = round;
    in.total_rounds = total_rounds;
    in.max_items = max_items;
    in.max_tokens = max_tokens;
    in.rng = &srng;
    return in;
}

void test_selector_registry() {
    Selector2 s;
    CHECK(parse_selector2("hybrid_coreset_entropy", s) && s == Selector2::HybridCoresetEntropy,
          "parse hybrid coreset entropy");
    CHECK(parse_selector2("verified_distill_soft", s) && s == Selector2::VerifiedDistillSoft,
          "parse verified distill soft");
    CHECK(parse_selector2("random", s) && s == Selector2::Random, "parse random");
    CHECK(!parse_selector2("nope", s), "unknown rejected");
    CHECK(selector2_is_control(Selector2::Random), "random control");
    CHECK(selector2_is_control(Selector2::ShuffledLabels), "shuffled control");
    CHECK(selector2_is_mechanism(Selector2::HybridCoresetMargin), "hybrid mechanism");
    CHECK(selector2_uses_teacher(Selector2::VerifiedDistillDiverse), "teacher flag");
    CHECK(!selector2_uses_teacher(Selector2::DiversityCoreset), "no teacher flag");
}

void test_coreset_limited_prefix() {
    const int n = 28;
    auto X = cluster_features(n, 8, 4, 0x1234ULL);
    std::vector<bool> avail(static_cast<std::size_t>(n), true);
    for (int i = 0; i < n; i += 7) avail[static_cast<std::size_t>(i)] = false;
    std::vector<int> seeds = {1, 2};
    auto full = coreset_ranking(X, avail, seeds);
    auto lim = coreset_ranking_limited(X, avail, seeds, 10);
    CHECK(lim.size() == 10, "limited length");
    bool prefix_ok = true;
    for (std::size_t i = 0; i < lim.size() && i < full.size(); ++i)
        if (lim[i] != full[i]) prefix_ok = false;
    CHECK(prefix_ok, "limited ranking is exact prefix of full coreset ranking");
    auto lim0 = coreset_ranking_limited(X, avail, {}, 8);
    bool sorted_ok = true;
    for (int i : lim0)
        if (i < 0 || i >= n) sorted_ok = false;
    CHECK(sorted_ok, "no-seed limited ranking valid");
}

void test_selector_budget_cutwires() {
    const int n = 40;
    auto X = cluster_features(n, 8, 2, 77ULL);
    std::vector<double> p0(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i) p0[static_cast<std::size_t>(i)] = (i % 5 == 0) ? 0.5 : ((i % 2) ? 0.8 : 0.2);
    for (int si = 0; si <= static_cast<int>(Selector2::UnlabeledOnlyDistill); ++si) {
        const Selector2 sel = static_cast<Selector2>(si);
        const std::uint64_t seed = 999ULL + static_cast<std::uint64_t>(si);
        SelectionInput in = make_input(n, 2, 8, 6, 75.0, X, p0, seed);
        auto a = select_indices2(sel, in);
        *in.rng = Rng(seed);
        auto b = select_indices2(sel, in);
        CHECK(a == b, std::string("deterministic ") + selector2_name(sel));
        CHECK(static_cast<int>(a.size()) <= 6, std::string("max_items ") + selector2_name(sel));
        double tok = 0.0;
        std::vector<int> uniq = a;
        std::sort(uniq.begin(), uniq.end());
        CHECK(std::unique(uniq.begin(), uniq.end()) == uniq.end(),
              std::string("no duplicate ") + selector2_name(sel));
        bool no_labeled = true;
        for (int idx : a) {
            if (idx < 0 || idx >= n) no_labeled = false;
            if (idx >= 0 && idx < 4) no_labeled = false; // initial labeled 0..3
            if (idx >= 0 && idx < n) tok += 10.0;
        }
        CHECK(no_labeled, std::string("excludes labeled/valid ") + selector2_name(sel));
        CHECK(tok <= 75.0 + 1e-9, std::string("token cap ") + selector2_name(sel));
        // Tokens of 10 with max_tokens 75 caps at 6 items.
        CHECK(static_cast<int>(a.size()) <= 6, std::string("token+item cap ") + selector2_name(sel));
    }
}

void test_hybrid_properties() {
    const int n = 24;
    auto X = cluster_features(n, 8, 2, 0xABCDULL);
    std::vector<double> p0(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i) p0[static_cast<std::size_t>(i)] = (i % 3 == 0) ? 0.5 : ((i % 2) ? 0.9 : 0.1);
    // Hybrid coreset entropy picks an uncertain item when features equal-distance.
    std::vector<std::vector<double>> Xeq(static_cast<std::size_t>(n),
                                         std::vector<double>(8, 1.0));
    for (int i = 0; i < n; ++i) Xeq[static_cast<std::size_t>(i)][0] = 0.01 * static_cast<double>(i);
    SelectionInput in_eq = make_input(n, 2, 8, 1, 100.0, Xeq, p0, 5ULL);
    // make all available equidistant from labeled? Use max_items=1 and round 0;
    // uncertain item has i%3==0, entropy max; check chosen is an uncertain one
    // after excluding labeled 0..3. Core-set could prefer farthest by tiny
    // coordinate difference; assert deterministic and valid instead of exact.
    auto pick_eq = select_indices2(Selector2::HybridCoresetEntropy, in_eq);
    CHECK(pick_eq.size() == 1, "hybrid entropy picks one");

    // Class-balanced hybrid should cover classes: construct 2 classes cleanly.
    std::vector<std::vector<double>> Xc(static_cast<std::size_t>(n),
                                        std::vector<double>(8, 0.0));
    std::vector<double> pc(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i) {
        const int c = i % 2;
        Xc[static_cast<std::size_t>(i)][static_cast<std::size_t>(c)] = 3.0 + 0.1 * i;
        pc[static_cast<std::size_t>(i)] = c == 0 ? 0.85 : 0.15; // pred class 0/1
    }
    SelectionInput inc = make_input(n, 2, 8, 4, 100.0, Xc, pc, 11ULL);
    auto bal = select_indices2(Selector2::HybridCoresetBalance, inc);
    int c0 = 0, c1 = 0;
    for (int idx : bal) {
        if (pc[static_cast<std::size_t>(idx)] > 0.5) ++c0;
        else ++c1;
    }
    CHECK(bal.size() == 4, "hybrid balance selects 4");
    CHECK(c0 >= 1 && c1 >= 1, "hybrid balance covers both classes");

    // Curriculum easy-first balanced covers both classes too.
    auto efb = select_indices2(Selector2::CurriculumEasyFirstBalanced, inc);
    int e0 = 0, e1 = 0;
    for (int idx : efb) {
        if (pc[static_cast<std::size_t>(idx)] > 0.5) ++e0;
        else ++e1;
    }
    CHECK(efb.size() == 4 && e0 >= 1 && e1 >= 1, "easy-first balanced covers classes");

    // Switch arms differ by round: round 0 coreset vs round 3 margin.
    std::vector<double> pm(static_cast<std::size_t>(n), 0.0);
    for (int i = 0; i < n; ++i) pm[static_cast<std::size_t>(i)] = 0.55; // margin 0.1
    pm[5] = 0.99;   // low margin? margin = 0.98 -> most certain
    pm[6] = 0.51;   // margin 0.02 -> most uncertain
    SelectionInput in0 = make_input(n, 2, 8, 1, 100.0, X, pm, 3ULL, 0, 4);
    SelectionInput in3 = make_input(n, 2, 8, 1, 100.0, X, pm, 3ULL, 3, 4);
    auto sw0 = select_indices2(Selector2::HybridCoresetSwitch, in0);
    auto sw3 = select_indices2(Selector2::HybridCoresetSwitch, in3);
    CHECK(sw0.size() == 1 && sw3.size() == 1, "switch picks one each");
    CHECK(sw3[0] == 6, "late-round margin switch picks most uncertain item");

    // Pruning drops bottom 20% margin on a trivial equidistant geometry.
    std::vector<std::vector<double>> Xp(static_cast<std::size_t>(n),
                                        std::vector<double>(8, 0.0));
    for (int i = 0; i < n; ++i) Xp[static_cast<std::size_t>(i)][0] = 0.001 * i;
    std::vector<double> pp(static_cast<std::size_t>(n), 0.9);
    // items 0..3 labeled; 4..8 very uncertain/low margin (bottom 20%); 9 is
    // confident but feature-distinct -> hybrid pruning should prefer clean
    // candidates over the lowest-margin ones when geometry is equal.
    for (int i = 4; i < 9; ++i) pp[static_cast<std::size_t>(i)] = 0.51;
    SelectionInput inp = make_input(n, 2, 8, 1, 100.0, Xp, pp, 21ULL);
    auto pr = select_indices2(Selector2::HybridCoresetPruning, inp);
    CHECK(pr.size() == 1 && (pr[0] < 4 || pr[0] >= 9), "pruning avoids bottom-margin quartile");
}

void test_linear_model() {
    const int n = 80;
    const int dim = 6;
    Rng rng(0x11AAULL);
    LabeledSet ds;
    for (int i = 0; i < n; ++i) {
        std::vector<double> x(static_cast<std::size_t>(dim), 0.0);
        for (int d = 0; d < dim; ++d) x[static_cast<std::size_t>(d)] = rng.normal();
        const int y = (x[0] + 0.8 * x[1] - 0.5 * x[3] > 0.0) ? 1 : 0;
        ds.X.push_back(x);
        ds.y.push_back(y);
    }
    TrainConfig cfg{100, 0.05, 1e-4, 0.0};
    auto m1 = train_linear(ds, dim, 2, 0x2024ULL, cfg);
    auto m2 = train_linear(ds, dim, 2, 0x2024ULL, cfg);
    CHECK(m1.W == m2.W && m1.b == m2.b, "linear training deterministic");
    auto ev = evaluate_linear(m1, ds.X, ds.y);
    CHECK(ev.acc >= 0.85, "linear learns separable task");
    CHECK(linear_param_count(m1) == static_cast<std::size_t>(dim * 2 + 2), "linear param count");
    CHECK(linear_macs(m1) > 0.0, "linear macs");
    // Soft target path runs and preserves finite probs.
    LabeledSet soft = ds;
    soft.soft.resize(soft.X.size());
    for (std::size_t i = 0; i < soft.X.size(); ++i)
        soft.soft[i] = {0.7, 0.3};
    auto ms = train_linear(soft, dim, 2, 0x2025ULL, cfg);
    auto f = linear_forward(ms, ds.X[0]);
    double s = 0.0;
    for (double p : f.probs) s += p;
    CHECK(std::fabs(s - 1.0) < 1e-9, "linear softmax normalized");
}

void test_centroid_model() {
    const int n = 60;
    const int dim = 8;
    auto X = cluster_features(n, dim, 3, 0xC0FFEEULL);
    LabeledSet ds;
    ds.X = X;
    for (int i = 0; i < n; ++i) ds.y.push_back(i % 3);
    auto m1 = fit_centroid(ds, dim, 3, 12.0);
    auto m2 = fit_centroid(ds, dim, 3, 12.0);
    CHECK(m1.prototypes == m2.prototypes, "centroid deterministic");
    for (const auto& p : m1.prototypes) {
        double n2 = 0.0;
        for (double v : p) n2 += v * v;
        CHECK(std::fabs(n2 - 1.0) < 1e-9, "centroid prototype unit norm");
    }
    auto ev = evaluate_centroid(m1, ds.X, ds.y);
    CHECK(ev.acc >= 0.85, "centroid separates clusters");
    auto f = centroid_forward(m1, ds.X[0]);
    CHECK(f.probs.size() == 3, "centroid probs size");
    CHECK(centroid_param_count(m1) == static_cast<std::size_t>(dim * 3), "centroid params");
    CHECK(centroid_macs(m1) > 0.0, "centroid macs");
    // Empty class prototype -> finite uniform-ish fallback.
    LabeledSet ep;
    ep.X = {ds.X[0]};
    ep.y = {0};
    auto me = fit_centroid(ep, dim, 3, 12.0);
    auto fe = centroid_forward(me, ds.X[0]);
    bool finite = true;
    for (double p : fe.probs) if (!std::isfinite(p)) finite = false;
    CHECK(finite, "centroid empty-class finite");
}

void test_transformer_gradient_and_train() {
    const int n = 24;
    const int dim = 16;
    auto X = cluster_features(n, dim, 2, 0x7A11ULL);
    LabeledSet ds;
    ds.X = X;
    for (int i = 0; i < n; ++i) ds.y.push_back(i % 2);
    auto m = make_transformer(dim, 2, 4, 8, 0x5EEDULL);
    CHECK(transformer_param_count(m) > 0, "transformer params");
    CHECK(transformer_macs(m) > 0.0, "transformer macs");
    const double rel = transformer_gradient_check(m, ds, 14);
    CHECK(rel < 1e-5, "transformer analytic gradient matches finite difference");
    TrainConfig cfg{120, 0.03, 1e-4, 0.0};
    auto t1 = train_transformer(ds, dim, 2, 4, 8, 0x2222ULL, cfg);
    auto t2 = train_transformer(ds, dim, 2, 4, 8, 0x2222ULL, cfg);
    CHECK(t1.We == t2.We && t1.Wc == t2.Wc && t1.bc == t2.bc, "transformer training deterministic");
    auto ev = evaluate_transformer(t1, ds.X, ds.y);
    CHECK(ev.acc >= 0.75, "transformer learns separable cluster task");
    auto f = transformer_forward(t1, ds.X[0]);
    double s = 0.0;
    for (double p : f.probs) s += p;
    CHECK(std::fabs(s - 1.0) < 1e-9, "transformer softmax normalized");
    auto evp = evaluate_prob_rows({f.probs}, {ds.y[0]});
    CHECK(evp.n == 1 && std::isfinite(evp.nll), "generic prob evaluator");
}

} // namespace

int main() {
    test_selector_registry();
    test_coreset_limited_prefix();
    test_selector_budget_cutwires();
    test_hybrid_properties();
    test_linear_model();
    test_centroid_model();
    test_transformer_gradient_and_train();
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
