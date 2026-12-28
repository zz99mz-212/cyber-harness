// P2-SPEC1 unit + cutwire test for include/cyber/speculative_nextgen.hpp.
// Deterministic synthetic fixtures only; classical CPU arithmetic; not a live
// model accuracy claim. Build privately (not registered in Make/CMake by this
// R&D lane):
//   g++ -std=c++17 -O2 -I include src/control/speculative_nextgen.cpp
//       tests/test_speculative_nextgen.cpp -o <private>/test_speculative_nextgen
#include "cyber/speculative_nextgen.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

using namespace cyber::spec::nextgen;

namespace {

int g_fail = 0;
int g_checks = 0;
int g_cutwires = 0;

#define CHECK(cond)                                                             \
    do {                                                                        \
        ++g_checks;                                                             \
        if (!(cond)) {                                                          \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";           \
            ++g_fail;                                                           \
        }                                                                       \
    } while (0)

#define CUTWIRE(name, cond)                                                     \
    do {                                                                        \
        ++g_checks;                                                             \
        ++g_cutwires;                                                           \
        if (!(cond)) {                                                          \
            std::cerr << "CUTWIRE FAIL " << (name) << " line " << __LINE__      \
                      << "\n";                                                  \
            ++g_fail;                                                           \
        }                                                                       \
    } while (0)

constexpr uint32_t kVocab = 64;

uint32_t toy_next(const std::vector<uint32_t>& prefix) {
    uint64_t h = 1469598103934665603ull;
    for (uint32_t t : prefix) {
        h ^= t;
        h *= 1099511628211ull;
    }
    h ^= static_cast<uint64_t>(prefix.size()) * 1315423911ull;
    return static_cast<uint32_t>(h % kVocab);
}

TargetContFn toy_target() {
    return [](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> out;
        std::vector<uint32_t> p = prefix;
        out.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            const uint32_t t = toy_next(p);
            out.push_back(t);
            p.push_back(t);
        }
        return out;
    };
}

DraftFn draft_perfect() {
    return [](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> out;
        std::vector<uint32_t> p = prefix;
        for (size_t i = 0; i < n; ++i) {
            const uint32_t t = toy_next(p);
            out.push_back(t);
            p.push_back(t);
        }
        return out;
    };
}

DraftFn draft_adversarial() {
    return [](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> out;
        std::vector<uint32_t> p = prefix;
        for (size_t i = 0; i < n; ++i) {
            const uint32_t t = (toy_next(p) + 1u) % kVocab;
            out.push_back(t);
            p.push_back(toy_next(p)); // follow target prefix, but wrong proposed token
        }
        return out;
    };
}

DraftFn draft_first_only() {
    return [](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> out;
        std::vector<uint32_t> p = prefix;
        for (size_t i = 0; i < n; ++i) {
            uint32_t t = toy_next(p);
            if (i > 0) t = (t + 1u) % kVocab;
            out.push_back(t);
            p.push_back(t);
        }
        return out;
    };
}

DraftFn draft_random(uint64_t seed) {
    return [seed](const std::vector<uint32_t>& prefix, size_t n) {
        SplitMix64 rng(seed ^ (prefix.size() * 0x9e3779b97f4a7c15ull));
        std::vector<uint32_t> out;
        for (size_t i = 0; i < n; ++i) out.push_back(rng.uniform_bounded(kVocab));
        return out;
    };
}

DraftFn draft_empty() {
    return [](const std::vector<uint32_t>&, size_t) { return std::vector<uint32_t>{}; };
}

void test_sha256() {
    CHECK(sha256_hex("") ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(sha256_hex("abc") ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    std::vector<uint32_t> a{1, 2, 3};
    std::vector<uint32_t> b{1, 2, 4};
    CHECK(tokens_digest(a) != tokens_digest(b));
    CHECK(tokens_digest(a) == tokens_digest(a));
    CHECK(tokens_digest(a).size() == 64);
}

void test_greedy_equivalence() {
    const std::vector<uint32_t> prompt{3, 1, 4, 1, 5};
    const TargetContFn target = toy_target();
    auto ref = greedy_reference(prompt, 40, target);
    CHECK(ref.status == Status::Ok);
    CHECK(ref.tokens.size() == 40);
    CHECK(ref.counters.target_calls == 40);
    CHECK(ref.counters.target_positions == 40);

    struct Case { const char * name; DraftFn draft; size_t k; size_t max_new; };
    std::vector<Case> cases = {
        {"perfect", draft_perfect(), 4, 40},
        {"first_only", draft_first_only(), 4, 40},
        {"adversarial", draft_adversarial(), 3, 31},
        {"random", draft_random(7), 8, 17},
        {"empty", draft_empty(), 4, 12},
        {"k0", draft_perfect(), 0, 12},
        {"k_gt_remaining", draft_perfect(), 16, 5},
    };
    for (const auto & c : cases) {
        SpecOptions o;
        o.draft_k = c.k;
        auto r = run_greedy_spec(prompt, c.max_new, c.draft, target, o);
        CHECK(r.status == Status::Ok);
        auto rr = greedy_reference(prompt, c.max_new, target);
        auto eq = verify_greedy_equivalence(r, rr);
        CHECK(eq.status == Status::Ok);
        CHECK(eq.identical);
        CHECK(r.sha256 == rr.sha256);
        CHECK(r.tokens == rr.tokens);
    }

    // Perfect draft must reduce target calls/positions substantially.
    SpecOptions perfect_o;
    perfect_o.draft_k = 8;
    auto perfect = run_greedy_spec(prompt, 40, draft_perfect(), target, perfect_o);
    CHECK(perfect.counters.target_calls < 10);
    CHECK(perfect.counters.tokens_per_target_call() > 4.0);
    CHECK(perfect.counters.target_positions < 80);

    // Adversarial draft still exact but costs at least as much as baseline.
    SpecOptions adv_o;
    adv_o.draft_k = 8;
    auto adv = run_greedy_spec(prompt, 40, draft_adversarial(), target, adv_o);
    CHECK(adv.status == Status::Ok);
    CHECK(adv.counters.target_calls == 40); // one correction token per round
    CHECK(adv.counters.draft_accepted == 0);
    CHECK(adv.counters.target_positions >= 40);
    CHECK(adv.counters.tokens_per_target_call() <= 1.01);
}

void test_adaptive_and_retire() {
    const std::vector<uint32_t> prompt{9, 8, 7};
    const TargetContFn target = toy_target();
    auto ref = greedy_reference(prompt, 60, target);
    CHECK(ref.status == Status::Ok);

    SpecOptions o;
    o.adaptive = AdaptiveMode::Aimd;
    o.min_k = 1;
    o.max_k = 8;
    o.init_k = 2;
    o.window = 4;
    o.aimd_increase_threshold = 0.5;
    o.aimd_decrease_threshold = 0.2;
    o.aimd_decrease_factor = 0.5;
    auto r = run_greedy_spec(prompt, 60, draft_perfect(), target, o);
    CHECK(r.status == Status::Ok);
    CHECK(verify_greedy_equivalence(r, ref).identical);
    CHECK(r.counters.target_calls < 20);

    SpecOptions oa;
    oa.adaptive = AdaptiveMode::Aimd;
    oa.min_k = 1;
    oa.max_k = 8;
    oa.init_k = 8;
    oa.window = 4;
    oa.aimd_decrease_threshold = 0.5;
    auto ra = run_greedy_spec(prompt, 60, draft_first_only(), target, oa);
    CHECK(verify_greedy_equivalence(ra, ref).identical);
    const size_t first_k = ra.draft_k_schedule.empty() ? 0 : ra.draft_k_schedule.front();
    const size_t last_k = ra.draft_k_schedule.empty() ? 0 : ra.draft_k_schedule.back();
    CHECK(first_k == 8);
    CHECK(last_k <= first_k);
    CHECK(ra.counters.draft_proposed > 0);

    SpecOptions oc;
    oc.adaptive = AdaptiveMode::Confidence;
    oc.min_k = 1;
    oc.max_k = 8;
    oc.confidence_threshold = 0.6;
    ConfidenceFn conf = [](const std::vector<uint32_t>& p) {
        return p.size() % 2 == 0 ? 0.9 : 0.2;
    };
    auto rc = run_greedy_spec(prompt, 40, draft_perfect(), target, oc, conf);
    CHECK(rc.status == Status::Ok);
    CHECK(verify_greedy_equivalence(rc, greedy_reference(prompt, 40, target)).identical);

    // Confidence fn absent must fail closed.
    auto rc_bad = run_greedy_spec(prompt, 40, draft_perfect(), target, oc, nullptr);
    CUTWIRE("CW_SPEC_CONFIDENCE_REQUIRED", rc_bad.status == Status::NoDataInvalidConfig);

    // Retire gate stops drafting on always-reject, output remains exact.
    SpecOptions orr;
    orr.draft_k = 4;
    orr.collapse_retire = true;
    orr.retire_min_proposals = 12;
    orr.retire_draft_cost_ratio = 0.1;
    auto rr = run_greedy_spec(prompt, 80, draft_adversarial(), target, orr);
    CHECK(rr.status == Status::Ok);
    CHECK(rr.counters.retired);
    CHECK(rr.counters.retired_rounds > 0);
    const size_t proposed_after = rr.counters.draft_proposed;
    CHECK(proposed_after <= 16); // 3 rounds of k=4 then retired
    CHECK(verify_greedy_equivalence(rr, greedy_reference(prompt, 80, target)).identical);

    // Without retire, drafting continues (gate is what stops it).
    SpecOptions onr = orr;
    onr.collapse_retire = false;
    auto rn = run_greedy_spec(prompt, 80, draft_adversarial(), target, onr);
    CHECK(!rn.counters.retired);
    CHECK(rn.counters.draft_proposed > proposed_after);
    CHECK(verify_greedy_equivalence(rn, greedy_reference(prompt, 80, target)).identical);
}

void test_tree() {
    const std::vector<uint32_t> prompt{1, 2, 3};
    const TargetContFn target = toy_target();
    auto ref = greedy_reference(prompt, 30, target);
    CHECK(ref.status == Status::Ok);
    TreeDraftFn one = [](const std::vector<uint32_t>& p, size_t len, size_t) {
        return std::vector<std::vector<uint32_t>>{draft_first_only()(p, len)};
    };
    TreeDraftFn multi = [](const std::vector<uint32_t>& p, size_t len, size_t branches) {
        std::vector<std::vector<uint32_t>> out;
        std::vector<uint32_t> exact;
        {
            std::vector<uint32_t> q = p;
            for (size_t i = 0; i < len; ++i) {
                const uint32_t t = toy_next(q);
                exact.push_back(t);
                q.push_back(t);
            }
        }
        out.push_back(exact);
        SplitMix64 rng(123);
        for (size_t b = 1; b < branches; ++b) {
            std::vector<uint32_t> br;
            for (size_t i = 0; i < len; ++i) br.push_back(rng.uniform_bounded(kVocab));
            out.push_back(br);
        }
        return out;
    };
    TreeDraftFn empty = [](const std::vector<uint32_t>&, size_t, size_t) {
        return std::vector<std::vector<uint32_t>>{};
    };

    for (size_t b : {size_t(1), size_t(2), size_t(4)}) {
        SpecOptions o;
        o.draft_k = 6;
        o.tree = true;
        o.tree_branches = b;
        auto r = run_tree_greedy_spec(prompt, 30, multi, target, o);
        CHECK(r.status == Status::Ok);
        auto eq = verify_greedy_equivalence(r, ref);
        CHECK(eq.status == Status::Ok);
        CHECK(eq.identical);
        CHECK(r.counters.draft_nodes >= r.counters.draft_accepted);
        CHECK(r.rounds.size() == r.draft_k_schedule.size());
        // tree nodes per linear-equivalent window: branches * len
        if (b > 1) CHECK(r.counters.draft_nodes > 0);
    }
    // b=1 matches linear fixed-k for equivalent draft content.
    SpecOptions o1;
    o1.draft_k = 6;
    o1.tree = true;
    o1.tree_branches = 1;
    auto rt = run_tree_greedy_spec(prompt, 30, one, target, o1);
    SpecOptions ol;
    ol.draft_k = 6;
    auto rl = run_greedy_spec(prompt, 30, draft_first_only(), target, ol);
    CHECK(rt.tokens == rl.tokens);
    CHECK(rt.counters.draft_nodes == rl.counters.draft_proposed);
    CHECK(rt.counters.target_calls == rl.counters.target_calls);
    CHECK(rt.counters.target_positions == rl.counters.target_positions);

    // Empty tree falls back to target, exact.
    auto re = run_tree_greedy_spec(prompt, 20, empty, target, o1);
    CHECK(re.status == Status::Ok);
    CHECK(verify_greedy_equivalence(re, greedy_reference(prompt, 20, target)).identical);
    CHECK(re.counters.no_draft_rounds == 20);

    // Adaptive is rejected for tree.
    SpecOptions ob = o1;
    ob.adaptive = AdaptiveMode::Aimd;
    auto rb = run_tree_greedy_spec(prompt, 10, one, target, ob);
    CUTWIRE("CW_SPEC_TREE_ADAPTIVE_REJECT", rb.status == Status::NoDataInvalidConfig);
}

void test_options_and_empty() {
    const auto target = toy_target();
    const std::vector<uint32_t> prompt{1, 2};
    SpecOptions bad;
    bad.draft_k = kHardMaxDraftK + 1;
    auto r1 = run_greedy_spec(prompt, 4, draft_perfect(), target, bad);
    CUTWIRE("CW_SPEC_INVALID_K", r1.status == Status::NoDataInvalidConfig);
    auto r2 = run_greedy_spec(prompt, 0, draft_perfect(), target, SpecOptions{});
    CUTWIRE("CW_SPEC_EMPTY_MAX", r2.status == Status::NoDataEmpty);
    auto r3 = run_greedy_spec(prompt, 4, draft_perfect(), nullptr, SpecOptions{});
    CUTWIRE("CW_SPEC_NULL_TARGET", r3.status == Status::NoDataInvalidConfig);
    SpecOptions badwin;
    badwin.adaptive = AdaptiveMode::Aimd;
    badwin.min_k = 4;
    badwin.max_k = 2;
    auto r4 = run_greedy_spec(prompt, 4, draft_perfect(), target, badwin);
    CUTWIRE("CW_SPEC_INVALID_AIMD", r4.status == Status::NoDataInvalidConfig);

    // Empty target output stops without fabricating.
    TargetContFn empty_target = [](const std::vector<uint32_t>&, size_t) {
        return std::vector<uint32_t>{};
    };
    auto ref_empty = greedy_reference(prompt, 4, empty_target);
    CHECK(ref_empty.status == Status::Ok);
    CHECK(ref_empty.tokens.empty());
    auto spec_empty = run_greedy_spec(prompt, 4, draft_perfect(), empty_target, SpecOptions{});
    CHECK(spec_empty.status == Status::Ok);
    CHECK(spec_empty.tokens.empty());
    CHECK(verify_greedy_equivalence(spec_empty, ref_empty).identical);
}

void test_sampling() {
    auto make_dist = [](std::vector<double> p) {
        normalize_distribution(&p);
        return p;
    };
    CHECK(normalize_distribution(nullptr) == false);
    std::vector<double> bad{-1.0, 2.0};
    CUTWIRE("CW_SPEC_NEG_DIST", normalize_distribution(&bad) == false);
    std::vector<double> nanv{std::numeric_limits<double>::quiet_NaN(), 1.0};
    CUTWIRE("CW_SPEC_NAN_DIST", normalize_distribution(&nanv) == false);
    std::vector<double> zero{0.0, 0.0};
    CHECK(normalize_distribution(&zero) == false);

    const std::vector<double> p =
        make_dist({0.10, 0.25, 0.05, 0.30, 0.15, 0.10, 0.05, 0.00});
    const std::vector<double> q =
        make_dist({0.30, 0.05, 0.20, 0.15, 0.10, 0.05, 0.15, 0.00});
    const size_t n = 120000;
    const size_t V = p.size();
    std::vector<uint64_t> counts_plain(V, 0), counts_spec(V, 0), counts_naive(V, 0),
        counts_tree(V, 0);

    SplitMix64 rng(0x12345678ull);
    for (size_t i = 0; i < n; ++i) {
        counts_plain[sample_from(p, rng)]++;
    }
    {
        SplitMix64 r2(0xabcdef01ull);
        SampleCounters c;
        for (size_t i = 0; i < n; ++i) {
            auto s = speculative_sample_step(p, q, r2, c);
            CHECK(s.status == Status::Ok);
            counts_spec[s.token]++;
        }
        CHECK(c.steps == n);
        CHECK(c.draft_samples == n);
        CHECK(c.accepted + c.rejected == n);
        CHECK(c.target_positions_modeled == n);
        CHECK(c.draft_positions_modeled == n);
    }
    {
        SplitMix64 r3(0x77777777ull);
        SampleCounters c;
        for (size_t i = 0; i < n; ++i) {
            auto s = naive_draft_sample_step(q, r3, c);
            CHECK(s.status == Status::Ok);
            counts_naive[s.token]++;
        }
        CHECK(c.target_positions_modeled == 0);
    }
    {
        // Batched top-4 candidate verification.
        std::vector<size_t> idx(V);
        for (size_t i = 0; i < V; ++i) idx[i] = i;
        std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) {
            if (q[a] == q[b]) return a < b;
            return q[a] > q[b];
        });
        idx.resize(4);
        SplitMix64 r4(0x42424242ull);
        SampleCounters c;
        for (size_t i = 0; i < n; ++i) {
            auto s = tree_speculative_sample_step(p, q, idx, r4, c);
            CHECK(s.status == Status::Ok);
            counts_tree[s.token]++;
        }
        CHECK(c.steps == n);
        CHECK(c.target_positions_modeled >= 4 * n);
        CHECK(c.accepted + c.rejected == n);
    }

    auto tv = [&](const std::vector<uint64_t>& c) {
        double sum = 0.0;
        for (size_t i = 0; i < V; ++i) {
            sum += std::abs(static_cast<double>(c[i]) / static_cast<double>(n) - p[i]);
        }
        return 0.5 * sum;
    };
    const double tv_spec = tv(counts_spec);
    const double tv_tree = tv(counts_tree);
    const double tv_naive = tv(counts_naive);
    CHECK(tv_spec < 0.02);
    CHECK(tv_tree < 0.02);
    CHECK(tv_naive > 0.05); // wrong distribution demonstrates correction is needed
    std::cout << "sampling_tv spec=" << tv_spec << " tree=" << tv_tree
              << " naive=" << tv_naive << "\n";

    // Disjoint-support edge: draft has zero mass where target has positive mass.
    const std::vector<double> p2 = make_dist({0.0, 0.5, 0.5});
    const std::vector<double> q2 = make_dist({1.0, 0.0, 0.0});
    SplitMix64 r5(99);
    SampleCounters c2;
    std::vector<uint64_t> cnt2(3, 0);
    for (size_t i = 0; i < 40000; ++i) {
        auto s = speculative_sample_step(p2, q2, r5, c2);
        CHECK(s.status == Status::Ok);
        CHECK(s.token != 0); // never emits zero-probability token
        cnt2[s.token]++;
    }
    CHECK(c2.rejected > 39000);
    CHECK(std::abs(static_cast<double>(cnt2[1]) / 40000.0 - 0.5) < 0.02);

    // q mass where p is zero: always rejected, token never comes from that bin.
    const std::vector<double> p3 = make_dist({0.5, 0.5});
    const std::vector<double> q3 = make_dist({0.9, 0.05, 0.05});
    SplitMix64 r6(101);
    SampleCounters c3;
    std::vector<uint64_t> cnt3(3, 0);
    // mismatch length fails closed:
    auto badstep = speculative_sample_step(p3, std::vector<double>{1.0}, r6, c3);
    CUTWIRE("CW_SPEC_DIST_LEN_MISMATCH", badstep.status == Status::NoDataInvalidConfig);
    (void)cnt3;

    // Invalid tree candidates.
    SampleCounters c4;
    SplitMix64 r7(5);
    auto badtree = tree_speculative_sample_step(p, q, {0, 0}, r7, c4);
    CUTWIRE("CW_SPEC_TREE_DUP_CAND", badtree.status == Status::NoDataInvalidConfig);
    auto badtree2 = tree_speculative_sample_step(p, q, {99}, r7, c4);
    CUTWIRE("CW_SPEC_TREE_OOB_CAND", badtree2.status == Status::NoDataInvalidConfig);
    auto badtree3 = tree_speculative_sample_step(p, q, {}, r7, c4);
    CUTWIRE("CW_SPEC_TREE_EMPTY_CAND", badtree3.status == Status::NoDataInvalidConfig);
}

void test_early_exit_helpers() {
    // Contractive bound shrinks with depth and never certifies non-contraction.
    const double b1 = contraction_residual_bound(1.0, 0.5, 1);
    const double b4 = contraction_residual_bound(1.0, 0.5, 4);
    CHECK(std::isfinite(b1));
    CHECK(std::isfinite(b4));
    CHECK(b4 < b1);
    CHECK(b1 == 1.0); // L/(1-L)*1 = 1
    const double bn = contraction_residual_bound(1.0, 1.0, 4);
    CUTWIRE("CW_SPEC_NONCONTRACTION_BOUND",
            std::isinf(bn));
    CHECK(std::isinf(contraction_residual_bound(1.0, 1.5, 10)));
    CHECK(std::isinf(contraction_residual_bound(-1.0, 0.5, 3)));
    CHECK(certify_top1_margin(1.0, 1.0, 0.1));
    CHECK(!certify_top1_margin(0.1, 1.0, 0.1));
    CHECK(!certify_top1_margin(0.1, 1.0, bn));
    CHECK(!certify_top1_margin(-1.0, 1.0, 0.1));

    // Threshold calibration: higher_is_safer selects max coverage meeting rate.
    std::vector<double> scores{0.9, 0.8, 0.7, 0.6, 0.5, 0.4};
    std::vector<bool> good{true, true, true, false, false, false};
    auto cal = calibrate_threshold(scores, good, 0.99, true);
    CHECK(cal.ok);
    CHECK(cal.selected_count == 3);
    CHECK(std::abs(cal.threshold - 0.7) < 1e-12);
    CHECK(std::abs(cal.dev_quality - 1.0) < 1e-12);
    auto cal_low = calibrate_threshold(scores, good, 0.99, false);
    CHECK(!cal_low.ok); // lowest-scoring items are bad
    auto cal_bad = calibrate_threshold(scores, good, 1.5, true);
    CHECK(!cal_bad.ok);
    std::vector<double> nan_scores{std::numeric_limits<double>::quiet_NaN()};
    auto cal_nan = calibrate_threshold(nan_scores, {true}, 0.5, true);
    CHECK(!cal_nan.ok);
}

void test_cost_accounting() {
    const std::vector<uint32_t> prompt{1, 2};
    const auto target = toy_target();
    SpecOptions o;
    o.draft_k = 4;
    const auto spec = run_greedy_spec(prompt, 40, draft_perfect(), target, o);
    const auto ref = greedy_reference(prompt, 40, target);
    CHECK(spec.status == Status::Ok);

    CostModelConfig model;
    model.target_params = 1.2e9;
    model.draft_params = 0.15e9;
    model.weight_bytes_per_param = 1.0;
    model.kv_bytes_per_token = 65536.0;

    CostModelConfig inc = model;
    inc.incremental_cache = true;
    inc.batched_verify = true;
    auto c_inc = estimate_cost_from_rounds(spec.rounds, inc);
    CHECK(c_inc.tokens_emitted == 40);
    CHECK(c_inc.target_positions == static_cast<double>(spec.counters.target_positions));
    CHECK(c_inc.target_calls == static_cast<double>(spec.counters.target_calls));
    CHECK(c_inc.flops_per_token > 0);
    CHECK(c_inc.bytes_per_token > 0);
    CHECK(std::abs(c_inc.target_linear_flops -
                   2.0 * model.target_params * c_inc.target_positions) < 1e-3);
    CHECK(std::abs(c_inc.total_bytes -
                   (c_inc.target_weight_bytes_read + c_inc.draft_weight_bytes_read +
                    c_inc.target_kv_bytes_read + c_inc.target_kv_bytes_written)) < 1e-3);

    CostModelConfig naive = model;
    naive.incremental_cache = false;
    auto c_naive = estimate_cost_from_rounds(spec.rounds, naive);
    CHECK(c_naive.target_positions >= c_inc.target_positions);
    CHECK(c_naive.target_kv_bytes_written >= c_inc.target_kv_bytes_written);
    CHECK(c_naive.total_bytes >= c_inc.total_bytes);

    CostModelConfig seq = model;
    seq.batched_verify = false;
    auto c_seq = estimate_cost_from_rounds(spec.rounds, seq);
    CHECK(c_seq.target_weight_bytes_read >= c_inc.target_weight_bytes_read);
    CHECK(c_seq.target_calls >= c_inc.target_calls);

    auto c_ref = estimate_cost_from_rounds(ref.rounds, inc);
    CHECK(c_ref.tokens_emitted == 40);
    CHECK(c_ref.target_weight_bytes_read > c_inc.target_weight_bytes_read);
    CHECK(c_inc.total_linear_flops < c_ref.total_linear_flops);

    // Higher draft cost ratio reduces modeled speedup.
    CHECK(expected_speedup(0.8, 0.05) > expected_speedup(0.8, 0.5));
    CHECK(expected_speedup_finite(1.0, 0.1, 4) > 1.0);
    CHECK(expected_speedup_finite(0.0, 0.1, 4) < 1.0);
    CHECK(expected_speedup(0.0, 0.1) == 1.0);
}

void test_determinism_and_tamper() {
    const std::vector<uint32_t> prompt{5, 5, 1};
    const auto target = toy_target();
    SpecOptions o;
    o.draft_k = 4;
    auto a = run_greedy_spec(prompt, 50, draft_random(42), target, o);
    auto b = run_greedy_spec(prompt, 50, draft_random(42), target, o);
    CHECK(a.status == Status::Ok);
    CHECK(a.tokens == b.tokens);
    CHECK(a.sha256 == b.sha256);
    CHECK(a.rounds.size() == b.rounds.size());
    for (size_t i = 0; i < a.rounds.size(); ++i) {
        CHECK(a.rounds[i].target_positions == b.rounds[i].target_positions);
        CHECK(a.rounds[i].accepted == b.rounds[i].accepted);
    }

    auto ref = greedy_reference(prompt, 50, target);
    auto eq = verify_greedy_equivalence(a, ref);
    CHECK(eq.status == Status::Ok && eq.identical);

    // Tamper: mutated token stream with old digest must be RED:tamper.
    auto tampered = a;
    tampered.tokens[0] ^= 1u;
    auto teq = verify_greedy_equivalence(tampered, ref);
    CUTWIRE("CW_SPEC_TAMPER_DIGEST", teq.status == Status::RedTamper && !teq.identical);

    // Tamper both token and digest -> mismatch RED against reference.
    auto tampered2 = a;
    tampered2.tokens[0] ^= 1u;
    tampered2.sha256 = tokens_digest(tampered2.tokens);
    auto teq2 = verify_greedy_equivalence(tampered2, ref);
    CUTWIRE("CW_SPEC_MISMATCH", teq2.status == Status::RedMismatch && !teq2.identical);

    // A draft that returns an over-long vector must be truncated, preserving exactness.
    DraftFn long_draft = [](const std::vector<uint32_t>& p, size_t n) {
        auto v = draft_perfect()(p, n + 5);
        return v;
    };
    auto rl = run_greedy_spec(prompt, 30, long_draft, target, o);
    CHECK(verify_greedy_equivalence(rl, greedy_reference(prompt, 30, target)).identical);
}

} // namespace

int main() {
    test_sha256();
    test_greedy_equivalence();
    test_adaptive_and_retire();
    test_tree();
    test_options_and_empty();
    test_sampling();
    test_early_exit_helpers();
    test_cost_accounting();
    test_determinism_and_tamper();
    std::cout << "checks=" << g_checks << " cutwires=" << g_cutwires
              << " passed=" << (g_checks - g_fail) << " failed=" << g_fail << "\n";
    return g_fail == 0 ? 0 : 1;
}
