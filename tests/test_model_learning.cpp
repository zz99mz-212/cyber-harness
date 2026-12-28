/*
 * Standalone tests for cyber::learn (model-run ledger, router, distillation).
 *
 * Build (no build-file edits; compile the new TU into the test binary and link
 * the existing library):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_model_learning.cpp \
 *       src/control/model_learning.cpp -Lbuild -lcyber_harness -ldl -lpthread \
 *       -Wl,-rpath,$PWD/build -o /tmp/opencode/ml_test && /tmp/opencode/ml_test
 */

#include "cyber/core.hpp"
#include "cyber/model_learning.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace cyber::learn;

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);         \
            ++g_failures;                                                      \
        }                                                                      \
    } while (0)

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

constexpr const char* kTask = "arith-rewrite";

std::string tmp_path(const char* name) {
    return kScratch + "/" + name;
}

std::string hex_sha(char c) {
    /* c must be a hex digit. */
    return std::string(63, '0') + c;
}

std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string(std::istreambuf_iterator<char>(in),
                       std::istreambuf_iterator<char>());
}

ModelRun make_run(const std::string& id, const std::string& task,
                  const std::string& model, const std::string& outcome,
                  double reward, const std::string& prompt_sha,
                  const std::string& response_sha) {
    ModelRun r;
    r.run_id = id;
    r.provider = "test";
    r.model = model;
    r.task_class = task;
    r.prompt_sha256 = prompt_sha;
    r.response_sha256 = response_sha;
    r.context_sha256 = hex_sha('c');
    r.tokens_in = 10;
    r.tokens_out = 4;
    r.latency_ms = 1.5;
    r.cost = 0.0;
    r.outcome = outcome;
    r.reward = reward;
    r.ts_ns = 1;
    return r;
}

/* Deterministic RNG for the synthetic Bernoulli stream. */
struct SplitMix64 {
    uint64_t state = 0;
    uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double unit() noexcept {
        return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0);
    }
};

/* ------------------------------------------------------------------ */

void test_ledger_roundtrip_and_digest() {
    const std::string path = tmp_path("ml_ledger_roundtrip.db");
    std::remove(path.c_str());

    std::string err;
    std::string original_digest;
    {
        ModelRunLedger ledger;
        CHECK(ledger.open(path, &err));
        CHECK(ledger.is_open());
        CHECK(ledger.record(make_run("run-1", kTask, "m-a", "sealed", 1.0,
                                     hex_sha('a'), hex_sha('b')), &err));
        CHECK(ledger.record(make_run("run-2", kTask, "m-b", "rejected", 0.0,
                                     hex_sha('d'), hex_sha('e')), &err));
        CHECK(ledger.record(make_run("run-3", "other-task", "m-a", "NODATA:timeout", 0.0,
                                     hex_sha('f'), ""), &err));
        CHECK(ledger.all().size() == 3);
        CHECK(ledger.all()[0].run_id == "run-1");
        CHECK(ledger.by_task_class(kTask).size() == 2);
        CHECK(ledger.by_task_class("other-task").size() == 1);

        const std::string d1 = ledger.digest();
        const std::string d2 = ledger.digest();
        CHECK(d1 == d2);
        CHECK(is_sha256_hex(d1));
        original_digest = d1;

        /* Duplicate run_id is rejected, not silently replaced. */
        CHECK(!ledger.record(make_run("run-1", kTask, "m-a", "sealed", 1.0,
                                      hex_sha('a'), hex_sha('b')), &err));

        ledger.close();
        CHECK(!ledger.is_open());
    }
    {
        ModelRunLedger reopened;
        CHECK(reopened.open(path, &err));
        CHECK(reopened.all().size() == 3);
        /* Same rows -> same digest across instances. */
        CHECK(reopened.digest() == original_digest);
    }
    std::remove(path.c_str());
}

void test_invalid_sha_rejected() {
    std::string err;
    ModelRunLedger ledger;
    CHECK(ledger.open(":memory:", &err));

    ModelRun bad = make_run("r", kTask, "m", "sealed", 1.0, "abc", hex_sha('b'));
    CHECK(!ledger.record(bad, &err));
    CHECK(err == "invalid-prompt-sha256");

    bad = make_run("r", kTask, "m", "sealed", 1.0, std::string(64, 'g'), hex_sha('b'));
    CHECK(!ledger.record(bad, &err));

    bad = make_run("", kTask, "m", "sealed", 1.0, hex_sha('a'), hex_sha('b'));
    CHECK(!ledger.record(bad, &err));
    CHECK(err == "empty-run-id");

    bad = make_run("r", kTask, "m", "bogus-outcome", 1.0, hex_sha('a'), hex_sha('b'));
    CHECK(!ledger.record(bad, &err));
    CHECK(err.rfind("unknown-outcome:", 0) == 0);

    bad = make_run("r", kTask, "m", "sealed", 1.0, hex_sha('a'), "not-64-hex");
    CHECK(!ledger.record(bad, &err));
    CHECK(err == "invalid-response-sha256");

    bad = make_run("r", kTask, "m", "sealed", std::nan(""), hex_sha('a'), hex_sha('b'));
    CHECK(!ledger.record(bad, &err));
    CHECK(err == "non-finite-value");

    CHECK(ledger.record(make_run("ok", kTask, "m", "sealed", 1.0,
                                 hex_sha('a'), hex_sha('b')), &err));
    CHECK(ledger.all().size() == 1);
}

void test_no_text_stored() {
    const std::string path = tmp_path("ml_ledger_no_text.db");
    std::remove(path.c_str());
    const std::string secret_prompt = "SUPER_SECRET_PROMPT_TEXT_42";
    const std::string secret_response = "SUPER_SECRET_RESPONSE_TEXT_43";

    std::string err;
    {
        ModelRunLedger ledger;
        CHECK(ledger.open(path, &err));
        ModelRun r = make_run("run-x", kTask, "m-a", "sealed", 1.0,
                              cyber::core::sha256_hex(secret_prompt),
                              cyber::core::sha256_hex(secret_response));
        CHECK(ledger.record(r, &err));
        ledger.close();
    }

    std::string blob = read_file(path) + read_file(path + "-wal");
    CHECK(!blob.empty());
    CHECK(blob.find(secret_prompt) == std::string::npos);
    CHECK(blob.find(secret_response) == std::string::npos);
    CHECK(blob.find(cyber::core::sha256_hex(secret_prompt)) != std::string::npos);
    std::remove(path.c_str());
    std::remove((path + "-wal").c_str());
}

void test_router_untried_first() {
    RouterPolicy p;
    p.add_arm("t", "model-b");
    p.add_arm("t", "model-a");
    CHECK(p.choose("t") == "model-a"); /* lexicographic tie-break */
    p.observe("t", "model-a", 1.0);
    CHECK(p.choose("t") == "model-b");
    p.observe("t", "model-b", 0.0);
    const auto stats = p.stats("t");
    CHECK(stats.size() == 2);
    CHECK(stats[0].model == "model-a");
    CHECK(stats[1].model == "model-b");

    /* No arms and no fallback -> empty; fallback is returned when set. */
    CHECK(p.choose("unknown").empty());
    p.set_fallback("empty-task", "fallback-model");
    CHECK(p.choose("empty-task") == "fallback-model");
    CHECK(p.stats("unknown").empty());
}

struct SimResult {
    std::vector<ArmStats> arms;
    std::string chosen;
};

SimResult simulate(uint64_t seed) {
    constexpr const char* kStrong = "model-strong";
    constexpr const char* kWeak = "model-weak";
    RouterPolicy policy;
    policy.add_arm(kTask, kStrong);
    policy.add_arm(kTask, kWeak);
    SplitMix64 rng{seed};
    for (int i = 0; i < 300; ++i) {
        const std::string model = policy.choose(kTask);
        const double p = model == kStrong ? 0.80 : 0.40;
        const double reward = rng.unit() < p ? 1.0 : 0.0;
        policy.observe(kTask, model, reward);
    }
    return SimResult{policy.stats(kTask), policy.choose(kTask)};
}

void test_router_converges() {
    const SimResult a = simulate(0xC1BE2026ULL);
    const SimResult b = simulate(0xC1BE2026ULL);
    CHECK(a.chosen == "model-strong");
    CHECK(a.arms.size() == 2);
    CHECK(a.arms[0].model == "model-strong");
    CHECK(a.arms[0].pulls > a.arms[1].pulls);
    CHECK(a.arms[0].mean_reward > a.arms[1].mean_reward);

    /* Deterministic: same seed, same observations, same policy state. */
    CHECK(a.chosen == b.chosen);
    for (size_t i = 0; i < a.arms.size(); ++i) {
        CHECK(a.arms[i].pulls == b.arms[i].pulls);
        CHECK(a.arms[i].mean_reward == b.arms[i].mean_reward);
        CHECK(a.arms[i].ucb == b.arms[i].ucb);
    }
}

void test_distillation() {
    std::string err;
    ModelRunLedger ledger;
    CHECK(ledger.open(":memory:", &err));

    /* Two sealed runs of the same pair (deduped), one higher-reward pair,
     * one low-reward sealed run, one rejected run with a high reward, and a
     * sealed run with an empty response sha (not receipt-backed). */
    CHECK(ledger.record(make_run("r1", kTask, "m-a", "sealed", 0.90,
                                 hex_sha('1'), hex_sha('a')), &err));
    CHECK(ledger.record(make_run("r2", kTask, "m-a", "sealed", 0.90,
                                 hex_sha('1'), hex_sha('a')), &err));
    CHECK(ledger.record(make_run("r3", kTask, "m-b", "sealed", 1.00,
                                 hex_sha('2'), hex_sha('b')), &err));
    CHECK(ledger.record(make_run("r4", kTask, "m-c", "sealed", 0.20,
                                 hex_sha('3'), hex_sha('c')), &err));
    CHECK(ledger.record(make_run("r5", kTask, "m-d", "rejected", 1.00,
                                 hex_sha('4'), hex_sha('d')), &err));
    CHECK(ledger.record(make_run("r6", kTask, "m-e", "sealed", 1.00,
                                 hex_sha('5'), ""), &err));
    CHECK(ledger.record(make_run("r7", "other-task", "m-a", "sealed", 1.00,
                                 hex_sha('6'), hex_sha('e')), &err));

    const auto ex = select_distill_examples(ledger, kTask, 0.5, 10);
    CHECK(ex.size() == 2); /* r1/r2 deduped, r3 kept; r4 below min, r5 rejected, r6 no sha */
    CHECK(ex[0].reward == 1.00);
    CHECK(ex[0].prompt_sha256 == hex_sha('2'));
    CHECK(ex[1].reward == 0.90);
    CHECK(ex[1].prompt_sha256 == hex_sha('1'));

    for (const auto& e : ex) {
        CHECK(e.prompt_sha256 != hex_sha('4')); /* the rejected run never exported */
        CHECK(e.task_class == kTask);
    }

    const auto capped = select_distill_examples(ledger, kTask, 0.0, 1);
    CHECK(capped.size() == 1);
    CHECK(capped[0].reward == 1.00);

    const auto none = select_distill_examples(ledger, kTask, 0.0, 0);
    CHECK(none.empty());
}

void test_manifest() {
    const std::string empty = export_distill_manifest({});
    CHECK(empty.find("\"examples\":0") != std::string::npos);
    CHECK(empty.find("\"reward_mean\":null") != std::string::npos);
    CHECK(empty.back() == '\n');

    std::vector<DistillExample> ex;
    ex.push_back(DistillExample{kTask, hex_sha('a'), hex_sha('b'), 1.0});
    ex.push_back(DistillExample{"other", hex_sha('c'), hex_sha('d'), 0.25});
    const std::string m1 = export_distill_manifest(ex);
    const std::string m2 = export_distill_manifest(ex);
    CHECK(m1 == m2);

    size_t lines = 0;
    size_t example_lines = 0;
    size_t start = 0;
    while (start < m1.size()) {
        const size_t end = m1.find('\n', start);
        CHECK(end != std::string::npos);
        const std::string line = m1.substr(start, end - start);
        CHECK(!line.empty());
        CHECK(line.front() == '{');
        CHECK(line.back() == '}');
        if (line.find("\"record\":\"example\"") != std::string::npos) ++example_lines;
        ++lines;
        start = end + 1;
    }
    CHECK(lines == 3);         /* manifest + two examples */
    CHECK(example_lines == 2);
    CHECK(m1.find("\"examples\":2") != std::string::npos);
    CHECK(m1.find("\"task_classes\":[\"arith-rewrite\",\"other\"]") != std::string::npos);
}

void test_policy_save_load() {
    const std::string path = tmp_path("ml_policy.txt");
    std::remove(path.c_str());

    RouterPolicy p;
    p.add_arm(kTask, "model-strong");
    p.add_arm(kTask, "model-weak");
    p.set_fallback(kTask, "model-weak");
    p.observe(kTask, "model-strong", 1.0);
    p.observe(kTask, "model-strong", 1.0);
    p.observe(kTask, "model-weak", 0.0);

    std::string err;
    CHECK(p.save(path, &err));

    RouterPolicy q;
    CHECK(q.load(path, &err));
    CHECK(q.exploration() == p.exploration());
    CHECK(q.choose(kTask) == p.choose(kTask));

    const auto ps = p.stats(kTask);
    const auto qs = q.stats(kTask);
    CHECK(ps.size() == qs.size());
    for (size_t i = 0; i < ps.size(); ++i) {
        CHECK(ps[i].model == qs[i].model);
        CHECK(ps[i].pulls == qs[i].pulls);
        CHECK(ps[i].mean_reward == qs[i].mean_reward);
        CHECK(ps[i].ucb == qs[i].ucb);
    }

    RouterPolicy missing;
    CHECK(!missing.load(tmp_path("ml_policy_does_not_exist.txt"), &err));
    std::remove(path.c_str());
}

void test_demo() {
    const DemoReport r = run_learning_demo(400, 0xC1BE2026ULL);
    std::printf("demo: pulls=%u sealed=%zu rejected=%zu chosen=%s verdict=%s\n",
                r.pulls, r.sealed_runs, r.rejected_runs, r.chosen.c_str(),
                r.verdict.c_str());
    for (const auto& arm : r.arms) {
        std::printf("  arm %-14s pulls=%3u mean=%.4f ucb=%.4f\n",
                    arm.model.c_str(), arm.pulls, arm.mean_reward, arm.ucb);
    }
    CHECK(r.verdict == "CONVERGED");
    CHECK(r.chosen == r.strong_model);
    CHECK(r.arms.size() == 2);
    CHECK(r.arms[0].model == r.strong_model);
    CHECK(r.arms[0].pulls > r.arms[1].pulls);
    CHECK(r.arms[0].mean_reward > r.arms[1].mean_reward);
    CHECK(r.distill_examples > 0);
    CHECK(r.manifest.find("\"record\":\"manifest\"") != std::string::npos);
}

/* ------------------------------------------------------------------ */
/* Learning Ladder L0-L4                                              */
/* ------------------------------------------------------------------ */

/* Matched bare-model comparison: 3 seeds, retrieval OFF, a real holdout gain. */
LadderEvidence l2_evidence() {
    LadderEvidence e;
    e.has_bare_model_control = true;
    e.retrieval_off = true;
    e.control_bpb = {2.00, 2.10, 2.05};
    e.candidate_bpb = {1.80, 1.85, 1.82};
    e.sesoi_bpb = 0.01;
    e.confidence = 0.95;
    return e;
}

void test_ladder_retrieval_is_l0_not_learning() {
    LadderEvidence e;
    e.retrieval_active = true;
    e.retrieval_accuracy_gain = 0.42;

    /* A "learned" claim backed only by few-shot retrieval is rejected. */
    const LadderVerdict v = classify_learning_claim(e, LearningLevel::L2_ModelLearning);
    CHECK(v.highest == LearningLevel::L0_Retrieval);
    CHECK(!v.is_learning);
    CHECK(!v.accepted);
    CHECK(v.status == "RED:l0-called-learning");
    CHECK(is_sha256_hex(v.receipt_sha256));

    /* The same evidence is honestly accepted as an L0 claim. */
    const LadderVerdict l0 = classify_learning_claim(e, LearningLevel::L0_Retrieval);
    CHECK(l0.accepted);
    CHECK(!l0.is_learning);
    CHECK(l0.status == "CLASSIFIED:L0_retrieval");
}

void test_ladder_readout_is_l1_not_learning() {
    LadderEvidence e;
    e.readout_calibrated = true;
    e.readout_gain = 0.12;
    const LadderVerdict v = classify_learning_claim(e, LearningLevel::L2_ModelLearning);
    CHECK(v.highest == LearningLevel::L1_Readout);
    CHECK(!v.is_learning);
    CHECK(!v.accepted);
    CHECK(v.status == "RED:l1-called-learning");
}

void test_ladder_l2_needs_seeds_control_and_ci() {
    /* One seed is not evidence, however large the gain. */
    LadderEvidence one = l2_evidence();
    one.control_bpb = {2.0};
    one.candidate_bpb = {1.5};
    LadderVerdict v = classify_learning_claim(one, LearningLevel::L2_ModelLearning);
    CHECK(v.status == "NODATA:insufficient-evidence");
    CHECK(!v.accepted);
    CHECK(!v.is_learning);
    CHECK(v.highest == LearningLevel::L0_Retrieval);

    /* Two seeds are still insufficient. */
    LadderEvidence two = l2_evidence();
    two.control_bpb = {2.0, 2.0};
    two.candidate_bpb = {1.5, 1.5};
    v = classify_learning_claim(two, LearningLevel::L2_ModelLearning);
    CHECK(v.status == "NODATA:insufficient-evidence");

    /* 3 seeds but a noisy gain whose CI includes 0. */
    LadderEvidence noisy = l2_evidence();
    noisy.control_bpb = {2.0, 2.1, 2.05};
    noisy.candidate_bpb = {2.2, 1.9, 2.0};
    v = classify_learning_claim(noisy, LearningLevel::L2_ModelLearning);
    CHECK(v.status == "NODATA:no-holdout-gain-clear-of-zero");
    CHECK(!v.is_learning);

    /* A gain measured with retrieval ON cannot be attributed to learning. */
    LadderEvidence aug = l2_evidence();
    aug.retrieval_off = false;
    aug.retrieval_active = true;
    v = classify_learning_claim(aug, LearningLevel::L2_ModelLearning);
    CHECK(v.status == "RED:retrieval-not-off");

    /* The matched, retrieval-OFF, 3-seed comparison is L2. */
    v = classify_learning_claim(l2_evidence(), LearningLevel::L2_ModelLearning);
    CHECK(v.status == "PROMOTED:L2_model_learning");
    CHECK(v.accepted);
    CHECK(v.is_learning);
    CHECK(v.seeds == 3);
    CHECK(v.gain_ci_lo > 0.0);
    CHECK(v.gain_bpb > 0.0);
}

void test_ladder_transfer_is_l3() {
    LadderEvidence e = l2_evidence();
    e.has_transfer_holdout = true;
    e.transfer_control_bpb = {1.30, 1.32, 1.31};
    e.transfer_candidate_bpb = {1.20, 1.21, 1.19};
    const LadderVerdict v = classify_learning_claim(e, LearningLevel::L3_Transfer);
    CHECK(v.highest == LearningLevel::L3_Transfer);
    CHECK(v.accepted);
    CHECK(v.is_learning);
    CHECK(v.status == "PROMOTED:L3_transfer");

    /* L3 without a transfer holdout is NODATA, never a promotion. */
    const LadderVerdict no =
        classify_learning_claim(l2_evidence(), LearningLevel::L3_Transfer);
    CHECK(no.status == "NODATA:no-transfer-evidence");
    CHECK(!no.accepted);
}

void test_ladder_forgetting_quarantine() {
    LadderEvidence e = l2_evidence();
    e.has_retention_holdout = true;
    e.retention_before_bpb = {1.50, 1.50, 1.50};
    e.retention_after_bpb = {1.60, 1.62, 1.61};
    e.forgetting_tolerance_bpb = 0.02;

    const LadderVerdict v = classify_learning_claim(e, LearningLevel::L2_ModelLearning);
    CHECK(v.status == "QUARANTINED:forgetting");
    CHECK(!v.accepted);
    CHECK(!v.is_learning);
    CHECK(!v.anti_forgetting_ok);
    CHECK(v.forgetting_delta_bpb > 0.02);
    CHECK(v.forgetting_ci_hi > 0.02);
}

void test_ladder_consolidation_is_l4() {
    LadderEvidence e = l2_evidence();
    e.has_transfer_holdout = true;
    e.transfer_control_bpb = {1.30, 1.32, 1.31};
    e.transfer_candidate_bpb = {1.20, 1.21, 1.19};
    e.has_retention_holdout = true;
    e.retention_before_bpb = {1.50, 1.50, 1.50};
    e.retention_after_bpb = {1.50, 1.51, 1.49};
    e.forgetting_tolerance_bpb = 0.02;

    const LadderVerdict v = classify_learning_claim(e, LearningLevel::L4_Consolidation);
    CHECK(v.anti_forgetting_ok);
    CHECK(v.highest == LearningLevel::L4_Consolidation);
    CHECK(v.accepted);
    CHECK(v.status == "PROMOTED:L4_consolidation");

    /* L4 without a retention holdout is NODATA, never a promotion. */
    LadderEvidence no_ret = e;
    no_ret.has_retention_holdout = false;
    const LadderVerdict nr =
        classify_learning_claim(no_ret, LearningLevel::L4_Consolidation);
    CHECK(nr.status == "NODATA:no-consolidation-evidence");
    CHECK(!nr.accepted);
}

void test_ladder_determinism() {
    LadderEvidence e = l2_evidence();
    e.has_transfer_holdout = true;
    e.transfer_control_bpb = {1.30, 1.32, 1.31};
    e.transfer_candidate_bpb = {1.20, 1.21, 1.19};

    const LadderVerdict a = classify_learning_claim(e, LearningLevel::L3_Transfer);
    const LadderVerdict b = classify_learning_claim(e, LearningLevel::L3_Transfer);
    CHECK(a.status == b.status);
    CHECK(a.receipt_sha256 == b.receipt_sha256);
    CHECK(is_sha256_hex(a.receipt_sha256));
    std::printf("ladder receipt: %s\n", a.receipt_sha256.c_str());

    /* A different claim is a different receipt. */
    const LadderVerdict c = classify_learning_claim(e, LearningLevel::L2_ModelLearning);
    CHECK(c.receipt_sha256 != a.receipt_sha256);
}

} // namespace

int main() {
    test_ledger_roundtrip_and_digest();
    test_invalid_sha_rejected();
    test_no_text_stored();
    test_router_untried_first();
    test_router_converges();
    test_distillation();
    test_manifest();
    test_policy_save_load();
    test_demo();
    test_ladder_retrieval_is_l0_not_learning();
    test_ladder_readout_is_l1_not_learning();
    test_ladder_l2_needs_seeds_control_and_ci();
    test_ladder_transfer_is_l3();
    test_ladder_forgetting_quarantine();
    test_ladder_consolidation_is_l4();
    test_ladder_determinism();

    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
