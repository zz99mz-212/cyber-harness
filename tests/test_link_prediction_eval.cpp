#include "cyber/link_prediction_eval.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace cyber::linkpred;

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "        \
                      << (msg) << "\n";                                           \
            return false;                                                         \
        }                                                                         \
    } while (0)

void run_test(const char* name, bool (*fn)()) {
    if (fn()) {
        std::cout << "[PASS] " << name << "\n";
        ++g_passed;
    } else {
        std::cout << "[FAIL] " << name << "\n";
        ++g_failed;
    }
}

std::string hex(char c) { return std::string(64, c); }

bool starts_with(const std::string& s, const std::string& prefix) {
    return s.rfind(prefix, 0) == 0;
}

void reseal(SyntheticFixture& f) {
    f.corpus.provenance.evidence_sha256 = corpus_content_sha256(f.corpus);
    f.prereg.dataset_sha256 = f.corpus.provenance.evidence_sha256;
    f.prereg.provenance = f.corpus.provenance;
    seal_prereg(f.prereg);
}

/* A MEASURED-labelled unit fixture: exercises the receipt policy path. The
 * content is generated, so this proves only verdict not the test the claim. */
SyntheticFixture measured_fixture(SyntheticMode mode, std::size_t n = 32) {
    auto f = make_synthetic_fixture(11, mode, n);
    f.corpus.label = kMeasuredLabel;
    f.corpus.provenance.source_repo = "cyber-harness/unit-test";
    f.corpus.provenance.source_commit = "unit-test-fixture";
    f.corpus.provenance.epoch_id = "epoch-unit-test";
    reseal(f);
    return f;
}

bool test_mrr_and_hits() {
    const std::vector<RankedQuery> queries = {
        {"q1", 1, 2}, {"q2", 2, 2}, {"q3", 4, 1}, {"q4", 0, 0}};
    const RankMetrics m = rank_metrics(queries, 2, false);
    CHECK(m.n == 4, "n counts every query");
    CHECK(std::fabs(m.mrr - (1.0 + 0.5 + 0.25 + 0.0) / 4.0) < 1e-12, "MRR");
    CHECK(m.hits == 2, "Hits@2 count");
    CHECK(std::fabs(m.hits_at_k - 0.5) < 1e-12, "Hits@2 rate");
    const RankMetrics c = rank_metrics(queries, 2, true);
    CHECK(c.hits == 3, "control Hits@2 count");
    CHECK(std::fabs(c.mrr - (0.5 + 0.5 + 1.0 + 0.0) / 4.0) < 1e-12, "control MRR");

    const auto mrr_scores = per_query_scores(queries, Metric::Mrr, 2, false);
    CHECK(mrr_scores.size() == 4 && mrr_scores[1] == 0.5 && mrr_scores[3] == 0.0,
          "per-query reciprocal rank");
    const auto hit_scores = per_query_scores(queries, Metric::HitsAtK, 2, false);
    CHECK(hit_scores[0] == 1.0 && hit_scores[2] == 0.0, "per-query hit indicator");

    const RankMetrics empty = rank_metrics({}, 10, false);
    CHECK(empty.n == 0 && empty.mrr == 0.0 && empty.hits_at_k == 0.0,
          "empty ranking is zero with n=0 (caller must treat as NODATA)");
    return true;
}

bool test_tost_pass_fail_boundaries() {
    /* Equivalent and positive -> PASS policy. */
    const std::vector<double> better = {0.10, 0.11, 0.09, 0.10, 0.10};
    const std::vector<double> zero(5, 0.0);
    const TostOutcome pass = paired_equivalence_tost(better, zero, -0.02, 0.22, 0.05);
    CHECK(pass.valid && pass.equivalent, "positive effect is equivalent");
    CHECK(pass.diff > 0.0, "positive diff");
    CHECK(classify_link_verdict(pass, true, false) == "PASS:equivalent-positive",
          "PASS policy");

    /* Equivalent and non-positive -> FAIL policy. */
    std::vector<double> worse;
    for (double v : better) worse.push_back(-v);
    const TostOutcome fail = paired_equivalence_tost(worse, zero, -0.22, 0.02, 0.05);
    CHECK(fail.valid && fail.equivalent && fail.diff < 0.0, "negative effect equivalent");
    CHECK(classify_link_verdict(fail, true, false) == "FAIL:equivalent-non-positive",
          "FAIL policy");

    /* Zero effect: equivalent but not an improvement. */
    const TostOutcome tied = paired_equivalence_tost(zero, zero, -0.1, 0.1, 0.05);
    CHECK(tied.valid && tied.equivalent && tied.diff == 0.0, "zero diff is equivalent");
    CHECK(classify_link_verdict(tied, true, false) == "FAIL:equivalent-non-positive",
          "zero effect is not a pass");

    /* Boundary: sd == 0, so the CI is the point estimate. Strictly inside the
     * bounds is equivalent; exactly on either bound is not (p == 0.5). */
    const std::vector<double> inside(4, 0.19);
    const std::vector<double> at_upper(4, 0.20);
    const std::vector<double> at_lower(4, -0.20);
    const std::vector<double> z4(4, 0.0);
    CHECK(paired_equivalence_tost(inside, z4, -0.2, 0.2, 0.05).equivalent,
          "strictly inside boundary is equivalent");
    const TostOutcome upper = paired_equivalence_tost(at_upper, z4, -0.2, 0.2, 0.05);
    CHECK(upper.valid && !upper.equivalent && upper.p_upper == 0.5,
          "exact upper bound is not equivalent");
    const TostOutcome lower = paired_equivalence_tost(at_lower, z4, -0.2, 0.2, 0.05);
    CHECK(lower.valid && !lower.equivalent && lower.p_lower == 0.5,
          "exact lower bound is not equivalent");

    /* Too noisy to establish equivalence -> INCONCLUSIVE, never PASS. */
    const std::vector<double> noisy = {0.5, -0.5, 0.5, -0.5, 0.4, -0.4};
    const std::vector<double> z6(6, 0.0);
    const TostOutcome incon = paired_equivalence_tost(noisy, z6, -0.1, 0.1, 0.05);
    CHECK(incon.valid && !incon.equivalent, "noisy effect is not equivalent");
    CHECK(classify_link_verdict(incon, true, false) == "INCONCLUSIVE:not-equivalent",
          "INCONCLUSIVE policy");

    /* Invalid inputs are typed, never a soft pass. */
    CHECK(!paired_equivalence_tost({0.1}, {0.0}, -0.1, 0.1, 0.05).valid, "n < 2 invalid");
    CHECK(!paired_equivalence_tost(better, zero, 0.2, -0.2, 0.05).valid,
          "lower >= upper invalid");
    CHECK(!paired_equivalence_tost(better, zero, -0.2, 0.2, 0.6).valid, "alpha invalid");
    std::vector<double> nan = better;
    nan[2] = std::nan("");
    CHECK(!paired_equivalence_tost(nan, zero, -0.2, 0.2, 0.05).valid, "NaN invalid");
    CHECK(classify_link_verdict(TostOutcome{}, true, false) == "NODATA:tost-invalid",
          "invalid TOST is NODATA");
    return true;
}

bool test_no_heldout_nodata() {
    auto f = make_synthetic_fixture(3, SyntheticMode::Tied, 8);
    f.corpus.test_edge_ids.clear();
    f.predictions.queries.clear();
    reseal(f);
    const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
    CHECK(ev.verdict == "NODATA:no-heldout-corpus", "typed no-heldout NODATA");
    CHECK(ev.label == "NODATA" && !ev.measured, "NODATA is not measured");
    CHECK(ev.receipt_sha256.size() == 64, "NODATA still carries a receipt SHA");

    /* Real-evaluation path with no corpus supplied fails closed. */
    Prereg bare;
    bare.provenance = f.corpus.provenance;
    seal_prereg(bare);
    const Evaluation missing = evaluate_link_prediction(bare, Corpus{}, Predictions{});
    CHECK(starts_with(missing.verdict, "NODATA:"), "missing corpus is typed NODATA");
    CHECK(!missing.measured && missing.receipt_sha256.size() == 64,
          "missing corpus never measures");

    /* Held-out edges but no predictions. */
    auto g = make_synthetic_fixture(4, SyntheticMode::Tied, 8);
    g.predictions.queries.clear();
    const Evaluation no_pred = evaluate_link_prediction(g.prereg, g.corpus, g.predictions);
    CHECK(no_pred.verdict == "NODATA:no-predictions", "no predictions is NODATA");
    return true;
}

bool test_leak_rejection() {
    auto f = measured_fixture(SyntheticMode::ModelBetter);
    f.corpus.train_edge_ids.push_back(f.corpus.test_edge_ids[0]);
    reseal(f);
    const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
    CHECK(ev.verdict == "RED:train-test-leak", "train/test overlap is RED");
    CHECK(ev.leaked_edges >= 1, "leaked edge counted");
    CHECK(ev.label == "RED" && !ev.measured, "RED is not measured");
    CHECK(ev.receipt_sha256.size() == 64, "RED carries a receipt SHA");

    /* Query id drawn from train is a leak too. */
    auto g = measured_fixture(SyntheticMode::ModelBetter);
    g.predictions.queries[0].query_id = g.corpus.train_edge_ids[0];
    const Evaluation ev2 = evaluate_link_prediction(g.prereg, g.corpus, g.predictions);
    CHECK(ev2.verdict == "RED:train-test-leak", "train query id is RED");
    return true;
}

bool test_tamper_rejection() {
    {
        auto f = measured_fixture(SyntheticMode::ModelBetter);
        f.prereg.alpha = 0.01; /* no reseal */
        const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
        CHECK(ev.verdict == "RED:prereg-digest-mismatch", "tampered prereg is RED");
    }
    {
        auto f = measured_fixture(SyntheticMode::ModelBetter);
        f.corpus.test_edge_ids[0] = "test:e:tampered";
        const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
        CHECK(ev.verdict == "RED:dataset-sha-mismatch", "tampered dataset is RED");
    }
    {
        auto f = measured_fixture(SyntheticMode::ModelBetter);
        f.prereg.provenance.evidence_sha256 = hex('a');
        seal_prereg(f.prereg);
        const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
        CHECK(ev.verdict == "RED:provenance-evidence-mismatch",
              "prereg evidence mismatch is RED");
    }
    {
        auto f = measured_fixture(SyntheticMode::ModelBetter);
        f.corpus.provenance.evidence_sha256 = hex('b');
        const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
        CHECK(ev.verdict == "RED:provenance-evidence-mismatch",
              "corpus evidence mismatch is RED");
    }
    {
        auto f = measured_fixture(SyntheticMode::ModelBetter);
        f.corpus.provenance.epoch_id = "epoch-other";
        const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
        CHECK(ev.verdict == "RED:provenance-epoch-mismatch", "epoch mismatch is RED");
    }
    {
        auto f = measured_fixture(SyntheticMode::ModelBetter);
        f.prereg.prereg_sha256.clear();
        const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
        CHECK(ev.verdict == "NODATA:prereg-unsealed", "unsealed prereg is NODATA");
    }
    return true;
}

bool test_provenance_identity() {
    CHECK(is_sha256_hex(hex('a')), "64 lowercase hex is valid");
    CHECK(!is_sha256_hex(hex('A')), "uppercase is not canonical");
    CHECK(!is_sha256_hex("abc"), "short hex is invalid");
    CHECK(!is_sha256_hex(std::string(64, 'z')), "non-hex is invalid");

    Provenance p{"repo", "commit", "epoch", hex('a')};
    CHECK(provenance_identity_complete(p) && provenance_complete(p), "complete provenance");
    p.source_commit.clear();
    CHECK(!provenance_identity_complete(p) && !provenance_complete(p),
          "missing commit is incomplete");

    {
        auto f = measured_fixture(SyntheticMode::ModelBetter);
        f.prereg.provenance.source_commit.clear();
        const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
        CHECK(ev.verdict == "NODATA:provenance-absent", "missing provenance is NODATA");
    }
    {
        auto f = measured_fixture(SyntheticMode::ModelBetter);
        f.prereg.provenance.evidence_sha256 = "not-a-sha";
        const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
        CHECK(ev.verdict == "RED:provenance-invalid:prereg-evidence-sha256",
              "invalid provenance is RED");
    }
    {
        auto f = measured_fixture(SyntheticMode::ModelBetter);
        f.corpus.provenance.epoch_id.clear();
        const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
        CHECK(ev.verdict == "NODATA:provenance-absent", "missing epoch is NODATA");
    }
    return true;
}

bool test_synthetic_model_label_and_determinism() {
    auto f = make_synthetic_fixture(7, SyntheticMode::ModelBetter, 32);
    CHECK(f.corpus.label == "SYNTHETIC", "fixture is SYNTHETIC");
    const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
    CHECK(ev.verdict == "MODEL:synthetic-corpus", "synthetic verdict is MODEL");
    CHECK(ev.label == "MODEL" && !ev.measured, "MODEL is never measured");
    CHECK(ev.receipt_sha256.size() == 64, "MODEL carries a receipt SHA");
    CHECK(!starts_with(ev.verdict, "PASS"), "synthetic fixture can never PASS");

    const Evaluation again = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
    CHECK(again.receipt_sha256 == ev.receipt_sha256, "receipt SHA deterministic");
    CHECK(again.to_json() == ev.to_json(), "canonical JSON deterministic");
    CHECK(ev.receipt_sha256 == cyber::core::sha256_hex(ev.payload_json()),
          "receipt SHA seals the payload");
    CHECK(ev.to_json().find(ev.receipt_sha256) != std::string::npos,
          "serialized receipt carries the seal");

    /* Corpus digest identifies content, not insertion order. */
    auto reordered = f.corpus;
    std::reverse(reordered.train_edge_ids.begin(), reordered.train_edge_ids.end());
    std::reverse(reordered.test_edge_ids.begin(), reordered.test_edge_ids.end());
    CHECK(corpus_content_sha256(reordered) == corpus_content_sha256(f.corpus),
          "corpus digest is order independent");

    /* The MODEL path still computes the statistics (they are just not
     * promoted): model better -> equivalent + positive. */
    CHECK(ev.tost.valid && ev.tost.equivalent && ev.tost.diff > 0.0,
          "MODEL fixture computes paired TOST");
    CHECK(ev.candidate.mrr > ev.control.mrr, "model MRR above control");

    auto worse = make_synthetic_fixture(7, SyntheticMode::ModelWorse, 32);
    const Evaluation ev_worse = evaluate_link_prediction(worse.prereg, worse.corpus,
                                                          worse.predictions);
    CHECK(ev_worse.tost.valid && ev_worse.tost.diff < 0.0, "model-worse diff negative");
    CHECK(ev_worse.verdict == "MODEL:synthetic-corpus", "model-worse stays MODEL");
    return true;
}

bool test_measured_receipt_policy() {
    auto f = measured_fixture(SyntheticMode::ModelBetter);
    const Evaluation pass = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
    CHECK(starts_with(pass.verdict, "PASS:"), "measured positive fixture passes policy");
    CHECK(pass.measured && pass.label == "MEASURED", "PASS is measured");
    CHECK(pass.receipt_sha256.size() == 64, "no bare PASS without receipt SHA");
    CHECK(pass.hits_ci.valid, "Clopper-Pearson interval computed");
    CHECK(pass.hits_ci.lo <= pass.candidate.hits_at_k &&
              pass.candidate.hits_at_k <= pass.hits_ci.hi,
          "hit rate inside its exact interval");

    auto g = measured_fixture(SyntheticMode::ModelWorse);
    const Evaluation fail = evaluate_link_prediction(g.prereg, g.corpus, g.predictions);
    CHECK(starts_with(fail.verdict, "FAIL:"), "measured negative fixture fails policy");
    CHECK(fail.measured && fail.receipt_sha256.size() == 64, "FAIL is receipted");
    return true;
}

bool test_small_perf() {
    constexpr std::size_t kN = 50000;
    auto f = make_synthetic_fixture(5, SyntheticMode::ModelBetter, kN);
    const auto start = std::chrono::steady_clock::now();
    const Evaluation ev = evaluate_link_prediction(f.prereg, f.corpus, f.predictions);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start);
    CHECK(ev.candidate.n == kN, "all queries evaluated");
    CHECK(ev.receipt_sha256.size() == 64, "large run receipted");
    /* 5 s is the native evaluation bound. Sanitizer instrumentation makes the
     * same O(n log n) 50k-query pass slower (measured FAIL >5 s under ASan),
     * so use a finite 4x bound only under instrumentation; native stays 5 s. */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    constexpr long long kSmallPerfBoundMs = 20000;
#else
    constexpr long long kSmallPerfBoundMs = 5000;
#endif
    CHECK(elapsed.count() < kSmallPerfBoundMs, "50k-query evaluation under 5 s");
    std::cout << "  perf: " << kN << " queries in " << elapsed.count() << " ms\n";
    return true;
}

} // namespace

int main() {
    run_test("mrr_and_hits", test_mrr_and_hits);
    run_test("tost_pass_fail_boundaries", test_tost_pass_fail_boundaries);
    run_test("no_heldout_nodata", test_no_heldout_nodata);
    run_test("leak_rejection", test_leak_rejection);
    run_test("tamper_rejection", test_tamper_rejection);
    run_test("provenance_identity", test_provenance_identity);
    run_test("synthetic_model_label_and_determinism",
             test_synthetic_model_label_and_determinism);
    run_test("measured_receipt_policy", test_measured_receipt_policy);
    run_test("small_perf", test_small_perf);
    std::cout << "SUMMARY passed=" << g_passed << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
