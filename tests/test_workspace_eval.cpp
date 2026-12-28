// Plan 19 §12 / Plan 20 §2.9-§3 measurement surface tests: cross-repo
// precision receipt over a hand-labelled edge set, CP95 lower bound,
// promotion/triage counts and dry-run replay determinism.
// Standalone main; links the existing library (and workspace_eval.cpp).

#include "cyber/workspace_eval.hpp"

#include "cyber/concept_miner.hpp"
#include "cyber/statistics.hpp"
#include "cyber/symbol_resolver.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using cyber::workspace_eval::EvalConfig;
using cyber::workspace_eval::EvalReceipt;
using cyber::workspace_eval::LabelledEdge;
using cyber::workspace_eval::ProposedEdge;
using cyber::workspace_eval::ReplayReceipt;
using cyber::workspace_eval::TriageCounts;

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "        \
                      << (msg) << "\n";                                          \
            ++g_failed;                                                           \
        }                                                                         \
    } while (0)

bool near(double a, double b, double eps = 1e-9) {
    return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= eps;
}

std::string pair_uid(const char* side, std::size_t i) {
    return std::string("sym2_fixture_") + side + "_" + std::to_string(i);
}

std::vector<LabelledEdge> accepted_labels(std::size_t n) {
    std::vector<LabelledEdge> out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        out.push_back({pair_uid("ra", i), pair_uid("rb", i), true, "fixture"});
    }
    return out;
}

std::vector<ProposedEdge> proposed_from(const std::vector<LabelledEdge>& labels) {
    std::vector<ProposedEdge> out;
    out.reserve(labels.size());
    for (const auto& e : labels) out.push_back({e.from_uid, e.to_uid, "proposal"});
    return out;
}

cyber::kg::Proposal mk_proposal(const std::string& ref,
                               const std::string& name,
                               std::vector<std::string> candidates) {
    cyber::kg::Proposal p;
    p.ref.from_uid = ref;
    p.ref.name = name;
    p.ref.file = "src/fixture.cpp";
    p.ref.line = 1;
    p.candidate_uids = std::move(candidates);
    p.max_confidence = cyber::kg::Confidence::Medium;
    return p;
}

cyber::kg::PromotionAuditRow mk_promotion(const std::string& from,
                                         const std::string& to,
                                         const std::string& basis = "exact-usr",
                                         bool correct = true,
                                         uint64_t pass = 1) {
    cyber::kg::PromotionAuditRow row;
    row.from_uid = from;
    row.to_uid = to;
    row.basis = basis;
    row.correct = correct;
    row.pass_seq = pass;
    return row;
}

std::string find_fixture(const std::string& relative) {
    std::filesystem::path base = std::filesystem::current_path();
    for (int i = 0; i < 6; ++i) {
        const std::filesystem::path candidate = base / relative;
        if (std::filesystem::exists(candidate)) return candidate.string();
        if (!base.has_parent_path()) break;
        base = base.parent_path();
    }
    return {};
}

// ---------------------------------------------------------------- CP bound

void test_cp95_values() {
    CHECK(near(cyber::workspace_eval::cp95_lower(0, 10), 0.0), "0/10 lower is 0");
    CHECK(near(cyber::workspace_eval::cp95_lower(20, 20), std::pow(0.05, 1.0 / 20.0), 1e-12),
          "20/20 is alpha^(1/n)");
    CHECK(near(cyber::workspace_eval::cp95_lower(8, 10),
               cyber::stats::clopper_pearson(8, 10, 0.90).lo),
          "8/10 matches the shared statistics primitive");
    CHECK(cyber::workspace_eval::cp95_lower(8, 10) >
              cyber::workspace_eval::cp95_lower(7, 10),
          "monotone in successes");
    CHECK(std::isnan(cyber::workspace_eval::cp95_lower(0, 0)), "n=0 is NODATA");
    CHECK(std::isnan(cyber::workspace_eval::cp95_lower(11, 10)), "k>n is NODATA");
}

// ------------------------------------------------------------- evaluation

void test_perfect_precision_small() {
    const auto labels = accepted_labels(10);
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(labels, proposed_from(labels));
    CHECK(r.labelled == 10 && r.positives == 10, "counts");
    CHECK(r.true_positives == 10 && r.false_positives == 0 && r.false_negatives == 0,
          "perfect confusion matrix");
    CHECK(near(r.precision, 1.0), "perfect precision");
    CHECK(near(r.recall, 1.0), "perfect recall");
    CHECK(r.recall_state == "MEASURED:recall", "recall measured");
    CHECK(near(r.cp95_lower, std::pow(0.05, 1.0 / 10.0), 1e-12), "CP95 is 0.7411");
    CHECK(r.cp95_lower < 0.99, "10/10 cannot certify 0.99");
    CHECK(r.verdict == "RED:cross-repo-precision-below-floor", "point estimate is not a pass");
    CHECK(r.status != "OK" && !r.ok(), "not OK");
    CHECK(cyber::workspace_eval::verify_receipt(r), "receipt verifies");
}

void test_cp95_certifies_at_299() {
    const auto labels = accepted_labels(299);
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(labels, proposed_from(labels));
    CHECK(r.true_positives == 299 && r.proposed == 299, "counts");
    CHECK(r.cp95_lower >= 0.99, "299 all-correct crosses 0.99");
    CHECK(r.verdict == "PASS:cross-repo-precision", "certified");
    CHECK(r.status == "OK" && r.ok(), "OK status");
    CHECK(cyber::workspace_eval::verify_receipt(r), "receipt verifies");

    // A weaker pre-registered floor certifies the small sample instead.
    EvalConfig config;
    config.precision_floor = 0.70;
    const auto small = accepted_labels(10);
    const EvalReceipt s =
        cyber::workspace_eval::evaluate_edges(small, proposed_from(small), config);
    CHECK(s.verdict == "PASS:cross-repo-precision", "0.741 >= 0.70");

    // An invalid floor is typed absence, never a pass.
    config.precision_floor = 1.5;
    const EvalReceipt bad =
        cyber::workspace_eval::evaluate_edges(small, proposed_from(small), config);
    CHECK(bad.status == "NODATA:invalid-precision-floor", "invalid floor is NODATA");
}

void test_decoy_drops_precision() {
    const auto labels = accepted_labels(299);
    auto proposed = proposed_from(labels);
    proposed.push_back({"sym2_fixture_decoy_from", "sym2_fixture_decoy_to", "heuristic"});
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(labels, proposed);
    CHECK(r.true_positives == 299 && r.false_positives == 1, "one false positive");
    CHECK(r.unlabelled == 1, "the decoy is unlabelled, not silently ignored");
    CHECK(r.precision < 1.0 && near(r.precision, 299.0 / 300.0), "precision drops");
    CHECK(r.cp95_lower < 0.99, "one decoy uncertifies the bound");
    CHECK(r.verdict == "RED:cross-repo-precision-below-floor", "RED");
}

void test_labelled_rejection_is_false_positive() {
    auto labels = accepted_labels(5);
    labels.push_back({pair_uid("ra", 99), pair_uid("rb", 99), false, "decoy"});
    auto proposed = proposed_from(labels); // proposes the decoy too
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(labels, proposed);
    CHECK(r.true_positives == 5 && r.false_positives == 1, "contradicted proposal is FP");
    CHECK(r.unlabelled == 0, "the decoy is labelled, not unlabelled");
    CHECK(near(r.precision, 5.0 / 6.0), "precision 5/6");
}

void test_missing_positive_is_false_negative() {
    auto labels = accepted_labels(5);
    auto proposed = proposed_from(labels);
    proposed.pop_back();
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(labels, proposed);
    CHECK(r.false_negatives == 1, "missed accepted edge");
    CHECK(near(r.recall, 4.0 / 5.0), "recall 4/5 reported");
    CHECK(near(r.precision, 1.0), "precision unaffected by a miss");
}

void test_no_labelled_set_is_nodata() {
    const std::vector<LabelledEdge> none;
    std::vector<ProposedEdge> proposed{{"a", "b", "proposal"}, {"c", "d", "proposal"}};
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(none, proposed);
    CHECK(r.status == "NODATA:no-labelled-edge-set", "typed NODATA");
    CHECK(!r.ok(), "never a pass");
    CHECK(std::isnan(r.precision) && std::isnan(r.recall) && std::isnan(r.cp95_lower),
          "unmeasured fields are NaN, not zero");
    CHECK(r.proposed == 2, "the proposal count is still reported");
    CHECK(!r.receipt_sha256.empty(), "even NODATA carries a receipt");
    CHECK(cyber::workspace_eval::verify_receipt(r), "NODATA receipt verifies");
}

void test_no_positive_labels() {
    const std::vector<LabelledEdge> labels{{"a", "b", false, "decoy"}};
    const std::vector<ProposedEdge> proposed{{"a", "b", "proposal"}};
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(labels, proposed);
    CHECK(r.positives == 0, "no accepted edge");
    CHECK(r.recall_state == "NODATA:no-positive-labels", "recall is typed absence");
    CHECK(std::isnan(r.recall), "recall NaN");
    CHECK(near(r.precision, 0.0), "0/1 precision is measured zero");
}

void test_no_proposed_edges() {
    const auto labels = accepted_labels(3);
    const std::vector<ProposedEdge> none;
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(labels, none);
    CHECK(r.status == "NODATA:no-proposed-edges", "nothing to score");
    CHECK(std::isnan(r.precision), "precision absent");
    CHECK(near(r.recall, 0.0), "recall is measured zero");
}

void test_duplicate_and_malformed_labels() {
    std::vector<LabelledEdge> dup{{"a", "b", true, "x"}, {"a", "b", false, "y"}};
    const EvalReceipt d = cyber::workspace_eval::evaluate_edges(dup, {});
    CHECK(d.status.rfind("RED:duplicate-labelled-edge", 0) == 0, "duplicate is RED");
    CHECK(cyber::workspace_eval::verify_receipt(d), "RED receipt verifies");

    std::vector<LabelledEdge> malformed{{"", "b", true, "x"}};
    const EvalReceipt m = cyber::workspace_eval::evaluate_edges(malformed, {});
    CHECK(m.status == "NODATA:malformed-labelled-edge", "empty uid is NODATA");

    std::vector<ProposedEdge> bad_proposed{{"a", "", "proposal"}};
    const EvalReceipt p =
        cyber::workspace_eval::evaluate_edges(accepted_labels(1), bad_proposed);
    CHECK(p.status == "NODATA:malformed-proposed-edge", "malformed proposal is NODATA");
}

void test_tamper_rejected() {
    const auto labels = accepted_labels(10);
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(labels, proposed_from(labels));
    CHECK(cyber::workspace_eval::verify_receipt(r), "clean receipt verifies");

    EvalReceipt t = r;
    t.true_positives += 1;
    CHECK(!cyber::workspace_eval::verify_receipt(t), "count tamper rejected");

    t = r;
    t.precision = 0.5;
    CHECK(!cyber::workspace_eval::verify_receipt(t), "metric tamper rejected");

    t = r;
    t.status = "OK";
    t.verdict = "PASS:cross-repo-precision";
    CHECK(!cyber::workspace_eval::verify_receipt(t), "verdict tamper rejected");

    t = r;
    t.receipt_sha256 = std::string(64, '0');
    CHECK(!cyber::workspace_eval::verify_receipt(t), "receipt SHA tamper rejected");

    t = r;
    t.labelled_sha256 = std::string(64, 'a');
    CHECK(!cyber::workspace_eval::verify_receipt(t), "input digest tamper rejected");

    t = r;
    t.triage.suppressed += 1;
    CHECK(!cyber::workspace_eval::verify_receipt(t), "triage tamper rejected");
}

void test_order_independent_digest() {
    auto labels = accepted_labels(20);
    labels.push_back({pair_uid("ra", 7), pair_uid("rb", 7), false, "decoy"});
    auto proposed = proposed_from(labels);
    // Duplicate proposals with different bases: the surviving basis must not
    // depend on order.
    proposed.push_back({pair_uid("ra", 3), pair_uid("rb", 3), "zzz-heuristic"});
    proposed.push_back({pair_uid("ra", 3), pair_uid("rb", 3), "aaa-heuristic"});

    const EvalReceipt base = cyber::workspace_eval::evaluate_edges(labels, proposed);

    std::reverse(labels.begin(), labels.end());
    std::reverse(proposed.begin(), proposed.end());
    const EvalReceipt reversed = cyber::workspace_eval::evaluate_edges(labels, proposed);
    CHECK(base.receipt_sha256 == reversed.receipt_sha256, "reverse order is the same receipt");
    CHECK(base.labelled_sha256 == reversed.labelled_sha256, "label digest order-independent");
    CHECK(base.proposed_sha256 == reversed.proposed_sha256, "proposal digest order-independent");

    std::rotate(labels.begin(), labels.begin() + 5, labels.end());
    std::rotate(proposed.begin(), proposed.begin() + 7, proposed.end());
    const EvalReceipt rotated = cyber::workspace_eval::evaluate_edges(labels, proposed);
    CHECK(base.receipt_sha256 == rotated.receipt_sha256, "rotation is the same receipt");

    const ReplayReceipt replay =
        cyber::workspace_eval::dry_run_replay(accepted_labels(12), proposed_from(accepted_labels(12)));
    CHECK(replay.status == "OK" && replay.deterministic(), "dry-run replay is deterministic");
    CHECK(replay.first_sha256 == replay.replay_sha256, "replay SHA matches");
}

// --------------------------------------------------------------- triage

void test_triage_zero_promoted_baseline() {
    const std::vector<cyber::kg::Proposal> proposals{
        mk_proposal("ref_a", "alpha", {"cand_1", "cand_2"}),
        mk_proposal("ref_b", "beta", {"cand_3"}),
    };
    std::vector<ProposedEdge> edges;
    TriageCounts counts = cyber::workspace_eval::snapshot_triage(proposals, {}, &edges);
    CHECK(counts.proposed == 3, "three candidate pairs");
    CHECK(counts.promoted == 0, "zero promoted baseline");
    CHECK(counts.suppressed == 3, "everything suppressed");
    CHECK(counts.unreceipted == 0, "no unreceipted promotion");
    CHECK(cyber::workspace_eval::triage_state(counts) == "OK:zero-promoted-baseline",
          "baseline state");
    CHECK(edges.size() == 3, "snapshot emits the open pairs");

    const std::vector<cyber::kg::PromotionAuditRow> one{mk_promotion("ref_a", "cand_1")};
    counts = cyber::workspace_eval::snapshot_triage(proposals, one);
    CHECK(counts.promoted == 1 && counts.suppressed == 2, "one promoted");
    CHECK(cyber::workspace_eval::triage_state(counts) == "OK:triage", "triage state");

    const std::vector<cyber::kg::PromotionAuditRow> orphan{mk_promotion("ref_x", "cand_x")};
    counts = cyber::workspace_eval::snapshot_triage(proposals, orphan);
    CHECK(counts.promoted == 0 && counts.unreceipted == 1, "promotion with no proposal");
    CHECK(cyber::workspace_eval::triage_state(counts) == "RED:unreceipted-promotion",
          "unreceipted promotion is RED");
}

void test_triage_from_audit() {
    cyber::kg::PromotionAudit audit;
    audit.status = "OK";
    audit.proposed = 5;
    audit.suppressed = 3;
    audit.promoted = 0;
    TriageCounts counts = cyber::workspace_eval::triage_from_audit(audit);
    CHECK(counts.proposed == 8 && counts.promoted == 0 && counts.suppressed == 8,
          "queue is proposed + suppressed");
    CHECK(cyber::workspace_eval::triage_state(counts) == "OK:zero-promoted-baseline",
          "miner never promotes");

    audit.promoted = 1;
    counts = cyber::workspace_eval::triage_from_audit(audit);
    CHECK(counts.unreceipted == 1, "a miner promotion has no receipt");
    CHECK(cyber::workspace_eval::triage_state(counts) == "RED:unreceipted-promotion",
          "miner promotion is RED");
}

void test_snapshot_eval() {
    const std::vector<cyber::kg::Proposal> proposals{
        mk_proposal("ref_a", "alpha", {"cand_1", "cand_2"}),
        mk_proposal("ref_b", "beta", {"cand_3"}),
    };
    const std::vector<LabelledEdge> labels{
        {"ref_a", "cand_1", true, "lsp-definition"},
        {"ref_b", "cand_3", true, "exact-usr"},
        {"ref_a", "cand_2", false, "decoy"},
    };

    // Baseline: nothing promoted -> precision is NODATA, counts show 0.
    EvalReceipt baseline =
        cyber::workspace_eval::evaluate_workspace_snapshot(proposals, {}, labels);
    CHECK(baseline.status == "NODATA:no-proposed-edges", "no promoted edge to score");
    CHECK(baseline.triage.promoted == 0, "0 promoted baseline in the receipt");
    CHECK(baseline.triage.proposed == 3, "triage queue size");
    CHECK(cyber::workspace_eval::verify_receipt(baseline), "baseline receipt verifies");

    // One promoted edge, correctly labelled -> measured precision.
    const std::vector<cyber::kg::PromotionAuditRow> promotions{
        mk_promotion("ref_a", "cand_1"),
    };
    const EvalReceipt r =
        cyber::workspace_eval::evaluate_workspace_snapshot(proposals, promotions, labels);
    CHECK(r.true_positives == 1 && r.false_positives == 0, "one correct promotion");
    CHECK(near(r.precision, 1.0), "precision 1/1");
    CHECK(r.triage.promoted == 1 && r.triage.suppressed == 2, "triage counts");
    CHECK(cyber::workspace_eval::verify_receipt(r), "snapshot receipt verifies");
}

// ---------------------------------------------------------------- fixture

void test_tsv_fixture() {
    const std::string path = find_fixture("oracles/workspace_labeled_edges.tsv");
    CHECK(!path.empty(), "fixture found from the repo root");
    if (path.empty()) return;
    std::ifstream in(path);
    std::stringstream buffer;
    buffer << in.rdbuf();

    std::vector<LabelledEdge> labels;
    std::string error;
    CHECK(cyber::workspace_eval::parse_labelled_tsv(buffer.str(), labels, &error),
          "fixture parses: " + error);
    CHECK(!labels.empty(), "fixture is non-empty");
    std::size_t accepted = 0;
    for (const auto& e : labels) accepted += e.accepted ? 1 : 0;
    CHECK(accepted > 0 && accepted < labels.size(), "fixture has positives and decoys");

    std::vector<ProposedEdge> proposed;
    for (const auto& e : labels) {
        if (e.accepted) proposed.push_back({e.from_uid, e.to_uid, e.basis});
    }
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(labels, proposed);
    CHECK(near(r.precision, 1.0) && near(r.recall, 1.0), "perfect on the accepted subset");
    CHECK(r.label == "MODEL:fixture", "fixture is never MEASURED");

    for (const auto& e : labels) {
        if (!e.accepted) {
            proposed.push_back({e.from_uid, e.to_uid, e.basis});
            break;
        }
    }
    const EvalReceipt d = cyber::workspace_eval::evaluate_edges(labels, proposed);
    CHECK(d.false_positives == 1 && d.precision < 1.0, "a decoy drops precision");

    std::vector<LabelledEdge> bad;
    CHECK(!cyber::workspace_eval::parse_labelled_tsv(
              "a\tb\t1\tx\na\tb\t0\ty\n", bad, &error),
          "duplicate TSV row rejected");
    CHECK(error.rfind("RED:duplicate-labelled-edge", 0) == 0, "duplicate is RED");
    CHECK(!cyber::workspace_eval::parse_labelled_tsv("a\tb\t2\tx\n", bad, &error),
          "bad accepted flag rejected");
    CHECK(error.rfind("NODATA:malformed-labelled-edge", 0) == 0, "malformed is NODATA");
    CHECK(bad.empty(), "no partial set on failure");
}

// Plan 20 REQ-A20-18: the 200-row labelled set sampled from the real workspace
// index (MODEL:rule-adjudicated, never MEASURED).  The proposed set is the
// admitted include edges; accepted proposals are misses (false negatives).
void test_plan20_200_edge_set() {
    const std::string path = find_fixture("oracles/plan20_cross_repo_edges.tsv");
    CHECK(!path.empty(), "200-edge fixture found");
    if (path.empty()) return;
    std::ifstream in(path);
    std::stringstream buffer;
    buffer << in.rdbuf();

    std::vector<LabelledEdge> labels;
    std::string error;
    CHECK(cyber::workspace_eval::parse_labelled_tsv(buffer.str(), labels, &error),
          "200-edge fixture parses: " + error);
    CHECK(labels.size() == 200, "exactly 200 labelled edges");

    std::vector<ProposedEdge> proposed;
    std::size_t accepted_includes = 0;
    std::size_t accepted_proposals = 0;
    std::size_t include_rows = 0;
    std::size_t proposal_rows = 0;
    for (const auto& e : labels) {
        if (e.basis.rfind("include-", 0) == 0) {
            ++include_rows;
            proposed.push_back({e.from_uid, e.to_uid, e.basis});
            if (e.accepted) ++accepted_includes;
        } else {
            ++proposal_rows;
            if (e.accepted) ++accepted_proposals;
        }
    }
    CHECK(include_rows == 150 && proposal_rows == 50, "150 admitted + 50 proposals");
    CHECK(accepted_includes == 150, "every sampled include edge is path-resolved");
    CHECK(accepted_proposals == 0, "no name-only proposal has link evidence");

    EvalConfig config;
    config.label = "MODEL:rule-adjudicated";
    const EvalReceipt r = cyber::workspace_eval::evaluate_edges(labels, proposed, config);
    CHECK(r.labelled == 200, "n reported");
    CHECK(r.proposed == 150, "only admitted edges are scored as proposed");
    CHECK(r.true_positives == 150 && r.false_positives == 0, "no false positive");
    CHECK(r.false_negatives == 0, "no accepted proposal left unresolved");
    CHECK(r.unlabelled == 0, "every proposed edge is labelled");
    CHECK(near(r.precision, 1.0), "point precision 1.0");
    // 150/150 can never certify 0.99: the bound is 0.05^(1/150) ~= 0.9802.
    CHECK(r.cp95_lower < 0.99, "CP95 at n=150 is below the floor");
    CHECK(near(r.cp95_lower, std::pow(0.05, 1.0 / 150.0), 1e-12), "CP95 equals alpha^(1/n)");
    CHECK(r.verdict == "RED:cross-repo-precision-below-floor",
          "point estimate is not a certificate");
    CHECK(r.label == "MODEL:rule-adjudicated", "never MEASURED");
    CHECK(cyber::workspace_eval::verify_receipt(r), "200-edge receipt verifies");

    // Order independence and tamper resistance of the sealed receipt.
    std::reverse(labels.begin(), labels.end());
    std::reverse(proposed.begin(), proposed.end());
    CHECK(cyber::workspace_eval::evaluate_edges(labels, proposed, config).receipt_sha256 ==
              r.receipt_sha256,
          "reversed input is the same receipt");
    EvalReceipt tampered = r;
    tampered.cp95_lower = 0.99;
    CHECK(!cyber::workspace_eval::verify_receipt(tampered), "CP tamper rejected");

    // Control: proposing one rejected decoy drops precision below 1.0.
    for (const auto& e : labels) {
        if (!e.accepted) {
            proposed.push_back({e.from_uid, e.to_uid, e.basis});
            break;
        }
    }
    const EvalReceipt decoy = cyber::workspace_eval::evaluate_edges(labels, proposed, config);
    CHECK(decoy.false_positives == 1 && decoy.precision < 1.0, "decoy is a false positive");
}

} // namespace

int main() {
    test_cp95_values();
    test_perfect_precision_small();
    test_cp95_certifies_at_299();
    test_decoy_drops_precision();
    test_labelled_rejection_is_false_positive();
    test_missing_positive_is_false_negative();
    test_no_labelled_set_is_nodata();
    test_no_positive_labels();
    test_no_proposed_edges();
    test_duplicate_and_malformed_labels();
    test_tamper_rejected();
    test_order_independent_digest();
    test_triage_zero_promoted_baseline();
    test_triage_from_audit();
    test_snapshot_eval();
    test_tsv_fixture();
    test_plan20_200_edge_set();

    if (g_failed == 0) {
        std::cout << "test_workspace_eval: OK\n";
        return 0;
    }
    std::cerr << "test_workspace_eval: " << g_failed << " failure(s)\n";
    return 1;
}
