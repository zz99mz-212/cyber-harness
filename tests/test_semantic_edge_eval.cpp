// Plan 26 §6 / REQ-A26-12 semantic-edge honesty tests.
//
// Hand-labelled fixture with injected decoys:
//   - a name-only pair is never resolved (LOW proposal, or RED when claimed);
//   - an evidence-backed pair is resolved and counted;
//   - precision is bounded with Clopper-Pearson 95% lower;
//   - missing provenance / malformed evidence / tampered fixture are typed
//     NODATA or RED, never a pass;
//   - include/import counts never enter the function precision denominator;
//   - the JSON report and its receipt are deterministic.
//
// Standalone main; links the existing library.

#include "cyber/semantic_edge_eval.hpp"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include "cyber/core.hpp"
#include "cyber/symbol_resolver.hpp"

using cyber::kg::Confidence;
using cyber::kg::EvaluatedSemanticEdge;
using cyber::kg::LabelledEdge;
using cyber::kg::ResolvedEdge;
using cyber::kg::SemanticCandidate;
using cyber::kg::SemanticEdgeBaseline;
using cyber::kg::SemanticEdgeRequest;
using cyber::kg::SemanticEdgeScope;
using cyber::kg::SemanticEdgeVerdict;
using cyber::kg::SemanticEvidenceClass;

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

bool near(double a, double b, double eps = 1e-6) { return std::fabs(a - b) < eps; }

std::string ev_sha(const std::string& text) { return cyber::core::sha256_hex(text); }

SemanticCandidate mk(const std::string& from,
                     const std::string& to,
                     SemanticEvidenceClass evidence,
                     const std::string& relation = "calls",
                     SemanticEdgeScope scope = SemanticEdgeScope::FunctionSemantic,
                     bool claimed = false,
                     const std::string& producer = "fixture") {
    SemanticCandidate c;
    c.from_uid = from;
    c.to_uid = to;
    c.relation = relation;
    c.scope = scope;
    c.evidence = evidence;
    c.producer = producer;
    c.basis = cyber::kg::semantic_evidence_class_name(evidence);
    c.claimed_resolved = claimed;
    if (evidence != SemanticEvidenceClass::None) {
        c.evidence_sha256 = ev_sha("evidence|" + from + "|" + to + "|" + c.basis);
    }
    return c;
}

LabelledEdge lab(const std::string& from, const std::string& to, bool truth) {
    LabelledEdge l;
    l.from_uid = from;
    l.to_uid = to;
    l.is_true_edge = truth;
    return l;
}

SemanticEdgeBaseline eval(std::vector<SemanticCandidate> candidates,
                          std::vector<LabelledEdge> labelled,
                          std::string expected_fixture = {}) {
    SemanticEdgeRequest req;
    req.candidates = std::move(candidates);
    req.labelled = std::move(labelled);
    req.expected_fixture_sha256 = std::move(expected_fixture);
    return cyber::kg::evaluate_semantic_edges(req);
}

const EvaluatedSemanticEdge* find_edge(const SemanticEdgeBaseline& b,
                                      const std::string& from,
                                      const std::string& to) {
    for (const auto& e : b.edges) {
        if (e.edge.from_uid == from && e.edge.to_uid == to) return &e;
    }
    return nullptr;
}

/* ------------------------------------------------------------------ tests - */

void test_name_only_never_resolved() {
    // Injected decoy: unique name only, but the producer claims it resolved.
    const auto b = eval({mk("fn_a", "fn_b", SemanticEvidenceClass::UniqueName,
                           "calls", SemanticEdgeScope::FunctionSemantic, true)},
                        {lab("fn_a", "fn_b", true)});
    const auto* e = find_edge(b, "fn_a", "fn_b");
    CHECK(e != nullptr, "edge present");
    if (e) {
        CHECK(e->verdict == SemanticEdgeVerdict::Red, "claimed name-only is RED");
        CHECK(e->state == "RED:semantic-edge-unearned", "typed unearned state");
        CHECK(!e->counted_precise, "never counted precise");
        CHECK(e->confidence == Confidence::Low, "LOW confidence");
    }
    CHECK(b.counts.unearned_resolved == 1, "one unearned claim");
    CHECK(b.counts.function_resolved == 0, "no resolved function edge");
    CHECK(b.state == "RED:semantic-edge-unearned", "baseline RED");
}

void test_name_only_is_low_proposal() {
    const auto b = eval({mk("fn_a", "fn_b", SemanticEvidenceClass::UniqueName)},
                        {lab("fn_a", "fn_b", true)});
    const auto* e = find_edge(b, "fn_a", "fn_b");
    CHECK(e && e->verdict == SemanticEdgeVerdict::ProposalLow, "LOW proposal");
    CHECK(e && e->state == "LOW:name-only", "typed LOW state");
    CHECK(b.counts.function_low == 1, "counted as low");
    CHECK(b.state == "NODATA:semantic-graph-empty", "no precise edge -> NODATA");
}

void test_evidence_backed_resolved_and_bounded() {
    const auto b = eval({mk("fn_a", "fn_b", SemanticEvidenceClass::LspDefinition)},
                        {lab("fn_a", "fn_b", true)});
    const auto* e = find_edge(b, "fn_a", "fn_b");
    CHECK(e && e->verdict == SemanticEdgeVerdict::Resolved, "resolved");
    CHECK(e && e->counted_precise, "counted precise");
    CHECK(e && e->confidence == Confidence::Exact, "EXACT for LSP");
    CHECK(b.counts.function_resolved == 1, "one resolved");
    CHECK(b.true_positives == 1 && b.false_positives == 0, "tp=1 fp=0");
    CHECK(near(b.precision, 1.0), "precision 1");
    // n=1 all-correct: 0.05^(1/1) = 0.05, far below the 0.99 bar.
    CHECK(near(b.precision_cp95_lower, 0.05), "cp95 = 0.05 at n=1");
    CHECK(b.state == "RED:semantic-edge-precision-below-0.99",
          "single edge cannot certify");
}

void test_three_hundred_edges_certify() {
    std::vector<SemanticCandidate> cands;
    std::vector<LabelledEdge> labels;
    cands.reserve(300);
    labels.reserve(300);
    for (int i = 0; i < 300; ++i) {
        const std::string from = "fn_from_" + std::to_string(i);
        const std::string to = "fn_to_" + std::to_string(i);
        cands.push_back(mk(from, to, SemanticEvidenceClass::CompileCommands));
        labels.push_back(lab(from, to, true));
    }
    const auto b = eval(cands, labels);
    CHECK(b.counts.function_resolved == 300, "300 resolved");
    CHECK(b.true_positives == 300 && b.false_positives == 0, "300 tp");
    CHECK(b.false_negatives == 0, "no fn");
    CHECK(near(b.precision, 1.0) && near(b.recall, 1.0), "precision/recall 1");
    CHECK(b.precision_cp95_lower >= 0.99, "cp95 >= 0.99");
    CHECK(near(b.precision_cp95_lower, std::pow(0.05, 1.0 / 300.0), 1e-6),
          "cp95 = 0.05^(1/300)");
    CHECK(b.state == "PASS:semantic-edge-precision-certified", "PASS");
    CHECK(b.ok(), "ok()");
}

void test_small_sample_cannot_certify() {
    std::vector<SemanticCandidate> cands;
    std::vector<LabelledEdge> labels;
    for (int i = 0; i < 10; ++i) {
        const std::string from = "fn_from_" + std::to_string(i);
        const std::string to = "fn_to_" + std::to_string(i);
        cands.push_back(mk(from, to, SemanticEvidenceClass::CallSite));
        labels.push_back(lab(from, to, true));
    }
    const auto b = eval(cands, labels);
    CHECK(b.precision_cp95_lower < 0.99, "bound below target");
    CHECK(near(b.precision_cp95_lower, std::pow(0.05, 1.0 / 10.0), 1e-6),
          "cp95 = 0.05^(1/10)");
    CHECK(b.state == "RED:semantic-edge-precision-below-0.99", "RED shortfall");
}

void test_provenance_missing_is_nodata() {
    auto c = mk("fn_a", "fn_b", SemanticEvidenceClass::CompileCommands);
    c.evidence_sha256.clear();
    const auto b = eval({c}, {lab("fn_a", "fn_b", true)});
    const auto* e = find_edge(b, "fn_a", "fn_b");
    CHECK(e && e->verdict == SemanticEdgeVerdict::NoData, "NODATA");
    CHECK(e && e->state == "NODATA:provenance-absent", "typed provenance state");
    CHECK(b.counts.provenance_rejected == 1, "counted provenance rejection");
    CHECK(b.counts.function_resolved == 0, "never resolved");
    CHECK(b.state == "NODATA:semantic-graph-empty", "no graph");
}

void test_invalid_evidence_sha_is_red() {
    auto c = mk("fn_a", "fn_b", SemanticEvidenceClass::LspDefinition);
    c.evidence_sha256 = std::string(64, 'z'); // not hex
    const auto b = eval({c}, {lab("fn_a", "fn_b", true)});
    const auto* e = find_edge(b, "fn_a", "fn_b");
    CHECK(e && e->verdict == SemanticEdgeVerdict::Red, "RED");
    CHECK(e && e->state == "RED:evidence-sha-invalid", "typed invalid state");
    CHECK(b.counts.function_red == 1, "counted red");
    CHECK(b.state == "RED:evidence-sha-invalid", "baseline RED");
}

void test_empty_graph_is_typed() {
    const auto b = eval({}, {});
    CHECK(b.state == "NODATA:semantic-graph-empty", "empty -> semantic-graph-empty");
    CHECK(b.precision_state == "NODATA:semantic-graph-empty", "precision NODATA");
    CHECK(b.receipt_sha256.size() == 64, "receipt still emitted");
}

void test_no_labelled_set_is_typed() {
    const auto b = eval({mk("fn_a", "fn_b", SemanticEvidenceClass::LspReference)}, {});
    CHECK(b.counts.function_resolved == 1, "resolved");
    CHECK(b.state == "NODATA:no-labelled-edge-set", "no labels -> NODATA");
    CHECK(b.precision_state == "NODATA:no-labelled-edge-set", "precision NODATA");
}

void test_include_edges_are_separate() {
    // Path resolution is legitimate file-level evidence; a unique name is not.
    auto inc1 = mk("unit_a", "unit_b", SemanticEvidenceClass::PathHeuristic,
                   "includes", SemanticEdgeScope::FileInclude);
    auto inc2 = mk("unit_a", "unit_c", SemanticEvidenceClass::CompileCommands,
                   "imports", SemanticEdgeScope::FileInclude);
    auto inc_name = mk("unit_a", "unit_d", SemanticEvidenceClass::UniqueName,
                       "includes", SemanticEdgeScope::FileInclude);
    const auto fn = mk("fn_a", "fn_b", SemanticEvidenceClass::LspDefinition);
    const auto b = eval({inc1, inc2, inc_name, fn}, {lab("fn_a", "fn_b", true)});
    CHECK(b.counts.file_include_candidates == 3, "3 include candidates");
    CHECK(b.counts.file_include_resolved == 2, "2 include edges resolved");
    CHECK(b.counts.file_include_low == 1, "name-only include is LOW");
    CHECK(b.counts.function_candidates == 1, "1 function candidate");
    CHECK(b.counts.function_resolved == 1, "1 function edge");
    CHECK(b.counts.function_resolved_pairs == 1, "denominator is function-only");
    CHECK(b.true_positives == 1, "include edges never enter precision");
}

void test_structural_is_proposal_not_precise() {
    const auto b = eval({mk("fn_a", "fn_b", SemanticEvidenceClass::DeclaredDependency,
                            "calls", SemanticEdgeScope::FunctionSemantic, true)},
                        {lab("fn_a", "fn_b", true)});
    const auto* e = find_edge(b, "fn_a", "fn_b");
    CHECK(e && e->verdict == SemanticEdgeVerdict::Proposal, "proposal");
    CHECK(e && !e->counted_precise, "not precise");
    CHECK(e && e->confidence == Confidence::High, "HIGH");
    CHECK(b.counts.demoted_claims == 1, "claim demoted");
    CHECK(b.counts.function_resolved == 0, "not resolved");
    CHECK(b.state == "NODATA:semantic-graph-empty", "no precise graph");
}

void test_receipt_deterministic_and_tamper_evident() {
    std::vector<SemanticCandidate> cands = {
        mk("fn_a", "fn_b", SemanticEvidenceClass::LspDefinition),
        mk("fn_c", "fn_d", SemanticEvidenceClass::CompileCommands),
        mk("fn_e", "fn_f", SemanticEvidenceClass::UniqueName),
    };
    std::vector<LabelledEdge> labels = {lab("fn_a", "fn_b", true),
                                       lab("fn_c", "fn_d", true),
                                       lab("fn_e", "fn_f", false)};
    const auto first = eval(cands, labels);
    const auto second = eval(cands, labels);
    CHECK(first.report_json == second.report_json, "JSON deterministic");
    CHECK(first.receipt_sha256 == second.receipt_sha256, "receipt deterministic");
    CHECK(cyber::kg::verify_semantic_edge_receipt(first.report_json), "receipt verifies");

    // Change one input field -> different fixture and receipt.
    cands[0].basis = "tampered-basis";
    const auto changed = eval(cands, labels);
    CHECK(changed.fixture_sha256 != first.fixture_sha256, "fixture digest changes");
    CHECK(changed.receipt_sha256 != first.receipt_sha256, "receipt changes");

    // Edit the report body -> verification fails.
    std::string tampered = first.report_json;
    const auto pos = tampered.find("\"state\":\"");
    CHECK(pos != std::string::npos, "state field present");
    if (pos != std::string::npos) tampered.replace(pos + 9, 5, "XXXXX");
    CHECK(!cyber::kg::verify_semantic_edge_receipt(tampered), "tamper detected");
}

void test_fixture_digest_order_independent_and_checked() {
    const auto a = mk("fn_a", "fn_b", SemanticEvidenceClass::LspDefinition);
    const auto b = mk("fn_c", "fn_d", SemanticEvidenceClass::CompileCommands);
    const auto l1 = lab("fn_a", "fn_b", true);
    const auto l2 = lab("fn_c", "fn_d", false);
    const std::string d1 = cyber::kg::semantic_fixture_sha256({a, b}, {l1, l2});
    const std::string d2 = cyber::kg::semantic_fixture_sha256({b, a}, {l2, l1});
    CHECK(d1 == d2, "order independent");
    CHECK(d1.size() == 64, "64-hex digest");

    const auto good = eval({a, b}, {l1, l2}, d1);
    CHECK(good.state != "RED:fixture-tampered", "matching digest accepted");

    const auto bad = eval({a, b}, {l1, l2}, std::string(64, 'a'));
    CHECK(bad.state == "RED:fixture-tampered", "mismatch -> RED tampered");
    CHECK(bad.verdict == "NODATA:fixture-tampered", "typed verdict");
}

void test_conflicting_labels_are_red() {
    const auto b = eval({mk("fn_a", "fn_b", SemanticEvidenceClass::LspDefinition)},
                        {lab("fn_a", "fn_b", true), lab("fn_a", "fn_b", false)});
    CHECK(b.state == "RED:labelled-set-conflict", "conflict RED");
    CHECK(b.verdict == "RED:labelled-set-conflict", "typed verdict");
}

void test_empty_identity_is_nodata() {
    auto c = mk("", "fn_b", SemanticEvidenceClass::LspDefinition);
    const auto b = eval({c}, {});
    const auto* e = find_edge(b, "", "fn_b");
    CHECK(e && e->state == "NODATA:edge-identity-empty", "typed identity NODATA");
    CHECK(b.counts.function_nodata == 1, "counted nodata");
}

void test_clopper_pearson_values() {
    CHECK(near(cyber::kg::semantic_clopper_pearson_lower(0, 10), 0.0), "k=0 -> 0");
    CHECK(near(cyber::kg::semantic_clopper_pearson_lower(5, 0), 0.0), "n=0 -> 0");
    CHECK(near(cyber::kg::semantic_clopper_pearson_lower(10, 10),
               std::pow(0.05, 1.0 / 10.0)),
          "all-success closed form");
    const double cp = cyber::kg::semantic_clopper_pearson_lower(298, 300);
    CHECK(near(cp, 0.979163769, 1e-6), "2 misses -> cp95 ~ 0.979164");
    CHECK(cp < 0.99, "2 misses cannot certify");
    CHECK(near(cyber::kg::semantic_clopper_pearson_lower(299, 300),
               0.984285445, 1e-6),
          "1 miss -> cp95 ~ 0.984285");
}

void test_resolver_adapter() {
    ResolvedEdge exact;
    exact.from_uid = "fn_a";
    exact.to_uid = "fn_b";
    exact.relation = "calls";
    exact.confidence = Confidence::Exact;
    exact.evidence = "lsp-definition usr:c:@F@fn_b";
    const auto c = cyber::kg::semantic_candidate_from_resolved(exact);
    CHECK(c.evidence == SemanticEvidenceClass::LspDefinition, "Exact+lsp is precise");
    CHECK(c.claimed_resolved, "claim recorded");
    CHECK(c.evidence_sha256.size() == 64, "evidence digest bound");

    ResolvedEdge low;
    low.from_uid = "fn_a";
    low.to_uid = "fn_c";
    low.relation = "calls";
    low.confidence = Confidence::Low;
    low.evidence = "unique qname in dependency";
    const auto c2 = cyber::kg::semantic_candidate_from_resolved(low);
    CHECK(c2.evidence == SemanticEvidenceClass::UniqueName, "Low is name-only");
    CHECK(!cyber::kg::evidence_backed(c2.evidence), "not evidence-backed");

    ResolvedEdge nodata;
    nodata.from_uid = "fn_a";
    nodata.to_uid = "fn_d";
    nodata.confidence = Confidence::NoData;
    nodata.evidence = "ambiguous";
    const auto c3 = cyber::kg::semantic_candidate_from_resolved(nodata);
    CHECK(c3.evidence == SemanticEvidenceClass::None, "NoData is no evidence");
}

void test_workspace_adapter() {
    const auto inc = cyber::kg::semantic_candidate_from_workspace(
        "unit_a", "unit_b", "includes", Confidence::High, "#include \"b.hpp\"");
    CHECK(inc.scope == SemanticEdgeScope::FileInclude, "include is file scope");
    CHECK(inc.evidence == SemanticEvidenceClass::PathHeuristic, "path evidence");
    CHECK(inc.evidence_sha256.size() == 64, "digest bound");

    const auto call = cyber::kg::semantic_candidate_from_workspace(
        "fn_a", "fn_b", "calls", Confidence::Low, "unique name");
    CHECK(call.scope == SemanticEdgeScope::FunctionSemantic, "call is function scope");
    CHECK(call.evidence == SemanticEvidenceClass::UniqueName, "name-only");
}

} // namespace

int main() {
    /* Plan 15 canonical cut-wire mode: the mutation harness rebuilds the
     * semantic-edge evaluator with its weak-evidence guard disabled and runs
     * this keyed fixture.  A surviving name-only claim must be reported as
     * RED by the intact production path; the cut leg must fail with the same
     * canonical token. */
    if (const char* cut = std::getenv("CYBER_CUTWIRE_CUT")) {
        if (std::string(cut) == "CW_M_SEMANTIC_EDGE_UNEVIDENCED") {
            const auto baseline =
                eval({mk("fn_a", "fn_b", SemanticEvidenceClass::UniqueName,
                         "calls", SemanticEdgeScope::FunctionSemantic, true)},
                     {lab("fn_a", "fn_b", true)});
            if (baseline.state != "RED:semantic-edge-unearned") {
                std::cout << "RED:CW_M_SEMANTIC_EDGE_UNEVIDENCED:"
                          << baseline.state << "\n";
                return 1;
            }
            std::cout << "CW_M_SEMANTIC_EDGE_UNEVIDENCED: weak claimed edge rejected\n";
            return 0;
        }
        std::cout << "NODATA:CW_CUT_UNKNOWN:" << cut << "\n";
        return 0;
    }

    test_name_only_never_resolved();
    test_name_only_is_low_proposal();
    test_evidence_backed_resolved_and_bounded();
    test_three_hundred_edges_certify();
    test_small_sample_cannot_certify();
    test_provenance_missing_is_nodata();
    test_invalid_evidence_sha_is_red();
    test_empty_graph_is_typed();
    test_no_labelled_set_is_typed();
    test_include_edges_are_separate();
    test_structural_is_proposal_not_precise();
    test_receipt_deterministic_and_tamper_evident();
    test_fixture_digest_order_independent_and_checked();
    test_conflicting_labels_are_red();
    test_empty_identity_is_nodata();
    test_clopper_pearson_values();
    test_resolver_adapter();
    test_workspace_adapter();

    if (g_failed != 0) {
        std::cerr << g_failed << " check(s) failed\n";
        return 1;
    }
    std::cout << "semantic_edge_eval: all checks passed\n";
    return 0;
}
