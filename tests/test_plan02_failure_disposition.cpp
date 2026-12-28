/* Plan 02 §23/§24 - FailureDisposition + NarrativeDecomposition tests.
 *
 * Covers: total classification matrix, no-derived-path and unreceipted
 * cut-wires, class mislabel rejection, determinism, baseline-chain replay and
 * gap detection, narrative traceability / typed NODATA for missing evidence,
 * anchor tamper rejection, ambiguity handling, and the production call paths
 * (dispatch_workflow + execute/prepare_cognitive_turn).
 */

#include "cyber/failure_disposition.hpp"
#include "cyber/workflow_engine.hpp"

#include <algorithm>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace cyber::control;

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                        \
    do {                                                                        \
        if (!(cond)) {                                                          \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << msg \
                      << "\n";                                                  \
            return false;                                                       \
        }                                                                       \
    } while (0)

void run_test(const char* name, bool (*fn)()) {
    if (fn()) {
        std::cout << "[PASS] " << name << "\n";
        ++g_passed;
    } else {
        std::cerr << "[FAIL] " << name << "\n";
        ++g_failed;
    }
}

bool is_sha256_hex(const std::string& s) {
    if (s.size() != 64u) return false;
    for (const char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

FailureDispositionInput sample_input(std::string verdict,
                                     std::string evidence = "evidence:sample") {
    FailureDispositionInput in;
    in.source_receipt_sha = "receipt:sha256:" + std::string(64, 'a');
    in.verdict = std::move(verdict);
    in.evidence = std::move(evidence);
    return in;
}

bool test_classification_matrix() {
    struct Case {
        const char* verdict;
        FailureClass expected;
    };
    const Case cases[] = {
        {"RED:compile-failed", FailureClass::Compile},
        {"RED:splice-reject", FailureClass::Splice},
        {"RED:mutation-survivors", FailureClass::Mutation},
        {"RED:tost-not-non-inferior", FailureClass::Tost},
        {"RED:rights-quarantined", FailureClass::Rights},
        {"RED:control-held", FailureClass::ControlHeld},
        {"RED:control-gate-held", FailureClass::ControlHeld},
        {"RED:control_gate_held", FailureClass::ControlHeld},
        {"RED:landlock-oracle-ro", FailureClass::Rights},
        {"RED:invalid_ast_hole_splice", FailureClass::Splice},
        {"NODATA:self_grading", FailureClass::AuthorityDenied},
        {"NODATA:bad_alloc", FailureClass::Exception},
        {"NODATA:no-oracle:foo", FailureClass::MissingData},
        {"NODATA:not-supplied", FailureClass::MissingData},
        {"RED:undefined reference to foo", FailureClass::Compile},
        {"RED:watchdog-exception", FailureClass::Exception},
        {"NODATA:authority-denied", FailureClass::AuthorityDenied},
        {"NODATA:budget-exhausted", FailureClass::BudgetExhausted},
        {"NODATA:missing-evidence", FailureClass::MissingData},
        {"NODATA:unwired-loop", FailureClass::MissingData},
        {"RED:something-novel", FailureClass::Unclassified},
        {"NODATA:something-novel", FailureClass::MissingData},
    };
    for (const Case& c : cases) {
        CHECK(classify_failure(c.verdict) == c.expected,
              std::string("classify ") + c.verdict);
    }
    /* Evidence participates in classification. */
    CHECK(classify_failure("RED:gate", "-Werror build failed") ==
              FailureClass::Compile,
          "evidence hint classifies a generic RED as compile");
    CHECK(classify_failure("NODATA:gate", "lyapunov decrease violated") ==
              FailureClass::ControlHeld,
          "evidence hint classifies as control-held");
    /* Totality: every named class round-trips and no verdict yields Count. */
    for (uint8_t i = 0; i < static_cast<uint8_t>(FailureClass::Count); ++i) {
        const auto klass = static_cast<FailureClass>(i);
        const auto parsed = parse_failure_class(failure_class_name(klass));
        CHECK(parsed.has_value() && *parsed == klass, "class name round-trip");
    }
    CHECK(!parse_failure_class("not-a-class").has_value(), "unknown class rejected");
    CHECK(is_non_sealed_verdict("RED:x") && is_non_sealed_verdict("NODATA:x"),
          "non-sealed verdicts recognised");
    CHECK(!is_non_sealed_verdict("OK"), "OK is sealed");
    return true;
}

bool test_disposition_valid_and_deterministic() {
    const FailureDispositionInput in = sample_input("NODATA:epistemic-no-evidence");
    const FailureDisposition a = make_failure_disposition(in);
    const FailureDisposition b = make_failure_disposition(in);
    std::string reason;
    CHECK(validate_failure_disposition(a, &reason), reason);
    CHECK(verify_failure_disposition(a), "seal verifies");
    CHECK(is_sha256_hex(a.disposition_receipt_sha), "sha256 seal");
    CHECK(!a.candidate_paths.empty(), "derived paths non-empty");
    CHECK(!a.chosen_experiments.empty(), "at least one path enqueued");
    CHECK(a.baseline_parent != a.baseline_child, "baseline advances");
    CHECK(failure_disposition_to_json(a) == failure_disposition_to_json(b),
          "identical input -> identical JSON");
    CHECK(a.disposition_receipt_sha == b.disposition_receipt_sha,
          "identical input -> identical seal");

    FailureDispositionInput other = in;
    other.evidence = "evidence:different";
    const FailureDisposition c = make_failure_disposition(other);
    CHECK(c.failure_id != a.failure_id, "different evidence -> different id");
    CHECK(c.disposition_receipt_sha != a.disposition_receipt_sha,
          "different evidence -> different seal");

    const std::string json = failure_disposition_to_json(a);
    CHECK(json.front() == '{' && json.back() == '}', "JSON object");
    CHECK(json.find("\"class\":\"missing-data\"") != std::string::npos,
          "class recorded");
    CHECK(json.find(a.disposition_receipt_sha) != std::string::npos,
          "seal recorded in JSON");
    return true;
}

bool test_disposition_cut_wires() {
    const FailureDisposition base = make_failure_disposition(
        sample_input("RED:tost-not-non-inferior", "paired TOST underpowered"));
    std::string reason;

    FailureDisposition no_path = base;
    no_path.candidate_paths.clear();
    no_path.chosen_experiments.clear();
    CHECK(!validate_failure_disposition(no_path, &reason), "no path rejected");
    CHECK(reason.rfind(std::string(kCwFailureNoPath), 0) == 0,
          "CW_A02_FAILURE_NO_PATH");

    FailureDisposition nothing_chosen = base;
    nothing_chosen.chosen_experiments.clear();
    CHECK(!validate_failure_disposition(nothing_chosen, &reason),
          "underived failure rejected");
    CHECK(reason.rfind(std::string(kCwFailureNoPath), 0) == 0,
          "no enqueued path");

    FailureDisposition no_receipt = base;
    no_receipt.source_receipt_sha.clear();
    CHECK(!validate_failure_disposition(no_receipt, &reason),
          "missing source receipt rejected");
    CHECK(reason.rfind(std::string(kCwFailureDispositionUnreceipted), 0) == 0,
          "CW_A02_FAILURE_DISPOSITION_UNRECEIPTED");

    FailureDisposition unsealed = base;
    unsealed.disposition_receipt_sha.clear();
    CHECK(!validate_failure_disposition(unsealed, &reason), "unsealed rejected");
    CHECK(reason.rfind(std::string(kCwFailureDispositionUnreceipted), 0) == 0,
          "unsealed is unreceipted");

    FailureDisposition tampered = base;
    tampered.evidence += "-tampered";
    CHECK(!verify_failure_disposition(tampered), "tampered evidence fails seal");
    CHECK(!validate_failure_disposition(tampered, &reason),
          "tampered disposition rejected");

    FailureDisposition mislabeled = base;
    mislabeled.klass = FailureClass::Compile;
    mislabeled.disposition_receipt_sha = compute_failure_disposition_sha256(mislabeled);
    CHECK(!validate_failure_disposition(mislabeled, &reason),
          "mislabeled class rejected even when resealed");
    CHECK(reason.rfind(std::string(kCwFailureClassMislabeled), 0) == 0,
          "CW_A02_FAILURE_CLASS_MISLABELED");

    FailureDisposition sealed_pass = base;
    sealed_pass.verdict = "OK";
    CHECK(!validate_failure_disposition(sealed_pass, &reason),
          "a sealed verdict cannot carry a failure disposition");
    return true;
}

bool test_unclassified_needs_audit() {
    FailureDisposition d =
        make_failure_disposition(sample_input("RED:unknown-novel-failure"));
    CHECK(d.klass == FailureClass::Unclassified, "unclassifiable stays unclassified");
    CHECK(std::any_of(d.candidate_paths.begin(), d.candidate_paths.end(),
                      [](const DerivationPath& p) {
                          return p.op == DerivationOperator::Audit;
                      }),
          "default derivation includes audit");
    std::string reason;
    CHECK(validate_failure_disposition(d, &reason), reason);

    /* Replace the audit path with a repair path: no longer admissible. */
    d.candidate_paths[0].op = DerivationOperator::Repair;
    d.candidate_paths[0].expected_receipt = "receipt:repair";
    d.chosen_experiments = {d.candidate_paths[0].target_work_item};
    d.baseline_child = compute_baseline_child(d.baseline_parent, d);
    CHECK(!validate_failure_disposition(d, &reason),
          "unclassified without audit is rejected");
    CHECK(reason.rfind(std::string(kCwFailureClassMislabeled), 0) == 0,
          "audit requirement is the mislabel cut-wire");
    return true;
}

bool test_baseline_chain() {
    FailureDispositionInput i1 = sample_input("NODATA:first", "e1");
    FailureDisposition d1 = make_failure_disposition(i1);

    FailureDispositionInput i2 = sample_input("RED:second", "e2");
    i2.baseline_parent = d1.baseline_child;
    FailureDisposition d2 = make_failure_disposition(i2);

    FailureDispositionInput i3 = sample_input("NODATA:third", "e3");
    i3.baseline_parent = d2.baseline_child;
    FailureDisposition d3 = make_failure_disposition(i3);

    const std::vector<FailureDisposition> chain = {d1, d2, d3};
    std::string reason;
    CHECK(replay_baseline_chain(chain, &reason), reason);
    CHECK(d1.baseline_child != d2.baseline_child &&
              d2.baseline_child != d3.baseline_child,
          "every baseline is distinct");

    std::vector<FailureDisposition> gap = chain;
    gap[1].baseline_parent = "baseline:dropped";
    CHECK(!replay_baseline_chain(gap, &reason), "dropped parent is detected");
    CHECK(reason.rfind(std::string(kCwBaselineChainBroken), 0) == 0,
          "CW_A02_BASELINE_CHAIN_BROKEN");

    CHECK(!replay_baseline_chain({}, &reason), "empty chain is not replayable");
    return true;
}

bool test_narrative_traceability() {
    const std::string narrative = "Step one failed. Step two is open.";
    const std::vector<NarrativeAnchor> anchors = {
        make_narrative_anchor(narrative, 0, 16, "receipt:abc123"),
    };
    const NarrativeDecomposition d = decompose_narrative(narrative, anchors);
    CHECK(d.claims.size() == 2, "two claim spans");
    CHECK(d.anchored_claims == 1, "only the covered span is anchored");
    CHECK(d.open_claims == 1, "open span is counted");
    CHECK(!d.all_claims_traceable, "open span means not all traceable");
    CHECK(d.claims[0].anchored && d.claims[0].status == "FACT",
          "anchored claim is FACT");
    CHECK(d.claims[0].evidence_ref == "receipt:abc123", "evidence ref carried");
    CHECK(!d.claims[1].anchored && d.claims[1].status == "NODATA:unanchored",
          "unanchored claim is typed NODATA, never FACT");
    CHECK(d.verdict == "NODATA:open-claims:1", "open spans reported, not done");
    CHECK(verify_narrative_decomposition(d), "decomposition self-verifies");

    /* Every claim anchored -> OK only then. */
    const std::string full = "Only one claim.";
    const std::vector<NarrativeAnchor> full_anchor = {
        make_narrative_anchor(full, 0, full.size(), "receipt:full"),
    };
    const NarrativeDecomposition ok = decompose_narrative(full, full_anchor);
    CHECK(ok.verdict == "OK" && ok.all_claims_traceable,
          "fully anchored narrative is OK");
    CHECK(verify_narrative_decomposition(ok), "OK decomposition verifies");

    /* No anchors: never a bare pass. */
    const NarrativeDecomposition bare = decompose_narrative(narrative, {});
    CHECK(bare.verdict.rfind("NODATA:", 0) == 0 && bare.verdict != "OK",
          "no anchors never yields OK");
    CHECK(bare.open_claims == bare.claims.size(), "all spans open");

    const NarrativeDecomposition empty = decompose_narrative("", {});
    CHECK(empty.verdict == "NODATA:empty-narrative", "empty narrative typed");
    return true;
}

bool test_narrative_tamper() {
    const std::string narrative = "Claim to anchor.";
    const std::vector<NarrativeAnchor> anchors = {
        make_narrative_anchor(narrative, 0, narrative.size(), "receipt:ok"),
    };
    const NarrativeDecomposition good = decompose_narrative(narrative, anchors);
    CHECK(good.verdict == "OK", "baseline good decomposition");

    /* Anchor built for one span, applied to a different same-length span. */
    const std::string shifted = "Xlaim to anchor.";
    const NarrativeDecomposition mismatched =
        decompose_narrative(shifted, anchors);
    CHECK(mismatched.rejected_anchors.size() == 1, "mismatched anchor rejected");
    CHECK(mismatched.rejected_anchors[0].rfind("RED:anchor-span-mismatch", 0) == 0,
          "anchor mismatch is RED");
    CHECK(mismatched.open_claims == mismatched.claims.size(),
          "rejected anchor leaves spans open");

    /* Tamper the narrative after decomposition: span hashes no longer match. */
    NarrativeDecomposition tampered = good;
    tampered.narrative = "Tampered narrative.";
    CHECK(!verify_narrative_decomposition(tampered),
          "narrative tamper fails verification");

    /* Tamper a claim status: an unanchored span can never become FACT. */
    NarrativeDecomposition liar = good;
    liar.claims[0].anchored = false;
    liar.claims[0].status = "FACT";
    CHECK(!verify_narrative_decomposition(liar), "bare FACT without anchor fails");

    /* An anchor with no evidence ref is rejected, never silently used. */
    NarrativeAnchor no_ref = make_narrative_anchor(narrative, 0, narrative.size(), "");
    const NarrativeDecomposition no_ref_d = decompose_narrative(narrative, {no_ref});
    CHECK(no_ref_d.rejected_anchors.size() == 1 &&
              no_ref_d.rejected_anchors[0].rfind("NODATA:anchor-no-evidence", 0) == 0,
          "anchor without evidence is typed NODATA");
    return true;
}

bool test_intent_slots() {
    const std::vector<IntentSlot> inferred = infer_intent_slots(
        "Fix `src/control/workflow_engine.cpp` so the loop is honest.");
    std::string reason;
    for (const IntentSlot& s : inferred) {
        CHECK(validate_intent_slot(s, &reason), reason);
    }
    const auto subject = std::find_if(
        inferred.begin(), inferred.end(),
        [](const IntentSlot& s) { return s.name == "subject"; });
    CHECK(subject != inferred.end() && subject->state == SlotState::Value,
          "explicit file token grounds the subject");
    CHECK(subject->value.find("workflow_engine.cpp") != std::string::npos,
          "subject value is the narrative token");
    const auto rights = std::find_if(
        inferred.begin(), inferred.end(),
        [](const IntentSlot& s) { return s.name == "rights"; });
    CHECK(rights != inferred.end() && rights->state == SlotState::Unknown &&
              !rights->assumption.empty(),
          "rights is default-deny with a recorded assumption, never guessed");

    IntentSlot fabricated;
    fabricated.name = "scope";
    fabricated.state = SlotState::Value;
    fabricated.value = "whole system";
    fabricated.from_narrative = false;
    CHECK(!validate_intent_slot(fabricated, &reason), "fabricated slot rejected");
    CHECK(reason.rfind(std::string(kCwIntentSlotFabricated), 0) == 0,
          "CW_A02_INTENT_SLOT_FABRICATED");

    IntentSlot silent_ambiguity;
    silent_ambiguity.name = "subject";
    silent_ambiguity.state = SlotState::Ambiguous;
    silent_ambiguity.value = "picked one";
    CHECK(!validate_intent_slot(silent_ambiguity, &reason),
          "silently resolved ambiguity rejected");
    CHECK(reason.rfind(std::string(kCwAmbiguityUnresolved), 0) == 0,
          "CW_A02_AMBIGUITY_UNRESOLVED");

    IntentSlot unknown_with_value;
    unknown_with_value.name = "what";
    unknown_with_value.state = SlotState::Unknown;
    unknown_with_value.value = "sneaky";
    CHECK(!validate_intent_slot(unknown_with_value, &reason),
          "unknown slot holding a value rejected");

    IntentSlot ambiguous_ok;
    ambiguous_ok.name = "subject";
    ambiguous_ok.state = SlotState::Ambiguous;
    ambiguous_ok.candidates = {"a.hpp", "b.hpp"};
    ambiguous_ok.question = "which file: a.hpp or b.hpp?";
    CHECK(validate_intent_slot(ambiguous_ok, &reason),
          "ambiguity with candidates is admissible");
    return true;
}

bool test_loop_status() {
    CHECK(classify_loop_execution(1) == "single-shot", "one loop is wired");
    CHECK(classify_loop_execution(2) == "NODATA:unwired-loop",
          "two loops are unwired");
    CHECK(classify_loop_execution(4) == "NODATA:unwired-loop",
          "four loops are unwired");
    CHECK(std::string(kCwUnwiredLoop) == "CW_A02_UNWIRED_LOOP",
          "cut-wire token is typed");
    return true;
}

bool test_production_workflow_path() {
    cyber::workflow::WorkflowRequest req;
    req.id = cyber::workflow::WorkflowId::W01_EpistemicSynthesis;
    req.w01.query = "status?";
    const auto failed = cyber::workflow::dispatch_workflow(req);
    CHECK(!failed.ok, "no-evidence W-01 fails closed");
    CHECK(failed.verdict == "NODATA:epistemic-no-evidence", "typed failure");
    CHECK(!failed.failure_disposition_json.empty(),
          "production dispatch attaches a disposition");
    CHECK(is_sha256_hex(failed.failure_disposition_sha256),
          "disposition seal is sha256");
    CHECK(failed.failure_disposition_json.find(failed.failure_disposition_sha256) !=
              std::string::npos,
          "JSON carries the seal");
    CHECK(failed.failure_disposition_json.find(
              "\"verdict\":\"NODATA:epistemic-no-evidence\"") != std::string::npos,
          "disposition records the verdict");
    CHECK(failed.failure_disposition_json.find("\"candidate_paths\":[{\"operator\":") !=
              std::string::npos,
          "disposition carries derived paths");
    CHECK(!failed.narrative_decomposition_json.empty(),
          "production dispatch attaches a narrative decomposition");
    CHECK(failed.narrative_verdict.rfind("NODATA:", 0) == 0,
          "open narrative spans are NODATA");
    CHECK(failed.narrative_decomposition_json.find("\"status\":\"FACT\"") !=
              std::string::npos,
          "verdict span is anchored to the receipt");
    CHECK(cyber::workflow::verify_workflow_receipt(failed),
          "additive artifacts keep the receipt seal valid");

    /* Sealed workflows carry no failure artifacts. */
    cyber::workflow::WorkflowRequest ok_req;
    ok_req.id = cyber::workflow::WorkflowId::W01_EpistemicSynthesis;
    ok_req.w01.query = "status?";
    ok_req.w01.claims = {{"verified", true, "MAG:n1", false}};
    ok_req.w01.synthesize = [](std::string_view, const std::vector<std::string>&) {
        return std::string("answer");
    };
    const auto ok = cyber::workflow::dispatch_workflow(ok_req);
    CHECK(ok.ok && ok.verdict == "OK", "valid W-01 passes");
    CHECK(ok.failure_disposition_json.empty() &&
              ok.narrative_decomposition_json.empty(),
          "sealed workflow emits no failure artifacts");

    /* Direct attach is idempotent and only acts on non-sealed receipts. */
    auto direct = failed;
    const std::string before = direct.failure_disposition_json;
    cyber::workflow::attach_workflow_failure_artifacts(direct, direct.receipt_sha256);
    CHECK(direct.failure_disposition_json == before, "attach is deterministic");
    auto sealed = ok;
    cyber::workflow::attach_workflow_failure_artifacts(sealed, sealed.receipt_sha256);
    CHECK(sealed.failure_disposition_json.empty(), "attach no-ops on sealed");
    return true;
}

bool test_production_turn_path() {
    CognitiveTurnRequest req;
    req.user_query = "Explain the failure disposition wiring for the control plane";
    req.session_id = "r44-plan02-test";
    req.enable_long_horizon_ledger = false;
    const CognitiveTurnResult out = execute_cognitive_turn(
        req, [](std::string_view, std::string_view) {
            return std::string("NODATA:leaf-synthetic-failure");
        });
    CHECK(out.final_reply == "NODATA:leaf-synthetic-failure",
          "leaf failure is preserved verbatim");
    CHECK(!out.failure_disposition_json.empty(),
          "production turn attaches a disposition");
    CHECK(is_sha256_hex(out.failure_disposition_sha256),
          "turn disposition seal is sha256");
    CHECK(out.failure_disposition_json.find(
              "\"verdict\":\"NODATA:leaf-synthetic-failure\"") != std::string::npos,
          "turn disposition records the verdict");
    CHECK(!out.narrative_decomposition_json.empty(),
          "production turn attaches a narrative decomposition");
    CHECK(out.narrative_verdict.rfind("NODATA:", 0) == 0,
          "turn narrative never bare-passes");
    CHECK(out.narrative_decomposition_json.find("\"status\":\"NODATA:unanchored\"") !=
              std::string::npos,
          "unanchored turn spans are typed NODATA");
    CHECK(out.narrative_decomposition_json.find("\"anchored\":true") !=
              std::string::npos,
          "verdict span is anchored");

    /* A missing leaf callback is also a dispositioned failure. */
    const CognitiveTurnResult no_leaf = execute_cognitive_turn(req, {});
    CHECK(no_leaf.final_reply == "NODATA:leaf-callback-absent",
          "absent leaf is typed");
    CHECK(!no_leaf.failure_disposition_json.empty(),
          "absent leaf still gets a disposition");

    /* Multi-file ABI conflict drives the mobilizer loop budget above 1; the
     * production path must say the loop is unwired, never silently succeed. */
    CognitiveTurnRequest loop_req;
    loop_req.user_query =
        "Resolve the multi-file ABI inconsistency in shared_symbol across these headers";
    loop_req.raw_context =
        "// file: a.hpp\nint shared_symbol(int x);\n"
        "// file: b.hpp\ndouble shared_symbol(double y);\n";
    loop_req.model_context_window = 8192;
    loop_req.compact_small_model = false; /* no interactive dampening of the loop score */
    loop_req.enable_long_horizon_ledger = false;
    const CognitiveTurnResult loop_out = prepare_cognitive_turn(loop_req);
    CHECK(loop_out.loop_execution_status ==
              classify_loop_execution(loop_out.recommended_loop_depth),
          "loop status is derived from the recommended depth");
    CHECK(loop_out.recommended_loop_depth >= 2,
          "conflicting multi-file context recommends more than one loop");
    CHECK(loop_out.loop_execution_status == "NODATA:unwired-loop",
          "unwired loop is typed NODATA, not silent success");
    return true;
}

} // namespace

int main() {
    run_test("failure classification matrix", test_classification_matrix);
    run_test("disposition valid + deterministic", test_disposition_valid_and_deterministic);
    run_test("disposition cut-wires", test_disposition_cut_wires);
    run_test("unclassified requires audit", test_unclassified_needs_audit);
    run_test("baseline chain replay", test_baseline_chain);
    run_test("narrative traceability", test_narrative_traceability);
    run_test("narrative tamper rejection", test_narrative_tamper);
    run_test("intent slot ambiguity", test_intent_slots);
    run_test("loop execution status", test_loop_status);
    run_test("production workflow path", test_production_workflow_path);
    run_test("production cognitive turn path", test_production_turn_path);

    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
