#include "cyber/knowledge_mobilizer.hpp"

#include "cyber/core.hpp"

#include <cmath>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
}

void test_taxonomy_and_planner_parity() {
    using namespace cyber::mobilize;

    for (uint8_t i = 0; i < static_cast<uint8_t>(FailureClass::Count); ++i) {
        const auto fc = static_cast<FailureClass>(i);
        const std::string name = failure_class_name(fc);
        check(!name.empty() && name != "unknown", "every failure class has a name");
        const MobilizationPlan p = plan_mobilization(fc, "foo invariants hold", false, 4);
        check(p.failure_class == fc, "plan echoes failure class");
        check(!p.rationale.empty(), "plan carries rationale");
    }

    /* ModeCollapse activates VS k-slots + CoDa; local vs cloud parity flips. */
    const MobilizationPlan local_p =
        plan_mobilization(FailureClass::ModeCollapse, "design choice", true, 5);
    const MobilizationPlan cloud_p =
        plan_mobilization(FailureClass::ModeCollapse, "design choice", false, 5);
    check(local_p.verbalized_sampling.enabled && local_p.verbalized_sampling.k_slots == 5 &&
              local_p.verbalized_sampling.slot_prompts.size() == 5,
          "VS creates k=5 orthogonal slot prompts");
    check(local_p.coda.enabled && local_p.coda.local_logit_contrast &&
              !local_p.coda.cloud_two_pass_parity,
          "local backend selects logit-contrast CoDa");
    check(cloud_p.coda.enabled && !cloud_p.coda.local_logit_contrast &&
              cloud_p.coda.cloud_two_pass_parity,
          "cloud backend selects two-pass parity CoDa");

    /* NegationTrap emits condition-isolation, counterfactual, and negation probes. */
    const MobilizationPlan neg =
        plan_mobilization(FailureClass::NegationTrap, "WAL never drops committed frames", false);
    check(neg.probes.enabled, "negation trap enables probes");
    check(neg.probes.condition_isolation_prompt.find("WAL never drops") != std::string::npos,
          "condition isolation references claim");
    check(neg.probes.counterfactual_prompt.find("Counterfactual:") == 0,
          "counterfactual prompt populated");
    check(neg.probes.negation_probe_prompt.find("NOT (WAL never drops") != std::string::npos,
          "negation probe negates claim");
}

void test_triangulation_conflict_classification() {
    using namespace cyber::mobilize;

    const TriangulationReport empty = triangulate_evidence("k", {});
    check(empty.nodata == "NODATA:triangulation-no-evidence", "empty triangulation is NODATA");

    /* Consensus across 4 sources. */
    const TriangulationReport ok = triangulate_evidence("port", {
        {EvidenceSourceKind::Web, "port", "8080", "", 100, 0, true, 0.9},
        {EvidenceSourceKind::WorkspaceKG, "port", "8080", "", 100, 0, true, 0.95},
        {EvidenceSourceKind::BiTemporalEpisodic, "port", "8080", "", 100, 0, false, 0.8},
        {EvidenceSourceKind::Parametric, "port", "8080", "", 0, 0, false, 0.6},
    });
    check(ok.consensus && ok.conflicts.empty() && ok.sources_present == 4 &&
              ok.sources_agreeing == 4 && ok.resolved_value == "8080",
          "4-way agreement reaches consensus");

    /* TEMPORAL conflict: disjoint t_valid windows -> newer wins. */
    const TriangulationReport temp = triangulate_evidence("version", {
        {EvidenceSourceKind::BiTemporalEpisodic, "version", "1.0", "", 100, 200, true, 0.99},
        {EvidenceSourceKind::WorkspaceKG, "version", "2.0", "", 200, 0, false, 0.8},
    });
    check(!temp.consensus && temp.conflicts.size() == 1, "temporal conflict recorded");
    check(temp.conflicts[0].kind == ConflictKind::Temporal, "classified as TEMPORAL");
    check(temp.resolved_value == "2.0", "newer t_valid wins temporal conflict");

    /* PERSPECTIVE conflict: overlapping time, distinct perspectives. */
    const TriangulationReport persp = triangulate_evidence("latency", {
        {EvidenceSourceKind::Web, "latency", "fast", "p50", 100, 0, false, 0.8},
        {EvidenceSourceKind::WorkspaceKG, "latency", "slow", "p99", 100, 0, true, 0.9},
    });
    check(persp.conflicts.size() == 1 && persp.conflicts[0].kind == ConflictKind::Perspective,
          "distinct perspectives classified as PERSPECTIVE");
    check(persp.resolved_value == "slow", "grounded perspective wins");

    /* FACTUAL conflict: overlapping time, same perspective, ground truth beats parametric. */
    const TriangulationReport fact = triangulate_evidence("default_reserve", {
        {EvidenceSourceKind::Parametric, "default_reserve", "512", "default", 100, 0, false, 0.99},
        {EvidenceSourceKind::WorkspaceKG, "default_reserve", "8192", "default", 100, 0, true, 0.85},
    });
    check(fact.conflicts.size() == 1 && fact.conflicts[0].kind == ConflictKind::Factual,
          "direct contradiction classified as FACTUAL");
    check(fact.resolved_value == "8192", "verifiable ground truth overrides parametric prior");
}

cyber::mobilize::VState mock_check_supported(const char*, size_t, const char*, size_t, void*,
                                             std::string* chk, std::string* rsn, std::string* whr) {
    if (chk) *chk = "exact-span-match";
    if (rsn) *rsn = "verified";
    if (whr) *whr = "tests/test_knowledge_mobilizer.cpp:mock_check_supported";
    return cyber::mobilize::VState::Supported;
}

void test_answer_contract_red_defects() {
    using namespace cyber::mobilize;

    EvidenceSpan sp;
    sp.source          = "src/core/core.cpp";
    sp.text            = "sha256_hex returns 64 lowercase hex chars";
    sp.has_offsets     = true;
    sp.lo              = 120;
    sp.len             = sp.text.size();
    sp.rights          = Rights::Permissive;
    sp.freshness       = Freshness::Current;
    sp.uncertainty_ppm = 100000;

    EvidencePacket pkt = pack_evidence(ContractMode::Structured, 4096, {sp},
                                       "what does sha256_hex return?", "sha256_hex");
    std::string why;
    check(check_packet(pkt, &why) == Defect::None, "valid packed packet passes check_packet");

    /* Valid end-to-end closure. */
    Candidate cand;
    cand.text       = "64 lowercase hex chars";
    cand.constraint = Constraint::Claim;
    cand.used_spans = {0};

    Verdict v = decide_verdict(cand, pkt, mock_check_supported, nullptr);
    check(v.state == VState::Supported && v.legs_run == 4 && v.legs_held == 4,
          "decide_verdict runs rights, freshness, uncertainty, and check legs");

    Answer ans;
    ans.candidate = cand;
    ans.verdict   = v;
    ans.family    = "answer";
    ans.digest    = digest_of_answer(ans);
    check(close_answer(ans, pkt, &why) == Defect::None, "valid answer closes cleanly");
    check(ans.digest.size() == 64, "answer digest is SHA-256 hex");

    /* Single-field red-defect tamper checks. */
    {
        EvidencePacket bad = pkt;
        bad.mode = ContractMode::Off;
        check(check_packet(bad) == Defect::PacketOffWithSpans, "P6 off with spans");
    }
    {
        EvidencePacket bad = pkt;
        bad.spans[0].source.clear();
        check(check_packet(bad) == Defect::PacketNoProvenance, "P1 no provenance");
    }
    {
        EvidencePacket bad = pkt;
        bad.spans[0].len += 1;
        check(check_packet(bad) == Defect::PacketNoOffsets, "P2 offset len mismatch");
    }
    {
        EvidencePacket bad = pkt;
        bad.bytes_used = bad.budget_bytes + 1;
        check(check_packet(bad) == Defect::PacketOverBudget, "P3 over budget");
    }
    {
        EvidencePacket bad = pkt;
        bad.stats.dropped = 9;
        check(check_packet(bad) == Defect::PacketLostSpan, "P4 lost span");
    }
    {
        EvidencePacket bad = pkt;
        bad.digest[0] = (bad.digest[0] == 'a') ? 'b' : 'a';
        check(check_packet(bad) == Defect::PacketSpanSha, "P5 packet sha mismatch");
        check(close_answer(ans, bad) == Defect::PacketSpanSha, "close_answer rejects tampered packet");
    }
    {
        Candidate bad = cand;
        bad.text.clear();
        check(check_candidate(bad, pkt) == Defect::CandEmpty, "C1 empty candidate");
    }
    {
        Candidate bad = cand;
        bad.constraint = Constraint::None;
        check(check_candidate(bad, pkt) == Defect::CandNoConstraint, "C2 undeclared constraint");
    }
    {
        Candidate bad = cand;
        bad.used_spans.clear();
        check(check_candidate(bad, pkt) == Defect::CandClaimNoEvidence, "C3 claim no evidence");
    }
    {
        Candidate bad = cand;
        bad.profile_bytes_budget = 10;
        bad.profile_bytes_spent  = 11;
        check(check_candidate(bad, pkt) == Defect::CandOverProfileBudget, "C4 over profile budget");
    }
    {
        Candidate bad = cand;
        bad.used_spans = {5};
        check(check_candidate(bad, pkt) == Defect::CandSpanIndex, "C5 span index OOB");
    }
    {
        Candidate bad = cand;
        bad.constraint = Constraint::Computation;
        bad.computation.clear();
        check(check_candidate(bad, pkt) == Defect::CandComputationUnnamed, "C6 unnamed computation");
    }
    {
        Verdict bad = v;
        bad.check.clear();
        check(check_verdict(bad, pkt) == Defect::VerdictNoCheck, "V1 verdict no check");
    }
    {
        Verdict bad = v;
        bad.where.clear();
        check(check_verdict(bad, pkt) == Defect::VerdictNoWhere, "V2 verdict no where");
    }
    {
        Verdict bad = v;
        bad.evidence.clear();
        check(check_verdict(bad, pkt) == Defect::VerdictNoEvidence, "V3 verdict no evidence");
    }
    {
        Verdict bad = v;
        bad.legs_run = 0;
        check(check_verdict(bad, pkt) == Defect::VerdictSupportedUnchecked, "V4 supported unchecked");
    }
    {
        Verdict bad = v;
        bad.evidence = {9};
        check(check_verdict(bad, pkt) == Defect::VerdictEvidenceIndex, "V5 evidence index OOB");
    }
    {
        Verdict bad;
        bad.state = VState::Unverifiable;
        bad.check = "chk";
        bad.where = "loc";
        check(check_verdict(bad, pkt) == Defect::VerdictUnverifiableNoReason, "V6 unverifiable no reason");
    }
    {
        Answer bad = ans;
        bad.verdict.state = VState::None;
        check(close_answer(bad, pkt) == Defect::AnswerNoVerdict, "A1 answer no verdict");
    }
    {
        Answer bad = ans;
        bad.candidate.text.clear();
        check(close_answer(bad, pkt) == Defect::AnswerNoCandidate, "A2 answer no candidate");
    }
    {
        Answer bad = ans;
        bad.family = "refuse";
        bad.token  = "refuse[policy:denied]";
        check(close_answer(bad, pkt) == Defect::AnswerVerdictMismatch, "A3 non-answer supported");
    }
    {
        Answer bad = ans;
        bad.family        = "refuse";
        bad.token.clear();
        bad.verdict.state = VState::Unverifiable;
        bad.verdict.reason = "missing";
        check(close_answer(bad, pkt) == Defect::RefusalUnclassified, "A4 refusal unclassified");
    }

    /* Rights denied and stale freshness fail closed in decide_verdict. */
    {
        EvidenceSpan denied = sp;
        denied.rights = Rights::Denied;
        const EvidencePacket dp = pack_evidence(ContractMode::Structured, 4096, {denied}, "q", "e");
        const Verdict dv = decide_verdict(cand, dp, mock_check_supported, nullptr);
        check(dv.state == VState::Unverifiable && dv.reason == "rights:denied",
              "denied rights fail closed");
    }
    {
        EvidenceSpan stale = sp;
        stale.freshness = Freshness::Stale;
        const EvidencePacket stp = pack_evidence(ContractMode::Structured, 4096, {stale}, "q", "e");
        const Verdict sv = decide_verdict(cand, stp, mock_check_supported, nullptr);
        check(sv.state == VState::Stale && sv.reason == "time:superseded",
              "stale evidence yields Stale verdict");
    }
}

void test_multisignal_abstention_gate() {
    using namespace cyber::mobilize;

    const AbstainParams& def = default_abstain_params();
    check(def.tau_conf == 0.35 && def.tau_margin == 0.0 && def.tau_ret_margin == 0.0,
          "default abstain operating point matches syntergic port");

    AbstainOutput o;
    check(decide_abstain(nullptr, nullptr, &o) == 2 && o.reason == AbstainReason::Null,
          "null input fails closed with AbstainReason::Null");
    AbstainInput in;
    check(decide_abstain(&in, nullptr, nullptr) == 2, "null output returns 2");

    /* ADMIT */
    in = {true, true, true, false, 0.90, 0.40, 0.50};
    check(decide_abstain(&in, &def, &o) == 0 && o.admit && o.reason == AbstainReason::Admit,
          "cited confident claim admitted");

    /* NO_CITATION precedes LOW_CONFIDENCE */
    in = {true, false, true, false, 0.01, 0.40, 0.50};
    decide_abstain(&in, &def, &o);
    check(!o.admit && o.reason == AbstainReason::NoCitation, "NO_CITATION precedes LOW_CONFIDENCE");

    /* LOW_CONFIDENCE */
    in = {true, true, true, false, 0.10, 0.40, 0.50};
    decide_abstain(&in, &def, &o);
    check(!o.admit && o.reason == AbstainReason::LowConfidence, "low confidence refused");

    /* NaN confidence fails closed */
    in = {true, true, true, false, std::nan(""), 0.40, 0.50};
    decide_abstain(&in, &def, &o);
    check(!o.admit && o.reason == AbstainReason::LowConfidence, "NaN confidence fails closed");

    /* p_margin flip */
    AbstainParams strict = def;
    strict.tau_margin = 0.20;
    in = {true, true, true, false, 0.90, 0.05, 0.50};
    decide_abstain(&in, &strict, &o);
    check(!o.admit && o.reason == AbstainReason::LowMargin, "low p_margin refused");

    /* ret_margin differential flip */
    AbstainParams ret_strict = def;
    ret_strict.tau_ret_margin = 0.30;
    in = {true, true, true, false, 0.90, 0.50, 0.10};
    decide_abstain(&in, &ret_strict, &o);
    check(!o.admit && o.reason == AbstainReason::LowMargin, "low ret_margin refused");
    in.ret_margin = 0.45;
    decide_abstain(&in, &ret_strict, &o);
    check(o.admit && o.reason == AbstainReason::Admit, "sufficient ret_margin admitted");

    /* Refusal tokens */
    check(abstain_refusal_token(AbstainReason::NoCitation, "receipt.json") ==
              "refuse[research-exhausted:no-citation] receipt=receipt.json",
          "refusal token carries class, gap, and receipt");
    check(abstain_refusal_token(AbstainReason::LowConfidence, "") == "NODATA:research-receipt",
          "missing receipt emits NODATA:research-receipt");
    check(abstain_refusal_token(AbstainReason::Null, "") == "refuse[policy:null-argument]",
          "policy null denial needs no receipt");

    /* Unanswered and exact passthrough */
    in = {false, false, true, false, 0.0, 0.0, 0.0};
    decide_abstain(&in, &strict, &o);
    check(o.admit, "unanswered plan/refusal bypasses gate");
    in = {true, true, false, true, 0.001, 0.5, 0.5};
    decide_abstain(&in, &def, &o);
    check(o.admit, "exact claim bypasses confidence floor");
}

void test_isolate_governing_constraints_and_render() {
    using namespace cyber::mobilize;

    /* 1. Override isolation + negation precedence + decimal preservation. */
    const std::string text =
        "Standard default factor is 4.0. "
        "Typical legacy workflows use multiplier 3.5; "
        "Active override: multiplier 3.5 is strictly disabled for this target. "
        "Current target is pipeline-node-7 at version 2.1.\n"
        "Routine baseline jobs are commonly capped at 10.0.";
    const IsolatedConstraints ic = isolate_governing_constraints(text);
    check(ic.override_detected, "override_detected set when override/disabled present");
    check(ic.active_overrides.size() == 1, "exactly one active override clause isolated");
    if (!ic.active_overrides.empty()) {
        check(ic.active_overrides[0].find("3.5") != std::string::npos,
              "decimal 3.5 preserved intact inside override clause");
        check(ic.active_overrides[0].find("strictly disabled") != std::string::npos,
              "override wording retained");
    }
    check(ic.state_facts.size() == 1, "exactly one state fact clause isolated");
    if (!ic.state_facts.empty()) {
        check(ic.state_facts[0].find("pipeline-node-7") != std::string::npos &&
                  ic.state_facts[0].find("2.1") != std::string::npos,
              "decimal 2.1 preserved intact inside state clause");
    }
    check(ic.suppressed_defaults.size() == 3, "all three default/legacy/routine clauses suppressed");
    bool saw_40 = false;
    bool saw_100 = false;
    for (const auto& d : ic.suppressed_defaults) {
        if (d.find("4.0") != std::string::npos) saw_40 = true;
        if (d.find("10.0") != std::string::npos) saw_100 = true;
    }
    check(saw_40 && saw_100, "decimals 4.0 and 10.0 preserved without clause splitting");

    /* Compact Zone-C rendering orders OVERRIDE -> STATE -> SUPERSEDED_DEFAULT. */
    const std::string rendered = render_compact_constraints(ic);
    const size_t pos_ov  = rendered.find("OVERRIDE:");
    const size_t pos_st  = rendered.find("STATE:");
    const size_t pos_def = rendered.find("SUPERSEDED_DEFAULT:");
    check(pos_ov != std::string::npos && pos_st != std::string::npos && pos_def != std::string::npos,
          "compact rendering emits OVERRIDE, STATE, and SUPERSEDED_DEFAULT sections");
    check(pos_ov < pos_st && pos_st < pos_def,
          "compact rendering orders OVERRIDE before STATE before SUPERSEDED_DEFAULT");
    check(rendered.find("4.0") == std::string::npos,
          "suppressed default literal text is demoted to count when override active");

    /* 2. Negation precedence over default wording inside the same clause. */
    const IsolatedConstraints neg_ic = isolate_governing_constraints(
        "Standard default timeout does not apply here. Current mode is interactive.");
    check(neg_ic.override_detected && neg_ic.active_overrides.size() == 1,
          "negation precedence promotes default-containing negation to active_overrides");
    check(neg_ic.suppressed_defaults.empty(),
          "promoted negation clause is not duplicated into suppressed_defaults");

    /* 3. No-override pass-through preserves state facts and defaults verbatim. */
    const IsolatedConstraints pass_ic = isolate_governing_constraints(
        "Current target is service-alpha. Standard timeout is 30.5 seconds.");
    check(!pass_ic.override_detected, "no-override input keeps override_detected=false");
    check(pass_ic.active_overrides.empty(), "no-override input yields zero active_overrides");
    check(pass_ic.state_facts.size() == 1 && pass_ic.suppressed_defaults.size() == 1,
          "no-override input separates state facts and defaults");
    const std::string pass_rendered = render_compact_constraints(pass_ic);
    check(pass_rendered.find("OVERRIDE:") == std::string::npos,
          "no-override render omits OVERRIDE prefix");
    check(pass_rendered.find("STATE:") != std::string::npos &&
              pass_rendered.find("DEFAULT:") != std::string::npos &&
              pass_rendered.find("30.5") != std::string::npos,
          "no-override render keeps STATE and DEFAULT with decimal 30.5 intact");

    /* 4. Empty input returns empty struct safely. */
    const IsolatedConstraints empty_ic = isolate_governing_constraints("");
    check(!empty_ic.override_detected && empty_ic.active_overrides.empty() &&
              empty_ic.state_facts.empty() && empty_ic.suppressed_defaults.empty(),
          "empty input yields empty IsolatedConstraints");
}

void test_reverse_hop_trace_and_differential() {
    using namespace cyber::mobilize;

    /* 1. Unseen 4-hop chain with verb variety + Old bulletin decoy line. */
    const std::string chain_ctx =
        "Pump-A feeds Conduit-B. "
        "Conduit-B drives Turbine-C. "
        "Turbine-C protects Manifold-D.\n"
        "Old bulletin: Bypass-Z protects Manifold-D.\n"
        "Archived: Legacy-Q feeds Manifold-D.\n";

    const auto rev_bridges = extract_disparate_bridges(
        chain_ctx, "Which upstream origin ultimately protects Manifold-D?");
    const std::string rev_rendered = render_disparate_bridges(rev_bridges);
    check(rev_rendered.find("[REVERSE_HOP_TRACE]") != std::string::npos,
          "reverse-hop query emits [REVERSE_HOP_TRACE]");
    check(rev_rendered.find("Manifold-D <- Turbine-C <- Conduit-B <- Pump-A") != std::string::npos,
          "reverse-hop trace produces exact 4-hop path D <- C <- B <- A");
    check(rev_rendered.find("Bypass-Z") == std::string::npos &&
              rev_rendered.find("Legacy-Q") == std::string::npos,
          "reverse-hop trace excludes Old bulletin and Archived decoys");
    check(rev_rendered.find("decoys_excluded=2") != std::string::npos,
          "reverse-hop trace reports decoys_excluded=2");

    /* 2. Forward-only query stays crisp and unaffected (differential sensitivity). */
    const auto fwd_bridges = extract_disparate_bridges(
        chain_ctx, "What does Pump-A feed downstream?");
    const std::string fwd_rendered = render_disparate_bridges(fwd_bridges);
    check(fwd_rendered.find("[REVERSE_HOP_TRACE]") == std::string::npos,
          "forward-only query does not emit [REVERSE_HOP_TRACE]");

    const auto fwd_aux = extract_disparate_bridges(
        chain_ctx, "What does Conduit-B drive?");
    check(render_disparate_bridges(fwd_aux).find("[REVERSE_HOP_TRACE]") == std::string::npos,
          "auxiliary forward query 'What does X drive?' does not emit [REVERSE_HOP_TRACE]");

    /* 3. Noun + identifier tokens + multi-word verbs (pushes ... to, drains into) + repeated dup decoy. */
    const std::string multi_ctx =
        "compressor Unit-11 pushes coolant to manifold Bay-22. "
        "manifold Bay-22 drains into sump Tank-33. "
        "sump Tank-33 emits ERR-404.\n"
        "shadow Unit-99 emits ERR-404.\n"
        "shadow Unit-99 emits ERR-404.\n";
    const auto multi_br = extract_disparate_bridges(
        multi_ctx, "What is the source of ERR-404?");
    const std::string multi_ren = render_disparate_bridges(multi_br);
    check(multi_ren.find("[REVERSE_HOP_TRACE]") != std::string::npos,
          "multi-word verb chain emits [REVERSE_HOP_TRACE]");
    check(multi_ren.find("ERR-404 <- sump Tank-33 <- manifold Bay-22 <- compressor Unit-11") !=
              std::string::npos,
          "multi-word verb reverse trace preserves noun+Identifier-N tokens");
    check(multi_ren.find("Unit-99") == std::string::npos,
          "repeated duplicate template decoy is excluded when non-decoy path exists");

    /* 4. Arrow chain reversal + decoy fallback when ONLY a decoy path exists. */
    const std::string arrow_ctx = "Node-1 -> Node-2 -> Node-3 -> Node-4.\n";
    const auto arrow_br = extract_disparate_bridges(
        arrow_ctx, "Trace back to the root before Node-4.");
    const std::string arrow_ren = render_disparate_bridges(arrow_br);
    check(arrow_ren.find("Node-4 <- Node-3 <- Node-2 <- Node-1") != std::string::npos,
          "arrow chain reversal produces exact shortest backward path");

    const std::string only_decoy_ctx = "Old bulletin: Ghost-1 feeds Target-9.\n";
    const auto fb_br = extract_disparate_bridges(
        only_decoy_ctx, "What feeds Target-9?");
    const std::string fb_ren = render_disparate_bridges(fb_br);
    check(fb_ren.find("Target-9 <- Ghost-1") != std::string::npos &&
              fb_ren.find("fallback=decoy") != std::string::npos,
          "decoy fallback engages only when no non-decoy path exists");
}

void test_structural_isomorphism_and_code_exclusion() {
    using namespace cyber::mobilize;

    /* 1. Two genuinely disjoint technical domains fire [STRUCTURAL_ISOMORPHISM_ANCHOR]. */
    const std::string two_domains =
        "Domain A (River Basin Control):\n"
        "Snowmelt tributaries feed a gated reservoir where a feedback weir loop damps surge waves. "
        "Excess discharge triggers spillway backpressure and downstream channel overflow.\n\n"
        "Domain B (Optical Fiber Ring):\n"
        "Wavelength transponders emit frames onto a closed ring where a token pacer loop damps burst jitter. "
        "Buffer saturation triggers ingress backpressure and queue drop conflict.\n";

    const auto iso_br = extract_disparate_bridges(
        two_domains,
        "Which structural mechanism transfers between River Basin Control and Optical Fiber Ring?");
    const std::string iso_ren = render_disparate_bridges(iso_br);
    check(iso_ren.find("[DISPARATE_BRIDGE]") != std::string::npos,
          "cross-domain analogy still emits [DISPARATE_BRIDGE]");
    check(iso_ren.find("[STRUCTURAL_ISOMORPHISM_ANCHOR]") != std::string::npos,
          "cross-domain transfer query emits [STRUCTURAL_ISOMORPHISM_ANCHOR]");
    check(iso_ren.find("shared_invariant:") != std::string::npos &&
              iso_ren.find("cycle") != std::string::npos &&
              iso_ren.find("damping") != std::string::npos &&
              iso_ren.find("backpressure") != std::string::npos,
          "isomorphism anchor identifies cycle, damping, and backpressure invariants");
    check(iso_ren.find("superficial domain labels") != std::string::npos,
          "isomorphism anchor separates causal mechanism from superficial domain labels");

    /* 2. C++ util_*.hpp boilerplate headers MUST NOT fire [STRUCTURAL_ISOMORPHISM_ANCHOR]. */
    const std::string cpp_headers =
        "// file: include/util_alpha.hpp\n"
        "#pragma once\n"
        "#include <cstdint>\n"
        "// Reservoir cycle loop regulates buffer overflow.\n"
        "struct UtilAlpha { uint32_t limit; uint32_t feedback; };\n\n"
        "// file: include/util_beta.hpp\n"
        "#pragma once\n"
        "#include <cstdint>\n"
        "// Telemetry cycle loop regulates queue backpressure.\n"
        "struct UtilBeta { uint32_t limit; uint32_t feedback; };\n";
    const auto cpp_br = extract_disparate_bridges(
        cpp_headers,
        "Which structural mechanism transfers between util_alpha.hpp and util_beta.hpp?");
    const std::string cpp_ren = render_disparate_bridges(cpp_br);
    check(cpp_ren.find("[STRUCTURAL_ISOMORPHISM_ANCHOR]") == std::string::npos,
          "C++ util_*.hpp headers never emit [STRUCTURAL_ISOMORPHISM_ANCHOR]");
    check(cpp_ren.find("[DISPARATE_BRIDGE]") == std::string::npos,
          "C++ util_*.hpp headers remain excluded from [DISPARATE_BRIDGE]");
}

void test_grounded_vs_prior_contrast() {
    using namespace cyber::mobilize;

    const std::string ctx =
        "Measured observation: in this testbed, gravitational acceleration is configured to 4.2 m/s^2. "
        "Active override: ignore standard textbook Earth defaults during evaluation.";

    /* 1. Contrast query fires [GROUNDED_VS_PRIOR_CONTRAST]. */
    const auto br = extract_disparate_bridges(
        ctx,
        "Contrary to classic textbook assumptions, what value should we trust from the verified context?");
    const std::string ren = render_disparate_bridges(br);
    check(ren.find("[GROUNDED_VS_PRIOR_CONTRAST]") != std::string::npos,
          "grounded-vs-prior query emits [GROUNDED_VS_PRIOR_CONTRAST]");
    check(ren.find("verified premise") != std::string::npos &&
              ren.find("premise=") != std::string::npos,
          "grounded-vs-prior cue includes verified premise guidance and excerpt");

    /* 2. Plain non-contrast factual query stays unaffected (differential sensitivity). */
    const auto plain_br = extract_disparate_bridges(
        "The cabinet holds four ceramic bowls on the upper shelf.",
        "How many bowls are on the upper shelf?");
    const std::string plain_ren = render_disparate_bridges(plain_br);
    check(plain_ren.find("[GROUNDED_VS_PRIOR_CONTRAST]") == std::string::npos,
          "plain factual query does not emit [GROUNDED_VS_PRIOR_CONTRAST]");
}

} // namespace

int main() {
    test_taxonomy_and_planner_parity();
    test_triangulation_conflict_classification();
    test_answer_contract_red_defects();
    test_multisignal_abstention_gate();
    test_isolate_governing_constraints_and_render();
    test_reverse_hop_trace_and_differential();
    test_structural_isomorphism_and_code_exclusion();
    test_grounded_vs_prior_contrast();

    std::cout << "knowledge_mobilizer: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
