#include "cyber/belief_state.hpp"

#include "cyber/core.hpp"

#include <iostream>
#include <string>
#include <vector>

namespace belief = cyber::control::belief;

static int g_checks = 0;
static int g_fail   = 0;

#define CHECK(cond)                                                                          \
    do {                                                                                     \
        ++g_checks;                                                                          \
        if (!(cond)) {                                                                       \
            ++g_fail;                                                                        \
            std::cerr << "FAIL " << __LINE__ << ": " #cond "\n";                             \
        }                                                                                    \
    } while (0)

namespace {

belief::BeliefProposal prop(const std::string& clause, const std::string& text,
                            belief::ClauseState target, belief::EvidenceKind kind,
                            const std::string& ref, const std::string& reason = "") {
    belief::BeliefProposal p;
    p.clause_id    = clause;
    p.text         = text;
    p.target       = target;
    p.evidence_kind = kind;
    p.evidence_ref = ref;
    p.reason       = reason;
    return p;
}

void test_surprise_gate() {
    belief::BeliefState bs;
    const std::string receipt_a = cyber::core::sha256_hex("verifier-receipt-A");
    const std::string receipt_b = cyber::core::sha256_hex("verifier-receipt-B");
    CHECK(receipt_a.size() == 64);

    /* Open a clause on typed clause-issuance evidence. */
    auto open = bs.apply(prop("build-passes", "the build passes on this host",
                              belief::ClauseState::Open, belief::EvidenceKind::ClauseIssued,
                              "clause-7"));
    CHECK(open.admitted);
    CHECK(open.entry_index == 0);
    CHECK(bs.clause_state("build-passes") == belief::ClauseState::Open);

    /* A verified flip admitted only with the verifier receipt. */
    auto verified = bs.apply(prop("build-passes", "the build passes on this host",
                                  belief::ClauseState::Verified,
                                  belief::EvidenceKind::VerifierReceipt, receipt_a));
    CHECK(verified.admitted);
    CHECK(verified.entry_index == 1);
    CHECK(bs.clause_state("build-passes") == belief::ClauseState::Verified);
    const size_t size_after_verify = bs.entries().size();
    CHECK(size_after_verify == 2);

    /* No-change write: same state, new text, new receipt -> no surprise,
     * rejected typed, not persisted, record text untouched. */
    auto no_change = bs.apply(prop("build-passes", "the build passes, reworded",
                                   belief::ClauseState::Verified,
                                   belief::EvidenceKind::VerifierReceipt, receipt_b));
    CHECK(!no_change.admitted);
    CHECK(no_change.decision == belief::GateDecision::RejectedNoSurprise);
    CHECK(no_change.reason.rfind("NODATA:belief:no-surprise:", 0) == 0);
    CHECK(bs.entries().size() == size_after_verify);
    CHECK(bs.record("build-passes")->text == "the build passes on this host");

    /* Unjustified flip: OPEN -> VERIFIED with no receipt, and with a
     * source observation instead of a receipt. Both rejected, unpersisted. */
    auto open2 = bs.apply(prop("loss-decreasing", "loss decreases this run",
                               belief::ClauseState::Open,
                               belief::EvidenceKind::SourceObservation, "obs-run-3"));
    CHECK(open2.admitted);
    const size_t size_after_open2 = bs.entries().size();
    auto unjustified = bs.apply(prop("loss-decreasing", "loss decreases this run",
                                     belief::ClauseState::Verified,
                                     belief::EvidenceKind::None, ""));
    CHECK(!unjustified.admitted);
    CHECK(unjustified.decision == belief::GateDecision::RejectedUnjustifiedFlip);
    CHECK(unjustified.reason.rfind("NODATA:belief:flip-without-evidence:", 0) == 0);
    auto unjustified2 = bs.apply(prop("loss-decreasing", "loss decreases this run",
                                      belief::ClauseState::Verified,
                                      belief::EvidenceKind::SourceObservation, "obs-run-3"));
    CHECK(!unjustified2.admitted);
    CHECK(unjustified2.decision == belief::GateDecision::RejectedUnjustifiedFlip);
    CHECK(bs.entries().size() == size_after_open2);
    CHECK(bs.clause_state("loss-decreasing") == belief::ClauseState::Open);

    /* Direct verified creation without a receipt is also unjustified. */
    auto direct = bs.apply(prop("direct-fact", "made up", belief::ClauseState::Verified,
                                belief::EvidenceKind::None, ""));
    CHECK(!direct.admitted);
    CHECK(!bs.clause_state("direct-fact").has_value());

    /* Contradiction flip with receipt: VERIFIED -> CONTRADICTED. */
    auto contra = bs.apply(prop("build-passes", "counterexample: host lacks AVX2",
                                belief::ClauseState::Contradicted,
                                belief::EvidenceKind::VerifierReceipt, receipt_b));
    CHECK(contra.admitted);
    CHECK(bs.clause_state("build-passes") == belief::ClauseState::Contradicted);

    /* Contradiction without a receipt is rejected likewise. */
    auto contra_bad = bs.apply(prop("loss-decreasing", "loss actually rose",
                                    belief::ClauseState::Contradicted,
                                    belief::EvidenceKind::SourceObservation, "obs"));
    CHECK(!contra_bad.admitted);
    CHECK(contra_bad.decision == belief::GateDecision::RejectedUnjustifiedFlip);

    /* Typed NODATA slot, then a repeat NODATA is no-surprise. */
    auto nodata = bs.apply(prop("bench-host", "no benchmark host available",
                                belief::ClauseState::NoData,
                                belief::EvidenceKind::NoDataReason, "", "source-absent"));
    CHECK(nodata.admitted);
    CHECK(bs.clause_state("bench-host") == belief::ClauseState::NoData);
    auto nodata2 = bs.apply(prop("bench-host", "still none",
                                 belief::ClauseState::NoData,
                                 belief::EvidenceKind::NoDataReason, "", "source-absent"));
    CHECK(!nodata2.admitted);
    CHECK(nodata2.decision == belief::GateDecision::RejectedNoSurprise);

    /* Structural invalidity: bad id, empty text. */
    auto bad_id = bs.apply(prop("bad id with spaces", "x", belief::ClauseState::Open,
                                belief::EvidenceKind::ClauseIssued, "c1"));
    CHECK(!bad_id.admitted);
    CHECK(bad_id.decision == belief::GateDecision::RejectedInvalidProposal);
    auto bad_text = bs.apply(prop("empty-text", "", belief::ClauseState::Open,
                                  belief::EvidenceKind::ClauseIssued, "c1"));
    CHECK(!bad_text.admitted);
    CHECK(bad_text.decision == belief::GateDecision::RejectedInvalidProposal);

    /* Evidence kind required for OPEN: None is unjustified. */
    auto open_bare = bs.apply(prop("bare-open", "x", belief::ClauseState::Open,
                                   belief::EvidenceKind::None, ""));
    CHECK(!open_bare.admitted);
    CHECK(open_bare.decision == belief::GateDecision::RejectedUnjustifiedFlip);
}

void test_capacity() {
    belief::BeliefState bs(2);
    CHECK(bs.apply(prop("c1", "one", belief::ClauseState::Open,
                        belief::EvidenceKind::ClauseIssued, "cl-1"))
              .admitted);
    CHECK(bs.apply(prop("c2", "two", belief::ClauseState::Open,
                        belief::EvidenceKind::ClauseIssued, "cl-2"))
              .admitted);
    const std::string receipt = cyber::core::sha256_hex("cap-receipt");
    /* A flip of an existing clause is still admitted at capacity. */
    CHECK(bs.apply(prop("c1", "one", belief::ClauseState::Verified,
                        belief::EvidenceKind::VerifierReceipt, receipt))
              .admitted);
    auto third = bs.apply(prop("c3", "three", belief::ClauseState::Open,
                               belief::EvidenceKind::ClauseIssued, "cl-3"));
    CHECK(!third.admitted);
    CHECK(third.decision == belief::GateDecision::RejectedCapacity);
    CHECK(third.reason.rfind("NODATA:belief:capacity-exceeded:", 0) == 0);
    CHECK(bs.clause_count() == 2);
}

void test_hash_chain() {
    belief::BeliefState bs;
    const std::string r1 = cyber::core::sha256_hex("chain-receipt-1");
    const std::string r2 = cyber::core::sha256_hex("chain-receipt-2");
    CHECK(bs.apply(prop("alpha", "alpha claim", belief::ClauseState::Open,
                        belief::EvidenceKind::ClauseIssued, "cl-a"))
              .admitted);
    CHECK(bs.apply(prop("beta", "beta claim", belief::ClauseState::Open,
                        belief::EvidenceKind::ClauseIssued, "cl-b"))
              .admitted);
    CHECK(bs.apply(prop("alpha", "alpha claim", belief::ClauseState::Verified,
                        belief::EvidenceKind::VerifierReceipt, r1))
              .admitted);
    CHECK(bs.apply(prop("beta", "beta claim refuted", belief::ClauseState::Contradicted,
                        belief::EvidenceKind::VerifierReceipt, r2))
              .admitted);

    CHECK(bs.entries().size() == 4);
    CHECK(bs.entries()[0].prev_hash == std::string(64, '0'));
    for (size_t i = 1; i < bs.entries().size(); ++i) {
        CHECK(bs.entries()[i].prev_hash == bs.entries()[i - 1].entry_hash);
    }
    const auto ok = bs.verify_chain();
    CHECK(ok.ok);

    /* Tampered text is detected at the exact index. */
    std::vector<belief::BeliefEntry> tampered = bs.entries();
    tampered[2].text = "alpha claim, quietly rewritten";
    const auto bad = belief::BeliefState::verify_entries(tampered);
    CHECK(!bad.ok);
    CHECK(bad.first_bad_index == 2);
    CHECK(bad.reason.rfind("NODATA:belief:chain-hash-mismatch:", 0) == 0);

    /* A broken prev_hash link is detected at its index even if the
     * payload hash is recomputed to match the forged link. */
    std::vector<belief::BeliefEntry> relinked = bs.entries();
    relinked[3].prev_hash = relinked[0].entry_hash;
    relinked[3].entry_hash = belief::BeliefState::entry_hash_for(relinked[3]);
    const auto bad_link = belief::BeliefState::verify_entries(relinked);
    CHECK(!bad_link.ok);
    CHECK(bad_link.first_bad_index == 3);

    /* Sequence forgery is detected too. */
    std::vector<belief::BeliefEntry> reseq = bs.entries();
    reseq[1].seq = 99;
    const auto bad_seq = belief::BeliefState::verify_entries(reseq);
    CHECK(!bad_seq.ok);
    CHECK(bad_seq.first_bad_index == 1);
}

void test_conditioning() {
    belief::BeliefState bs;
    const std::string receipt = cyber::core::sha256_hex("cond-receipt");
    CHECK(bs.apply(prop("fact-alpha", "alpha holds on the measured host",
                        belief::ClauseState::Verified,
                        belief::EvidenceKind::VerifierReceipt, receipt))
              .admitted);
    CHECK(bs.apply(prop("claim-beta", "beta was refuted by counterexample run 9",
                        belief::ClauseState::Contradicted,
                        belief::EvidenceKind::VerifierReceipt, receipt))
              .admitted);
    CHECK(bs.apply(prop("open-gamma", "gamma still undecided",
                        belief::ClauseState::Open, belief::EvidenceKind::ClauseIssued,
                        "cl-g"))
              .admitted);
    CHECK(bs.apply(prop("slot-delta", "no host for delta", belief::ClauseState::NoData,
                        belief::EvidenceKind::NoDataReason, "", "source-absent"))
              .admitted);

    const std::string section = bs.render_prompt_section(512);
    CHECK(section.size() <= 512);
    CHECK(section.rfind("[BELIEF-STATE prov=hash-chain", 0) == 0);
    CHECK(section.find("[CONTRADICTED claim-beta]") != std::string::npos);
    CHECK(section.find("[VERIFIED fact-alpha]") != std::string::npos);
    CHECK(section.find("[OPEN open-gamma]") != std::string::npos);
    CHECK(section.find("[NODATA slot-delta]") != std::string::npos);
    CHECK(section.find("evidence:VERIFIER_RECEIPT:") != std::string::npos);
    /* Contradictions render before verified facts. */
    CHECK(section.find("[CONTRADICTED") < section.find("[VERIFIED"));
    /* Deterministic: identical state and budget, identical bytes. */
    CHECK(bs.render_prompt_section(512) == section);

    /* Tight budget: still within budget, contradiction (top priority) kept. */
    const std::string tight = bs.render_prompt_section(220);
    CHECK(tight.size() <= 220);
    CHECK(tight.find("claim-beta") != std::string::npos);

    /* Cut-wire: opting out reproduces the raw transcript byte-for-byte. */
    const std::string raw = "OPERATOR: earlier question\nCONTROLLER: earlier answer\n";
    CHECK(bs.condition_context(raw, 512, false) == raw);
    /* Opt-in replaces raw transcript growth with the belief section. */
    const std::string conditioned = bs.condition_context(raw, 512, true);
    CHECK(conditioned != raw);
    CHECK(conditioned.find("[BELIEF-STATE") != std::string::npos);
    CHECK(conditioned.find("earlier question") == std::string::npos);
    /* Empty belief state falls back to the raw prompt even when opted in. */
    belief::BeliefState empty_bs;
    CHECK(empty_bs.condition_context(raw, 512, true) == raw);
    CHECK(empty_bs.render_prompt_section(512).find("NODATA:belief-state-empty") !=
          std::string::npos);
}

void test_negative_control_transcript_stuffing() {
    /* Naive transcript stuffing under a recency budget (the mechanism in
     * compile_bounded_history: newest turns kept, oldest dropped) loses an
     * early contradiction once enough filler follows it. The belief state
     * retains it because contradictions are typed and ranked first. */
    const std::string contradiction_text = "CLAIM: cache is lock-free (later refuted)";

    std::string transcript = "OPERATOR: " + contradiction_text + "\n";
    for (int i = 0; i < 200; ++i) {
        transcript += "OPERATOR: filler turn " + std::to_string(i) +
                      " with ordinary chatter that says nothing new\n";
    }
    /* Recency stuffing: keep only the last 600 bytes (oldest dropped). */
    const size_t keep = 600;
    const std::string naive = transcript.substr(transcript.size() - keep);
    CHECK(naive.size() <= keep);
    CHECK(naive.find(contradiction_text) == std::string::npos);

    belief::BeliefState bs;
    const std::string receipt = cyber::core::sha256_hex("negctl-receipt");
    CHECK(bs.apply(prop("cache-lockfree", contradiction_text, belief::ClauseState::Open,
                        belief::EvidenceKind::ClauseIssued, "cl-cache"))
              .admitted);
    CHECK(bs.apply(prop("cache-lockfree", contradiction_text, belief::ClauseState::Contradicted,
                        belief::EvidenceKind::VerifierReceipt, receipt))
              .admitted);
    const std::string section = bs.render_prompt_section(512);
    CHECK(section.size() <= 512);
    CHECK(section.find(contradiction_text) != std::string::npos);
    CHECK(section.find("[CONTRADICTED cache-lockfree]") != std::string::npos);
}

} // namespace

int main() {
    test_surprise_gate();
    test_capacity();
    test_hash_chain();
    test_conditioning();
    test_negative_control_transcript_stuffing();

    std::cout << "test_belief_state: " << (g_checks - g_fail) << "/" << g_checks
              << " checks passed\n";
    if (g_fail != 0) {
        std::cerr << "test_belief_state: FAIL (" << g_fail << " failures)\n";
        return 1;
    }
    std::cout << "test_belief_state: OK\n";
    return 0;
}
