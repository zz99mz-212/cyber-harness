/*
 * tests/test_concept_miner.cpp - Plan 20 §5 concept-isomorphism candidate
 * miner (CW_A20_MINER_PROMOTION).
 *
 * Standalone test: deterministic >=2-signal candidate miner with decoy
 * rejection, single-signal suppression, evidence-tamper fail-closed,
 * candidate digest verification, input NODATA paths, promotion audit counts
 * (proposed / promoted=0), deterministic tie ordering and a small perf check.
 */

#include "cyber/concept_miner.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

using cyber::kg::CandidateIntegrity;
using cyber::kg::ConceptCandidate;
using cyber::kg::ConceptNode;
using cyber::kg::EvidenceRef;
using cyber::kg::MiningConfig;
using cyber::kg::MiningResult;
using cyber::kg::PromotionAudit;
using cyber::kg::PromotionState;
using cyber::kg::SignalEvidence;
using cyber::kg::SignalKind;

namespace {

int g_failed = 0;
int g_checks = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d - %s\n", __FILE__, __LINE__,       \
                         (msg));                                                  \
            ++g_failed;                                                           \
        }                                                                         \
    } while (0)

std::string hex64(char fill) { return std::string(64, fill); }

ConceptNode mk_node(const std::string& id, const std::string& repo,
                    const std::string& name) {
    ConceptNode n;
    n.id = id;
    n.repo_uid = repo;
    n.name = name;
    return n;
}

const SignalEvidence* find_signal(const std::vector<SignalEvidence>& sigs,
                                  SignalKind kind) {
    for (const auto& s : sigs) {
        if (s.kind == kind) return &s;
    }
    return nullptr;
}

/* Main corpus: one true 4-signal pair, one lexical-only decoy whose graph role
 * and type differ, plus supporting neighbour nodes. */
struct MainCorpus {
    std::vector<ConceptNode> source;
    std::vector<ConceptNode> target;
};

MainCorpus make_main_corpus() {
    MainCorpus c;

    ConceptNode s_true = mk_node("s:parse_header", "repo:alpha", "ParseHeader");
    s_true.type_signature = "fn(ptr,len)->hdr";
    s_true.edge_label_signature = "calls:parse";
    s_true.arity = 2;
    s_true.neighbors = {"s:read_bytes", "s:hash_block"};
    s_true.evidence_refs = {{"ref:spec-42", hex64('a')}};
    c.source.push_back(s_true);

    ConceptNode s_reader = mk_node("s:read_bytes", "repo:alpha", "read_bytes");
    ConceptNode s_hasher = mk_node("s:hash_block", "repo:alpha", "hashBlock");
    c.source.push_back(s_reader);
    c.source.push_back(s_hasher);

    ConceptNode s_decoy = mk_node("s:encode_chunk", "repo:alpha", "encode_chunk");
    s_decoy.type_signature = "fn(ptr,len)->u64";
    s_decoy.edge_label_signature = "calls:encode";
    s_decoy.arity = 1;
    s_decoy.neighbors = {"s:read_bytes", "s:hash_block"};
    c.source.push_back(s_decoy);

    ConceptNode t_true = mk_node("t:parse_header", "repo:beta", "parse_header");
    t_true.type_signature = "fn(ptr,len)->hdr";
    t_true.edge_label_signature = "calls:parse";
    t_true.arity = 2;
    t_true.neighbors = {"t:read_bytes", "t:hash_block"};
    t_true.evidence_refs = {{"ref:spec-42", hex64('A')}}; /* case-insensitive */
    c.target.push_back(t_true);

    ConceptNode t_reader = mk_node("t:read_bytes", "repo:beta", "ReadBytes");
    ConceptNode t_hasher = mk_node("t:hash_block", "repo:beta", "hash_block");
    c.target.push_back(t_reader);
    c.target.push_back(t_hasher);

    ConceptNode t_decoy = mk_node("t:encode_chunk", "repo:beta", "encode_chunk");
    t_decoy.type_signature = "fn(int)->void";
    t_decoy.edge_label_signature = "writes:log";
    t_decoy.arity = 4;
    t_decoy.neighbors = {"t:write_log", "t:close_fd"};
    c.target.push_back(t_decoy);

    c.target.push_back(mk_node("t:write_log", "repo:beta", "write_log"));
    c.target.push_back(mk_node("t:close_fd", "repo:beta", "close_fd"));
    return c;
}

void test_true_pair_and_decoy() {
    const MainCorpus c = make_main_corpus();
    const MiningResult r = cyber::kg::mine_concept_isomorphisms(c.source, c.target);

    CHECK(r.ok(), "main corpus status OK");
    CHECK(r.status == "OK", "status string OK");
    CHECK(r.pairs_evaluated == 4u * 6u, "pairs evaluated 4x6");
    CHECK(r.proposed == r.candidates.size(), "proposed count matches candidates");
    CHECK(r.promoted == 0, "promoted is always zero");

    /* Exactly the true pair is proposed. */
    CHECK(r.candidates.size() == 1, "one proposed candidate");
    if (!r.candidates.empty()) {
        const ConceptCandidate& cand = r.candidates[0];
        CHECK(cand.source_id == "s:parse_header", "true pair source id");
        CHECK(cand.target_id == "t:parse_header", "true pair target id");
        CHECK(cand.source_repo == "repo:alpha", "source repo carried");
        CHECK(cand.target_repo == "repo:beta", "target repo carried");
        CHECK(cand.corroborating_signals == 4,
              "true pair corroborated by 4 signals");
        CHECK(cand.score_ppm == 1000000u, "full 4-signal score is 1e6 ppm");
        CHECK(cand.state == PromotionState::Proposed, "state is Proposed");
        CHECK(cand.rationale.find("lexical") != std::string::npos &&
                  cand.rationale.find("graph-neighborhood") != std::string::npos &&
                  cand.rationale.find("type-arity") != std::string::npos &&
                  cand.rationale.find("evidence") != std::string::npos,
              "rationale lists all four signals");
        CHECK(cand.signals.size() == 4, "four signal evidence rows");
        for (std::size_t i = 0; i < cand.signals.size(); ++i) {
            CHECK(cand.signals[i].kind == cyber::kg::signal_kind_at(i),
                  "signal rows in fixed order");
            CHECK(cand.signals[i].fired, "each signal fired on true pair");
        }
        const auto v = cyber::kg::verify_candidate(cand);
        CHECK(v.ok(), "verify_candidate accepts honest candidate");
        CHECK(v.detail == "OK", "verify detail OK");
    }

    /* Decoy: names identical (lexical fires) but graph role and type differ. */
    bool decoy_seen = false;
    for (const auto& sup : r.suppressed) {
        if (sup.source_id == "s:encode_chunk" && sup.target_id == "t:encode_chunk") {
            decoy_seen = true;
            CHECK(sup.corroborating_signals == 1,
                  "decoy has only lexical signal");
            CHECK(sup.reason == "NODATA:insufficient-corroboration",
                  "decoy reason is typed NODATA");
            const auto* lex = find_signal(sup.signals, SignalKind::Lexical);
            const auto* graph =
                find_signal(sup.signals, SignalKind::GraphNeighborhood);
            CHECK(lex != nullptr && lex->fired, "decoy lexical fired");
            CHECK(graph != nullptr && !graph->fired, "decoy graph role differs");
        }
    }
    CHECK(decoy_seen, "decoy recorded as suppressed candidate");

    /* Promotion audit never reports a promotion. */
    const PromotionAudit audit = cyber::kg::promotion_audit(r);
    CHECK(audit.ok(), "audit ok");
    CHECK(audit.proposed == 1, "audit proposed count");
    CHECK(audit.promoted == 0, "audit promoted count 0");
    CHECK(audit.no_auto_promotion(), "no auto promotion");
    CHECK(audit.verdict == "PASS:proposal-only", "audit verdict");
    CHECK(audit.row.find("promoted=0") != std::string::npos, "audit row promoted=0");
}

void test_exactly_two_signals() {
    std::vector<ConceptNode> src, tgt;
    ConceptNode s = mk_node("s:alpha_worker", "repo:alpha", "alpha_worker");
    s.neighbors = {"s:dep_a", "s:dep_b"};
    src.push_back(s);
    src.push_back(mk_node("s:dep_a", "repo:alpha", "dep_a"));
    src.push_back(mk_node("s:dep_b", "repo:alpha", "dep_b"));

    ConceptNode t = mk_node("t:alpha_worker", "repo:beta", "AlphaWorker");
    t.neighbors = {"t:dep_a", "t:dep_b"};
    tgt.push_back(t);
    tgt.push_back(mk_node("t:dep_a", "repo:beta", "dep_a"));
    tgt.push_back(mk_node("t:dep_b", "repo:beta", "dep_b"));

    const MiningResult r = cyber::kg::mine_concept_isomorphisms(src, tgt);
    CHECK(r.ok(), "two-signal status OK");
    CHECK(r.candidates.size() == 1, "two-signal pair proposed");
    if (!r.candidates.empty()) {
        const auto& c = r.candidates[0];
        CHECK(c.corroborating_signals == 2, "exactly two corroborating signals");
        CHECK(c.score_ppm == 650000u, "lexical+graph score 650000 ppm");
        CHECK(c.state == PromotionState::Proposed, "two-signal state proposed");
        CHECK(cyber::kg::verify_candidate(c).ok(), "two-signal candidate verifies");
    }
}

void test_single_signal_not_proposed() {
    std::vector<ConceptNode> src, tgt;
    src.push_back(mk_node("s:gamma_fold", "repo:alpha", "gamma_fold"));
    tgt.push_back(mk_node("t:gamma_fold", "repo:beta", "gammaFold"));
    const MiningResult r = cyber::kg::mine_concept_isomorphisms(src, tgt);
    CHECK(r.ok(), "single-signal corpus is valid OK");
    CHECK(r.candidates.empty(), "single-signal pair not proposed");
    CHECK(r.proposed == 0, "proposed count zero");
    CHECK(r.suppressed_total == 1, "single-signal pair suppressed");
    CHECK(r.suppressed.size() == 1, "suppressed detail recorded");
    if (!r.suppressed.empty()) {
        CHECK(r.suppressed[0].corroborating_signals == 1,
              "single fired signal recorded");
        CHECK(r.suppressed[0].reason == "NODATA:insufficient-corroboration",
              "single-signal reason typed NODATA");
    }
}

void test_evidence_tamper_rejected() {
    std::vector<ConceptNode> src, tgt;
    ConceptNode s = mk_node("s:delta_merge", "repo:alpha", "delta_merge");
    s.neighbors = {"s:n1", "s:n2"};
    s.type_signature = "fn:1";
    s.edge_label_signature = "e";
    s.arity = 1;
    s.evidence_refs = {{"ref:x", hex64('b')}};
    src.push_back(s);
    src.push_back(mk_node("s:n1", "repo:alpha", "n1"));
    src.push_back(mk_node("s:n2", "repo:alpha", "n2"));

    ConceptNode t = mk_node("t:delta_merge", "repo:beta", "delta_merge");
    t.neighbors = {"t:n1", "t:n2"};
    t.type_signature = "fn:1";
    t.edge_label_signature = "e";
    t.arity = 1;
    t.evidence_refs = {{"ref:x", hex64('c')}}; /* tampered digest */
    tgt.push_back(t);
    tgt.push_back(mk_node("t:n1", "repo:beta", "n1"));
    tgt.push_back(mk_node("t:n2", "repo:beta", "n2"));

    const MiningResult r = cyber::kg::mine_concept_isomorphisms(src, tgt);
    CHECK(r.ok(), "tampered pair still returns OK envelope");
    CHECK(r.candidates.empty(), "tampered evidence pair is rejected");
    CHECK(r.rejected_tampered == 1, "tamper rejection counted");
    CHECK(!r.suppressed.empty(), "tampered pair recorded as suppressed");
    if (!r.suppressed.empty()) {
        CHECK(r.suppressed[0].reason == "NODATA:evidence-tamper",
              "tamper reason typed NODATA");
        CHECK(r.suppressed[0].corroborating_signals == 3,
              "would have had 3 other signals but tamper overrides");
    }
}

void test_candidate_tamper_detection() {
    const MainCorpus c = make_main_corpus();
    const MiningResult r = cyber::kg::mine_concept_isomorphisms(c.source, c.target);
    CHECK(r.candidates.size() == 1, "fixture candidate present");
    if (r.candidates.empty()) return;
    const ConceptCandidate good = r.candidates[0];
    CHECK(cyber::kg::verify_candidate(good).ok(), "honest candidate verifies");

    ConceptCandidate bad_reason = good;
    bad_reason.rationale += "+tampered";
    auto v1 = cyber::kg::verify_candidate(bad_reason);
    CHECK(v1.integrity == CandidateIntegrity::Tampered, "rationale tamper detected");
    CHECK(v1.detail == "RED:candidate-tampered", "tamper detail typed");

    ConceptCandidate bad_score = good;
    bad_score.score += 0.05;
    auto v2 = cyber::kg::verify_candidate(bad_score);
    CHECK(v2.integrity == CandidateIntegrity::Tampered, "score tamper detected");
    CHECK(v2.detail == "RED:candidate-score-mismatch", "score tamper detail");

    ConceptCandidate bad_ppm = good;
    bad_ppm.score_ppm = 1;
    bad_ppm.score = 1.0 / 1000000.0;
    auto v3 = cyber::kg::verify_candidate(bad_ppm);
    CHECK(v3.integrity == CandidateIntegrity::Tampered, "ppm tamper detected");

    ConceptCandidate bad_promote = good;
    bad_promote.state = PromotionState::Promoted;
    auto v4 = cyber::kg::verify_candidate(bad_promote);
    CHECK(v4.integrity == CandidateIntegrity::Tampered, "promotion tamper detected");
    CHECK(v4.detail == "RED:candidate-promoted", "promotion detail typed");

    ConceptCandidate bad_drop = good;
    bad_drop.corroborating_signals = 1;
    auto v5 = cyber::kg::verify_candidate(bad_drop);
    CHECK(v5.integrity == CandidateIntegrity::Tampered,
          "corroboration tamper detected");
}

void test_determinism_and_ties() {
    const MainCorpus c = make_main_corpus();
    const MiningResult r1 = cyber::kg::mine_concept_isomorphisms(c.source, c.target);
    const MiningResult r2 = cyber::kg::mine_concept_isomorphisms(c.source, c.target);
    CHECK(r1.digest == r2.digest, "repeat run digest identical");
    CHECK(r1.digest.size() == 64, "result digest is sha256 hex");
    CHECK(r1.candidates.size() == r2.candidates.size(), "repeat candidate counts");
    if (!r1.candidates.empty() && !r2.candidates.empty()) {
        CHECK(r1.candidates[0].evidence_sha256 ==
                  r2.candidates[0].evidence_sha256,
              "repeat candidate digest identical");
    }

    /* Reversed input order must yield the same canonical result digest. */
    MainCorpus reversed = c;
    std::reverse(reversed.source.begin(), reversed.source.end());
    std::reverse(reversed.target.begin(), reversed.target.end());
    const MiningResult r3 =
        cyber::kg::mine_concept_isomorphisms(reversed.source, reversed.target);
    CHECK(r3.digest == r1.digest, "reversed input yields identical digest");
    CHECK(r3.candidates.size() == r1.candidates.size(),
          "reversed input same candidate count");

    /* Tie-break: equal score candidates ordered by source_id then target_id. */
    std::vector<ConceptNode> src, tgt;
    src.push_back(mk_node("s:2", "repo:alpha", "tie_name"));
    src.push_back(mk_node("s:1", "repo:alpha", "TieName"));
    tgt.push_back(mk_node("t:2", "repo:beta", "tie_name"));

    MiningConfig cfg;
    cfg.min_corroborating_signals = 2;
    /* Single lexical only cannot propose; add type signal to both src nodes. */
    src[0].type_signature = "fn:1";
    src[1].type_signature = "fn:1";
    tgt[0].type_signature = "fn:1";
    const MiningResult tied = cyber::kg::mine_concept_isomorphisms(src, tgt, cfg);
    CHECK(tied.candidates.size() == 2, "two tied candidates proposed");
    if (tied.candidates.size() == 2) {
        CHECK(tied.candidates[0].score_ppm == tied.candidates[1].score_ppm,
              "tie has equal score");
        CHECK(tied.candidates[0].source_id == "s:1" &&
                  tied.candidates[1].source_id == "s:2",
              "ties ordered by source_id ascending");
    }
}

void test_fail_closed_nodata() {
    std::vector<ConceptNode> src, tgt;
    src.push_back(mk_node("s:a", "repo:alpha", "alpha"));
    tgt.push_back(mk_node("t:a", "repo:beta", "alpha"));

    MiningResult empty_src =
        cyber::kg::mine_concept_isomorphisms({}, tgt);
    CHECK(!empty_src.ok(), "empty source not ok");
    CHECK(empty_src.status == "NODATA:empty-source", "empty source typed NODATA");
    CHECK(empty_src.candidates.empty(), "empty source no candidates");
    auto empty_audit = cyber::kg::promotion_audit(empty_src);
    CHECK(!empty_audit.ok(), "audit not ok on NODATA");
    CHECK(empty_audit.verdict == "NODATA:result-not-ok", "audit NODATA verdict");

    MiningResult empty_tgt = cyber::kg::mine_concept_isomorphisms(src, {});
    CHECK(empty_tgt.status == "NODATA:empty-target", "empty target typed NODATA");

    {
        auto bad = src;
        bad[0].name.clear();
        auto r = cyber::kg::mine_concept_isomorphisms(bad, tgt);
        CHECK(r.status == "NODATA:missing-name:s:a", "missing name typed NODATA");
    }
    {
        auto bad = src;
        bad[0].repo_uid.clear();
        auto r = cyber::kg::mine_concept_isomorphisms(bad, tgt);
        CHECK(r.status == "NODATA:missing-repo:s:a", "missing repo typed NODATA");
    }
    {
        auto bad = tgt;
        bad.push_back(mk_node("s:a", "repo:beta", "dup"));
        auto r = cyber::kg::mine_concept_isomorphisms(src, bad);
        CHECK(r.status == "NODATA:duplicate-node-id:s:a",
              "duplicate id typed NODATA");
    }
    {
        auto bad = src;
        bad[0].neighbors = {"s:does_not_exist"};
        auto r = cyber::kg::mine_concept_isomorphisms(bad, tgt);
        CHECK(r.status == "NODATA:unknown-neighbor:s:a->s:does_not_exist",
              "unknown neighbor typed NODATA");
    }
    {
        auto bad = src;
        bad[0].neighbors = {"s:a"};
        auto r = cyber::kg::mine_concept_isomorphisms(bad, tgt);
        CHECK(r.status == "NODATA:self-neighbor:s:a", "self neighbor typed NODATA");
    }
    {
        auto bad = src;
        bad[0].evidence_refs = {{"ref:bad", "not-a-sha"}};
        auto r = cyber::kg::mine_concept_isomorphisms(bad, tgt);
        CHECK(r.status == "NODATA:malformed-evidence:s:a",
              "malformed evidence typed NODATA");
    }
    {
        auto bad = src;
        bad[0].evidence_refs = {{"ref:x", hex64('1')}, {"ref:x", hex64('2')}};
        auto r = cyber::kg::mine_concept_isomorphisms(bad, tgt);
        CHECK(r.status == "NODATA:conflicting-evidence:s:a",
              "same-node conflicting evidence typed NODATA");
    }
    {
        auto bad = src;
        bad[0].name = "---";
        auto r = cyber::kg::mine_concept_isomorphisms(bad, tgt);
        CHECK(r.status == "NODATA:empty-identifier-tokens:s:a",
              "empty identifier tokens typed NODATA");
    }
    {
        MiningConfig cfg;
        cfg.min_corroborating_signals = 1;
        auto r = cyber::kg::mine_concept_isomorphisms(src, tgt, cfg);
        CHECK(r.status == "NODATA:min-signals-below-2",
              "min signals <2 refused");
    }
    {
        MiningConfig cfg;
        cfg.lexical_min = 0.0;
        auto r = cyber::kg::mine_concept_isomorphisms(src, tgt, cfg);
        CHECK(r.status == "NODATA:invalid-threshold",
              "invalid threshold typed NODATA");
    }
    {
        /* Same-repo pairs are skipped, never proposed. */
        auto same = tgt;
        same[0].repo_uid = "repo:alpha";
        auto r = cyber::kg::mine_concept_isomorphisms(src, same);
        CHECK(r.ok(), "same-repo corpus envelope OK");
        CHECK(r.pairs_evaluated == 0, "same-repo not evaluated");
        CHECK(r.same_repo_pairs_skipped == 1, "same-repo skipped count");
        CHECK(r.candidates.empty(), "same-repo pair not proposed");
    }
}

void test_performance_small() {
    std::vector<ConceptNode> src, tgt;
    constexpr int kN = 120;
    src.reserve(kN);
    tgt.reserve(kN);
    for (int i = 0; i < kN; ++i) {
        src.push_back(mk_node("s:node_" + std::to_string(i), "repo:alpha",
                              "src_fn_" + std::to_string(i)));
        tgt.push_back(mk_node("t:node_" + std::to_string(i), "repo:beta",
                              "tgt_fn_" + std::to_string(i)));
    }
    const auto start = std::chrono::steady_clock::now();
    const MiningResult r = cyber::kg::mine_concept_isomorphisms(src, tgt);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - start)
                                .count();
    CHECK(r.ok(), "perf corpus OK");
    CHECK(r.pairs_evaluated == static_cast<uint64_t>(kN) * kN,
          "perf pairs evaluated");
    CHECK(r.promoted == 0, "perf promoted 0");
    CHECK(elapsed_ms < 2000, "small perf corpus under 2 seconds");
    std::printf("[perf] concept_miner %dx%d pairs=%llu elapsed_ms=%lld\n", kN, kN,
                static_cast<unsigned long long>(r.pairs_evaluated),
                static_cast<long long>(elapsed_ms));
}

} // namespace

int main() {
    test_true_pair_and_decoy();
    test_exactly_two_signals();
    test_single_signal_not_proposed();
    test_evidence_tamper_rejected();
    test_candidate_tamper_detection();
    test_determinism_and_ties();
    test_fail_closed_nodata();
    test_performance_small();

    if (g_failed == 0) {
        std::printf("PASS test_concept_miner (%d checks)\n", g_checks);
        return 0;
    }
    std::fprintf(stderr, "FAIL test_concept_miner: %d/%d checks failed\n",
                 g_failed, g_checks);
    return 1;
}
