// Plan 26 §6 / REQ-A26-12 semantic-edge production wiring tests.
//
// Proves the two R79 adapters are reachable on the production paths:
//   - CrossRepoResolver + semantic_candidates_from_resolution(): resolved
//     edges become candidates with honest evidence tiers; a name-only decoy
//     stays a proposal and never becomes an edge;
//   - WorkspaceIndexer::semantic_edge_baseline(): persisted edges map through
//     semantic_candidate_from_workspace(); include edges stay file-scope,
//     no function evidence is NODATA:semantic-graph-empty, a planted LSP edge
//     is measured, LOW/name-only is never resolved, and an EXACT call without
//     lsp/usr evidence is RED:semantic-edge-unearned;
//   - both exports are deterministic, read-only and receipt-verifiable.
//
// Standalone main; links libcyber_harness.so.

#include "cyber/semantic_edge_eval.hpp"
#include "cyber/symbol_resolver.hpp"
#include "cyber/workspace_index.hpp"

#include "cyber/sqlite_dyn.hpp"
#include "scratch_root.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

using cyber::kg::Confidence;
using cyber::kg::CrossRepoResolver;
using cyber::kg::EvaluatedSemanticEdge;
using cyber::kg::LabelledEdge;
using cyber::kg::ResolvedEdge;
using cyber::kg::ResolutionResult;
using cyber::kg::SemanticCandidate;
using cyber::kg::SemanticEdgeBaseline;
using cyber::kg::SemanticEdgeScope;
using cyber::kg::SemanticEdgeVerdict;
using cyber::kg::SemanticEvidenceClass;
using cyber::kg::SymbolDecl;
using cyber::kg::SymbolKind;
using cyber::workspace::IndexLimits;
using cyber::workspace::IndexResult;
using cyber::workspace::WorkspaceIndexer;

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

SymbolDecl mk_decl(const std::string& repo, const std::string& unit,
                   const std::string& usr, const std::string& qname,
                   const std::string& file) {
    SymbolDecl d;
    d.repo_uid = repo;
    d.unit_id = unit;
    d.language = "cpp";
    d.usr = usr;
    d.qname = qname;
    d.signature_sha256 = "sig:" + usr;
    d.file = file;
    d.line = 1;
    d.kind = SymbolKind::Function;
    d.symbol_uid = cyber::kg::make_symbol_uid(repo, unit, d.language, usr);
    return d;
}

std::string write_text(const fs::path& p, const std::string& content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
    return content;
}

fs::path make_root(const std::string& tag) {
    static test_support::ScratchRoot root;
    static int counter = 0;
    std::error_code ec;
    const fs::path p = root.path() / (tag + "_" + std::to_string(counter++));
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

bool db_exec(const fs::path& db, const std::string& sql) {
    using Api = cyber::sqlite::Api;
    const Api& api = Api::get();
    sqlite3* h = nullptr;
    const int orc = api.open_v2(db.string().c_str(), &h, SQLITE_OPEN_READWRITE, nullptr);
    if (orc != SQLITE_OK || h == nullptr) {
        if (h != nullptr) api.close_v2(h);
        return false;
    }
    char* err = nullptr;
    const bool ok = api.exec(h, sql.c_str(), nullptr, nullptr, &err) == SQLITE_OK;
    if (err != nullptr) api.free(err);
    api.close_v2(h);
    return ok;
}

const EvaluatedSemanticEdge* find_edge(const SemanticEdgeBaseline& b,
                                      const std::string& from,
                                      const std::string& to) {
    for (const auto& e : b.edges) {
        if (e.edge.from_uid == from && e.edge.to_uid == to) return &e;
    }
    return nullptr;
}

bool same_candidates(const std::vector<SemanticCandidate>& a,
                     const std::vector<SemanticCandidate>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        const auto& x = a[i];
        const auto& y = b[i];
        if (x.from_uid != y.from_uid || x.to_uid != y.to_uid ||
            x.relation != y.relation || x.scope != y.scope ||
            x.evidence != y.evidence || x.producer != y.producer ||
            x.evidence_sha256 != y.evidence_sha256 || x.basis != y.basis ||
            x.claimed_resolved != y.claimed_resolved) {
            return false;
        }
    }
    return true;
}

/* ------------------------------------------- production resolver path ---- */

void test_resolver_production_candidates() {
    const SymbolDecl caller = mk_decl("repoA", "uA", "c:@F@caller#", "caller", "a/caller.cpp");
    const SymbolDecl exact = mk_decl("repoA", "uA", "c:@F@exact#", "exact", "a/exact.cpp");
    const SymbolDecl high = mk_decl("repoB", "uB", "c:@F@high#", "lib::high", "b/high.cpp");
    const SymbolDecl med = mk_decl("repoC", "uC", "c:@F@med#", "ns::lib::med", "c/med.cpp");
    /* Name-only decoy: unique simple name inside a declared dependency, but
     * not the qualified name (so qname lookup misses and only the simple-name
     * bucket matches).  The resolver must keep it in proposals. */
    const SymbolDecl decoy =
        mk_decl("repoD", "uD", "c:@F@decoy#", "ns::decoy", "d/decoy.cpp");

    CrossRepoResolver resolver;
    for (const auto& d : {caller, exact, high, med, decoy}) resolver.add_decl(d);
    resolver.add_build_edge("repoA", "repoB", "cmake:target_link_libraries");
    resolver.add_build_edge("repoA", "repoX", "cmake:add_subdirectory");
    resolver.add_build_edge("repoX", "repoC", "import:transitive");
    resolver.add_build_edge("repoA", "repoD", "cmake:dependency");
    resolver.add_ref({caller.symbol_uid, "c:@F@exact#", "a/caller.cpp", 3});
    resolver.add_ref({caller.symbol_uid, "lib::high", "a/caller.cpp", 5});
    resolver.add_ref({caller.symbol_uid, "lib::med", "a/caller.cpp", 7});
    resolver.add_ref({caller.symbol_uid, "decoy", "a/caller.cpp", 9});

    const ResolutionResult res = resolver.resolve();
    CHECK(res.edges.size() == 3, "expected exact/high/medium edges, got " +
                                     std::to_string(res.edges.size()));
    bool decoy_edge = false;
    for (const auto& e : res.edges) {
        if (e.to_uid == decoy.symbol_uid) decoy_edge = true;
    }
    CHECK(!decoy_edge, "name-only decoy became a resolved edge");
    bool decoy_proposal = false;
    for (const auto& p : res.proposals) {
        if (p.max_confidence == Confidence::Low &&
            p.candidate_uids.size() == 1 &&
            p.candidate_uids.front() == decoy.symbol_uid) {
            decoy_proposal = true;
        }
    }
    CHECK(decoy_proposal, "name-only decoy lost its LOW proposal");

    const std::vector<SemanticCandidate> cands =
        cyber::kg::semantic_candidates_from_resolution(res);
    CHECK(cands.size() == res.edges.size(), "one candidate per resolved edge");
    CHECK(cands.size() == 3, "expected 3 candidates");

    const SemanticCandidate* c_exact = nullptr;
    const SemanticCandidate* c_high = nullptr;
    const SemanticCandidate* c_med = nullptr;
    bool decoy_candidate = false;
    for (const auto& c : cands) {
        CHECK(c.producer == "symbol_resolver", "candidate producer is symbol_resolver");
        CHECK(c.scope == SemanticEdgeScope::FunctionSemantic, "resolver edge is function scope");
        CHECK(c.evidence_sha256.size() == 64, "evidence digest bound");
        if (c.to_uid == exact.symbol_uid) c_exact = &c;
        if (c.to_uid == high.symbol_uid) c_high = &c;
        if (c.to_uid == med.symbol_uid) c_med = &c;
        if (c.to_uid == decoy.symbol_uid) decoy_candidate = true;
    }
    CHECK(!decoy_candidate, "name-only decoy must not appear as a semantic candidate");
    CHECK(c_exact != nullptr && c_high != nullptr && c_med != nullptr,
          "all three resolved edges have candidates");
    if (c_exact != nullptr) {
        CHECK(c_exact->evidence == SemanticEvidenceClass::LspDefinition,
              "EXACT usr edge maps to precise lsp-definition evidence");
        CHECK(cyber::kg::evidence_backed(c_exact->evidence), "exact edge is evidence-backed");
        CHECK(c_exact->claimed_resolved, "exact claim recorded");
    }
    if (c_high != nullptr) {
        CHECK(c_high->evidence == SemanticEvidenceClass::DeclaredDependency,
              "HIGH build-dependency edge is structural evidence");
        CHECK(!cyber::kg::evidence_backed(c_high->evidence), "HIGH edge is not precise");
    }
    if (c_med != nullptr) {
        CHECK(c_med->evidence == SemanticEvidenceClass::BuildGraph,
              "MEDIUM import-path edge is structural build-graph evidence");
        CHECK(!cyber::kg::evidence_backed(c_med->evidence), "MEDIUM edge is not precise");
    }

    /* Evaluate the production candidates: only the exact usr edge resolves;
     * high/medium claims are demoted to structural proposals, never red. */
    cyber::kg::SemanticEdgeRequest req;
    req.candidates = cands;
    LabelledEdge truth;
    truth.from_uid = caller.symbol_uid;
    truth.to_uid = exact.symbol_uid;
    truth.is_true_edge = true;
    req.labelled.push_back(truth);
    const SemanticEdgeBaseline baseline = cyber::kg::evaluate_semantic_edges(req);
    CHECK(baseline.counts.function_resolved == 1, "only the exact usr edge resolved");
    CHECK(baseline.counts.function_structural == 2, "high/medium stay structural proposals");
    CHECK(baseline.counts.demoted_claims == 2, "structural claims are demoted, not precise");
    CHECK(baseline.counts.unearned_resolved == 0, "no unearned resolved edge");
    CHECK(baseline.counts.function_low == 0, "no weak function candidate from resolved edges");
    CHECK(baseline.true_positives == 1 && baseline.false_positives == 0,
          "production exact edge is a true positive");
    CHECK(baseline.precision == 1.0, "precision is 1.0 for the exact edge");
    const auto* ev_exact = find_edge(baseline, caller.symbol_uid, exact.symbol_uid);
    CHECK(ev_exact != nullptr && ev_exact->verdict == SemanticEdgeVerdict::Resolved &&
              ev_exact->counted_precise,
          "exact edge is counted precise");
    for (const auto& e : baseline.edges) {
        if (e.edge.to_uid == high.symbol_uid || e.edge.to_uid == med.symbol_uid) {
            CHECK(e.verdict == SemanticEdgeVerdict::Proposal, "structural edge is a proposal");
            CHECK(!e.counted_precise, "structural edge is never counted precise");
        }
    }

    /* A weak edge handed straight to the resolver adapter is never promoted. */
    ResolvedEdge weak;
    weak.from_uid = caller.symbol_uid;
    weak.to_uid = decoy.symbol_uid;
    weak.relation = "references";
    weak.confidence = Confidence::Low;
    weak.evidence = "unique qname in dependency";
    const auto weak_c = cyber::kg::semantic_candidate_from_resolved(weak);
    CHECK(weak_c.evidence == SemanticEvidenceClass::UniqueName, "LOW maps to unique-name");
    CHECK(!weak_c.claimed_resolved, "LOW claim is not resolved");
    cyber::kg::SemanticEdgeRequest weak_req;
    weak_req.candidates.push_back(weak_c);
    weak_req.labelled.push_back(truth);
    const SemanticEdgeBaseline weak_b = cyber::kg::evaluate_semantic_edges(weak_req);
    CHECK(weak_b.counts.function_resolved == 0, "name-only edge never resolves");
    CHECK(weak_b.counts.function_low == 1, "name-only edge is a LOW proposal");
    CHECK(weak_b.counts.unearned_resolved == 0, "unclaimed LOW is not a cut-wire violation");

    /* Deterministic resolver -> candidate export. */
    const ResolutionResult res2 = resolver.resolve();
    const auto cands2 = cyber::kg::semantic_candidates_from_resolution(res2);
    CHECK(same_candidates(cands, cands2), "resolver candidate export is deterministic");
}

/* -------------------------------------------- production workspace path --- */

bool build_include_only_workspace(const fs::path& root, const fs::path& db) {
    write_text(root / "A" / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");
    write_text(root / "A" / "src" / "main.cpp",
               "#include \"beta/util.hpp\"\nint main() { return 0; }\n");
    write_text(root / "B" / "Cargo.toml", "[package]\nname=\"beta\"\n");
    write_text(root / "B" / "include" / "beta" / "util.hpp", "int util_fn();\n");
    write_text(root / "A" / "compile_commands.json",
               "[\n{\"directory\":\"" + (root / "A" / "build").generic_string() +
                   "\",\"command\":\"c++ -I" + (root / "B" / "include").generic_string() +
                   " -c src/main.cpp\",\"file\":\"" +
                   (root / "A" / "src" / "main.cpp").generic_string() + "\"}\n]\n");
    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "include workspace index truncated: " + r.reason);
    CHECK(r.edges > 0, "fixture produced no include edges");
    return true;
}

void test_workspace_baseline_empty_is_typed() {
    const fs::path root = make_root("wiring_empty");
    const fs::path db = root / "empty.db";
    WorkspaceIndexer idx(db);
    CHECK(idx.semantic_edge_candidates().empty(), "fresh ledger has no candidates");
    const SemanticEdgeBaseline b = idx.semantic_edge_baseline();
    CHECK(b.state == "NODATA:semantic-graph-empty", "empty ledger state: " + b.state);
    CHECK(b.verdict == "NODATA:semantic-graph-empty", "empty ledger verdict");
    CHECK(b.counts.candidates == 0, "empty ledger has zero candidates");
    CHECK(b.counts.function_resolved == 0, "empty ledger has zero function edges");
    CHECK(cyber::kg::verify_semantic_edge_receipt(b.report_json),
          "empty baseline report receipt verifies");
}

void test_workspace_baseline_include_separated_and_deterministic() {
    const fs::path root = make_root("wiring_include");
    const fs::path db = root / "include.db";
    if (!build_include_only_workspace(root, db)) return;

    WorkspaceIndexer idx(db);
    const std::string digest_before = idx.digest();
    const auto cands1 = idx.semantic_edge_candidates();
    const auto cands2 = idx.semantic_edge_candidates();
    CHECK(!cands1.empty(), "include fixture produced no semantic candidates");
    CHECK(same_candidates(cands1, cands2), "workspace candidate export is deterministic");
    bool saw_include = false;
    for (const auto& c : cands1) {
        CHECK(c.producer == "workspace_index", "workspace candidate producer");
        if (c.scope == SemanticEdgeScope::FileInclude) saw_include = true;
    }
    CHECK(saw_include, "include edges are file-scope candidates");

    const SemanticEdgeBaseline b1 = idx.semantic_edge_baseline();
    const SemanticEdgeBaseline b2 = idx.semantic_edge_baseline();
    CHECK(b1.state == "NODATA:semantic-graph-empty",
          "include-only ledger has no function evidence: " + b1.state);
    CHECK(b1.verdict == "NODATA:semantic-graph-empty", "include-only verdict is typed NODATA");
    CHECK(b1.counts.file_include_candidates == cands1.size(),
          "include candidates stay in file scope");
    CHECK(b1.counts.file_include_resolved > 0, "file include edge measured as resolved-file");
    CHECK(b1.counts.function_candidates == 0, "no include edge entered function candidates");
    CHECK(b1.counts.function_resolved == 0, "no include edge became a function edge");
    CHECK(b1.report_json == b2.report_json, "workspace baseline report is deterministic");
    CHECK(b1.receipt_sha256 == b2.receipt_sha256, "workspace receipt is deterministic");
    CHECK(cyber::kg::verify_semantic_edge_receipt(b1.report_json), "workspace receipt verifies");
    CHECK(idx.digest() == digest_before, "baseline export mutated the ledger digest");
}

void test_workspace_baseline_measurement_and_tamper() {
    const fs::path root = make_root("wiring_measure");
    const fs::path db = root / "measure.db";
    if (!build_include_only_workspace(root, db)) return;

    WorkspaceIndexer idx(db);
    const std::string from_uid = "sym_lsp_caller";
    const std::string to_uid = "sym_lsp_callee";
    const std::string lsp_evidence =
        "lsp:clangd:repoB:src/foo.cpp:10:2";

    /* Plant the production LSP edge shape: EXACT calls with lsp: evidence. */
    CHECK(db_exec(db,
                  "INSERT OR REPLACE INTO edges(from_uid,to_uid,relation,confidence,evidence) "
                  "VALUES('" + from_uid + "','" + to_uid + "','calls','EXACT','" +
                      lsp_evidence + "')"),
          "failed to plant LSP edge");

    LabelledEdge truth;
    truth.from_uid = from_uid;
    truth.to_uid = to_uid;
    truth.is_true_edge = true;
    std::vector<LabelledEdge> labelled{truth};

    const auto cands = idx.semantic_edge_candidates();
    SemanticCandidate lsp_cand;
    bool found_lsp = false;
    for (const auto& c : cands) {
        if (c.from_uid == from_uid && c.to_uid == to_uid) {
            lsp_cand = c;
            found_lsp = true;
        }
    }
    CHECK(found_lsp, "planted LSP edge exported as a candidate");
    if (found_lsp) {
        CHECK(lsp_cand.scope == SemanticEdgeScope::FunctionSemantic, "calls is function scope");
        CHECK(lsp_cand.evidence == SemanticEvidenceClass::LspDefinition, "lsp evidence precise");
        CHECK(lsp_cand.claimed_resolved, "EXACT claim recorded");
        CHECK(lsp_cand.evidence_sha256.size() == 64, "workspace evidence digest bound");
    }

    const SemanticEdgeBaseline measured = idx.semantic_edge_baseline(labelled);
    CHECK(measured.counts.function_resolved == 1, "planted LSP edge measured as resolved");
    CHECK(measured.counts.file_include_resolved > 0,
          "include edges still counted separately while function edge measured");
    CHECK(measured.counts.function_low == 0, "no LOW edge in the LSP fixture");
    CHECK(measured.true_positives == 1 && measured.false_positives == 0,
          "labelled LSP edge is a true positive");
    CHECK(measured.precision == 1.0, "precision is 1.0 for the labelled edge");
    CHECK(measured.precision_state.rfind("MEASURED:", 0) == 0,
          "precision is measured, got " + measured.precision_state);
    CHECK(measured.state == "RED:semantic-edge-precision-below-0.99",
          "one edge cannot certify 0.99: " + measured.state);
    CHECK(cyber::kg::verify_semantic_edge_receipt(measured.report_json),
          "measured report receipt verifies");
    const auto* ev = find_edge(measured, from_uid, to_uid);
    CHECK(ev != nullptr && ev->verdict == SemanticEdgeVerdict::Resolved &&
              ev->counted_precise && ev->state == "RESOLVED:EXACT",
          "LSP edge evaluated as RESOLVED:EXACT");

    const SemanticEdgeBaseline again = idx.semantic_edge_baseline(labelled);
    CHECK(again.report_json == measured.report_json,
          "measured workspace baseline report is deterministic");

    /* Fixture tamper: an expected digest that differs from the computed one
     * is the typed RED:fixture-tampered state, never a silent pass. */
    const std::string fixture =
        cyber::kg::semantic_fixture_sha256(cands, labelled);
    CHECK(fixture == measured.fixture_sha256, "baseline fixture digest matches export");
    const SemanticEdgeBaseline ok_expected =
        idx.semantic_edge_baseline(labelled, {}, fixture);
    CHECK(ok_expected.state == measured.state,
          "matching expected fixture digest leaves the baseline unchanged");
    const SemanticEdgeBaseline tampered =
        idx.semantic_edge_baseline(labelled, {}, std::string(64, '0'));
    CHECK(tampered.state == "RED:fixture-tampered",
          "mismatched fixture digest is RED:fixture-tampered, got " + tampered.state);
    CHECK(tampered.verdict == "NODATA:fixture-tampered", "tampered verdict is typed");

    /* Name-only tamper: a LOW calls row is never promoted to a resolved
     * function edge even when present in the persisted ledger. */
    CHECK(db_exec(db,
                  "INSERT OR REPLACE INTO edges(from_uid,to_uid,relation,confidence,evidence) "
                  "VALUES('fn_low_from','fn_low_to','calls','LOW','unique-name-decoy')"),
          "failed to plant LOW decoy edge");
    const SemanticEdgeBaseline with_low = idx.semantic_edge_baseline(labelled);
    CHECK(with_low.counts.function_resolved == 1,
          "LOW decoy did not add a resolved function edge");
    CHECK(with_low.counts.function_low == 1, "LOW decoy counted as function LOW");
    CHECK(with_low.counts.unearned_resolved == 0, "unclaimed LOW is not unearned");
    const auto* low_ev = find_edge(with_low, "fn_low_from", "fn_low_to");
    CHECK(low_ev != nullptr && low_ev->verdict == SemanticEdgeVerdict::ProposalLow &&
              low_ev->state == "LOW:name-only" && !low_ev->counted_precise,
          "LOW edge stays LOW:name-only and uncounted");

    /* Typed cut-wire violation: an EXACT calls row with no lsp/usr evidence
     * is path-heuristic weak evidence that still claims resolved. */
    CHECK(db_exec(db,
                  "INSERT OR REPLACE INTO edges(from_uid,to_uid,relation,confidence,evidence) "
                  "VALUES('fn_forged_from','fn_forged_to','calls','EXACT','name-only-guess')"),
          "failed to plant forged EXACT edge");
    const SemanticEdgeBaseline forged = idx.semantic_edge_baseline(labelled);
    CHECK(forged.state == "RED:semantic-edge-unearned",
          "forged EXACT call is RED:semantic-edge-unearned, got " + forged.state);
    CHECK(forged.counts.unearned_resolved == 1, "one unearned resolved claim");
    CHECK(forged.counts.function_red == 1, "forged edge counted RED");
    CHECK(forged.counts.function_resolved == 1,
          "forged edge did not increase resolved count");
    const auto* forged_ev = find_edge(forged, "fn_forged_from", "fn_forged_to");
    CHECK(forged_ev != nullptr && forged_ev->verdict == SemanticEdgeVerdict::Red &&
              forged_ev->state == "RED:semantic-edge-unearned" &&
              !forged_ev->counted_precise,
          "forged edge is RED and uncounted");
}

} // namespace

int main() {
    ::setenv("CYBER_LSP_DISABLE", "1", 1);
    test_resolver_production_candidates();
    test_workspace_baseline_empty_is_typed();
    test_workspace_baseline_include_separated_and_deterministic();
    test_workspace_baseline_measurement_and_tamper();

    if (g_failed != 0) {
        std::cerr << g_failed << " check(s) failed\n";
        return 1;
    }
    std::cout << "semantic_edge_wiring: all checks passed\n";
    return 0;
}
