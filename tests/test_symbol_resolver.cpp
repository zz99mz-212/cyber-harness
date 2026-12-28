// Plan 20 §2-§3 core tests: path-free symbol identity, confidence lattice and
// the hard no-false-merge rule.  Standalone main; links the existing library.

#include "cyber/symbol_resolver.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>

using cyber::kg::ChainStatus;
using cyber::kg::Confidence;
using cyber::kg::CrossRepoResolver;
using cyber::kg::EvidenceChainReport;
using cyber::kg::SymbolEdgeAssertion;
using cyber::kg::EvidenceLedger;
using cyber::kg::LedgerAppend;
using cyber::kg::Proposal;
using cyber::kg::ResolutionResult;
using cyber::kg::ResolvedEdge;
using cyber::kg::SymbolDecl;
using cyber::kg::SymbolKind;
using cyber::kg::SymbolRef;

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

SymbolDecl mk(const std::string& repo,
              const std::string& unit,
              const std::string& usr,
              const std::string& qname,
              const std::string& file,
              uint32_t line = 1) {
    SymbolDecl d;
    d.repo_uid = repo;
    d.unit_id = unit;
    d.language = "cpp";
    d.usr = usr;
    d.qname = qname;
    d.signature_sha256 = "sig:" + usr;
    d.file = file;
    d.line = line;
    d.kind = SymbolKind::Function;
    d.symbol_uid = cyber::kg::make_symbol_uid(repo, unit, d.language, usr);
    return d;
}

std::string hex64(char c) { return std::string(64, c); }

SymbolEdgeAssertion mk_assertion(uint64_t generation, char evidence) {
    SymbolEdgeAssertion a;
    a.from_uid = "sym_from";
    a.to_uid = "sym_to";
    a.relation = "references";
    a.confidence = Confidence::High;
    a.producer = "buildgraph";
    a.evidence_sha256 = hex64(evidence);
    a.generation = generation;
    return a;
}

bool has_edge_between(const ResolutionResult& r, const std::string& a, const std::string& b) {
    for (const auto& e : r.edges) {
        if ((e.from_uid == a && e.to_uid == b) || (e.from_uid == b && e.to_uid == a)) {
            return true;
        }
    }
    return false;
}

std::string serialize(const ResolutionResult& r) {
    std::ostringstream os;
    for (const auto& e : r.edges) {
        os << "E|" << e.from_uid << "|" << e.to_uid << "|" << e.relation << "|"
           << static_cast<int>(e.confidence) << "|" << e.evidence << "\n";
    }
    for (const auto& p : r.proposals) {
        os << "P|" << p.ref.from_uid << "|" << p.ref.name << "|" << p.ref.file << "|"
           << p.ref.line << "|" << static_cast<int>(p.max_confidence) << "|";
        for (const auto& c : p.candidate_uids) os << c << ",";
        os << "\n";
    }
    os << "U|" << r.unresolved << "\n";
    return os.str();
}

CrossRepoResolver build_fixture(bool reverse) {
    const SymbolDecl caller = mk("repoA", "uA", "c:@F@caller#", "caller", "a/caller.cpp");
    const SymbolDecl exact = mk("repoA", "uA", "c:@F@exact#", "exact", "a/exact.cpp");
    const SymbolDecl high = mk("repoB", "uB", "c:@F@high#", "lib::high", "b/high.cpp");
    const SymbolDecl medium = mk("repoC", "uC", "c:@F@med#", "ns::lib::med", "c/med.cpp");
    const SymbolDecl dup1 = mk("repoD", "uD", "c:@F@dup#1", "dup", "d/1.cpp");
    const SymbolDecl dup2 = mk("repoD", "uD2", "c:@F@dup#2", "dup", "d/2.cpp");

    std::vector<SymbolDecl> decls{caller, exact, high, medium, dup1, dup2};
    std::vector<SymbolRef> refs{
        {caller.symbol_uid, "c:@F@exact#", "a/caller.cpp", 3},
        {caller.symbol_uid, "lib::high", "a/caller.cpp", 5},
        {caller.symbol_uid, "lib::med", "a/caller.cpp", 7},
        {caller.symbol_uid, "dup", "a/caller.cpp", 9},
    };
    std::vector<std::tuple<std::string, std::string, std::string>> builds{
        {"repoA", "repoB", "cmake:target_link_libraries"},
        {"repoA", "repoX", "cmake:add_subdirectory"},
        {"repoX", "repoC", "import:transitive"},
        {"repoA", "repoD", "cmake:dependency"},
    };

    if (reverse) {
        std::reverse(decls.begin(), decls.end());
        std::reverse(refs.begin(), refs.end());
        std::reverse(builds.begin(), builds.end());
    }

    CrossRepoResolver r;
    for (const auto& d : decls) r.add_decl(d);
    for (const auto& ref : refs) r.add_ref(ref);
    for (const auto& b : builds) {
        r.add_build_edge(std::get<0>(b), std::get<1>(b), std::get<2>(b));
    }
    return r;
}

void test_no_false_merge() {
    CrossRepoResolver r;
    const SymbolDecl a = mk("repoA", "uA", "c:@F@main#a", "main", "a/main.cpp");
    const SymbolDecl b = mk("repoB", "uB", "c:@F@main#b", "main", "b/main.cpp");
    r.add_decl(a);
    r.add_decl(b);
    r.add_ref({a.symbol_uid, "main", "a/caller.cpp", 10});
    r.add_ref({b.symbol_uid, "main", "b/caller.cpp", 20});

    const ResolutionResult res = r.resolve();
    CHECK(res.edges.empty(), "name collision must produce zero edges");
    CHECK(!has_edge_between(res, a.symbol_uid, b.symbol_uid), "no edge between the two mains");
    CHECK(res.proposals.size() == 2, "expected two proposals (one per reference)");
    for (const auto& p : res.proposals) {
        CHECK(p.max_confidence == Confidence::NoData, "ambiguous name is NODATA");
        CHECK(p.candidate_uids.size() == 2, "both mains are candidates");
        CHECK(std::find(p.candidate_uids.begin(), p.candidate_uids.end(), a.symbol_uid) !=
                  p.candidate_uids.end(),
              "candidate contains main A");
        CHECK(std::find(p.candidate_uids.begin(), p.candidate_uids.end(), b.symbol_uid) !=
                  p.candidate_uids.end(),
              "candidate contains main B");
    }
    CHECK(res.unresolved == 2, "both references unresolved");
}

void test_high_build_dependency() {
    CrossRepoResolver r;
    const SymbolDecl caller = mk("repoA", "uA", "c:@F@caller#", "caller", "a/caller.cpp");
    const SymbolDecl callee = mk("repoB", "uB", "c:@F@foo#", "lib::foo", "b/foo.cpp");
    r.add_decl(caller);
    r.add_decl(callee);
    r.add_build_edge("repoA", "repoB", "cmake:target_link_libraries");
    r.add_ref({caller.symbol_uid, "lib::foo", "a/caller.cpp", 5});

    const ResolutionResult res = r.resolve();
    CHECK(res.edges.size() == 1, "declared dependency + unique qname is one edge");
    if (res.edges.size() == 1) {
        CHECK(res.edges[0].to_uid == callee.symbol_uid, "edge targets the callee");
        CHECK(res.edges[0].confidence == Confidence::High, "confidence is HIGH");
        CHECK(res.edges[0].relation == "references", "relation is references");
        CHECK(res.edges[0].evidence.find("cmake:target_link_libraries") != std::string::npos,
              "evidence names the build edge");
    }
    CHECK(res.proposals.empty(), "no proposal when an edge is admitted");
}

void test_exact_usr() {
    CrossRepoResolver r;
    const SymbolDecl target = mk("repoA", "uA", "c:@F@bar#", "bar", "a/bar.cpp");
    const SymbolDecl caller = mk("repoA", "uA", "c:@F@caller#", "caller", "a/caller.cpp");
    r.add_decl(target);
    r.add_decl(caller);
    r.add_ref({caller.symbol_uid, "c:@F@bar#", "a/caller.cpp", 3});

    const ResolutionResult res = r.resolve();
    CHECK(res.edges.size() == 1, "usr identity gives one edge");
    if (res.edges.size() == 1) {
        CHECK(res.edges[0].to_uid == target.symbol_uid, "edge targets the usr match");
        CHECK(res.edges[0].confidence == Confidence::Exact, "confidence is EXACT");
    }
}

void test_medium_import() {
    CrossRepoResolver r;
    const SymbolDecl caller = mk("repoA", "uA", "c:@F@caller#", "caller", "a/caller.cpp");
    const SymbolDecl target = mk("repoB", "uB", "c:@F@widget#", "ns::lib::widget", "b/widget.cpp");
    r.add_decl(caller);
    r.add_decl(target);
    r.add_build_edge("repoA", "repoX", "cmake:add_subdirectory");
    r.add_build_edge("repoX", "repoB", "import:transitive");
    r.add_ref({caller.symbol_uid, "lib::widget", "a/caller.cpp", 7});

    const ResolutionResult res = r.resolve();
    CHECK(res.edges.size() == 1, "reachable import path + unique name is one edge");
    if (res.edges.size() == 1) {
        CHECK(res.edges[0].to_uid == target.symbol_uid, "edge targets the import");
        CHECK(res.edges[0].confidence == Confidence::Medium, "confidence is MEDIUM");
        CHECK(res.edges[0].evidence.find(";triage=import-path-unique-suffix") !=
                  std::string::npos,
              "the MEDIUM promotion carries its own triage basis");
        CHECK(res.edges[0].evidence.find("cp95=") != std::string::npos,
              "the MEDIUM promotion carries a CP receipt");
    }
}

void test_ambiguous_proposal() {
    CrossRepoResolver r;
    const SymbolDecl caller = mk("repoA", "uA", "c:@F@caller#", "caller", "a/caller.cpp");
    const SymbolDecl t1 = mk("repoB", "uB", "c:@F@dup#1", "dup", "b/1.cpp");
    const SymbolDecl t2 = mk("repoB", "uB2", "c:@F@dup#2", "dup", "b/2.cpp");
    r.add_decl(caller);
    r.add_decl(t1);
    r.add_decl(t2);
    r.add_build_edge("repoA", "repoB", "cmake:dependency");
    r.add_ref({caller.symbol_uid, "dup", "a/caller.cpp", 9});

    const ResolutionResult res = r.resolve();
    CHECK(res.edges.empty(), "two candidates never become an edge");
    CHECK(res.proposals.size() == 1, "one ambiguous proposal");
    if (res.proposals.size() == 1) {
        CHECK(res.proposals[0].max_confidence == Confidence::NoData, "ambiguous is NODATA");
        CHECK(res.proposals[0].candidate_uids.size() == 2, "both candidates listed");
    }
    CHECK(res.unresolved == 1, "ambiguous reference is unresolved");
}

void test_low_proposal_only() {
    CrossRepoResolver r;
    const SymbolDecl caller = mk("repoA", "uA", "c:@F@caller#", "caller", "a/caller.cpp");
    const SymbolDecl target = mk("repoB", "uB", "c:@F@helper#", "ns::helper", "b/helper.cpp");
    r.add_decl(caller);
    r.add_decl(target);
    r.add_build_edge("repoA", "repoB", "cmake:dependency");
    r.add_ref({caller.symbol_uid, "helper", "a/caller.cpp", 11});

    const ResolutionResult res = r.resolve();
    CHECK(res.edges.empty(), "unique name in a dependency is never an edge");
    CHECK(res.proposals.size() == 1, "it is a proposal");
    if (res.proposals.size() == 1) {
        CHECK(res.proposals[0].max_confidence == Confidence::Low, "proposal is LOW");
    }
}

void test_path_free_identity() {
    const std::string uid1 =
        cyber::kg::make_symbol_uid("repoA", "uA", "cpp", "c:@F@bar#");
    const std::string uid2 =
        cyber::kg::make_symbol_uid("repoA", "uA", "cpp", "c:@F@bar#");
    CHECK(uid1 == uid2, "same identity inputs give the same uid");

    SymbolDecl d1 = mk("repoA", "uA", "c:@F@bar#", "bar", "a/old.cpp");
    SymbolDecl d2 = d1;
    d2.file = "moved/new.cpp";
    d2.aliased_from_uid = "sym_path_bearing_predecessor";
    CHECK(d1.symbol_uid == d2.symbol_uid, "a file move does not rename a symbol");
    CHECK(d2.symbol_uid ==
              cyber::kg::make_symbol_uid(d2.repo_uid, d2.unit_id, d2.language, d2.usr),
          "uid ignores the file path");
    CHECK(d2.aliased_from_uid != d2.symbol_uid, "the migration alias is separate from identity");
    CHECK(d1.file != d2.file, "the locator changes while the identity does not");

    // A different repo/unit/usr must change the uid.
    CHECK(cyber::kg::make_symbol_uid("repoB", "uA", "cpp", "c:@F@bar#") != uid1,
          "repo is part of identity");
    CHECK(cyber::kg::make_symbol_uid("repoA", "uB", "cpp", "c:@F@bar#") != uid1,
          "unit is part of identity");
    CHECK(cyber::kg::make_symbol_uid("repoA", "uA", "rust", "c:@F@bar#") != uid1,
          "language is part of identity");

    std::cout << "[identity] path=" << d2.file << " uid=" << d2.symbol_uid
              << " alias=" << d2.aliased_from_uid << "\n";
}

void test_determinism() {
    CrossRepoResolver r = build_fixture(false);
    const std::string run1 = serialize(r.resolve());
    const std::string run2 = serialize(r.resolve());
    CHECK(run1 == run2, "two runs on one resolver are identical");

    CrossRepoResolver reversed = build_fixture(true);
    const std::string run3 = serialize(reversed.resolve());
    CHECK(run1 == run3, "insertion order does not change the result");

    // Sanity: the fixture actually exercises edges and proposals.
    CHECK(run1.find("E|") != std::string::npos, "fixture produced an edge");
    CHECK(run1.find("P|") != std::string::npos, "fixture produced a proposal");
}

void test_same_qname_two_repos() {
    const SymbolDecl a = mk("repoA", "uA", "c:@F@main#", "main", "a/main.cpp");
    const SymbolDecl b = mk("repoB", "uB", "c:@F@main#", "main", "b/main.cpp");
    CHECK(a.symbol_uid != b.symbol_uid, "same qname and usr in two repos are two uids");

    CrossRepoResolver r;
    r.add_decl(a);
    r.add_decl(b);
    r.add_ref({a.symbol_uid, "main", "a/caller.cpp", 10});
    const ResolutionResult res = r.resolve();

    CHECK(res.edges.empty(), "name-only across repos never becomes an edge");
    CHECK(res.proposals.size() == 1, "it is a proposal");
    if (res.proposals.size() == 1) {
        CHECK(res.proposals[0].max_confidence == Confidence::NoData, "proposal is NODATA");
        CHECK(res.proposals[0].candidate_uids.size() == 2, "both repos are candidates");
    }
    std::cout << "[identity] main@repoA=" << a.symbol_uid
              << " main@repoB=" << b.symbol_uid << "\n";
}

void test_name_only_never_edge() {
    CrossRepoResolver r;
    const SymbolDecl caller = mk("repoA", "uA", "c:@F@caller#", "caller", "a/caller.cpp");
    const SymbolDecl target = mk("repoB", "uB", "c:@F@only#", "ns::only", "b/only.cpp");
    r.add_decl(caller);
    r.add_decl(target);
    r.add_ref({caller.symbol_uid, "only", "a/caller.cpp", 4});

    const ResolutionResult res = r.resolve();
    CHECK(res.edges.empty(), "a unique name with no build/import/usr evidence is never an edge");
    CHECK(res.proposals.size() == 1, "it is a proposal");
    if (res.proposals.size() == 1) {
        CHECK(res.proposals[0].max_confidence == Confidence::NoData, "unique name-only is NODATA");
    }
    CHECK(res.unresolved == 1, "the reference stays unresolved");
}

void test_evidence_ledger_append_supersede() {
    EvidenceLedger ledger;
    const SymbolEdgeAssertion gen1 = mk_assertion(1, 'a');
    const SymbolEdgeAssertion gen2 = mk_assertion(2, 'b');

    CHECK(ledger.append(gen1) == LedgerAppend::Appended, "generation 1 appends");
    CHECK(ledger.append(gen2) == LedgerAppend::Appended, "generation 2 appends");
    CHECK(ledger.size() == 2, "append-only keeps both rows");
    CHECK(ledger.superseded(0), "generation 1 is superseded by generation 2");
    CHECK(!ledger.superseded(1), "generation 2 is current");

    const std::vector<SymbolEdgeAssertion> current = ledger.current();
    CHECK(current.size() == 1, "one current row per key");
    if (current.size() == 1) {
        CHECK(current[0].generation == 2, "the later generation wins");
        CHECK(current[0].evidence_sha256 == hex64('b'), "the later evidence wins");
    }

    SymbolEdgeAssertion other = mk_assertion(1, 'c');
    other.to_uid = "sym_other";
    CHECK(ledger.append(other) == LedgerAppend::Appended, "a distinct key appends");
    CHECK(ledger.current().size() == 2, "distinct keys are not superseded");
    CHECK(!ledger.superseded(2), "the distinct key is current");

    EvidenceLedger same;
    same.append(gen1);
    same.append(gen2);
    same.append(other);
    CHECK(same.digest() == ledger.digest(), "same append sequence gives the same digest");

    EvidenceLedger reordered;
    reordered.append(gen2);
    reordered.append(gen1);
    reordered.append(other);
    CHECK(reordered.digest() != ledger.digest(), "append order is part of the log");

    std::cout << "[ledger] rows=" << ledger.size()
              << " current=" << ledger.current().size()
              << " digest=" << ledger.digest() << "\n";
}

void test_evidence_required() {
    EvidenceLedger ledger;
    const SymbolEdgeAssertion base = mk_assertion(1, 'a');

    SymbolEdgeAssertion no_evidence = base;
    no_evidence.evidence_sha256.clear();
    CHECK(ledger.append(no_evidence) == LedgerAppend::RejectedMissingEvidence,
          "a row without evidence_sha is rejected");

    SymbolEdgeAssertion bad_evidence = base;
    bad_evidence.evidence_sha256 = "deadbeef";
    CHECK(ledger.append(bad_evidence) == LedgerAppend::RejectedInvalidEvidence,
          "a non-SHA-256 evidence value is rejected");

    SymbolEdgeAssertion no_producer = base;
    no_producer.producer.clear();
    CHECK(ledger.append(no_producer) == LedgerAppend::RejectedEmptyProducer,
          "a row without a producer is rejected");

    CHECK(ledger.size() == 0, "rejected rows never enter the ledger");
}

/* ---------------------------------------------------------------------------
 * W13 / DSC-06: stratified promotion precision and hard name-only distractors
 * ------------------------------------------------------------------------- */

struct CpReceipt {
    bool     parsed    = false;
    uint64_t n         = 0;
    uint64_t k         = 0;
    double   cp95      = 0.0;
    bool     certified = false;
};

/* Parse "cp95=n=<n>;k=<k>;cp95=<bound>;<certified|uncertified>" out of the
 * triage annotation the resolver stamps on every promoted edge. */
CpReceipt parse_cp_receipt(const std::string& evidence) {
    CpReceipt out;
    const std::size_t p = evidence.find("cp95=n=");
    if (p == std::string::npos) return out;
    unsigned long long n = 0;
    unsigned long long k = 0;
    double cp = 0.0;
    char tag[32] = {0};
    if (std::sscanf(evidence.c_str() + p, "cp95=n=%llu;k=%llu;cp95=%lf;%31s",
                    &n, &k, &cp, tag) != 4) {
        return out;
    }
    out.n         = static_cast<uint64_t>(n);
    out.k         = static_cast<uint64_t>(k);
    out.cp95      = cp;
    out.certified = std::string(tag) == "certified";
    out.parsed    = true;
    return out;
}

/*
 * A stratified sample of admissible promotions (exact USR, and declared build
 * dependency + globally unique qualified name) plus the hard distractors
 * (main/init/parse/run defined in 57 repos each).
 *
 * Every promotion is checked against ground truth: the edge must target the
 * declaration the reference actually named.  Zero false promotions on the
 * distractors, and the per-stratum Clopper-Pearson 95% lower bound reported by
 * the resolver must reach 0.99.  With k=n trials and no contradiction that
 * needs n >= 299 (0.05^(1/299) >= 0.99), so the sample is 320 per stratum: the
 * task's >= 200 minimum is necessary but not sufficient for the 0.99 bound.
 */
void test_w13_stratified_promotion_precision() {
    constexpr int kPerStratum = 320;
    constexpr int kDistractorRepos = 57;
    static const char* const kDistractorNames[] = {"main", "init", "parse", "run"};

    CrossRepoResolver r;
    const SymbolDecl caller = mk("repoCaller", "uCaller", "c:@F@caller#", "caller", "caller.cpp");
    r.add_decl(caller);

    std::vector<std::string> expected_uids;
    for (int i = 0; i < kPerStratum; ++i) {
        const std::string is = std::to_string(i);
        const SymbolDecl exact = mk("repoCaller", "uCaller", "c:@F@exact_" + is + "#",
                                    "exact::fn_" + is, "exact.cpp", 10 + static_cast<uint32_t>(i));
        r.add_decl(exact);
        expected_uids.push_back(exact.symbol_uid);

        const SymbolDecl dep = mk("repoDep_" + is, "uDep_" + is, "c:@F@dep_" + is + "#",
                                  "uniq::fn_" + is, "dep.cpp", 20 + static_cast<uint32_t>(i));
        r.add_decl(dep);
        expected_uids.push_back(dep.symbol_uid);
        r.add_build_edge("repoCaller", dep.repo_uid, "cmake:target_link_libraries");
    }
    for (int i = 0; i < kPerStratum; ++i) {
        const std::string is = std::to_string(i);
        r.add_ref({caller.symbol_uid, "c:@F@exact_" + is + "#", "caller.cpp",
                   100 + static_cast<uint32_t>(i)});
        r.add_ref({caller.symbol_uid, "uniq::fn_" + is, "caller.cpp",
                   200 + static_cast<uint32_t>(i)});
    }

    std::vector<std::string> distractor_uids;
    for (int repo = 0; repo < kDistractorRepos; ++repo) {
        for (const char* name : kDistractorNames) {
            const SymbolDecl d = mk("repoDist_" + std::to_string(repo), "uDist",
                                    "c:@F@" + std::string(name) + "#" + std::to_string(repo),
                                    name, "d.cpp");
            r.add_decl(d);
            distractor_uids.push_back(d.symbol_uid);
        }
    }
    const SymbolDecl dist_caller =
        mk("repoDistCaller", "uDC", "c:@F@dcaller#", "dcaller", "dc.cpp");
    r.add_decl(dist_caller);
    /* One direct dependency: the name is unique inside it, but not globally. */
    r.add_build_edge("repoDistCaller", "repoDist_0", "cmake:dependency");
    for (const char* name : kDistractorNames) {
        r.add_ref({dist_caller.symbol_uid, name, "dc.cpp", 300});
    }

    const ResolutionResult res = r.resolve();

    std::size_t caller_edges = 0;
    std::size_t false_promotions = 0;
    std::size_t distractor_edges = 0;
    std::size_t distractor_targets = 0;
    CpReceipt exact_cp;
    CpReceipt build_cp;
    for (const auto& e : res.edges) {
        if (e.from_uid == dist_caller.symbol_uid) ++distractor_edges;
        if (std::find(distractor_uids.begin(), distractor_uids.end(), e.to_uid) !=
            distractor_uids.end()) {
            ++distractor_targets;
        }
        if (e.from_uid != caller.symbol_uid) continue;
        ++caller_edges;
        if (std::find(expected_uids.begin(), expected_uids.end(), e.to_uid) ==
            expected_uids.end()) {
            ++false_promotions;
        }
        if (e.confidence == Confidence::Exact && !exact_cp.parsed) {
            exact_cp = parse_cp_receipt(e.evidence);
        }
        if (e.confidence == Confidence::High && !build_cp.parsed) {
            build_cp = parse_cp_receipt(e.evidence);
        }
    }

    CHECK(caller_edges == 2 * static_cast<std::size_t>(kPerStratum),
          "one promotion per admissible reference");
    CHECK(false_promotions == 0, "every promotion targets the named declaration");
    for (const auto& uid : expected_uids) {
        std::size_t hits = 0;
        for (const auto& e : res.edges) {
            if (e.from_uid == caller.symbol_uid && e.to_uid == uid) ++hits;
        }
        CHECK(hits == 1, "each ground-truth target is promoted exactly once");
    }

    CHECK(distractor_edges == 0, "name-only distractor produces zero edges");
    CHECK(distractor_targets == 0, "no edge anywhere targets a name-only distractor");
    std::size_t distractor_proposals = 0;
    for (const auto& p : res.proposals) {
        if (p.ref.from_uid != dist_caller.symbol_uid) continue;
        ++distractor_proposals;
        CHECK(p.max_confidence == Confidence::NoData || p.max_confidence == Confidence::Low,
              "distractor is a proposal, never an edge");
        CHECK(p.candidate_uids.size() ==
                  static_cast<std::size_t>(kDistractorRepos),
              "every repo defining the name is a candidate");
    }
    CHECK(distractor_proposals == 4, "all four hard names are triaged");

    const auto check_receipt = [](const CpReceipt& cp, const char* stratum) {
        CHECK(cp.parsed, stratum);
        CHECK(cp.n >= 200, "sample meets the >= 200 floor");
        CHECK(cp.k == cp.n, "zero contradictions in the stratum");
        CHECK(cp.cp95 >= 0.99, "Clopper-Pearson 95% lower bound reaches 0.99");
        CHECK(cp.certified, "the class is certified");
        if (cp.k == cp.n && cp.n > 0) {
            /* Independent closed form for the all-success case:
             * lower = alpha^(1/n). */
            const double analytic = std::pow(0.05, 1.0 / static_cast<double>(cp.n));
            CHECK(std::fabs(cp.cp95 - analytic) < 1e-4,
                  "CP bound agrees with the closed form alpha^(1/n)");
        }
    };
    check_receipt(exact_cp, "exact-usr receipt parsed");
    check_receipt(build_cp, "build-dep-unique-qname receipt parsed");

    std::cout << "[w13] exact-usr n=" << exact_cp.n << " k=" << exact_cp.k
              << " cp95=" << exact_cp.cp95
              << "; build-dep-unique-qname n=" << build_cp.n << " k=" << build_cp.k
              << " cp95=" << build_cp.cp95
              << "; distractors=" << kDistractorRepos << "x4 edges=" << distractor_edges
              << "\n";
}

/* ---------------------------------------------------------------------------
 * W13 / DSC-06: promotion precision audit gating a drain batch
 * ------------------------------------------------------------------------- */

struct AuditReceipt {
    bool        parsed = false;
    uint64_t    sampled = 0;
    uint64_t    promoted = 0;
    double      cp95_lower = 0.0;
    std::string verdict;
    std::string sha256;
};

std::string receipt_field(const std::string& row, const std::string& key) {
    const std::string pat = key + "=";
    const std::size_t p = row.find(pat);
    if (p == std::string::npos) return {};
    const std::size_t b = p + pat.size();
    const std::size_t e = row.find(';', b);
    return row.substr(b, e == std::string::npos ? std::string::npos : e - b);
}

AuditReceipt parse_audit_receipt(const std::string& row) {
    AuditReceipt out;
    const std::string sampled  = receipt_field(row, "sampled");
    const std::string promoted = receipt_field(row, "promoted");
    const std::string cp       = receipt_field(row, "cp95_lower");
    out.verdict = receipt_field(row, "verdict");
    out.sha256  = receipt_field(row, "sha256");
    if (sampled.empty() || promoted.empty() || cp.empty() || out.verdict.empty() ||
        out.sha256.empty()) {
        return out;
    }
    out.sampled    = std::stoull(sampled);
    out.promoted   = std::stoull(promoted);
    out.cp95_lower = std::stod(cp);
    out.parsed     = true;
    return out;
}

std::string triage_basis(const std::string& evidence) {
    const std::string pat = ";triage=";
    const std::size_t p = evidence.find(pat);
    if (p == std::string::npos) return "unlabeled";
    const std::size_t b = p + pat.size();
    const std::size_t e = evidence.find(';', b);
    return evidence.substr(b, e == std::string::npos ? std::string::npos : e - b);
}

/*
 * The audit can only certify 0.99 with >= 299 all-correct samples
 * (0.05^(1/299) = 0.9900), so the clean set carries 330 admissible build-dep
 * promotions plus the one exact-USR promotion.  Hard distractors (main, init,
 * parse, run in 57 repos) must never be promoted, and a deliberately injected
 * wrong promotion must refuse the drain.
 */
void test_w13_promotion_audit_and_negative_control() {
    constexpr int kBuildPromotions = 330;
    constexpr int kDistractorRepos = 57;
    static const char* const kNames[] = {"main", "init", "parse", "run"};

    CrossRepoResolver r;
    const SymbolDecl caller = mk("repoCaller", "uCaller", "c:@F@caller#", "caller", "caller.cpp");
    r.add_decl(caller);

    /* One exact-USR shared-library symbol: declared once, referenced once. */
    const SymbolDecl shared = mk("repoSharedLib", "uShared", "c:@F@shared_entry#",
                                 "shared::entry", "shared.cpp");
    r.add_decl(shared);
    r.add_build_edge("repoCaller", "repoSharedLib", "cmake:target_link_libraries");
    r.add_ref({caller.symbol_uid, "c:@F@shared_entry#", "caller.cpp", 5});

    std::vector<std::string> expected{shared.symbol_uid};
    for (int i = 0; i < kBuildPromotions; ++i) {
        const std::string is = std::to_string(i);
        const SymbolDecl d = mk("repoDep_" + is, "uDep_" + is, "c:@F@dep_" + is + "#",
                                "uniq::fn_" + is, "dep.cpp",
                                10 + static_cast<uint32_t>(i));
        r.add_decl(d);
        expected.push_back(d.symbol_uid);
        r.add_build_edge("repoCaller", d.repo_uid, "cmake:target_link_libraries");
        r.add_ref({caller.symbol_uid, "uniq::fn_" + is, "caller.cpp",
                   100 + static_cast<uint32_t>(i)});
    }

    /* Hard distractors: four ubiquitous names declared in every repo. */
    std::vector<std::string> distractor_uids;
    for (int repo = 0; repo < kDistractorRepos; ++repo) {
        for (const char* name : kNames) {
            const SymbolDecl d = mk("repoDist_" + std::to_string(repo), "uDist",
                                    "c:@F@" + std::string(name) + "#" + std::to_string(repo),
                                    name, "d.cpp");
            r.add_decl(d);
            distractor_uids.push_back(d.symbol_uid);
        }
    }
    const SymbolDecl dist_caller =
        mk("repoDistCaller", "uDC", "c:@F@dcaller#", "dcaller", "dc.cpp");
    r.add_decl(dist_caller);
    /* A direct dependency makes the name unique inside it, never globally. */
    r.add_build_edge("repoDistCaller", "repoDist_0", "cmake:dependency");
    for (const char* name : kNames) {
        r.add_ref({dist_caller.symbol_uid, name, "dc.cpp", 300});
    }

    const ResolutionResult res = r.resolve();

    std::vector<std::string> froms;
    std::vector<std::string> tos;
    std::vector<std::string> bases;
    std::vector<bool>        correct;
    std::size_t exact_edges = 0;
    std::size_t distractor_edges = 0;
    std::size_t distractor_targets = 0;
    for (const auto& e : res.edges) {
        if (e.from_uid == dist_caller.symbol_uid) ++distractor_edges;
        if (std::find(distractor_uids.begin(), distractor_uids.end(), e.to_uid) !=
            distractor_uids.end()) {
            ++distractor_targets;
        }
        if (e.to_uid == shared.symbol_uid) ++exact_edges;
        froms.push_back(e.from_uid);
        tos.push_back(e.to_uid);
        bases.push_back(triage_basis(e.evidence));
        correct.push_back(std::find(expected.begin(), expected.end(), e.to_uid) !=
                          expected.end());
    }

    CHECK(exact_edges == 1, "exactly one promoted edge for the exact-USR shared symbol");
    CHECK(distractor_edges == 0, "no cross-repo edge from the name-only caller");
    CHECK(distractor_targets == 0, "no edge anywhere targets a common-name declaration");
    CHECK(froms.size() == 1 + static_cast<std::size_t>(kBuildPromotions),
          "every admissible reference is promoted");
    CHECK(std::count(correct.begin(), correct.end(), true) ==
              static_cast<std::ptrdiff_t>(froms.size()),
          "the clean set has zero false promotions");

    std::string clean_row;
    const std::string clean_verdict = cyber::kg::audit_promotion_precision(
        froms, tos, bases, correct, 320, &clean_row);
    const AuditReceipt clean = parse_audit_receipt(clean_row);
    CHECK(clean.parsed, "clean audit emits a receipt row");
    CHECK(clean.sampled == 320, "the sample respects the requested limit");
    CHECK(clean.promoted == clean.sampled, "the clean sample has no contradiction");
    CHECK(clean.cp95_lower >= 0.99, "the CP95 lower bound reaches 0.99 on the clean set");
    CHECK(clean.verdict == "PASS:promotion-precision-certified", "the clean drain is allowed");
    CHECK(clean_verdict == clean.verdict, "the returned verdict matches the receipt row");

    /* Negative control: inject one wrong promotion (the exact-USR edge targets
     * the wrong declaration) and the drain must be refused. */
    std::vector<bool> poisoned = correct;
    const auto exact_pos = std::find(tos.begin(), tos.end(), shared.symbol_uid);
    CHECK(exact_pos != tos.end(), "the exact-USR promotion is present to poison");
    poisoned[static_cast<std::size_t>(exact_pos - tos.begin())] = false;
    std::string bad_row;
    const std::string bad_verdict = cyber::kg::audit_promotion_precision(
        froms, tos, bases, poisoned, 320, &bad_row);
    const AuditReceipt bad = parse_audit_receipt(bad_row);
    CHECK(bad.parsed, "the negative control emits a receipt row");
    CHECK(bad.promoted == bad.sampled - 1, "exactly one bad promotion in the sample");
    CHECK(bad.cp95_lower < 0.99, "one wrong promotion drives CP95 below 0.99");
    CHECK(bad.verdict == "RED:promotion-precision-below-0.99",
          "the drain is refused with the typed verdict");
    CHECK(bad_verdict == bad.verdict, "the negative control returns the typed refusal");

    /* Determinism: the same input gives the same receipt, byte for byte. */
    std::string again_row;
    (void)cyber::kg::audit_promotion_precision(froms, tos, bases, correct, 320, &again_row);
    CHECK(again_row == clean_row, "the audit receipt is deterministic");
    CHECK(clean.sha256.size() == 64, "the receipt carries a SHA-256 digest");

    std::cout << "[w13-audit] clean sampled=" << clean.sampled
              << " promoted=" << clean.promoted << " cp95_lower=" << clean.cp95_lower
              << "; negative sampled=" << bad.sampled << " promoted=" << bad.promoted
              << " cp95_lower=" << bad.cp95_lower << "\n";
}

/* ---------------------------------------------------------------------------
 * W13 / DSC-06: MEDIUM import-path promotions are measured on their own
 * stratum, and the batch precheck refuses a wrong promotion.
 * ------------------------------------------------------------------------- */

void test_w13_medium_import_basis_and_precheck() {
    constexpr int kMediumPromotions = 300;

    CrossRepoResolver r;
    const SymbolDecl caller =
        mk("repoCaller", "uCaller", "c:@F@caller#", "caller", "caller.cpp");
    r.add_decl(caller);

    std::vector<std::string> expected;
    for (int i = 0; i < kMediumPromotions; ++i) {
        const std::string is = std::to_string(i);
        const SymbolDecl d = mk("repoImp_" + is, "uImp_" + is, "c:@F@imp_" + is + "#",
                                "ns::m::fn_" + is, "imp.cpp", 20 + static_cast<uint32_t>(i));
        r.add_decl(d);
        expected.push_back(d.symbol_uid);
        /* Reachable import path only: no direct dependency, so this is MEDIUM. */
        r.add_build_edge("repoCaller", d.repo_uid, "import:transitive");
        r.add_ref({caller.symbol_uid, "m::fn_" + is, "caller.cpp",
                   200 + static_cast<uint32_t>(i)});
    }

    const ResolutionResult res = r.resolve();

    std::vector<std::string> froms;
    std::vector<std::string> tos;
    std::vector<std::string> bases;
    std::vector<bool>        correct;
    std::size_t medium_edges = 0;
    std::size_t false_edges  = 0;
    CpReceipt   medium_cp;
    for (const auto& e : res.edges) {
        if (e.from_uid != caller.symbol_uid || e.confidence != Confidence::Medium) continue;
        ++medium_edges;
        const bool ok =
            std::find(expected.begin(), expected.end(), e.to_uid) != expected.end();
        if (!ok) ++false_edges;
        if (!medium_cp.parsed) medium_cp = parse_cp_receipt(e.evidence);
        froms.push_back(e.from_uid);
        tos.push_back(e.to_uid);
        bases.push_back(triage_basis(e.evidence));
        correct.push_back(ok);
    }

    CHECK(medium_edges == static_cast<std::size_t>(kMediumPromotions),
          "every import-path reference is promoted");
    CHECK(false_edges == 0, "every MEDIUM promotion targets its named declaration");
    CHECK(medium_cp.parsed, "the MEDIUM edge now carries a CP receipt");
    CHECK(medium_cp.n == static_cast<uint64_t>(kMediumPromotions),
          "the import-path stratum counts its own class");
    CHECK(medium_cp.k == medium_cp.n, "zero contradictions in the import-path stratum");
    /* 0.05^(1/300) = 0.99006...: 300 all-correct rows certify 0.99. */
    CHECK(std::fabs(medium_cp.cp95 - std::pow(0.05, 1.0 / 300.0)) < 1e-4,
          "the import-path CP bound agrees with the closed form alpha^(1/n)");
    CHECK(medium_cp.cp95 >= 0.99, "the import-path class reaches the 0.99 bound");
    CHECK(medium_cp.certified, "the import-path class is certified");
    bool all_import_basis = !bases.empty();
    for (const auto& b : bases) all_import_basis = all_import_basis && b == "import-path-unique-suffix";
    CHECK(all_import_basis, "every MEDIUM promotion is labeled import-path-unique-suffix");

    /* Clean batch: the precheck certifies it. */
    const cyber::kg::PromotionBatchPrecheck clean =
        cyber::kg::promotion_batch_precheck(froms, tos, bases, correct, 320);
    CHECK(clean.allowed, "a clean import-path batch is allowed to drain");
    CHECK(clean.verdict == "PASS:promotion-precision-certified",
          "the clean batch gets the PASS verdict");
    CHECK(clean.sampled == static_cast<uint64_t>(kMediumPromotions),
          "the whole 300-row batch is sampled");
    CHECK(clean.promoted == clean.sampled, "no contradiction in the clean batch");
    CHECK(clean.cp95_lower >= 0.99, "the clean batch CP95 reaches 0.99");

    /* Negative control: one wrong MEDIUM promotion refuses the batch. */
    std::vector<bool> poisoned = correct;
    if (!poisoned.empty()) poisoned.front() = false;
    const cyber::kg::PromotionBatchPrecheck bad =
        cyber::kg::promotion_batch_precheck(froms, tos, bases, poisoned, 320);
    CHECK(!bad.allowed, "one wrong promotion refuses the drain");
    CHECK(bad.verdict == "RED:promotion-precision-below-0.99",
          "the refusal is the typed RED reason");
    CHECK(bad.sampled > 0 && bad.promoted + 1 == bad.sampled,
          "exactly one bad promotion is sampled");
    CHECK(bad.cp95_lower < 0.99, "one wrong promotion drives CP95 below 0.99");

    /* Receipt determinism across runs. */
    const cyber::kg::PromotionBatchPrecheck again =
        cyber::kg::promotion_batch_precheck(froms, tos, bases, correct, 320);
    CHECK(again.receipt_row == clean.receipt_row, "the precheck receipt is deterministic");
    CHECK(clean.receipt_row.find("sha256=") != std::string::npos,
          "the receipt carries a SHA-256 digest");

    std::cout << "[w13-medium] edges=" << medium_edges << " n=" << medium_cp.n
              << " k=" << medium_cp.k << " cp95=" << medium_cp.cp95
              << "; clean cp95_lower=" << clean.cp95_lower
              << "; poisoned cp95_lower=" << bad.cp95_lower << "\n";
}

/* ---------------------------------------------------------------------------
 * W13 / DSC-06: the persisted rolling window.  A 1-row batch is un-promotable
 * under the per-batch audit; the window certifies it only once accumulated
 * judge evidence reaches the CP95 floor, refuses poison, and prunes by recency
 * deterministically.
 * ------------------------------------------------------------------------- */

void test_w13_rolling_window() {
    using cyber::kg::PromotionAuditRow;
    constexpr uint64_t kLimit = 2000;

    auto row = [](uint64_t i, bool correct, uint64_t pass) {
        PromotionAuditRow r;
        r.from_uid = "from-" + std::to_string(i);
        r.to_uid   = "to-" + std::to_string(i);
        r.basis    = (i % 2 == 0) ? "exact-usr" : "build-dep-unique-qname";
        r.correct  = correct;
        r.pass_seq = pass;
        return r;
    };

    /* 298 rows is below the minimum: absent evidence, never a pass. */
    std::vector<PromotionAuditRow> short_window;
    for (uint64_t i = 0; i < 298; ++i) short_window.push_back(row(i, true, 1));
    const auto short_pc = cyber::kg::promotion_window_precheck(short_window, kLimit);
    CHECK(!short_pc.allowed, "a 298-row window cannot certify");
    CHECK(short_pc.verdict == "NODATA:insufficient-sample",
          "a 298-row window is typed insufficient-sample");
    CHECK(short_pc.receipt_row.find("window=298;") != std::string::npos,
          "the receipt records the window size");

    /* 299 all-correct rows certify: 0.05^(1/299) = 0.99003... >= 0.99. */
    std::vector<PromotionAuditRow> window;
    for (uint64_t i = 0; i < 299; ++i) window.push_back(row(i, true, 1));
    const auto clean = cyber::kg::promotion_window_precheck(window, kLimit);
    CHECK(clean.allowed, "a 299-row all-correct window certifies");
    CHECK(clean.verdict == "PASS:promotion-precision-certified",
          "the certified window gets the PASS verdict");
    CHECK(clean.cp95_lower >= 0.99, "the window CP95 reaches 0.99");
    CHECK(clean.sampled == 299 && clean.promoted == 299,
          "every window row is sampled and promoted");

    /* Negative control: the old per-batch audit refuses the same 1-row batch -
     * the window is what unblocks it. */
    const std::vector<std::string> one_from{"from-0"};
    const std::vector<std::string> one_to{"to-0"};
    const std::vector<std::string> one_basis{"exact-usr"};
    const std::vector<bool>        one_correct{true};
    const auto per_batch = cyber::kg::promotion_batch_precheck(
        one_from, one_to, one_basis, one_correct, 1);
    CHECK(!per_batch.allowed, "the old per-batch audit refuses a 1-row batch");

    std::vector<PromotionAuditRow> with_one = window;
    with_one.push_back(row(999, true, 2));
    const auto unblocked = cyber::kg::promotion_window_precheck(with_one, kLimit);
    CHECK(unblocked.allowed, "the certified window unblocks the 1-row batch");

    /* A poisoned window: one wrong row in 299 drives the bound below 0.99. */
    std::vector<PromotionAuditRow> poisoned = window;
    poisoned[0].correct = false;
    const auto bad = cyber::kg::promotion_window_precheck(poisoned, kLimit);
    CHECK(!bad.allowed, "a poisoned window refuses");
    CHECK(bad.verdict == "RED:promotion-precision-below-0.99",
          "the poisoned window is the typed RED refusal");
    CHECK(bad.cp95_lower < 0.99, "one wrong row drives the window below 0.99");

    /* Per-row veto negative control: in a full 2000-row window one wrong row
     * leaves CP95 ABOVE 0.99 (the bound is statistical), so the CP floor alone
     * would pass.  The veto refuses it anyway. */
    std::vector<PromotionAuditRow> big;
    for (uint64_t i = 0; i < 2000; ++i) big.push_back(row(i, true, 1));
    const auto big_clean = cyber::kg::promotion_window_precheck(big, kLimit);
    CHECK(big_clean.allowed, "the clean 2000-row window certifies");
    big[0].correct = false;
    const auto vetoed = cyber::kg::promotion_window_precheck(big, kLimit);
    CHECK(!vetoed.allowed, "one wrong row in a large window is vetoed");
    CHECK(vetoed.cp95_lower >= 0.99,
          "the CP alone would have passed: the veto is what refuses");
    CHECK(vetoed.contradictions == 1, "the veto counts the contradicted row");
    CHECK(vetoed.verdict.rfind("RED:promotion-contradicted:", 0) == 0,
          "the veto has its own typed verdict: " + vetoed.verdict);

    /* The retraction count is receipt metadata: it never shortens the window
     * or raises the CP bound. */
    const auto with_retracted =
        cyber::kg::promotion_window_precheck(big, kLimit, cyber::kg::kPromotionWindowMinRows, 7);
    CHECK(with_retracted.cp95_lower == vetoed.cp95_lower,
          "retraction must not repair the CP bound");
    CHECK(with_retracted.sampled == vetoed.sampled,
          "retraction must not shorten the measured window");
    CHECK(with_retracted.receipt_row.find("contradictions=1;retracted=7;") !=
              std::string::npos,
          "the receipt records contradictions and retracted: " +
              with_retracted.receipt_row);

    /* Recency pruning: 500 old wrong rows plus 2000 recent correct rows.  At
     * the 2000-row window the old poison is pruned and the window passes; at
     * 2500 it is still inside and the window refuses. */
    std::vector<PromotionAuditRow> history;
    for (uint64_t i = 0; i < 500; ++i) history.push_back(row(i, false, 0));
    for (uint64_t i = 0; i < 2000; ++i) history.push_back(row(500 + i, true, 1));
    const auto pruned = cyber::kg::promotion_window_precheck(history, 2000);
    CHECK(pruned.allowed, "the recency prune drops the old poison");
    CHECK(pruned.sampled == 2000, "the window is bounded to the limit");
    const auto unpruned = cyber::kg::promotion_window_precheck(history, 2500);
    CHECK(!unpruned.allowed, "the poison is still measured without the prune");

    /* Determinism: the same rows give the same receipt byte for byte. */
    const auto again = cyber::kg::promotion_window_precheck(history, 2000);
    CHECK(again.receipt_row == pruned.receipt_row, "the window receipt is deterministic");

    std::cout << "[w13-window] clean cp95_lower=" << clean.cp95_lower
              << "; vetoed cp95_lower=" << vetoed.cp95_lower
              << "; poisoned cp95_lower=" << bad.cp95_lower
              << "; pruned cp95_lower=" << pruned.cp95_lower
              << "; unpruned cp95_lower=" << unpruned.cp95_lower << "\n";
}

/* ---------------------------------------------------------------------------
 * EvidenceLedger SHA chain: tamper and gap are typed, never silent
 * ------------------------------------------------------------------------- */

std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : text) {
        if (c == '\n') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

std::string join_lines(const std::vector<std::string>& lines) {
    std::string out;
    for (const auto& l : lines) {
        out += l;
        out.push_back('\n');
    }
    return out;
}

std::string hex_encode_test(const std::string& bytes) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    for (const char c : bytes) {
        const auto b = static_cast<unsigned char>(c);
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

std::string hex_decode_test(const std::string& hex) {
    const auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    std::string out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<char>((digit(hex[i]) << 4) | digit(hex[i + 1])));
    }
    return out;
}

void test_evidence_ledger_sha_chain() {
    EvidenceLedger ledger;
    for (uint64_t i = 0; i < 3; ++i) {
        CHECK(ledger.append(mk_assertion(i + 1, static_cast<char>('a' + i))) ==
                  LedgerAppend::Appended,
              "record appends");
    }
    CHECK(ledger.size() == 3, "three records");
    CHECK(ledger.verify_chain().ok(), "an untouched chain verifies");

    const std::string log = ledger.serialize_chain();
    {
        EvidenceLedger restored;
        std::string err;
        CHECK(EvidenceLedger::load_chain(log, &restored, &err), "serialized log round-trips");
        CHECK(restored.size() == 3, "all records restored");
        CHECK(restored.digest() == ledger.digest(), "the restored log has the same digest");
        CHECK(restored.verify_chain().ok(), "the restored chain verifies");
        CHECK(restored.chain_sha256(2) == ledger.chain_sha256(2),
              "stored chain values survive the round trip");
    }

    std::vector<std::string> lines = split_lines(log);
    CHECK(lines.size() == 4, "header plus one line per record");

    /* Tamper exactly one byte inside record 2 (0-based index 2). */
    {
        std::vector<std::string> tampered_lines = lines;
        std::string& line = tampered_lines[3];
        const std::size_t sp2 = line.find(' ', line.find(' ') + 1);
        CHECK(sp2 != std::string::npos, "record line has a chain and a row field");
        std::string row = hex_decode_test(line.substr(sp2 + 1));
        const std::size_t pos = row.find("buildgraph");
        CHECK(pos != std::string::npos, "producer bytes are present to tamper with");
        row[pos] = row[pos] == 'b' ? 'c' : 'b';
        line = line.substr(0, sp2 + 1) + hex_encode_test(row);

        EvidenceLedger restored;
        std::string err;
        CHECK(EvidenceLedger::load_chain(join_lines(tampered_lines), &restored, &err),
              "a tampered record is still parseable");
        const EvidenceChainReport rep = restored.verify_chain();
        CHECK(!rep.ok(), "tampering is detected");
        CHECK(rep.status == ChainStatus::Broken, "tampering is a broken chain");
        CHECK(rep.index == 2, "the failure is at exactly index 2");
        CHECK(rep.detail == "RED:chain-broken:2", "detail is RED:chain-broken:2");
    }

    /* A missing middle record is a gap, not a silent skip. */
    {
        std::vector<std::string> gapped = lines;
        gapped.erase(gapped.begin() + 2); /* record index 1 */
        EvidenceLedger restored;
        std::string err;
        CHECK(EvidenceLedger::load_chain(join_lines(gapped), &restored, &err),
              "a short log still loads");
        const EvidenceChainReport rep = restored.verify_chain();
        CHECK(!rep.ok(), "a missing record is detected");
        CHECK(rep.status == ChainStatus::Gap, "a missing record is a gap");
        CHECK(rep.index == 1, "the gap is reported at the missing index");
        CHECK(rep.detail == "NODATA:chain-gap:1", "detail is NODATA:chain-gap:1");
    }

    /* A truncated tail (header count still 3) is a gap too. */
    {
        std::vector<std::string> truncated = lines;
        truncated.pop_back();
        EvidenceLedger restored;
        std::string err;
        CHECK(EvidenceLedger::load_chain(join_lines(truncated), &restored, &err),
              "a truncated log still loads");
        const EvidenceChainReport rep = restored.verify_chain();
        CHECK(rep.status == ChainStatus::Gap, "truncation is a gap");
        CHECK(rep.index == 2, "the gap is the missing tail index");
    }

    /* A malformed log is a typed refusal, never a half-parsed ledger. */
    {
        EvidenceLedger restored;
        std::string err;
        CHECK(!EvidenceLedger::load_chain("not a chain\n", &restored, &err),
              "a malformed log is refused");
        CHECK(err.rfind("NODATA:", 0) == 0, "the refusal is a typed NODATA reason");
    }
}

} // namespace

int main() {
    test_no_false_merge();
    test_high_build_dependency();
    test_exact_usr();
    test_medium_import();
    test_ambiguous_proposal();
    test_low_proposal_only();
    test_path_free_identity();
    test_determinism();
    test_same_qname_two_repos();
    test_name_only_never_edge();
    test_evidence_ledger_append_supersede();
    test_evidence_required();
    test_w13_stratified_promotion_precision();
    test_w13_promotion_audit_and_negative_control();
    test_w13_medium_import_basis_and_precheck();
    test_w13_rolling_window();
    test_evidence_ledger_sha_chain();

    if (g_failed != 0) {
        std::cerr << g_failed << " check(s) failed\n";
        return 1;
    }
    std::cout << "all symbol resolver checks passed\n";
    return 0;
}
