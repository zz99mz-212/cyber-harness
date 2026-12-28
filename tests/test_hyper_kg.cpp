/* test_hyper_kg.cpp - Plan 31 §4.3 P7 / HyperKG lane W2-HYPERKG.
 *
 * Covers:
 *   (a) EdgeAssertion generation pinning: equal-generation conflicts are typed
 *       (never last-writer-wins); newer generations win with the older kept as
 *       provenance; generation-pinned snapshots are deterministic.
 *   (b) The four ContractHyperedge kinds are distinguished; malformed
 *       hyperedges (missing / out-of-range / tombstoned / repeated participant,
 *       invalid kind) are refused without mutating the KG.
 *   (c) V49 axiomatic blast radius: exact transitive set vs a naive BFS
 *       reference; a cycle terminates, each node is visited once.
 *   (d) Personalized PageRank: deterministic across runs and across edge
 *       insertion orders (worker partitions), Q16 mass ~= 1, dangling mass is
 *       redistributed rather than lost.
 *
 * Fixture artifacts live under /tmp/opencode/hyper_kg_fixture.
 */
#include "cyber/kg.hpp"
#include "cyber/core.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <numeric>
#include <queue>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::kg;

namespace {

test_support::ScratchRoot g_scratch;

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                                        \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " -> " << (msg) << "\n";  \
            ++g_failed;                                                                         \
            return false;                                                                       \
        }                                                                                       \
    } while (0)

constexpr uint32_t kMaxU32 = std::numeric_limits<uint32_t>::max();
const std::string kFixtureDir = (g_scratch / "hyper_kg_fixture").string();

uint32_t add_fixture_node(HyperKG& kg, const std::string& qname, uint8_t layer = 5) {
    KgNode n;
    n.kind       = "function";
    n.name       = qname;
    n.qname      = qname;
    n.path       = "fixture/" + qname + ".cpp";
    n.usr        = "fn:" + qname;
    n.mit_layer  = layer;
    n.token_cost = 8;
    return kg.add_node(n);
}

std::vector<uint32_t> sorted_copy(std::vector<uint32_t> v) {
    std::sort(v.begin(), v.end());
    return v;
}

bool has_duplicates(const std::vector<uint32_t>& v) {
    std::vector<uint32_t> s = sorted_copy(v);
    return std::adjacent_find(s.begin(), s.end()) != s.end();
}

/* Independent naive BFS over a plain adjacency list. */
std::vector<uint32_t> naive_bfs(const std::vector<std::vector<uint32_t>>& adj, uint32_t root,
                               uint32_t max_hops) {
    std::vector<uint32_t> out;
    if (root >= adj.size()) return out;
    std::vector<char> seen(adj.size(), 0);
    std::queue<std::pair<uint32_t, uint32_t>> q; // (node, depth)
    seen[root] = 1;
    q.push({root, 0});
    out.push_back(root);
    while (!q.empty()) {
        auto [u, d] = q.front();
        q.pop();
        if (d >= max_hops) continue;
        for (uint32_t v : adj[u]) {
            if (!seen[v]) {
                seen[v] = 1;
                out.push_back(v);
                q.push({v, d + 1});
            }
        }
    }
    return out;
}

int64_t ppr_sum(const std::vector<int32_t>& rank) {
    int64_t s = 0;
    for (int32_t r : rank) s += r;
    return s;
}

/* ---------------------------------------------------------------- (a) ---- */

bool test_edge_assertion_generation_pinning() {
    HyperKG kg;
    const uint32_t a = add_fixture_node(kg, "assertion::a");
    const uint32_t b = add_fixture_node(kg, "assertion::b");
    CHECK(a != kMaxU32 && b != kMaxU32, "fixture nodes must be accepted");

    EdgeAssertion g1{"lsp", 50000, "ev-1", 1};
    auto o1 = kg.assert_edge(a, b, RelationFamily::Functional, "calls", g1, 3, 1.0f);
    CHECK(o1.verdict == AssertionVerdict::Accepted && o1.edge_index == 0,
          "first assertion must be Accepted at edge 0");
    CHECK(kg.edge_count() == 1 && kg.current_generation() == 1,
          "one logical edge, current generation 1");

    // Newer generation wins and the older assertion stays in history.
    EdgeAssertion g2{"linker", 60000, "ev-2", 2};
    auto o2 = kg.assert_edge(a, b, RelationFamily::Functional, "calls", g2);
    CHECK(o2.verdict == AssertionVerdict::Superseded && o2.edge_index == 0,
          "generation 2 must supersede generation 1");
    CHECK(kg.edge_count() == 1, "supersede must not create a parallel edge");
    CHECK(kg.edges()[0].assertion.evidence_sha256 == "ev-2" &&
              kg.edges()[0].assertion.generation == 2,
          "winner must be the generation-2 assertion");
    CHECK(kg.current_generation() == 2, "current generation tracks the maximum");
    {
        auto hist = kg.assertion_history(0);
        CHECK(hist.size() == 2 && hist[0].evidence_sha256 == "ev-1" &&
                  hist[1].evidence_sha256 == "ev-2",
              "older generation must be retained as provenance in history");
    }

    // Equal generation + different payload: typed conflict, incumbent kept.
    EdgeAssertion g2c{"heuristic", 60000, "ev-3", 2};
    auto o3 = kg.assert_edge(a, b, RelationFamily::Functional, "calls", g2c);
    CHECK(o3.verdict == AssertionVerdict::ConflictEqualGeneration,
          "equal generation + different evidence must be a typed conflict");
    CHECK(kg.assertion_conflicts().size() == 1, "conflict must be recorded");
    CHECK(kg.assertion_conflicts()[0].incumbent.evidence_sha256 == "ev-2" &&
              kg.assertion_conflicts()[0].challenger.evidence_sha256 == "ev-3",
          "conflict must name both assertions");
    CHECK(kg.edges()[0].assertion.evidence_sha256 == "ev-2",
          "equal-generation conflict must never silently overwrite the incumbent");
    CHECK(kg.assertion_history(0).size() == 3,
          "the conflicting challenger is appended, not dropped");

    // Identical assertion is idempotent.
    auto o4 = kg.assert_edge(a, b, RelationFamily::Functional, "calls", g2);
    CHECK(o4.verdict == AssertionVerdict::Duplicate, "identical assertion must be Duplicate");
    CHECK(kg.edges()[0].assertion.evidence_sha256 == "ev-2", "duplicate must not change the winner");

    // Older generation is history-only.
    EdgeAssertion g1s{"lsp", 50000, "ev-1b", 1};
    auto o5 = kg.assert_edge(a, b, RelationFamily::Functional, "calls", g1s);
    CHECK(o5.verdict == AssertionVerdict::StaleGeneration, "lower generation must be stale");
    CHECK(kg.edges()[0].assertion.generation == 2 &&
              kg.edges()[0].assertion.evidence_sha256 == "ev-2",
          "stale assertion must not win");

    // Pinned views: deterministic and generation-exact.
    auto at1 = kg.assertion_at(0, 1);
    auto at2 = kg.assertion_at(0, 2);
    CHECK(at1.has_value() && at1->evidence_sha256 == "ev-1", "pin 1 must resolve ev-1");
    CHECK(at2.has_value() && at2->evidence_sha256 == "ev-2",
          "pin 2 must resolve the incumbent, never the conflicting challenger");
    auto s1  = kg.snapshot_at_generation(1);
    auto s2  = kg.snapshot_at_generation(2);
    auto s2b = kg.snapshot_at_generation(2);
    CHECK(s1.edges.size() == 1 && s1.edges[0].assertion.evidence_sha256 == "ev-1",
          "snapshot at generation 1 is the old view");
    CHECK(s2.edges.size() == 1 && s2.edges[0].assertion.evidence_sha256 == "ev-2",
          "snapshot at generation 2 is the new view");
    CHECK(s1.sha256_pin != s2.sha256_pin, "different generations must pin differently");
    CHECK(s2.sha256_pin == s2b.sha256_pin, "snapshot pin must be deterministic across runs");

    // An identical history in a second KG produces the identical pin.
    HyperKG kg2;
    const uint32_t a2 = add_fixture_node(kg2, "assertion::a");
    const uint32_t b2 = add_fixture_node(kg2, "assertion::b");
    kg2.assert_edge(a2, b2, RelationFamily::Functional, "calls", g1, 3, 1.0f);
    kg2.assert_edge(a2, b2, RelationFamily::Functional, "calls", g2);
    CHECK(kg2.snapshot_at_generation(2).sha256_pin == s2.sha256_pin,
          "identical histories must produce identical pins");
    std::cout << "  [info] edges=" << kg.edge_count() << " history=" << kg.assertion_history(0).size()
              << " conflicts=" << kg.assertion_conflicts().size()
              << " pin_g1=" << s1.sha256_pin.substr(0, 12)
              << " pin_g2=" << s2.sha256_pin.substr(0, 12) << "\n";
    return true;
}

/* ---------------------------------------------------------------- (b) ---- */

bool test_contract_hyperedge_kinds_and_malformed() {
    HyperKG kg;
    std::vector<uint32_t> ids;
    for (int i = 0; i < 10; ++i) {
        ids.push_back(add_fixture_node(kg, "hyper::p" + std::to_string(i)));
    }

    const HyperedgeKind kinds[4] = {
        HyperedgeKind::CAbiToCSharpLibraryImport,
        HyperedgeKind::SqlDdlToSqlQuery,
        HyperedgeKind::XamlBindingToViewModel,
        HyperedgeKind::BuildTargetToTestOracle,
    };
    std::vector<std::string> pins;
    for (int k = 0; k < 4; ++k) {
        const uint32_t hid = kg.add_hyperedge(kinds[k], "contract::" + std::to_string(k),
                                             {ids[static_cast<size_t>(k)],
                                              ids[static_cast<size_t>(k) + 4]});
        CHECK(hid != kMaxU32, "valid hyperedge must be accepted");
        CHECK(hid < kg.hyperedge_count(), "hyperedge id must address the stored record");
        CHECK(kg.hyperedges()[hid].kind == kinds[k], "hyperedge kind must round-trip");
        CHECK(static_cast<uint8_t>(kinds[k]) == static_cast<uint8_t>(k),
              "the four kinds must have four distinct values");
        pins.push_back(kg.hyperedges()[hid].sha256_pin);
    }
    std::sort(pins.begin(), pins.end());
    CHECK(std::adjacent_find(pins.begin(), pins.end()) == pins.end(),
          "kind is part of the pin: all four kinds must pin distinctly");

    const size_t he_count = kg.hyperedge_count();
    const size_t e_count  = kg.edge_count();

    // Malformed: no participant (missing participant list).
    CHECK(kg.add_hyperedge(HyperedgeKind::CAbiToCSharpLibraryImport, "bad::empty", {}) == kMaxU32,
          "empty participant list must be refused");
    CHECK(kg.hyperedge_count() == he_count && kg.edge_count() == e_count,
          "empty-participant refusal must not mutate the KG");

    // Malformed: participant that is not in this KG.
    CHECK(kg.add_hyperedge(HyperedgeKind::SqlDdlToSqlQuery, "bad::oob",
                           {ids[0], static_cast<uint32_t>(kg.total_node_count())}) == kMaxU32,
          "out-of-range participant must be refused");
    CHECK(kg.hyperedge_count() == he_count && kg.edge_count() == e_count,
          "out-of-range refusal must not mutate the KG");

    // Malformed: repeated participant.
    CHECK(kg.add_hyperedge(HyperedgeKind::XamlBindingToViewModel, "bad::dup",
                           {ids[1], ids[2], ids[1]}) == kMaxU32,
          "repeated participant must be refused");
    CHECK(kg.hyperedge_count() == he_count && kg.edge_count() == e_count,
          "duplicate-participant refusal must not mutate the KG");

    // Malformed: tombstoned participant.
    const uint32_t dead = add_fixture_node(kg, "hyper::dead");
    CHECK(kg.tombstone_node(dead), "fixture node must be tombstonable");
    CHECK(kg.add_hyperedge(HyperedgeKind::BuildTargetToTestOracle, "bad::dead",
                           {ids[3], dead}) == kMaxU32,
          "tombstoned participant must be refused");
    CHECK(kg.hyperedge_count() == he_count && kg.edge_count() == e_count,
          "tombstone refusal must not mutate the KG");

    // Malformed: kind outside the four enumerated ContractHyperedge kinds.
    CHECK(kg.add_hyperedge(static_cast<HyperedgeKind>(99), "bad::kind", {ids[4], ids[5]}) == kMaxU32,
          "invalid hyperedge kind must be refused");
    CHECK(kg.hyperedge_count() == he_count && kg.edge_count() == e_count,
          "invalid-kind refusal must not mutate the KG");

    // A valid hyperedge projects its clique into the edge/CSR view.
    const size_t e_before = kg.edge_count();
    CHECK(kg.add_hyperedge(HyperedgeKind::CAbiToCSharpLibraryImport, "contract::clique",
                           {ids[6], ids[7], ids[8]}) != kMaxU32,
          "valid 3-participant hyperedge must be accepted");
    CHECK(kg.edge_count() == e_before + 6, "3-participant hyperedge projects 3*2 clique edges");
    std::cout << "  [info] hyperedges=" << kg.hyperedge_count() << " kinds=4 refusals=5"
              << " clique_edges=+6\n";
    return true;
}

/* ---------------------------------------------------------------- (b2) --- */

bool test_hyperedge_typed_refusals() {
    HyperKG kg;
    const uint32_t p0   = add_fixture_node(kg, "typed::p0");
    const uint32_t p1   = add_fixture_node(kg, "typed::p1");
    const uint32_t dead = add_fixture_node(kg, "typed::dead");
    CHECK(p0 != kMaxU32 && p1 != kMaxU32 && dead != kMaxU32,
          "typed fixture nodes must be accepted");
    CHECK(kg.tombstone_node(dead), "typed fixture node must be tombstonable");

    const size_t he_before = kg.hyperedge_count();
    const size_t e_before  = kg.edge_count();

    HyperedgeRefusal got[5] = {};
    {
        auto r = kg.add_hyperedge_typed(static_cast<HyperedgeKind>(99), "typed::kind", {p0, p1});
        CHECK(!r.has_value(), "invalid kind must be refused");
        CHECK(r.error() == HyperedgeRefusal::InvalidKind,
              "invalid kind must map to HyperedgeRefusal::InvalidKind");
        got[0] = r.error();
        CHECK(kg.add_hyperedge(static_cast<HyperedgeKind>(99), "typed::kind", {p0, p1}) == kMaxU32,
              "legacy sentinel must stay UINT32_MAX for an invalid kind");
    }
    {
        auto r = kg.add_hyperedge_typed(HyperedgeKind::CAbiToCSharpLibraryImport, "typed::empty", {});
        CHECK(!r.has_value(), "empty participant list must be refused");
        CHECK(r.error() == HyperedgeRefusal::NoParticipants,
              "empty participants must map to HyperedgeRefusal::NoParticipants");
        got[1] = r.error();
        CHECK(kg.add_hyperedge(HyperedgeKind::CAbiToCSharpLibraryImport, "typed::empty", {}) == kMaxU32,
              "legacy sentinel must stay UINT32_MAX for no participants");
    }
    {
        auto r = kg.add_hyperedge_typed(HyperedgeKind::CAbiToCSharpLibraryImport, "typed::unknown",
                                       {p0, static_cast<uint32_t>(kg.total_node_count())});
        CHECK(!r.has_value(), "out-of-range participant must be refused");
        CHECK(r.error() == HyperedgeRefusal::UnknownParticipant,
              "out-of-range participant must map to HyperedgeRefusal::UnknownParticipant");
        got[2] = r.error();
        CHECK(kg.add_hyperedge(HyperedgeKind::CAbiToCSharpLibraryImport, "typed::unknown",
                               {p0, static_cast<uint32_t>(kg.total_node_count())}) == kMaxU32,
              "legacy sentinel must stay UINT32_MAX for an unknown participant");
    }
    {
        auto r = kg.add_hyperedge_typed(HyperedgeKind::CAbiToCSharpLibraryImport, "typed::dead",
                                       {p0, dead});
        CHECK(!r.has_value(), "tombstoned participant must be refused");
        CHECK(r.error() == HyperedgeRefusal::TombstonedParticipant,
              "tombstoned participant must map to HyperedgeRefusal::TombstonedParticipant");
        got[3] = r.error();
        CHECK(kg.add_hyperedge(HyperedgeKind::CAbiToCSharpLibraryImport, "typed::dead",
                               {p0, dead}) == kMaxU32,
              "legacy sentinel must stay UINT32_MAX for a tombstoned participant");
    }
    {
        auto r = kg.add_hyperedge_typed(HyperedgeKind::CAbiToCSharpLibraryImport, "typed::dup",
                                       {p0, p1, p0});
        CHECK(!r.has_value(), "repeated participant must be refused");
        CHECK(r.error() == HyperedgeRefusal::RepeatedParticipant,
              "repeated participant must map to HyperedgeRefusal::RepeatedParticipant");
        got[4] = r.error();
        CHECK(kg.add_hyperedge(HyperedgeKind::CAbiToCSharpLibraryImport, "typed::dup",
                               {p0, p1, p0}) == kMaxU32,
              "legacy sentinel must stay UINT32_MAX for a repeated participant");
    }

    CHECK(kg.hyperedge_count() == he_before && kg.edge_count() == e_before,
          "every refusal must leave the KG unmutated");

    // The five refusals are five distinct enum values, and none is None.
    for (int i = 0; i < 5; ++i) {
        CHECK(got[i] != HyperedgeRefusal::None, "a refusal is never HyperedgeRefusal::None");
        for (int j = i + 1; j < 5; ++j) {
            CHECK(got[i] != got[j], "the five refusal reasons must be distinct enum values");
        }
    }

    // Success yields the stored id.
    auto ok = kg.add_hyperedge_typed(HyperedgeKind::SqlDdlToSqlQuery, "typed::ok", {p0, p1});
    CHECK(ok.has_value(), "a valid typed hyperedge must succeed");
    const uint32_t hid = ok.value();
    CHECK(hid == he_before, "typed success must yield the stored hyperedge id");
    CHECK(hid < kg.hyperedge_count() && kg.hyperedges()[hid].id == hid,
          "the yielded id must address the stored record");
    CHECK(kg.hyperedges()[hid].kind == HyperedgeKind::SqlDdlToSqlQuery,
          "the stored record must keep the requested kind");

    // Legacy API regression on the success path: same id sequence, no sentinel.
    const uint32_t legacy_id =
        kg.add_hyperedge(HyperedgeKind::SqlDdlToSqlQuery, "typed::ok_legacy", {p0, p1});
    CHECK(legacy_id != kMaxU32 && legacy_id == hid + 1,
          "legacy API must still accept a valid hyperedge and return its id");

    std::cout << "  [info] typed_refusals=5 distinct=5 success_id=" << hid
              << " legacy_success_id=" << legacy_id << "\n";
    return true;
}

/* ---------------------------------------------------------------- (c) ---- */

bool test_v49_blast_radius_exact_and_cycle() {
    HyperKG kg;
    std::vector<std::vector<uint32_t>> adj;
    for (int i = 0; i < 10; ++i) {
        const uint32_t id = add_fixture_node(kg, "blast::n" + std::to_string(i), 5);
        CHECK(id == static_cast<uint32_t>(i), "fixture node ids must be dense");
        adj.emplace_back();
    }
    const std::pair<uint32_t, uint32_t> blast_edges[] = {
        {0, 1}, {0, 2}, {1, 3}, {2, 3}, {3, 4}, {4, 5}, {5, 3}, // cycle 3 -> 4 -> 5 -> 3
        {2, 6}, {6, 7}, {7, 8}, {8, 9}, {9, 7},                   // cycle 7 -> 8 -> 9 -> 7
    };
    for (const auto& [u, v] : blast_edges) {
        CHECK(kg.add_edge(u, v, RelationFamily::Functional, "calls"), "fixture edge must be accepted");
        adj[u].push_back(v);
    }
    const uint32_t max_hops = 20; // >= node count: exact transitive closure
    for (uint32_t seed : {0u, 6u, 9u}) {
        const auto reference = sorted_copy(naive_bfs(adj, seed, max_hops));
        const auto avx       = kg.counterfactual_blast_radius_avx2(seed, max_hops);
        const auto sca       = kg.counterfactual_blast_radius_scalar(seed, max_hops);

        CHECK(!has_duplicates(avx.impacted_nodes), "a node must be visited at most once");
        CHECK(sorted_copy(avx.impacted_nodes) == reference,
              "AVX2 blast radius must equal the naive BFS reachable set for seed " +
                  std::to_string(seed));
        CHECK(sorted_copy(sca.impacted_nodes) == reference,
              "scalar blast radius must equal the naive BFS reachable set for seed " +
                  std::to_string(seed));
        CHECK(avx.impacted_nodes == sca.impacted_nodes,
              "AVX2 and scalar must agree exactly (including order)");
        const uint32_t hop_total =
            std::accumulate(avx.hop_counts.begin(), avx.hop_counts.end(), 0u);
        CHECK(hop_total == avx.impacted_nodes.size(),
              "hop_counts must account for every impacted node exactly once");
    }
    {
        const auto s = kg.counterfactual_blast_radius_avx2(0, max_hops);
        std::cout << "  [info] seed0 reachable=" << s.impacted_nodes.size() << " hop_counts=[";
        for (size_t i = 0; i < s.hop_counts.size() && s.hop_counts[i] != 0; ++i) {
            if (i) std::cout << ",";
            std::cout << s.hop_counts[i];
        }
        std::cout << "] violations=" << s.axiomatic_violations.size() << " v49_ok=" << s.v49_ok
                  << "\n";
    }

    // A cycle with a huge hop budget must terminate and visit each node once.
    HyperKG cyc;
    const uint32_t c0 = add_fixture_node(cyc, "cycle::c0");
    const uint32_t c1 = add_fixture_node(cyc, "cycle::c1");
    const uint32_t c2 = add_fixture_node(cyc, "cycle::c2");
    CHECK(cyc.add_edge(c0, c1, RelationFamily::Functional, "calls"), "cycle edge 0->1");
    CHECK(cyc.add_edge(c1, c2, RelationFamily::Functional, "calls"), "cycle edge 1->2");
    CHECK(cyc.add_edge(c2, c0, RelationFamily::Functional, "calls"), "cycle edge 2->0");
    const auto cyc_res = cyc.counterfactual_blast_radius_avx2(c0, 1000);
    CHECK(cyc_res.impacted_nodes.size() == 3, "cycle must impact exactly the 3 nodes");
    CHECK(!has_duplicates(cyc_res.impacted_nodes), "cycle must not revisit a node");
    CHECK(sorted_copy(cyc_res.impacted_nodes) == std::vector<uint32_t>({c0, c1, c2}),
          "cycle impact set must be exactly {c0,c1,c2}");
    CHECK(cyc_res.hop_counts[0] == 1 && cyc_res.hop_counts[1] == 1 &&
              cyc_res.hop_counts[2] == 1 && cyc_res.hop_counts[3] == 0,
          "cycle must terminate after one lap (bounded, each node once)");

    // V49: ascending MIT layers violate; descending layers are fine.
    HyperKG v49;
    const uint32_t low  = add_fixture_node(v49, "v49::low", 1);
    const uint32_t high = add_fixture_node(v49, "v49::high", 6);
    CHECK(v49.add_edge(low, high, RelationFamily::Structural, "depends_on"), "ascending edge 1");
    CHECK(v49.add_edge(low, high, RelationFamily::Structural, "depends_on"), "ascending edge 2 (parallel)");
    const auto up = v49.counterfactual_blast_radius_avx2(low, 4);
    CHECK(!up.v49_ok, "lower -> higher layer must violate V49");
    CHECK(up.axiomatic_violations.size() == 1,
          "parallel edges must report one canonical violation, not duplicates");

    HyperKG v49ok;
    const uint32_t hi2 = add_fixture_node(v49ok, "v49::hi2", 6);
    const uint32_t lo2 = add_fixture_node(v49ok, "v49::lo2", 1);
    CHECK(v49ok.add_edge(hi2, lo2, RelationFamily::Structural, "depends_on"), "descending edge");
    const auto down = v49ok.counterfactual_blast_radius_avx2(hi2, 4);
    CHECK(down.v49_ok && down.axiomatic_violations.empty(),
          "higher -> lower layer is the allowed lower-triangular direction");
    return true;
}

/* ---------------------------------------------------------------- (d) ---- */

struct PprGraph {
    std::vector<std::pair<uint32_t, uint32_t>> edges;
};

HyperKG make_ppr_graph(const PprGraph& spec) {
    HyperKG kg;
    uint32_t max_id = 0;
    for (const auto& [u, v] : spec.edges) max_id = std::max({max_id, u, v});
    for (uint32_t i = 0; i <= max_id; ++i) {
        add_fixture_node(kg, "ppr::n" + std::to_string(i));
    }
    for (const auto& [u, v] : spec.edges) {
        kg.add_edge(u, v, RelationFamily::Functional, "flows_to");
    }
    return kg;
}

bool test_ppr_deterministic_mass_and_dangling() {
    PprGraph g;
    g.edges = {{0, 1}, {0, 2}, {1, 3}, {2, 3}, {3, 4}, {4, 3}, {3, 5}}; // 5 is dangling
    HyperKG kg = make_ppr_graph(g);

    const uint32_t seed = 0;
    const uint32_t iters = 12;
    const int32_t alpha  = 9830;

    const auto sca0 = kg.personalized_pagerank_q16_scalar(seed, iters, alpha);
    const auto avx0 = kg.personalized_pagerank_q16_avx2(seed, iters, alpha);
    CHECK(sca0.size() == kg.total_node_count(), "PPR vector covers every node");
    CHECK(sca0 == avx0, "scalar and AVX2 PPR must be bit-identical");

    // Determinism across runs.
    for (int run = 0; run < 4; ++run) {
        CHECK(kg.personalized_pagerank_q16_scalar(seed, iters, alpha) == sca0,
              "scalar PPR must be identical across runs");
        CHECK(kg.personalized_pagerank_q16_avx2(seed, iters, alpha) == avx0,
              "AVX2 PPR must be identical across runs");
    }

    // Determinism across edge insertion orders (models differing worker partitions).
    PprGraph shuffled = g;
    std::reverse(shuffled.edges.begin(), shuffled.edges.end());
    std::rotate(shuffled.edges.begin(), shuffled.edges.begin() + 3, shuffled.edges.end());
    HyperKG kg_shuffled = make_ppr_graph(shuffled);
    CHECK(kg_shuffled.personalized_pagerank_q16_scalar(seed, iters, alpha) == sca0,
          "PPR must not depend on edge arrival order / worker partition (scalar)");
    CHECK(kg_shuffled.personalized_pagerank_q16_avx2(seed, iters, alpha) == avx0,
          "PPR must not depend on edge arrival order / worker partition (AVX2)");

    // Q16 mass ~= 1.
    const int64_t sum = ppr_sum(sca0);
    const int64_t tol = 65536 / 50; // 2%
    CHECK(std::llabs(sum - 65536) <= tol,
          "PPR Q16 mass must sum to ~1 (got " + std::to_string(sum) + ")");
    CHECK(sca0[5] > 0, "dangling node must carry mass");
    CHECK(sca0[seed] > alpha, "dangling mass must be redistributed back, not lost");

    // A dangling seed redistributes to itself: mass stays at ~1 instead of decaying.
    HyperKG dang;
    const uint32_t d0 = add_fixture_node(dang, "ppr::dangling_seed");
    (void)d0;
    const auto d_rank = dang.personalized_pagerank_q16_scalar(0, iters, alpha);
    CHECK(d_rank.size() == 1 && d_rank[0] > 60000,
          "a dangling seed must retain ~1.0 mass through self-redistribution");
    CHECK(std::llabs(ppr_sum(d_rank) - 65536) <= tol,
          "dangling-seed mass must stay ~1");

    // Unreachable nodes keep zero rank.
    PprGraph split;
    split.edges = {{0, 1}};
    HyperKG kg_split = make_ppr_graph(split);
    add_fixture_node(kg_split, "ppr::isolated");
    const auto split_rank = kg_split.personalized_pagerank_q16_scalar(0, 6, alpha);
    CHECK(split_rank.back() == 0, "an unreachable node must keep zero PPR mass");
    std::cout << "  [info] ppr_q16_sum=" << sum << " (target 65536) dangling_rank=" << sca0[5]
              << " seed_rank=" << sca0[seed] << " dangling_seed_rank=" << d_rank[0] << "\n";
    return true;
}

void write_fixture_manifest() {
    std::error_code ec;
    fs::create_directories(kFixtureDir, ec);
    std::ofstream out(fs::path(kFixtureDir) / "fixture_graph.txt");
    if (!out) return;
    out << "hyper_kg fixture (W2-HYPERKG)\n"
        << "blast: 0->{1,2} 1->3 2->{3,6} 3->4 4->5 5->3 6->7 7->8 8->9 9->7\n"
        << "ppr:   0->{1,2} 1->3 2->3 3->{4,5} 4->3  (5 dangling)\n"
        << "hyper: 4 kinds, participants p0..p9\n";
}

void write_receipt() {
    std::error_code ec;
    fs::create_directories(kFixtureDir, ec);
    std::ofstream out(fs::path(kFixtureDir) / "receipt.txt");
    if (!out) return;
    out << "passed=" << g_passed << " failed=" << g_failed << "\n";
}

} // namespace

int main() {
    write_fixture_manifest();

    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case suite[] = {
        {"EdgeAssertion_GenerationPinning", test_edge_assertion_generation_pinning},
        {"ContractHyperedge_KindsAndMalformed", test_contract_hyperedge_kinds_and_malformed},
        {"ContractHyperedge_TypedRefusals", test_hyperedge_typed_refusals},
        {"V49_BlastRadius_ExactAndCycle", test_v49_blast_radius_exact_and_cycle},
        {"PPR_DeterministicMassAndDangling", test_ppr_deterministic_mass_and_dangling},
    };
    for (const auto& c : suite) {
        if (c.fn()) {
            std::cout << "[PASS] " << c.name << "\n";
            ++g_passed;
        } else {
            std::cerr << "[FAIL] " << c.name << "\n";
        }
    }
    write_receipt();
    std::cout << "\nHyperKG lane summary: " << g_passed << " passed, " << g_failed << " failed.\n";
    return g_failed == 0 ? 0 : 1;
}
