/* Plan 30 P8 / REQ-30-27: bounded multi-hop path synthesis.
 *
 * Lane W2-GNN owns this file. It is registered through the generic
 * $(BUILD_DIR)/test_% rule; it is not (yet) listed in TEST_BINS.
 */
#include "cyber/cognitive.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                                     \
    do {                                                                                     \
        if (!(cond)) {                                                                       \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " -> " << (msg) << "\n"; \
            ++g_failed;                                                                      \
            return false;                                                                    \
        }                                                                                    \
    } while (0)

using cyber::cognitive::CsrGraphView;
using cyber::cognitive::discover_paths_bounded;

CsrGraphView make_graph(const std::vector<std::vector<uint32_t>>& adj) {
    CsrGraphView g;
    g.num_nodes = static_cast<uint32_t>(adj.size());
    g.row_offsets.assign(adj.size() + 1, 0);
    for (uint32_t u = 0; u < adj.size(); ++u) {
        g.row_offsets[u + 1] = g.row_offsets[u] + static_cast<uint32_t>(adj[u].size());
        for (uint32_t v : adj[u]) {
            g.col_indices.push_back(v);
            g.edge_family.push_back(static_cast<uint8_t>(u % 15));
            g.edge_dir.push_back(static_cast<uint8_t>(u & 1u));
        }
    }
    return g;
}

std::set<std::vector<uint32_t>> path_set(const cyber::cognitive::MultiHopPathResult& r) {
    std::set<std::vector<uint32_t>> s;
    for (const auto& p : r.paths) s.insert(p.nodes);
    return s;
}

bool test_three_hop_path_exactly_once() {
    const CsrGraphView g = make_graph({{1}, {2}, {3}, {}});
    const auto r = discover_paths_bounded(g, 0, 3, 3, 3);
    CHECK(r.paths.size() == 1, "expected exactly one A->B->C->D path");
    CHECK((r.paths[0].nodes == std::vector<uint32_t>{0, 1, 2, 3}), "wrong path");
    CHECK(!r.truncated, "unexpected truncation");
    return true;
}

bool test_missing_edge_yields_no_path() {
    // 2 -> 3 is absent: a partial prefix must never be reported as a path.
    const CsrGraphView g = make_graph({{1}, {2}, {}});
    const auto r = discover_paths_bounded(g, 0, 3, 1, 6);
    CHECK(r.paths.empty(), "missing edge produced a path");
    return true;
}

bool test_cycle_is_bounded() {
    // 0->1->2->0 is a cycle; 2->3->4 leaves it, 3->1 re-enters it.
    const CsrGraphView g = make_graph({{1}, {2}, {0, 3}, {1, 4}, {}});
    const auto r = discover_paths_bounded(g, 0, 4, 1, 12);
    CHECK(r.bounded, "search must be bounded");
    CHECK(!r.paths.empty(), "expected at least one simple path to 4");
    CHECK(r.expansions < 1000, "cycle was expanded unboundedly");
    for (const auto& p : r.paths) {
        CHECK(p.nodes.size() >= 2 && p.nodes.size() - 1 <= 12, "path exceeded max_hops");
        std::set<uint32_t> uniq(p.nodes.begin(), p.nodes.end());
        CHECK(uniq.size() == p.nodes.size(), "path repeated a node (cycle expanded)");
    }
    // [0,1,2,3,4] must be present exactly once.
    const auto set = path_set(r);
    CHECK(set.count({0, 1, 2, 3, 4}) == 1, "expected 0-1-2-3-4 exactly once");
    return true;
}

bool test_parallel_edges_are_deduplicated() {
    const CsrGraphView g = make_graph({{1, 1}, {2}, {3}, {}});
    const auto r = discover_paths_bounded(g, 0, 3, 3, 3);
    CHECK(r.paths.size() == 1, "parallel edges duplicated the path");
    return true;
}

bool test_depth_and_length_bounds() {
    const CsrGraphView g = make_graph({{1}, {2}, {3}, {4}, {}});
    CHECK(discover_paths_bounded(g, 0, 4, 1, 3).paths.empty(), "max_hops was not enforced");
    CHECK(discover_paths_bounded(g, 0, 4, 1, 4).paths.size() == 1, "4-hop path should exist");
    CHECK(discover_paths_bounded(g, 0, 4, 5, 9).paths.empty(), "min_hops was not enforced");
    CHECK(discover_paths_bounded(g, 0, 4, 5, 4).paths.empty(), "min_hops > max_hops must return nothing");
    return true;
}

bool test_max_paths_truncates() {
    // Two disjoint 2-hop routes 0->1->4 and 0->2->4 plus 0->3->4.
    const CsrGraphView g = make_graph({{1, 2, 3}, {4}, {4}, {4}, {}});
    const auto all = discover_paths_bounded(g, 0, 4, 2, 2, 64);
    CHECK(all.paths.size() == 3, "expected three distinct 2-hop paths");
    const auto cut = discover_paths_bounded(g, 0, 4, 2, 2, 2);
    CHECK(cut.paths.size() == 2 && cut.truncated, "max_paths cap not reported");
    return true;
}

bool test_edge_order_does_not_change_paths() {
    const CsrGraphView g = make_graph({{3, 1, 2}, {4, 2}, {4, 3}, {4}, {}});
    const auto a = discover_paths_bounded(g, 0, 4, 1, 6);
    std::mt19937 rng(7);
    CsrGraphView perm = g;
    for (uint32_t u = 0; u < perm.num_nodes; ++u) {
        std::vector<uint32_t> edges;
        for (uint32_t e = perm.row_offsets[u]; e < perm.row_offsets[u + 1]; ++e) edges.push_back(e);
        std::shuffle(edges.begin(), edges.end(), rng);
        uint32_t w = perm.row_offsets[u];
        for (uint32_t e : edges) {
            perm.col_indices[w] = g.col_indices[e];
            perm.edge_family[w] = g.edge_family[e];
            perm.edge_dir[w] = g.edge_dir[e];
            ++w;
        }
    }
    const auto b = discover_paths_bounded(perm, 0, 4, 1, 6);
    CHECK(path_set(a) == path_set(b), "path set changed with CSR edge order");
    std::cout << "Multihop paths: " << a.paths.size() << " paths, " << a.expansions
              << " expansions (permuted graph identical)\n";
    return true;
}

} // namespace

int main() {
    auto run = [](const char* name, auto fn) {
        if (fn()) {
            std::cout << "[PASS] " << name << "\n";
        } else {
            std::cerr << "[FAIL] " << name << "\n";
        }
    };
    run("three_hop_path_exactly_once", test_three_hop_path_exactly_once);
    run("missing_edge_yields_no_path", test_missing_edge_yields_no_path);
    run("cycle_is_bounded", test_cycle_is_bounded);
    run("parallel_edges_are_deduplicated", test_parallel_edges_are_deduplicated);
    run("depth_and_length_bounds", test_depth_and_length_bounds);
    run("max_paths_truncates", test_max_paths_truncates);
    run("edge_order_does_not_change_paths", test_edge_order_does_not_change_paths);
    return g_failed == 0 ? 0 : 1;
}
