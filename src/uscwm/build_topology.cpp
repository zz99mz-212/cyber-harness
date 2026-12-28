// USCWM P2 (Plan 31 §4.3, Appendix J.1, REQ-31-19):
// iterative Tarjan SCC and HLFET critical-path build ordering (folded from
// nh-build-topology) with a deterministic tie-break.

#include "cyber/flat_uast.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <queue>

namespace cyber::uscwm {

/* ============================================================================
 * Iterative Tarjan SCC
 * ========================================================================== */

SccResult tarjan_scc(std::uint32_t node_count,
                     const std::vector<std::vector<std::uint32_t>>& adj) {
    SccResult res;
    res.component.assign(node_count, std::numeric_limits<std::uint32_t>::max());
    if (adj.size() < node_count) {
        res.nodata_reason = "adjacency smaller than node_count";
        return res;
    }
    for (std::uint32_t v = 0; v < node_count; ++v) {
        for (std::uint32_t w : adj[v]) {
            if (w >= node_count) {
                res.nodata_reason = "adjacency references a node outside node_count";
                return res;
            }
        }
    }

    constexpr std::uint32_t kUnseen = std::numeric_limits<std::uint32_t>::max();
    std::vector<std::uint32_t> index(node_count, kUnseen);
    std::vector<std::uint32_t> low(node_count, 0);
    std::vector<std::uint8_t> on_stack(node_count, 0);
    std::vector<std::uint32_t> stack;
    stack.reserve(node_count);

    struct Frame {
        std::uint32_t v;
        std::uint32_t next;
    };
    std::vector<Frame> frames;
    frames.reserve(64);

    std::uint32_t next_index = 0;
    std::uint32_t comp_count = 0;

    for (std::uint32_t root = 0; root < node_count; ++root) {
        if (index[root] != kUnseen) continue;
        index[root] = low[root] = next_index++;
        stack.push_back(root);
        on_stack[root] = 1;
        frames.push_back(Frame{root, 0});

        while (!frames.empty()) {
            const std::uint32_t v = frames.back().v;
            if (frames.back().next < adj[v].size()) {
                const std::uint32_t w = adj[v][frames.back().next++];
                if (index[w] == kUnseen) {
                    index[w] = low[w] = next_index++;
                    stack.push_back(w);
                    on_stack[w] = 1;
                    frames.push_back(Frame{w, 0});
                } else if (on_stack[w] != 0) {
                    low[v] = std::min(low[v], index[w]);
                }
            } else {
                frames.pop_back();
                if (!frames.empty()) {
                    const std::uint32_t parent = frames.back().v;
                    low[parent] = std::min(low[parent], low[v]);
                }
                if (low[v] == index[v]) {
                    for (;;) {
                        const std::uint32_t w = stack.back();
                        stack.pop_back();
                        on_stack[w] = 0;
                        res.component[w] = comp_count;
                        if (w == v) break;
                    }
                    ++comp_count;
                }
            }
        }
    }
    res.component_count = comp_count;
    return res;
}

/* ============================================================================
 * HLFET build ordering
 * ========================================================================== */

BuildSchedule schedule_hlfet_build_order(const std::vector<BuildNode>& nodes) {
    BuildSchedule res;
    const std::uint32_t n = static_cast<std::uint32_t>(nodes.size());
    if (n == 0) return res;

    constexpr std::uint32_t kUnset = std::numeric_limits<std::uint32_t>::max();
    std::vector<std::uint32_t> slot(n, kUnset);  // id -> position in nodes
    std::vector<double> est(n, 0.0);
    for (std::uint32_t i = 0; i < n; ++i) {
        const BuildNode& nd = nodes[i];
        if (nd.id >= n || slot[nd.id] != kUnset) {
            res.nodata_reason = "duplicate or out-of-range build node id";
            return res;
        }
        if (!std::isfinite(nd.est_ms) || nd.est_ms < 0.0) {
            res.nodata_reason = "non-finite or negative build estimate";
            return res;
        }
        slot[nd.id] = i;
        est[nd.id] = nd.est_ms;
    }

    // Normalized dependency lists (per id), de-duplicated so in-degree and the
    // reverse adjacency always agree.
    std::vector<std::vector<std::uint32_t>> deps(n);
    std::vector<std::vector<std::uint32_t>> rev(n);
    std::vector<std::uint32_t> indeg(n, 0);
    for (std::uint32_t i = 0; i < n; ++i) {
        const BuildNode& nd = nodes[i];
        deps[nd.id] = nd.deps;
        std::sort(deps[nd.id].begin(), deps[nd.id].end());
        deps[nd.id].erase(std::unique(deps[nd.id].begin(), deps[nd.id].end()),
                          deps[nd.id].end());
        for (std::uint32_t d : deps[nd.id]) {
            if (d >= n) {
                res.nodata_reason = "dependency id outside the build graph";
                return res;
            }
            rev[d].push_back(nd.id);
        }
        indeg[nd.id] = static_cast<std::uint32_t>(deps[nd.id].size());
    }

    // Bottom level: est_ms + longest remaining path to an exit node.
    std::vector<double> blevel(n, 0.0);
    std::vector<std::uint32_t> outdeg(n, 0);
    std::vector<std::uint32_t> queue;
    queue.reserve(n);
    for (std::uint32_t id = 0; id < n; ++id) {
        outdeg[id] = static_cast<std::uint32_t>(rev[id].size());
        if (outdeg[id] == 0) {
            blevel[id] = est[id];
            queue.push_back(id);
        }
    }
    std::size_t qhead = 0;
    std::uint32_t resolved = 0;
    while (qhead < queue.size()) {
        const std::uint32_t u = queue[qhead++];
        ++resolved;
        for (std::uint32_t d : deps[u]) {
            blevel[d] = std::max(blevel[d], est[d] + blevel[u]);
            --outdeg[d];
            if (outdeg[d] == 0) queue.push_back(d);
        }
    }
    if (resolved != n) {
        res.nodata_reason = "dependency cycle in build graph";
        return res;
    }

    auto cmp = [&blevel](std::uint32_t a, std::uint32_t b) {
        if (blevel[a] != blevel[b]) return blevel[a] < blevel[b];  // max-heap
        return a > b;                                             // tie: smallest id on top
    };
    std::priority_queue<std::uint32_t, std::vector<std::uint32_t>, decltype(cmp)> ready(cmp);
    for (std::uint32_t id = 0; id < n; ++id) {
        if (indeg[id] == 0) ready.push(id);
    }
    res.order.reserve(n);
    while (!ready.empty()) {
        const std::uint32_t u = ready.top();
        ready.pop();
        res.order.push_back(u);
        for (std::uint32_t v : rev[u]) {
            if (--indeg[v] == 0) ready.push(v);
        }
    }
    if (res.order.size() != n) {
        res.order.clear();
        res.nodata_reason = "dependency cycle in build graph";
        return res;
    }
    res.blevel = std::move(blevel);
    return res;
}

}  // namespace cyber::uscwm
