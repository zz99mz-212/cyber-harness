/* test_blast_radius.cpp - Plan 30 lane BLAST-RADIUS-E2E.
 *
 * End-to-end proof for the shipped C ABI
 *   int32_t cyber_kg_blast_radius_avx2(uint32_t root_cid, uint32_t max_hops,
 *                                      uint32_t* out_cids, uint32_t cap);
 *
 * The production path is:
 *   C ABI (src/surfaces/harness_abi.cpp)
 *     -> LiveKgRegistry::default_daemon()
 *       -> SemanticLatticeDaemon::blast_radius_avx2()
 *         -> HyperKG::counterfactual_blast_radius_avx2()
 *            (AVX2 bitset BFS over the HyperKG CSR adjacency)
 *
 * NOTE (the code wins over the lane brief): the blast-radius query is backed by
 * the HyperKG CSR adjacency, NOT by storage::PcsrGraph. The PCSR graph BFS is
 * covered separately below because the brief names it explicitly.
 *
 * Proven here:
 *   1. deterministic fixtures (chain, star, cycle with cross edges, isolated
 *      node, seeded extra edges) built through public product APIs;
 *   2. oracle equivalence for >= 20 roots x hops {0,1,2,3,max} x caps {0,1,
 *      small,exact,large}: ABI result set == independent scalar BFS set, with no
 *      max_hops+1 leak;
 *   3. cap semantics: never exceeds cap, deterministic prefix truncation, cap=0
 *      writes nothing, no duplicates;
 *   4. determinism: repeated calls identical and worker/thread independent;
 *   5. measured AVX2-vs-scalar kernel latency on a >= 100k-node graph, reported
 *      honestly as WIN / LOSS / PARITY;
 *   6. negative control: removing one edge changes the result exactly as the
 *      oracle predicts.
 *
 * Scratch data: /tmp/opencode/br/ (never the source tree).
 */

#include "cyber/harness_abi.h"
#include "cyber/live_kg.hpp"
#include "cyber/kg.hpp"
#include "cyber/storage.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <iterator>
#include <limits>
#include <random>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

test_support::ScratchRoot g_scratch;

using cyber::kg::HyperKG;
using cyber::kg::KgNode;
using cyber::kg::LiveKgRegistry;
using cyber::kg::RelationFamily;
using cyber::kg::SemanticLatticeDaemon;
using cyber::storage::PcsrGraph;

constexpr uint32_t kInf      = std::numeric_limits<uint32_t>::max();
constexpr uint32_t kSentinel = 0xDEADBEEFu;

int g_checks   = 0;
int g_failures = 0;

void expect(bool cond, const std::string& msg) {
    ++g_checks;
    if (!cond) {
        ++g_failures;
        if (g_failures <= 64) std::cerr << "[FAIL] " << msg << "\n";
    }
}

/* ------------------------------------------------------------------------- */
/* Fixtures                                                                  */
/* ------------------------------------------------------------------------- */

struct Edge {
    uint32_t src = 0;
    uint32_t dst = 0;
};

bool operator==(const Edge& a, const Edge& b) { return a.src == b.src && a.dst == b.dst; }
bool operator<(const Edge& a, const Edge& b) {
    return a.src != b.src ? a.src < b.src : a.dst < b.dst;
}

struct Fixture {
    uint32_t n = 0;
    std::vector<Edge> edges;
};

/* Chain + star + cycle-with-cross-edges + disconnected node, plus seeded extra
 * edges. Fixed seed -> byte-identical graph on every run. */
Fixture build_structural_fixture() {
    Fixture f;
    auto add = [&](uint32_t u, uint32_t v) { f.edges.push_back(Edge{u, v}); };

    f.n = 58;
    /* chain: 0 -> 1 -> ... -> 23 */
    for (uint32_t i = 0; i + 1 < 24; ++i) add(i, i + 1u);
    /* star: 24 -> 25..40 */
    for (uint32_t s = 25; s <= 40; ++s) add(24, s);
    /* cycle 41..56 (ring) with cross edges */
    for (uint32_t i = 41; i <= 56; ++i) add(i, 41u + ((i - 41u + 1u) % 16u));
    add(41, 50);
    add(50, 41);
    add(45, 56);
    add(56, 44);
    add(48, 42);
    /* node 57 is intentionally disconnected (no in/out edges) */

    std::mt19937 rng(20261215u);
    for (int k = 0; k < 40; ++k) {
        const uint32_t u = rng() % f.n;
        const uint32_t v = rng() % f.n;
        add(u, v);
    }

    std::sort(f.edges.begin(), f.edges.end());
    f.edges.erase(std::unique(f.edges.begin(), f.edges.end()), f.edges.end());
    return f;
}

Fixture build_chain_fixture(uint32_t len) {
    Fixture f;
    f.n = len;
    for (uint32_t i = 0; i + 1 < len; ++i) f.edges.push_back(Edge{i, i + 1u});
    return f;
}

/* Directed adjacency as the independent oracle sees it. */
std::vector<std::vector<uint32_t>> build_adj(const Fixture& f) {
    std::vector<std::vector<uint32_t>> adj(f.n);
    for (const Edge& e : f.edges) {
        if (e.src < f.n && e.dst < f.n) adj[e.src].push_back(e.dst);
    }
    return adj;
}

/* Independent scalar BFS oracle: exact hop distances, no library code. */
std::vector<uint32_t> oracle_distances(const std::vector<std::vector<uint32_t>>& adj,
                                       uint32_t root,
                                       uint32_t max_hops) {
    std::vector<uint32_t> dist(adj.size(), kInf);
    if (root >= adj.size()) return dist;
    std::vector<uint32_t> queue;
    queue.reserve(adj.size());
    dist[root] = 0;
    queue.push_back(root);
    size_t head = 0;
    while (head < queue.size()) {
        const uint32_t u = queue[head++];
        if (dist[u] >= max_hops) continue;
        for (uint32_t v : adj[u]) {
            if (dist[v] != kInf) continue;
            dist[v] = dist[u] + 1u;
            queue.push_back(v);
        }
    }
    return dist;
}

std::vector<uint32_t> oracle_set(const std::vector<uint32_t>& dist, uint32_t max_hops) {
    std::vector<uint32_t> out;
    for (uint32_t i = 0; i < dist.size(); ++i) {
        if (dist[i] <= max_hops) out.push_back(i);
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::vector<uint32_t> sorted(std::vector<uint32_t> v) {
    std::sort(v.begin(), v.end());
    return v;
}

bool has_duplicates(const std::vector<uint32_t>& v) {
    std::vector<uint32_t> s = sorted(v);
    return std::adjacent_find(s.begin(), s.end()) != s.end();
}

/* ------------------------------------------------------------------------- */
/* Daemon fixture                                                            */
/* ------------------------------------------------------------------------- */

void populate(HyperKG& kg, const Fixture& f) {
    for (uint32_t i = 0; i < f.n; ++i) {
        KgNode node;
        node.kind      = "function";
        node.name      = "fn_" + std::to_string(i);
        node.qname     = "fixture::fn_" + std::to_string(i);
        node.path      = "fixture/src/file_" + std::to_string(i % 7u) + ".cpp";
        node.usr       = "usr:fn_" + std::to_string(i);
        node.mit_layer = 4;
        const uint32_t id = kg.add_node(node);
        expect(id == i, "populate: add_node returned " + std::to_string(id) + " for " +
                            std::to_string(i));
    }
    for (const Edge& e : f.edges) {
        expect(kg.add_edge(e.src, e.dst, RelationFamily::Structural, "calls"),
               "populate: add_edge " + std::to_string(e.src) + "->" + std::to_string(e.dst));
    }
}

/* Registers a live SemanticLatticeDaemon for the lifetime of the object and
 * makes it the process-wide default, so the C ABI resolves to it. */
class FixtureDaemon {
public:
    FixtureDaemon(const Fixture& f, std::string repo_id)
        : repo_id_(std::move(repo_id)),
          daemon_((g_scratch / "br" / "empty_repo").string(), repo_id_) {
        daemon_.with_write_lock([&](HyperKG& kg, auto&, auto&) -> int {
            populate(kg, f);
            return 0;
        });
        LiveKgRegistry::global().register_daemon(repo_id_, &daemon_, true);
    }

    ~FixtureDaemon() { LiveKgRegistry::global().unregister_daemon(repo_id_); }

    FixtureDaemon(const FixtureDaemon&) = delete;
    FixtureDaemon& operator=(const FixtureDaemon&) = delete;

    SemanticLatticeDaemon& daemon() { return daemon_; }

private:
    std::string repo_id_;
    SemanticLatticeDaemon daemon_;
};

/* ------------------------------------------------------------------------- */
/* ABI driver                                                                */
/* ------------------------------------------------------------------------- */

std::vector<uint32_t> abi_result(uint32_t root, uint32_t hops, uint32_t cap) {
    std::vector<uint32_t> out(cap == 0 ? 1u : cap, kSentinel);
    const int32_t r = cyber_kg_blast_radius_avx2(root, hops, out.data(), cap);
    expect(r >= 0, "ABI returned negative status " + std::to_string(r));
    if (r < 0) return {};
    expect(static_cast<uint32_t>(r) <= cap, "ABI wrote more than cap");
    out.resize(static_cast<size_t>(r));
    return out;
}

/* ------------------------------------------------------------------------- */
/* 2 + 3. Oracle equivalence, max_hops exactness and cap semantics           */
/* ------------------------------------------------------------------------- */

void run_oracle_and_cap_matrix(const Fixture& f, const std::vector<uint32_t>& roots) {
    const std::vector<std::vector<uint32_t>> adj = build_adj(f);
    const uint32_t large    = f.n + 7u;
    const uint32_t hops_set[] = {0u, 1u, 2u, 3u, f.n};

    for (const uint32_t root : roots) {
        for (const uint32_t hops : hops_set) {
            const std::vector<uint32_t> dist     = oracle_distances(adj, root, hops);
            const std::vector<uint32_t> expected = oracle_set(dist, hops);
            const std::string tag = "root=" + std::to_string(root) + " hops=" + std::to_string(hops);

            const std::vector<uint32_t> full = abi_result(root, hops, large);
            expect(sorted(full) == expected, "set mismatch vs scalar BFS oracle: " + tag);
            expect(full.size() == expected.size(), "count mismatch vs oracle: " + tag);
            expect(!has_duplicates(full), "duplicate node in ABI output: " + tag);

            /* No hop+1 leak: every returned node is within max_hops, and when
             * the oracle has nodes exactly one hop beyond, none is returned. */
            if (hops < f.n) {
                bool any_beyond = false;
                for (uint32_t v : full) {
                    if (v < f.n && dist[v] > hops) any_beyond = true;
                }
                expect(!any_beyond, "node beyond max_hops returned: " + tag);

                bool any_at_next = false;
                for (uint32_t d : dist) {
                    if (d == hops + 1u) any_at_next = true;
                }
                if (any_at_next) {
                    bool leaked_next = false;
                    for (uint32_t v : full) {
                        if (v < f.n && dist[v] == hops + 1u) leaked_next = true;
                    }
                    expect(!leaked_next, "max_hops+1 node leaked: " + tag);
                }
            }

            /* Cap semantics: cap {0,1,small,exact,large}. Count is exactly
             * min(cap, full), the output is the deterministic prefix of the
             * full result, and bytes past cap are never touched. */
            const uint32_t caps[] = {0u, 1u, 3u, static_cast<uint32_t>(full.size()), large};
            for (const uint32_t cap : caps) {
                constexpr uint32_t kGuard = 8;
                std::vector<uint32_t> buf(static_cast<size_t>(cap) + kGuard, kSentinel);
                const int32_t r = cyber_kg_blast_radius_avx2(root, hops, buf.data(), cap);
                expect(r >= 0, "cap call returned negative status: " + tag);
                const uint32_t ur = r < 0 ? 0u : static_cast<uint32_t>(r);
                const uint32_t want =
                    std::min<uint32_t>(cap, static_cast<uint32_t>(full.size()));
                expect(ur == want, "cap count != min(cap, full): " + tag +
                                       " cap=" + std::to_string(cap));
                expect(ur <= cap, "cap bound violated: " + tag);
                for (uint32_t i = 0; i < ur; ++i) {
                    expect(buf[i] == full[i], "cap truncation is not the full prefix: " + tag +
                                                  " cap=" + std::to_string(cap));
                }
                for (uint32_t i = cap; i < cap + kGuard; ++i) {
                    expect(buf[i] == kSentinel, "ABI wrote past cap: " + tag);
                }
            }

            uint32_t one = kSentinel;
            expect(cyber_kg_blast_radius_avx2(root, hops, &one, 0) == 0 && one == kSentinel,
                   "cap=0 must return 0 and write nothing: " + tag);
            expect(cyber_kg_blast_radius_avx2(root, hops, nullptr, 16) == 0,
                   "null out buffer must return 0: " + tag);

            const std::vector<uint32_t> again = abi_result(root, hops, large);
            expect(again == full, "repeated call is not identical: " + tag);
        }

        uint32_t buf[16];
        std::fill(buf, buf + 16, kSentinel);
        expect(cyber_kg_blast_radius_avx2(f.n + 100u, 3, buf, 16) == 0,
               "out-of-range root must return 0");
    }
}

/* ------------------------------------------------------------------------- */
/* 4. Worker/thread independence                                             */
/* ------------------------------------------------------------------------- */

void run_thread_case(const Fixture& f, uint32_t root, uint32_t hops) {
    const std::vector<uint32_t> expected =
        oracle_set(oracle_distances(build_adj(f), root, hops), hops);
    const uint32_t cap = f.n + 7u;
    std::atomic<int> mismatches{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&] {
            for (int it = 0; it < 12; ++it) {
                std::vector<uint32_t> out(cap, kSentinel);
                const int32_t r = cyber_kg_blast_radius_avx2(root, hops, out.data(), cap);
                if (r < 0 || static_cast<uint32_t>(r) != expected.size()) {
                    ++mismatches;
                    continue;
                }
                out.resize(static_cast<size_t>(r));
                if (sorted(out) != expected) ++mismatches;
            }
        });
    }
    for (std::thread& th : threads) th.join();
    expect(mismatches.load() == 0, "8-thread concurrent calls disagree with the oracle (root=" +
                                       std::to_string(root) + " hops=" + std::to_string(hops) +
                                       ")");
}

/* ------------------------------------------------------------------------- */
/* 6. Negative control: remove one edge, predict the exact delta             */
/* ------------------------------------------------------------------------- */

void run_negative_control() {
    const Fixture full = build_chain_fixture(10);
    Fixture cut = full;
    const Edge victim{4, 5};
    auto it = std::find(cut.edges.begin(), cut.edges.end(), victim);
    expect(it != cut.edges.end(), "negative control: victim edge must exist");
    if (it == cut.edges.end()) return;
    cut.edges.erase(it);

    const uint32_t root = 0;
    const uint32_t hops = 6;
    const std::vector<uint32_t> exp_full =
        oracle_set(oracle_distances(build_adj(full), root, hops), hops);
    const std::vector<uint32_t> exp_cut =
        oracle_set(oracle_distances(build_adj(cut), root, hops), hops);

    std::vector<uint32_t> got_full;
    std::vector<uint32_t> got_cut;
    {
        FixtureDaemon d(full, "neg_full");
        got_full = sorted(abi_result(root, hops, full.n + 7u));
    }
    {
        FixtureDaemon d(cut, "neg_cut");
        got_cut = sorted(abi_result(root, hops, cut.n + 7u));
    }

    expect(got_full == exp_full, "negative control: uncut graph != oracle");
    expect(got_cut == exp_cut, "negative control: cut graph != oracle");

    std::vector<uint32_t> delta_got;
    std::vector<uint32_t> delta_exp;
    std::set_difference(got_full.begin(), got_full.end(), got_cut.begin(), got_cut.end(),
                        std::back_inserter(delta_got));
    std::set_difference(exp_full.begin(), exp_full.end(), exp_cut.begin(), exp_cut.end(),
                        std::back_inserter(delta_exp));
    expect(!delta_exp.empty(), "negative control: cutting the edge must change reachability");
    expect(delta_got == delta_exp, "negative control: observed delta != predicted delta");

    /* A root past the cut is unaffected: the control must not smear. */
    {
        FixtureDaemon d(cut, "neg_cut2");
        const uint32_t root2 = 7;
        const std::vector<uint32_t> exp2 =
            oracle_set(oracle_distances(build_adj(cut), root2, hops), hops);
        expect(sorted(abi_result(root2, hops, cut.n + 7u)) == exp2,
               "negative control: unaffected root changed");
    }
}

/* ------------------------------------------------------------------------- */
/* PCSR graph BFS (the brief names PCSR explicitly; blast radius itself is    */
/* HyperKG-backed as documented above)                                       */
/* ------------------------------------------------------------------------- */

void pcsr_cases(PcsrGraph& g, const Fixture& f, const std::vector<uint32_t>& roots,
                const char* label) {
    const std::vector<std::vector<uint32_t>> adj = build_adj(f);
    const uint32_t large = f.n + 7u;
    const uint32_t hops_set[] = {0u, 1u, 2u, 3u, f.n};
    cyber::core::BumpArena arena;

    for (const uint32_t root : roots) {
        for (const uint32_t hops : hops_set) {
            const std::vector<uint32_t> expected =
                oracle_set(oracle_distances(adj, root, hops), hops);
            const std::string tag = std::string(label) + " root=" + std::to_string(root) +
                                    " hops=" + std::to_string(hops);

            arena.reset();
            std::vector<uint32_t> full(large, kSentinel);
            const uint32_t fr = g.bfs_k_hops(root, hops, arena, full.data(), large);
            full.resize(fr);
            expect(sorted(full) == expected, "PCSR BFS set mismatch vs oracle: " + tag);
            expect(!has_duplicates(full), "PCSR BFS duplicate: " + tag);

            const uint32_t caps[] = {0u, 1u, 3u, static_cast<uint32_t>(full.size()), large};
            for (const uint32_t cap : caps) {
                constexpr uint32_t kGuard = 8;
                arena.reset();
                std::vector<uint32_t> buf(static_cast<size_t>(cap) + kGuard, kSentinel);
                const uint32_t r = g.bfs_k_hops(root, hops, arena, buf.data(), cap);
                const uint32_t want =
                    std::min<uint32_t>(cap, static_cast<uint32_t>(full.size()));
                expect(r == want, "PCSR BFS cap count != min(cap, full): " + tag);
                for (uint32_t i = 0; i < r; ++i) {
                    expect(buf[i] == full[i], "PCSR BFS cap prefix mismatch: " + tag);
                }
                for (uint32_t i = cap; i < cap + kGuard; ++i) {
                    expect(buf[i] == kSentinel, "PCSR BFS wrote past cap: " + tag);
                }
            }
        }
    }
}

void run_pcsr_matrix() {
    std::error_code ec;
    fs::create_directories(g_scratch / "br", ec);
    const std::string path = (g_scratch / "br" / "blast_fixture.pcsr").string();
    fs::remove(path, ec);

    const Fixture f = build_structural_fixture();
    const std::vector<uint32_t> roots = {0, 5, 12, 23, 24, 33, 41, 48, 56, 57};

    {
        PcsrGraph g;
        expect(g.create(path, f.n, f.n * 4u), "PCSR create");
        for (const Edge& e : f.edges) {
            expect(g.insert_edge(e.src, e.dst), "PCSR insert_edge " + std::to_string(e.src) +
                                                   "->" + std::to_string(e.dst));
        }
        expect(g.save(), "PCSR save");
        expect(g.node_count() == f.n, "PCSR node_count");
        pcsr_cases(g, f, roots, "rw");
    }
    {
        PcsrGraph ro;
        expect(ro.open(path, true), "PCSR reopen read-only");
        pcsr_cases(ro, f, roots, "ro");
    }
}

/* ------------------------------------------------------------------------- */
/* 5. Measured AVX2 vs scalar kernel on a >= 100k-node graph                 */
/* ------------------------------------------------------------------------- */

std::atomic<uint64_t> g_sink{0};

template <typename Fn>
double median_us(Fn&& fn, int trials) {
    std::vector<double> samples;
    samples.reserve(static_cast<size_t>(trials));
    for (int i = 0; i < trials; ++i) {
        const auto t0 = std::chrono::steady_clock::now();
        fn();
        const auto t1 = std::chrono::steady_clock::now();
        samples.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }
    std::sort(samples.begin(), samples.end());
    return samples[samples.size() / 2u];
}

void run_perf() {
    const uint32_t N = 100000;
    Fixture f;
    f.n = N;
    std::unordered_set<uint64_t> seen;
    auto add = [&](uint32_t u, uint32_t v) {
        if (u == v || u >= N || v >= N) return;
        const uint64_t key = (static_cast<uint64_t>(u) << 32) | v;
        if (seen.insert(key).second) f.edges.push_back(Edge{u, v});
    };
    for (uint32_t i = 0; i + 1 < N; ++i) add(i, i + 1);
    std::mt19937 rng(0xBADC0DEu);
    for (uint32_t i = 0; i < N; ++i) {
        add(i, rng() % N);
        add(i, rng() % N);
    }

    std::cout << "[PERF] building N=" << N << " E=" << f.edges.size()
              << " deterministic graph...\n";
    FixtureDaemon d(f, "perf_large");
    const uint32_t H = 8;

    std::vector<uint32_t> buf(static_cast<size_t>(N) + 8u, kSentinel);
    const int32_t abi_n =
        cyber_kg_blast_radius_avx2(0, H, buf.data(), static_cast<uint32_t>(buf.size()));
    expect(abi_n > 0, "perf: ABI returned nodes");
    buf.resize(abi_n > 0 ? static_cast<size_t>(abi_n) : 0u);

    const auto scalar = d.daemon().with_write_lock([&](HyperKG& kg, auto&, auto&) {
        return kg.counterfactual_blast_radius_scalar(0, H);
    });
    const auto avx_kernel = d.daemon().with_write_lock([&](HyperKG& kg, auto&, auto&) {
        return kg.counterfactual_blast_radius_avx2(0, H);
    });

    expect(sorted(scalar.impacted_nodes) == sorted(avx_kernel.impacted_nodes),
           "perf graph: AVX2 kernel != scalar kernel");
    expect(sorted(scalar.impacted_nodes) == sorted(buf),
           "perf graph: ABI result != scalar kernel");

    const int trials = 21;
    const double abi_us = median_us(
        [&] {
            const int32_t r =
                cyber_kg_blast_radius_avx2(0, H, buf.data(), static_cast<uint32_t>(buf.size()));
            g_sink.fetch_add(static_cast<uint64_t>(r < 0 ? 0 : r), std::memory_order_relaxed);
        },
        trials);
    const double avx_us = median_us(
        [&] {
            const auto r = d.daemon().with_write_lock([&](HyperKG& kg, auto&, auto&) {
                return kg.counterfactual_blast_radius_avx2(0, H);
            });
            g_sink.fetch_add(r.impacted_nodes.size(), std::memory_order_relaxed);
        },
        trials);
    const double scalar_us = median_us(
        [&] {
            const auto r = d.daemon().with_write_lock([&](HyperKG& kg, auto&, auto&) {
                return kg.counterfactual_blast_radius_scalar(0, H);
            });
            g_sink.fetch_add(r.impacted_nodes.size(), std::memory_order_relaxed);
        },
        trials);

    const double ratio = scalar_us / avx_us;
    const char* verdict = ratio > 1.05 ? "WIN" : (ratio < 0.95 ? "LOSS" : "PARITY");

    std::cout << "[PERF] impacted=" << scalar.impacted_nodes.size() << " hops=" << H
              << " trials=" << trials << " (median)\n";
    std::cout << "[PERF] avx2_kernel=" << avx_us << " us  scalar_kernel=" << scalar_us
              << " us  scalar/avx2=" << ratio << " -> " << verdict << "\n";
    std::cout << "[PERF] abi_end_to_end=" << abi_us << " us (registry + lock + copy included)\n";
}

} // namespace

int main() {
    std::cout << "[test_blast_radius] start\n";

    const Fixture structural = build_structural_fixture();
    std::vector<uint32_t> roots = {0, 11, 23, 24, 33, 41, 48, 56, 57, 12};
    {
        std::mt19937 rng(424242u);
        while (roots.size() < 24) {
            const uint32_t r = rng() % structural.n;
            if (std::find(roots.begin(), roots.end(), r) == roots.end()) roots.push_back(r);
        }
    }

    {
        FixtureDaemon d(structural, "matrix");
        run_oracle_and_cap_matrix(structural, roots);
        run_thread_case(structural, 24, 3);
        run_thread_case(structural, 0, 2);
    }

    run_negative_control();
    run_pcsr_matrix();
    run_perf();

    std::cout << "[test_blast_radius] " << g_checks << " checks, " << g_failures
              << " failures\n";
    return g_failures == 0 ? 0 : 1;
}
