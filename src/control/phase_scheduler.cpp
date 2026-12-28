#include "cyber/phase_scheduler.hpp"

#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <optional>
#include <thread>
#include <unordered_map>
#include <utility>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

namespace cyber::sched {

namespace {

constexpr size_t kPhaseCount = static_cast<size_t>(PhaseId::Count);

uint64_t steady_ns() noexcept {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count());
}

std::string node_key(const std::string& work_id, PhaseId phase) {
    std::string k = work_id;
    k.push_back('\x1f');
    k.push_back(static_cast<char>('0' + static_cast<int>(phase)));
    return k;
}

size_t phase_index(PhaseId p) { return static_cast<size_t>(p); }

/* Kosaraju SCC over an explicit adjacency (iterative: no recursion, so a
 * degenerate 1M-node chain cannot overflow the stack). Returns the ascending
 * nodes of one genuine cyclic component - the largest, ties broken by the
 * smallest node - or an empty vector when every component is acyclic. A
 * singleton counts as cyclic only when it has a self-loop. */
std::vector<uint32_t> cycle_witness(const std::vector<std::vector<uint32_t>>& succ,
                                   const std::vector<std::vector<uint32_t>>& pred) {
    const uint32_t n = static_cast<uint32_t>(succ.size());
    std::vector<uint8_t> seen(n, 0);
    std::vector<uint32_t> order;
    order.reserve(n);
    std::vector<std::pair<uint32_t, size_t>> dfs; /* node, next child index */
    for (uint32_t root = 0; root < n; ++root) {
        if (seen[root]) {
            continue;
        }
        seen[root] = 1;
        dfs.emplace_back(root, 0);
        while (!dfs.empty()) {
            const uint32_t u = dfs.back().first;
            const size_t   next = dfs.back().second;
            if (next < succ[u].size()) {
                dfs.back().second = next + 1;
                const uint32_t v = succ[u][next];
                if (!seen[v]) {
                    seen[v] = 1;
                    dfs.emplace_back(v, 0);
                }
            } else {
                order.push_back(u);
                dfs.pop_back();
            }
        }
    }

    std::vector<uint32_t> comp(n, UINT32_MAX);
    std::vector<uint32_t> comp_size;
    std::vector<uint32_t> comp_min;
    std::vector<uint32_t> stack;
    uint32_t              next_comp = 0;
    for (size_t oi = order.size(); oi-- > 0;) {
        const uint32_t root = order[oi];
        if (comp[root] != UINT32_MAX) {
            continue;
        }
        uint32_t size = 0;
        uint32_t mn   = root;
        comp[root]    = next_comp;
        stack.push_back(root);
        while (!stack.empty()) {
            const uint32_t u = stack.back();
            stack.pop_back();
            ++size;
            mn = std::min(mn, u);
            for (const uint32_t v : pred[u]) {
                if (comp[v] == UINT32_MAX) {
                    comp[v] = next_comp;
                    stack.push_back(v);
                }
            }
        }
        comp_size.push_back(size);
        comp_min.push_back(mn);
        ++next_comp;
    }

    std::vector<uint8_t> self_loop(next_comp, 0);
    for (uint32_t u = 0; u < n; ++u) {
        for (const uint32_t v : succ[u]) {
            if (v == u) {
                self_loop[comp[u]] = 1;
            }
        }
    }

    uint32_t best = UINT32_MAX;
    for (uint32_t c = 0; c < next_comp; ++c) {
        if (comp_size[c] < 2 && self_loop[c] == 0) {
            continue;
        }
        if (best == UINT32_MAX || comp_size[c] > comp_size[best] ||
            (comp_size[c] == comp_size[best] && comp_min[c] < comp_min[best])) {
            best = c;
        }
    }
    std::vector<uint32_t> witness;
    if (best == UINT32_MAX) {
        return witness;
    }
    witness.reserve(comp_size[best]);
    for (uint32_t u = 0; u < n; ++u) {
        if (comp[u] == best) {
            witness.push_back(u);
        }
    }
    return witness;
}

} // namespace

const char* phase_name(PhaseId id) noexcept {
    switch (id) {
        case PhaseId::P0: return "P0";
        case PhaseId::P1: return "P1";
        case PhaseId::P2: return "P2";
        case PhaseId::P3: return "P3";
        case PhaseId::P4: return "P4";
        case PhaseId::P5: return "P5";
        case PhaseId::P6: return "P6";
        case PhaseId::Count: return "COUNT";
    }
    return "P?";
}

PhaseScheduler::PhaseScheduler(SchedulerLimits limits) noexcept : limits_(limits) {
    if (limits_.max_workers == 0) {
        limits_.max_workers = 1;
    }
    if (limits_.max_in_flight_items == 0) {
        limits_.max_in_flight_items = 1;
    }
    if (limits_.max_nodes == 0) {
        limits_.max_nodes = 1;
    }
}

std::string PhaseScheduler::canonical_receipt(const NodeReceipt& r) {
    /* Deliberately timestamp-free: replay must be byte-identical across runs. */
    return r.work_id + "|" + phase_name(r.phase) + "|" + std::to_string(r.rc) + "|" + r.verdict;
}

void PhaseScheduler::seal_receipt(NodeReceipt& r) {
    r.sha256 = cyber::core::sha256_hex(canonical_receipt(r));
}

bool PhaseScheduler::submit(PhaseNode node) {
    last_error_.clear();
    if (node.id == PhaseId::Count) {
        last_error_ = "RED:invalid-phase";
        return false;
    }
    if (node.work_id.empty()) {
        last_error_ = "RED:empty-work-id";
        return false;
    }
    if (!node.run) {
        last_error_ = "RED:missing-run";
        return false;
    }
    if (nodes_.size() >= limits_.max_nodes) {
        last_error_ = "NODATA:max-nodes";
        return false;
    }
    for (const auto& existing : nodes_) {
        if (existing.node.work_id == node.work_id && existing.node.id == node.id) {
            last_error_ = "RED:duplicate-node";
            return false;
        }
    }

    /* Cycle detection: existing per-work-item graph is acyclic (every submit
     * was checked), so a new cycle must include this node. Build the adjacency
     * with the tentative node and DFS from it; a back edge to it is a cycle. */
    std::array<std::vector<PhaseId>, kPhaseCount> adj{};
    std::array<bool, kPhaseCount> present{};
    for (const auto& existing : nodes_) {
        if (existing.node.work_id != node.work_id) {
            continue;
        }
        present[phase_index(existing.node.id)] = true;
        adj[phase_index(existing.node.id)] = existing.node.depends_on;
    }
    present[phase_index(node.id)] = true;
    adj[phase_index(node.id)] = node.depends_on;

    std::array<uint8_t, kPhaseCount> color{}; /* 0 unvisited, 1 on stack, 2 done */
    const auto visit = [&](auto&& self, PhaseId p) -> bool {
        color[phase_index(p)] = 1;
        for (const PhaseId d : adj[phase_index(p)]) {
            if (d == PhaseId::Count) {
                continue; /* dangling dependency: never ready, detected at run time */
            }
            if (d == p || color[phase_index(d)] == 1) {
                return true;
            }
            if (present[phase_index(d)] && color[phase_index(d)] == 0 &&
                self(self, d)) {
                return true;
            }
        }
        color[phase_index(p)] = 2;
        return false;
    };
    if (visit(visit, node.id)) {
        last_error_ = "NODATA:cycle-detected";
        return false;
    }

    nodes_.push_back(NodeSlot{std::move(node), NodeSlot::State::Pending, NodeReceipt{}});
    return true;
}

bool PhaseScheduler::run_all(uint64_t deadline_ns, std::string* err) {
    receipts_.clear();
    for (auto& slot : nodes_) {
        slot.state = NodeSlot::State::Pending;
        slot.receipt = NodeReceipt{};
    }
    if (nodes_.empty()) {
        if (err != nullptr) {
            err->clear();
        }
        return true;
    }

    std::unordered_map<std::string, size_t> index;
    index.reserve(nodes_.size());
    for (size_t i = 0; i < nodes_.size(); ++i) {
        index.emplace(node_key(nodes_[i].node.work_id, nodes_[i].node.id), i);
    }

    std::mutex              mu;
    std::condition_variable cv;
    bool                    done        = false;
    bool                    deadlocked  = false;
    bool                    timed_out   = false;
    uint32_t                running     = 0;
    uint32_t                in_flight   = 0; /* distinct work items with a running node */
    std::unordered_map<std::string, bool> item_running;
    std::vector<NodeReceipt>            completed;

    const auto deadline_passed = [deadline_ns]() {
        return deadline_ns != 0 && steady_ns() >= deadline_ns;
    };

    /* Must be called with mu held. Propagates failed dependencies and then
     * returns a runnable node index (admission order = submission order). */
    const auto pick_runnable = [&]() -> std::optional<size_t> {
        bool changed = true;
        while (changed) {
            changed = false;
            for (size_t i = 0; i < nodes_.size(); ++i) {
                NodeSlot& slot = nodes_[i];
                if (slot.state != NodeSlot::State::Pending) {
                    continue;
                }
                bool upstream_failed = false;
                for (const PhaseId dep : slot.node.depends_on) {
                    const auto it = index.find(node_key(slot.node.work_id, dep));
                    if (it == index.end()) {
                        continue; /* missing dependency: death by deadlock */
                    }
                    const NodeSlot& d = nodes_[it->second];
                    if (d.state == NodeSlot::State::Done && d.receipt.rc != 0) {
                        upstream_failed = true;
                        break;
                    }
                }
                if (upstream_failed) {
                    slot.state            = NodeSlot::State::Done;
                    slot.receipt.work_id  = slot.node.work_id;
                    slot.receipt.phase    = slot.node.id;
                    slot.receipt.started_ns  = steady_ns();
                    slot.receipt.finished_ns = slot.receipt.started_ns;
                    slot.receipt.rc       = -1;
                    slot.receipt.verdict  = "NODATA:upstream-failed";
                    seal_receipt(slot.receipt);
                    completed.push_back(slot.receipt);
                    changed = true;
                }
            }
        }

        if (deadline_passed()) {
            return std::nullopt;
        }

        for (size_t i = 0; i < nodes_.size(); ++i) {
            NodeSlot& slot = nodes_[i];
            if (slot.state != NodeSlot::State::Pending) {
                continue;
            }
            bool ready = true;
            for (const PhaseId dep : slot.node.depends_on) {
                const auto it = index.find(node_key(slot.node.work_id, dep));
                if (it == index.end() || nodes_[it->second].state != NodeSlot::State::Done ||
                    nodes_[it->second].receipt.rc != 0) {
                    ready = false;
                    break;
                }
            }
            if (!ready) {
                continue;
            }
            const auto item = item_running.find(slot.node.work_id);
            if (item != item_running.end() && item->second) {
                continue; /* per-work-item lease: same item is serial */
            }
            if (in_flight >= limits_.max_in_flight_items) {
                continue; /* WIP cap */
            }
            slot.state = NodeSlot::State::Running;
            ++running;
            if (item == item_running.end() || !item->second) {
                item_running[slot.node.work_id] = true;
                ++in_flight;
            }
            return i;
        }
        return std::nullopt;
    };

    const auto finalize_pending = [&](const char* verdict) {
        const uint64_t ts = steady_ns();
        for (auto& slot : nodes_) {
            if (slot.state != NodeSlot::State::Pending) {
                continue;
            }
            slot.state               = NodeSlot::State::Done;
            slot.receipt.work_id     = slot.node.work_id;
            slot.receipt.phase       = slot.node.id;
            slot.receipt.started_ns  = ts;
            slot.receipt.finished_ns = ts;
            slot.receipt.rc          = -1;
            slot.receipt.verdict     = verdict;
            seal_receipt(slot.receipt);
            completed.push_back(slot.receipt);
        }
    };

    const auto worker = [&]() {
        std::unique_lock<std::mutex> lk(mu);
        for (;;) {
            if (done) {
                return;
            }
            const std::optional<size_t> picked = pick_runnable();
            if (picked.has_value()) {
                const size_t i = *picked;
                const PhaseNode node = nodes_[i].node; /* copy: run unlocked */
                lk.unlock();

                const uint64_t started = steady_ns();
                int            rc      = 1;
                try {
                    rc = node.run();
                } catch (...) {
                    rc = 1; /* a thrown exception is a RED receipt, never a crash */
                }
                const uint64_t finished = steady_ns();

                lk.lock();
                NodeSlot& slot          = nodes_[i];
                slot.state              = NodeSlot::State::Done;
                slot.receipt.work_id    = node.work_id;
                slot.receipt.phase      = node.id;
                slot.receipt.started_ns = started;
                slot.receipt.finished_ns = finished;
                slot.receipt.rc         = rc;
                slot.receipt.verdict    = rc == 0 ? "OK" : "RED:" + std::to_string(rc);
                seal_receipt(slot.receipt);
                completed.push_back(slot.receipt);

                --running;
                item_running[node.work_id] = false;
                --in_flight;
                cv.notify_all();
                continue;
            }

            if (running == 0) {
                bool pending = false;
                for (const auto& slot : nodes_) {
                    if (slot.state == NodeSlot::State::Pending) {
                        pending = true;
                        break;
                    }
                }
                if (pending) {
                    if (deadline_passed()) {
                        finalize_pending("NODATA:deadline");
                        timed_out = true;
                    } else {
                        finalize_pending("NODATA:deadlock");
                        deadlocked = true;
                    }
                }
                done = true;
                cv.notify_all();
                return;
            }
            cv.wait(lk);
        }
    };

    std::vector<std::thread> workers;
    workers.reserve(limits_.max_workers);
    for (uint32_t w = 0; w < limits_.max_workers; ++w) {
        workers.emplace_back(worker);
    }
    for (auto& t : workers) {
        t.join();
    }

    std::sort(completed.begin(), completed.end(), [](const NodeReceipt& a, const NodeReceipt& b) {
        if (a.work_id != b.work_id) {
            return a.work_id < b.work_id;
        }
        return static_cast<uint8_t>(a.phase) < static_cast<uint8_t>(b.phase);
    });
    receipts_ = std::move(completed);

    if (deadlocked) {
        if (err != nullptr) {
            *err = "NODATA:deadlock";
        }
        return false;
    }
    if (timed_out) {
        if (err != nullptr) {
            *err = "NODATA:deadline";
        }
        return false;
    }
    if (err != nullptr) {
        err->clear();
    }
    return true;
}

std::vector<NodeReceipt> PhaseScheduler::replay() const {
    std::vector<NodeReceipt> out = receipts_;
    for (auto& r : out) {
        r.started_ns  = 0;
        r.finished_ns = 0;
        seal_receipt(r);
    }
    std::sort(out.begin(), out.end(), [](const NodeReceipt& a, const NodeReceipt& b) {
        if (a.work_id != b.work_id) {
            return a.work_id < b.work_id;
        }
        return static_cast<uint8_t>(a.phase) < static_cast<uint8_t>(b.phase);
    });
    return out;
}

SlackAnalysis PhaseScheduler::slack_analysis() const {
    if (nodes_.empty()) {
        return SlackAnalysis{};
    }
    std::unordered_map<std::string, size_t> index;
    index.reserve(nodes_.size());
    for (size_t i = 0; i < nodes_.size(); ++i) {
        index.emplace(node_key(nodes_[i].node.work_id, nodes_[i].node.id), i);
    }
    std::vector<uint32_t> duration(nodes_.size(), 1u);
    std::vector<SlackEdge> edges;
    edges.reserve(nodes_.size());
    for (size_t i = 0; i < nodes_.size(); ++i) {
        for (const PhaseId dep : nodes_[i].node.depends_on) {
            const auto it = index.find(node_key(nodes_[i].node.work_id, dep));
            if (it == index.end()) {
                continue; /* dangling dependency: run_all() deadlocks, CPM ignores it */
            }
            edges.push_back(SlackEdge{static_cast<uint32_t>(it->second),
                                      static_cast<uint32_t>(i)});
        }
    }
    return cpm_analysis(duration, edges);
}

/* ============================================================================
 * CPM + dispatched slack_zero scan (Plan 30 §2.3)
 *
 * The scan has three rungs: the scalar oracle (pinned to the baseline ISA and
 * to no loop vectorizer), an AVX2 kernel carrying its own target attribute,
 * and the dispatching entry point. AVX2 is selected only when the host is
 * attested (CPUID + XCR0 via cognitive::avx2_attested()); otherwise the scalar
 * oracle runs and the fallback is counted, never disguised as AVX2.
 * ========================================================================== */

namespace {

std::atomic<uint64_t> g_slack_scalar_calls{0};
std::atomic<uint64_t> g_slack_avx2_calls{0};
std::atomic<uint64_t> g_slack_avx2_fallback_calls{0};

bool avx2_slack_scan_enabled() noexcept {
    static const bool enabled = [] {
        /* Same test-only override as the HDC kernels: it can force the rung
         * down, never up. */
        const char* forced = std::getenv("CYBER_ISA_RUNG");
        if (forced != nullptr && std::strcmp(forced, "scalar") == 0) {
            return false;
        }
        return cyber::cognitive::avx2_attested();
    }();
    return enabled;
}

#if defined(__GNUC__) && !defined(__clang__)
/* The scalar oracle must stay scalar: no AVX2 from the TU baseline and no SSE
 * rebuild of the same loop by the vectorizer. */
#pragma GCC push_options
#pragma GCC optimize("no-tree-vectorize")
#endif
__attribute__((target("no-avx,no-avx2,no-fma"), noinline)) size_t slack_zero_u32_scalar(
    const uint32_t* slack, size_t n, uint32_t* out) noexcept {
    size_t k = 0;
    for (size_t i = 0; i < n; ++i) {
        if (slack[i] == 0) {
            if (out != nullptr) {
                out[k] = static_cast<uint32_t>(i);
            }
            ++k;
        }
    }
    return k;
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC pop_options
#endif

} // namespace

#if defined(__x86_64__) || defined(__i386__)
#define CYBER_SCHED_AVX2 __attribute__((target("avx2")))
#else
#define CYBER_SCHED_AVX2
#endif

CYBER_SCHED_AVX2 __attribute__((noinline)) size_t slack_zero_scan_avx2(
    const uint32_t* slack, size_t n, uint32_t* out) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    size_t k = 0;
    size_t i = 0;
    const __m256i zero = _mm256_setzero_si256();
    for (; i + 8 <= n; i += 8) {
        const __m256i v  = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(slack + i));
        const __m256i eq = _mm256_cmpeq_epi32(v, zero);
        uint32_t mask = static_cast<uint32_t>(_mm256_movemask_ps(_mm256_castsi256_ps(eq)));
        if (out == nullptr) {
            k += static_cast<size_t>(__builtin_popcount(mask));
            continue;
        }
        while (mask != 0) {
            if (mask == 0xFFu) {
                /* Every lane is critical (the common case for a serial phase
                 * chain): store 8 consecutive indices instead of 8 ctz steps.
                 * Checked inside the loop so the sparse path pays nothing. */
                const __m256i idx = _mm256_add_epi32(
                    _mm256_set1_epi32(static_cast<int>(static_cast<uint32_t>(i))),
                    _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + k), idx);
                k += 8;
                break;
            }
            const unsigned bit = static_cast<unsigned>(__builtin_ctz(mask));
            out[k++] = static_cast<uint32_t>(i + bit);
            mask &= mask - 1;
        }
    }
    for (; i < n; ++i) {
        if (slack[i] == 0) {
            if (out != nullptr) {
                out[k] = static_cast<uint32_t>(i);
            }
            ++k;
        }
    }
    return k;
#else
    return slack_zero_u32_scalar(slack, n, out);
#endif
}

size_t slack_zero_scan_scalar(const uint32_t* slack, size_t n, uint32_t* out) noexcept {
    g_slack_scalar_calls.fetch_add(1, std::memory_order_relaxed);
    return slack_zero_u32_scalar(slack, n, out);
}

size_t slack_zero_scan(const uint32_t* slack, size_t n, uint32_t* out) noexcept {
    if (avx2_slack_scan_enabled()) {
        g_slack_avx2_calls.fetch_add(1, std::memory_order_relaxed);
        return slack_zero_scan_avx2(slack, n, out);
    }
    g_slack_avx2_fallback_calls.fetch_add(1, std::memory_order_relaxed);
    return slack_zero_scan_scalar(slack, n, out);
}

SlackScanCounters slack_scan_counters() noexcept {
    return SlackScanCounters{
        g_slack_scalar_calls.load(std::memory_order_relaxed),
        g_slack_avx2_calls.load(std::memory_order_relaxed),
        g_slack_avx2_fallback_calls.load(std::memory_order_relaxed),
    };
}

void reset_slack_scan_counters() noexcept {
    g_slack_scalar_calls.store(0, std::memory_order_relaxed);
    g_slack_avx2_calls.store(0, std::memory_order_relaxed);
    g_slack_avx2_fallback_calls.store(0, std::memory_order_relaxed);
}

SlackAnalysis cpm_analysis(const std::vector<uint32_t>& duration,
                           const std::vector<SlackEdge>& edges) {
    SlackAnalysis r;
    const size_t n = duration.size();
    r.es.assign(n, 0);
    r.ls.assign(n, 0);
    r.slack.assign(n, 0);
    if (n == 0) {
        return r;
    }

    std::vector<std::vector<uint32_t>> succ(n);
    std::vector<uint32_t> indegree(n, 0);
    for (const SlackEdge& e : edges) {
        if (e.from >= n || e.to >= n) {
            continue; /* dangling edge: ignored, matching run_all()'s dependency rule */
        }
        succ[e.from].push_back(e.to);
        ++indegree[e.to];
    }

    /* Kahn topological order. A cycle leaves nodes unordered: typed absence. */
    std::vector<uint32_t> order;
    order.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        if (indegree[i] == 0) {
            order.push_back(static_cast<uint32_t>(i));
        }
    }
    for (size_t head = 0; head < order.size(); ++head) {
        const uint32_t u = order[head];
        for (const uint32_t v : succ[u]) {
            if (--indegree[v] == 0) {
                order.push_back(v);
            }
        }
    }
    if (order.size() != n) {
        /* Typed absence, never a zero-filled fake critical path. The witness
         * is computed on the kept edges only (dangling endpoints were already
         * dropped above), so every listed node is genuinely on a cycle. */
        std::vector<std::vector<uint32_t>> pred(n);
        for (uint32_t u = 0; u < n; ++u) {
            for (const uint32_t v : succ[u]) {
                pred[v].push_back(u);
            }
        }
        r.acyclic     = false;
        r.critical_len = 0;
        r.es.clear();
        r.ls.clear();
        r.slack.clear();
        r.zero_slack.clear();
        r.scc_witness = cycle_witness(succ, pred);
        return r;
    }

    /* Forward pass: earliest start. */
    for (const uint32_t u : order) {
        const uint64_t finish = static_cast<uint64_t>(r.es[u]) + duration[u];
        for (const uint32_t v : succ[u]) {
            if (finish > r.es[v]) {
                r.es[v] = static_cast<uint32_t>(finish);
            }
        }
    }
    uint32_t critical = 0;
    for (size_t i = 0; i < n; ++i) {
        const uint64_t finish = static_cast<uint64_t>(r.es[i]) + duration[i];
        if (finish > critical) {
            critical = static_cast<uint32_t>(finish);
        }
    }
    r.critical_len = critical;

    /* Backward pass: latest start. Sinks start from the critical length. */
    for (size_t i = 0; i < n; ++i) {
        r.ls[i] = critical;
    }
    for (size_t ii = order.size(); ii-- > 0;) {
        const uint32_t u = order[ii];
        uint32_t latest = r.ls[u];
        for (const uint32_t v : succ[u]) {
            latest = std::min(latest, r.ls[v]);
        }
        r.ls[u] = latest - duration[u];
    }

    for (size_t i = 0; i < n; ++i) {
        r.slack[i] = r.ls[i] - r.es[i];
    }
    /* The zero-slack list comes from the shipped scan, so the CPM path is a
     * production caller of the dispatched kernel (scalar == AVX2 by test). */
    r.zero_slack.resize(n);
    const size_t zeros = slack_zero_scan(r.slack.data(), n, r.zero_slack.data());
    r.zero_slack.resize(zeros);
    return r;
}

} // namespace cyber::sched
