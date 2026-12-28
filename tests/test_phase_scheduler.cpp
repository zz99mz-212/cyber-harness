/* Standalone tests for the phase DAG scheduler.
 *
 * Build/run:
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_phase_scheduler.cpp \
 *       src/control/phase_scheduler.cpp -Lbuild -lcyber_harness -ldl -lpthread \
 *       -Wl,-rpath,$PWD/build -o /tmp/opencode/phase_sched_test && /tmp/opencode/phase_sched_test
 */

#include "cyber/cognitive.hpp"
#include "cyber/hardware.hpp"
#include "cyber/phase_scheduler.hpp"

#include <immintrin.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using cyber::sched::NodeReceipt;
using cyber::sched::PhaseId;
using cyber::sched::PhaseNode;
using cyber::sched::PhaseScheduler;
using cyber::sched::SchedulerLimits;
using cyber::sched::SlackAnalysis;
using cyber::sched::SlackEdge;
using namespace std::chrono_literals;

int g_failures = 0;

void check(bool cond, const char* what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

void check(bool cond, const std::string& what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
        ++g_failures;
    }
}

uint64_t now_ns() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count());
}

struct Peak {
    std::atomic<int> active{0};
    std::atomic<int> peak{0};

    void enter() {
        const int v = active.fetch_add(1) + 1;
        int       p = peak.load();
        while (v > p && !peak.compare_exchange_weak(p, v)) {
        }
    }
    void leave() { active.fetch_sub(1); }
    int  max() const { return peak.load(); }
};

struct Rendezvous {
    std::mutex              mu;
    std::condition_variable cv;
    int                     arrived = 0;
    int                     target  = 2;

    bool wait(std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lk(mu);
        ++arrived;
        cv.notify_all();
        return cv.wait_for(lk, timeout, [&] { return arrived >= target; });
    }
};

PhaseNode make_node(PhaseId id,
                    std::string work_id,
                    std::vector<PhaseId> deps,
                    std::function<int()> run) {
    PhaseNode n;
    n.id         = id;
    n.work_id    = std::move(work_id);
    n.depends_on = std::move(deps);
    n.run        = std::move(run);
    return n;
}

const NodeReceipt* find_receipt(const std::vector<NodeReceipt>& rs,
                                const std::string& work_id,
                                PhaseId phase) {
    for (const auto& r : rs) {
        if (r.work_id == work_id && r.phase == phase) {
            return &r;
        }
    }
    return nullptr;
}

std::string serialize(const std::vector<NodeReceipt>& rs, bool with_time) {
    std::string s;
    for (const auto& r : rs) {
        s += r.work_id;
        s += "|";
        s += cyber::sched::phase_name(r.phase);
        s += "|";
        s += std::to_string(r.rc);
        s += "|";
        s += r.verdict;
        s += "|";
        s += r.sha256;
        if (with_time) {
            s += "|";
            s += std::to_string(r.started_ns);
            s += "|";
            s += std::to_string(r.finished_ns);
        }
        s += ";";
    }
    return s;
}

void test_linear_order() {
    PhaseScheduler s(SchedulerLimits{4, 2, 64});
    std::mutex    mu;
    std::vector<std::string> order;
    for (int p = 0; p < 7; ++p) {
        const PhaseId id = static_cast<PhaseId>(p);
        std::vector<PhaseId> deps;
        if (p > 0) {
            deps.push_back(static_cast<PhaseId>(p - 1));
        }
        const bool ok = s.submit(make_node(id, "linear", deps, [&, id] {
            std::lock_guard<std::mutex> lk(mu);
            order.push_back(cyber::sched::phase_name(id));
            return 0;
        }));
        check(ok, "linear submit");
    }
    std::string err;
    check(s.run_all(0, &err), "linear run_all: " + err);
    const std::vector<std::string> expected{"P0", "P1", "P2", "P3", "P4", "P5", "P6"};
    check(order == expected, "linear phases execute in order");
    check(s.receipts().size() == 7, "linear receipt count");
    for (const auto& r : s.receipts()) {
        check(r.verdict == "OK", "linear receipt OK");
        check(r.sha256.size() == 64, "linear receipt sha length");
    }
}

void test_parallel_items_and_item_serialization() {
    PhaseScheduler s(SchedulerLimits{4, 2, 64});
    Peak total;
    Peak item_a;
    Peak item_b;
    Rendezvous rv;
    std::atomic<bool> rendezvous_ok{true};

    const auto make = [&](const std::string& item, PhaseId p, std::vector<PhaseId> deps,
                          Peak& item_peak, bool barrier) {
        return make_node(p, item, std::move(deps), [&, barrier] {
            total.enter();
            item_peak.enter();
            if (barrier && !rv.wait(500ms)) {
                rendezvous_ok.store(false);
            }
            std::this_thread::sleep_for(25ms);
            item_peak.leave();
            total.leave();
            return 0;
        });
    };

    check(s.submit(make("A", PhaseId::P0, {}, item_a, true)), "A P0 submit");
    check(s.submit(make("B", PhaseId::P0, {}, item_b, true)), "B P0 submit");
    check(s.submit(make("A", PhaseId::P1, {PhaseId::P0}, item_a, false)), "A P1 submit");
    check(s.submit(make("B", PhaseId::P1, {PhaseId::P0}, item_b, false)), "B P1 submit");

    std::string err;
    check(s.run_all(0, &err), "parallel run_all: " + err);
    check(rendezvous_ok.load(), "two work items ran concurrently (rendezvous met)");
    check(total.max() >= 2, "observed max concurrent nodes > 1");
    check(item_a.max() <= 1, "item A nodes never overlap");
    check(item_b.max() <= 1, "item B nodes never overlap");
}

void test_upstream_failure_never_runs() {
    PhaseScheduler s(SchedulerLimits{2, 1, 64});
    std::mutex      mu;
    std::set<PhaseId> executed;
    const auto run = [&](PhaseId id, int rc) {
        return [&, id, rc] {
            std::lock_guard<std::mutex> lk(mu);
            executed.insert(id);
            return rc;
        };
    };
    check(s.submit(make_node(PhaseId::P4, "X", {}, run(PhaseId::P4, 3))), "P4 submit");
    check(s.submit(make_node(PhaseId::P5, "X", {PhaseId::P4}, run(PhaseId::P5, 0))), "P5 submit");
    check(s.submit(make_node(PhaseId::P6, "X", {PhaseId::P5}, run(PhaseId::P6, 0))), "P6 submit");

    std::string err;
    check(s.run_all(0, &err), "upstream run_all: " + err);
    check(executed.count(PhaseId::P4) == 1, "P4 executed");
    check(executed.count(PhaseId::P5) == 0, "P5 never executed");
    check(executed.count(PhaseId::P6) == 0, "P6 never executed");
    const NodeReceipt* r5 = find_receipt(s.receipts(), "X", PhaseId::P5);
    const NodeReceipt* r6 = find_receipt(s.receipts(), "X", PhaseId::P6);
    check(r5 != nullptr && r5->verdict == "NODATA:upstream-failed", "P5 NODATA:upstream-failed");
    check(r6 != nullptr && r6->verdict == "NODATA:upstream-failed", "P6 NODATA:upstream-failed");
    const NodeReceipt* r4 = find_receipt(s.receipts(), "X", PhaseId::P4);
    check(r4 != nullptr && r4->verdict == "RED:3", "P4 RED:3");
}

void test_exception_is_red_receipt() {
    PhaseScheduler s(SchedulerLimits{2, 1, 64});
    check(s.submit(make_node(PhaseId::P0, "E", {}, []() -> int {
              throw std::runtime_error("boom");
          })), "throw submit");
    check(s.submit(make_node(PhaseId::P1, "E", {PhaseId::P0}, [] { return 0; })), "dep submit");

    std::string err;
    check(s.run_all(0, &err), "throw run_all completes: " + err);
    const NodeReceipt* r0 = find_receipt(s.receipts(), "E", PhaseId::P0);
    const NodeReceipt* r1 = find_receipt(s.receipts(), "E", PhaseId::P1);
    check(r0 != nullptr && r0->verdict == "RED:1", "exception -> RED:1 receipt");
    check(r1 != nullptr && r1->verdict == "NODATA:upstream-failed", "dependent of exception NODATA");
}

void test_wip_cap() {
    PhaseScheduler s(SchedulerLimits{4, 2, 64});
    Peak total;
    for (int i = 0; i < 5; ++i) {
        check(s.submit(make_node(PhaseId::P0, "wip" + std::to_string(i), {}, [&] {
                  total.enter();
                  std::this_thread::sleep_for(25ms);
                  total.leave();
                  return 0;
              })), "wip submit");
    }
    std::string err;
    check(s.run_all(0, &err), "wip run_all: " + err);
    check(total.max() <= 2, "WIP cap respected (max in-flight items <= 2)");
    check(total.max() == 2, "WIP cap actually used (max in-flight items == 2)");
}

void test_cycle_rejected() {
    PhaseScheduler s(SchedulerLimits{2, 1, 64});
    check(s.submit(make_node(PhaseId::P0, "C", {PhaseId::P1}, [] { return 0; })), "first edge accepted");
    check(!s.submit(make_node(PhaseId::P1, "C", {PhaseId::P0}, [] { return 0; })), "cycle rejected");
    check(s.last_error().find("cycle") != std::string::npos, "cycle typed error");

    PhaseScheduler self(SchedulerLimits{2, 1, 64});
    check(!self.submit(make_node(PhaseId::P2, "S", {PhaseId::P2}, [] { return 0; })),
          "self dependency rejected");
}

void test_deadlock_detected() {
    PhaseScheduler s(SchedulerLimits{2, 1, 64});
    check(s.submit(make_node(PhaseId::P1, "D", {PhaseId::P0}, [] { return 0; })), "deadlock submit");
    std::string err;
    check(!s.run_all(0, &err), "deadlock run_all returns false");
    check(err == "NODATA:deadlock", "deadlock error: " + err);
    const NodeReceipt* r = find_receipt(s.receipts(), "D", PhaseId::P1);
    check(r != nullptr && r->verdict == "NODATA:deadlock", "deadlock receipt");
}

void test_deadline() {
    PhaseScheduler s(SchedulerLimits{2, 2, 64});
    Rendezvous rv;
    for (const char* item : {"DA", "DB"}) {
        check(s.submit(make_node(PhaseId::P0, item, {}, [&] {
                  rv.wait(500ms);
                  std::this_thread::sleep_for(200ms);
                  return 0;
              })), "deadline P0 submit");
        check(s.submit(make_node(PhaseId::P1, item, {PhaseId::P0}, [] { return 0; })),
              "deadline P1 submit");
    }
    std::string err;
    const uint64_t deadline = now_ns() + 50ull * 1000ull * 1000ull;
    check(!s.run_all(deadline, &err), "deadline run_all returns false");
    check(err == "NODATA:deadline", "deadline error: " + err);
    for (const char* item : {"DA", "DB"}) {
        const NodeReceipt* p0 = find_receipt(s.receipts(), item, PhaseId::P0);
        const NodeReceipt* p1 = find_receipt(s.receipts(), item, PhaseId::P1);
        check(p0 != nullptr && p0->verdict == "OK", "deadline P0 ran to completion");
        check(p1 != nullptr && p1->verdict == "NODATA:deadline", "deadline P1 NODATA:deadline");
    }
}

void test_replay_deterministic() {
    const auto build = [](PhaseScheduler& s) {
        for (const char* item : {"RA", "RB"}) {
            check(s.submit(make_node(PhaseId::P0, item, {}, [] {
                      std::this_thread::sleep_for(2ms);
                      return 0;
                  })), "replay P0 submit");
            check(s.submit(make_node(PhaseId::P1, item, {PhaseId::P0}, [] { return 0; })),
                  "replay P1 submit");
        }
    };

    PhaseScheduler s1(SchedulerLimits{2, 2, 64});
    build(s1);
    std::string err1;
    check(s1.run_all(0, &err1), "replay run 1: " + err1);

    std::this_thread::sleep_for(5ms);

    PhaseScheduler s2(SchedulerLimits{2, 2, 64});
    build(s2);
    std::string err2;
    check(s2.run_all(0, &err2), "replay run 2: " + err2);

    check(serialize(s1.replay(), false) == serialize(s2.replay(), false),
          "replay byte-identical across runs");
    check(s1.receipts().size() == s2.receipts().size(), "replay receipt count equal");
    check(!s1.receipts().empty() && !s2.receipts().empty() &&
              s1.receipts().front().started_ns != s2.receipts().front().started_ns,
          "wall times differ across runs");
}

void test_receipts_sorted() {
    PhaseScheduler s(SchedulerLimits{3, 3, 64});
    /* Deliberately interleaved submission order across work items. */
    const char* items[] = {"b", "a", "c"};
    for (int p = 0; p < 3; ++p) {
        for (const char* item : items) {
            const PhaseId id = static_cast<PhaseId>(p);
            std::vector<PhaseId> deps;
            if (p > 0) {
                deps.push_back(static_cast<PhaseId>(p - 1));
            }
            check(s.submit(make_node(id, item, deps, [] { return 0; })), "sorted submit");
        }
    }
    std::string err;
    check(s.run_all(0, &err), "sorted run_all: " + err);
    const auto& rs = s.receipts();
    check(rs.size() == 9, "sorted receipt count");
    for (size_t i = 1; i < rs.size(); ++i) {
        const bool ordered =
            rs[i - 1].work_id < rs[i].work_id ||
            (rs[i - 1].work_id == rs[i].work_id &&
             static_cast<uint8_t>(rs[i - 1].phase) < static_cast<uint8_t>(rs[i].phase));
        check(ordered, "receipts sorted by (work_id, phase)");
    }
    const auto replay = s.replay();
    check(replay.size() == rs.size(), "replay size");
    for (const auto& r : replay) {
        check(r.started_ns == 0 && r.finished_ns == 0, "replay timestamps zeroed");
    }
}

/* ==========================================================================
 * Plan 30 lane SLACK-API-PROD - the slack/critical-path API and the
 * contiguous-u32 slack_zero scan now live in the shipped library
 * (include/cyber/phase_scheduler.hpp, src/control/phase_scheduler.cpp).
 *
 * Everything measured below calls the shipped entry points:
 *   - cyber::sched::cpm_analysis() / PhaseScheduler::slack_analysis() for
 *     ES/LS/slack/critical path/zero-slack;
 *   - cyber::sched::slack_zero_scan() for the dispatched AVX2 scan, with
 *     slack_zero_scan_scalar() as the scalar oracle and slack_zero_scan_avx2()
 *     as the explicit AVX2 rung.
 * The test-local CPM below is an INDEPENDENT reference oracle (producer !=
 * judge); the branchless scan and the tail-dropping mutant are negative
 * controls: a check that cannot fail is not a check.
 *
 * Measured ratios are printed, never asserted: a LOSS is reported as a LOSS.
 * ========================================================================== */

volatile uint64_t g_bench_sink = 0;

struct Rng {
    uint64_t state;
    explicit Rng(uint64_t seed) noexcept : state(seed != 0 ? seed : 0x9e3779b97f4a7c15ULL) {}
    uint64_t next() noexcept {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        return state * 0x2545f4914f6cdd1dULL;
    }
    uint32_t below(uint32_t bound) noexcept { return static_cast<uint32_t>(next() % bound); }
};

/* Best-of-N wall time. The volatile sink plus noinline kernels keep the
 * compiler from deleting or hoisting the measured work. */
template <typename Fn>
uint64_t best_ns(Fn&& fn, int iters) {
    uint64_t best = UINT64_MAX;
    for (int it = 0; it < iters; ++it) {
        const uint64_t t0 = now_ns();
        g_bench_sink += fn();
        const uint64_t t1 = now_ns();
        if (t1 - t0 < best) {
            best = t1 - t0;
        }
    }
    return best;
}

#if defined(__GNUC__) && !defined(__clang__)
#define SAX_SCALAR_ONLY_BEGIN _Pragma("GCC push_options") _Pragma("GCC optimize(\"no-tree-vectorize\")")
#define SAX_SCALAR_ONLY_END _Pragma("GCC pop_options")
#else
#define SAX_SCALAR_ONLY_BEGIN
#define SAX_SCALAR_ONLY_END
#endif

/* ---- slack_zero: shipped rungs plus two independent negative controls ---- */

/* Negative control: a different scalar formulation (branchless predicate,
 * unconditional store) that must produce the same zero set. */
SAX_SCALAR_ONLY_BEGIN
__attribute__((noinline)) size_t slack_zero_branchless(const uint32_t* slack, size_t n,
                                                       uint32_t* out) {
    size_t k = 0;
    for (size_t i = 0; i < n; ++i) {
        const size_t is_zero = slack[i] == 0 ? 1 : 0;
        if (out != nullptr) {
            out[k] = static_cast<uint32_t>(i);
        }
        k += is_zero;
    }
    return k;
}
SAX_SCALAR_ONLY_END

/* Intentionally wrong: the shipped AVX2 layout without its scalar tail. The
 * identity check must catch it, otherwise that check is vacuous. */
__attribute__((target("avx2,fma"), noinline)) size_t slack_zero_avx2_mutant_no_tail(const uint32_t* slack, size_t n,
                                                                uint32_t* out) {
    size_t k = 0;
    size_t i = 0;
    const __m256i zero = _mm256_setzero_si256();
    for (; i + 8 <= n; i += 8) {
        const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(slack + i));
        const __m256i eq = _mm256_cmpeq_epi32(v, zero);
        uint32_t mask = static_cast<uint32_t>(_mm256_movemask_ps(_mm256_castsi256_ps(eq)));
        while (mask != 0) {
            const unsigned bit = static_cast<unsigned>(__builtin_ctz(mask));
            if (out != nullptr) {
                out[k] = static_cast<uint32_t>(i + bit);
            }
            ++k;
            mask &= mask - 1;
        }
    }
    return k;
}

using SlackScan = size_t (*)(const uint32_t*, size_t, uint32_t*);

std::vector<uint32_t> run_scan(SlackScan fn, const std::vector<uint32_t>& in) {
    std::vector<uint32_t> out(in.size() + 8);
    const size_t k = fn(in.data(), in.size(), out.data());
    out.resize(k);
    return out;
}

void check_slack_zero_identity(const std::vector<uint32_t>& v, const std::string& what) {
    const std::vector<uint32_t> scalar = run_scan(cyber::sched::slack_zero_scan_scalar, v);
    const std::vector<uint32_t> dispatched = run_scan(cyber::sched::slack_zero_scan, v);
    const std::vector<uint32_t> branchless = run_scan(slack_zero_branchless, v);
    check(scalar == dispatched, "slack_zero scalar == dispatched: " + what);
    check(scalar == branchless, "slack_zero scalar == branchless control: " + what);
    if (cyber::cognitive::avx2_attested()) {
        const std::vector<uint32_t> avx2 = run_scan(cyber::sched::slack_zero_scan_avx2, v);
        check(scalar == avx2, "slack_zero scalar == avx2: " + what);
    }
    const size_t expected = static_cast<size_t>(std::count(v.begin(), v.end(), 0u));
    check(scalar.size() == expected, "slack_zero zero count: " + what);
    /* The count-only fast path (out == nullptr) must agree without writing. */
    check(cyber::sched::slack_zero_scan(v.data(), v.size(), nullptr) == expected,
          "slack_zero count-only path: " + what);
}

/* ---- CPM (critical path method) over a randomized DAG ------------------- */

struct Dag {
    size_t n = 0;
    std::vector<std::vector<uint32_t>> succ;
    std::vector<std::vector<uint32_t>> pred;
    std::vector<uint32_t> dur;
};

Dag make_random_dag(Rng& rng, size_t n) {
    Dag g;
    g.n = n;
    g.succ.resize(n);
    g.pred.resize(n);
    g.dur.resize(n);
    for (size_t i = 0; i < n; ++i) {
        /* Zero durations on purpose: they create ties and extra zero-slack
         * (critical) nodes, which is exactly the interesting edge case. */
        g.dur[i] = (rng.below(5) == 0) ? 0u : 1u + rng.below(9);
    }
    for (size_t i = 0; i + 1 < n; ++i) {
        const uint32_t span  = static_cast<uint32_t>(std::min<size_t>(n - 1 - i, 12));
        const uint32_t edges = rng.below(3); /* 0..2 forward edges */
        for (uint32_t e = 0; e < edges; ++e) {
            const uint32_t j = static_cast<uint32_t>(i) + 1 + rng.below(span);
            g.succ[i].push_back(j);
            g.pred[j].push_back(static_cast<uint32_t>(i));
        }
    }
    return g;
}

struct Cpm {
    std::vector<uint32_t> es;
    std::vector<uint32_t> ls;
    std::vector<uint32_t> slack;
    uint32_t critical_len = 0;
};

/* Edges are always i -> j with i < j, so index order is a topological order. */
Cpm cpm(const Dag& g) {
    Cpm r;
    r.es.assign(g.n, 0);
    r.slack.assign(g.n, 0);
    std::vector<uint32_t> ef(g.n, 0);
    for (size_t i = 0; i < g.n; ++i) {
        ef[i] = r.es[i] + g.dur[i];
        for (const uint32_t j : g.succ[i]) {
            if (ef[i] > r.es[j]) {
                r.es[j] = ef[i];
            }
        }
    }
    uint32_t critical = 0;
    for (const uint32_t e : ef) {
        critical = std::max(critical, e);
    }
    r.critical_len = critical;
    r.ls.assign(g.n, critical);
    for (size_t ii = g.n; ii-- > 0;) {
        uint32_t lf = critical;
        for (const uint32_t j : g.succ[ii]) {
            lf = std::min(lf, r.ls[j]);
        }
        r.ls[ii] = lf - g.dur[ii];
        r.slack[ii] = r.ls[ii] - r.es[ii];
    }
    return r;
}

/* The shipped CPM against the independent reference above. Edges are converted
 * to the public SlackEdge form. */
void check_cpm_parity(const Dag& g, const std::string& what) {
    std::vector<SlackEdge> edges;
    for (size_t i = 0; i < g.n; ++i) {
        for (const uint32_t j : g.succ[i]) {
            edges.push_back(SlackEdge{static_cast<uint32_t>(i), j});
        }
    }
    const SlackAnalysis got = cyber::sched::cpm_analysis(g.dur, edges);
    const Cpm            ref = cpm(g);
    check(got.acyclic, "shipped cpm acyclic: " + what);
    check(got.es == ref.es, "shipped cpm ES == reference: " + what);
    check(got.ls == ref.ls, "shipped cpm LS == reference: " + what);
    check(got.critical_len == ref.critical_len, "shipped cpm critical path == reference: " + what);
    check(got.slack == ref.slack, "shipped cpm slack == reference: " + what);
    for (size_t i = 0; i < got.slack.size() && i < got.ls.size() && i < got.es.size(); ++i) {
        check(got.ls[i] >= got.es[i] && got.ls[i] - got.es[i] == got.slack[i],
              "shipped cpm slack == LS - ES: " + what);
    }
    const size_t zeros = static_cast<size_t>(std::count(ref.slack.begin(), ref.slack.end(), 0u));
    check(got.zero_slack.size() == zeros, "shipped cpm zero-slack count: " + what);
    check(std::is_sorted(got.zero_slack.begin(), got.zero_slack.end()),
          "shipped cpm zero-slack ascending: " + what);
    for (const uint32_t idx : got.zero_slack) {
        check(idx < got.slack.size() && got.slack[idx] == 0, "shipped cpm zero-slack entry: " + what);
    }
}

void test_cpm_edge_cases() {
    using cyber::sched::cpm_analysis;

    const SlackAnalysis empty = cpm_analysis({}, {});
    check(empty.empty() && empty.acyclic && empty.critical_len == 0, "cpm empty graph");

    const SlackAnalysis one = cpm_analysis({5}, {});
    check(one.es == std::vector<uint32_t>{0}, "cpm single ES");
    check(one.ls == std::vector<uint32_t>{0}, "cpm single LS");
    check(one.slack == std::vector<uint32_t>{0}, "cpm single slack");
    check(one.critical_len == 5, "cpm single critical path");
    check(one.zero_slack == std::vector<uint32_t>{0}, "cpm single zero-slack");

    /* 0 -> 1, 0 -> 2, 1 -> 3: branch through 2 is a dead end with slack. */
    const SlackAnalysis fork = cpm_analysis(
        {2, 3, 1, 4}, {SlackEdge{0, 1}, SlackEdge{0, 2}, SlackEdge{1, 3}});
    check(fork.acyclic, "cpm fork acyclic");
    check(fork.es == std::vector<uint32_t>({0, 2, 2, 5}), "cpm fork ES");
    check(fork.ls == std::vector<uint32_t>({0, 2, 8, 5}), "cpm fork LS");
    check(fork.slack == std::vector<uint32_t>({0, 0, 6, 0}), "cpm fork slack");
    check(fork.critical_len == 9, "cpm fork critical path");
    check(fork.zero_slack == std::vector<uint32_t>({0, 1, 3}), "cpm fork zero-slack");

    /* Ties: both branches of a diamond are critical. */
    const SlackAnalysis tie =
        cpm_analysis({1, 1, 1, 1}, {SlackEdge{0, 1}, SlackEdge{0, 2}, SlackEdge{1, 3}, SlackEdge{2, 3}});
    check(tie.zero_slack == std::vector<uint32_t>({0, 1, 2, 3}), "cpm tie diamond all critical");

    /* All-zero durations: every node is critical, critical path is zero. */
    const SlackAnalysis zeros =
        cpm_analysis({0, 0, 0}, {SlackEdge{0, 1}, SlackEdge{1, 2}});
    check(zeros.critical_len == 0 && zeros.zero_slack.size() == 3, "cpm zero durations");

    /* Dangling edge endpoint: ignored, the graph stays acyclic. */
    const SlackAnalysis dangling = cpm_analysis({1, 2}, {SlackEdge{0, 99}});
    check(dangling.acyclic && dangling.es == std::vector<uint32_t>{0, 0},
          "cpm dangling edge ignored");

    /* A cycle is typed absence, never a zero-filled guess. */
    const SlackAnalysis cyclic = cpm_analysis({1, 1}, {SlackEdge{0, 1}, SlackEdge{1, 0}});
    check(!cyclic.acyclic && cyclic.empty() && cyclic.critical_len == 0,
          "cpm cycle is typed absence");
}

/* P16 (REQ-30-34): a random 500-node weighted DAG must match the naive
 * reference exactly (ES, LS, slack, critical path, zero-slack set). */
void test_cpm_random_500() {
    Rng rng(0x500d00d5ULL);
    for (int seed = 0; seed < 3; ++seed) {
        const Dag g = make_random_dag(rng, 500);
        check(g.n == 500, "500-node DAG shape");
        check_cpm_parity(g, "500-node-seed-" + std::to_string(seed));
    }
}

/* Reachability oracle for witness validation (independent of the SCC code). */
bool reaches(const std::vector<std::vector<uint32_t>>& succ, uint32_t from, uint32_t to) {
    std::vector<uint8_t> seen(succ.size(), 0);
    std::vector<uint32_t> stack;
    seen[from] = 1;
    stack.push_back(from);
    while (!stack.empty()) {
        const uint32_t u = stack.back();
        stack.pop_back();
        if (u == to) {
            return true;
        }
        for (const uint32_t v : succ[u]) {
            if (!seen[v]) {
                seen[v] = 1;
                stack.push_back(v);
            }
        }
    }
    return false;
}

/* A cyclic graph is a typed refusal with a verified SCC witness - never
 * acyclic=true and never a zero-filled fake critical path. */
void test_cpm_cycle_witness() {
    using cyber::sched::cpm_analysis;

    /* 0 -> 1 -> 2 -> 0, plus the tail 2 -> 3: only {0,1,2} is cyclic. */
    const std::vector<SlackEdge> edges{
        SlackEdge{0, 1}, SlackEdge{1, 2}, SlackEdge{2, 0}, SlackEdge{2, 3}};
    std::vector<std::vector<uint32_t>> succ(4);
    for (const SlackEdge& e : edges) {
        succ[e.from].push_back(e.to);
    }
    const SlackAnalysis cyc = cpm_analysis({1, 1, 1, 1}, edges);
    check(!cyc.acyclic, "cyclic cpm reports acyclic=false");
    check(cyc.es.empty() && cyc.ls.empty() && cyc.slack.empty() && cyc.zero_slack.empty(),
          "cyclic cpm returns no fake earliest/latest/slack path");
    check(cyc.critical_len == 0, "cyclic cpm does not fabricate a critical path");
    check(cyc.scc_witness == std::vector<uint32_t>({0, 1, 2}),
          "SCC witness is the 3-cycle and excludes the acyclic tail");
    for (const uint32_t a : cyc.scc_witness) {
        for (const uint32_t b : cyc.scc_witness) {
            check(reaches(succ, a, b), "every witness node is mutually reachable");
        }
    }

    /* A self-loop is a one-node SCC witness. */
    const SlackAnalysis self = cpm_analysis({1}, {SlackEdge{0, 0}});
    check(!self.acyclic && self.scc_witness == std::vector<uint32_t>({0}),
          "self-loop witness is {0}");

    /* Two disjoint cycles: the witness is one genuine SCC (the larger). */
    const SlackAnalysis two = cpm_analysis(
        {1, 1, 1, 1, 1, 1}, {SlackEdge{0, 1}, SlackEdge{1, 0}, SlackEdge{2, 3},
                            SlackEdge{3, 4}, SlackEdge{4, 2}});
    check(!two.acyclic && two.scc_witness == std::vector<uint32_t>({2, 3, 4}),
          "witness picks the largest cyclic SCC");

    /* An acyclic graph never carries a witness. */
    const SlackAnalysis dag = cpm_analysis({1, 2, 3}, {SlackEdge{0, 1}, SlackEdge{1, 2}});
    check(dag.acyclic && dag.scc_witness.empty(), "acyclic graph has no SCC witness");

    /* Randomized: witness presence matches an independent Kahn oracle, and a
     * reported witness is always one genuine mutually reachable component. */
    Rng rng(0xc1c1e5ULL);
    for (int it = 0; it < 200; ++it) {
        const uint32_t n = 1 + rng.below(48);
        const uint32_t m = rng.below(n * 3 + 1);
        std::vector<SlackEdge> es;
        es.reserve(m);
        std::vector<std::vector<uint32_t>> adj(n);
        for (uint32_t e = 0; e < m; ++e) {
            const uint32_t a = rng.below(n);
            const uint32_t b = rng.below(n);
            es.push_back(SlackEdge{a, b});
            adj[a].push_back(b);
        }
        /* Independent acyclicity oracle: Kahn on the same edge multiset. */
        std::vector<uint32_t> indeg(n, 0);
        for (const SlackEdge& e : es) {
            ++indeg[e.to];
        }
        std::vector<uint32_t> q;
        for (uint32_t u = 0; u < n; ++u) {
            if (indeg[u] == 0) q.push_back(u);
        }
        for (size_t h = 0; h < q.size(); ++h) {
            for (const uint32_t v : adj[q[h]]) {
                if (--indeg[v] == 0) q.push_back(v);
            }
        }
        const bool oracle_acyclic = q.size() == n;
        const SlackAnalysis r = cpm_analysis(std::vector<uint32_t>(n, 1u), es);
        check(r.acyclic == oracle_acyclic, "random graph acyclicity matches Kahn oracle");
        if (oracle_acyclic) {
            check(r.scc_witness.empty(), "random acyclic graph has no witness");
            continue;
        }
        check(!r.scc_witness.empty(), "random cyclic graph has a witness");
        check(r.es.empty() && r.slack.empty() && r.critical_len == 0,
              "random cyclic graph refuses without a fake path");
        for (const uint32_t a : r.scc_witness) {
            for (const uint32_t b : r.scc_witness) {
                check(reaches(adj, a, b), "random witness is one SCC (mutually reachable)");
            }
        }
    }
}

/* AVX2 slack_zero must be bit-identical to the scalar oracle on 10k random
 * inputs (every length 0..256, every zero density, sentinel tail compared). */
void test_slack_zero_identity_10k() {
    if (!cyber::cognitive::avx2_attested()) {
        std::printf("[SLACK-API-PROD] 10k scan identity NODATA:avx2-unattested\n");
        return;
    }
    Rng rng(0x0ddba1100dULL);
    size_t differences = 0;
    size_t total_zeros = 0;
    for (int it = 0; it < 10000; ++it) {
        const size_t n = static_cast<size_t>(rng.below(257));
        std::vector<uint32_t> v(n);
        const uint32_t zero_pct = rng.below(101);
        for (auto& x : v) {
            x = (rng.below(100) < zero_pct) ? 0u : 1u + rng.below(1u << 20);
        }
        const uint32_t sentinel = 0xdeadbeefu;
        std::vector<uint32_t> scalar_out(n + 8, sentinel);
        std::vector<uint32_t> avx2_out(n + 8, sentinel);
        const size_t ks = cyber::sched::slack_zero_scan_scalar(v.data(), n, scalar_out.data());
        const size_t ka = cyber::sched::slack_zero_scan_avx2(v.data(), n, avx2_out.data());
        /* Compare the written prefix AND the untouched tail: a kernel that
         * writes past its count is a difference too. */
        if (ks != ka || std::memcmp(scalar_out.data(), avx2_out.data(),
                                   (n + 8) * sizeof(uint32_t)) != 0) {
            ++differences;
        }
        total_zeros += ks;
    }
    check(differences == 0, "AVX2 slack_zero bit-identical to scalar over 10k inputs");
    std::printf("[SLACK-API-PROD] 10k random inputs differences=%zu zeros=%zu\n", differences,
                total_zeros);
}

void test_slack_zero_identity() {
    Rng rng(0x5a1c4e2dULL);
    for (int seed = 0; seed < 20; ++seed) {
        const Dag g = make_random_dag(rng, 256);
        check_cpm_parity(g, "dag-seed-" + std::to_string(seed));
        const Cpm r = cpm(g);
        check(r.slack.size() == 256, "cpm slack size");
        check(r.critical_len > 0, "cpm critical path is positive");
        check(std::count(r.slack.begin(), r.slack.end(), 0u) > 0,
              "cpm has zero-slack (critical) nodes");
        check_slack_zero_identity(r.slack, "dag-seed-" + std::to_string(seed));
    }

    /* Randomized raw vectors: every tail length (n % 8) and zero density. */
    for (int seed = 0; seed < 24; ++seed) {
        std::vector<uint32_t> v(static_cast<size_t>(seed) * 13 + 1);
        for (auto& x : v) {
            x = (rng.below(4) == 0) ? 0u : rng.below(1000) + 1;
        }
        check_slack_zero_identity(v, "random-" + std::to_string(seed));
    }

    std::vector<std::vector<uint32_t>> cases;
    cases.emplace_back();                          /* empty */
    cases.push_back({0});                          /* single zero */
    cases.push_back({1, 2, 3, 4, 5, 6, 7});        /* no zero, tail only (n=7) */
    cases.push_back({1, 2, 3, 4, 5, 6, 7, 8});     /* no zero, exact 8 lanes */
    cases.push_back({0, 0, 0, 0, 0, 0, 0, 0, 0});  /* 9 zeros: lane boundary */
    cases.push_back(std::vector<uint32_t>(16, 0)); /* all zero, 2 exact vectors */
    cases.push_back(std::vector<uint32_t>(17, 0)); /* all zero, one tail element */
    cases.push_back(std::vector<uint32_t>(201, 0));/* all zero, tail */
    cases.push_back(std::vector<uint32_t>(203, 7));/* no zero, tail */
    {
        std::vector<uint32_t> v(200); /* 50% ties */
        for (size_t i = 0; i < v.size(); ++i) {
            v[i] = (i % 2 == 0) ? 0u : static_cast<uint32_t>(i);
        }
        cases.push_back(std::move(v));
    }
    for (size_t c = 0; c < cases.size(); ++c) {
        check_slack_zero_identity(cases[c], "edge-case-" + std::to_string(c));
    }
}

void test_slack_zero_mutant_is_caught() {
    if (!cyber::cognitive::avx2_attested()) {
        std::printf("[SLACK-API-PROD] mutant check NODATA:avx2-unattested\n");
        return;
    }
    std::vector<uint32_t> v(203, 1);
    v.back() = 0; /* lives in the scalar tail (203 % 8 == 3) */
    const std::vector<uint32_t> oracle = run_scan(cyber::sched::slack_zero_scan_scalar, v);
    const std::vector<uint32_t> mutant = run_scan(slack_zero_avx2_mutant_no_tail, v);
    check(oracle != mutant, "mutant without the scalar tail is detected");
    check(oracle.size() == 1 && oracle.front() == 202, "tail zero is at index 202");
}

void test_slack_scan_dispatch() {
    std::vector<uint32_t> v(64, 1);
    v[3]  = 0;
    v[63] = 0;
    std::vector<uint32_t> out(64);

    cyber::sched::reset_slack_scan_counters();
    const size_t k = cyber::sched::slack_zero_scan(v.data(), v.size(), out.data());
    check(k == 2 && out[0] == 3 && out[1] == 63, "dispatch scan result");
    const auto dispatched = cyber::sched::slack_scan_counters();
    const char* forced = std::getenv("CYBER_ISA_RUNG");
    const bool  force_scalar = forced != nullptr && std::string(forced) == "scalar";
    if (cyber::cognitive::avx2_attested() && !force_scalar) {
        check(dispatched.avx2_calls == 1 && dispatched.avx2_fallback_calls == 0,
              "dispatch selected AVX2 on an attested host");
    } else {
        check(dispatched.avx2_calls == 0 && dispatched.avx2_fallback_calls == 1,
              "dispatch fell back to scalar (NODATA:avx2-unattested or forced)");
    }

    cyber::sched::reset_slack_scan_counters();
    (void)cyber::sched::slack_zero_scan_scalar(v.data(), v.size(), out.data());
    const auto direct = cyber::sched::slack_scan_counters();
    check(direct.scalar_calls == 1 && direct.avx2_calls == 0,
          "direct scalar oracle call is counted as scalar");
    cyber::sched::reset_slack_scan_counters();
}

/* PhaseScheduler::slack_analysis is the production entry point: exact
 * ES/LS/slack/critical/zero-slack on a small diamond, plus typed edges. */
void test_scheduler_slack_api() {
    const auto noop = [] { return 0; };

    PhaseScheduler empty(SchedulerLimits{2, 1, 64});
    const SlackAnalysis e = empty.slack_analysis();
    check(e.empty() && e.acyclic && e.critical_len == 0, "scheduler slack empty");

    PhaseScheduler s(SchedulerLimits{2, 1, 64});
    check(s.submit(make_node(PhaseId::P0, "d", {}, noop)), "slack api P0");
    check(s.submit(make_node(PhaseId::P1, "d", {PhaseId::P0}, noop)), "slack api P1");
    check(s.submit(make_node(PhaseId::P2, "d", {PhaseId::P0}, noop)), "slack api P2");
    check(s.submit(make_node(PhaseId::P3, "d", {PhaseId::P1}, noop)), "slack api P3");
    const SlackAnalysis a = s.slack_analysis();
    check(a.acyclic && a.es.size() == 4, "scheduler slack shape");
    check(a.es == std::vector<uint32_t>({0, 1, 1, 2}), "scheduler slack ES");
    check(a.ls == std::vector<uint32_t>({0, 1, 2, 2}), "scheduler slack LS");
    check(a.slack == std::vector<uint32_t>({0, 0, 1, 0}), "scheduler slack values");
    check(a.critical_len == 3, "scheduler slack critical path");
    check(a.zero_slack == std::vector<uint32_t>({0, 1, 3}), "scheduler zero-slack list");

    /* A dangling dependency never submitted is ignored by the analysis (the
     * run path would deadlock on it, which is a different question). */
    PhaseScheduler dangling(SchedulerLimits{2, 1, 64});
    check(dangling.submit(make_node(PhaseId::P4, "x", {PhaseId::P2}, noop)),
          "slack api dangling submit");
    const SlackAnalysis d = dangling.slack_analysis();
    check(d.acyclic && d.es.size() == 1 && d.es[0] == 0 && d.slack[0] == 0,
          "scheduler dangling dependency ignored");
}

/* ---- measured speedup of the slack_zero scan --------------------------- */

const char* slack_zero_verdict(double ratio) {
    if (ratio < 1.0) {
        return " LOSS -> RETIRE-CANDIDATE";
    }
    if (ratio < 1.20) {
        return " NO-WIN (below the 1.20x ledger floor)";
    }
    if (ratio <= 2.03) {
        return " WIN (inside the 1.20x-2.03x ledger window)";
    }
    return " WIN (above the ledger window; re-check methodology)";
}

std::vector<uint32_t> make_slack_vector(Rng& rng, size_t n, uint32_t zero_percent) {
    std::vector<uint32_t> v(n);
    for (size_t i = 0; i < n; ++i) {
        v[i] = (rng.below(100) < zero_percent) ? 0u : 1u + rng.below(1000);
    }
    return v;
}

void print_scan_row(const char* label, const std::vector<uint32_t>& v, int iters) {
    std::vector<uint32_t> out(v.size() + 8);
    const size_t zeros = static_cast<size_t>(std::count(v.begin(), v.end(), 0u));
    cyber::sched::reset_slack_scan_counters();
    const uint64_t scalar_ns = best_ns(
        [&] { return cyber::sched::slack_zero_scan_scalar(v.data(), v.size(), out.data()); },
        iters);
    const uint64_t shipped_ns = best_ns(
        [&] { return cyber::sched::slack_zero_scan(v.data(), v.size(), out.data()); }, iters);
    const auto counters = cyber::sched::slack_scan_counters();
    cyber::sched::reset_slack_scan_counters();
    const double ratio = static_cast<double>(scalar_ns) /
                         static_cast<double>(std::max<uint64_t>(shipped_ns, 1));
    std::printf(
        "[SLACK-API-PROD] slack_zero %-18s n=%zu zeros=%zu scalar=%llu us shipped=%llu us "
        "ratio=%.2fx%s avx2_calls=%llu fallback=%llu\n",
        label, v.size(), zeros, static_cast<unsigned long long>(scalar_ns / 1000),
        static_cast<unsigned long long>(shipped_ns / 1000), ratio, slack_zero_verdict(ratio),
        static_cast<unsigned long long>(counters.avx2_calls),
        static_cast<unsigned long long>(counters.avx2_fallback_calls));
}

void test_slack_zero_speedup() {
    Rng rng(0xa5a5f00dULL);
    print_scan_row("synthetic-1M-5%", make_slack_vector(rng, 1u << 20, 5), 15);
    print_scan_row("synthetic-1M-50%", make_slack_vector(rng, 1u << 20, 50), 15);
    print_scan_row("synthetic-4M-5%", make_slack_vector(rng, 4u << 20, 5), 10);
    /* Worst case for compaction: every node is critical (all-zero slack). */
    print_scan_row("all-critical-64k", std::vector<uint32_t>(1u << 16, 0), 15);

    /* A real DAG CPM workload: 65536 nodes, slack computed by the SHIPPED
     * cpm_analysis (which itself calls the dispatched scan for zero_slack). */
    const Dag g = make_random_dag(rng, 65536);
    std::vector<SlackEdge> edges;
    for (size_t i = 0; i < g.n; ++i) {
        for (const uint32_t j : g.succ[i]) {
            edges.push_back(SlackEdge{static_cast<uint32_t>(i), j});
        }
    }
    const SlackAnalysis shipped = cyber::sched::cpm_analysis(g.dur, edges);
    check(shipped.acyclic && shipped.es.size() == g.n, "shipped cpm large DAG");

    const uint64_t cpm_ns = best_ns(
        [&] {
            const SlackAnalysis r = cyber::sched::cpm_analysis(g.dur, edges);
            return static_cast<uint64_t>(r.zero_slack.size()) + r.critical_len;
        },
        15);
    std::printf(
        "[SLACK-API-PROD] cpm_analysis nodes=%zu edges=%zu critical_path=%u zero_slack=%zu "
        "time=%llu us\n",
        g.n, edges.size(), shipped.critical_len, shipped.zero_slack.size(),
        static_cast<unsigned long long>(cpm_ns / 1000));

    print_scan_row("dag65536-slack", shipped.slack, 15);
    std::vector<uint32_t> tiled(1u << 20);
    for (size_t i = 0; i < tiled.size(); ++i) {
        tiled[i] = shipped.slack[i % shipped.slack.size()];
    }
    print_scan_row("dag65536-slack-1M", tiled, 15);
}

/* ---- worker-count determinism ----------------------------------------- */

std::vector<PhaseId> sched_deps(int item, int p) {
    std::vector<PhaseId> deps;
    if (p > 0) {
        deps.push_back(static_cast<PhaseId>(p - 1));
    }
    if (p == 4 && item % 2 == 0) {
        deps.push_back(PhaseId::P1);
    }
    if (p == 6 && item % 3 == 0) {
        deps.push_back(PhaseId::P3);
    }
    return deps;
}

struct SchedRun {
    std::string replay;
    std::vector<uint32_t> slack;
    std::vector<uint32_t> zero_slack;
    uint32_t critical_len = 0;
    int peak = 0;
};

SchedRun run_scheduler_workload(uint32_t workers) {
    constexpr int kItems = 8;
    constexpr int kPhases = 7;
    PhaseScheduler s(SchedulerLimits{workers, kItems, 128});
    std::atomic<int> active{0};
    std::atomic<int> peak{0};

    std::vector<PhaseNode> spec;
    spec.reserve(static_cast<size_t>(kItems * kPhases));
    Dag g;
    g.n = static_cast<size_t>(kItems * kPhases);
    g.succ.resize(g.n);
    g.pred.resize(g.n);
    g.dur.assign(g.n, 1); /* unit durations: structural CPM */
    const auto idx = [](int item, int p) { return static_cast<size_t>(item * kPhases + p); };

    for (int item = 0; item < kItems; ++item) {
        const std::string wid = "w" + std::to_string(item);
        for (int p = 0; p < kPhases; ++p) {
            const std::vector<PhaseId> deps = sched_deps(item, p);
            for (const PhaseId d : deps) {
                const size_t from = idx(item, static_cast<int>(d));
                const size_t to   = idx(item, p);
                g.succ[from].push_back(static_cast<uint32_t>(to));
                g.pred[to].push_back(static_cast<uint32_t>(from));
            }
            spec.push_back(make_node(static_cast<PhaseId>(p), wid, deps, [&active, &peak] {
                const int v = active.fetch_add(1) + 1;
                int prev = peak.load();
                while (v > prev && !peak.compare_exchange_weak(prev, v)) {
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                active.fetch_sub(1);
                return 0;
            }));
        }
    }
    for (const auto& node : spec) {
        check(s.submit(node), "sched submit");
    }
    std::string err;
    check(s.run_all(0, &err), "sched run_all: " + err);

    /* Causality: a node starts only after every dependency finished. */
    for (const auto& node : spec) {
        const NodeReceipt* r = find_receipt(s.receipts(), node.work_id, node.id);
        check(r != nullptr && r->verdict == "OK", "sched receipt OK " + node.work_id);
        if (r == nullptr) {
            continue;
        }
        for (const PhaseId d : node.depends_on) {
            const NodeReceipt* dr = find_receipt(s.receipts(), node.work_id, d);
            check(dr != nullptr && r->started_ns >= dr->finished_ns,
                  "sched respects dependency order");
        }
    }

    SchedRun out;
    out.peak         = peak.load();
    out.replay       = serialize(s.replay(), false);
    /* The shipped analysis is the measured path; the local CPM is the oracle. */
    const SlackAnalysis r = s.slack_analysis();
    const Cpm           ref = cpm(g);
    check(r.acyclic, "sched slack analysis acyclic");
    check(r.slack == ref.slack, "sched slack analysis == reference CPM");
    check(r.critical_len == ref.critical_len, "sched critical path == reference CPM");
    check(r.zero_slack == run_scan(cyber::sched::slack_zero_scan_scalar, r.slack),
          "sched zero-slack == scalar scan of slack");
    out.slack        = r.slack;
    out.zero_slack   = r.zero_slack;
    out.critical_len = r.critical_len;
    return out;
}

void test_worker_count_determinism() {
    SchedRun reference;
    bool first = true;
    for (const uint32_t w : {1u, 2u, 4u, 8u}) {
        const SchedRun r = run_scheduler_workload(w);
        if (first) {
            reference = r;
            first     = false;
        } else {
            check(r.replay == reference.replay, "scheduler replay identical W=" + std::to_string(w));
            check(r.slack == reference.slack, "slack vector identical W=" + std::to_string(w));
            check(r.zero_slack == reference.zero_slack,
                  "zero-slack list identical W=" + std::to_string(w));
            check(r.critical_len == reference.critical_len,
                  "critical path identical W=" + std::to_string(w));
        }
        check(r.peak <= static_cast<int>(w), "peak concurrency <= W=" + std::to_string(w));
        check(r.peak >= std::min<int>(static_cast<int>(w), 2),
              "parallelism observed W=" + std::to_string(w));
        std::printf(
            "[SLACK-API-PROD] workers=%u peak=%d critical_path=%u slack_zeros=%zu "
            "replay_bytes=%zu\n",
            w, r.peak, r.critical_len, r.zero_slack.size(), r.replay.size());
    }
}

/* ---- popcount bitset closure ------------------------------------------- */

/* Bitset popcount at `words` 64-bit words. The AVX2 kernel is only a win once
 * the bitset is long enough to amortize its setup: the measurement below runs
 * the same kernels at two sizes so the crossover is visible instead of assumed.
 */
SAX_SCALAR_ONLY_BEGIN
__attribute__((noinline)) uint32_t count_ones_scalar(const uint64_t* w, size_t words) {
    uint32_t c = 0;
    for (size_t i = 0; i < words; ++i) {
        c += static_cast<uint32_t>(std::popcount(w[i]));
    }
    return c;
}
SAX_SCALAR_ONLY_END

__attribute__((target("avx2,fma"))) inline __m256i popcount256_epi8(__m256i v) {
    const __m256i lut = _mm256_setr_epi8(
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4);
    const __m256i low = _mm256_set1_epi8(0x0f);
    const __m256i lo  = _mm256_and_si256(v, low);
    const __m256i hi  = _mm256_and_si256(_mm256_srli_epi16(v, 4), low);
    return _mm256_add_epi8(_mm256_shuffle_epi8(lut, lo), _mm256_shuffle_epi8(lut, hi));
}

__attribute__((target("avx2,fma"))) inline uint32_t hsum_u64(__m256i v) {
    const __m128i lo = _mm256_castsi256_si128(v);
    const __m128i hi = _mm256_extracti128_si256(v, 1);
    const __m128i s  = _mm_add_epi64(lo, hi);
    return static_cast<uint32_t>(_mm_cvtsi128_si64(s) + _mm_extract_epi64(s, 1));
}

__attribute__((target("avx2,fma"), noinline)) uint32_t count_ones_avx2(const uint64_t* w, size_t words) {
    const __m256i zero = _mm256_setzero_si256();
    __m256i acc        = zero;
    size_t i           = 0;
    for (; i + 4 <= words; i += 4) {
        const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(w + i));
        acc = _mm256_add_epi64(acc, _mm256_sad_epu8(popcount256_epi8(v), zero));
    }
    uint32_t c = hsum_u64(acc);
    for (; i < words; ++i) {
        c += static_cast<uint32_t>(std::popcount(w[i]));
    }
    return c;
}

/* Reachability closure of a DAG, one `words`-word bitset per node. */
std::vector<std::vector<uint64_t>> reachability_closure(
    const std::vector<std::vector<uint32_t>>& succ, size_t words) {
    const size_t n = succ.size();
    std::vector<std::vector<uint64_t>> reach(n, std::vector<uint64_t>(words, 0));
    for (size_t i = n; i-- > 0;) { /* edges go i -> j, i < j: reverse is topo order */
        reach[i][i / 64] |= (1ULL << (i % 64));
        for (const uint32_t j : succ[i]) {
            for (size_t w = 0; w < words; ++w) {
                reach[i][w] |= reach[j][w];
            }
        }
    }
    return reach;
}

void measure_popcount_closure(size_t nodes) {
    Rng rng(0x3c3c3c3cULL ^ static_cast<uint64_t>(nodes));
    const size_t words = (nodes + 63) / 64;
    std::vector<std::vector<uint32_t>> succ(nodes);
    for (size_t i = 0; i + 1 < nodes; ++i) {
        const uint32_t edges = rng.below(4);
        for (uint32_t e = 0; e < edges; ++e) {
            const uint32_t j =
                static_cast<uint32_t>(i) + 1 + rng.below(static_cast<uint32_t>(
                                                          std::min<size_t>(nodes - 1 - i, 24)));
            succ[i].push_back(j);
        }
    }
    const std::vector<std::vector<uint64_t>> reach = reachability_closure(succ, words);

    uint64_t bits_scalar = 0;
    uint64_t bits_avx2   = 0;
    for (const auto& b : reach) {
        const uint32_t s = count_ones_scalar(b.data(), words);
        const uint32_t a = count_ones_avx2(b.data(), words);
        check(s == a, "closure popcount bit-identical nodes=" + std::to_string(nodes));
        bits_scalar += s;
        bits_avx2 += a;
    }
    check(bits_scalar == bits_avx2, "closure reachable-set size identical");
    check(bits_scalar > 0, "closure is non-empty");

    const int iters          = nodes <= 512 ? 200 : 40;
    const uint64_t scalar_ns = best_ns(
        [&] {
            uint64_t acc = 0;
            for (const auto& b : reach) acc += count_ones_scalar(b.data(), words);
            return acc;
        },
        iters);
    const uint64_t avx2_ns = best_ns(
        [&] {
            uint64_t acc = 0;
            for (const auto& b : reach) acc += count_ones_avx2(b.data(), words);
            return acc;
        },
        iters);
    const double ratio =
        static_cast<double>(scalar_ns) / static_cast<double>(std::max<uint64_t>(avx2_ns, 1));
    std::printf(
        "[SLACK-AVX2-E2E] popcount closure nodes=%zu words=%zu reachable_bits=%llu scalar=%llu us "
        "avx2=%llu us ratio=%.2fx%s\n",
        reach.size(), words, static_cast<unsigned long long>(bits_scalar),
        static_cast<unsigned long long>(scalar_ns / 1000),
        static_cast<unsigned long long>(avx2_ns / 1000), ratio,
        ratio >= 1.0 ? "" : " LOSS -> RETIRE-CANDIDATE");
}

/* ---- shipped product popcount kernel: HDC hamming ---------------------- */

void test_hdc_hamming() {
    Rng rng(0xc0ffeeULL);
    constexpr size_t kVecs = 16;
    std::vector<cyber::hdc::Hv> hv(kVecs);
    for (auto& h : hv) {
        for (auto& w : h.words) {
            w = rng.next();
        }
    }

    uint64_t total_scalar = 0;
    uint64_t total_avx2   = 0;
    for (size_t i = 0; i < kVecs; ++i) {
        for (size_t j = 0; j < kVecs; ++j) {
            total_scalar += cyber::hdc::hamming_scalar(hv[i], hv[j]);
            total_avx2 += cyber::hdc::hamming(hv[i], hv[j]);
        }
    }
    check(total_scalar == total_avx2, "cyber::hdc::hamming bit-identical to hamming_scalar");

    const uint64_t scalar_ns = best_ns(
        [&] {
            uint64_t acc = 0;
            for (size_t i = 0; i < kVecs; ++i)
                for (size_t j = 0; j < kVecs; ++j) acc += cyber::hdc::hamming_scalar(hv[i], hv[j]);
            return acc;
        },
        50);
    const auto c0 = cyber::hdc::hdc_dispatch_counters();
    const uint64_t avx2_ns = best_ns(
        [&] {
            uint64_t acc = 0;
            for (size_t i = 0; i < kVecs; ++i)
                for (size_t j = 0; j < kVecs; ++j) acc += cyber::hdc::hamming(hv[i], hv[j]);
            return acc;
        },
        50);
    const auto c1 = cyber::hdc::hdc_dispatch_counters();
    const double ratio =
        static_cast<double>(scalar_ns) / static_cast<double>(std::max<uint64_t>(avx2_ns, 1));
    std::printf(
        "[SLACK-AVX2-E2E] hdc hamming 8192-bit scalar=%llu us avx2=%llu us ratio=%.2fx "
        "avx2_calls=%llu fallback=%llu%s\n",
        static_cast<unsigned long long>(scalar_ns / 1000),
        static_cast<unsigned long long>(avx2_ns / 1000), ratio,
        static_cast<unsigned long long>(c1.avx2_calls - c0.avx2_calls),
        static_cast<unsigned long long>(c1.avx2_fallback_calls - c0.avx2_fallback_calls),
        ratio >= 1.0 ? "" : " LOSS -> RETIRE-CANDIDATE");
}

/* ---- host dispatch rung ------------------------------------------------ */

void report_dispatch_rung() {
    const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
    const cyber::hardware::IsaRung best      = cyber::hardware::best_rung(caps);
    std::printf(
        "[SLACK-AVX2-E2E] host dispatch rung=%s avx2_attested=%d logical_cores=%u "
        "physical_cores=%u smt=%d\n",
        std::string(cyber::hardware::isa_rung_name(best)).c_str(),
        cyber::cognitive::avx2_attested() ? 1 : 0, caps.logical_cores, caps.physical_cores,
        caps.smt ? 1 : 0);
}

} // namespace

int main() {
    check(std::string(cyber::sched::phase_name(PhaseId::P0)) == "P0", "phase_name P0");
    check(std::string(cyber::sched::phase_name(PhaseId::P6)) == "P6", "phase_name P6");

    test_linear_order();
    test_parallel_items_and_item_serialization();
    test_upstream_failure_never_runs();
    test_exception_is_red_receipt();
    test_wip_cap();
    test_cycle_rejected();
    test_deadlock_detected();
    test_deadline();
    test_replay_deterministic();
    test_receipts_sorted();

    /* Plan 30 lane SLACK-API-PROD: measure the shipped slack API and scan. */
    report_dispatch_rung();
    test_cpm_edge_cases();
    test_cpm_cycle_witness();
    test_cpm_random_500();
    test_scheduler_slack_api();
    test_slack_scan_dispatch();
    test_slack_zero_identity();
    test_slack_zero_identity_10k();
    test_slack_zero_mutant_is_caught();
    test_slack_zero_speedup();
    test_worker_count_determinism();
    measure_popcount_closure(512);
    measure_popcount_closure(4096);
    test_hdc_hamming();

    if (g_failures == 0) {
        std::printf("PASS: phase scheduler tests\n");
        return 0;
    }
    std::fprintf(stderr, "FAILED: %d check(s)\n", g_failures);
    return 1;
}
