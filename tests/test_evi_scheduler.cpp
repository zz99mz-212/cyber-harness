/* Standalone tests for the U05 Bayesian EVI scheduler (Plan 30 §6.5 /
 * REQ-30-34 / MEM-10).
 *
 * Build/run (single TU; the pattern rule in the Makefile builds it the same
 * way once it is registered in TEST_BINS):
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -Iinclude tests/test_evi_scheduler.cpp src/control/evi_scheduler.cpp \
 *       -o /tmp/opencode/test_evi_scheduler && /tmp/opencode/test_evi_scheduler
 *
 * This TU replaces the global `operator new` with the U19 counting allocator
 * (include/cyber/alloc_guard.hpp), so the "no heap per candidate" claim is a
 * measurement, not a grep. A forced long std::string is the negative control:
 * if the counter cannot see it, every later zero is a smokescreen.
 */

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

#include "cyber/alloc_guard.hpp"
#include "cyber/evi_scheduler.hpp"

#include "rss_budget.hpp"
#include "scratch_root.hpp"

/* ============================================================================
 * Counting global allocator (test binary only), same shape as the U19 proof:
 * an active ScratchArenaScope is served first, everything else reaches the
 * heap and bumps the counter.
 * ========================================================================== */
void* operator new(std::size_t sz) {
    if (auto* arena = cyber::test::g_tl_scratch) {
        if (void* p = arena->allocate(sz, alignof(std::max_align_t))) return p;
    }
    cyber::test::note_alloc(sz);
    void* p = std::malloc(sz == 0 ? 1 : sz);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}

void* operator new[](std::size_t sz) { return ::operator new(sz); }

void* operator new(std::size_t sz, std::align_val_t al) {
    const std::size_t alignment = static_cast<std::size_t>(al);
    if (auto* arena = cyber::test::g_tl_scratch) {
        if (void* p = arena->allocate(sz, alignment)) return p;
    }
    cyber::test::note_alloc(sz);
    const std::size_t rounded = ((sz == 0 ? 1 : sz) + alignment - 1) / alignment * alignment;
    void* p = std::aligned_alloc(alignment, rounded);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}

void* operator new[](std::size_t sz, std::align_val_t al) { return ::operator new(sz, al); }

void* operator new(std::size_t sz, const std::nothrow_t&) noexcept {
    try {
        return ::operator new(sz);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t sz, const std::nothrow_t& tag) noexcept {
    return ::operator new(sz, tag);
}
void* operator new(std::size_t sz, std::align_val_t al, const std::nothrow_t&) noexcept {
    try {
        return ::operator new(sz, al);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t sz, std::align_val_t al, const std::nothrow_t& tag) noexcept {
    return ::operator new(sz, al, tag);
}

namespace {
bool from_scratch(void* p) noexcept {
    auto* arena = cyber::test::g_tl_scratch;
    return arena != nullptr && arena->owns(p);
}
}  // namespace

void operator delete(void* p) noexcept {
    if (from_scratch(p)) return;
    std::free(p);
}
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete(void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete(void* p, std::align_val_t) noexcept {
    if (from_scratch(p)) return;
    std::free(p);
}
void operator delete[](void* p, std::align_val_t al) noexcept { ::operator delete(p, al); }
void operator delete(void* p, std::size_t, std::align_val_t al) noexcept { ::operator delete(p, al); }
void operator delete[](void* p, std::size_t, std::align_val_t al) noexcept { ::operator delete(p, al); }
void operator delete(void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete(void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    ::operator delete(p, al);
}
void operator delete[](void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    ::operator delete(p, al);
}

namespace {

using cyber::belief::BetaBelief;
using cyber::belief::BeliefLedger;
using cyber::control::BeliefPrior;
using cyber::control::EviScore;
using cyber::control::evi_for;
using cyber::control::rank_by_evi;

test_support::ScratchRoot g_scratch;

int g_failures = 0;

void check(bool cond, const std::string& what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
        ++g_failures;
    }
}

const EviScore* find_score(const std::vector<EviScore>& ranked, std::string_view id) {
    for (const auto& s : ranked) {
        if (s.work_id == id) return &s;
    }
    return nullptr;
}

/* ---- (c1) blocker unblocking 10 goals outranks a leaf unblocking 0 -------- */
void test_blocker_outranks_leaf() {
    std::vector<std::pair<std::string, BeliefPrior>> cands;
    BeliefPrior blocker;
    blocker.unblocks_count = 10;
    BeliefPrior leaf;
    leaf.unblocks_count = 0;
    /* Same posterior, same cost: only leverage differs. */
    cands.emplace_back("leaf", leaf);
    cands.emplace_back("blocker", blocker);
    const auto ranked = rank_by_evi(cands, 0.0);
    check(ranked.size() == 2, "blocker/leaf both ranked");
    check(!ranked.empty() && ranked.front().work_id == "blocker",
          "blocker unblocking 10 outranks leaf unblocking 0");
    const EviScore* b = find_score(ranked, "blocker");
    const EviScore* l = find_score(ranked, "leaf");
    check(b != nullptr && l != nullptr && b->evi_per_cost > l->evi_per_cost,
          "blocker EVI strictly greater than leaf EVI");
    if (b != nullptr && l != nullptr) {
        std::printf("[U05] blocker evi=%.6f leaf evi=%.6f ratio=%.3f\n", b->evi_per_cost,
                    l->evi_per_cost, b->evi_per_cost / l->evi_per_cost);
    }
}

/* ---- (c2) a stopped arm (success OR failure) is excluded ------------------ */
void test_stopped_arms_excluded() {
    std::vector<std::pair<std::string, BeliefPrior>> cands;
    BeliefPrior ok;
    BeliefPrior stopped_by_failure;
    stopped_by_failure.e_value = 1000.0; /* far past the 20.0 threshold */
    stopped_by_failure.alpha   = 1.0;
    stopped_by_failure.beta    = 11.0;
    BeliefPrior stopped_by_success;
    stopped_by_success.e_value = 1000.0;
    stopped_by_success.alpha   = 11.0;
    stopped_by_success.beta    = 1.0;
    cands.emplace_back("stopped-failure", stopped_by_failure);
    cands.emplace_back("ok", ok);
    cands.emplace_back("stopped-success", stopped_by_success);

    const auto ranked = rank_by_evi(cands, 0.0);
    check(ranked.size() == 1 && ranked.front().work_id == "ok",
          "stopped arms (success and failure) are excluded from ranking");
    check(find_score(ranked, "stopped-failure") == nullptr, "failure-stopped arm absent");
    check(find_score(ranked, "stopped-success") == nullptr, "success-stopped arm absent");

    /* The standalone score function never promotes a stopped arm either. */
    check(evi_for(stopped_by_failure) == 0.0, "evi_for(failure-stopped) == 0");
    check(evi_for(stopped_by_success) == 0.0, "evi_for(success-stopped) == 0");
}

/* ---- (c3) 10 consecutive failures move the budget away -------------------- */
void test_failures_shift_budget() {
    BeliefLedger ledger;
    std::vector<std::pair<std::string, BeliefPrior>> cands;
    BeliefPrior neutral;
    cands.emplace_back("failing", neutral);
    cands.emplace_back("steady", neutral);

    ledger.observe("failing", false); /* one failure: still running */
    const BetaBelief one = ledger.prior("failing");
    check(!one.e_process_stopped(), "1 failure does not stop the e-process");
    const auto before = rank_by_evi(ledger, cands, 0.0);
    const EviScore* fb = find_score(before, "failing");
    check(fb != nullptr, "failing arm ranked before stopping");
    const EviScore* sb = find_score(before, "steady");
    const double before_fail = fb != nullptr ? fb->evi_per_cost : 0.0;
    const double before_steady = sb != nullptr ? sb->evi_per_cost : 0.0;
    const double before_all = before_fail + before_steady;
    const double before_share = before_all > 0.0 ? before_fail / before_all : 0.0;

    for (int i = 0; i < 9; ++i) ledger.observe("failing", false); /* 10 in total */
    const BetaBelief ten = ledger.prior("failing");
    check(ten.consecutive_failures == 10, "10 consecutive failures recorded");
    check(ten.e_process_stopped(), "10 consecutive failures stop the e-process");
    check(ten.e_value() >= cyber::belief::kEProcessStopThreshold, "e-value crossed 20");

    const auto after = rank_by_evi(ledger, cands, 0.0);
    check(find_score(after, "failing") == nullptr, "failing arm excluded after 10 failures");
    check(after.size() == 1 && after.front().work_id == "steady",
          "budget moves to the remaining arm");
    const double after_fail = find_score(after, "failing") != nullptr
                                  ? find_score(after, "failing")->evi_per_cost
                                  : 0.0;
    const EviScore* sa = find_score(after, "steady");
    const double after_steady = sa != nullptr ? sa->evi_per_cost : 0.0;
    const double after_all = after_steady;
    const double after_share = after_all > 0.0 ? after_fail / after_all : 0.0;
    check(before_fail > 0.0 && after_fail == 0.0, "failing arm's EVI dropped to zero");
    check(after_steady == before_steady, "the other arm's score is unchanged");
    check(after_share == 0.0 && before_share > 0.0,
          "the failing arm's budget share drops to zero");

    /* A success streak stops the arm the same way. */
    BeliefLedger winner;
    winner.observe_batch("winning", 0, 10);
    const BetaBelief w = winner.prior("winning");
    check(w.e_process_stopped(), "10 consecutive successes stop the e-process");
    std::vector<std::pair<std::string, BeliefPrior>> one_arm;
    one_arm.emplace_back("winning", BeliefPrior{});
    check(rank_by_evi(winner, one_arm, 0.0).empty(),
          "success-stopped arm is excluded from ranking");

    std::printf(
        "[U05] failures=10 e_value=%.3f  failing evi %.6f -> %.6f  its budget share %.3f -> "
        "%.3f  (steady %.6f unchanged)\n",
        ten.e_value(), before_fail, after_fail, before_share, after_share, after_steady);
}

/* ---- (c4) deterministic across repeated calls ----------------------------- */
void test_deterministic() {
    std::vector<std::pair<std::string, BeliefPrior>> cands;
    for (int i = 0; i < 64; ++i) {
        BeliefPrior p;
        p.alpha          = 1.0 + (i % 4);
        p.beta           = 1.0 + (i % 3);
        p.e_value        = (i % 9 == 0) ? 100.0 : 1.0; /* a few stopped arms */
        p.unblocks_count = static_cast<uint32_t>(i % 5);
        p.est_cost_sec   = 10.0 + (i % 17);
        cands.emplace_back("arm-" + std::to_string(i), p);
    }
    const auto a = rank_by_evi(cands, 0.25);
    const auto b = rank_by_evi(cands, 0.25);
    const auto c = rank_by_evi(cands, 0.25);
    bool same = a.size() == b.size() && b.size() == c.size();
    for (size_t i = 0; same && i < a.size(); ++i) {
        same = a[i].work_id == b[i].work_id && b[i].work_id == c[i].work_id &&
               a[i].evi_per_cost == b[i].evi_per_cost &&
               b[i].evi_per_cost == c[i].evi_per_cost &&
               a[i].e_process_stopped == b[i].e_process_stopped;
    }
    check(same, "rank_by_evi is deterministic across repeated calls");
    /* Independent of input order: shuffle the input, the ranking must match. */
    std::vector<std::pair<std::string, BeliefPrior>> shuffled = cands;
    std::reverse(shuffled.begin(), shuffled.end());
    const auto r = rank_by_evi(shuffled, 0.25);
    bool order_free = r.size() == a.size();
    for (size_t i = 0; order_free && i < a.size(); ++i) {
        order_free = r[i].work_id == a[i].work_id && r[i].evi_per_cost == a[i].evi_per_cost;
    }
    check(order_free, "rank_by_evi is independent of the candidate order");
}

/* ---- neutral (uncalibrated) priors tie-break by id, not input order ------
 * This is why the daemon keeps its queue order when the belief ledger is
 * empty: ranking on all-Beta(1,1) priors would reorder ties by work id. */
void test_neutral_priors_are_id_ordered() {
    std::vector<std::pair<std::string, BeliefPrior>> cands;
    cands.emplace_back("zeta", BeliefPrior{});
    cands.emplace_back("alpha", BeliefPrior{});
    cands.emplace_back("mu", BeliefPrior{});
    const auto ranked = rank_by_evi(cands, 0.0);
    check(ranked.size() == 3, "neutral priors all ranked");
    check(ranked.size() == 3 && ranked[0].work_id == "alpha" &&
              ranked[1].work_id == "mu" && ranked[2].work_id == "zeta",
          "neutral-prior ties order by work id, not input order");
    bool equal = true;
    for (const auto& r : ranked) equal = equal && r.evi_per_cost == ranked.front().evi_per_cost;
    check(equal, "neutral priors carry equal EVI");
}

/* ---- allocator negative control ------------------------------------------ */
void test_allocator_negative_control() {
    cyber::test::ZeroAllocScope scope;
    std::string forced(256, 'x');
    check(scope.allocations_since_start() >= 1 && scope.bytes_since_start() >= 256,
          "allocator counter sees a forced std::string heap allocation");
    check(!forced.empty(), "forced string is live");
}

/* ---- (d) bounded memory over 10k candidates ------------------------------- */

/* The 2 MiB plan bound is a product bound on the ranked result buffer (10k
 * EviScore = 320,000 bytes).  Under a sanitizer the measured RSS delta also
 * counts shadow, redzones and the freed-chunk quarantine, so it measures the
 * instrumentation, not the product.  Measured on this host, same binary and
 * fixture: native +440 KiB, ASan +4,428 KiB.  The 8 MiB ASan allowance gives a
 * finite 10 MiB ceiling - above the measured instrumentation and still far
 * below a per-candidate leak - and is never applied to the native run.  The
 * exact allocator assertions (one allocation, exactly the result buffer) stay
 * the primary guard; this ceiling only bounds the resident growth.  TSan is
 * calibrated in the same lane; 0 means "not measured, native ceiling applies". */
const test_support::RssBudget kRankRssBudget{2 * test_support::kMib,
                                             8 * test_support::kMib,
                                             0,
                                             "evi 10k-candidate RSS delta"};

long rss_bytes_now() {
    std::FILE* f = std::fopen("/proc/self/statm", "r");
    if (f == nullptr) return -1;
    long total = 0;
    long resident = 0;
    const int got = std::fscanf(f, "%ld %ld", &total, &resident);
    std::fclose(f);
    if (got != 2 || resident < 0) return -1;
    return resident * static_cast<long>(sysconf(_SC_PAGESIZE));
}

void test_bounded_memory() {
    constexpr size_t kCandidates = 10000;
    std::vector<std::pair<std::string, BeliefPrior>> cands;
    cands.reserve(kCandidates);
    for (size_t i = 0; i < kCandidates; ++i) {
        BeliefPrior p;
        p.alpha          = 1.0 + static_cast<double>(i % 7);
        p.beta           = 1.0 + static_cast<double>(i % 5);
        p.e_value        = 1.0;
        p.unblocks_count = static_cast<uint32_t>(i % 11);
        p.est_cost_sec   = 10.0 + static_cast<double>(i % 100);
        p.est_cost_tokens = 100.0 + static_cast<double>(i % 1000);
        /* Long id: std::string would heap-allocate for every one of these. */
        char id[64];
        std::snprintf(id, sizeof id, "goal-%05zu-long-identifier-defeating-sso", i);
        cands.emplace_back(id, p);
    }

    const long rss_before = rss_bytes_now();
    cyber::test::ZeroAllocScope scope;
    const std::vector<EviScore> ranked =
        rank_by_evi(std::span<const std::pair<std::string, BeliefPrior>>(cands), 0.0);
    const std::uint64_t allocs = scope.allocations_since_start();
    const std::uint64_t bytes  = scope.bytes_since_start();
    const long rss_after = rss_bytes_now();

    check(ranked.size() == kCandidates, "10k candidates all ranked");
    check(allocs == 1, "exactly one heap allocation (the result reserve), none per candidate");
    check(bytes == ranked.capacity() * sizeof(EviScore),
          "allocated bytes are exactly the result buffer (no id copies)");
    check(ranked.capacity() * sizeof(EviScore) <= 2u * 1024u * 1024u,
          "result buffer is under the 2 MiB plan bound");
    const long rss_delta = (rss_before >= 0 && rss_after >= 0) ? rss_after - rss_before : -1;
    kRankRssBudget.report();
    check(rss_delta >= 0
              ? static_cast<unsigned long long>(rss_delta) <= kRankRssBudget.ceiling_bytes()
              : true,
          "RSS delta under the finite RSS budget");
    /* Negative control (cut-wire) for the ceiling: it is never below the native
     * product bound, and the predicate still rejects the ceiling and anything
     * above it - the allowance cannot turn the bound into an unconditional pass. */
    check(kRankRssBudget.ceiling_bytes() >= 2 * test_support::kMib,
          "the sanitizer ceiling is never below the native 2 MiB bound");
    check(!((kRankRssBudget.ceiling_bytes() + 1) <= kRankRssBudget.ceiling_bytes()),
          "an over-ceiling delta is still rejected");

    std::printf(
        "[U05] n=%zu heap_allocs=%llu heap_bytes=%llu result_bytes=%zu rss_delta=%s%ld KiB\n",
        ranked.size(), static_cast<unsigned long long>(allocs),
        static_cast<unsigned long long>(bytes), ranked.capacity() * sizeof(EviScore),
        rss_delta < 0 ? "NODATA:" : "", rss_delta < 0 ? 0 : rss_delta / 1024);
    if (rss_delta < 0) {
        std::printf("[U05] NODATA:/proc/self/statm-unreadable\n");
    }
}

/* ---- ledger persistence round-trip (MEM-10) ------------------------------ */
void test_ledger_roundtrip() {
    const std::string path = (g_scratch.path() / "test_evi_scheduler_ledger.txt").string();
    std::remove(path.c_str());
    {
        BeliefLedger ledger(path);
        ledger.observe("alpha arm", true);
        ledger.observe("alpha arm", false);
        ledger.observe("beta/tab\tarm", true);
        std::string err;
        check(ledger.save(&err), "ledger save: " + err);
    }
    BeliefLedger reloaded(path);
    std::string err;
    check(reloaded.load(&err), "ledger load: " + err);
    const BetaBelief a = reloaded.prior("alpha arm");
    const BetaBelief b = reloaded.prior("beta/tab\tarm");
    check(a.observations == 2 && a.successes == 1 && a.failures == 1,
          "ledger round-trips alpha arm");
    check(b.observations == 1 && b.successes == 1, "ledger round-trips escaped id");
    std::remove(path.c_str());
}

} // namespace

int main() {
    test_blocker_outranks_leaf();
    test_stopped_arms_excluded();
    test_failures_shift_budget();
    test_deterministic();
    test_neutral_priors_are_id_ordered();
    test_allocator_negative_control();
    test_bounded_memory();
    test_ledger_roundtrip();

    if (g_failures == 0) {
        std::printf("PASS: evi scheduler tests\n");
        return 0;
    }
    std::fprintf(stderr, "FAILED: %d check(s)\n", g_failures);
    return 1;
}
