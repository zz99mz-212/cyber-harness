#include "cyber/engineering_pool.hpp"
#include "cyber/core.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << '\n';
    }
}

/* The pool's 5-rule admission samples the live host unless a test pins its
 * facts. This test is about DAG ordering, cancellation and the worker bound -
 * not about the memory governor - and a sanitizer build inflates RssAnon by an
 * order of magnitude, which turns every task into a MEMORY_LEDGER skip and
 * hides the behaviour under test. Pin explicit, generous facts through the
 * documented test hook: the admission arithmetic still runs, it just runs on
 * fixed inputs instead of the host's transient RSS. */
void pin_admission_facts() {
    ::setenv("CYBER_ADMISSION_RSS_BYTES", "1048576", 1);       /* 1 MiB */
    ::setenv("CYBER_ADMISSION_P_EMG_BYTES", "17179869184", 1); /* 16 GiB */
}

/* A wait for an event is a bound, not an assertion. ASan+UBSan at -O1 run
 * several times slower than the release build, so the wall-clock budget is
 * scaled by an explicit factor (CYBER_TEST_WAIT_SCALE overrides it for an even
 * slower host). The predicates themselves are never weakened. */
int wait_scale_percent() {
    if (const char* raw = std::getenv("CYBER_TEST_WAIT_SCALE")) {
        const int parsed = std::atoi(raw);
        if (parsed > 0) return parsed;
    }
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    return 400;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
    return 400;
#else
    return 100;
#endif
#else
    return 100;
#endif
}

std::chrono::milliseconds scaled_ms(int base_ms) {
    return std::chrono::milliseconds(static_cast<long long>(base_ms) * wait_scale_percent() / 100);
}

uint64_t scaled_ns(uint64_t base_ns) {
    return base_ns * static_cast<uint64_t>(wait_scale_percent()) / 100ull;
}

bool wait_until(const std::function<bool()>& pred, int base_ms = 2000) {
    const auto end = std::chrono::steady_clock::now() + scaled_ms(base_ms);
    while (std::chrono::steady_clock::now() < end) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return pred();
}

} // namespace

int main() {
    using cyber::control::EngineeringContext;
    using cyber::control::EngineeringOutcome;
    using cyber::control::EngineeringPool;
    using cyber::control::EngineeringTask;

    /* Hermetic admission facts: the checks below grade the pool, not the host
     * memory governor (see pin_admission_facts). */
    pin_admission_facts();

    /* 1. Dependencies order execution: B sees A's sequence number. */
    {
        EngineeringPool pool(2);
        std::mutex mu;
        std::vector<std::string> order;
        std::atomic<int> a_seq{-1};
        std::atomic<int> b_seq{-1};
        std::atomic<int> seq{0};

        EngineeringTask a;
        a.id = "a";
        a.kind = "test";
        a.run = [&](const EngineeringContext&) {
            const int s = seq.fetch_add(1);
            a_seq = s;
            std::lock_guard lk(mu);
            order.push_back("a");
            return 0;
        };
        check(pool.submit(std::move(a)) == "a", "submit returns the caller id");

        EngineeringTask b;
        b.id = "b";
        b.kind = "test";
        b.depends_on = {"a"};
        b.run = [&](const EngineeringContext&) {
            const int s = seq.fetch_add(1);
            b_seq = s;
            std::lock_guard lk(mu);
            order.push_back("b");
            return 0;
        };
        check(pool.submit(std::move(b)) == "b", "dependent task is accepted");

        EngineeringOutcome oa;
        EngineeringOutcome ob;
        check(pool.wait("a", &oa) && oa.state == "Succeeded", "a succeeds");
        check(pool.wait("b", &ob) && ob.state == "Succeeded", "b succeeds");
        check(a_seq >= 0 && b_seq > a_seq, "b runs after its dependency a");
    }

    /* 2. A failed dependency skips its dependent with the exact reason. */
    {
        EngineeringPool pool(2);
        EngineeringTask bad;
        bad.id = "bad";
        bad.kind = "test";
        bad.run = [](const EngineeringContext&) { return 7; };
        (void)pool.submit(std::move(bad));
        EngineeringTask after;
        after.id = "after";
        after.kind = "test";
        after.depends_on = {"bad"};
        after.run = [](const EngineeringContext&) { return 0; };
        (void)pool.submit(std::move(after));

        EngineeringOutcome ob;
        EngineeringOutcome oa;
        check(pool.wait("bad", &ob) && ob.state == "Failed", "a non-zero task fails");
        check(pool.wait("after", &oa) && oa.state == "Skipped", "the dependent is skipped");
        check(oa.nodata == "NODATA:upstream-failed:bad", "the skip names the failed upstream");
    }

    /* 3. An unknown dependency is a typed deadlock, never a hang. */
    {
        EngineeringPool pool(1);
        EngineeringTask t;
        t.id = "orphan";
        t.kind = "test";
        t.depends_on = {"never-submitted"};
        t.run = [](const EngineeringContext&) { return 0; };
        (void)pool.submit(std::move(t));
        EngineeringOutcome o;
        check(pool.wait("orphan", &o, scaled_ns(2'000'000'000ull)) && o.state == "Skipped",
              "an unresolved dependency is skipped");
        check(o.nodata.find("deadlock") != std::string::npos, "the deadlock reason is typed");
    }

    /* 4. The code-graph provider supplies per-task context and its digest is
     *    recorded in the outcome. */
    {
        EngineeringPool pool(2);
        pool.set_code_graph([](const EngineeringTask& t) {
            EngineeringContext ctx;
            ctx.target_file = t.target_file;
            ctx.target_symbol = t.target_symbol;
            ctx.symbols = {"sym:" + t.target_symbol, "file:" + t.target_file};
            ctx.digest = cyber::core::sha256_hex(t.target_symbol + "|" + t.target_file);
            return ctx;
        });
        std::string seen_digest;
        EngineeringTask t;
        t.id = "ctx";
        t.kind = "act";
        t.target_file = "src/x.cpp";
        t.target_symbol = "foo";
        t.run = [&](const EngineeringContext& ctx) {
            seen_digest = ctx.digest;
            return ctx.symbols.size() == 2 ? 0 : 1;
        };
        (void)pool.submit(std::move(t));
        EngineeringOutcome o;
        check(pool.wait("ctx", &o) && o.state == "Succeeded",
              "the task receives its code-graph context");
        check(!seen_digest.empty() && seen_digest == o.context_digest,
              "the context digest is recorded in the outcome");
    }

    /* 5. Cancel affects queued work only; the receipt is deterministic. */
    {
        EngineeringPool pool(1);
        std::atomic<bool> release{false};
        EngineeringTask running;
        running.id = "running";
        running.kind = "test";
        running.run = [&](const EngineeringContext&) {
            (void)wait_until([&] { return release.load(); }, 2000);
            return 0;
        };
        (void)pool.submit(std::move(running));
        check(wait_until([&] { return pool.active() == 1; }), "one task is running");
        EngineeringTask queued;
        queued.id = "queued";
        queued.kind = "test";
        queued.run = [](const EngineeringContext&) { return 0; };
        (void)pool.submit(std::move(queued));
        check(pool.cancel("queued"), "a queued task can be cancelled");
        release = true;
        EngineeringOutcome oq;
        check(pool.wait("queued", &oq) && oq.state == "Cancelled", "the cancelled task is recorded");
        const std::string r1 = pool.receipt();
        const std::string r2 = pool.receipt();
        check(r1 == r2 && r1.find("sha256") != std::string::npos,
              "the pool receipt is deterministic");
        EngineeringOutcome orun;
        (void)pool.wait("running", &orun);
    }

    /* 6. Concurrency is bounded by the pool's own worker count. */
    {
        EngineeringPool pool(3);
        std::atomic<int> current{0};
        std::atomic<int> peak{0};
        std::atomic<bool> release{false};
        for (int i = 0; i < 6; ++i) {
            EngineeringTask t;
            t.kind = "test";
            t.run = [&](const EngineeringContext&) {
                const int c = current.fetch_add(1) + 1;
                int p = peak.load();
                while (c > p && !peak.compare_exchange_weak(p, c)) {}
                (void)wait_until([&] { return release.load(); }, 2000);
                current.fetch_sub(1);
                return 0;
            };
            (void)pool.submit(std::move(t));
        }
        check(wait_until([&] { return peak.load() == 3; }), "all three workers run at once");
        check(peak.load() <= 3, "the pool never exceeds its own capacity");
        release = true;
        check(wait_until([&] { return pool.completed() == 6; }), "all tasks complete");
        check(pool.max_parallel_observed() == 3, "observed parallelism is reported");
    }

    /* 7. A real 8-task DAG completes, in dependency order.
     *
     *      n0 --> n1 --> n3 --> n6
     *       \--> n2 --> n4 --> n6
     *             \--> n5 --> n7
     *      n6, n5 ------------> n7
     */
    {
        EngineeringPool pool(4);
        const std::vector<std::vector<std::string>> deps = {
            {},               // n0
            {"n0"},           // n1
            {"n0"},           // n2
            {"n1"},           // n3
            {"n1", "n2"},     // n4
            {"n2"},           // n5
            {"n3", "n4"},     // n6
            {"n5", "n6"},     // n7
        };
        std::mutex mu;
        std::map<std::string, int> seq_of;
        std::atomic<int> seq{0};
        for (std::size_t i = 0; i < deps.size(); ++i) {
            EngineeringTask t;
            t.id = "n" + std::to_string(i);
            t.kind = "test";
            t.depends_on = deps[i];
            t.run = [&, id = t.id](const EngineeringContext&) {
                std::this_thread::sleep_for(scaled_ms(2));
                const int s = seq.fetch_add(1);
                std::lock_guard lk(mu);
                seq_of[id] = s;
                return 0;
            };
            check(pool.submit(std::move(t)) == "n" + std::to_string(i),
                  "task n" + std::to_string(i) + " is accepted");
        }
        EngineeringOutcome last;
        check(pool.wait("n7", &last, scaled_ns(10'000'000'000ull)), "the DAG root finishes");
        check(last.state == "Succeeded", "the root task succeeds");
        const std::vector<EngineeringOutcome> rest = pool.drain();
        check(rest.size() == 7, "the other seven outcomes are delivered");
        int succeeded = 0;
        for (const EngineeringOutcome& o : rest) {
            if (o.state == "Succeeded") ++succeeded;
        }
        check(succeeded == 7, "all eight DAG tasks succeed");
        {
            std::lock_guard lk(mu);
            check(seq_of.size() == 8, "every task ran exactly once");
            bool ordered = true;
            for (std::size_t i = 0; i < deps.size(); ++i) {
                const std::string id = "n" + std::to_string(i);
                for (const std::string& dep : deps[i]) {
                    if (seq_of[id] <= seq_of[dep]) ordered = false;
                }
            }
            check(ordered, "every task runs after all of its dependencies");
        }
        check(pool.max_parallel_observed() >= 2, "the DAG really ran in parallel");
    }

    /* 8. A failing task never deadlocks its siblings: its dependents are
     *    skipped with the exact upstream reason, independent branches finish,
     *    and a join over both is skipped without hanging. */
    {
        EngineeringPool pool(3);
        std::atomic<bool> sibling_ran{false};
        auto submit = [&](const std::string& id, std::vector<std::string> deps, int rc) {
            EngineeringTask t;
            t.id = id;
            t.kind = "test";
            t.depends_on = std::move(deps);
            t.run = [&, rc, task_id = id](const EngineeringContext&) {
                std::this_thread::sleep_for(scaled_ms(2));
                if (task_id == "sibling") sibling_ran = true;
                return rc;
            };
            check(pool.submit(std::move(t)) == id, "submit " + id);
        };
        submit("root", {}, 0);
        submit("bad", {"root"}, 3);
        submit("sibling", {"root"}, 0);
        submit("bad-child", {"bad"}, 0);
        submit("sibling-child", {"sibling"}, 0);
        submit("join", {"bad", "sibling"}, 0);

        EngineeringOutcome o;
        check(pool.wait("bad", &o, scaled_ns(10'000'000'000ull)) && o.state == "Failed",
              "the failing task fails");
        check(pool.wait("bad-child", &o, scaled_ns(10'000'000'000ull)) &&
                  o.state == "Skipped" && o.nodata == "NODATA:upstream-failed:bad",
              "its dependent is skipped with the exact upstream reason");
        check(pool.wait("sibling", &o, scaled_ns(10'000'000'000ull)) &&
                  o.state == "Succeeded",
              "an independent sibling still succeeds");
        check(pool.wait("sibling-child", &o, scaled_ns(10'000'000'000ull)) &&
                  o.state == "Succeeded",
              "the sibling's branch completes");
        check(pool.wait("join", &o, scaled_ns(10'000'000'000ull)) && o.state == "Skipped",
              "a join over a failed branch is skipped, not hung");
        check(sibling_ran.load(), "the sibling really executed");
    }

    /* 9. The 5-rule admission refuses a task cleanly when memory is over
     *    budget. The facts are injected through the documented test hook: RSS
     *    far above 0.85 * P_emg. The refusal is typed, the pool keeps running,
     *    and nothing hangs. */
    {
        ::setenv("CYBER_ADMISSION_RSS_BYTES", "1000000", 1);
        ::setenv("CYBER_ADMISSION_P_EMG_BYTES", "1000", 1);
        {
            EngineeringPool pool(1);
            std::atomic<bool> body_ran{false};
            EngineeringTask t;
            t.id = "over-budget";
            t.kind = "test";
            t.run = [&](const EngineeringContext&) {
                body_ran = true;
                return 0;
            };
            (void)pool.submit(std::move(t));
            EngineeringOutcome o;
            check(pool.wait("over-budget", &o, scaled_ns(5'000'000'000ull)),
                  "the over-budget task resolves, it does not hang");
            check(o.state == "Skipped", "the over-budget task is skipped");
            check(o.nodata == "NODATA:admission:MEMORY_LEDGER:rss",
                  "the refusal names the rule: " + o.nodata);
            check(!body_ran.load(), "the refused body never ran");
        }
        /* Restore the hermetic generous facts for anything that follows. */
        pin_admission_facts();
    }

    if (g_failed != 0) {
        std::cerr << g_failed << " check(s) failed\n";
        return 1;
    }
    std::cout << "engineering_pool: " << g_passed << " passed, 0 failed\n";
    return 0;
}
