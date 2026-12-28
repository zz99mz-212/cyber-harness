/* W2-POOL2: deterministic batch dispatch, hard capacity, AIMD bounds and the
 * degradation filter (Plan 31 E10 seam, Plan 30 AIMD).
 *
 * Every transport here is a mock (an in-process lambda), so nothing touches
 * the network or the GPU.  Each case states its exact expected numbers.
 *
 * Build (the Makefile/CMake entry is owned by the parent lane):
 *   make -o src/kg/rdf_projection.cpp BUILD_DIR=build/w2_p2 -j1 \
 *        build/w2_p2/test_provider_pool_batch
 *   ulimit -v 6291456; ./build/w2_p2/test_provider_pool_batch
 */

#include "cyber/provider_pool.hpp"

#include "cyber/core.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/model_router.hpp"
#include "cyber/pipeline.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/provider_transport.hpp"
#include "cyber/tunables.hpp"
#include "cyber/universal_ir.hpp"

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace cyber::fleet {
/* provider_pool.cpp defines the process-wide degradation gate; no public
 * header declares it (cyberd forward-declares it the same way). */
void set_process_degradation(cyber::control::DegradationRung rung, bool llm_dispatch_allowed,
                             bool local_gpu_allowed, bool writes_allowed) noexcept;
void reset_process_degradation() noexcept;
/* Declared by the capability accessors' implementation (provider_registry.cpp);
 * no header owned here declares it (provider_transport.cpp does the same). */
cyber::iso::DialectFamily provider_dialect(const ProviderSpec& spec);
} // namespace cyber::fleet

namespace {

int g_fail = 0;
int g_checks = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";             \
            ++g_fail;                                                            \
        }                                                                        \
    } while (0)

namespace fs = std::filesystem;
using cyber::fleet::BatchAssignment;
using cyber::fleet::BatchPlan;
using cyber::fleet::BatchSlot;
using cyber::fleet::BatchTaskCost;
using cyber::fleet::LlmCall;
using cyber::fleet::LlmReply;
using cyber::fleet::PoolDispatch;
using cyber::fleet::PoolExecutor;
using cyber::fleet::PoolLimits;
using cyber::fleet::PoolResult;
using cyber::fleet::ProviderPool;
using cyber::fleet::ProviderRegistry;
using cyber::fleet::ProviderSpec;
using cyber::fleet::ProviderStats;
using cyber::fleet::apply_dispatch_request;

constexpr double kInf = std::numeric_limits<double>::infinity();

fs::path scratch_dir() {
    static std::atomic<unsigned> counter{0};
    std::error_code             ec;
    fs::path                    base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_pool_batch_" + std::to_string(::getpid()) + "_" +
                                 std::to_string(::time(nullptr)) + "_" +
                                 std::to_string(counter.fetch_add(1)));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

std::string write_config(const fs::path& dir, const std::string& name, const std::string& body) {
    const fs::path path = dir / (name + ".toml");
    std::ofstream  out(path, std::ios::trunc);
    out << body;
    return path.string();
}

struct Rig {
    ProviderRegistry            registry;
    cyber::control::ModelRouter router;
    cyber::tune::TunableRegistry tunables;
};

bool setup(Rig& rig, const std::string& config, int64_t now = 0) {
    std::string err;
    if (!rig.registry.load(config, &err)) {
        std::cerr << "registry load failed: " << err << "\n";
        return false;
    }
    if (!rig.router.load(config, err)) {
        std::cerr << "router load failed: " << err << "\n";
        return false;
    }
    rig.router.set_now(now);
    return true;
}

/* A local-time instant with a fixed hour, so the sleep-zone test never
 * depends on the machine's timezone or on when it runs. */
int64_t epoch_at_local_hour(int hour) {
    std::time_t now = std::time(nullptr);
    std::tm     tm{};
    localtime_r(&now, &tm);
    tm.tm_hour = hour;
    tm.tm_min  = 0;
    tm.tm_sec  = 0;
    return static_cast<int64_t>(mktime(&tm));
}

PoolLimits limits_with(std::map<std::string, size_t> ceilings, size_t max_total = 8) {
    PoolLimits limits;
    limits.max_concurrent_per_provider = std::move(ceilings);
    limits.max_total                  = max_total;
    return limits;
}

/* CYBER_LMSTUDIO_HOUR restored on scope exit. */
struct HourEnvGuard {
    bool        had = false;
    std::string saved;
    HourEnvGuard() {
        if (const char* v = std::getenv(cyber::fleet::kLocalHourOverrideEnv)) {
            had   = true;
            saved = v;
        }
    }
    ~HourEnvGuard() {
        if (had) {
            (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, saved.c_str(), 1);
        } else {
            (void)::unsetenv(cyber::fleet::kLocalHourOverrideEnv);
        }
    }
};

void set_low_latency(Rig& rig, double ms) {
    if (!rig.tunables.get("pool.low_latency_ms")) {
        cyber::tune::Tunable t;
        t.name          = "pool.low_latency_ms";
        t.group         = "pool";
        t.unit          = "ms";
        t.description   = "A successful dispatch at or below this latency earns an AIMD +1.";
        t.value         = 1000.0;
        t.default_value = 1000.0;
        t.min_value     = 1.0;
        t.max_value     = 60'000.0;
        std::string ignored;
        CHECK(rig.tunables.declare(t, &ignored));
    }
    std::string err;
    CHECK(rig.tunables.set("pool.low_latency_ms", ms, cyber::tune::TuneSource::Operator, "test",
                           &err));
}

void set_tunable(Rig& rig, const std::string& name, double value) {
    if (!rig.tunables.get(name)) {
        cyber::tune::Tunable t;
        t.name          = name;
        t.group         = "pool";
        t.unit          = "workers";
        t.description   = "test seed";
        t.value         = value;
        t.default_value = value;
        t.min_value     = 1.0;
        t.max_value     = 64.0;
        std::string ignored;
        CHECK(rig.tunables.declare(t, &ignored));
    }
    std::string err;
    CHECK(rig.tunables.set(name, value, cyber::tune::TuneSource::Operator, "test", &err));
}

PoolDispatch make_dispatch(std::string id, std::string task, uint64_t tokens) {
    PoolDispatch d;
    d.id             = std::move(id);
    d.task_class     = std::move(task);
    d.prompt_sha     = "sha256:" + d.id;
    d.context_tokens = tokens;
    return d;
}

const ProviderStats* stat_for(const std::vector<ProviderStats>& stats, const std::string& model) {
    for (const ProviderStats& s : stats) {
        if (s.model == model) return &s;
    }
    return nullptr;
}

/* Deterministic mock transport: no sleep, fixed elapsed_ms, always ok unless
 * fail_reason is set for that model. */
PoolExecutor mock_executor(std::string fail_model, std::string fail_reason,
                           std::atomic<size_t>* calls = nullptr) {
    return [fail_model = std::move(fail_model), fail_reason = std::move(fail_reason),
            calls](const PoolDispatch& d, const std::string& provider,
                   const std::string& model) -> PoolResult {
        if (calls != nullptr) calls->fetch_add(1);
        PoolResult r;
        r.id         = d.id;
        r.provider   = provider;
        r.model      = model;
        r.elapsed_ms = 5;
        if (!fail_model.empty() && model == fail_model) {
            r.ok     = false;
            r.reason = fail_reason;
        } else {
            r.ok         = true;
            r.reason     = "ok";
            r.output_sha = d.prompt_sha + ":" + provider + "/" + model;
        }
        return r;
    };
}

/* ==========================================================================
 * (a) Batch planner: 5 identical runs and input permutation.
 * ========================================================================== */

std::vector<BatchSlot> planner_slots() {
    return {
        {"alpha", "a", 3},
        {"alpha", "b", 2},
        {"beta", "c", 3},
        {"gamma", "d", 0}, /* zero capacity: can never be consumed */
    };
}

std::vector<BatchTaskCost> planner_tasks() {
    return {
        {"task-a", {1.0, 2.0, 5.0, 0.0}},
        {"task-b", {1.0, 2.0, 5.0, kInf}},
        {"task-c", {kInf, kInf, 3.0, kInf}},
        {"task-d", {kInf, kInf, kInf, kInf}}, /* every slot a hard floor */
        {"task-e", {4.0, 3.0, 2.0, 1.0}},
        {"task-f", {4.0, 3.0, 2.0, 1.0}}, /* exact tie with task-e */
    };
}

std::map<std::string, std::pair<std::string, std::string>>
plan_keyed(const BatchPlan& plan, const std::vector<BatchSlot>& slots) {
    std::map<std::string, std::pair<std::string, std::string>> out;
    for (const BatchAssignment& a : plan.assignments) {
        if (a.slot < 0) {
            out[a.id] = {"<shed>", a.reason};
        } else {
            out[a.id] = {slots[static_cast<size_t>(a.slot)].provider,
                         slots[static_cast<size_t>(a.slot)].model};
        }
    }
    return out;
}

void test_planner_determinism_and_permutation() {
    const std::vector<BatchSlot>     slots = planner_slots();
    const std::vector<BatchTaskCost> tasks = planner_tasks();

    const BatchPlan first = cyber::fleet::plan_batch_assignment(tasks, slots);
    const auto      baseline = plan_keyed(first, slots);

    /* 5 identical runs -> byte-identical assignment. */
    for (int run = 0; run < 5; ++run) {
        const BatchPlan again = cyber::fleet::plan_batch_assignment(tasks, slots);
        CHECK(plan_keyed(again, slots) == baseline);
        CHECK(again.assigned == first.assigned);
        CHECK(again.shed == first.shed);
    }

    /* Task permutation only reorders the input rows. */
    std::vector<BatchTaskCost> task_perm = tasks;
    std::reverse(task_perm.begin(), task_perm.end());
    CHECK(plan_keyed(cyber::fleet::plan_batch_assignment(task_perm, slots), slots) == baseline);

    /* Slot permutation rewrites each task's cost row with the same mapping. */
    const std::vector<size_t> perm = {3, 1, 0, 2}; /* new[k] = old[perm[k]] */
    std::vector<BatchSlot>     slot_perm;
    for (const size_t j : perm) slot_perm.push_back(slots[j]);
    std::vector<BatchTaskCost> cost_perm = tasks;
    for (BatchTaskCost& t : cost_perm) {
        std::vector<double> row;
        row.reserve(perm.size());
        for (const size_t j : perm) row.push_back(t.cost[j]);
        t.cost = std::move(row);
    }
    CHECK(plan_keyed(cyber::fleet::plan_batch_assignment(cost_perm, slot_perm), slot_perm) ==
          baseline);

    std::cout << "\n(a) planner: 5 runs + task permutation + slot permutation identical; "
              << "assigned=" << first.assigned << " shed=" << first.shed << "\n";
}

/* ==========================================================================
 * (b) Hard capacity: +inf never assigned, capacity respected, typed shed.
 * ========================================================================== */

void test_planner_hard_capacity() {
    const std::vector<BatchSlot>     slots = planner_slots();
    const std::vector<BatchTaskCost> tasks = planner_tasks();
    const BatchPlan                  plan  = cyber::fleet::plan_batch_assignment(tasks, slots);

    std::map<std::string, size_t> used;
    size_t                       assigned = 0;
    size_t                       shed     = 0;
    for (const BatchAssignment& a : plan.assignments) {
        CHECK(a.slot == -1 || (a.slot >= 0 &&
                              static_cast<size_t>(a.slot) < slots.size()));
        if (a.slot < 0) {
            ++shed;
            CHECK(a.reason == "NODATA:capacity-shed");
            continue;
        }
        ++assigned;
        ++used[slots[static_cast<size_t>(a.slot)].provider + "/" +
              slots[static_cast<size_t>(a.slot)].model];
        /* The core invariant: a +inf cost is never assigned. */
        const BatchTaskCost* task = nullptr;
        for (const BatchTaskCost& t : tasks) {
            if (t.id == a.id) task = &t;
        }
        CHECK(task != nullptr);
        if (task != nullptr) {
            CHECK(std::isfinite(task->cost[static_cast<size_t>(a.slot)]));
        }
    }
    CHECK(assigned == plan.assigned);
    CHECK(shed == plan.shed);
    CHECK(assigned + shed == tasks.size());

    /* Capacity is never exceeded, and the zero-capacity slot is untouched. */
    for (const BatchSlot& s : slots) {
        const size_t n = used[s.provider + "/" + s.model];
        CHECK(n <= s.capacity);
    }
    CHECK(used["gamma/d"] == 0);

    /* task-d has no feasible slot -> shed, never forced.
     * task-c's only finite slot is beta/c -> it must land there. */
    std::map<std::string, BatchAssignment> by_id;
    for (const BatchAssignment& a : plan.assignments) by_id[a.id] = a;
    CHECK(by_id["task-d"].slot == -1);
    CHECK(by_id["task-c"].slot >= 0);
    if (by_id["task-c"].slot >= 0) {
        CHECK(slots[static_cast<size_t>(by_id["task-c"].slot)].model == "c");
    }

    std::cout << "(b) hard capacity: assigned=" << assigned << " shed=" << shed
              << " (task-d shed, +inf never assigned, capacity respected)\n";
}

/* ==========================================================================
 * (a, end to end) dispatch_all assignment keyed by task id: 5 runs and a
 * reversed input give the same id -> (provider, model) map.
 * ========================================================================== */

const char* kBatchProviders = R"TOML(
[[provider]]
name = "alpha"
kind = "openai_compatible"
base_url = "https://alpha.invalid/v1"
model_ids = ["alpha-1", "alpha-2"]
context_window_tokens = 1000000
priority = 30
enabled = true

[[provider]]
name = "beta"
kind = "openai_compatible"
base_url = "https://beta.invalid/v1"
model_ids = ["beta-1", "beta-2"]
context_window_tokens = 1000000
priority = 20
enabled = true

[[provider]]
name = "gamma"
kind = "openai_compatible"
base_url = "https://gamma.invalid/v1"
model_ids = ["gamma-1"]
context_window_tokens = 1000000
priority = 10
enabled = true
)TOML";

std::map<std::string, std::string> run_batch_assignment(const std::string&        config,
                                                       std::vector<PoolDispatch> ds) {
    Rig rig;
    CHECK(setup(rig, config, epoch_at_local_hour(12)));
    set_low_latency(rig, 1000);

    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"alpha", 2}, {"beta", 2}, {"gamma", 2}}, 6), &rig.tunables);

    /* Barrier transport: every task is held in flight until all of them have
     * been assigned.  Capacity is exactly 6, so the whole batch is assigned
     * before any result returns and assignment order (not completion order)
     * decides the mapping.  This is what makes the permutation check
     * non-vacuous. */
    const size_t        n = ds.size();
    std::atomic<size_t> started{0};
    std::atomic<size_t> calls{0};
    std::atomic<bool>   barrier_ok{true};
    std::mutex          peak_mutex;
    std::map<std::string, size_t> now;
    std::map<std::string, size_t> peak;

    PoolExecutor barrier = [&](const PoolDispatch& d, const std::string& provider,
                               const std::string& model) -> PoolResult {
        calls.fetch_add(1);
        {
            std::lock_guard<std::mutex> lock(peak_mutex);
            const size_t concurrent = ++now[provider];
            peak[provider] = std::max(peak[provider], concurrent);
        }
        started.fetch_add(1);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (started.load() < n && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (started.load() < n) barrier_ok.store(false);
        {
            std::lock_guard<std::mutex> lock(peak_mutex);
            --now[provider];
        }
        PoolResult r;
        r.id         = d.id;
        r.provider   = provider;
        r.model      = model;
        r.ok         = true;
        r.reason     = "ok";
        r.elapsed_ms = 5;
        return r;
    };

    const auto results = pool.dispatch_all(ds, barrier);
    CHECK(results.size() == ds.size());
    CHECK(calls.load() == ds.size()); /* every task executed exactly once */
    CHECK(barrier_ok.load());         /* the batch really was fully concurrent */
    for (const auto& [provider, p] : peak) {
        (void)provider;
        CHECK(p <= 2); /* provider ceiling respected under contention */
    }

    std::map<std::string, std::string> out;
    for (const PoolResult& r : results) {
        CHECK(r.ok);
        out[r.id] = r.provider + "/" + r.model;
    }
    return out;
}

void test_dispatch_determinism_and_permutation(const std::string& config) {
    std::vector<PoolDispatch> ds;
    for (int i = 1; i <= 6; ++i) {
        ds.push_back(make_dispatch("t" + std::to_string(i), "reasoning", 1000));
    }

    std::map<std::string, std::string> baseline;
    for (int run = 0; run < 5; ++run) {
        const auto got = run_batch_assignment(config, ds);
        if (run == 0) baseline = got;
        CHECK(got == baseline);
    }

    std::vector<PoolDispatch> reversed = ds;
    std::reverse(reversed.begin(), reversed.end());
    CHECK(run_batch_assignment(config, reversed) == baseline);

    std::cout << "(a) dispatch_all: 5 runs + reversed input -> identical assignment (";
    for (const auto& [id, slot] : baseline) std::cout << id << "=" << slot << " ";
    std::cout << ")\n";
}

/* ==========================================================================
 * (b, end to end) Hard capacity in dispatch_all.
 * ========================================================================== */

/* lmstudio can hold 64 tokens, opencode-go one million. */
const char* kTinyPlusBig = R"TOML(
[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["tiny-1"]
context_window_tokens = 64
priority = 50
enabled = true

[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
model_ids = ["big-1"]
context_window_tokens = 1000000
priority = 10
locality = "cloud"
enabled = true
)TOML";

void test_dispatch_hard_capacity(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config, epoch_at_local_hour(12)));
    set_low_latency(rig, 1000);

    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"lmstudio", 2}, {"opencode-go", 2}}, 4), &rig.tunables);
    std::atomic<size_t> calls{0};
    const auto          results = pool.dispatch_all(
        {make_dispatch("small", "coding", 10), make_dispatch("medium", "coding", 500),
         make_dispatch("huge", "coding", 2'000'000)},
        mock_executor("", "", &calls));

    std::map<std::string, PoolResult> by_id;
    for (const PoolResult& r : results) by_id[r.id] = r;

    /* 10 tokens fits the 64-token slot; 500 cannot, so it must not land there;
     * 2M fits nothing -> typed shed with no transport call. */
    CHECK(by_id["medium"].ok);
    CHECK(by_id["medium"].provider == "opencode-go");
    CHECK(!by_id["huge"].ok);
    CHECK(by_id["huge"].reason.rfind("NODATA:capacity-shed", 0) == 0);
    CHECK(by_id["huge"].attempts == 0);
    CHECK(by_id["small"].ok);
    CHECK(calls.load() == 2); /* huge was shed before any executor call */

    std::cout << "(b) dispatch_all: medium->" << by_id["medium"].provider << "/"
              << by_id["medium"].model << ", huge -> " << by_id["huge"].reason
              << ", executor calls=" << calls.load() << "\n";
}

/* ==========================================================================
 * (c) AIMD: exact sequence, bounds.
 * ========================================================================== */

const char* kSingleModel = R"TOML(
[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["qwen-9b"]
context_window_tokens = 8192
priority = 10
enabled = true
)TOML";

void test_aimd_sequence(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config, epoch_at_local_hour(12)));
    set_low_latency(rig, 1000);
    /* Configured initial value: 4.  Declared envelope [2, 8]. */
    set_tunable(rig, "pool.lmstudio.qwen_9b.max_concurrency", 4.0);

    PoolLimits limits = limits_with({}, 8);
    limits.aimd_min   = 2;
    limits.aimd_max   = 8;
    ProviderPool pool(rig.registry, rig.router, limits, &rig.tunables);

    const auto limit_now = [&pool]() {
        const auto           stats = pool.provider_stats();
        const ProviderStats* s     = stat_for(stats, "qwen-9b");
        return s == nullptr ? size_t{0} : s->final_limit;
    };

    std::vector<size_t> seq;
    seq.push_back(limit_now()); /* start */
    for (int i = 0; i < 10; ++i) {
        (void)pool.dispatch_all({make_dispatch("s" + std::to_string(i), "reasoning", 1000)},
                                mock_executor("", ""));
        seq.push_back(limit_now());
    }
    /* One of each backoff class: 429, 5xx and timeout all halve. */
    const std::vector<std::string> failures = {"EHttp:429", "EHttp:503", "ETimeout:timed out"};
    for (size_t i = 0; i < failures.size(); ++i) {
        (void)pool.dispatch_all({make_dispatch("f" + std::to_string(i), "reasoning", 1000)},
                                mock_executor("qwen-9b", failures[i]));
        seq.push_back(limit_now());
    }
    (void)pool.dispatch_all({make_dispatch("after", "reasoning", 1000)}, mock_executor("", ""));
    seq.push_back(limit_now());

    /* start 4; +1 per success to the max 8; then 8->4->2->2 (floor);
     * one success after the failures is 2->3, never an instant 8. */
    const std::vector<size_t> expected = {4, 5, 6, 7, 8, 8, 8, 8, 8, 8, 8, 4, 2, 2, 3};
    CHECK(seq == expected);
    for (const size_t v : seq) {
        CHECK(v >= 2);
        CHECK(v <= 8);
    }

    std::cout << "(c) AIMD: ";
    for (size_t i = 0; i < seq.size(); ++i) {
        if (i != 0) std::cout << " -> ";
        std::cout << seq[i];
    }
    std::cout << "  (expected match=" << (seq == expected ? "yes" : "no") << ")\n";
}

/* ==========================================================================
 * (d) Degradation filter: sleep zone excludes local only; Rung3 refuses all.
 * ========================================================================== */

const char* kLocalPlusCloud = R"TOML(
[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["local-1"]
context_window_tokens = 1000000
priority = 50
enabled = true

[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
model_ids = ["cloud-1"]
context_window_tokens = 1000000
priority = 10
locality = "cloud"
enabled = true
)TOML";

void test_degradation_filter(const std::string& config) {
    /* Noon: both the local and the cloud provider are eligible slots. */
    Rig rig_noon;
    CHECK(setup(rig_noon, config, epoch_at_local_hour(12)));
    {
        /* Noon: the local provider wins the vision task (priority + affinity). */
        PoolLimits limits = limits_with({{"lmstudio", 1}, {"opencode-go", 1}}, 2);
        limits.local_hour_override = 12;
        ProviderPool pool(rig_noon.registry, rig_noon.router, limits, &rig_noon.tunables);
        const auto results =
            pool.dispatch_all({make_dispatch("noon", "vision", 1000)}, mock_executor("", ""));
        CHECK(results.size() == 1);
        CHECK(results[0].ok);
        CHECK(results[0].provider == "lmstudio");
    }

    Rig rig_night;
    CHECK(setup(rig_night, config, epoch_at_local_hour(12)));
    {
        /* Injected 22:00: the local provider is excluded, the cloud stays. */
        PoolLimits limits = limits_with({{"lmstudio", 1}, {"opencode-go", 1}}, 2);
        limits.local_hour_override = 22;
        ProviderPool pool(rig_night.registry, rig_night.router, limits, &rig_night.tunables);
        const auto results =
            pool.dispatch_all({make_dispatch("night", "vision", 1000)}, mock_executor("", ""));
        CHECK(results.size() == 1);
        CHECK(results[0].ok);
        CHECK(results[0].provider == "opencode-go");
    }

    /* Rung 3: zero LLM calls.  The refusal is typed and the executor is never
     * entered. */
    Rig rig_r3;
    CHECK(setup(rig_r3, config, epoch_at_local_hour(12)));
    cyber::fleet::set_process_degradation(
        cyber::control::DegradationRung::Rung3_DeterministicOps, false, false, true);
    {
        ProviderPool pool(rig_r3.registry, rig_r3.router, limits_with({}, 2), &rig_r3.tunables);
        std::atomic<size_t> calls{0};
        const auto results = pool.dispatch_all(
            {make_dispatch("r3a", "reasoning", 1000), make_dispatch("r3b", "reasoning", 1000)},
            mock_executor("", "", &calls));
        CHECK(results.size() == 2);
        for (const PoolResult& r : results) {
            CHECK(!r.ok);
            CHECK(r.reason.rfind("NODATA:u17-", 0) == 0);
            CHECK(r.reason.find("llm-dispatch-forbidden") != std::string::npos);
        }
        CHECK(calls.load() == 0);
        std::cout << "(d) rung3: typed refusal '" << results[0].reason
                  << "', executor calls=" << calls.load() << "\n";
    }
    cyber::fleet::reset_process_degradation();

    std::cout << "(d) sleep zone 22: local excluded, cloud kept; noon: both kept\n";
}

/* ==========================================================================
 * (d2) Sleep-zone clock: PoolLimits.local_hour_override == -1 (nothing
 * injected) must still consult CYBER_LMSTUDIO_HOUR / the real clock, and the
 * refusal must carry the typed reason.  Only the override REPLACES the clock;
 * it never disables the check.
 * ========================================================================== */

void test_sleep_zone_clock_without_pool_override(const std::string& local_only,
                                                 const std::string& local_cloud) {
    HourEnvGuard env;

    /* 22:00 through the documented env override, no PoolLimits injection. */
    (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, "22", 1);
    {
        Rig rig;
        CHECK(setup(rig, local_only, epoch_at_local_hour(12)));
        PoolLimits limits = limits_with({{"lmstudio", 1}}, 1);
        CHECK(limits.local_hour_override == -1);
        ProviderPool pool(rig.registry, rig.router, limits, &rig.tunables);
        const auto results =
            pool.dispatch_all({make_dispatch("night", "vision", 1000)}, mock_executor("", ""));
        CHECK(results.size() == 1);
        CHECK(!results[0].ok);
        CHECK(results[0].reason == cyber::fleet::lmstudio_sleep_zone_reason(22));
        std::cout << "(d2) 22:00 local-only -> '" << results[0].reason << "'\n";
    }

    /* 14:00: the same local provider is included. */
    (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, "14", 1);
    {
        Rig rig;
        CHECK(setup(rig, local_only, epoch_at_local_hour(12)));
        ProviderPool pool(rig.registry, rig.router, limits_with({{"lmstudio", 1}}, 1),
                          &rig.tunables);
        const auto results =
            pool.dispatch_all({make_dispatch("day", "vision", 1000)}, mock_executor("", ""));
        CHECK(results.size() == 1);
        CHECK(results[0].ok);
        CHECK(results[0].provider == "lmstudio");
    }

    /* 22:00 with a cloud sibling: the cloud slot stays eligible. */
    (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, "22", 1);
    {
        Rig rig;
        CHECK(setup(rig, local_cloud, epoch_at_local_hour(12)));
        ProviderPool pool(rig.registry, rig.router,
                          limits_with({{"lmstudio", 1}, {"opencode-go", 1}}, 2), &rig.tunables);
        const auto results =
            pool.dispatch_all({make_dispatch("night2", "vision", 1000)}, mock_executor("", ""));
        CHECK(results.size() == 1);
        CHECK(results[0].ok);
        CHECK(results[0].provider == "opencode-go");
    }

    /* No override at all: the real clock decides.  Assert against the shared
     * resolver, never a hardcoded hour. */
    (void)::unsetenv(cyber::fleet::kLocalHourOverrideEnv);
    const int  real_hour = cyber::fleet::resolve_lmstudio_local_hour(-1);
    const bool quiet     = cyber::fleet::quiet_hours_at(real_hour);
    {
        Rig rig;
        CHECK(setup(rig, local_only, epoch_at_local_hour(12)));
        ProviderPool pool(rig.registry, rig.router, limits_with({{"lmstudio", 1}}, 1),
                          &rig.tunables);
        const auto results =
            pool.dispatch_all({make_dispatch("real", "vision", 1000)}, mock_executor("", ""));
        CHECK(results.size() == 1);
        if (quiet) {
            CHECK(!results[0].ok);
            CHECK(results[0].reason == cyber::fleet::lmstudio_sleep_zone_reason(real_hour));
        } else {
            CHECK(results[0].ok);
            CHECK(results[0].provider == "lmstudio");
        }
        std::cout << "(d2) real hour=" << real_hour << " quiet=" << (quiet ? "yes" : "no")
                  << " -> " << (results[0].ok ? "local selected" : results[0].reason) << "\n";
    }
}

/* ==========================================================================
 * (e) Request-surface propagation: tools + response schema + reasoning effort
 *     ride PoolDispatch -> the LlmCall the executor hands to the transport.
 * ========================================================================== */

/* Providers used by the propagation cases. Every capability is DECLARED; the
 * base_url is a loopback port with nothing listening, so any regression that
 * let a call reach the wire fails fast instead of touching the network. */
const char* kPropagationProviders = R"TOML(
[[provider]]
name = "alpha"
kind = "openai_compatible"
base_url = "http://127.0.0.1:1/v1"
api_key_env = "TEST_PP_ALPHA_KEY"
model_ids = ["alpha-1", "alpha-2"]
context_window_tokens = 1000000
dialect = "openai_compat"
supports_reasoning_effort = false
priority = 30
enabled = true

[[provider]]
name = "beta"
kind = "openai_compatible"
base_url = "http://127.0.0.1:1/v1"
api_key_env = "TEST_PP_BETA_KEY"
model_ids = ["beta-1", "beta-2"]
context_window_tokens = 1000000
dialect = "anthropic"
supports_reasoning_effort = false
priority = 20
enabled = true

[[provider]]
name = "gamma"
kind = "openai_compatible"
base_url = "http://127.0.0.1:1/v1"
api_key_env = "TEST_PP_GAMMA_KEY"
model_ids = ["gamma-1"]
context_window_tokens = 1000000
dialect = "gemini"
supports_reasoning_effort = false
priority = 10
enabled = true
)TOML";

ProviderSpec spec_named(const Rig& rig, const std::string& name) {
    for (const ProviderSpec& spec : rig.registry.providers()) {
        if (spec.name == name) return spec;
    }
    return {};
}

cyber::iso::UToolSchema mock_tool(const std::string& name) {
    return cyber::iso::UToolSchema{
        name, "mock tool " + name, R"({"type":"object","properties":{"path":{"type":"string"}}})"};
}

/* What one attempt observed: the raw PoolDispatch fields AND the LlmCall the
 * executor built from them. Both are captured so the test separates "the pool
 * carried it" from "the request copier applied it". */
struct SeenCall {
    std::string              id;
    std::string              provider;
    std::string              model;
    std::string              task_class;
    uint64_t                 context_tokens = 0;
    size_t                   raw_tools      = 0;
    bool                     raw_schema     = false;
    bool                     raw_needs      = false;
    std::vector<std::string> raw_tool_names;
    size_t                   llm_tools  = 0;
    bool                     llm_schema = false;
    bool                     llm_needs  = false;
    std::string              llm_schema_json;
    std::string              effort;
};

PoolExecutor capturing_executor(std::vector<SeenCall>* seen, std::mutex* mutex,
                                std::string fail_provider = {}) {
    return [seen, mutex, fail_provider = std::move(fail_provider)](
               const PoolDispatch& d, const std::string& provider,
               const std::string& model) -> PoolResult {
        LlmCall call;
        apply_dispatch_request(d, call);

        SeenCall s;
        s.id             = d.id;
        s.provider       = provider;
        s.model          = model;
        s.task_class     = call.task_class;
        s.context_tokens = call.context_tokens;
        s.raw_tools      = d.tools.size();
        s.raw_schema     = !d.response_schema_json.empty();
        s.raw_needs      = d.needs_tools;
        for (const cyber::iso::UToolSchema& tool : d.tools) s.raw_tool_names.push_back(tool.name);
        s.llm_tools       = call.tools.size();
        s.llm_schema      = !call.response_schema_json.empty();
        s.llm_schema_json = call.response_schema_json;
        s.llm_needs       = call.needs_tools;
        s.effort          = call.reasoning_effort;
        {
            std::lock_guard<std::mutex> lock(*mutex);
            seen->push_back(std::move(s));
        }

        PoolResult r;
        r.id         = d.id;
        r.provider   = provider;
        r.model      = model;
        r.elapsed_ms = 5;
        if (!fail_provider.empty() && provider == fail_provider) {
            r.ok     = false;
            r.reason = "ERejected:mock";
        } else {
            r.ok     = true;
            r.reason = "ok";
        }
        return r;
    };
}

void test_dispatch_carries_request_fields(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config, epoch_at_local_hour(12)));
    set_low_latency(rig, 1000);
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"alpha", 2}, {"beta", 2}, {"gamma", 2}}, 6), &rig.tunables);

    /* Exactly three tasks: full surface, tools-only, and nothing. */
    PoolDispatch tools_task = make_dispatch("t-tools", "reasoning", 1000);
    tools_task.tools        = {mock_tool("read_file"), mock_tool("write_file")};
    tools_task.response_schema_json =
        R"({"type":"object","properties":{"answer":{"type":"string"}}})";
    tools_task.reasoning_effort = "high";

    PoolDispatch partial_task = make_dispatch("t-partial", "reasoning", 1000);
    partial_task.tools        = {mock_tool("read_file")};

    PoolDispatch plain_task = make_dispatch("t-plain", "reasoning", 1000);

    std::mutex            mutex;
    std::vector<SeenCall> seen;
    const auto results = pool.dispatch_all({tools_task, partial_task, plain_task},
                                           capturing_executor(&seen, &mutex));
    CHECK(results.size() == 3);
    for (const PoolResult& r : results) CHECK(r.ok);

    std::map<std::string, std::vector<SeenCall>> by_id;
    for (const SeenCall& s : seen) by_id[s.id].push_back(s);
    CHECK(by_id.size() == 3);
    CHECK(by_id["t-tools"].size() == 1);
    CHECK(by_id["t-partial"].size() == 1);
    CHECK(by_id["t-plain"].size() == 1);

    if (by_id["t-tools"].size() == 1) {
        const SeenCall& c = by_id["t-tools"].front();
        CHECK(c.raw_tools == 2);
        CHECK(c.raw_tool_names == std::vector<std::string>({"read_file", "write_file"}));
        CHECK(c.raw_schema);
        CHECK(c.llm_tools == 2);
        CHECK(c.llm_schema);
        CHECK(c.llm_schema_json == tools_task.response_schema_json);
        CHECK(c.effort == "high"); /* carried verbatim, not clipped */
        CHECK(c.llm_needs);       /* implied by the tool surface */
        CHECK(!c.raw_needs);      /* the caller's flag is not mutated */
        CHECK(c.task_class == "reasoning");
        CHECK(c.context_tokens == 1000);
    }
    if (by_id["t-partial"].size() == 1) {
        const SeenCall& c = by_id["t-partial"].front();
        CHECK(c.raw_tools == 1);
        CHECK(c.llm_tools == 1);
        CHECK(!c.llm_schema); /* absence: no schema was declared */
        CHECK(c.llm_schema_json.empty());
        CHECK(c.effort.empty()); /* absence: no effort was requested */
        CHECK(c.llm_needs);
    }
    if (by_id["t-plain"].size() == 1) {
        const SeenCall& c = by_id["t-plain"].front();
        CHECK(c.raw_tools == 0);
        CHECK(c.llm_tools == 0); /* no task -> no tools, never an empty array */
        CHECK(!c.llm_schema);
        CHECK(c.llm_schema_json.empty());
        CHECK(c.effort.empty());
        CHECK(!c.llm_needs);
    }

    /* Retry: every ATTEMPT of the same dispatch carries the same surface. */
    std::mutex            retry_mutex;
    std::vector<SeenCall> retry_seen;
    PoolDispatch          retry_task = make_dispatch("t-retry", "reasoning", 1000);
    retry_task.tools               = {mock_tool("read_file")};
    retry_task.response_schema_json = R"({"type":"object"})";
    const auto retry_results =
        pool.dispatch_all({retry_task}, capturing_executor(&retry_seen, &retry_mutex, "alpha"));
    CHECK(retry_results.size() == 1);
    CHECK(retry_results[0].ok);
    CHECK(retry_results[0].attempts >= 2); /* alpha failed, another provider served it */
    CHECK(retry_seen.size() == retry_results[0].attempts);
    for (const SeenCall& c : retry_seen) {
        CHECK(c.llm_tools == 1);
        CHECK(c.llm_schema_json == retry_task.response_schema_json);
    }

    std::cout << "(e) propagation: 3 tasks -> tools 2/1/0, schema "
              << (by_id["t-tools"].empty() ? "?"
                                          : (by_id["t-tools"].front().llm_schema ? "yes" : "no"))
              << "/"
              << (by_id["t-partial"].empty() ? "?"
                                            : (by_id["t-partial"].front().llm_schema ? "yes" : "no"))
              << "/"
              << (by_id["t-plain"].empty() ? "?"
                                          : (by_id["t-plain"].front().llm_schema ? "yes" : "no"))
              << ", effort high carried; retry attempts=" << retry_results[0].attempts
              << " all carried the tool\n";
}

/* (c) A spec that does not DECLARE reasoning_effort never gets the field on
 * the wire: the transport's policy is a TYPED REFUSAL (no clipping). */
void test_reasoning_effort_capability(const std::string& config) {
    ::setenv("TEST_PP_ALPHA_KEY", "offline-dummy-not-a-real-key", 1);
    ::setenv("TEST_PP_BETA_KEY", "offline-dummy-not-a-real-key", 1);

    Rig rig;
    CHECK(setup(rig, config, epoch_at_local_hour(12)));
    const ProviderSpec alpha = spec_named(rig, "alpha");
    const ProviderSpec beta  = spec_named(rig, "beta");
    CHECK(!alpha.name.empty());
    CHECK(!beta.name.empty());
    /* The DECLARED dialect is what the transport selects on. */
    CHECK(cyber::fleet::provider_dialect(beta) == cyber::iso::DialectFamily::AnthropicMessages);

    /* Carrier half: a requested effort survives the dispatch -> call copy. */
    PoolDispatch requested     = make_dispatch("r-carrier", "reasoning", 1000);
    requested.reasoning_effort = "high";
    LlmCall carried;
    apply_dispatch_request(requested, carried);
    CHECK(carried.reasoning_effort == "high");

    /* Policy half, on the real transport: unsupported = typed refusal before
     * any request is built (the loopback URL is never contacted). */
    LlmCall call;
    call.spec             = alpha;
    call.model            = "alpha-1";
    call.messages         = {{"user", "hello"}};
    call.reasoning_effort = "high";
    const LlmReply reply  = cyber::fleet::call_provider(call);
    CHECK(!reply.ok);
    CHECK(reply.reason == "NODATA:reasoning-effort-unsupported:high");

    /* Same refusal through the Anthropic dialect: effort is never put on the
     * wire where the dialect does not carry it. */
    LlmCall anthropic_call = call;
    anthropic_call.spec    = beta;
    anthropic_call.model   = "beta-1";
    const LlmReply anthropic_reply = cyber::fleet::call_provider(anthropic_call);
    CHECK(!anthropic_reply.ok);
    CHECK(anthropic_reply.reason == "NODATA:reasoning-effort-unsupported:high");

    std::cout << "(c) reasoning effort: requested='high' carried; openai_compat -> '"
              << reply.reason << "', anthropic -> '" << anthropic_reply.reason
              << "' (typed refusal, never clipped)\n";

    ::unsetenv("TEST_PP_ALPHA_KEY");
    ::unsetenv("TEST_PP_BETA_KEY");
}

} // namespace

int main() {
    /* Deterministic hour for every case that does not inject one itself: the
     * sleep-zone filter now always consults the clock, so an unqualified run
     * must never depend on when it happens.  Cases that prove the sleep zone
     * set/unset this variable inside their own scope. */
    (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, "12", 1);
    const fs::path    dir = scratch_dir();
    const std::string batch = write_config(dir, "batch", kBatchProviders);
    const std::string tiny  = write_config(dir, "tiny", kTinyPlusBig);
    const std::string single = write_config(dir, "single", kSingleModel);
    const std::string local_cloud = write_config(dir, "local_cloud", kLocalPlusCloud);
    const std::string propagation = write_config(dir, "propagation", kPropagationProviders);

    test_planner_determinism_and_permutation();
    test_planner_hard_capacity();
    test_dispatch_determinism_and_permutation(batch);
    test_dispatch_hard_capacity(tiny);
    test_aimd_sequence(single);
    test_degradation_filter(local_cloud);
    test_sleep_zone_clock_without_pool_override(single, local_cloud);
    test_dispatch_carries_request_fields(propagation);
    test_reasoning_effort_capability(propagation);

    if (g_fail != 0) {
        std::cerr << "\n" << g_fail << " provider-pool batch check(s) failed\n";
        return 1;
    }
    std::cout << "\nALL PROVIDER POOL BATCH TESTS PASSED (" << g_checks
              << " checks, " << g_fail << " failed)\n";
    return 0;
}
