#include "cyber/provider_pool.hpp"

#include "cyber/amplifier_levi.hpp"
#include "cyber/context_manager.hpp"
#include "cyber/core.hpp"
#include "cyber/fleet.hpp"
#include "cyber/hybrid_model_router.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/model_router.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/speculative.hpp"
#include "cyber/tunables.hpp"

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

/* Defined in src/control/provider_transport.cpp (G06 provider runtime state).
 * Declared locally because provider_transport.hpp is not owned by this lane
 * (the same convention cyberd.cpp uses). */
namespace cyber::fleet {
std::string provider_runtime_state_path(const std::string& control_db_path);
bool        persist_provider_runtime_state(const std::string& control_db_path,
                                           std::string* err);
bool        read_provider_runtime_state(const std::string& control_db_path,
                                        std::size_t* sites,
                                        bool* sibling_retry_verified,
                                        std::string* err);
} // namespace cyber::fleet

namespace {

int g_fail = 0;

#define CHECK(cond)                                                  \
    do {                                                             \
        if (!(cond)) {                                               \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                \
        }                                                            \
    } while (0)

namespace fs = std::filesystem;
using cyber::fleet::PoolDispatch;
using cyber::fleet::PoolExecutor;
using cyber::fleet::PoolLimits;
using cyber::fleet::PoolResult;
using cyber::fleet::ProviderPool;
using cyber::fleet::ProviderRegistry;
using cyber::fleet::ProviderStats;
using cyber::fleet::DecisionOptions;
using cyber::fleet::DecisionResult;
using cyber::fleet::DecisionVerdict;
using cyber::fleet::gate_decision;

fs::path scratch_dir() {
    /* A per-call counter, not just pid+time: two calls in the same second must
     * never share a directory, or the second remove_all() deletes the configs
     * the first caller wrote. */
    static std::atomic<unsigned> counter{0};
    std::error_code ec;
    fs::path base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_pool_" + std::to_string(::getpid()) + "_" +
                                 std::to_string(::time(nullptr)) + "_" +
                                 std::to_string(counter.fetch_add(1)));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

const char* kProviders = R"TOML(
[[provider]]
name = "opencode-zen"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["zen-primary", "zen-secondary"]
context_window_tokens = 4000000
priority = 30
locality = "cloud"
enabled = true

[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["go-primary", "go-secondary"]
context_window_tokens = 2000000
priority = 40
locality = "cloud"
enabled = true

[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["gemma-4-e4b"]
context_window_tokens = 8192
priority = 20
enabled = true
)TOML";

/* One small local model that starts at 1 (8k window, 9B size class). */
const char* kSmallProviders = R"TOML(
[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["qwen-9b"]
context_window_tokens = 8192
priority = 10
enabled = true
)TOML";

/* Only opencode-go fits a 100k request. */
const char* kSingleProviders = R"TOML(
[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
model_ids = ["go-primary"]
context_window_tokens = 8000000
priority = 40
locality = "cloud"
enabled = true
)TOML";

/* Retired subq fixture for fail-closed verification. */
const char* kRetiredSubqProvider = R"TOML(
[[provider]]
name = "subq"
kind = "subq"
base_url = "https://api.subq.ai/v1"
model_ids = ["subq-savant-1.4"]
context_window_tokens = 4000000
priority = 100
enabled = true

[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
model_ids = ["go-primary"]
context_window_tokens = 2000000
priority = 40
locality = "cloud"
enabled = true
)TOML";

/* Plan 30 L1.2 / CW_30_05: ONE provider with THREE models.  The first ranked
 * model (model-a) always refuses; a sibling (model-b) succeeds. */
const char* kThreeModelProviders = R"TOML(
[[provider]]
name = "mock"
kind = "openai_compatible"
base_url = "https://mock.invalid/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["model-a", "model-b", "model-c"]
context_window_tokens = 4000000
priority = 50
enabled = true
)TOML";

/* Same three-model provider plus an independent backup provider, so a
 * provider-fatal failure can be shown to hand the task to a DIFFERENT
 * provider instead of another model on the retired one. */
const char* kMockPlusBackupProviders = R"TOML(
[[provider]]
name = "mock"
kind = "openai_compatible"
base_url = "https://mock.invalid/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["model-a", "model-b", "model-c"]
context_window_tokens = 4000000
priority = 50
enabled = true

[[provider]]
name = "backup"
kind = "openai_compatible"
base_url = "https://backup.invalid/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["backup-1"]
context_window_tokens = 4000000
priority = 10
enabled = true
)TOML";

/* lmstudio declares a wide provider window; the per-model windows are only
 * known after discovery. */
const char* kDiscoveryProviders = R"TOML(
[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["model-8k", "model-32k", "model-4m"]
context_window_tokens = 4000000
priority = 20
enabled = true
)TOML";

std::string write_config(const fs::path& dir, const std::string& name, const std::string& body) {
    const fs::path path = dir / (name + ".toml");
    std::ofstream out(path, std::ios::trunc);
    out << body;
    out.close();
    return path.string();
}

int64_t instant(const char* iso) {
    int64_t t = 0;
    if (!cyber::fleet::parse_iso8601_epoch(iso, &t)) {
        std::cerr << "bad test instant " << iso << "\n";
        std::exit(2);
    }
    return t;
}

PoolDispatch make_dispatch(std::string id, std::string task, uint64_t tokens, bool tools = false) {
    PoolDispatch d;
    d.id             = std::move(id);
    d.task_class     = std::move(task);
    d.prompt_sha     = "sha256:" + d.id;
    d.context_tokens = tokens;
    d.needs_tools    = tools;
    return d;
}

struct Tracker {
    std::mutex                   m;
    std::map<std::string, size_t> now;
    std::map<std::string, size_t> peak;
    std::map<std::string, size_t> calls;
    std::map<std::string, size_t> model_calls; /* "provider/model" -> attempts */
    std::atomic<size_t>          total_now{0};
    std::atomic<size_t>          total_peak{0};

    size_t peak_of(const std::string& p) {
        std::lock_guard<std::mutex> lock(m);
        return peak[p];
    }
    size_t calls_of(const std::string& p) {
        std::lock_guard<std::mutex> lock(m);
        return calls[p];
    }
    size_t model_calls_of(const std::string& key) {
        std::lock_guard<std::mutex> lock(m);
        return model_calls[key];
    }
};

/* failure_by_model is keyed by model id, then provider name. */
PoolExecutor make_executor(Tracker& tracker,
                           std::map<std::string, std::string> failure_by_model = {},
                           int sleep_ms = 30) {
    return [&tracker, failure_by_model, sleep_ms](const PoolDispatch& d,
                                                 const std::string& provider,
                                                 const std::string& model) {
        {
            std::lock_guard<std::mutex> lock(tracker.m);
            const size_t concurrent = ++tracker.now[provider];
            ++tracker.calls[provider];
            ++tracker.model_calls[provider + "/" + model];
            tracker.peak[provider] = std::max(tracker.peak[provider], concurrent);
        }
        const size_t total = tracker.total_now.fetch_add(1) + 1;
        size_t       seen  = tracker.total_peak.load();
        while (total > seen && !tracker.total_peak.compare_exchange_weak(seen, total)) {
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));

        {
            std::lock_guard<std::mutex> lock(tracker.m);
            --tracker.now[provider];
        }
        tracker.total_now.fetch_sub(1);

        PoolResult r;
        r.id         = d.id;
        r.provider   = provider;
        r.model      = model;
        r.output_sha = d.prompt_sha + ":" + provider + "/" + model;
        r.elapsed_ms = static_cast<uint64_t>(sleep_ms); /* deterministic fake */
        auto it      = failure_by_model.find(model);
        if (it == failure_by_model.end()) it = failure_by_model.find(provider);
        if (it != failure_by_model.end()) {
            r.ok     = false;
            r.reason = it->second;
        } else {
            r.ok     = true;
            r.reason = "ok";
        }
        return r;
    };
}

void print_table(const std::vector<PoolResult>& results) {
    std::cout << "  id           provider      model              ok\n";
    for (const PoolResult& r : results) {
        std::cout << "  " << r.id << std::string(r.id.size() < 13 ? 13 - r.id.size() : 1, ' ')
                  << r.provider
                  << std::string(r.provider.size() < 14 ? 14 - r.provider.size() : 1, ' ')
                  << r.model << std::string(r.model.size() < 19 ? 19 - r.model.size() : 1, ' ')
                  << (r.ok ? "yes" : "no") << "\n";
    }
}

void print_adaptation(const std::vector<ProviderStats>& stats) {
    std::cout << "  provider/model                          start final succ 429 t/o err oom ewma_ms\n";
    for (const ProviderStats& s : stats) {
        const std::string key = s.provider + "/" + s.model;
        std::cout << "  " << key << std::string(key.size() < 39 ? 39 - key.size() : 1, ' ')
                  << s.start_limit << "     " << s.final_limit << "     " << s.successes << "   "
                  << s.rate_limits << "   " << s.timeouts << "   " << s.errors << "   " << s.oom
                  << "   " << s.latency_ewma_ms << "\n";
    }
}

const ProviderStats* stat_for(const std::vector<ProviderStats>& stats, const std::string& model) {
    for (const ProviderStats& s : stats) {
        if (s.model == model) return &s;
    }
    return nullptr;
}

struct Rig {
    ProviderRegistry            registry;
    cyber::control::ModelRouter router;
    cyber::tune::TunableRegistry tunables;
};

bool setup(Rig& rig, const std::string& config,
           cyber::ctxm::LimitRegistry* limits = nullptr) {
    std::string err;
    if (!rig.registry.load(config, &err, limits)) {
        std::cerr << "registry load failed: " << err << "\n";
        return false;
    }
    if (!rig.router.load(config, err)) {
        std::cerr << "router load failed: " << err << "\n";
        return false;
    }
    rig.router.set_now(instant("2026-06-01T00:00:00Z"));
    return true;
}

PoolLimits limits_with(std::map<std::string, size_t> ceilings, size_t max_total = 8) {
    PoolLimits limits;
    limits.max_concurrent_per_provider = std::move(ceilings);
    limits.max_total                  = max_total;
    return limits;
}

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

struct EnvGuard {
    std::string name;
    bool        had = false;
    std::string saved;

    explicit EnvGuard(std::string variable) : name(std::move(variable)) {
        if (const char* value = std::getenv(name.c_str())) {
            had   = true;
            saved = value;
        }
        ::unsetenv(name.c_str());
    }
    ~EnvGuard() {
        if (had) ::setenv(name.c_str(), saved.c_str(), 1);
        else ::unsetenv(name.c_str());
    }
    EnvGuard(const EnvGuard&)            = delete;
    EnvGuard& operator=(const EnvGuard&) = delete;

    void set(const std::string& value) { ::setenv(name.c_str(), value.c_str(), 1); }
    void clear() { ::unsetenv(name.c_str()); }
};

int64_t epoch_at_local_hour(int hour) {
    const std::time_t now = std::time(nullptr);
    std::tm           local{};
    if (localtime_r(&now, &local) == nullptr) return static_cast<int64_t>(now);
    local.tm_hour = hour;
    local.tm_min  = 0;
    local.tm_sec  = 0;
    return static_cast<int64_t>(std::mktime(&local));
}

/* ---- CW_30_05 fixture: a model refusal plus the sibling that serves it ---- */

struct FixtureResponse {
    bool        schema_valid = false;
    std::string content;
};

struct RefusalFixture {
    std::string provider_name;
    std::string provider_kind;
    std::string base_url;
    std::string api_key_env;
    std::vector<std::string> model_ids;
    uint64_t    context_window_tokens = 0;
    int         priority             = 0;
    std::string required_schema_key;
    std::map<std::string, FixtureResponse> responses;
    std::string failed_model;
    std::string served_model;
    size_t      attempts_min      = 0;
    size_t      validator_runs_min = 0;
    bool        provider_retired  = true;
};

/* The probe is documented as ./build/test_provider_pool, but a private build
 * dir runs from the repo root too; accept the nearest fixture root. */
std::string find_fixture(const std::string& relative) {
    for (const char* root : {"", "../", "../../"}) {
        const std::string candidate = std::string(root) + relative;
        std::error_code   ec;
        if (fs::exists(candidate, ec)) return candidate;
    }
    return relative;
}

bool load_refusal_fixture(const std::string& path, RefusalFixture* out) {
    std::ifstream in(path);
    if (!in) {
        std::cerr << "fixture missing: " << path << "\n";
        return false;
    }
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        std::cerr << "fixture is not a JSON object: " << path << "\n";
        return false;
    }
    const cyber::json::Value& doc = parsed.value;

    const cyber::json::Value* provider = doc.find("provider");
    if (provider == nullptr ||
        !cyber::json::read_string(*provider, "name", &out->provider_name) ||
        !cyber::json::read_string(*provider, "kind", &out->provider_kind) ||
        !cyber::json::read_string(*provider, "base_url", &out->base_url) ||
        !cyber::json::read_string(*provider, "api_key_env", &out->api_key_env) ||
        !cyber::json::read_strings(*provider, "model_ids", &out->model_ids)) {
        std::cerr << "fixture provider block incomplete\n";
        return false;
    }
    double window = 0;
    double priority = 0;
    if (cyber::json::read_number(*provider, "context_window_tokens", &window)) {
        out->context_window_tokens = static_cast<uint64_t>(window);
    }
    if (cyber::json::read_number(*provider, "priority", &priority)) {
        out->priority = static_cast<int>(priority);
    }
    if (!cyber::json::read_string(doc, "required_schema_key", &out->required_schema_key)) {
        std::cerr << "fixture required_schema_key missing\n";
        return false;
    }

    const cyber::json::Value* responses = doc.find("responses");
    if (responses == nullptr || responses->kind != cyber::json::Value::Kind::Object) {
        std::cerr << "fixture responses missing\n";
        return false;
    }
    for (const auto& [model, body] : responses->fields) {
        FixtureResponse r;
        if (!cyber::json::read_bool(body, "schema_valid", &r.schema_valid) ||
            !cyber::json::read_string(body, "content", &r.content)) {
            std::cerr << "fixture response incomplete for " << model << "\n";
            return false;
        }
        out->responses[model] = std::move(r);
    }

    const cyber::json::Value* expect = doc.find("expect");
    if (expect != nullptr) {
        double n = 0;
        if (cyber::json::read_number(*expect, "attempts_min", &n)) {
            out->attempts_min = static_cast<size_t>(n);
        }
        if (cyber::json::read_number(*expect, "validator_runs_min", &n)) {
            out->validator_runs_min = static_cast<size_t>(n);
        }
        (void)cyber::json::read_string(*expect, "failed_model", &out->failed_model);
        (void)cyber::json::read_string(*expect, "served_model", &out->served_model);
        (void)cyber::json::read_bool(*expect, "provider_retired", &out->provider_retired);
    }
    return true;
}

/* Provider table derived from the fixture (never a second hardcoded copy). */
std::string fixture_provider_toml(const RefusalFixture& f) {
    std::ostringstream out;
    out << "[[provider]]\n"
        << "name = \"" << f.provider_name << "\"\n"
        << "kind = \"" << f.provider_kind << "\"\n"
        << "base_url = \"" << f.base_url << "\"\n"
        << "api_key_env = \"" << f.api_key_env << "\"\n"
        << "model_ids = [";
    for (size_t i = 0; i < f.model_ids.size(); ++i) {
        if (i != 0) out << ", ";
        out << "\"" << f.model_ids[i] << "\"";
    }
    out << "]\n"
        << "context_window_tokens = " << f.context_window_tokens << "\n"
        << "priority = " << f.priority << "\n"
        << "enabled = true\n";
    return out.str();
}

/* ------------------------------------------------------------------------- */

void test_spread_across_providers(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10); /* every success is "slow": no upward drift */

    std::vector<PoolDispatch> ds = {
        make_dispatch("a1", "reasoning", 1000), make_dispatch("a2", "reasoning", 1000),
        make_dispatch("b1", "codegen", 1000),   make_dispatch("b2", "codegen", 1000),
        make_dispatch("c1", "vision", 1000),    make_dispatch("c2", "vision", 1000),
    };
    Tracker    tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"opencode-zen", 2}, {"opencode-go", 2}, {"lmstudio", 1}}),
                      &rig.tunables);
    const auto results = pool.dispatch_all(ds, make_executor(tracker));

    std::cout << "\nspread: 6 dispatches, provider ceilings 2/2/1\n";
    print_table(results);
    print_adaptation(pool.provider_stats());

    CHECK(results.size() == 6);
    for (const PoolResult& r : results) CHECK(r.ok);
    CHECK(tracker.peak_of("opencode-zen") == 2);
    CHECK(tracker.peak_of("opencode-go") == 2);
    CHECK(tracker.peak_of("lmstudio") == 1);
    CHECK(tracker.total_peak.load() <= 8);
}

void test_failover_after_hard_error(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    std::vector<PoolDispatch> ds;
    for (int i = 1; i <= 4; ++i) ds.push_back(make_dispatch("f" + std::to_string(i), "reasoning", 1000));

    Tracker    tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"opencode-zen", 2}, {"opencode-go", 1}, {"lmstudio", 1}}),
                      &rig.tunables);
    const auto results =
        pool.dispatch_all(ds, make_executor(tracker, {{"go-primary", "EHttp:500"}}));

    std::cout << "\nfailover: opencode-go hard-errors, others must complete\n";
    print_table(results);

    /* The rejected dispatches are retried on another model, so every task
     * still completes; opencode-go is called once and then retired. */
    size_t ok_results = 0;
    size_t retried    = 0;
    for (const PoolResult& r : results) {
        if (r.ok) ++ok_results;
        if (r.attempts > 1) ++retried;
    }
    CHECK(ok_results == 4);
    CHECK(retried >= 1);
    CHECK(tracker.calls_of("opencode-go") == 1);
}

void test_model_rejection_keeps_provider(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"opencode-zen", 2}, {"opencode-go", 2}, {"lmstudio", 1}}),
                      &rig.tunables);
    const auto results = pool.dispatch_all(
        {make_dispatch("mr1", "reasoning", 1000)},
        make_executor(tracker, {{"go-primary", "ERejected:refusal"}}));

    std::cout << "\nmodel rejection: go-primary refuses, provider must stay alive\n";
    print_table(results);
    CHECK(results.size() == 1);
    CHECK(results[0].ok);
    CHECK(results[0].attempts >= 2);
    CHECK(results[0].attempt_log.find("go-primary:ERejected:refusal") !=
          std::string::npos);
    /* The sibling model on the SAME provider served the retry. */
    CHECK(tracker.calls_of("opencode-go") >= 2);
    const auto order = rig.registry.failover_order();
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "opencode-go"; }));
}

void test_single_model_oom_keeps_provider(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"opencode-zen", 2}, {"opencode-go", 2}, {"lmstudio", 1}}),
                      &rig.tunables);
    const auto results = pool.dispatch_all(
        {make_dispatch("oom1", "reasoning", 1000)},
        make_executor(tracker, {{"go-primary", "EOom:out of memory"}}));

    std::cout << "\nsingle-model OOM: opencode-go is not retired\n";
    print_table(results);
    CHECK(results.size() == 1);
    CHECK(results[0].ok);
    CHECK(tracker.calls_of("opencode-go") >= 2);
    const auto order = rig.registry.failover_order();
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "opencode-go"; }));
}

void test_provider_fatal_retires_provider(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"opencode-zen", 2}, {"opencode-go", 2}, {"lmstudio", 1}}),
                      &rig.tunables);
    const auto results = pool.dispatch_all(
        {make_dispatch("pf1", "reasoning", 1000)},
        make_executor(tracker, {{"go-primary", "EHttp:401"}}));

    std::cout << "\nprovider-fatal 401: opencode-go retired, task served elsewhere\n";
    print_table(results);
    CHECK(results.size() == 1);
    CHECK(results[0].ok);
    CHECK(tracker.calls_of("opencode-go") == 1);
    const auto order = rig.registry.failover_order();
    CHECK(std::none_of(order.begin(), order.end(),
                       [](const auto& s) { return s.name == "opencode-go"; }));
}

/* Plan 30 L1.2 / CW_30_05: DispatchFailureScope.  A MODEL rejection marks
 * only (provider, model) tried: the provider stays alive and a sibling model
 * on the SAME provider serves the retry.  The distinctive `sibling_retry_ok`
 * condition is the negative control's hook: with the pre-L1.2 behaviour
 * (retire the provider on the first model error) it fails.
 */
void test_sibling_retry_after_rejection(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    /* The evidence flag is process-wide and sticky: start from a known false
     * so the check below is non-vacuous. */
    cyber::fleet::ProviderPoolRuntime::reset_for_test();
    CHECK(!cyber::fleet::ProviderPoolRuntime::sibling_retry_verified());

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({{"mock", 3}}), &rig.tunables);
    const auto results = pool.dispatch_all(
        {make_dispatch("sib1", "reasoning", 1000)},
        make_executor(tracker, {{"model-a", "ERejected:refusal"}}));

    std::cout << "\nCW_30_05 sibling retry: model-a refuses, model-b serves, mock stays alive\n";
    print_table(results);

    CHECK(results.size() == 1);
    const bool sibling_retry_ok = results.size() == 1 && results[0].ok &&
                                  results[0].attempts >= 2 &&
                                  results[0].model == "model-b" &&
                                  tracker.calls_of("mock") >= 2;
    CHECK(sibling_retry_ok);
    /* Exactly two attempts: model-a refused once, model-b served once. */
    CHECK(results[0].attempts == 2);
    /* The rejection is recorded against model-a only (the pool has no public
     * rejected_models set; the attempt log and per-model call counts are its
     * observable projection). */
    CHECK(results[0].attempt_log.find("model-a:ERejected:refusal") != std::string::npos);
    CHECK(tracker.model_calls_of("mock/model-a") == 1);
    CHECK(tracker.model_calls_of("mock/model-b") == 1);
    CHECK(tracker.model_calls_of("mock/model-c") == 0);
    /* The validator rejection is a model error, never an AIMD success. */
    const auto           stats = pool.provider_stats();
    const ProviderStats* a     = stat_for(stats, "model-a");
    CHECK(a != nullptr);
    if (a != nullptr) {
        CHECK(a->successes == 0);
        CHECK(a->errors >= 1);
    }
    /* Not retired: mock is still a failover candidate after the rejection. */
    const auto order = rig.registry.failover_order();
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "mock"; }));
    /* And the retry was observed as a SIBLING retry: fail A -> succeed B on
     * the same provider.  That is the evidence G06 reads. */
    CHECK(cyber::fleet::ProviderPoolRuntime::sibling_retry_verified());

    /* The evidence is not only an in-memory flag: persist it to the G06 state
     * file and read it back.  The field is true here because the REAL retry
     * above happened (attempts=2), never because a test set it. */
    const fs::path state_db = scratch_dir() / "control.db";
    std::string    state_err;
    CHECK(cyber::fleet::persist_provider_runtime_state(state_db.string(), &state_err));
    std::size_t persisted_sites   = 0;
    bool        persisted_sibling = false;
    CHECK(cyber::fleet::read_provider_runtime_state(state_db.string(), &persisted_sites,
                                                    &persisted_sibling, &state_err));
    CHECK(persisted_sibling);
    std::cout << "  G06 state readback: sites=" << persisted_sites
              << " sibling_retry_verified=" << (persisted_sibling ? "true" : "false")
              << " attempts=" << results[0].attempts << "\n";
}

/* Negative control for the G06 evidence: a run where every sibling attempt
 * FAILS (429) must leave sibling_retry_verified() false and must not retire
 * the provider. Only a failed attempt followed by a SUCCESSFUL retry on the
 * same provider is evidence; a string of failures is not. */
void test_no_sibling_evidence_without_success(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);
    cyber::fleet::ProviderPoolRuntime::reset_for_test();
    CHECK(!cyber::fleet::ProviderPoolRuntime::sibling_retry_verified());

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({{"mock", 3}}), &rig.tunables);
    const auto   results = pool.dispatch_all(
        {make_dispatch("nosib", "reasoning", 1000)},
        make_executor(tracker, {{"model-a", "EHttp:429"},
                                {"model-b", "EHttp:429"},
                                {"model-c", "EHttp:429"}}));

    std::cout << "\nG06 negative control: every sibling 429s, no retry evidence\n";
    print_table(results);
    CHECK(results.size() == 1);
    CHECK(!results[0].ok);
    CHECK(results[0].attempts == 3); /* every sibling choice tried once */
    CHECK(!cyber::fleet::ProviderPoolRuntime::sibling_retry_verified());
    const auto order = rig.registry.failover_order();
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "mock"; }));
}

/* G06 runtime registry: the count is the distinct registered ids, not a
 * source-level tally. Repeats are idempotent and the retry evidence is
 * separate from, and set only by, an observed sibling retry. */
void test_provider_pool_runtime_registry() {
    using cyber::fleet::ProviderPoolRuntime;
    ProviderPoolRuntime::reset_for_test();
    CHECK(ProviderPoolRuntime::registered_llm_site_count() == 0);
    CHECK(ProviderPoolRuntime::registered_llm_sites().empty());
    CHECK(!ProviderPoolRuntime::sibling_retry_verified());

    ProviderPoolRuntime::register_llm_site("test.site.alpha");
    ProviderPoolRuntime::register_llm_site("test.site.beta");
    ProviderPoolRuntime::register_llm_site("test.site.alpha"); /* duplicate */
    ProviderPoolRuntime::register_llm_site("");               /* ignored */
    CHECK(ProviderPoolRuntime::registered_llm_site_count() == 2);
    const std::vector<std::string> sites = ProviderPoolRuntime::registered_llm_sites();
    CHECK(sites.size() == 2);
    CHECK(sites[0] == "test.site.alpha" && sites[1] == "test.site.beta");
    CHECK(!ProviderPoolRuntime::sibling_retry_verified()); /* registration is not evidence */

    ProviderPoolRuntime::note_sibling_retry();
    CHECK(ProviderPoolRuntime::sibling_retry_verified());

    ProviderPoolRuntime::reset_for_test();
    CHECK(ProviderPoolRuntime::registered_llm_site_count() == 0);
    CHECK(!ProviderPoolRuntime::sibling_retry_verified());
    std::cout << "\nG06 runtime registry: 3 registrations (1 duplicate, 1 empty) -> 2 sites; "
                 "retry evidence flips only on note_sibling_retry()\n";
}

/* Plan 30 L1.2 / CW_30_05 canonical probe:
 *   ./build/test_provider_pool --case sibling_retry_and_in_executor_validator
 *
 * The fixture drives one provider with three models. model-a returns a
 * refusal that the validator - invoked INSIDE the executor, before the pool
 * ever sees the result - rejects as an invalid schema. The pool must retry a
 * sibling model on the SAME provider, model-b must serve it, and the provider
 * must stay alive. The runtime registry's sibling_retry_verified() is the
 * non-vacuous observation of that retry. */
void test_sibling_retry_and_in_executor_validator(const std::string& fixture_path) {
    RefusalFixture fixture;
    if (!load_refusal_fixture(fixture_path, &fixture)) {
        CHECK(false);
        return;
    }
    const fs::path    dir    = scratch_dir();
    const std::string config = write_config(dir, "refusal", fixture_provider_toml(fixture));

    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    using cyber::fleet::ProviderPoolRuntime;
    ProviderPoolRuntime::reset_for_test();
    CHECK(ProviderPoolRuntime::registered_llm_site_count() == 0);
    CHECK(!ProviderPoolRuntime::sibling_retry_verified());

    std::mutex               log_mutex;
    std::map<std::string, size_t> model_calls;
    std::vector<std::string>      validation_log;
    std::atomic<size_t>           validator_runs{0};

    PoolExecutor executor = [&](const PoolDispatch& d, const std::string& provider,
                                const std::string& model) -> PoolResult {
        PoolResult r;
        r.id         = d.id;
        r.provider   = provider;
        r.model      = model;
        r.elapsed_ms = 1;

        /* The validator runs INSIDE the executor: one run per attempt, and its
         * verdict is what the pool receives as the attempt's reason. */
        ++validator_runs;
        std::string rejection;
        const auto  it = fixture.responses.find(model);
        if (it == fixture.responses.end()) {
            rejection = "ERejected:unknown-model";
        } else {
            const cyber::json::ParseResult parsed = cyber::json::parse(it->second.content);
            const bool well_formed =
                parsed.ok && parsed.value.kind == cyber::json::Value::Kind::Object;
            const bool has_schema_key =
                well_formed && parsed.value.find(fixture.required_schema_key) != nullptr;
            if (!it->second.schema_valid || !has_schema_key) {
                rejection = "ERejected:invalid-schema";
            }
        }
        {
            std::lock_guard<std::mutex> lock(log_mutex);
            ++model_calls[model];
            validation_log.push_back(model + (rejection.empty() ? ":valid" : ":" + rejection));
        }

        if (!rejection.empty()) {
            r.ok     = false;
            r.reason = rejection;
        } else {
            r.ok         = true;
            r.reason     = "MODEL:served";
            r.output_sha = "sha256:" + d.id + ":" + model;
        }
        return r;
    };

    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{fixture.provider_name, 3}}), &rig.tunables);
    const auto results =
        pool.dispatch_all({make_dispatch("cw3005", "reasoning", 1000)}, executor);

    std::cout << "\nCW_30_05 canonical probe: model-a refuses, sibling serves, provider alive\n";
    print_table(results);

    CHECK(results.size() == 1);
    const PoolResult& r = results.front();
    CHECK(r.ok);
    CHECK(r.provider == fixture.provider_name);
    CHECK(r.model == fixture.served_model);
    CHECK(r.attempts >= fixture.attempts_min);
    CHECK(r.attempt_log.find(fixture.failed_model + ":ERejected:invalid-schema") !=
          std::string::npos);

    /* The sibling retry really happened: A once, B once, C never. */
    CHECK(model_calls[fixture.failed_model] == 1);
    CHECK(model_calls[fixture.served_model] == 1);
    for (const auto& [model, calls] : model_calls) {
        if (model != fixture.failed_model && model != fixture.served_model) CHECK(calls == 0);
    }

    /* The validator ran inside the executor: exactly once per executor call,
     * before the pool consumed each result. */
    size_t total_model_calls = 0;
    for (const auto& [model, calls] : model_calls) total_model_calls += calls;
    CHECK(validator_runs.load() >= fixture.validator_runs_min);
    CHECK(validator_runs.load() == total_model_calls); /* one validation per attempt */
    CHECK(validation_log.size() == validator_runs.load());

    /* The pool acted on the validator's verdict: model-a is an error, never
     * an AIMD success; model-b is the success. */
    const auto           stats = pool.provider_stats();
    const ProviderStats* a     = stat_for(stats, fixture.failed_model);
    const ProviderStats* b     = stat_for(stats, fixture.served_model);
    CHECK(a != nullptr);
    CHECK(b != nullptr);
    if (a != nullptr) {
        CHECK(a->successes == 0);
        CHECK(a->errors >= 1);
    }
    if (b != nullptr) CHECK(b->successes == 1);

    /* Not retired: the provider is still a failover candidate. */
    const auto order = rig.registry.failover_order();
    const bool retired =
        std::none_of(order.begin(), order.end(),
                     [&](const auto& s) { return s.name == fixture.provider_name; });
    CHECK(retired == fixture.provider_retired);

    /* The runtime evidence the G06 producer reads. */
    CHECK(ProviderPoolRuntime::sibling_retry_verified());

    std::cout << "  attempts=" << r.attempts << " served=" << r.provider << "/" << r.model
              << " validator_runs=" << validator_runs.load()
              << " sibling_retry_verified="
              << (ProviderPoolRuntime::sibling_retry_verified() ? "true" : "false")
              << " provider_retired=" << (retired ? "true" : "false") << "\n";
}

/* Plan 30 L1.2 / CW_30_05: ProviderFatal (HTTP 401) retires the provider
 * exactly once, and a DIFFERENT provider takes over - no sibling storm on the
 * dead provider even though it fronts three models. */
void test_provider_fatal_takes_over(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({{"mock", 3}, {"backup", 2}}),
                      &rig.tunables);
    const auto results = pool.dispatch_all(
        {make_dispatch("pf2", "reasoning", 1000)},
        make_executor(tracker, {{"mock", "EHttp:401"}}));

    std::cout << "\nCW_30_05 provider-fatal 401: mock retired once, backup takes over\n";
    print_table(results);

    CHECK(results.size() == 1);
    CHECK(results[0].ok);
    CHECK(results[0].provider == "backup");
    CHECK(tracker.calls_of("mock") == 1);
    CHECK(tracker.model_calls_of("mock/model-a") == 1);
    CHECK(tracker.model_calls_of("mock/model-b") == 0);
    CHECK(tracker.model_calls_of("mock/model-c") == 0);
    const auto order = rig.registry.failover_order();
    CHECK(std::none_of(order.begin(), order.end(),
                       [](const auto& s) { return s.name == "mock"; }));
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "backup"; }));
}

/* Plan 30 L1.2 / CW_30_05: a MISSING KEY is provider-fatal too.  It retires
 * only the provider that reported it (mock), never the backup, and it never
 * produces sibling-retry evidence: a dead provider is not a model rejection. */
void test_provider_fatal_missing_key_only_retires_that_provider(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    cyber::fleet::ProviderPoolRuntime::reset_for_test();
    CHECK(!cyber::fleet::ProviderPoolRuntime::sibling_retry_verified());

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({{"mock", 3}, {"backup", 2}}),
                      &rig.tunables);
    const auto results = pool.dispatch_all(
        {make_dispatch("pf3", "reasoning", 1000)},
        make_executor(tracker, {{"mock", "ENODATA:lmstudio-no-api-key"}}));

    std::cout << "\nCW_30_05 provider-fatal missing key: mock retired, backup serves\n";
    print_table(results);

    CHECK(results.size() == 1);
    CHECK(results[0].ok);
    CHECK(results[0].provider == "backup");
    /* Exactly one attempt on mock, no sibling storm across its three models. */
    CHECK(tracker.calls_of("mock") == 1);
    CHECK(tracker.model_calls_of("mock/model-a") == 1);
    CHECK(tracker.model_calls_of("mock/model-b") == 0);
    CHECK(tracker.model_calls_of("mock/model-c") == 0);
    /* Only mock is retired; backup is still selectable. */
    const auto order = rig.registry.failover_order();
    CHECK(std::none_of(order.begin(), order.end(),
                       [](const auto& s) { return s.name == "mock"; }));
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "backup"; }));
    /* A provider-fatal retirement is not a sibling retry. */
    CHECK(!cyber::fleet::ProviderPoolRuntime::sibling_retry_verified());
}

/* Plan 30 L1.2 / CW_30_05: RateOrTransient (429) backs the model off (AIMD)
 * but never retires the provider: a later dispatch still reaches it. */
void test_rate_limit_backs_off_without_retirement(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({{"mock", 3}}), &rig.tunables);
    const auto first = pool.dispatch_all(
        {make_dispatch("rl1", "reasoning", 1000)},
        make_executor(tracker, {{"model-a", "EHttp:429"}}));

    std::cout << "\nCW_30_05 429: model-a backs off, provider stays eligible\n";
    print_table(first);
    print_adaptation(pool.provider_stats());

    CHECK(first.size() == 1);
    CHECK(first[0].ok); /* the sibling served it */
    const auto           stats = pool.provider_stats();
    const ProviderStats* a     = stat_for(stats, "model-a");
    CHECK(a != nullptr);
    if (a != nullptr) {
        CHECK(a->rate_limits >= 1);
        CHECK(a->final_limit < a->start_limit);
        CHECK(a->final_limit >= 1);
    }

    /* Not permanently retired: a second dispatch still reaches mock. */
    const size_t calls_after_first = tracker.calls_of("mock");
    const auto   second            = pool.dispatch_all(
        {make_dispatch("rl2", "reasoning", 1000)},
        make_executor(tracker, {{"model-a", "EHttp:429"}}));
    CHECK(second.size() == 1);
    CHECK(second[0].ok);
    CHECK(tracker.calls_of("mock") > calls_after_first);
    const auto order = rig.registry.failover_order();
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "mock"; }));
}

void test_context_routing(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    std::vector<PoolDispatch> ds = {
        make_dispatch("big", "reasoning", 4'000'000),
        make_dispatch("mid", "codegen", 300'000),
    };
    Tracker    tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"opencode-zen", 8}, {"opencode-go", 4}, {"lmstudio", 4}}),
                      &rig.tunables);
    const auto results = pool.dispatch_all(ds, make_executor(tracker));

    std::cout << "\ncontext routing: 4M -> opencode-zen, 300k -> opencode-go\n";
    print_table(results);

    CHECK(results.size() == 2);
    CHECK(results[0].id == "big");
    CHECK(results[0].provider == "opencode-zen");
    CHECK(results[0].model == "zen-primary");
    CHECK(results[1].id == "mid");
    CHECK(results[1].provider == "opencode-go");
}

void test_lmstudio_cap(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    std::vector<PoolDispatch> ds;
    for (int i = 1; i <= 5; ++i) ds.push_back(make_dispatch("v" + std::to_string(i), "vision", 1000));

    Tracker    tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"opencode-zen", 8}, {"opencode-go", 8}, {"lmstudio", 1}}),
                      &rig.tunables);
    const auto results = pool.dispatch_all(ds, make_executor(tracker));

    std::cout << "\nlmstudio cap: 5 vision dispatches, ceiling 1\n";
    print_table(results);
    CHECK(tracker.peak_of("lmstudio") == 1);
    for (const PoolResult& r : results) CHECK(r.ok);
}

void test_missing_expiry_is_not_expired(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    const int64_t now   = instant("2026-06-01T00:00:00Z");
    bool          found = false;
    for (const auto& spec : rig.registry.providers()) {
        if (spec.name != "opencode-zen") continue;
        found = true;
        CHECK(spec.expires_iso8601.empty());
        CHECK(!cyber::fleet::provider_expired(spec, now));
    }
    CHECK(found);
    const auto order = rig.registry.failover_order();
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "opencode-zen"; }));
    CHECK(rig.registry.receipt().find("\"expired\":false") != std::string::npos);
    std::cout << "\nmissing expiry: opencode-zen stays selectable (not expired)\n";
}

void test_two_models_adapt_independently(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 1000); /* fast successes are allowed to raise */

    /* zen-primary 429s, zen-secondary succeeds.  The 429 is transient: it must
     * not retire the provider, only halve that model. */
    std::vector<PoolDispatch> ds = {
        make_dispatch("r1", "classify", 1000), make_dispatch("r2", "classify", 1000),
        make_dispatch("s1", "summarize", 1000), make_dispatch("s2", "summarize", 1000),
    };
    Tracker    tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"opencode-zen", 8}, {"opencode-go", 4}, {"lmstudio", 4}}),
                      &rig.tunables);
    const auto results =
        pool.dispatch_all(ds, make_executor(tracker, {{"zen-primary", "EHttp:429"}}));

    std::cout << "\nper-model AIMD under one provider: zen-primary 429s, zen-secondary succeeds\n";
    print_table(results);
    const auto stats = pool.provider_stats();
    print_adaptation(stats);

    const ProviderStats* primary   = stat_for(stats, "zen-primary");
    const ProviderStats* secondary = stat_for(stats, "zen-secondary");
    CHECK(primary != nullptr && secondary != nullptr);
    if (primary != nullptr) {
        CHECK(primary->rate_limits == 4);
        CHECK(primary->final_limit < primary->start_limit);
        CHECK(primary->final_limit >= 1);
    }
    if (secondary != nullptr) {
        /* Every 429'd primary attempt is retried on secondary: a rejected task
         * is not lost. */
        CHECK(secondary->successes == 4);
        CHECK(secondary->final_limit > secondary->start_limit);
    }
}

void test_sustained_success_raises(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 1000);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({}), &rig.tunables);
    const auto   results =
        pool.dispatch_all({make_dispatch("one", "vision", 1000)}, make_executor(tracker));

    const auto           stats = pool.provider_stats();
    const ProviderStats* qwen  = stat_for(stats, "qwen-9b");
    CHECK(results.size() == 1 && results[0].ok);
    CHECK(qwen != nullptr);
    if (qwen != nullptr) {
        CHECK(qwen->start_limit == 1);
        CHECK(qwen->final_limit == 2);
        CHECK(qwen->successes == 1);
        CHECK(qwen->success_rate_ewma == 1.0);
    }
    std::cout << "\nsustained success: qwen-9b 1 -> 2\n";
    print_adaptation(stats);
}

void test_persistence_roundtrip(const std::string& config, const fs::path& dir) {
    const std::string path = (dir / "pool_tunables.tsv").string();
    std::map<std::string, size_t> before;

    {
        Rig rig;
        CHECK(setup(rig, config));
        set_low_latency(rig, 1000);
        PoolLimits limits = limits_with({{"opencode-zen", 8}, {"opencode-go", 4}, {"lmstudio", 4}});
        limits.tunables_path = path;

        ProviderPool pool(rig.registry, rig.router, limits, &rig.tunables);
        Tracker      tracker;
        (void)pool.dispatch_all(
            {make_dispatch("p1", "reasoning", 1000), make_dispatch("p2", "reasoning", 1000),
             make_dispatch("p3", "summarize", 1000), make_dispatch("p4", "summarize", 1000)},
            make_executor(tracker, {{"zen-primary", "EHttp:429"}}));
        for (const ProviderStats& s : pool.provider_stats()) before[s.model] = s.final_limit;
        CHECK(fs::exists(path));
    }

    {
        /* Fresh process-like state: a new registry and tunable table load the
         * persisted TSV and start where the last run ended. */
        Rig rig;
        CHECK(setup(rig, config));
        PoolLimits limits; /* no ceilings, no seeds */
        limits.tunables_path = path;
        ProviderPool pool(rig.registry, rig.router, limits, &rig.tunables);

        const auto stats = pool.provider_stats();
        print_adaptation(stats);
        CHECK(!before.empty());
        for (const auto& [model, limit] : before) {
            const ProviderStats* s = stat_for(stats, model);
            CHECK(s != nullptr);
            if (s != nullptr) CHECK(s->start_limit == limit);
        }
        std::cout << "\npersistence: TSV round-trip keeps per-model limits\n";
    }
}

void test_bounds(const std::string& up_config, const std::string& down_config) {
    Rig rig;
    CHECK(setup(rig, up_config));
    set_low_latency(rig, 1000);

    std::vector<PoolDispatch> ds;
    for (int i = 0; i < 70; ++i) ds.push_back(make_dispatch("x" + std::to_string(i), "vision", 1000));

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({{"lmstudio", 64}}, 8), &rig.tunables);
    (void)pool.dispatch_all(ds, make_executor(tracker, {}, 0));

    const auto           stats = pool.provider_stats();
    const ProviderStats* qwen  = stat_for(stats, "qwen-9b");
    CHECK(qwen != nullptr);
    if (qwen != nullptr) {
        CHECK(qwen->final_limit == 64); /* clamped at the registry bound */
        CHECK(qwen->final_limit <= 64);
        CHECK(qwen->final_limit >= 1);
    }
    CHECK(tracker.peak_of("lmstudio") <= 64);
    CHECK(tracker.total_peak.load() <= 8);

    /* Repeated hard failures never cross the floor of 1. */
    Rig rig2;
    CHECK(setup(rig2, down_config));
    set_low_latency(rig2, 10);
    Tracker      tracker2;
    ProviderPool pool2(rig2.registry, rig2.router,
                       limits_with({{"opencode-zen", 1}, {"opencode-go", 1}, {"lmstudio", 1}}),
                       &rig2.tunables);
    (void)pool2.dispatch_all(
        {make_dispatch("z1", "reasoning", 1000), make_dispatch("z2", "reasoning", 1000),
         make_dispatch("z3", "reasoning", 1000)},
        make_executor(tracker2, {{"go-primary", "EHttp:429"}}));
    const auto           stats2     = pool2.provider_stats();
    const ProviderStats* go_primary = stat_for(stats2, "go-primary");
    CHECK(go_primary != nullptr);
    if (go_primary != nullptr) CHECK(go_primary->final_limit == 1);

    std::cout << "\nbounds: limit capped at 64 upward, floored at 1 downward\n";
    print_adaptation(stats);
}

void test_dynamic_discovery(const std::string& config) {
    static const char* kModelsBody = R"JSON({"data":[
      {"id":"model-8k","object":"model","type":"llm","max_context_length":8192},
      {"id":"model-32k","object":"model","type":"llm","max_context_length":32768},
      {"id":"model-4m","object":"model","type":"llm","max_context_length":4000000}
    ]})JSON";

    std::string seen_url;
    const cyber::fleet::HttpClient http =
        [&](const std::string& url, const std::map<std::string, std::string>&) {
            seen_url = url;
            return cyber::fleet::HttpResponse{200, kModelsBody};
        };

    Rig rig;
    cyber::ctxm::LimitRegistry limits;
    CHECK(setup(rig, config, &limits));
    std::string err;
    std::vector<cyber::fleet::WindowDiscovery> report;
    CHECK(rig.registry.discover_all(http, &err, &report));
    CHECK(seen_url == "http://127.0.0.1:1234/api/v0/models");
    CHECK(limits.limit("lmstudio", "model-8k").window_tokens == 8192);
    CHECK(limits.limit("lmstudio", "model-32k").window_tokens == 32768);
    CHECK(limits.limit("lmstudio", "model-4m").window_tokens == 4000000);
    CHECK(report.size() == 3);

    set_low_latency(rig, 10);
    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({}), &rig.tunables);
    const auto   results = pool.dispatch_all(
        {make_dispatch("small", "vision", 1000), make_dispatch("huge", "vision", 300'000)},
        make_executor(tracker));

    std::cout << "\ndynamic discovery: three lmstudio models, three windows\n";
    print_table(results);
    const auto stats = pool.provider_stats();
    print_adaptation(stats);

    CHECK(results.size() == 2);
    CHECK(results[0].id == "huge");
    CHECK(results[0].model == "model-4m"); /* 8k/32k cannot hold 300k */
    CHECK(results[1].id == "small");
    CHECK(results[1].model == "model-8k");

    std::set<size_t> starts;
    for (const auto& m : {"model-8k", "model-32k", "model-4m"}) {
        const ProviderStats* s = stat_for(stats, m);
        CHECK(s != nullptr);
        if (s != nullptr) starts.insert(s->start_limit);
    }
    CHECK(starts.size() == 3); /* three windows -> three different limits */
    CHECK(starts == std::set<size_t>({1, 2, 4}));
}

void test_retry_on_rejection(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"opencode-zen", 2}, {"opencode-go", 2}, {"lmstudio", 1}}),
                      &rig.tunables);
    const auto results = pool.dispatch_all(
        {make_dispatch("retry1", "reasoning", 1000)},
        make_executor(tracker, {{"go-primary", "ERejected:refusal"}}));

    std::cout << "\nretry: go-primary rejects, the task moves to another model\n";
    print_table(results);

    CHECK(results.size() == 1);
    CHECK(results[0].ok); /* the rejected task is not lost */
    CHECK(results[0].attempts >= 2);
    CHECK(results[0].attempt_log.find("go-primary:ERejected:refusal") !=
          std::string::npos);
    CHECK(results[0].provider != "opencode-go" || results[0].model != "go-primary");
    CHECK(tracker.calls_of("opencode-go") >= 1);
}

void test_retry_exhausts_every_model(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    const PoolExecutor fail_all = [](const PoolDispatch& d, const std::string& provider,
                                     const std::string& model) {
        PoolResult r;
        r.id         = d.id;
        r.provider   = provider;
        r.model      = model;
        r.ok         = false;
        r.reason     = "ERejected:refusal";
        r.elapsed_ms = 1;
        return r;
    };

    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"opencode-zen", 2}, {"opencode-go", 2}, {"lmstudio", 2}}),
                      &rig.tunables);
    const auto results = pool.dispatch_all({make_dispatch("x1", "reasoning", 1000)}, fail_all);

    std::cout << "\nretry exhausted: every ranked model refused\n";
    print_table(results);

    CHECK(results.size() == 1);
    CHECK(!results[0].ok);
    CHECK(results[0].attempts >= 2);
    CHECK(results[0].reason == "NODATA:all-models-failed");

    /* Every attempt is a DIFFERENT (provider, model): no retry repeats one. */
    std::set<std::string> seen;
    std::string           log = results[0].attempt_log;
    size_t                at  = 0;
    while (at < log.size()) {
        const size_t semi = log.find(';', at);
        const std::string row = log.substr(at, semi == std::string::npos ? semi : semi - at);
        const size_t      colon = row.find(':');
        const std::string key = row.substr(0, colon);
        CHECK(seen.insert(key).second);
        if (semi == std::string::npos) break;
        at = semi + 1;
    }
    CHECK(seen.size() == results[0].attempts);
}

void test_determinism(const std::string& config) {
    const std::vector<PoolDispatch> ds = {
        make_dispatch("d1", "reasoning", 100'000), make_dispatch("d2", "reasoning", 100'000),
        make_dispatch("d3", "reasoning", 100'000), make_dispatch("d4", "reasoning", 100'000),
        make_dispatch("d5", "reasoning", 100'000),
    };

    auto run = [&](std::string& receipt, std::vector<ProviderStats>& stats,
                   std::vector<PoolResult>& results) {
        Rig rig;
        CHECK(setup(rig, config));
        set_low_latency(rig, 1000);
        Tracker      tracker;
        ProviderPool pool(rig.registry, rig.router, limits_with({}), &rig.tunables);
        results = pool.dispatch_all(ds, make_executor(tracker, {}, 1));
        receipt = pool.ranking_receipt();
        stats   = pool.provider_stats();
    };

    std::string                receipt_a;
    std::string                receipt_b;
    std::vector<ProviderStats> stats_a;
    std::vector<ProviderStats> stats_b;
    std::vector<PoolResult>    results_a;
    std::vector<PoolResult>    results_b;
    run(receipt_a, stats_a, results_a);
    run(receipt_b, stats_b, results_b);

    CHECK(receipt_a == receipt_b);
    CHECK(results_a.size() == results_b.size());
    for (size_t i = 0; i < results_a.size() && i < results_b.size(); ++i) {
        CHECK(results_a[i].id == results_b[i].id);
    }
    CHECK(stats_a.size() == stats_b.size());
    for (size_t i = 0; i < stats_a.size() && i < stats_b.size(); ++i) {
        CHECK(stats_a[i].provider == stats_b[i].provider);
        CHECK(stats_a[i].model == stats_b[i].model);
        CHECK(stats_a[i].final_limit == stats_b[i].final_limit);
        CHECK(stats_a[i].latency_ewma_ms == stats_b[i].latency_ewma_ms);
    }

    std::cout << "\ndeterminism: ranking receipt and adaptation table identical\n";
    std::cout << "  receipt: "
              << (receipt_a.size() > 160 ? receipt_a.substr(0, 160) + "..." : receipt_a) << "\n";
}

/* ==========================================================================
 * SYN-06 / REQ-30-50: speculative decoding seam in the provider pool.
 *
 * A deterministic toy target/drafter pair lets the pool's speculative path be
 * measured against the target-only path: accepted tokens must equal what the
 * target alone produces, a healthy drafter must cut target calls, a degraded
 * one must retire, and a failing one must fall back without killing the
 * provider.
 * ========================================================================== */

constexpr uint32_t kSpecVocab = 64;

/* Deterministic toy target model: next token is a hash of the whole prefix. */
uint32_t spec_next_token(const std::vector<uint32_t>& prefix) {
    uint64_t h = 1469598103934665603ull;
    for (uint32_t t : prefix) {
        h ^= t;
        h *= 1099511628211ull;
    }
    h ^= static_cast<uint64_t>(prefix.size()) * 1315423911ull;
    return static_cast<uint32_t>(h % kSpecVocab);
}

std::vector<uint32_t> spec_continuation(std::vector<uint32_t> prefix, size_t n) {
    std::vector<uint32_t> out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const uint32_t t = spec_next_token(prefix);
        out.push_back(t);
        prefix.push_back(t);
    }
    return out;
}

/* The documented receipt: SHA-256 over the token stream as uint32 LE. */
std::string spec_digest(const std::vector<uint32_t>& tokens) {
    std::string bytes;
    bytes.reserve(tokens.size() * 4);
    for (uint32_t t : tokens) {
        bytes.push_back(static_cast<char>(t & 0xffu));
        bytes.push_back(static_cast<char>((t >> 8) & 0xffu));
        bytes.push_back(static_cast<char>((t >> 16) & 0xffu));
        bytes.push_back(static_cast<char>((t >> 24) & 0xffu));
    }
    return cyber::core::sha256_hex(std::string_view(bytes));
}

std::vector<uint32_t> spec_prompt(uint64_t seed, size_t len) {
    uint64_t              state = seed * 6364136223846793005ull + 1442695040888963407ull;
    std::vector<uint32_t> p;
    p.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        state = state * 6364136223846793005ull + 1442695040888963407ull;
        p.push_back(static_cast<uint32_t>((state >> 33) % kSpecVocab));
    }
    return p;
}

using SpeculativeCall = cyber::fleet::SpeculativeCall;

/* Target with a healthy continuation window: one call verifies k drafts. */
cyber::fleet::SpecTargetFn spec_target() {
    return [](const SpeculativeCall&, const std::vector<uint32_t>& prefix) {
        return spec_continuation(prefix, 16);
    };
}

cyber::fleet::SpecDraftFn spec_draft_perfect() {
    return [](const SpeculativeCall&, const std::vector<uint32_t>& prefix, size_t n) {
        return spec_continuation(prefix, n);
    };
}

cyber::fleet::SpecDraftFn spec_draft_half() {
    return [](const SpeculativeCall&, const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d = spec_continuation(prefix, n);
        for (size_t j = n / 2; j < d.size(); ++j) d[j] = (d[j] + 1) % kSpecVocab;
        return d;
    };
}

cyber::fleet::SpecDraftFn spec_draft_adversarial() {
    return [](const SpeculativeCall&, const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d = spec_continuation(prefix, n);
        for (uint32_t& x : d) x = (x + 1) % kSpecVocab;
        return d;
    };
}

/* First proposal is always wrong: a negative control for the verifier. */
cyber::fleet::SpecDraftFn spec_draft_poison_first() {
    return [](const SpeculativeCall&, const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d = spec_continuation(prefix, n);
        if (!d.empty()) d[0] = (d[0] + 1) % kSpecVocab;
        return d;
    };
}

/* Mostly right, last proposal always wrong: acceptance stays above breakeven
 * so the verifier is exercised for the whole run. */
cyber::fleet::SpecDraftFn spec_draft_poison_last() {
    return [](const SpeculativeCall&, const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d = spec_continuation(prefix, n);
        if (!d.empty()) d.back() = (d.back() + 1) % kSpecVocab;
        return d;
    };
}

cyber::fleet::SpecDraftFn spec_counting_draft(cyber::fleet::SpecDraftFn inner, size_t& calls) {
    return [&calls, inner = std::move(inner)](const SpeculativeCall& call,
                                             const std::vector<uint32_t>& prefix, size_t n) {
        ++calls;
        return inner(call, prefix, n);
    };
}

cyber::fleet::SpeculativeConfig spec_config(uint32_t draft_k) {
    cyber::fleet::SpeculativeConfig c;
    c.enabled          = true;
    c.drafter_provider = "opencode-go";
    c.drafter_model    = "go-draft";
    c.draft_k          = draft_k;
    return c;
}

/* Enabled with a good drafter: same output, strictly fewer target calls. */
void test_speculative_good_drafter(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);
    ProviderPool pool(rig.registry, rig.router, limits_with({{"opencode-go", 2}}), &rig.tunables);

    const std::vector<uint32_t> prompt = spec_prompt(7, 4);
    constexpr size_t           kMaxNew = 64;
    constexpr uint32_t         kDraftK = 4;
    const std::vector<uint32_t> alone  = spec_continuation(prompt, kMaxNew);

    PoolDispatch d = make_dispatch("spec-good", "reasoning", 1000);
    d.speculative  = spec_config(kDraftK);

    size_t     draft_calls = 0;
    const auto results     = pool.dispatch_speculative(
        {d}, prompt, kMaxNew, spec_target(), spec_counting_draft(spec_draft_perfect(), draft_calls));

    CHECK(results.size() == 1);
    const PoolResult& r = results[0];
    CHECK(r.ok);
    CHECK(r.provider == "opencode-go" && r.model == "go-primary");
    CHECK(r.speculative.ran);
    CHECK(!r.speculative.retired);
    CHECK(r.speculative.reason == "MODEL:speculative-accepted");
    CHECK(r.speculative.draft_proposed == r.speculative.draft_accepted);
    CHECK(r.speculative.target_calls < r.speculative.baseline_target_calls);
    CHECK(r.speculative.baseline_target_calls == kMaxNew);
    CHECK(r.output_sha == spec_digest(alone));

    std::cout << "\nspeculative good drafter: target_calls=" << r.speculative.target_calls
              << " baseline=" << r.speculative.baseline_target_calls
              << " accepted=" << r.speculative.draft_accepted << " draft_calls=" << draft_calls
              << " output=target-identical\n";
}

/* Enabled with a degraded drafter: the collapse gate retires it and the run
 * still emits exactly the target-only stream at target-only cost. */
void test_speculative_degraded_retires(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);
    ProviderPool pool(rig.registry, rig.router, limits_with({{"opencode-go", 2}}), &rig.tunables);

    const std::vector<uint32_t> prompt = spec_prompt(7, 4);
    constexpr size_t           kMaxNew = 64;
    const std::vector<uint32_t> alone  = spec_continuation(prompt, kMaxNew);

    PoolDispatch d = make_dispatch("spec-bad", "reasoning", 1000);
    d.speculative  = spec_config(4);

    size_t     draft_calls = 0;
    const auto results     = pool.dispatch_speculative(
        {d}, prompt, kMaxNew, spec_target(),
        spec_counting_draft(spec_draft_adversarial(), draft_calls));

    CHECK(results.size() == 1);
    const PoolResult& r = results[0];
    CHECK(r.ok);
    CHECK(r.speculative.ran);
    CHECK(r.speculative.retired);
    CHECK(r.speculative.reason == "NODATA:speculative-retired");
    CHECK(r.speculative.draft_accepted == 0);
    CHECK(r.speculative.draft_proposed == 12);
    /* Observed proof of retirement: the drafter is no longer invoked after
     * the 12-proposal minimum (3 rounds at k = 4). */
    CHECK(draft_calls == 3);
    CHECK(r.speculative.target_calls == r.speculative.baseline_target_calls);
    CHECK(r.output_sha == spec_digest(alone));

    std::cout << "speculative degraded drafter: retired=" << (r.speculative.retired ? "yes" : "no")
              << " draft_calls=" << draft_calls << " proposed=" << r.speculative.draft_proposed
              << " target_calls=" << r.speculative.target_calls << " output=target-identical\n";
}

/* Disabled: the legacy projection of the result is byte-identical to
 * dispatch_all(), and the report never pretends speculation ran. */
void test_speculative_disabled_matches_legacy(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);
    ProviderPool pool(rig.registry, rig.router, limits_with({{"opencode-go", 2}}), &rig.tunables);

    const std::vector<uint32_t> prompt = spec_prompt(11, 5);
    constexpr size_t           kMaxNew = 48;
    PoolDispatch               d      = make_dispatch("spec-off", "reasoning", 1000);

    const PoolExecutor legacy = [&](const PoolDispatch& dd, const std::string& provider,
                                    const std::string& model) {
        size_t                     calls  = 0;
        const std::vector<uint32_t> tokens = cyber::spec::greedy_decode(
            prompt, kMaxNew,
            [](const std::vector<uint32_t>& prefix) { return spec_continuation(prefix, 16); },
            &calls);
        PoolResult r;
        r.id         = dd.id;
        r.provider   = provider;
        r.model      = model;
        r.output_sha = spec_digest(tokens);
        r.ok         = true;
        r.reason     = "MODEL:served";
        return r;
    };

    const auto legacy_results = pool.dispatch_all({d}, legacy);
    const auto spec_results =
        pool.dispatch_speculative({d}, prompt, kMaxNew, spec_target(), spec_draft_perfect());

    CHECK(legacy_results.size() == 1 && spec_results.size() == 1);
    const PoolResult& a = legacy_results[0];
    const PoolResult& b = spec_results[0];
    CHECK(b.id == a.id);
    CHECK(b.provider == a.provider);
    CHECK(b.model == a.model);
    CHECK(b.output_sha == a.output_sha);
    CHECK(b.ok == a.ok);
    CHECK(b.reason == a.reason);
    CHECK(b.attempts == a.attempts);
    CHECK(b.attempt_log == a.attempt_log);

    CHECK(!b.speculative.ran);
    CHECK(b.speculative.reason == "NODATA:speculative-disabled");
    CHECK(b.speculative.target_calls == kMaxNew);

    /* Enabled but no drafter configured: same typed reason, never a pretend
     * speculative run. */
    PoolDispatch no_drafter = d;
    no_drafter.id           = "spec-nodrafter";
    no_drafter.speculative  = spec_config(4);
    no_drafter.speculative.drafter_model.clear();
    const auto nd =
        pool.dispatch_speculative({no_drafter}, prompt, kMaxNew, spec_target(),
                                  spec_draft_perfect());
    CHECK(nd.size() == 1);
    CHECK(!nd[0].speculative.ran);
    CHECK(nd[0].speculative.reason == "NODATA:speculative-disabled");
    CHECK(nd[0].output_sha == spec_digest(spec_continuation(prompt, kMaxNew)));

    std::cout << "\nspeculative disabled: legacy projection identical, reason="
              << b.speculative.reason << "\n";
}

/* A refusing / erroring drafter falls back to target-only for that dispatch;
 * the provider stays alive for the next one. */
void test_speculative_drafter_failure(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);
    ProviderPool pool(rig.registry, rig.router, limits_with({{"opencode-go", 2}}), &rig.tunables);

    const std::vector<uint32_t> prompt = spec_prompt(3, 4);
    constexpr size_t           kMaxNew = 40;
    const std::vector<uint32_t> alone  = spec_continuation(prompt, kMaxNew);

    PoolDispatch d = make_dispatch("spec-fail", "reasoning", 1000);
    d.speculative  = spec_config(4);

    const cyber::fleet::SpecDraftFn thrower = [](const SpeculativeCall&,
                                                const std::vector<uint32_t>&,
                                                size_t) -> std::vector<uint32_t> {
        throw std::runtime_error("ERejected:refusal");
    };
    const auto failed = pool.dispatch_speculative({d}, prompt, kMaxNew, spec_target(), thrower);
    CHECK(failed.size() == 1);
    const PoolResult& r = failed[0];
    CHECK(r.ok);
    CHECK(r.speculative.ran);
    CHECK(!r.speculative.retired);
    CHECK(r.speculative.reason.rfind("NODATA:drafter-failed:", 0) == 0);
    CHECK(r.speculative.draft_proposed == 0);
    CHECK(r.speculative.target_calls == r.speculative.baseline_target_calls);
    CHECK(r.output_sha == spec_digest(alone));

    /* An empty (refusing) drafter is typed too, and also keeps the output. */
    const cyber::fleet::SpecDraftFn empty = [](const SpeculativeCall&,
                                              const std::vector<uint32_t>&, size_t) {
        return std::vector<uint32_t>{};
    };
    const auto refused = pool.dispatch_speculative({d}, prompt, kMaxNew, spec_target(), empty);
    CHECK(refused.size() == 1);
    CHECK(refused[0].ok);
    CHECK(refused[0].speculative.reason == "NODATA:drafter-empty");
    CHECK(refused[0].output_sha == spec_digest(alone));

    /* Not killed: the provider is still a failover candidate and a healthy
     * drafter works on the very next dispatch. */
    const auto order = rig.registry.failover_order();
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "opencode-go"; }));
    PoolDispatch after = make_dispatch("spec-after", "reasoning", 1000);
    after.speculative  = spec_config(4);
    const auto again =
        pool.dispatch_speculative({after}, prompt, kMaxNew, spec_target(), spec_draft_perfect());
    CHECK(again.size() == 1);
    CHECK(again[0].ok);
    CHECK(again[0].speculative.ran);
    CHECK(again[0].speculative.reason == "MODEL:speculative-accepted");

    std::cout << "\nspeculative drafter failure: fell back target-only ("
              << r.speculative.reason << "), provider still alive\n";
}

/* Negative control: a drafter proposing tokens the target rejects must never
 * have them accepted, and the output stays target-identical. */
void test_speculative_negative_control(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);
    ProviderPool pool(rig.registry, rig.router, limits_with({{"opencode-go", 2}}), &rig.tunables);

    const std::vector<uint32_t> prompt = spec_prompt(21, 5);
    constexpr size_t           kMaxNew = 96;
    const std::vector<uint32_t> alone  = spec_continuation(prompt, kMaxNew);

    PoolDispatch d = make_dispatch("spec-poison", "reasoning", 1000);
    d.speculative  = spec_config(4);

    const auto poisoned_first = pool.dispatch_speculative({d}, prompt, kMaxNew, spec_target(),
                                                          spec_draft_poison_first());
    CHECK(poisoned_first.size() == 1);
    CHECK(poisoned_first[0].speculative.draft_accepted == 0);
    CHECK(poisoned_first[0].speculative.retired);
    CHECK(poisoned_first[0].output_sha == spec_digest(alone));

    const auto poisoned_last = pool.dispatch_speculative({d}, prompt, kMaxNew, spec_target(),
                                                         spec_draft_poison_last());
    CHECK(poisoned_last.size() == 1);
    CHECK(poisoned_last[0].speculative.draft_accepted > 0);
    CHECK(!poisoned_last[0].speculative.retired);
    /* Every accepted token is a target token by construction of the verifier;
     * the receipt proves the emitted stream is exactly the target's. */
    CHECK(poisoned_last[0].output_sha == spec_digest(alone));
    CHECK(poisoned_last[0].speculative.target_calls <
          poisoned_last[0].speculative.baseline_target_calls);

    const auto half = pool.dispatch_speculative({d}, prompt, kMaxNew, spec_target(),
                                                spec_draft_half());
    CHECK(half.size() == 1);
    CHECK(half[0].output_sha == spec_digest(alone));

    std::cout << "speculative negative control: poisoned-first accepted=0 output=target-identical; "
              << "poisoned-last accepted=" << poisoned_last[0].speculative.draft_accepted
              << " output=target-identical\n";
}

/* The pool must not drop what the executor measured: finish reason, its kind
 * and usage (with per-field presence flags) come back on the PoolResult
 * unchanged. A measured 0 keeps its flag; an absent counter keeps flag false. */
void test_reply_metadata_propagates(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);
    ProviderPool pool(rig.registry, rig.router, limits_with({{"opencode-go", 1}}), &rig.tunables);

    const auto results = pool.dispatch_all(
        {make_dispatch("meta1", "reasoning", 1000)},
        [](const PoolDispatch& d, const std::string& provider,
           const std::string& model) -> PoolResult {
            PoolResult r;
            r.id            = d.id;
            r.provider      = provider;
            r.model         = model;
            r.ok            = true;
            r.reason        = "MODEL:served";
            r.finish_reason = "length";
            r.finish_kind   = cyber::fleet::SubqFinishReason::Length;
            r.usage.prompt_tokens          = 0;
            r.usage.prompt_tokens_reported = true; /* measured 0, not absence */
            r.usage.completion_tokens          = 7;
            r.usage.completion_tokens_reported = true;
            /* reasoning_tokens stays 0 with its flag false: absent. */
            return r;
        });

    CHECK(results.size() == 1);
    if (results.empty()) return;
    std::cout << "\nmetadata: finish=" << results[0].finish_reason
              << " " << cyber::fleet::format_usage_counters(results[0].usage) << "\n";
    CHECK(results[0].ok);
    CHECK(results[0].finish_reason == "length");
    CHECK(results[0].finish_kind == cyber::fleet::SubqFinishReason::Length);
    CHECK(results[0].usage.prompt_tokens_reported);
    CHECK(results[0].usage.prompt_tokens == 0);
    CHECK(results[0].usage.completion_tokens == 7);
    CHECK(results[0].usage.completion_tokens_reported);
    CHECK(!results[0].usage.reasoning_tokens_reported);
    CHECK(cyber::fleet::format_usage_counters(results[0].usage) ==
          "prompt_tokens=0 content_tokens=7 reasoning_tokens=NODATA:not-reported");
}

/* Per-field presence rendering: an absent counter is typed NODATA, a
 * measured 0 is "0", and one absent field never hides a reported one. */
void test_usage_presence_rendering() {
    using cyber::fleet::format_token_counter;
    using cyber::fleet::format_usage_counters;

    const cyber::fleet::SubqUsage absent;
    CHECK(format_usage_counters(absent) ==
          "prompt_tokens=NODATA:not-reported content_tokens=NODATA:not-reported "
          "reasoning_tokens=NODATA:not-reported");

    cyber::fleet::SubqUsage measured;
    measured.prompt_tokens             = 0;
    measured.prompt_tokens_reported    = true;
    measured.completion_tokens         = 12;
    measured.completion_tokens_reported = true;
    measured.reasoning_tokens          = 0;
    measured.reasoning_tokens_reported = true;
    CHECK(format_usage_counters(measured) ==
          "prompt_tokens=0 content_tokens=12 reasoning_tokens=0");

    cyber::fleet::SubqUsage mixed;
    mixed.prompt_tokens          = 5;
    mixed.prompt_tokens_reported = true;
    /* Non-zero without a flag is still a real count (an absent field can only
     * be 0), so a legacy caller keeps it; 0 without a flag is NODATA. */
    mixed.reasoning_tokens = 3;
    CHECK(format_usage_counters(mixed) ==
          "prompt_tokens=5 content_tokens=NODATA:not-reported reasoning_tokens=3");
    CHECK(format_token_counter(0, false) == "NODATA:not-reported");
    CHECK(format_token_counter(0, true) == "0");

    /* A default PoolResult is typed absence, not "stop" and not a count. */
    const PoolResult fresh;
    CHECK(fresh.finish_reason == "NODATA:finish-reason-not-reported");
    CHECK(fresh.finish_kind == cyber::fleet::SubqFinishReason::NotReported);
    CHECK(!fresh.usage.any_reported());

    std::cout << "usage presence: absent=[" << format_usage_counters(absent)
              << "] measured=[" << format_usage_counters(measured) << "]\n";
}

/* ---------------- Snap decision receipt through the pool ---------------- */

PoolDispatch make_decision_dispatch(std::string id, std::string question) {
    PoolDispatch d = make_dispatch(std::move(id), "classify", 1000);
    d.decision_question = std::move(question);
    return d;
}

/* SubQ Snap was retired 2026-12-21: without a dedicated decision hint,
 * decision tasks route to opencode-zen with typed NODATA:snap-endpoint-unknown
 * and the decision callback is never invoked. */
void test_decision_firm_dispatched_to_snap(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);
    int calls = 0;
    rig.router.set_decision_fn([&](std::string_view q, const DecisionOptions& opts) {
        ++calls;
        CHECK(std::string(q) == "is this relevant?");
        return gate_decision(0.93, 1.0, opts);
    });

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({{"opencode-zen", 1}}), &rig.tunables);
    const auto   results =
        pool.dispatch_all({make_decision_dispatch("dec-firm", "is this relevant?")},
                          make_executor(tracker, {}, 1));

    CHECK(calls == 0);
    CHECK(results.size() == 1);
    CHECK(results[0].ok);
    CHECK(results[0].provider == "opencode-zen");
    CHECK(!results[0].has_decision);
    CHECK(!results[0].decision.firm());
    CHECK(pool.ranking_receipt().find("decision=NODATA:snap-endpoint-unknown") !=
          std::string::npos);
}

/* Negative control / escalation: p == 0.5 is never firm, and with Snap retired
 * the pool routes to opencode-zen with typed NODATA:snap-endpoint-unknown. */
void test_decision_half_not_dispatched_as_firm(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);
    rig.router.set_decision_fn([](std::string_view, const DecisionOptions& opts) {
        return gate_decision(0.5, 1.0, opts);
    });

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({{"opencode-zen", 1}}), &rig.tunables);
    const auto   results =
        pool.dispatch_all({make_decision_dispatch("dec-half", "is this relevant?")},
                          make_executor(tracker, {}, 1));

    CHECK(results.size() == 1);
    CHECK(results[0].ok);
    CHECK(results[0].provider == "opencode-zen");
    CHECK(!results[0].has_decision);
    CHECK(!results[0].decision.firm());
    CHECK(results[0].decision.verdict != DecisionVerdict::Yes);
    CHECK(results[0].decision.verdict != DecisionVerdict::No);
    const std::string receipt = pool.ranking_receipt();
    CHECK(receipt.find("decision=NODATA:snap-endpoint-unknown") != std::string::npos);
}

/* No decision transport: the opencode-zen fallback stays, typed
 * NODATA:snap-endpoint-unknown - never presented as a decision. */
void test_decision_no_transport_is_typed(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    set_low_latency(rig, 10);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router, limits_with({{"opencode-zen", 1}}), &rig.tunables);
    const auto   results =
        pool.dispatch_all({make_decision_dispatch("dec-none", "is this relevant?")},
                          make_executor(tracker, {}, 1));

    CHECK(results.size() == 1);
    CHECK(results[0].ok);
    CHECK(results[0].provider == "opencode-zen");
    CHECK(!results[0].has_decision);
    CHECK(!results[0].decision.firm());
    CHECK(pool.ranking_receipt().find("decision=NODATA:snap-endpoint-unknown") !=
          std::string::npos);
}

/* Retired SubQ provider fails closed with NODATA:provider-retired:subq. */
void test_retired_subq_fails_closed(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    const auto order = rig.registry.failover_order();
    CHECK(std::none_of(order.begin(), order.end(),
                       [](const auto& s) { return s.name == "subq"; }));
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "opencode-go"; }));
    cyber::control::RouteRequest req;
    req.task_class     = "reasoning";
    req.goal_kind      = "reason";
    req.context_tokens = 1000;
    std::vector<cyber::control::RouteExclusion> excluded;
    const auto ranked = rig.router.rank(req, &excluded);
    CHECK(std::none_of(ranked.begin(), ranked.end(),
                       [](const auto& c) { return c.provider == "subq"; }));
    CHECK(std::any_of(excluded.begin(), excluded.end(), [](const auto& ex) {
        return ex.provider == "subq" && ex.reason == "NODATA:provider-retired:subq";
    }));
}

/* ==========================================================================
 * R146 / Plan 43 REQ-43-10/11 + Plan 05 LEVI: ProviderPool production dispatch
 * goes through ModelRouter::choose() exactly once per dispatch, so the pool is
 * hybrid/LEVI-gated. Advisory default preserves the winner; enforcement gates
 * quiet-hours, dev-mode, UnknownQuarantine and LEVI quiet/thermal choices.
 * ========================================================================== */

const char* kHybridPoolProviders = R"TOML(
[[provider]]
name = "cyber_llama"
kind = "openai_compatible"
base_url = "http://127.0.0.1:8080/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["local-small", "local-large"]
context_window_tokens = 131072
priority = 50
locality = "local"
enabled = true

[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["go-primary"]
context_window_tokens = 1000000
priority = 40
locality = "cloud"
enabled = true
)TOML";

const char* kLeviPoolProviders = R"TOML(
[[provider]]
name = "local-high"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["local-1"]
context_window_tokens = 65536
priority = 50
enabled = true

[[provider]]
name = "cloud-low"
kind = "openai_compatible"
base_url = "https://cloud.example/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["cloud-1"]
context_window_tokens = 1000000
priority = 10
enabled = true
)TOML";

void test_pool_hybrid_advisory_100_tasks(const fs::path& dir) {
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
    EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
    EnvGuard levi_env("CYBER_LEVI_ROUTER");
    dev_file_env.set((dir / "no_dev_mode_flag").string());
    hour_env.set("23");

    const std::string config = write_config(dir, "hybrid_pool_100", kHybridPoolProviders);
    Rig rig;
    CHECK(setup(rig, config));
    rig.router.set_now(epoch_at_local_hour(23));
    set_low_latency(rig, 10);

    cyber::control::RouteRequest req;
    req.task_class     = "chat";
    req.context_tokens = 1000;
    const auto ranked  = rig.router.rank(req);
    CHECK(!ranked.empty());
    if (ranked.empty()) return;
    const std::string advisory_provider = ranked.front().provider;
    const std::string advisory_model    = ranked.front().model;
    CHECK(advisory_provider == "cyber_llama");

    std::vector<PoolDispatch> ds;
    ds.reserve(100);
    for (int i = 0; i < 100; ++i) {
        ds.push_back(make_dispatch("h" + std::to_string(i), "chat", 1000));
    }

    Tracker tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"cyber_llama", 2}, {"opencode-go", 1}}, 1), &rig.tunables);

    cyber::router::reset_hybrid_route_telemetry_for_test();
    cyber::fleet::reset_levi_route_telemetry_for_test();
    const auto results = pool.dispatch_all(ds, make_executor(tracker, {}, 0));

    CHECK(results.size() == 100);
    for (const PoolResult& r : results) {
        CHECK(r.ok);
        CHECK(r.provider == advisory_provider);
        CHECK(r.model == advisory_model);
    }
    /* One choose() per dispatch: hybrid and LEVI each evaluate exactly 100
     * times (no rank()+choose() double evaluation). */
    CHECK(cyber::router::hybrid_route_call_count() == 100u);
    CHECK(cyber::fleet::levi_route_call_count() == 100u);
    CHECK(tracker.calls_of("opencode-go") == 0);
}

void test_sparse_cloud_guard(const fs::path& dir) {
    EnvGuard sparse_env("CYBER_CLOUD_ESCALATION_ONLY");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    sparse_env.set("1");
    hour_env.set("14");
    hybrid_env.clear();

    const std::string config = write_config(dir, "sparse_cloud_pool", kHybridPoolProviders);
    Rig rig;
    CHECK(setup(rig, config));
    rig.router.set_now(epoch_at_local_hour(14));
    set_low_latency(rig, 10);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"cyber_llama", 2}, {"opencode-go", 1}}, 1),
                      &rig.tunables);
    const auto results = pool.dispatch_all(
        {make_dispatch("sparse1", "chat", 1000)},
        make_executor(tracker, {{"local-small", "ERejected:bad-local"},
                                {"local-large", "ERejected:bad-local"}}));
    CHECK(results.size() == 1);
    CHECK(!results[0].ok);
    CHECK(tracker.calls_of("opencode-go") == 0);
    if (!results.empty()) {
        CHECK(results[0].attempt_log.find("opencode-go") == std::string::npos);
    }

    /* A non-strict provider fan-out pin (research proposer) must not bypass
     * the sparse guard and call cloud while a local model fits. */
    {
        PoolDispatch pinned = make_dispatch("sparse_pinned", "chat", 1000);
        pinned.preferred_provider = "opencode-go";
        Tracker      pin_tracker;
        ProviderPool pin_pool(rig.registry, rig.router,
                              limits_with({{"cyber_llama", 2}, {"opencode-go", 1}}, 1),
                              &rig.tunables);
        const auto pinned_results = pin_pool.dispatch_all({pinned}, make_executor(pin_tracker));
        CHECK(pinned_results.size() == 1);
        CHECK(!pinned_results[0].ok);
        CHECK(pin_tracker.calls_of("opencode-go") == 0);
    }

    /* Explicit strict cloud escalation still reaches OpenCode Go. */
    PoolDispatch strict = make_dispatch("sparse2", "chat", 1000);
    strict.preferred_model        = "go-primary";
    strict.strict_preferred_model = true;
    Tracker      tracker2;
    ProviderPool pool2(rig.registry, rig.router,
                       limits_with({{"cyber_llama", 2}, {"opencode-go", 1}}, 1),
                       &rig.tunables);
    const auto strict_results = pool2.dispatch_all({strict}, make_executor(tracker2));
    CHECK(strict_results.size() == 1);
    CHECK(strict_results[0].ok);
    CHECK(strict_results[0].provider == "opencode-go");
    CHECK(tracker2.calls_of("opencode-go") == 1);
}

void test_pool_hybrid_enforced_quiet_hours(const fs::path& dir) {
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
    EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
    EnvGuard levi_env("CYBER_LEVI_ROUTER");
    hybrid_env.set("1");
    hour_env.set("23");
    dev_file_env.set((dir / "no_dev_mode_flag").string());

    const std::string config = write_config(dir, "hybrid_pool_quiet", kHybridPoolProviders);

    {
        Rig rig;
        CHECK(setup(rig, config));
        rig.router.set_now(epoch_at_local_hour(23));
        set_low_latency(rig, 10);
        Tracker      tracker;
        ProviderPool pool(rig.registry, rig.router,
                          limits_with({{"cyber_llama", 2}, {"opencode-go", 1}}, 1),
                          &rig.tunables);
        cyber::router::reset_hybrid_route_telemetry_for_test();
        const auto results =
            pool.dispatch_all({make_dispatch("q1", "chat", 1000)}, make_executor(tracker, {}, 0));
        CHECK(results.size() == 1);
        CHECK(results[0].ok);
        CHECK(results[0].provider == "opencode-go");
        CHECK(tracker.calls_of("cyber_llama") == 0);
        CHECK(cyber::router::hybrid_route_last_tier() == "CLOUD_ZDR");
    }
    {
        /* Cloud unavailable at quiet hours: typed refusal, no executor call. */
        Rig rig;
        CHECK(setup(rig, config));
        rig.router.set_now(epoch_at_local_hour(23));
        rig.router.mark_unavailable("opencode-go");
        std::atomic<size_t> calls{0};
        Tracker             tracker;
        ProviderPool        pool(rig.registry, rig.router,
                                 limits_with({{"cyber_llama", 2}, {"opencode-go", 1}}, 1),
                                 &rig.tunables);
        const auto results = pool.dispatch_all(
            {make_dispatch("q2", "chat", 1000)},
            [&](const PoolDispatch&, const std::string& p, const std::string& m) {
                ++calls;
                PoolResult r;
                r.provider = p;
                r.model    = m;
                r.ok       = true;
                return r;
            });
        CHECK(results.size() == 1);
        CHECK(!results[0].ok);
        CHECK(results[0].reason.rfind("NODATA:local-model-forbidden-quiet-hours", 0) == 0);
        CHECK(calls.load() == 0);
    }
    {
        /* Quiet-hours refusal on a local-only table too. */
        const std::string local_only = write_config(dir, "hybrid_pool_local_only", kSmallProviders);
        Rig rig;
        CHECK(setup(rig, local_only));
        rig.router.set_now(epoch_at_local_hour(23));
        std::atomic<size_t> calls{0};
        ProviderPool pool(rig.registry, rig.router, limits_with({{"lmstudio", 1}}, 1),
                          &rig.tunables);
        const auto results = pool.dispatch_all(
            {make_dispatch("q3", "vision", 1000)},
            [&](const PoolDispatch&, const std::string& p, const std::string& m) {
                ++calls;
                PoolResult r;
                r.provider = p;
                r.model    = m;
                r.ok       = true;
                return r;
            });
        CHECK(results.size() == 1);
        CHECK(!results[0].ok);
        CHECK(results[0].reason.rfind("NODATA:local-model-forbidden-quiet-hours", 0) == 0);
        CHECK(calls.load() == 0);
    }
}

void test_pool_hybrid_enforced_dev_mode_allows_local(const fs::path& dir) {
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
    EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
    EnvGuard levi_env("CYBER_LEVI_ROUTER");
    hybrid_env.set("1");
    hour_env.set("23");
    dev_env.set("1");
    dev_file_env.set((dir / "no_dev_mode_flag").string());

    const std::string local_only = write_config(dir, "hybrid_pool_dev_local", kSmallProviders);
    {
        Rig rig;
        CHECK(setup(rig, local_only));
        rig.router.set_now(epoch_at_local_hour(23));
        Tracker      tracker;
        ProviderPool pool(rig.registry, rig.router, limits_with({{"lmstudio", 1}}, 1),
                          &rig.tunables);
        const auto results =
            pool.dispatch_all({make_dispatch("d1", "vision", 1000)}, make_executor(tracker, {}, 0));
        CHECK(results.size() == 1);
        CHECK(results[0].ok);
        CHECK(results[0].provider == "lmstudio");
        CHECK(tracker.calls_of("lmstudio") == 1);
        CHECK(cyber::router::hybrid_route_last_tier() == "CYBER_LLAMA_SMALL");
    }
    {
        /* Explicit dev-mode off: same request is refused typed. */
        dev_env.set("0");
        Rig rig;
        CHECK(setup(rig, local_only));
        rig.router.set_now(epoch_at_local_hour(23));
        std::atomic<size_t> calls{0};
        ProviderPool pool(rig.registry, rig.router, limits_with({{"lmstudio", 1}}, 1),
                          &rig.tunables);
        const auto results = pool.dispatch_all(
            {make_dispatch("d2", "vision", 1000)},
            [&](const PoolDispatch&, const std::string& p, const std::string& m) {
                ++calls;
                PoolResult r;
                r.provider = p;
                r.model    = m;
                r.ok       = true;
                return r;
            });
        CHECK(results.size() == 1);
        CHECK(!results[0].ok);
        CHECK(results[0].reason.rfind("NODATA:local-model-forbidden-quiet-hours", 0) == 0);
        CHECK(calls.load() == 0);
    }
}

void test_pool_hybrid_enforced_quarantine_blocks_cloud(const fs::path& dir) {
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
    EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
    EnvGuard levi_env("CYBER_LEVI_ROUTER");
    hybrid_env.set("1");
    hour_env.set("14");
    dev_file_env.set((dir / "no_dev_mode_flag").string());

    const std::string config = write_config(dir, "hybrid_pool_quarantine", kHybridPoolProviders);
    Rig rig;
    CHECK(setup(rig, config));
    rig.router.set_now(epoch_at_local_hour(14));
    set_low_latency(rig, 10);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"cyber_llama", 1}, {"opencode-go", 1}}, 1), &rig.tunables);
    PoolDispatch q = make_dispatch("quarantine-local", "chat", 1000);
    q.data_class   = "UnknownQuarantine";
    const auto first = pool.dispatch_all({q}, make_executor(tracker, {}, 0));
    CHECK(first.size() == 1);
    CHECK(first[0].ok);
    CHECK(first[0].provider == "cyber_llama");
    CHECK(tracker.calls_of("opencode-go") == 0);

    /* No local route available: cloud egress is rights-forbidden -> typed
     * refusal, never a cloud fallback. */
    rig.router.mark_unavailable("cyber_llama");
    std::atomic<size_t> calls{0};
    ProviderPool        pool2(rig.registry, rig.router,
                              limits_with({{"cyber_llama", 1}, {"opencode-go", 1}}, 1),
                              &rig.tunables);
    const auto blocked = pool2.dispatch_all(
        {q}, [&](const PoolDispatch&, const std::string& p, const std::string& m) {
            ++calls;
            PoolResult r;
            r.provider = p;
            r.model    = m;
            r.ok       = true;
            return r;
        });
    CHECK(blocked.size() == 1);
    CHECK(!blocked[0].ok);
    CHECK(blocked[0].reason.rfind("NODATA:confidential-no-local-fit", 0) == 0);
    CHECK(blocked[0].provider.empty());
    CHECK(calls.load() == 0);
}

void test_pool_levi_enforcement_quiet_hours(const fs::path& dir) {
    EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
    EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
    EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
    EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
    EnvGuard levi_env("CYBER_LEVI_ROUTER");
    levi_env.set("1");
    hour_env.set("23");
    dev_file_env.set((dir / "no_dev_mode_flag").string());

    const std::string config = write_config(dir, "levi_pool_quiet", kLeviPoolProviders);
    Rig rig;
    CHECK(setup(rig, config));
    rig.router.set_now(epoch_at_local_hour(14)); /* router clock awake; LEVI env hour blocks */
    set_low_latency(rig, 10);

    Tracker      tracker;
    ProviderPool pool(rig.registry, rig.router,
                      limits_with({{"local-high", 1}, {"cloud-low", 1}}, 1), &rig.tunables);
    cyber::fleet::reset_levi_route_telemetry_for_test();
    const auto results = pool.dispatch_all(
        {make_dispatch("l1", "chat", 1000), make_dispatch("l2", "chat", 1000)}, make_executor(tracker, {}, 0));
    CHECK(results.size() == 2);
    for (const PoolResult& r : results) {
        CHECK(r.ok);
        CHECK(r.provider == "cloud-low");
    }
    CHECK(tracker.calls_of("local-high") == 0);
    CHECK(cyber::fleet::levi_route_call_count() == 2u);
}

} // namespace

/* Explicit preferred_model reorders only choices that survived every gate. */
void test_preferred_model_within_gates(const std::string& three_config,
                                       const fs::path& dir) {
    {
        Rig rig;
        CHECK(setup(rig, three_config));
        set_low_latency(rig, 10);
        Tracker      tracker;
        ProviderPool pool(rig.registry, rig.router, limits_with({{"mock", 3}}),
                          &rig.tunables);
        PoolDispatch d = make_dispatch("pref-secondary", "reasoning", 1000);
        d.preferred_model = "model-c";
        const auto results = pool.dispatch_all({d}, make_executor(tracker));
        CHECK(results.size() == 1);
        if (!results.empty()) {
            CHECK(results[0].ok);
            CHECK(results[0].model == "model-c");
        }
    }
    {
        Rig rig;
        CHECK(setup(rig, three_config));
        set_low_latency(rig, 10);
        Tracker      tracker;
        ProviderPool pool(rig.registry, rig.router, limits_with({{"mock", 3}}),
                          &rig.tunables);
        PoolDispatch d = make_dispatch("pref-absent", "reasoning", 1000);
        d.preferred_model = "model-does-not-exist";
        const auto results = pool.dispatch_all({d}, make_executor(tracker));
        CHECK(results.size() == 1);
        if (!results.empty()) {
            CHECK(results[0].ok);
            CHECK(results[0].model == "model-a");
        }
        Tracker      tracker2;
        ProviderPool pool2(rig.registry, rig.router, limits_with({{"mock", 3}}),
                           &rig.tunables);
        const auto plain =
            pool2.dispatch_all({make_dispatch("pref-none", "reasoning", 1000)},
                               make_executor(tracker2));
        CHECK(plain.size() == 1);
        if (!plain.empty()) {
            CHECK(plain[0].ok);
            CHECK(plain[0].model == "model-a");
        }
    }
    {
        /* Preference never overrides an enforced routing gate: at quiet hours
         * the local model is removed before preference is applied. */
        EnvGuard hybrid_env("CYBER_HYBRID_ROUTER");
        EnvGuard hour_env("CYBER_LMSTUDIO_HOUR");
        EnvGuard dev_env("CYBER_LLAMA_DEV_MODE");
        EnvGuard dev_file_env("CYBER_LLAMA_DEV_MODE_FILE");
        EnvGuard levi_env("CYBER_LEVI_ROUTER");
        hybrid_env.set("1");
        hour_env.set("23");
        dev_file_env.set((dir / "pref_no_dev_mode_flag").string());
        const std::string config =
            write_config(dir, "preferred_gate_pool", kHybridPoolProviders);
        Rig rig;
        CHECK(setup(rig, config));
        rig.router.set_now(epoch_at_local_hour(23));
        set_low_latency(rig, 10);
        Tracker      tracker;
        ProviderPool pool(rig.registry, rig.router,
                          limits_with({{"cyber_llama", 2}, {"opencode-go", 1}}, 1),
                          &rig.tunables);
        PoolDispatch d = make_dispatch("pref-gated", "chat", 1000);
        d.preferred_model = "local-small";
        const auto results =
            pool.dispatch_all({d}, make_executor(tracker, {}, 0));
        CHECK(results.size() == 1);
        if (!results.empty()) {
            CHECK(results[0].ok);
            CHECK(results[0].provider == "opencode-go");
            CHECK(results[0].model == "go-primary");
        }
        CHECK(tracker.calls_of("cyber_llama") == 0);
    }
}

/* Strict preferred model (escalated work): narrows to the exact requested
 * model after every gate, overrides task-class affinity, and fails closed with
 * a typed NODATA when the requested model is absent instead of falling back. */
void test_strict_preferred_model(const fs::path& dir) {
    const char* config = R"TOML(
[[provider]]
name = "cyber_llama"
kind = "openai_compatible"
base_url = "http://127.0.0.1:8080/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["qwen3.5-9b-Q4", "model-b", "model-c"]
context_window_tokens = 4000000
priority = 50
locality = "local"
enabled = true
)TOML";
    const std::string path = write_config(dir, "strict_model_pool", config);
    {
        Rig rig;
        CHECK(setup(rig, path));
        set_low_latency(rig, 10);
        Tracker      tracker;
        ProviderPool pool(rig.registry, rig.router, limits_with({{"cyber_llama", 3}}),
                          &rig.tunables);
        PoolDispatch d = make_dispatch("strict-b", "pipeline.synthesis", 1000);
        d.preferred_model = "model-b";
        d.strict_preferred_model = true;
        const auto results = pool.dispatch_all({d}, make_executor(tracker));
        CHECK(results.size() == 1);
        if (!results.empty()) {
            CHECK(results[0].ok);
            CHECK(results[0].provider == "cyber_llama");
            CHECK(results[0].model == "model-b");
        }
        CHECK(tracker.model_calls_of("cyber_llama/model-b") == 1);
        CHECK(tracker.model_calls_of("cyber_llama/qwen3.5-9b-Q4") == 0);
    }
    {
        Rig rig;
        CHECK(setup(rig, path));
        set_low_latency(rig, 10);
        Tracker      tracker;
        ProviderPool pool(rig.registry, rig.router, limits_with({{"cyber_llama", 3}}),
                          &rig.tunables);
        PoolDispatch d = make_dispatch("strict-absent", "pipeline.synthesis", 1000);
        d.preferred_model = "model-missing";
        d.strict_preferred_model = true;
        const auto results =
            pool.dispatch_all({d}, make_executor(tracker, {}, 0));
        CHECK(results.size() == 1);
        if (!results.empty()) {
            CHECK(!results[0].ok);
            CHECK(results[0].reason.find("NODATA:preferred-model-unavailable:model-missing") !=
                  std::string::npos);
        }
        CHECK(tracker.calls_of("cyber_llama") == 0);
    }
}

int main(int argc, char** argv) {
    /* The sleep-zone filter always consults the clock now; pin a deterministic
     * daytime hour so no case depends on when the suite runs.  The dedicated
     * sleep-zone cases inject their own hour (PoolLimits or this env). */
    (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, "12", 1);
    std::string requested_case;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            requested_case = argv[++i];
        } else {
            std::cerr << "test_provider_pool: unknown argument " << arg << "\n";
            return 2;
        }
    }

    /* Canonical probes: run exactly one case and report PASS/FAIL for it. */
    if (!requested_case.empty()) {
        if (requested_case == "sibling_retry_and_in_executor_validator") {
            test_sibling_retry_and_in_executor_validator(
                find_fixture("tests/fixtures/provider_pool_model_refusal.json"));
        } else if (requested_case == "provider_pool_runtime_registry") {
            test_provider_pool_runtime_registry();
        } else if (requested_case == "provider_fatal_retires_only_provider") {
            const fs::path    dir = scratch_dir();
            const std::string cfg = write_config(dir, "mock_backup", kMockPlusBackupProviders);
            test_provider_fatal_missing_key_only_retires_that_provider(cfg);
        } else {
            std::cerr << "test_provider_pool: unknown --case " << requested_case << "\n";
            return 2;
        }
        if (g_fail != 0) {
            std::cerr << "CASE FAIL: " << requested_case << " (" << g_fail << " check(s))\n";
            return 1;
        }
        std::cout << "CASE PASS: " << requested_case << "\n";
        return 0;
    }

    const fs::path    dir     = scratch_dir();
    const std::string primary = write_config(dir, "providers", kProviders);
    const std::string small   = write_config(dir, "small", kSmallProviders);
    const std::string single  = write_config(dir, "single", kSingleProviders);
    const std::string discovery = write_config(dir, "discovery", kDiscoveryProviders);
    const std::string three     = write_config(dir, "three", kThreeModelProviders);
    const std::string mock_backup = write_config(dir, "mock_backup", kMockPlusBackupProviders);
    const std::string retired_subq = write_config(dir, "retired_subq", kRetiredSubqProvider);

    test_provider_pool_runtime_registry();
    test_reply_metadata_propagates(primary);
    test_usage_presence_rendering();
    test_retired_subq_fails_closed(retired_subq);
    /* Snap decision receipt through the pool (firm / escalated / no
     * transport). */
    test_decision_firm_dispatched_to_snap(primary);
    test_decision_half_not_dispatched_as_firm(primary);
    test_decision_no_transport_is_typed(primary);
    test_spread_across_providers(primary);
    test_failover_after_hard_error(primary);
    test_retry_on_rejection(primary);
    test_retry_exhausts_every_model(primary);
    test_model_rejection_keeps_provider(primary);
    test_single_model_oom_keeps_provider(primary);
    test_provider_fatal_retires_provider(primary);
    /* Provider-fatal cases run before the sibling-retry cases: the missing-key
     * case resets the process-wide evidence and asserts it stays false, and
     * the sibling cases after it re-establish a genuine true observation for
     * the final runtime projection. */
    test_provider_fatal_takes_over(mock_backup);
    test_provider_fatal_missing_key_only_retires_that_provider(mock_backup);
    test_no_sibling_evidence_without_success(three);
    test_sibling_retry_after_rejection(three);
    test_sibling_retry_and_in_executor_validator(
        find_fixture("tests/fixtures/provider_pool_model_refusal.json"));
    test_rate_limit_backs_off_without_retirement(three);
    test_context_routing(primary);
    test_preferred_model_within_gates(three, dir);
    test_strict_preferred_model(dir);
    test_lmstudio_cap(primary);
    test_missing_expiry_is_not_expired(primary);
    test_two_models_adapt_independently(primary);
    test_sustained_success_raises(small);
    test_persistence_roundtrip(primary, dir);
    test_bounds(small, primary);
    test_dynamic_discovery(discovery);
    test_determinism(single);

    /* SYN-06 / REQ-30-50: the speculative seam. */
    test_speculative_good_drafter(single);
    test_speculative_degraded_retires(single);
    test_speculative_disabled_matches_legacy(single);
    test_speculative_drafter_failure(single);
    test_speculative_negative_control(single);

    /* R146: ProviderPool dispatch goes through ModelRouter::choose()
     * (hybrid + LEVI gated), advisory default byte-identical winner. */
    test_pool_hybrid_advisory_100_tasks(dir);
    test_sparse_cloud_guard(dir);
    test_pool_hybrid_enforced_quiet_hours(dir);
    test_pool_hybrid_enforced_dev_mode_allows_local(dir);
    test_pool_hybrid_enforced_quarantine_blocks_cloud(dir);
    test_pool_levi_enforcement_quiet_hours(dir);

    /* Runtime projection for the G06 producer: the distinct LLM sites that
     * registered in THIS process and whether a sibling retry was observed. */
    std::cout << "PROVIDER_POOL_RUNTIME {\"llm_sites_via_provider_pool\":"
              << cyber::fleet::ProviderPoolRuntime::registered_llm_site_count()
              << ",\"sibling_retry_verified\":"
              << (cyber::fleet::ProviderPoolRuntime::sibling_retry_verified() ? "true" : "false")
              << "}\n";

    if (g_fail != 0) {
        std::cerr << "\n" << g_fail << " provider-pool check(s) failed\n";
        return 1;
    }
    std::cout << "\nALL PROVIDER POOL TESTS PASSED\n";
    return 0;
}
