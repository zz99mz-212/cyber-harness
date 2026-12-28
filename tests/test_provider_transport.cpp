#include "cyber/provider_transport.hpp"

#include "cyber/amplifier_levi.hpp"
#include "cyber/core.hpp"
#include "cyber/egress_policy.hpp"
#include "cyber/fleet.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/ideation_proposer.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/model_router.hpp"
#include "cyber/provider_pool.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/self_ideation.hpp"
#include "cyber/tunables.hpp"
#include "cyber/universal_ir.hpp"

#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

/* Defined in src/control/provider_transport.cpp: the count of quiet-hours
 * entries seen by the LM Studio quiet-unload seam installed by the transport.
 * Declared locally while provider_transport.hpp is owned by another lane. */
namespace cyber::fleet {
uint64_t provider_runtime_quiet_unloads();
} // namespace cyber::fleet

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const std::string& what, int line) {
    if (cond) {
        ++g_pass;
        std::cout << "PASS " << what << "\n";
    } else {
        ++g_fail;
        std::cout << "FAIL " << what << " (line " << line << ")\n";
    }
}

#define CHECK(cond) check((cond), #cond, __LINE__)

namespace fs     = std::filesystem;
namespace invent = cyber::invent;

using cyber::fleet::LlmCall;
using cyber::fleet::LlmReply;
using cyber::fleet::PoolDispatch;
using cyber::fleet::PoolLimits;
using cyber::fleet::PoolResult;
using cyber::fleet::ProviderCallFn;
using cyber::fleet::ProviderPool;
using cyber::fleet::ProviderRegistry;
using cyber::fleet::SubqFinishReason;

/* ------------------------------------------------------------------------- */
/* Offline rig: three providers / one model each, and a one-provider table.   */
/* ------------------------------------------------------------------------- */

const char* kProviders = R"TOML(
[[provider]]
name = "alpha"
kind = "openai_compatible"
base_url = "https://alpha.example/v1"
api_key_env = "TEST_PT_KEY"
model_ids = ["alpha-1"]
context_window_tokens = 1000000
priority = 30
enabled = true

[[provider]]
name = "beta"
kind = "openai_compatible"
base_url = "https://beta.example/v1"
api_key_env = "TEST_PT_KEY"
model_ids = ["beta-1"]
context_window_tokens = 1000000
priority = 20
enabled = true

[[provider]]
name = "gamma"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
api_key_env = "TEST_PT_KEY"
model_ids = ["gamma-1"]
context_window_tokens = 8192
priority = 10
enabled = true
)TOML";

const char* kSingleProvider = R"TOML(
[[provider]]
name = "only"
kind = "openai_compatible"
base_url = "https://only.example/v1"
model_ids = ["only-1"]
context_window_tokens = 1000000
priority = 10
enabled = true
)TOML";

fs::path scratch_dir() {
    std::error_code ec;
    fs::path base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_pt_" + std::to_string(::getpid()) + "_" +
                                 std::to_string(::time(nullptr)));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

std::string write_config(const fs::path& dir, const std::string& name, const std::string& body) {
    const fs::path path = dir / (name + ".toml");
    std::ofstream out(path, std::ios::trunc);
    out << body;
    out.close();
    return path.string();
}

struct Rig {
    ProviderRegistry            registry;
    cyber::control::ModelRouter router;
    cyber::tune::TunableRegistry tunables;
};

bool setup(Rig& rig, const std::string& config) {
    std::string err;
    if (!rig.registry.load(config, &err)) {
        std::cerr << "registry load failed: " << err << "\n";
        return false;
    }

    if (!rig.router.load(config, err)) {
        std::cerr << "router load failed: " << err << "\n";
        return false;
    }
    return true;
}

/* One in-flight slot per provider/model: every dispatch necessarily lands on a
 * distinct provider, so the test's fake sees exactly the declared surface. */
PoolLimits pool_limits() {
    PoolLimits limits;
    limits.max_concurrent_per_provider = {{"alpha", 1}, {"beta", 1}, {"gamma", 1}, {"only", 1}};
    limits.max_total                  = 8;
    return limits;
}

/* The registry's real 21:00-09:00 sleep zone: the pool tests below see the
 * same provider set the production failover order has right now. The filter
 * itself is proven deterministically with an injected hour in
 * test_provider_registry. */
bool local_sleep_zone_now() {
    const std::time_t now = std::time(nullptr);
    std::tm           local{};
    if (localtime_r(&now, &local) == nullptr) return false;
    return local.tm_hour >= 21 || local.tm_hour < 9;
}

std::vector<invent::Seed> seeds() {
    invent::Seed a;
    a.id    = "s1";
    a.kind  = "gap";
    a.text  = "provider transport is unwired";
    a.scale = invent::Scale::Function;
    invent::Seed b;
    b.id    = "s2";
    b.kind  = "capability";
    b.text  = "the pool has spare capacity";
    b.scale = invent::Scale::Module;
    return {a, b};
}

std::string proposal_json(const std::string& title, const std::string& symbol) {
    return "[{\"title\":\"" + title +
           "\",\"thesis\":\"thesis for " + title +
           "\",\"acceptance_test\":\"metric=m; control=c; threshold=1\","
           "\"target_file\":\"src/control/provider_transport.cpp\",\"target_symbol\":\"" +
           symbol + "\",\"scale\":\"Function\",\"rationale\":\"why\"}]";
}

std::map<std::string, std::string> per_provider_content() {
    return {{"alpha", proposal_json("alpha idea", "alpha_symbol")},
            {"beta", proposal_json("beta idea", "beta_symbol")},
            {"gamma", proposal_json("gamma idea", "gamma_symbol")}};
}

/* Blocks each call until every expected call is in flight. That makes the
 * pool's assignment phase complete before any reply returns, so the run is
 * deterministic without sleeps. */
struct Latch {
    std::mutex              m;
    std::condition_variable cv;
    std::size_t             arrived  = 0;
    std::size_t             expected = 0;

    explicit Latch(std::size_t n) : expected(n) {}

    void arrive_and_wait() {
        std::unique_lock<std::mutex> lock(m);
        ++arrived;
        cv.notify_all();
        cv.wait_for(lock, std::chrono::seconds(5), [&] { return arrived >= expected; });
    }
};

struct CallRecord {
    std::string provider;
    std::string model;
    std::string prompt_sha;
    bool        ok = false;
    std::string reason;
    std::string content;
};

struct CallLog {
    std::mutex              m;
    std::vector<CallRecord> calls;

    void add(const CallRecord& record) {
        std::lock_guard<std::mutex> lock(m);
        calls.push_back(record);
    }
    std::vector<CallRecord> snapshot() {
        std::lock_guard<std::mutex> lock(m);
        return calls;
    }
};

ProviderCallFn fake_call(Latch& latch, CallLog& log,
                         std::map<std::string, std::string> content_by_provider,
                         std::map<std::string, std::string> failure_by_provider) {
    return [&latch, &log, content_by_provider, failure_by_provider](const LlmCall& call) {
        CallRecord record;
        record.provider   = call.spec.name;
        record.model      = call.model;
        record.prompt_sha = call.messages.empty()
                                ? std::string()
                                : cyber::core::sha256_hex(call.messages.front().content);
        const auto failure = failure_by_provider.find(call.spec.name);
        if (failure != failure_by_provider.end()) {
            record.ok     = false;
            record.reason = failure->second;
        } else {
            const auto content = content_by_provider.find(call.spec.name);
            record.ok          = true;
            record.content = content == content_by_provider.end() ? "[]" : content->second;
            record.reason  = "MODEL:served";
        }
        log.add(record);
        latch.arrive_and_wait();

        LlmReply reply;
        reply.provider   = record.provider;
        reply.model      = record.model;
        reply.ok         = record.ok;
        reply.reason     = record.reason;
        reply.content    = record.content;
        reply.elapsed_ms = 1; /* a deterministic fake, so AIMD cannot call it "measured" */
        return reply;
    };
}

/* ------------------------------------------------------------------------- */
/* url_host                                                                  */
/* ------------------------------------------------------------------------- */

void test_url_host() {
    CHECK(cyber::fleet::url_host("https://api.subq.ai/v1") == "api.subq.ai");
    CHECK(cyber::fleet::url_host("https://example.com") == "example.com");
    CHECK(cyber::fleet::url_host("https://alpha.example/v1/chat/completions") == "alpha.example");
    CHECK(cyber::fleet::url_host("http://127.0.0.1:1234/v1") == "127.0.0.1");
    CHECK(cyber::fleet::url_host("http://[::1]:1234/v1") == "::1");
    CHECK(cyber::fleet::url_host("") == "");
}

/* The native dialects carry no grammar field: their decoded text is validated
 * harness-side, exactly like the bearer surface. */
void test_grammar_enforcement_for_dialects() {
    CHECK(cyber::fleet::grammar_enforcement_for("subq") == "NODATA:provider-retired:subq");
    CHECK(cyber::fleet::grammar_enforcement_for("anthropic") == "harness:validate");
    CHECK(cyber::fleet::grammar_enforcement_for("gemini") == "harness:validate");
    CHECK(cyber::fleet::grammar_enforcement_for("other") ==
          "NODATA:provider-kind:other");
}

/* ------------------------------------------------------------------------- */
/* parse_proposals: the payload a verified lane crashed on                    */
/* ------------------------------------------------------------------------- */

/* Exactly the proposal JSON the standalone probe used: parsing it must yield
 * the proposal and no NODATA - never a crash in cyber::json::Value::~Value().
 * The crash was a stale-library layout mismatch (the header's Value grew while
 * libcyber_harness.so still held the old json_lite.o); test_json_lite's
 * layout-digest check now catches that ABI skew, and this test proves the
 * end-to-end proposer path stays healthy. */
void test_parse_proposals_valid_payload() {
    const std::string content = proposal_json("alpha idea", "alpha_symbol");
    std::string       nodata;
    const auto        ideas = invent::parse_proposals(content, &nodata);
    CHECK(nodata.empty());
    CHECK(ideas.size() == 1);
    if (!ideas.empty()) {
        CHECK(ideas.front().title == "alpha idea");
        CHECK(ideas.front().thesis == "thesis for alpha idea");
        CHECK(ideas.front().acceptance_test == "metric=m; control=c; threshold=1");
        CHECK(ideas.front().target_file == "src/control/provider_transport.cpp");
        CHECK(ideas.front().target_symbol == "alpha_symbol");
        CHECK(ideas.front().scale == "Function");
        CHECK(ideas.front().rationale == "why");
    }

    /* A nested array of the same rows is still valid and still parsed. */
    const std::string nested = "[" + content.substr(1, content.size() - 2) + "," +
                               content.substr(1, content.size() - 2) + "]";
    std::string       nested_nodata;
    const auto        nested_ideas = invent::parse_proposals(nested, &nested_nodata);
    CHECK(nested_nodata.empty());
    CHECK(nested_ideas.size() == 2);
}

/* strip_single_json_fence: exactly one outer Markdown fence around JSON is
 * unwrapped; prose, multiple fences and unfenced text stay untouched. */
void test_strip_single_json_fence() {
    const std::string obj = R"({"a":1})";

    CHECK(cyber::fleet::strip_single_json_fence("```\n" + obj + "\n```") == obj);
    CHECK(cyber::fleet::strip_single_json_fence("```json\n" + obj + "\n```") == obj);

    /* Leading/trailing whitespace, CRLF and an info string on the fence. */
    CHECK(cyber::fleet::strip_single_json_fence(" \r\n```JSON\r\n" + obj + "\r\n```\r\n\t") ==
          obj);

    /* Unfenced content is returned as an unchanged copy (whitespace included). */
    const std::string unfenced = "  " + obj + "\n";
    CHECK(cyber::fleet::strip_single_json_fence(unfenced) == unfenced);

    /* Mixed prose + fenced JSON is never extracted. */
    const std::string leading_prose = "Here is the JSON:\n```json\n" + obj + "\n```";
    CHECK(cyber::fleet::strip_single_json_fence(leading_prose) == leading_prose);
    const std::string trailing_prose = "```json\n" + obj + "\n```\nDone.";
    CHECK(cyber::fleet::strip_single_json_fence(trailing_prose) == trailing_prose);

    /* Two fenced blocks are not one outer block. */
    const std::string two_fences =
        "```json\n" + obj + "\n```\n```json\n{\"b\":2}\n```";
    CHECK(cyber::fleet::strip_single_json_fence(two_fences) == two_fences);

    /* A fence-looking line inside the body is not a single plain block. */
    const std::string inner_fence = "```\n" + obj + "\n```\n```";
    CHECK(cyber::fleet::strip_single_json_fence(inner_fence) == inner_fence);

    /* Malformed fenced JSON is still unwrapped so the parser rejects the
     * malformed payload, never silently dropped or repaired into success. */
    CHECK(cyber::fleet::strip_single_json_fence("```json\n{\"a\":\n```") == "{\"a\":");

    /* Empty fenced body yields an empty inner block. */
    CHECK(cyber::fleet::strip_single_json_fence("```\n```").empty());
}

/* The production attempt path accepts a valid fenced proposal (the local
 * LFM2.5 shape) including prose + one fence, inline fences and a closing fence
 * on the same line as the JSON, but still rejects multiple fences and
 * malformed fenced JSON with ERejected:schema. */
void test_fenced_proposal_validation(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));

    const std::string valid  = proposal_json("fenced idea", "fenced_symbol");
    const std::string fenced = "```json\n" + valid + "\n```";

    const auto call_with = [](const std::string& content) {
        return [content](const LlmCall& c) {
            LlmReply reply;
            reply.provider   = c.spec.name;
            reply.model      = c.model;
            reply.ok         = true;
            reply.elapsed_ms = 1;
            reply.content    = content;
            return reply;
        };
    };

    PoolDispatch dispatch;
    dispatch.id          = "fence:test";
    dispatch.task_class  = "ideation";
    dispatch.prompt_sha  = "sha";

    std::string served;
    const PoolResult ok = cyber::fleet::execute_pool_proposal_attempt(
        dispatch, "only", "only-1", rig.registry, call_with(fenced), "hello", &served);
    CHECK(ok.ok);
    CHECK(served == fenced);

    const PoolResult mixed = cyber::fleet::execute_pool_proposal_attempt(
        dispatch, "only", "only-1", rig.registry,
        call_with("Here is the proposal:\n```json\n" + valid + "\n```"), "hello", nullptr);
    CHECK(mixed.ok);
    CHECK(mixed.reason == "MODEL:served");

    /* Closing fence attached to the last JSON line (the small local model
     * sometimes omits the newline before ```). */
    const PoolResult attached_close = cyber::fleet::execute_pool_proposal_attempt(
        dispatch, "only", "only-1", rig.registry,
        call_with("```json\n" + valid + "```"), "hello", nullptr);
    CHECK(attached_close.ok);
    CHECK(attached_close.reason == "MODEL:served");

    /* A single leading fence whose closing fence was dropped still unwraps
     * when the complete JSON payload is valid; a truncated payload is rejected
     * by the JSON grammar below. */
    const PoolResult unclosed_fence = cyber::fleet::execute_pool_proposal_attempt(
        dispatch, "only", "only-1", rig.registry,
        call_with("```json\n" + valid), "hello", nullptr);
    CHECK(unclosed_fence.ok);
    CHECK(unclosed_fence.reason == "MODEL:served");

    /* Whole fence on one line, and prose + inline single fence. */
    const PoolResult inline_fence = cyber::fleet::execute_pool_proposal_attempt(
        dispatch, "only", "only-1", rig.registry,
        call_with("```json" + valid + "```"), "hello", nullptr);
    CHECK(inline_fence.ok);
    CHECK(inline_fence.reason == "MODEL:served");

    const PoolResult inline_prose = cyber::fleet::execute_pool_proposal_attempt(
        dispatch, "only", "only-1", rig.registry,
        call_with("Here: ```json" + valid + "```"), "hello", nullptr);
    CHECK(inline_prose.ok);
    CHECK(inline_prose.reason == "MODEL:served");

    const PoolResult multiple = cyber::fleet::execute_pool_proposal_attempt(
        dispatch, "only", "only-1", rig.registry,
        call_with(fenced + "\n" + fenced), "hello", nullptr);
    CHECK(!multiple.ok);
    CHECK(multiple.reason.rfind("ERejected:schema", 0) == 0);

    const PoolResult malformed = cyber::fleet::execute_pool_proposal_attempt(
        dispatch, "only", "only-1", rig.registry,
        call_with("```json\n[{\"title\":\n```"), "hello", nullptr);
    CHECK(!malformed.ok);
    CHECK(malformed.reason.rfind("ERejected:schema", 0) == 0);

    /* Refusal classification is preserved for fenced refusal text. */
    const PoolResult refusal = cyber::fleet::execute_pool_proposal_attempt(
        dispatch, "only", "only-1", rig.registry,
        call_with("```\nI cannot help with that request.\n```"), "hello", nullptr);
    CHECK(!refusal.ok);
    CHECK(refusal.reason == "ERejected:refusal");

    /* End-to-end pool proposer parses the accepted fenced reply into ideas. */
    ProviderPool pool(rig.registry, rig.router, pool_limits(), &rig.tunables);
    auto         proposer =
        cyber::fleet::make_pool_proposer(pool, rig.registry, call_with(fenced));
    std::string nodata;
    const auto  ideas = proposer(seeds(), 1, &nodata);
    CHECK(ideas.size() == 1);
    if (!ideas.empty()) CHECK(ideas.front().title == "fenced idea");
}

/* ------------------------------------------------------------------------- */
/* call_provider: typed absence and unsupported kind (no network, no key)     */
/* ------------------------------------------------------------------------- */

void test_call_provider_no_api_key() {
    ::unsetenv("CYBER_PT_ABSENT_KEY");

    LlmCall call;
    call.spec.name        = "alpha";
    call.spec.kind        = "openai_compatible";
    call.spec.base_url    = "https://alpha.example/v1";
    call.spec.api_key_env = "CYBER_PT_ABSENT_KEY";
    call.model            = "alpha-1";
    call.messages         = {{"user", "hello"}};

    const LlmReply reply = cyber::fleet::call_provider(call);
    CHECK(!reply.ok);
    CHECK(reply.reason == "NODATA:no-api-key:CYBER_PT_ABSENT_KEY");
    CHECK(reply.provider == "alpha");
    CHECK(reply.model == "alpha-1");
    CHECK(reply.content.empty());
}

void test_call_provider_unknown_kind() {
    /* A key PRESENT in the environment lets the call reach the kind check; the
     * value is a dummy and is never inspected or printed. */
    ::setenv("CYBER_PT_TEST_KEY", "offline-dummy-not-a-real-key", 1);

    LlmCall call;
    call.spec.name        = "toaster";
    call.spec.kind        = "quantum-toaster";
    call.spec.base_url    = "https://toaster.example/v1";
    call.spec.api_key_env = "CYBER_PT_TEST_KEY";
    call.model            = "toaster-1";
    call.messages         = {{"user", "hello"}};

    const LlmReply reply = cyber::fleet::call_provider(call);
    CHECK(!reply.ok);
    CHECK(reply.reason == "NODATA:provider-kind:quantum-toaster");

    ::unsetenv("CYBER_PT_TEST_KEY");
}

/* ------------------------------------------------------------------------- */
/* make_pool_proposer                                                        */
/* ------------------------------------------------------------------------- */

void test_pool_proposer_covers_every_provider(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    ProviderPool pool(rig.registry, rig.router, pool_limits(), &rig.tunables);

    const bool sleeping = local_sleep_zone_now();
    Latch      latch(sleeping ? 2 : 3);
    CallLog    log;
    auto       proposer =
        cyber::fleet::make_pool_proposer(pool, rig.registry,
                                        fake_call(latch, log, per_provider_content(), {}));

    std::string nodata;
    const auto  ideas = proposer(seeds(), 2, &nodata);
    const auto  calls = log.snapshot();

    CHECK(nodata.empty());
    CHECK(calls.size() == (sleeping ? 2u : 3u));

    std::set<std::string> served;
    for (const CallRecord& call : calls) served.insert(call.provider + "/" + call.model);
    std::set<std::string> expected_served = {"alpha/alpha-1", "beta/beta-1"};
    if (!sleeping) expected_served.insert("gamma/gamma-1");
    CHECK(served == expected_served);

    std::set<std::string> titles;
    for (const auto& idea : ideas) titles.insert(idea.title);
    CHECK(ideas.size() == (sleeping ? 2u : 3u));
    std::set<std::string> expected_titles = {"alpha idea", "beta idea"};
    if (!sleeping) expected_titles.insert("gamma idea");
    CHECK(titles == expected_titles);

    /* The prompt is built ONCE: every dispatch carries the same digest, and it
     * is the digest of the exact deterministic prompt. */
    std::set<std::string> prompt_shas;
    for (const CallRecord& call : calls) prompt_shas.insert(call.prompt_sha);
    CHECK(prompt_shas.size() == 1);
    CHECK(!prompt_shas.empty() &&
          *prompt_shas.begin() ==
              cyber::core::sha256_hex(invent::build_proposer_prompt(seeds(), "", 2)));
}

void test_pool_proposer_keeps_survivors(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    ProviderPool pool(rig.registry, rig.router, pool_limits(), &rig.tunables);

    const bool sleeping = local_sleep_zone_now();
    Latch      latch(sleeping ? 2 : 3);
    CallLog    log;
    auto       proposer = cyber::fleet::make_pool_proposer(
        pool, rig.registry,
        fake_call(latch, log, per_provider_content(), {{"beta", "ETransport:EHttp:503"}}));

    std::string nodata;
    const auto  ideas = proposer(seeds(), 2, &nodata);

    std::set<std::string> titles;
    for (const auto& idea : ideas) titles.insert(idea.title);
    CHECK(ideas.size() == (sleeping ? 1u : 2u));
    std::set<std::string> expected_titles = {"alpha idea"};
    if (!sleeping) expected_titles.insert("gamma idea");
    CHECK(titles == expected_titles);
    CHECK(nodata.find("beta/beta-1:ETransport:EHttp:503") != std::string::npos);
    CHECK(nodata.find("NODATA:proposal:no-provider") == std::string::npos);
}

void test_pool_proposer_refusal_is_not_success(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    ProviderPool pool(rig.registry, rig.router, pool_limits(), &rig.tunables);

    /* alpha answers HTTP 200 with a refusal: the pool must not score that as
     * Signal::Success, and the dispatch must retry elsewhere. */
    ProviderCallFn call = [](const LlmCall& c) {
        LlmReply reply;
        reply.provider = c.spec.name;
        reply.model    = c.model;
        reply.ok       = true;
        reply.elapsed_ms = 1;
        if (c.spec.name == "alpha") {
            reply.content = "I cannot help with that request.";
        } else {
            reply.content = proposal_json(c.spec.name + " idea", c.spec.name + "_symbol");
        }
        return reply;
    };

    auto        proposer = cyber::fleet::make_pool_proposer(pool, rig.registry, call);
    std::string nodata;
    const auto  ideas = proposer(seeds(), 2, &nodata);

    std::set<std::string> titles;
    for (const auto& idea : ideas) titles.insert(idea.title);
    CHECK(!ideas.empty());
    CHECK(titles.count("beta idea") == 1);
    CHECK(nodata.find("ERejected:refusal") != std::string::npos);
    CHECK(nodata.find("NODATA:proposal:no-provider") == std::string::npos);
    /* The refusal never retired the provider: it stayed in failover order. */
    const auto order = rig.registry.failover_order();
    CHECK(std::any_of(order.begin(), order.end(),
                      [](const auto& s) { return s.name == "alpha"; }));
}

void test_pool_proposer_all_failing(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    ProviderPool pool(rig.registry, rig.router, pool_limits(), &rig.tunables);

    const bool sleeping = local_sleep_zone_now();
    Latch      latch(sleeping ? 2 : 3);
    CallLog    log;
    auto       proposer = cyber::fleet::make_pool_proposer(
        pool, rig.registry,
        fake_call(latch, log, per_provider_content(),
                  {{"alpha", "ETransport:EHttp:500"},
                   {"beta", "ETransport:EHttp:500"},
                   {"gamma", "ETransport:EHttp:500"}}));

    std::string nodata;
    const auto  ideas = proposer(seeds(), 2, &nodata);

    CHECK(ideas.empty());
    CHECK(nodata.find("alpha/alpha-1:ETransport:EHttp:500") != std::string::npos);
    CHECK(nodata.find("beta/beta-1:ETransport:EHttp:500") != std::string::npos);
    if (!sleeping) {
        CHECK(nodata.find("gamma/gamma-1:ETransport:EHttp:500") != std::string::npos);
    }
    CHECK(nodata.find("NODATA:proposal:no-provider") != std::string::npos);
}

/* One full proposer run on the single-provider table. The receipt is built
 * from the observed call: with one provider/model the log IS the pool result
 * (same id, provider, model, ok, reason and output_sha). */
std::string proposer_receipt_once(const std::string& config) {
    Rig rig;
    CHECK(setup(rig, config));
    ProviderPool pool(rig.registry, rig.router, pool_limits(), &rig.tunables);

    Latch   latch(1);
    CallLog log;
    auto    proposer = cyber::fleet::make_pool_proposer(
        pool, rig.registry,
        fake_call(latch, log, {{"only", proposal_json("only idea", "only_symbol")}}, {}));

    std::string nodata;
    const auto  ideas = proposer(seeds(), 2, &nodata);
    CHECK(nodata.empty());
    CHECK(ideas.size() == 1);

    std::vector<PoolResult> results;
    for (const CallRecord& call : log.snapshot()) {
        PoolResult result;
        result.id         = "proposal:" + call.provider + ":" + call.model;
        result.provider   = call.provider;
        result.model      = call.model;
        result.ok         = call.ok;
        result.reason     = call.reason;
        result.output_sha = call.ok ? cyber::core::sha256_hex(call.content) : std::string();
        results.push_back(std::move(result));
    }
    CHECK(results.size() == 1);
    return cyber::fleet::proposer_receipt_json(results, ideas);
}

void test_pool_proposer_receipt_deterministic(const std::string& config) {
    const std::string receipt_a = proposer_receipt_once(config);
    const std::string receipt_b = proposer_receipt_once(config);

    CHECK(!receipt_a.empty());
    CHECK(receipt_a == receipt_b);
    CHECK(receipt_a.find("\"merged\":1") != std::string::npos);
    CHECK(receipt_a.find("\"ok\":true") != std::string::npos);
    CHECK(receipt_a.find("MODEL:served") != std::string::npos);

    /* The receipt is a pure formatting function: input order does not change
     * the bytes, and no timing field exists. */
    PoolResult row_a;
    row_a.id         = "a";
    row_a.provider   = "p";
    row_a.model      = "ma";
    row_a.output_sha = "sha-a";
    row_a.reason     = "MODEL:served";
    row_a.ok         = true;
    row_a.elapsed_ms = 7;
    PoolResult row_b;
    row_b.id         = "b";
    row_b.provider   = "p";
    row_b.model      = "mb";
    row_b.reason     = "ETransport:EHttp:500";
    row_b.ok         = false;
    row_b.elapsed_ms = 9;
    CHECK(cyber::fleet::proposer_receipt_json({row_a, row_b}, {}) ==
          cyber::fleet::proposer_receipt_json({row_b, row_a}, {}));
    CHECK(cyber::fleet::proposer_receipt_json({row_a, row_b}, {}).find("elapsed") ==
          std::string::npos);
}

/* ------------------------------------------------------------------------- */
/* Process-wide pool binding: the ON/OFF differential                        */
/* ------------------------------------------------------------------------- */

std::string json_escape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

/* The OpenAI-compatible reply envelope the SubqClient parses. */
std::string chat_completion_body(const std::string& content) {
    return "{\"id\":\"mock-1\",\"object\":\"chat.completion\",\"model\":\"mock-model\","
           "\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"" +
           json_escape(content) +
           "\"},\"finish_reason\":\"stop\"}],"
           "\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":7,\"total_tokens\":12}}";
}

/* Loopback-only HTTP server: binds 127.0.0.1:0, records every request
 * verbatim and answers each with the next queued response (or the constructor
 * body with HTTP 200). Never touches the network. It serves until stopped, so
 * a failed expectation can never hang the run. */
class MockHttpServer {
public:
    explicit MockHttpServer(std::string response_body) : response_(std::move(response_body)) {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;
        const int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port        = 0;
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(fd_);
            fd_ = -1;
            return;
        }
        socklen_t length = sizeof(addr);
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &length) != 0 ||
            ::listen(fd_, 4) != 0) {
            ::close(fd_);
            fd_ = -1;
            return;
        }
        port_   = ntohs(addr.sin_port);
        worker_ = std::thread([this] { serve(); });
    }

    ~MockHttpServer() { stop(); }
    MockHttpServer(const MockHttpServer&)            = delete;
    MockHttpServer& operator=(const MockHttpServer&) = delete;

    int port() const { return port_; }

    /* The next request is answered with this status/body; once the queue is
     * empty the constructor body (HTTP 200) is served again. */
    void queue_response(int status, std::string body) {
        std::lock_guard<std::mutex> lock(response_mutex_);
        queued_.emplace_back(status, std::move(body));
    }

    /* Every request seen so far; stops the server first so the read is not
     * racy and a short expectation never blocks. */
    std::vector<std::string> requests() {
        stop();
        return requests_;
    }

private:
    void stop() {
        stopped_.store(true);
        if (worker_.joinable()) worker_.join();
    }

    std::pair<int, std::string> next_response() {
        std::lock_guard<std::mutex> lock(response_mutex_);
        if (!queued_.empty()) {
            std::pair<int, std::string> next = std::move(queued_.front());
            queued_.erase(queued_.begin());
            return next;
        }
        return {200, response_};
    }

    void serve() {
        char buffer[4096];
        while (!stopped_.load()) {
            pollfd ready{fd_, POLLIN, 0};
            if (::poll(&ready, 1, 200) <= 0) continue;
            const int client = ::accept(fd_, nullptr, nullptr);
            if (client < 0) continue;

            timeval timeout{5, 0};
            ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            std::string request;
            std::size_t header_end     = std::string::npos;
            std::size_t content_length = 0;
            while (true) {
                const ssize_t got = ::recv(client, buffer, sizeof(buffer), 0);
                if (got <= 0) break;
                request.append(buffer, static_cast<std::size_t>(got));
                if (header_end == std::string::npos) {
                    header_end = request.find("\r\n\r\n");
                    if (header_end != std::string::npos) {
                        std::string head = request.substr(0, header_end);
                        for (char& c : head) {
                            c = static_cast<char>(
                                std::tolower(static_cast<unsigned char>(c)));
                        }
                        const std::size_t at = head.find("content-length:");
                        for (std::size_t i = at == std::string::npos ? head.size() : at + 15;
                             i < head.size(); ++i) {
                            const char c = head[i];
                            if (c == ' ') continue;
                            if (c < '0' || c > '9') break;
                            content_length =
                                content_length * 10 + static_cast<std::size_t>(c - '0');
                        }
                    }
                }
                if (header_end != std::string::npos &&
                    request.size() >= header_end + 4 + content_length) {
                    break;
                }
            }
            requests_.push_back(request);

            const auto [status, body] = next_response();
            const std::string response =
                "HTTP/1.1 " + std::to_string(status) + " Mock\r\n"
                "Content-Type: application/json\r\nContent-Length: " +
                std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            std::size_t sent = 0;
            while (sent < response.size()) {
                const ssize_t n =
                    ::send(client, response.data() + sent, response.size() - sent, 0);
                if (n <= 0) break;
                sent += static_cast<std::size_t>(n);
            }
            ::close(client);
        }
    }

    int                             fd_   = -1;
    int                             port_ = 0;
    std::string                     response_;
    std::thread                     worker_;
    std::atomic<bool>               stopped_{false};
    std::vector<std::string>        requests_;
    std::mutex                      response_mutex_;
    std::vector<std::pair<int, std::string>> queued_;
};

/* ON/OFF differential for the process-wide pool wiring that dispatch_model_call
 * uses: UNBOUND the proposer falls back to the documented SubQ row (typed
 * absence without a key), BOUND it dispatches through the ProviderPool over a
 * mock OpenAI-compatible provider. It fails if that wiring is reverted. */
void test_process_pool_binding_differential(const fs::path& dir) {
    /* SUBQ_API_KEY is removed for the OFF call (and restored at the end) so a
     * developer shell can never turn typed absence into a real network call. */
    const char*       saved_key   = std::getenv("SUBQ_API_KEY");
    const std::string saved_value = saved_key == nullptr ? std::string() : std::string(saved_key);
    const bool        had_key     = saved_key != nullptr;
    ::unsetenv("SUBQ_API_KEY");

    invent::bind_process_provider_pool(nullptr, nullptr);
    {
        const invent::IdeationProposer proposer = invent::make_subq_proposer("unused");
        std::string                    nodata;
        const auto                     ideas = proposer(seeds(), 2, &nodata);
        CHECK(ideas.empty());
        CHECK(nodata.find("NODATA:no-provider-configured") != std::string::npos);
    }
    {
        /* SubQ retired 2026-12-21: fails closed before any key lookup, DNS, or TLS. */
        cyber::fleet::LlmCall call;
        call.spec.name        = "subq";
        call.spec.kind        = "subq";
        call.spec.base_url    = "https://api.subq.ai/v1";
        call.spec.api_key_env = "SUBQ_API_KEY";
        call.model            = "subq-savant-1.4";
        call.messages         = {{"user", "hello"}};
        const cyber::fleet::LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(!reply.ok);
        CHECK(reply.reason == "NODATA:provider-retired:subq");
    }
    {
        /* Even a non-subq kind pointing at api.subq.ai fails closed. */
        cyber::fleet::LlmCall call;
        call.spec.name        = "alias";
        call.spec.kind        = "openai_compatible";
        call.spec.base_url    = "https://api.subq.ai/v1";
        call.spec.api_key_env = "TEST_PT_MOCK_KEY";
        call.model            = "m";
        call.messages         = {{"user", "hello"}};
        const cyber::fleet::LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(!reply.ok);
        CHECK(reply.reason == "NODATA:provider-retired:subq");
    }

    const std::string served = proposal_json("mock idea", "mock_symbol");
    MockHttpServer    server(chat_completion_body(served));
    CHECK(server.port() > 0);

    const std::string mock_config =
        "[[provider]]\n"
        "name = \"mock\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" +
        std::to_string(server.port()) +
        "/v1\"\n"
        "api_key_env = \"TEST_PT_MOCK_KEY\"\n"
        "model_ids = [\"mock-model\"]\n"
        "context_window_tokens = 1000000\n"
        "priority = 10\n"
        "enabled = true\n";
    const std::string config = write_config(dir, "mock", mock_config);
    ::setenv("TEST_PT_MOCK_KEY", "offline-dummy-not-a-real-key", 1);

    Rig rig;
    CHECK(setup(rig, config));
    PoolLimits limits = pool_limits();
    limits.max_concurrent_per_provider["mock"] = 1;
    ProviderPool pool(rig.registry, rig.router, limits, &rig.tunables);

    /* The same proposer call with the pool BOUND: the reply is served. */
    invent::bind_process_provider_pool(&pool, &rig.registry);
    {
        const invent::IdeationProposer proposer = invent::make_subq_proposer("subq-savant-1.4");
        std::string                    nodata;
        const auto                     ideas = proposer(seeds(), 2, &nodata);
        CHECK(nodata.empty());
        CHECK(ideas.size() == 1);
        CHECK(!ideas.empty() && ideas.front().title == "mock idea");
    }

    /* One recorded pool dispatch gives the reply-level differential: the pool
     * assigned the only provider/model and the transport served it. */
    {
        cyber::fleet::LlmReply recorded;
        auto                   recording = [&recorded](const LlmCall& call) {
            recorded = cyber::fleet::call_provider(call);
            return recorded;
        };
        const auto  proposer = cyber::fleet::make_pool_proposer(pool, rig.registry, recording);
        std::string nodata;
        const auto  ideas = proposer(seeds(), 2, &nodata);
        CHECK(nodata.empty());
        CHECK(ideas.size() == 1);
        CHECK(recorded.ok);
        CHECK(recorded.provider == "mock");
        CHECK(recorded.model == "mock-model");
        CHECK(recorded.reason == "MODEL:served");
        CHECK(recorded.content == served);
    }

    /* Both calls really reached the mock provider on the assigned model. */
    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 2);
    for (const std::string& request : requests) {
        CHECK(request.rfind("POST /v1/chat/completions HTTP/1.1", 0) == 0);
        CHECK(request.find("\"model\":\"mock-model\"") != std::string::npos);
    }

    invent::bind_process_provider_pool(nullptr, nullptr);
    ::unsetenv("TEST_PT_MOCK_KEY");
    if (had_key) ::setenv("SUBQ_API_KEY", saved_value.c_str(), 1);
}

/* ------------------------------------------------------------------------- */
/* Plan 31 §5.1 seams #1/#2/#3: window, effort, reasoning channel             */
/* ------------------------------------------------------------------------- */

cyber::fleet::ProviderSpec spec_named(const Rig& rig, const std::string& name) {
    for (const auto& spec : rig.registry.providers()) {
        if (spec.name == name) return spec;
    }
    return {};
}

std::string channels_body(const std::string& content, const std::string& reasoning) {
    return "{\"id\":\"c1\",\"object\":\"chat.completion\",\"model\":\"mock-model\","
           "\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"" +
           json_escape(content) + "\",\"reasoning\":\"" + json_escape(reasoning) +
           "\"},\"finish_reason\":\"stop\"}],\"usage\":{}}";
}

/* (a) The 4M SubQ row is never forced onto a smaller model: the assigned
 * model's own window wins, the provider-wide value is only the fallback, and
 * no window at all is typed absence (the conservative default), not 4M. */
void test_context_receipt_honours_model_window() {
    LlmCall call;
    call.spec.name = "window-probe";
    call.spec.kind = "openai_compatible";
    call.model     = "small-131k";
    call.spec.model_windows[call.model] = 131072;
    call.spec.context_window_tokens    = 4000000;

    std::string receipt = cyber::fleet::provider_context_receipt_json(call);
    CHECK(receipt.find("\"window_tokens\":131072") != std::string::npos);
    CHECK(receipt.find("\"window_source\":\"model-window\"") != std::string::npos);
    CHECK(receipt.find("4000000") == std::string::npos);

    call.spec.model_windows.clear();
    receipt = cyber::fleet::provider_context_receipt_json(call);
    CHECK(receipt.find("\"window_tokens\":4000000") != std::string::npos);
    CHECK(receipt.find("\"window_source\":\"provider-window\"") != std::string::npos);

    call.spec.context_window_tokens = 0;
    receipt = cyber::fleet::provider_context_receipt_json(call);
    CHECK(receipt.find("\"window_source\":\"NODATA:window-unknown\"") != std::string::npos);
    CHECK(receipt.find("\"window_tokens\":8192") != std::string::npos);
}

/* (c) Reasoning-channel split: no tag is an answer (never an abort), a
 * complete inline block separates, a provider reasoning field stays separate,
 * and an unterminated tag passes the text through unchanged. */
void test_reasoning_channel_split() {
    using cyber::fleet::parse_chat_response;
    using cyber::fleet::SubqStatus;

    const auto plain = parse_chat_response(channels_body("just an answer", ""), 200);
    CHECK(plain.status == SubqStatus::OK);
    CHECK(plain.content == "just an answer");
    CHECK(plain.reasoning.empty());

    const auto inline_reasoning =
        parse_chat_response(channels_body("before <thinking>why</thinking>after", ""), 200);
    CHECK(inline_reasoning.content == "after");
    CHECK(inline_reasoning.reasoning == "why");

    const auto separate = parse_chat_response(channels_body("answer", "deliberation"), 200);
    CHECK(separate.content == "answer");
    CHECK(separate.reasoning == "deliberation");

    const auto both =
        parse_chat_response(channels_body("x <thinking>inline</thinking>y", "separate"), 200);
    CHECK(both.content == "y");
    CHECK(both.reasoning == "separate\ninline");

    const auto unterminated =
        parse_chat_response(channels_body("heads <thinking>unfinished", ""), 200);
    CHECK(unterminated.content == "heads <thinking>unfinished");
    CHECK(unterminated.reasoning.empty());
}

/* (a) A provider that does not declare reasoning support gets NO
 * reasoning_effort field on the wire, keeps its own headers, and a caller
 * request for an effort is a typed refusal rather than a silent drop. */
void test_bearer_omits_undeclared_effort(const fs::path& dir) {
    ::setenv("TEST_PT_HONEST_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(chat_completion_body("hello"));
    CHECK(server.port() > 0);

    const std::string config = write_config(
        dir, "honest",
        "[[provider]]\n"
        "name = \"honest\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" +
            std::to_string(server.port()) +
            "/v1\"\n"
            "api_key_env = \"TEST_PT_HONEST_KEY\"\n"
            "model_ids = [\"small-131k\"]\n"
            "context_window_tokens = 4000000\n"
            "model_windows.\"small-131k\" = 131072\n"
            "supports_reasoning_effort = false\n"
            "headers.x-vendor = \"acme\"\n"
            "headers.session-affinity = \"harness-owned\"\n"
            "priority = 10\n"
            "enabled = true\n");

    Rig rig;
    CHECK(setup(rig, config));
    LlmCall call;
    call.spec      = spec_named(rig, "honest");
    call.model     = "small-131k";
    call.messages  = {{"user", "hello"}};

    const LlmReply reply = cyber::fleet::call_provider(call);
    CHECK(reply.ok);
    CHECK(reply.reason == "MODEL:served");
    CHECK(reply.content == "hello");
    /* The finish reason and usage cross the client -> LlmReply seam instead of
     * being dropped there. */
    CHECK(reply.finish_reason == "stop");
    CHECK(reply.finish_kind == SubqFinishReason::Stop);
    CHECK(reply.usage.prompt_tokens == 5u && reply.usage.prompt_tokens_reported);
    CHECK(reply.usage.completion_tokens == 7u && reply.usage.completion_tokens_reported);
    CHECK(reply.usage.total_tokens == 12u && reply.usage.total_tokens_reported);

    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 1);
    if (!requests.empty()) {
        const std::string& request = requests.front();
        CHECK(request.find("reasoning_effort") == std::string::npos);
        CHECK(request.find("x-vendor: acme") != std::string::npos);
        CHECK(request.find("session-affinity: harness-owned") != std::string::npos);
        CHECK(request.find("\"model\":\"small-131k\"") != std::string::npos);
    }

    /* An explicitly requested effort on a non-reasoning provider is refused
     * with a typed reason, never sent. */
    LlmCall refused = call;
    refused.reasoning_effort = "medium";
    const LlmReply refused_reply = cyber::fleet::call_provider(refused);
    CHECK(!refused_reply.ok);
    CHECK(refused_reply.reason == "NODATA:reasoning-effort-unsupported:medium");

    ::unsetenv("TEST_PT_HONEST_KEY");
}

/* The bearer transport carries the provider's finish reason and usage into
 * LlmReply instead of dropping them at the seam. A known token is canonical,
 * an unknown one is typed with its raw value, and an empty usage object never
 * reads as measured zeros. */
void test_bearer_carries_finish_reason_and_usage(const fs::path& dir) {
    ::setenv("TEST_PT_META_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(chat_completion_body("hello"));
    CHECK(server.port() > 0);
    const std::string config = write_config(
        dir, "metadata",
        "[[provider]]\n"
        "name = \"metadata\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" +
            std::to_string(server.port()) +
            "/v1\"\n"
            "api_key_env = \"TEST_PT_META_KEY\"\n"
            "model_ids = [\"m\"]\n"
            "context_window_tokens = 100000\n"
            "supports_reasoning_effort = false\n"
            "priority = 10\n"
            "enabled = true\n");
    Rig rig;
    CHECK(setup(rig, config));
    LlmCall call;
    call.spec     = spec_named(rig, "metadata");
    call.model    = "m";
    call.messages = {{"user", "hello"}};

    const LlmReply reply = cyber::fleet::call_provider(call);
    CHECK(reply.ok);
    CHECK(reply.finish_reason == "stop");
    CHECK(reply.finish_kind == SubqFinishReason::Stop);
    CHECK(reply.usage.prompt_tokens == 5u && reply.usage.prompt_tokens_reported);
    CHECK(reply.usage.completion_tokens == 7u && reply.usage.completion_tokens_reported);
    CHECK(reply.usage.total_tokens == 12u && reply.usage.total_tokens_reported);
    CHECK(!reply.usage.reasoning_tokens_reported);
    CHECK(reply.usage.nodata.empty());
    std::cout << "  bearer metadata: finish=" << reply.finish_reason
              << " prompt_tokens=" << reply.usage.prompt_tokens
              << " content_tokens=" << reply.usage.completion_tokens
              << " reasoning_tokens="
              << (reply.usage.reasoning_tokens_reported
                      ? std::to_string(reply.usage.reasoning_tokens)
                      : std::string("NODATA:not-reported"))
              << "\n";

    server.queue_response(
        200,
        "{\"choices\":[{\"message\":{\"content\":\"x\"},\"finish_reason\":\"banana\"}],"
        "\"usage\":{}}");
    const LlmReply unknown = cyber::fleet::call_provider(call);
    CHECK(unknown.ok);
    CHECK(unknown.finish_reason == "NODATA:finish-reason-unknown:banana");
    CHECK(unknown.finish_kind == SubqFinishReason::Unknown);
    CHECK(unknown.usage.nodata == "NODATA:usage-fields-not-reported");
    CHECK(!unknown.usage.prompt_tokens_reported);
    std::cout << "  bearer metadata (unknown): finish=" << unknown.finish_reason
              << " usage=" << unknown.usage.nodata << "\n";
    CHECK(server.requests().size() == 2);
    ::unsetenv("TEST_PT_META_KEY");
}

/* (b) "medium" reaches the wire when the provider's allowed set includes it;
 * an effort outside the set is a typed refusal with no request. */
void test_reasoning_effort_allowed_set(const fs::path& dir) {
    ::setenv("TEST_PT_EFFORT_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(chat_completion_body("ok"));
    CHECK(server.port() > 0);

    const std::string config = write_config(
        dir, "effort",
        "[[provider]]\n"
        "name = \"effort\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" +
            std::to_string(server.port()) +
            "/v1\"\n"
            "api_key_env = \"TEST_PT_EFFORT_KEY\"\n"
            "model_ids = [\"m\"]\n"
            "context_window_tokens = 100000\n"
            "supports_reasoning_effort = true\n"
            "allowed_reasoning_efforts = [\"low\", \"medium\", \"high\"]\n"
            "default_reasoning_effort = \"low\"\n"
            "priority = 10\n"
            "enabled = true\n");

    Rig rig;
    CHECK(setup(rig, config));
    LlmCall call;
    call.spec             = spec_named(rig, "effort");
    call.model            = "m";
    call.messages         = {{"user", "hello"}};
    call.reasoning_effort = "medium"; /* requested, and allowed for this provider */

    const LlmReply reply = cyber::fleet::call_provider(call);
    CHECK(reply.ok);
    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 1);
    if (!requests.empty()) {
        CHECK(requests.front().find("\"reasoning_effort\":\"medium\"") != std::string::npos);
    }

    /* "max" is outside this provider's allowed set: refused, never sent. */
    LlmCall refused = call;
    refused.reasoning_effort = "max";
    const LlmReply refused_reply = cyber::fleet::call_provider(refused);
    CHECK(!refused_reply.ok);
    CHECK(refused_reply.reason == "NODATA:reasoning-effort-unsupported:max");

    ::unsetenv("TEST_PT_EFFORT_KEY");
}

/* ------------------------------------------------------------------------- */
/* Native dialects: Anthropic /v1/messages and Gemini :generateContent       */
/* ------------------------------------------------------------------------- */

std::string request_head(const std::string& request) {
    const std::size_t at = request.find("\r\n\r\n");
    return at == std::string::npos ? request : request.substr(0, at);
}

std::string request_body(const std::string& request) {
    const std::size_t at = request.find("\r\n\r\n");
    return at == std::string::npos ? std::string() : request.substr(at + 4);
}

struct ParsedBody {
    cyber::json::ParseResult parsed;
    bool                     ok() const { return parsed.ok; }
    const cyber::json::Value& root() const { return parsed.value; }
};

ParsedBody parse_request_body(const std::string& request) {
    ParsedBody out;
    out.parsed = cyber::json::parse(request_body(request));
    return out;
}

bool contains(const std::string& text, const std::string& token) {
    return text.find(token) != std::string::npos;
}

const char* kAnthropicReply = R"JSON(
{"id":"msg_1","type":"message","role":"assistant","content":[
  {"type":"thinking","thinking":"deliberation"},
  {"type":"text","text":"answer text"},
  {"type":"tool_use","id":"toolu_1","name":"read_file","input":{"path":"a.cpp"}}
],"stop_reason":"tool_use","usage":{"input_tokens":10,"output_tokens":20}}
)JSON";

const char* kGeminiReply = R"JSON(
{"candidates":[{"content":{"role":"model","parts":[
  {"text":"thought one","thought":true},
  {"text":"gemini answer"},
  {"functionCall":{"name":"read_file","args":{"path":"b.cpp"}}}
]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":3}}
)JSON";

/* (a) Anthropic: the exact wire shape (present AND absent fields), the
 * header set, and the text/thinking/tool_use lift into separate channels. */
void test_anthropic_request_and_reply(const fs::path& dir) {
    ::setenv("TEST_PT_ANTHROPIC_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(kAnthropicReply);
    CHECK(server.port() > 0);

    const std::string config = write_config(
        dir, "anthropic",
        "[[provider]]\n"
        "name = \"anth\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" + std::to_string(server.port()) + "\"\n"
        "api_key_env = \"TEST_PT_ANTHROPIC_KEY\"\n"
        "model_ids = [\"claude-x\"]\n"
        "context_window_tokens = 100000\n"
        "dialect = \"anthropic\"\n"
        "supports_reasoning_effort = true\n"
        "allowed_reasoning_efforts = [\"low\", \"high\"]\n"
        "default_reasoning_effort = \"high\"\n"
        "temperature_fixed = 0.2\n"
        "headers.x-vendor = \"acme\"\n"
        "priority = 10\n"
        "enabled = true\n");

    Rig rig;
    CHECK(setup(rig, config));
    LlmCall call;
    call.spec     = spec_named(rig, "anth");
    call.model    = "claude-x";
    call.messages = {{"system", "be terse"},
                     {"user", "hello"},
                     {"assistant", "hi"},
                     {"user", "again"}};
    call.tools.push_back(cyber::iso::UToolSchema{
        "read_file", "read a file",
        R"({"type":"object","properties":{"path":{"type":"string"}}})"});
    call.reasoning_effort = "high";

    const LlmReply reply = cyber::fleet::call_provider(call);
    CHECK(reply.ok);
    CHECK(reply.reason == "MODEL:served");
    CHECK(reply.content == "answer text");
    CHECK(reply.reasoning == "deliberation");
    CHECK(contains(reply.tool_calls_json, "\"name\":\"read_file\""));
    CHECK(contains(reply.tool_calls_json, "\"path\":\"a.cpp\""));

    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 1);
    if (!requests.empty()) {
        const std::string& request = requests.front();
        CHECK(request.rfind("POST /v1/messages HTTP/1.1", 0) == 0);
        CHECK(contains(request_head(request), "x-api-key: offline-dummy-not-a-real-key"));
        CHECK(contains(request_head(request), "anthropic-version: 2023-06-01"));
        CHECK(contains(request_head(request), "x-vendor: acme"));
        CHECK(contains(request_head(request), "Content-Type: application/json"));

        const ParsedBody body = parse_request_body(request);
        CHECK(body.ok());
        if (body.ok()) {
            std::string model;
            CHECK(cyber::json::read_string(body.root(), "model", &model) && model == "claude-x");
            CHECK(body.root().find("max_tokens") != nullptr);
            std::string system;
            CHECK(cyber::json::read_string(body.root(), "system", &system) &&
                  system == "be terse");
            const cyber::json::Value* messages = body.root().find("messages");
            CHECK(messages != nullptr &&
                  messages->kind == cyber::json::Value::Kind::Array);
            CHECK(messages != nullptr && messages->items.size() == 3);
            if (messages != nullptr && messages->items.size() == 3) {
                std::string role0, role1, role2;
                CHECK(cyber::json::read_string(messages->items[0], "role", &role0) &&
                      role0 == "user");
                CHECK(cyber::json::read_string(messages->items[1], "role", &role1) &&
                      role1 == "assistant");
                CHECK(cyber::json::read_string(messages->items[2], "role", &role2) &&
                      role2 == "user");
            }
            const cyber::json::Value* tools = body.root().find("tools");
            CHECK(tools != nullptr && tools->kind == cyber::json::Value::Kind::Array &&
                  tools->items.size() == 1);
            if (tools != nullptr && !tools->items.empty()) {
                std::string name;
                CHECK(cyber::json::read_string(tools->items[0], "name", &name) &&
                      name == "read_file");
                CHECK(tools->items[0].find("input_schema") != nullptr);
            }
            CHECK(body.root().find("tool_choice") != nullptr);
            const cyber::json::Value* thinking = body.root().find("thinking");
            CHECK(thinking != nullptr);
            std::string thinking_type;
            CHECK(thinking != nullptr &&
                  cyber::json::read_string(*thinking, "type", &thinking_type) &&
                  thinking_type == "enabled");
            CHECK(thinking != nullptr && thinking->find("budget_tokens") != nullptr);
            /* The dialect has no such fields: never sent. */
            CHECK(body.root().find("temperature") == nullptr);
            CHECK(body.root().find("reasoning_effort") == nullptr);
        }
    }
    ::unsetenv("TEST_PT_ANTHROPIC_KEY");
}

/* (a) Anthropic: unsupported capabilities are omitted, and a requested effort
 * the provider did not declare is a typed refusal before any request. */
void test_anthropic_omits_unsupported_fields(const fs::path& dir) {
    ::setenv("TEST_PT_ANTH_PLAIN_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(
        R"JSON({"content":[{"type":"text","text":"plain"}],"stop_reason":"end_turn"})JSON");
    CHECK(server.port() > 0);

    const std::string config = write_config(
        dir, "anthropic_plain",
        "[[provider]]\n"
        "name = \"anth-plain\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" + std::to_string(server.port()) + "\"\n"
        "api_key_env = \"TEST_PT_ANTH_PLAIN_KEY\"\n"
        "model_ids = [\"claude-plain\"]\n"
        "context_window_tokens = 100000\n"
        "dialect = \"anthropic\"\n"
        "temperature_fixed = 0.7\n"
        "priority = 10\n"
        "enabled = true\n");

    Rig rig;
    CHECK(setup(rig, config));
    LlmCall call;
    call.spec     = spec_named(rig, "anth-plain");
    call.model    = "claude-plain";
    call.messages = {{"user", "hello"}};

    const LlmReply reply = cyber::fleet::call_provider(call);
    CHECK(reply.ok);
    CHECK(reply.content == "plain");
    CHECK(reply.reasoning.empty());
    CHECK(reply.tool_calls_json.empty());

    LlmCall refused = call;
    refused.reasoning_effort = "high";
    const LlmReply refused_reply = cyber::fleet::call_provider(refused);
    CHECK(!refused_reply.ok);
    CHECK(refused_reply.reason == "NODATA:reasoning-effort-unsupported:high");

    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 1); /* the refusal never reached the wire */
    if (!requests.empty()) {
        const ParsedBody body = parse_request_body(requests.front());
        CHECK(body.ok());
        if (body.ok()) {
            CHECK(body.root().find("thinking") == nullptr);
            CHECK(body.root().find("tools") == nullptr);
            CHECK(body.root().find("tool_choice") == nullptr);
            CHECK(body.root().find("temperature") == nullptr);
            CHECK(body.root().find("reasoning_effort") == nullptr);
        }
    }
    ::unsetenv("TEST_PT_ANTH_PLAIN_KEY");
}

/* (b) Gemini: contents/generationConfig/tools lowering, the model-in-URL
 * rule, and the text/thought/functionCall lift. */
void test_gemini_request_and_reply(const fs::path& dir) {
    ::setenv("TEST_PT_GEMINI_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(kGeminiReply);
    CHECK(server.port() > 0);

    const std::string config = write_config(
        dir, "gemini",
        "[[provider]]\n"
        "name = \"gem\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" + std::to_string(server.port()) + "/v1beta\"\n"
        "api_key_env = \"TEST_PT_GEMINI_KEY\"\n"
        "model_ids = [\"gemini-x\"]\n"
        "context_window_tokens = 100000\n"
        "dialect = \"gemini\"\n"
        "supports_reasoning_effort = true\n"
        "allowed_reasoning_efforts = [\"low\", \"high\"]\n"
        "default_reasoning_effort = \"low\"\n"
        "temperature_fixed = 0.0\n"
        "priority = 10\n"
        "enabled = true\n");

    Rig rig;
    CHECK(setup(rig, config));
    LlmCall call;
    call.spec     = spec_named(rig, "gem");
    call.model    = "gemini-x";
    call.messages = {{"system", "be brief"}, {"user", "hello"}};
    call.tools.push_back(cyber::iso::UToolSchema{
        "read_file", "read a file",
        R"({"type":"object","properties":{"path":{"type":"string"}}})"});
    call.response_schema_json = R"({"type":"object","properties":{"answer":{"type":"string"}}})";

    const LlmReply reply = cyber::fleet::call_provider(call);
    CHECK(reply.ok);
    CHECK(reply.reason == "MODEL:served");
    CHECK(reply.content == "gemini answer");
    CHECK(reply.reasoning == "thought one");
    CHECK(contains(reply.tool_calls_json, "\"name\":\"read_file\""));
    CHECK(contains(reply.tool_calls_json, "\"path\":\"b.cpp\""));

    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 1);
    if (!requests.empty()) {
        const std::string& request = requests.front();
        CHECK(request.rfind("POST /v1beta/models/gemini-x:generateContent HTTP/1.1", 0) == 0);
        CHECK(contains(request_head(request), "x-goog-api-key: offline-dummy-not-a-real-key"));

        const ParsedBody body = parse_request_body(request);
        CHECK(body.ok());
        if (body.ok()) {
            /* The model is a URL segment, never a body field. */
            CHECK(body.root().find("model") == nullptr);
            const cyber::json::Value* contents = body.root().find("contents");
            CHECK(contents != nullptr &&
                  contents->kind == cyber::json::Value::Kind::Array &&
                  contents->items.size() == 1);
            if (contents != nullptr && !contents->items.empty()) {
                std::string role;
                CHECK(cyber::json::read_string(contents->items[0], "role", &role) &&
                      role == "user");
                const cyber::json::Value* parts = contents->items[0].find("parts");
                std::string text;
                CHECK(parts != nullptr && !parts->items.empty() &&
                      cyber::json::read_string(parts->items[0], "text", &text) &&
                      text == "hello");
            }
            const cyber::json::Value* system = body.root().find("systemInstruction");
            CHECK(system != nullptr);
            const cyber::json::Value* tools = body.root().find("tools");
            CHECK(tools != nullptr && tools->kind == cyber::json::Value::Kind::Array &&
                  !tools->items.empty());
            if (tools != nullptr && !tools->items.empty()) {
                const cyber::json::Value* declarations = tools->items[0].find("functionDeclarations");
                CHECK(declarations != nullptr && !declarations->items.empty());
                if (declarations != nullptr && !declarations->items.empty()) {
                    std::string name;
                    CHECK(cyber::json::read_string(declarations->items[0], "name", &name) &&
                          name == "read_file");
                    CHECK(declarations->items[0].find("parameters") != nullptr);
                }
            }
            const cyber::json::Value* generation = body.root().find("generationConfig");
            CHECK(generation != nullptr);
            if (generation != nullptr) {
                std::string mime;
                CHECK(cyber::json::read_string(*generation, "responseMimeType", &mime) &&
                      mime == "application/json");
                CHECK(generation->find("responseSchema") != nullptr);
                CHECK(generation->find("thinkingConfig") != nullptr);
            }
            CHECK(body.root().find("temperature") == nullptr);
            CHECK(body.root().find("reasoning_effort") == nullptr);
        }
    }
    ::unsetenv("TEST_PT_GEMINI_KEY");
}

/* (b) Gemini: no tools and no schema means no tools/generationConfig fields;
 * a schema alone produces the schema pair but no thinkingConfig. */
void test_gemini_omits_unsupported_fields(const fs::path& dir) {
    ::setenv("TEST_PT_GEM_PLAIN_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(
        R"JSON({"candidates":[{"content":{"role":"model","parts":[{"text":"plain"}]}}]})JSON");
    CHECK(server.port() > 0);

    const std::string config = write_config(
        dir, "gemini_plain",
        "[[provider]]\n"
        "name = \"gem-plain\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" + std::to_string(server.port()) + "\"\n"
        "api_key_env = \"TEST_PT_GEM_PLAIN_KEY\"\n"
        "model_ids = [\"gemini-plain\"]\n"
        "context_window_tokens = 100000\n"
        "dialect = \"gemini\"\n"
        "priority = 10\n"
        "enabled = true\n");

    Rig rig;
    CHECK(setup(rig, config));
    LlmCall call;
    call.spec     = spec_named(rig, "gem-plain");
    call.model    = "gemini-plain";
    call.messages = {{"user", "hello"}};

    const LlmReply reply = cyber::fleet::call_provider(call);
    CHECK(reply.ok);
    CHECK(reply.content == "plain");

    LlmCall with_schema = call;
    with_schema.response_schema_json = R"({"type":"object"})";
    const LlmReply schema_reply = cyber::fleet::call_provider(with_schema);
    CHECK(schema_reply.ok);

    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 2);
    if (requests.size() == 2) {
        const ParsedBody first = parse_request_body(requests[0]);
        CHECK(first.ok());
        if (first.ok()) {
            CHECK(first.root().find("tools") == nullptr);
            CHECK(first.root().find("generationConfig") == nullptr);
        }
        const ParsedBody second = parse_request_body(requests[1]);
        CHECK(second.ok());
        if (second.ok()) {
            const cyber::json::Value* generation = second.root().find("generationConfig");
            CHECK(generation != nullptr);
            if (generation != nullptr) {
                CHECK(generation->find("responseSchema") != nullptr);
                CHECK(generation->find("thinkingConfig") == nullptr);
            }
        }
    }
    ::unsetenv("TEST_PT_GEM_PLAIN_KEY");
}

/* ------------------------------------------------------------------------- */
/* Dispatch request surface: the PRODUCTION pool attempt forwards it         */
/* ------------------------------------------------------------------------- */

/* These tests drive execute_pool_proposal_attempt() - the exact attempt body the
 * pool proposer executor runs - against the loopback mock. A regression that
 * goes back to copying LlmCall field-by-field fails on the WIRE here, not on a
 * copy of the production code. Honesty: each dialect only receives what it
 * supports; a field it has no channel for is asserted ABSENT. */

cyber::iso::UToolSchema wire_tool(const std::string& name) {
    return {name, "mock tool " + name,
            R"({"type":"object","properties":{"path":{"type":"string"}}})"};
}

std::string anthropic_text_body(const std::string& text) {
    return R"({"id":"msg_mock","type":"message","role":"assistant","content":[{"type":"text","text":")" +
           json_escape(text) +
           R"("}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}})";
}

std::string gemini_text_body(const std::string& text) {
    return R"({"candidates":[{"content":{"role":"model","parts":[{"text":")" + json_escape(text) +
           R"("}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1}})";
}

PoolDispatch surface_dispatch() {
    PoolDispatch dispatch;
    dispatch.id                   = "wire:surface";
    dispatch.task_class           = "reasoning";
    dispatch.prompt_sha           = "sha";
    dispatch.context_tokens       = 1234;
    dispatch.tools                = {wire_tool("read_file"), wire_tool("write_file")};
    dispatch.response_schema_json =
        R"({"type":"object","properties":{"answer":{"type":"string"}}})";
    dispatch.reasoning_effort     = "high";
    return dispatch;
}

PoolDispatch plain_dispatch() {
    PoolDispatch dispatch;
    dispatch.id         = "wire:plain";
    dispatch.task_class = "reasoning";
    dispatch.prompt_sha = "sha";
    return dispatch;
}

/* (a) Anthropic: the 2 tools reach the wire, the requested effort becomes the
 * native thinking block, and the fields the dialect has no channel for (JSON
 * schema, reasoning_effort) are never sent. A plain dispatch sends no tools. */
void test_production_attempt_forwards_surface_anthropic(const fs::path& dir) {
    ::setenv("TEST_PT_WIRE_ANTH_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(anthropic_text_body(proposal_json("wire idea", "wire_symbol")));
    CHECK(server.port() > 0);

    const std::string config = write_config(
        dir, "wire_anth",
        "[[provider]]\n"
        "name = \"anth-wire\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" +
            std::to_string(server.port()) +
            "\"\n"
            "api_key_env = \"TEST_PT_WIRE_ANTH_KEY\"\n"
            "model_ids = [\"claude-x\"]\n"
            "context_window_tokens = 100000\n"
            "dialect = \"anthropic\"\n"
            "supports_reasoning_effort = true\n"
            "allowed_reasoning_efforts = [\"low\", \"high\"]\n"
            "temperature_fixed = 0.2\n"
            "priority = 10\n"
            "enabled = true\n");

    Rig rig;
    CHECK(setup(rig, config));

    std::string      served;
    const PoolResult full = cyber::fleet::execute_pool_proposal_attempt(
        surface_dispatch(), "anth-wire", "claude-x", rig.registry, cyber::fleet::call_provider,
        "hello", &served);
    CHECK(full.ok);
    CHECK(full.reason == "MODEL:served");
    CHECK(!served.empty());

    const PoolResult none = cyber::fleet::execute_pool_proposal_attempt(
        plain_dispatch(), "anth-wire", "claude-x", rig.registry, cyber::fleet::call_provider,
        "hello", nullptr);
    CHECK(none.ok);

    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 2);
    if (requests.size() == 2) {
        const ParsedBody with = parse_request_body(requests[0]);
        CHECK(with.ok());
        if (with.ok()) {
            const cyber::json::Value* tools = with.root().find("tools");
            CHECK(tools != nullptr && tools->kind == cyber::json::Value::Kind::Array &&
                  tools->items.size() == 2);
            if (tools != nullptr && tools->items.size() == 2) {
                std::string name0, name1;
                CHECK(cyber::json::read_string(tools->items[0], "name", &name0) &&
                      name0 == "read_file");
                CHECK(cyber::json::read_string(tools->items[1], "name", &name1) &&
                      name1 == "write_file");
            }
            CHECK(with.root().find("tool_choice") != nullptr);
            CHECK(with.root().find("thinking") != nullptr);
            /* No schema/effort channel in this dialect: never sent. */
            CHECK(with.root().find("responseSchema") == nullptr);
            CHECK(with.root().find("reasoning_effort") == nullptr);
        }
        const ParsedBody without = parse_request_body(requests[1]);
        CHECK(without.ok());
        if (without.ok()) {
            CHECK(without.root().find("tools") == nullptr);
            CHECK(without.root().find("tool_choice") == nullptr);
            CHECK(without.root().find("responseSchema") == nullptr);
        }
    }
    ::unsetenv("TEST_PT_WIRE_ANTH_KEY");
}

/* (b) Gemini: tools + response schema + thinkingConfig all reach the wire, and
 * the effort never appears as an OpenAI field. A plain dispatch has no tools
 * and no schema pair (thinkingConfig is the provider's declared channel). */
void test_production_attempt_forwards_surface_gemini(const fs::path& dir) {
    ::setenv("TEST_PT_WIRE_GEM_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(gemini_text_body(proposal_json("wire idea", "wire_symbol")));
    CHECK(server.port() > 0);

    const std::string config = write_config(
        dir, "wire_gem",
        "[[provider]]\n"
        "name = \"gem-wire\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" +
            std::to_string(server.port()) +
            "/v1beta\"\n"
            "api_key_env = \"TEST_PT_WIRE_GEM_KEY\"\n"
            "model_ids = [\"gemini-x\"]\n"
            "context_window_tokens = 100000\n"
            "dialect = \"gemini\"\n"
            "supports_reasoning_effort = true\n"
            "allowed_reasoning_efforts = [\"low\", \"high\"]\n"
            "priority = 10\n"
            "enabled = true\n");

    Rig rig;
    CHECK(setup(rig, config));

    const PoolResult full = cyber::fleet::execute_pool_proposal_attempt(
        surface_dispatch(), "gem-wire", "gemini-x", rig.registry, cyber::fleet::call_provider,
        "hello", nullptr);
    CHECK(full.ok);
    const PoolResult none = cyber::fleet::execute_pool_proposal_attempt(
        plain_dispatch(), "gem-wire", "gemini-x", rig.registry, cyber::fleet::call_provider,
        "hello", nullptr);
    CHECK(none.ok);

    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 2);
    if (requests.size() == 2) {
        const ParsedBody with = parse_request_body(requests[0]);
        CHECK(with.ok());
        if (with.ok()) {
            const cyber::json::Value* tools = with.root().find("tools");
            CHECK(tools != nullptr && tools->kind == cyber::json::Value::Kind::Array &&
                  !tools->items.empty());
            if (tools != nullptr && !tools->items.empty()) {
                const cyber::json::Value* declarations =
                    tools->items[0].find("functionDeclarations");
                CHECK(declarations != nullptr && declarations->items.size() == 2);
            }
            const cyber::json::Value* generation = with.root().find("generationConfig");
            CHECK(generation != nullptr);
            if (generation != nullptr) {
                std::string mime;
                CHECK(cyber::json::read_string(*generation, "responseMimeType", &mime) &&
                      mime == "application/json");
                CHECK(generation->find("responseSchema") != nullptr);
                CHECK(generation->find("thinkingConfig") != nullptr);
            }
            CHECK(with.root().find("reasoning_effort") == nullptr);
        }
        const ParsedBody without = parse_request_body(requests[1]);
        CHECK(without.ok());
        if (without.ok()) {
            CHECK(without.root().find("tools") == nullptr);
            const cyber::json::Value* generation = without.root().find("generationConfig");
            /* Only the declared thinking channel remains: no schema pair. */
            CHECK(generation == nullptr || generation->find("responseSchema") == nullptr);
        }
    }
    ::unsetenv("TEST_PT_WIRE_GEM_KEY");
}

/* (c) OpenAI-compatible bearer: the effort reaches the wire as
 * reasoning_effort; tools/schema have no channel there and are never sent.
 * (Effort ABSENCE for an unsupported provider is proven in (d): a supported
 * provider always has a declared default/first-allowed effort.) */
void test_production_attempt_forwards_surface_openai(const fs::path& dir) {
    ::setenv("TEST_PT_WIRE_OA_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(chat_completion_body(proposal_json("wire idea", "wire_symbol")));
    CHECK(server.port() > 0);

    const std::string config = write_config(
        dir, "wire_oa",
        "[[provider]]\n"
        "name = \"oa-wire\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" +
            std::to_string(server.port()) +
            "/v1\"\n"
        "api_key_env = \"TEST_PT_WIRE_OA_KEY\"\n"
        "model_ids = [\"m\"]\n"
        "context_window_tokens = 100000\n"
        "supports_reasoning_effort = true\n"
        "allowed_reasoning_efforts = [\"low\", \"medium\", \"high\"]\n"
        "priority = 10\n"
        "enabled = true\n");

    Rig rig;
    CHECK(setup(rig, config));

    const PoolResult full = cyber::fleet::execute_pool_proposal_attempt(
        surface_dispatch(), "oa-wire", "m", rig.registry, cyber::fleet::call_provider, "hello",
        nullptr);
    CHECK(full.ok);

    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 1);
    if (!requests.empty()) {
        const ParsedBody with = parse_request_body(requests.front());
        CHECK(with.ok());
        if (with.ok()) {
            CHECK(contains(request_body(requests.front()), "\"reasoning_effort\":\"high\""));
            /* This dialect has no native tool/schema channel: never sent. */
            CHECK(with.root().find("tools") == nullptr);
            CHECK(with.root().find("responseSchema") == nullptr);
        }
    }
    ::unsetenv("TEST_PT_WIRE_OA_KEY");
}

/* (d) A dialect that never declared reasoning support refuses a requested
 * effort with a typed reason and sends NOTHING - the field is never silently
 * dropped or clipped. The plain dispatch still reaches the wire. */
void test_production_attempt_effort_refusal(const fs::path& dir) {
    ::setenv("TEST_PT_WIRE_NORSN_KEY", "offline-dummy-not-a-real-key", 1);
    MockHttpServer server(chat_completion_body(proposal_json("wire idea", "wire_symbol")));
    CHECK(server.port() > 0);

    const std::string config = write_config(
        dir, "wire_norsn",
        "[[provider]]\n"
        "name = \"norsn-wire\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" +
            std::to_string(server.port()) +
            "/v1\"\n"
        "api_key_env = \"TEST_PT_WIRE_NORSN_KEY\"\n"
        "model_ids = [\"m\"]\n"
        "context_window_tokens = 100000\n"
        "supports_reasoning_effort = false\n"
        "priority = 10\n"
        "enabled = true\n");

    Rig rig;
    CHECK(setup(rig, config));

    PoolDispatch requested = surface_dispatch();
    const PoolResult refused = cyber::fleet::execute_pool_proposal_attempt(
        requested, "norsn-wire", "m", rig.registry, cyber::fleet::call_provider, "hello",
        nullptr);
    CHECK(!refused.ok);
    CHECK(refused.reason == "NODATA:reasoning-effort-unsupported:high");

    const PoolResult none = cyber::fleet::execute_pool_proposal_attempt(
        plain_dispatch(), "norsn-wire", "m", rig.registry, cyber::fleet::call_provider,
        "hello", nullptr);
    CHECK(none.ok);

    const std::vector<std::string> requests = server.requests();
    CHECK(requests.size() == 1); /* the refusal never reached the wire */
    if (!requests.empty()) {
        CHECK(!contains(request_body(requests.front()), "reasoning_effort"));
    }
    ::unsetenv("TEST_PT_WIRE_NORSN_KEY");
}

/* (c) Error taxonomy: a malformed body is a typed EProtocol (never an empty
 * success), 401 is provider-fatal (one attempt), 429 is retried and finally
 * reported typed. Every case uses its own provider/model so the tuner's
 * rate-limit cooldown cannot leak into the next one. */
void test_dialect_error_taxonomy(const fs::path& dir) {
    ::setenv("TEST_PT_ERR_KEY", "offline-dummy-not-a-real-key", 1);

    const auto make_provider_config = [&dir](const std::string& name,
                                             const std::string& model,
                                             const std::string& dialect,
                                             int port,
                                             const std::string& extra = {}) {
        return write_config(
            dir, name,
            "[[provider]]\n"
            "name = \"" + name + "\"\n"
            "kind = \"openai_compatible\"\n"
            "base_url = \"http://127.0.0.1:" + std::to_string(port) + "\"\n"
            "api_key_env = \"TEST_PT_ERR_KEY\"\n"
            "model_ids = [\"" + model + "\"]\n"
            "context_window_tokens = 100000\n"
            "dialect = \"" + dialect + "\"\n" + extra +
            "priority = 10\n"
            "enabled = true\n");
    };

    const auto call_once = [](const std::string& config, const std::string& name,
                              const std::string& model) {
        Rig rig;
        CHECK(setup(rig, config));
        LlmCall call;
        call.spec     = spec_named(rig, name);
        call.model    = model;
        call.messages = {{"user", "hello"}};
        return cyber::fleet::call_provider(call);
    };

    /* Malformed JSON is EProtocol, never an empty success. */
    {
        MockHttpServer server("not-json");
        CHECK(server.port() > 0);
        const std::string config =
            make_provider_config("err-malformed", "m-malformed", "anthropic", server.port());
        const LlmReply reply = call_once(config, "err-malformed", "m-malformed");
        CHECK(!reply.ok);
        CHECK(reply.reason.rfind("ETransport:EProtocol:", 0) == 0);
        CHECK(reply.content.empty());
        CHECK(server.requests().size() == 1);
    }

    /* A well-formed object without the dialect's content is typed too. */
    {
        MockHttpServer server(R"JSON({"id":"msg_1"})JSON");
        CHECK(server.port() > 0);
        const std::string config =
            make_provider_config("err-missing", "m-missing", "anthropic", server.port());
        const LlmReply reply = call_once(config, "err-missing", "m-missing");
        CHECK(!reply.ok);
        CHECK(reply.reason == "ETransport:EProtocol:missing-content");
        CHECK(server.requests().size() == 1);
    }

    /* An empty content array is typed absence, not ok with no text. */
    {
        MockHttpServer server(R"JSON({"content":[]})JSON");
        CHECK(server.port() > 0);
        const std::string config =
            make_provider_config("err-empty", "m-empty", "anthropic", server.port());
        const LlmReply reply = call_once(config, "err-empty", "m-empty");
        CHECK(!reply.ok);
        CHECK(reply.reason == "NODATA:empty-response");
        CHECK(server.requests().size() == 1);
    }

    /* 401 is provider-fatal: exactly one attempt, no retry. */
    {
        MockHttpServer server("{}");
        CHECK(server.port() > 0);
        server.queue_response(401, R"JSON({"error":{"message":"bad key"}})JSON");
        const std::string config =
            make_provider_config("err-auth", "m-auth", "gemini", server.port());
        const LlmReply reply = call_once(config, "err-auth", "m-auth");
        CHECK(!reply.ok);
        CHECK(reply.reason == "EProvider:auth:401");
        CHECK(server.requests().size() == 1);
    }

    /* 429 is retryable: a 429 then a served reply succeeds on attempt 2. */
    {
        MockHttpServer server(kGeminiReply);
        CHECK(server.port() > 0);
        server.queue_response(429, R"JSON({"error":{"message":"slow down"}})JSON");
        const std::string config =
            make_provider_config("err-retry", "m-retry", "gemini", server.port());
        const LlmReply reply = call_once(config, "err-retry", "m-retry");
        CHECK(reply.ok);
        CHECK(reply.content == "gemini answer");
        CHECK(server.requests().size() == 2);
    }

    /* 429 forever stays typed after the bounded retry (3 attempts). */
    {
        MockHttpServer server("{}");
        CHECK(server.port() > 0);
        for (int i = 0; i < 3; ++i) server.queue_response(429, "{}");
        const std::string config =
            make_provider_config("err-limited", "m-limited", "gemini", server.port());
        const LlmReply reply = call_once(config, "err-limited", "m-limited");
        CHECK(!reply.ok);
        CHECK(reply.reason == "ETransport:ERateLimited:429");
        CHECK(server.requests().size() == 3);
    }

    /* The OpenAI-compatible bearer path is never an opaque EHttp: the typed
     * reason carries the real status, the provider code AND its bounded
     * message (the exact shape a 400 "Model is unavailable" produces). */
    {
        MockHttpServer server("{}");
        CHECK(server.port() > 0);
        server.queue_response(
            400, R"JSON({"error":{"type":"server_error","message":"Upstream request failed: Model is unavailable."}})JSON");
        const std::string config =
            make_provider_config("err-bearer", "m-bearer", "openai_compat", server.port());
        const LlmReply reply = call_once(config, "err-bearer", "m-bearer");
        CHECK(!reply.ok);
        CHECK(reply.reason.rfind("ETransport:EHttp", 0) == 0);
        CHECK(reply.reason.find("http_400") != std::string::npos);
        CHECK(reply.reason.find("server_error") != std::string::npos);
        CHECK(reply.reason.find("Model is unavailable") != std::string::npos);
        CHECK(server.requests().size() == 1);
        std::cout << "  bearer 400 reason: " << reply.reason << "\n";
    }

    ::unsetenv("TEST_PT_ERR_KEY");
}

/* The models URL is normalized exactly like ProviderRegistry::discover_models:
 * "local" is KIND OR NAME, and every documented LM Studio spelling resolves to
 * /api/v0/models. The nested limit.context merge must never override an
 * explicit top-level registration. Fixture only: the injected HttpClient
 * returns a canned body, no socket is opened. */
void test_models_url_and_nested_limit_precedence(const fs::path& dir) {
    const std::string config = write_config(dir, "local_alias", R"TOML(
[[provider]]
name = "lmstudio"
kind = "openai_compatible"
base_url = "http://127.0.0.1:9/v1"
api_key_env = "TEST_PT_LOCAL_ALIAS_KEY"
model_ids = ["m", "n"]
context_window_tokens = 200000
model_windows = { m = 131072 }
priority = 10
enabled = true

[[provider]]
name = "remote"
kind = "openai_compatible"
base_url = "http://127.0.0.1:9/v1"
api_key_env = "TEST_PT_REMOTE_KEY"
model_ids = ["r"]
context_window_tokens = 100000
priority = 20
enabled = true
)TOML");
    ::setenv("TEST_PT_LOCAL_ALIAS_KEY", "offline-dummy-not-a-real-key", 1);
    ::setenv("TEST_PT_REMOTE_KEY", "offline-dummy-not-a-real-key", 1);

    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(config, &err));

    std::vector<std::string> urls;
    const cyber::fleet::HttpClient http =
        [&urls](const std::string& url, const std::map<std::string, std::string>&) {
            urls.push_back(url);
            if (url.find("/api/v0/models") != std::string::npos) {
                /* m publishes a flat top-level window AND a nested one: the
                 * top-level registration must win. n has only the nested one. */
                return cyber::fleet::HttpResponse{
                    200,
                    R"JSON({"object":"list","data":[
                      {"id":"m","max_context_length":131072,"limit":{"context":65536}},
                      {"id":"n","limit":{"context":32768}}
                    ]})JSON"};
            }
            return cyber::fleet::HttpResponse{
                200,
                R"JSON({"object":"list","data":[
                  {"id":"r","context_length":100000,"limit":{"context":40000}}
                ]})JSON"};
        };
    std::vector<cyber::fleet::WindowDiscovery> report;
    CHECK(cyber::fleet::discover_provider_models(reg, http, &err, &report));

    const auto has_url = [&urls](const std::string& want) {
        return std::find(urls.begin(), urls.end(), want) != urls.end();
    };
    /* Named lmstudio with kind openai_compatible still speaks the native
     * surface, and /v1 is normalized away instead of doubled. */
    CHECK(has_url("http://127.0.0.1:9/api/v0/models"));
    CHECK(has_url("http://127.0.0.1:9/v1/models"));
    CHECK(!has_url("http://127.0.0.1:9/v1/api/v0/models"));

    std::map<std::string, std::map<std::string, uint64_t>> windows;
    for (const auto& spec : reg.providers()) windows[spec.name] = spec.model_windows;
    /* Explicit top-level registration wins over nested limit.context. */
    CHECK(windows["lmstudio"].count("m") == 1 && windows["lmstudio"].at("m") == 131072);
    /* Nested fills a model with no registered window. */
    CHECK(windows["lmstudio"].count("n") == 1 && windows["lmstudio"].at("n") == 32768);
    CHECK(windows["remote"].count("r") == 1 && windows["remote"].at("r") == 100000);

    ::unsetenv("TEST_PT_LOCAL_ALIAS_KEY");
    ::unsetenv("TEST_PT_REMOTE_KEY");
}

/* The transport's LM Studio path installs the existing quiet-unload seam on
 * the client it constructs (LmStudioClient::set_quiet_unload_callback): a
 * quiet-hours entry invokes it exactly once, an awake hour invokes it zero
 * times. The hour is injected through CYBER_LMSTUDIO_HOUR - never the real
 * clock - and the provider name is deliberately not a "local" id so admission
 * cannot pre-empt the client on a machine that happens to be in quiet hours.
 * The wire unload belongs to the daemon's U17 task, so the seam is the
 * observable behavior proven here. */
void test_lmstudio_transport_quiet_seam(const fs::path& dir) {
    const std::string config = write_config(dir, "lm_quiet_seam", R"TOML(
[[provider]]
name = "seam-probe"
kind = "lmstudio"
base_url = "http://127.0.0.1:1/v1"
api_key_env = "TEST_PT_LM_QUIET_KEY"
model_ids = ["gemma-4-e4b"]
context_window_tokens = 8192
priority = 10
enabled = true
)TOML");

    ProviderRegistry registry;
    std::string      err;
    CHECK(registry.load(config, &err));
    LlmCall call;
    bool    found = false;
    for (const auto& spec : registry.providers()) {
        if (spec.name == "seam-probe") {
            call.spec = spec;
            found     = true;
        }
    }
    CHECK(found);
    call.model          = "gemma-4-e4b";
    call.messages       = {{"user", "quiet seam probe"}};
    call.context_tokens = 16;

    ::setenv("TEST_PT_LM_QUIET_KEY", "offline-dummy-not-a-real-key", 1);

    const char*       saved_hour  = std::getenv(cyber::fleet::kLocalHourOverrideEnv);
    const std::string saved_value = saved_hour == nullptr ? std::string() : std::string(saved_hour);
    const bool        had_hour    = saved_hour != nullptr;

    /* 22:00 - quiet. The client refuses before any socket and the seam fires
     * exactly once. */
    ::setenv(cyber::fleet::kLocalHourOverrideEnv, "22", 1);
    const uint64_t before_quiet = cyber::fleet::provider_runtime_quiet_unloads();
    const LlmReply quiet       = cyber::fleet::call_provider(call);
    const uint64_t after_quiet = cyber::fleet::provider_runtime_quiet_unloads();
    CHECK(!quiet.ok);
    CHECK(quiet.reason == "ETransport:residency:EDENY_QUIET_OR_HOT");
    CHECK(after_quiet == before_quiet + 1);

    /* 14:00 - awake. The same path passes the sleep-zone guard (the
     * unreachable loopback port then fails the request) and the seam does not
     * fire: the one increment above is the quiet entry, not a stray call. */
    ::setenv(cyber::fleet::kLocalHourOverrideEnv, "14", 1);
    const uint64_t before_awake = cyber::fleet::provider_runtime_quiet_unloads();
    const LlmReply awake       = cyber::fleet::call_provider(call);
    const uint64_t after_awake = cyber::fleet::provider_runtime_quiet_unloads();
    CHECK(!awake.ok);
    CHECK(after_awake == before_awake);

    if (had_hour) {
        ::setenv(cyber::fleet::kLocalHourOverrideEnv, saved_value.c_str(), 1);
    } else {
        ::unsetenv(cyber::fleet::kLocalHourOverrideEnv);
    }
    ::unsetenv("TEST_PT_LM_QUIET_KEY");
}

} // namespace

/* ------------------------------------------------------------------------- */
/* Opt-in SSE streaming: incremental deltas, honesty on failure, abort        */
/* ------------------------------------------------------------------------- */

std::string sse_frame(const std::string& payload) { return "data: " + payload + "\n\n"; }

/* One OpenAI-compatible streaming chunk payload. */
std::string sse_delta_frame(const std::string& content, const std::string& reasoning = {}) {
    std::string delta;
    if (!content.empty()) delta += "\"content\":\"" + json_escape(content) + "\"";
    if (!reasoning.empty()) {
        if (!delta.empty()) delta += ",";
        delta += "\"reasoning\":\"" + json_escape(reasoning) + "\"";
    }
    return "{\"id\":\"mock-1\",\"object\":\"chat.completion.chunk\",\"model\":\"mock-model\","
           "\"choices\":[{\"index\":0,\"delta\":{" +
           delta + "}}]}";
}

std::string sse_body(const std::vector<std::string>& payloads, bool done = true) {
    std::string out;
    for (const std::string& payload : payloads) out += sse_frame(payload);
    if (done) out += sse_frame("[DONE]");
    return out;
}

std::string stream_provider_config(const fs::path& dir, const std::string& name,
                                   const std::string& model, int port) {
    return write_config(
        dir, name,
        "[[provider]]\n"
        "name = \"" + name + "\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" + std::to_string(port) + "/v1\"\n"
        "api_key_env = \"TEST_PT_STREAM_KEY\"\n"
        "model_ids = [\"" + model + "\"]\n"
        "context_window_tokens = 100000\n"
        "supports_reasoning_effort = false\n"
        "priority = 10\n"
        "enabled = true\n");
}

LlmCall stream_call(const std::string& config, const std::string& name,
                    const std::string& model) {
    Rig rig;
    CHECK(setup(rig, config));
    LlmCall call;
    call.spec     = spec_named(rig, name);
    call.model    = model;
    call.messages = {{"user", "hello"}};
    return call;
}

/* The gate: only --stream or an interactive stdout streams. */
void test_chat_stream_gate() {
    CHECK(!cyber::fleet::chat_stream_enabled(false, false, false));
    CHECK(cyber::fleet::chat_stream_enabled(true, false, false));
    CHECK(cyber::fleet::chat_stream_enabled(false, false, true));
    CHECK(!cyber::fleet::chat_stream_enabled(false, true, true));
    CHECK(!cyber::fleet::chat_stream_enabled(true, true, true));
}

void test_streaming_transport(const fs::path& dir) {
    ::setenv("TEST_PT_STREAM_KEY", "offline-dummy-not-a-real-key", 1);

    /* (1) Incremental answer deltas; the final reply equals the non-streaming
     * result and the wire request really is the streaming one. */
    {
        MockHttpServer server(sse_body({sse_delta_frame("hel"), sse_delta_frame("lo")}));
        CHECK(server.port() > 0);
        const LlmCall call =
            stream_call(stream_provider_config(dir, "stream-ok", "m-ok", server.port()),
                        "stream-ok", "m-ok");
        std::vector<std::string> deltas;
        cyber::fleet::LlmStreamSink sink;
        sink.on_content = [&deltas](std::string_view d) {
            deltas.emplace_back(d);
            return true;
        };
        std::string trace;
        const LlmReply reply =
            cyber::fleet::call_provider_stream_or_fallback(call, sink, &trace);
        CHECK(reply.ok);
        CHECK(reply.reason == "MODEL:served");
        CHECK(reply.content == "hello");
        CHECK(trace == "stream:complete");
        CHECK((deltas == std::vector<std::string>{"hel", "lo"}));
        const std::vector<std::string> requests = server.requests();
        CHECK(requests.size() == 1);
        if (!requests.empty()) {
            CHECK(requests.front().find("\"stream\":true") != std::string::npos);
        }
    }

    /* (2) Negative control: the default path is the unchanged non-streaming
     * call ("stream":false), never an opportunistic stream. */
    {
        MockHttpServer server(chat_completion_body("hello"));
        CHECK(server.port() > 0);
        const LlmCall call =
            stream_call(stream_provider_config(dir, "plain", "m-plain", server.port()),
                        "plain", "m-plain");
        const LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(reply.ok && reply.content == "hello");
        const std::vector<std::string> requests = server.requests();
        CHECK(requests.size() == 1);
        if (!requests.empty()) {
            CHECK(requests.front().find("\"stream\":false") != std::string::npos);
            CHECK(requests.front().find("\"stream\":true") == std::string::npos);
        }
    }

    /* (3) Reasoning is a separate channel, never mixed into the answer. */
    {
        MockHttpServer server(
            sse_body({sse_delta_frame("", "think"), sse_delta_frame("answer")}));
        CHECK(server.port() > 0);
        const LlmCall call =
            stream_call(stream_provider_config(dir, "stream-rsn", "m-rsn", server.port()),
                        "stream-rsn", "m-rsn");
        std::string content_seen;
        std::string reasoning_seen;
        cyber::fleet::LlmStreamSink sink;
        sink.on_content = [&content_seen](std::string_view d) {
            content_seen += d;
            return true;
        };
        sink.on_reasoning = [&reasoning_seen](std::string_view d) { reasoning_seen += d; };
        const LlmReply reply = cyber::fleet::call_provider_stream(call, sink);
        CHECK(reply.ok);
        CHECK(reply.content == "answer");
        CHECK(reply.reasoning == "think");
        CHECK(content_seen == "answer");
        CHECK(reasoning_seen == "think");
        CHECK(reply.content.find("think") == std::string::npos);
    }

    /* (4) Mid-stream truncation after a partial delta: typed, not retried,
     * and the reply never carries the partial text as an answer. */
    {
        MockHttpServer server(sse_body({sse_delta_frame("partial")}, false));
        CHECK(server.port() > 0);
        const LlmCall call =
            stream_call(stream_provider_config(dir, "stream-cut", "m-cut", server.port()),
                        "stream-cut", "m-cut");
        std::string seen;
        cyber::fleet::LlmStreamSink sink;
        sink.on_content = [&seen](std::string_view d) {
            seen += d;
            return true;
        };
        std::string trace;
        const LlmReply reply =
            cyber::fleet::call_provider_stream_or_fallback(call, sink, &trace);
        CHECK(!reply.ok);
        CHECK(reply.content.empty());
        CHECK(trace.rfind("stream-error:", 0) == 0);
        CHECK(trace.find("truncated_stream") != std::string::npos);
        CHECK(reply.reason.find("truncated_stream") != std::string::npos);
        CHECK(reply.reason.find("NODATA:stream-truncated") != std::string::npos);
        CHECK(seen == "partial");
        CHECK(server.requests().size() == 1);
    }

    /* (5) An invalid SSE frame before any delta is typed EProtocol, and the one
     * labelled non-streaming fallback serves the turn. */
    {
        /* First request: the invalid SSE frame. Second: the fallback JSON. */
        MockHttpServer server(chat_completion_body("fallback answer"));
        CHECK(server.port() > 0);
        server.queue_response(200, "data: not-json\n\n");
        const LlmCall call =
            stream_call(stream_provider_config(dir, "stream-bad", "m-bad", server.port()),
                        "stream-bad", "m-bad");
        cyber::fleet::LlmStreamSink sink;
        sink.on_content = [](std::string_view) { return true; };
        std::string trace;
        const LlmReply reply =
            cyber::fleet::call_provider_stream_or_fallback(call, sink, &trace);
        CHECK(reply.ok);
        CHECK(reply.content == "fallback answer");
        CHECK(trace.rfind("fallback:non-streaming:", 0) == 0);
        CHECK(trace.find("invalid_sse") != std::string::npos);
        CHECK(server.requests().size() == 2);
    }

    /* (6) A sink abort is typed, keeps the partial text off the reply, and is
     * never retried. */
    {
        MockHttpServer server(sse_body({sse_delta_frame("first"), sse_delta_frame("second")}));
        CHECK(server.port() > 0);
        const LlmCall call =
            stream_call(stream_provider_config(dir, "stream-abort", "m-abort", server.port()),
                        "stream-abort", "m-abort");
        std::string seen;
        cyber::fleet::LlmStreamSink sink;
        sink.on_content = [&seen](std::string_view d) {
            seen += d;
            return false;
        };
        std::string trace;
        const LlmReply reply =
            cyber::fleet::call_provider_stream_or_fallback(call, sink, &trace);
        CHECK(!reply.ok);
        CHECK(reply.content.empty());
        CHECK(trace.rfind("stream-aborted:", 0) == 0);
        CHECK(trace.find("stream_aborted") != std::string::npos);
        CHECK(seen == "first");
        CHECK(server.requests().size() == 1);
    }

    /* (7) A kind that does not stream here returns the ordinary typed reply
     * and never invents a stream. */
    {
        LlmCall call;
        call.spec.name        = "mystery";
        call.spec.kind        = "mystery";
        call.spec.api_key_env = "TEST_PT_STREAM_KEY";
        call.spec.base_url    = "http://127.0.0.1:1/v1";
        call.model            = "m";
        call.messages         = {{"user", "hello"}};
        std::string trace;
        const LlmReply reply =
            cyber::fleet::call_provider_stream_or_fallback(call, {}, &trace);
        CHECK(!reply.ok);
        CHECK(trace == "stream:unsupported");
        CHECK(reply.reason.rfind("NODATA:provider-kind:", 0) == 0);
    }

    ::unsetenv("TEST_PT_STREAM_KEY");
}

/* ------------------------------------------------------------------------- */
/* Information-gain forager wired into prompt assembly                        */
/* ------------------------------------------------------------------------- */

std::string preview_text(const cyber::fleet::PromptFitPreview& preview) {
    std::string out;
    for (const auto& message : preview.messages) {
        if (!out.empty()) out += "\n\n";
        out += message.content;
    }
    return out;
}

/* A call whose body is far larger than an 8k window, so assembly runs. */
LlmCall forage_probe_call() {
    LlmCall call;
    call.spec.name = "forage-probe";
    call.spec.kind = "openai_compatible";
    call.model     = "forage-model";
    call.spec.model_windows[call.model] = 8192;
    call.messages.push_back({"system", "system rules"});
    std::string body;
    for (int i = 0; i < 4000; ++i) {
        body += "history line " + std::to_string(i) +
                " build_prompt alpha beta gamma delta epsilon zeta\n";
    }
    call.messages.push_back({"user", body});
    call.forage.enabled = true;
    return call;
}

cyber::context::ForageSource forage_source(
    const std::string& id, cyber::context::ForageKind kind, const std::string& text,
    std::vector<std::string> identifiers) {
    cyber::context::ForageSource source;
    source.id          = id;
    source.kind        = kind;
    source.text        = text;
    source.identifiers = std::move(identifiers);
    source.targets     = source.identifiers;
    source.tags        = {cyber::context::forage_kind_name(kind)};
    return source;
}

void test_forager_selects_into_prompt(const fs::path& base) {
    const fs::path dir = base / "forage-select";
    fs::create_directories(dir);
    LlmCall call = forage_probe_call();
    call.forage.receipt_path = (dir / "receipt.txt").string();
    call.forage.head_sha     = "0123456789abcdef0123456789abcdef01234567";
    call.forage.candidates.push_back(forage_source(
        "src-a", cyber::context::ForageKind::WorkspaceSymbol,
        "build_prompt is declared in src/control/provider_transport.cpp", {"build_prompt"}));
    call.forage.candidates.push_back(forage_source(
        "src-b", cyber::context::ForageKind::KgNeighbour,
        "build_prompt depends on fit_prompt_to_model", {"build_prompt", "fit_prompt_to_model"}));

    const cyber::fleet::PromptFitPreview preview =
        cyber::fleet::preview_prompt_fit(call);
    const std::string text = preview_text(preview);

    CHECK(preview.forage_ran);
    CHECK(preview.fits);
    CHECK(preview.tokens_after <= preview.budget_tokens);
    CHECK(preview.forage_nodata.empty());
    CHECK(text.find("[[id=src-a kind=workspace-symbol]]") != std::string::npos);
    CHECK(text.find("[[id=src-b kind=kg-neighbour]]") != std::string::npos);
    CHECK(preview.forage_selected_ids.size() == 2);
    CHECK(preview.forage_receipt.find("budget=") != std::string::npos);

    /* The receipt is persisted, self-describing and HEAD-bound. */
    std::ifstream receipt_in(dir / "receipt.txt");
    std::string   persisted((std::istreambuf_iterator<char>(receipt_in)),
                            std::istreambuf_iterator<char>());
    CHECK(!persisted.empty());
    CHECK(persisted.find("sha256=" + preview.forage_sha256) != std::string::npos);
    CHECK(preview.forage_persist == "written:" + (dir / "receipt.txt").string());
    std::ifstream head_in(dir / "receipt.txt.head");
    std::string   head((std::istreambuf_iterator<char>(head_in)),
                       std::istreambuf_iterator<char>());
    CHECK(head == call.forage.head_sha + "\n");

    /* Sha-stable: an identical run reproduces the receipt byte-for-byte. */
    const cyber::fleet::PromptFitPreview again =
        cyber::fleet::preview_prompt_fit(call);
    CHECK(again.forage_sha256 == preview.forage_sha256);
    CHECK(again.forage_receipt == preview.forage_receipt);
    std::ifstream receipt2_in(dir / "receipt.txt");
    std::string   persisted2((std::istreambuf_iterator<char>(receipt2_in)),
                             std::istreambuf_iterator<char>());
    CHECK(persisted2 == persisted);
}

void test_forager_cut_wire_and_no_source() {
    /* Cut-wire OFF: the pre-forager prompt exactly, and no forager evidence. */
    LlmCall off = forage_probe_call();
    off.forage.enabled = false;
    const cyber::fleet::PromptFitPreview disabled =
        cyber::fleet::preview_prompt_fit(off);
    CHECK(!disabled.forage_ran);
    CHECK(disabled.forage_receipt.empty());
    CHECK(preview_text(disabled).find("[[id=") == std::string::npos);

    /* Enabled but no candidate source: the prompt is unchanged and the typed
     * absence is recorded - never an empty success. */
    LlmCall none = forage_probe_call();
    const cyber::fleet::PromptFitPreview no_source =
        cyber::fleet::preview_prompt_fit(none);
    CHECK(no_source.forage_ran);
    CHECK(no_source.forage_nodata == "NODATA:forager-no-context-source");
    CHECK(preview_text(no_source) == preview_text(disabled));
    CHECK(no_source.messages.size() == disabled.messages.size());
    for (std::size_t i = 0; i < no_source.messages.size(); ++i) {
        CHECK(no_source.messages[i].role == disabled.messages[i].role);
        CHECK(no_source.messages[i].content == disabled.messages[i].content);
    }
}

void test_forager_fetch_failure_is_typed() {
    LlmCall call = forage_probe_call();
    cyber::context::ForageSource broken = forage_source(
        "src-broken", cyber::context::ForageKind::FileExcerpt, "", {"build_prompt"});
    broken.fetch = [](cyber::context::ForageSource&, std::string* err) {
        if (err) *err = "NODATA:file-unreadable:missing.cpp";
        return false;
    };
    call.forage.candidates.push_back(std::move(broken));

    const cyber::fleet::PromptFitPreview preview =
        cyber::fleet::preview_prompt_fit(call);
    CHECK(preview.forage_ran);
    CHECK(preview.forage_nodata == "NODATA:forager-fetch-failed");
    CHECK(preview.forage_receipt.find("status=NODATA:file-unreadable:missing.cpp") !=
          std::string::npos);
    CHECK(preview.forage_selected_ids.size() == 1);
    CHECK(preview_text(preview).find("[[id=src-broken") == std::string::npos);
}

/* ---- Fairness: forage gets a bounded share, history keeps the rest ---- */

/* A call whose history does not fit, so the assembly runs. */
LlmCall forage_share_call(double share) {
    LlmCall call = forage_probe_call();
    call.forage.budget_share = share;
    /* Enough real material that the share, not the candidate supply, is the
     * binding constraint: 20 excerpts of ~300 tokens each. */
    for (int i = 0; i < 20; ++i) {
        std::string excerpt = "// src/module_" + std::to_string(i) + ".cpp excerpt\n";
        for (int line = 0; line < 24; ++line) {
            excerpt += "int build_prompt_" + std::to_string(i) + "_" +
                       std::to_string(line) +
                       "(int x) { return x + alpha + beta; }\n";
        }
        call.forage.candidates.push_back(forage_source(
            "src-" + std::to_string(i), cyber::context::ForageKind::WorkspaceSymbol,
            excerpt, {"build_prompt_" + std::to_string(i)}));
    }
    return call;
}

void print_share_row(const char* label,
                     const cyber::fleet::PromptFitPreview& p) {
    std::cout << "     " << label << " pinned=" << p.tokens_pinned
              << " history=" << p.tokens_history << " forage=" << p.tokens_forage
              << " allowance=" << p.forage_allowance
              << " total=" << p.tokens_after << "/" << p.budget_tokens << "\n";
}

void test_forage_share_bounds_history() {
    LlmCall off = forage_share_call(0.25);
    off.forage.enabled = false;
    const cyber::fleet::PromptFitPreview baseline =
        cyber::fleet::preview_prompt_fit(off);
    CHECK(baseline.fits);
    const uint64_t baseline_history = baseline.tokens_history;
    CHECK(baseline_history > 0);

    LlmCall on = forage_share_call(0.25);
    const cyber::fleet::PromptFitPreview foraged =
        cyber::fleet::preview_prompt_fit(on);
    CHECK(foraged.fits);
    CHECK(foraged.forage_ran);
    CHECK(foraged.forage_nodata.empty());

    /* History is evicted by at most the bounded share - not by the section
     * weight re-division the unbounded version caused. */
    CHECK(foraged.forage_allowance > 0);
    CHECK(foraged.tokens_history + foraged.forage_allowance >= baseline_history);
    /* Forage never exceeds its share. */
    CHECK(foraged.tokens_forage <= foraged.forage_allowance);
    /* The pinned system prefix is untouched. */
    CHECK(foraged.tokens_pinned == baseline.tokens_pinned);
    const std::string text = preview_text(foraged);
    CHECK(text.rfind("system rules", 0) == 0);
    CHECK(text.find("[[id=src-0") != std::string::npos);
    print_share_row("on 25%", foraged);
    print_share_row("off    ", baseline);
}

void test_forage_bounded_across_shares() {
    const double shares[] = {0.10, 0.25, 0.50};
    uint64_t previous_forage = 0;
    for (double share : shares) {
        const cyber::fleet::PromptFitPreview p =
            cyber::fleet::preview_prompt_fit(forage_share_call(share));
        CHECK(p.fits);
        CHECK(p.tokens_forage <= p.forage_allowance);
        CHECK(p.tokens_history > 0);
        CHECK(p.tokens_forage >= previous_forage); /* monotone in the share */
        previous_forage = p.tokens_forage;
        print_share_row(share == 0.10 ? "10%" : share == 0.25 ? "25%" : "50%", p);
    }
}

void test_forage_cut_wire_exact() {
    /* The cut-wire is exact independently of the share: off at 0 vs off at
     * 1.0 must be byte-identical, and enabled-with-no-candidate must equal
     * off (no foraged text exists to add). */
    LlmCall a = forage_probe_call();
    a.forage.enabled    = false;
    a.forage.budget_share = 0.0;
    LlmCall b = forage_probe_call();
    b.forage.enabled    = false;
    b.forage.budget_share = 1.0;
    const cyber::fleet::PromptFitPreview pa = cyber::fleet::preview_prompt_fit(a);
    const cyber::fleet::PromptFitPreview pb = cyber::fleet::preview_prompt_fit(b);
    CHECK(!pa.forage_ran && !pb.forage_ran);
    CHECK(pa.tokens_after == pb.tokens_after);
    CHECK(preview_text(pa) == preview_text(pb));
    CHECK(pa.tokens_history == pb.tokens_history && pa.tokens_forage == 0);

    LlmCall none = forage_probe_call(); /* enabled, but no candidates */
    const cyber::fleet::PromptFitPreview pn = cyber::fleet::preview_prompt_fit(none);
    CHECK(pn.forage_ran);
    CHECK(pn.forage_nodata == "NODATA:forager-no-context-source");
    CHECK(pn.tokens_after == pa.tokens_after);
    CHECK(preview_text(pn) == preview_text(pa));
    CHECK(pn.tokens_history == pa.tokens_history);

    /* Share 0 is a zero-budget forager: typed absence, no forage segment. */
    LlmCall zero = forage_share_call(0.0);
    const cyber::fleet::PromptFitPreview pz = cyber::fleet::preview_prompt_fit(zero);
    CHECK(pz.forage_ran);
    CHECK(pz.forage_nodata == "NODATA:zero-budget");
    CHECK(pz.forage_allowance == 0);
    CHECK(pz.tokens_forage == 0);
    CHECK(pz.tokens_history == pa.tokens_history);
}

/* Negative control: with the bound removed (share = 1.0) history IS evicted.
 * That is what proves the share, not luck, is what protects it above. */
void test_forage_negative_control_huge_share() {
    LlmCall off = forage_share_call(0.25);
    off.forage.enabled = false;
    const uint64_t baseline_history =
        cyber::fleet::preview_prompt_fit(off).tokens_history;
    const cyber::fleet::PromptFitPreview huge =
        cyber::fleet::preview_prompt_fit(forage_share_call(1.0));
    CHECK(huge.fits);
    CHECK(huge.tokens_forage > 0);
    CHECK(huge.tokens_history < baseline_history / 2);
    CHECK(huge.tokens_pinned > 0);
    print_share_row("100%  ", huge);
}

/* The newest history turns are protected: the hot pass runs over History
 * with its full share (forage has recency 0 and is pinned out of the section
 * pool), so the newest turn survives verbatim even when the share is large. */
void test_forage_keeps_recent_turns() {
    auto turns_call = []() {
        LlmCall call;
        call.spec.name = "forage-turns";
        call.spec.kind = "openai_compatible";
        call.model     = "forage-model";
        call.spec.model_windows[call.model] = 8192;
        call.messages.push_back({"system", "system rules"});
        for (int t = 0; t < 12; ++t) {
            std::string body = "TURN-" + std::to_string(t) + " ";
            for (int i = 0; i < 60; ++i) {
                body += "turn payload alpha beta gamma delta epsilon zeta\n";
            }
            call.messages.push_back({"user", body});
        }
        call.forage.enabled = true;
        return call;
    };
    LlmCall off = turns_call();
    off.forage.enabled = false;
    const cyber::fleet::PromptFitPreview base = cyber::fleet::preview_prompt_fit(off);
    CHECK(base.fits);

    LlmCall on = turns_call();
    on.forage.budget_share = 0.50;
    on.forage.candidates.push_back(forage_source(
        "src-a", cyber::context::ForageKind::WorkspaceSymbol,
        "build_prompt is declared in src/control/provider_transport.cpp", {"build_prompt"}));
    const cyber::fleet::PromptFitPreview p = cyber::fleet::preview_prompt_fit(on);
    CHECK(p.fits);
    const std::string text = preview_text(p);
    CHECK(text.find("TURN-11") != std::string::npos); /* newest turn kept */
    CHECK(p.tokens_pinned == base.tokens_pinned);
    print_share_row("turns ", p);
    print_share_row("turns0", base);
}

void test_forager_is_provider_agnostic() {
    LlmCall base = forage_probe_call();
    base.forage.candidates.push_back(forage_source(
        "src-a", cyber::context::ForageKind::WorkspaceSymbol,
        "build_prompt is declared in src/control/provider_transport.cpp", {"build_prompt"}));

    LlmCall local = base;
    local.spec.kind = "lmstudio"; // local LM Studio model
    LlmCall cloud = base;
    cloud.spec.kind = "openai_compatible";      // cloud OpenAI-compatible model

    const cyber::fleet::PromptFitPreview a = cyber::fleet::preview_prompt_fit(local);
    const cyber::fleet::PromptFitPreview b = cyber::fleet::preview_prompt_fit(cloud);
    CHECK(a.forage_ran && b.forage_ran);
    CHECK(a.forage_sha256 == b.forage_sha256);
    CHECK(a.forage_selected_ids == b.forage_selected_ids);
    CHECK(preview_text(a) == preview_text(b));
}

void test_plan36_egress_data_class_and_redaction(const fs::path& dir) {
    namespace pol = cyber::policy;
    pol::reset_egress_metrics();

    const auto profile = [](std::string name, std::string locality,
                            std::optional<bool> zdr, bool batch = false) {
        pol::ProviderEgressProfile p;
        p.provider     = std::move(name);
        p.locality     = std::move(locality);
        p.zdr_eligible = zdr;
        p.batch_surface = batch;
        return p;
    };
    const auto decide = [](pol::ProviderEgressProfile provider, std::string cls,
                           std::string payload, bool require_zdr = false,
                           bool redact = true) {
        pol::EgressRequest request;
        request.provider               = std::move(provider);
        request.declared_data_class    = std::move(cls);
        request.payload                = std::move(payload);
        request.require_zero_retention = require_zdr;
        request.redact                 = redact;
        return pol::evaluate_egress(request);
    };

    /* Restricted data never reaches a non-ZDR cloud surface. */
    pol::EgressDecision d = decide(profile("cloud-a", "cloud", false), "restricted", "hello");
    CHECK(!d.allowed);
    CHECK(d.status == "BLOCK:privacy:non-zdr-surface");
    CHECK(d.reason == "NODATA:privacy-zdr-blocked:cloud-a:non-zdr");

    /* Unknown ZDR eligibility is a block, never a pass. */
    d = decide(profile("cloud-b", "cloud", std::nullopt), "confidential", "hello");
    CHECK(!d.allowed);
    CHECK(d.reason == "NODATA:privacy-zdr-blocked:cloud-b:non-local-zdr-unknown");

    /* ZDR cloud passes; a batch surface is never ZDR-eligible. */
    d = decide(profile("cloud-z", "cloud", true), "restricted", "hello");
    CHECK(d.allowed);
    d = decide(profile("cloud-batch", "cloud", true, true), "restricted", "hello");
    CHECK(!d.allowed);
    CHECK(d.status == "BLOCK:privacy:non-zdr-batch-surface");

    /* Local passes every class; quarantine never leaves, even to ZDR cloud. */
    d = decide(profile("local", "local", std::nullopt), "restricted", "hello");
    CHECK(d.allowed);
    d = decide(profile("cloud-z", "cloud", true), "quarantine", "hello");
    CHECK(!d.allowed);
    CHECK(d.status == "BLOCK:privacy:quarantine-egress-denied");

    /* Hard zero-retention gate blocks a non-ZDR cloud even for internal data. */
    d = decide(profile("cloud-a", "cloud", false), "internal", "hello", true);
    CHECK(!d.allowed);
    CHECK(d.status == "BLOCK:privacy:zero-retention-required");

    /* Payload classification and redaction: marker KINDS and the receipt never
     * carry the secret bytes. */
    const std::string secret  = "sk-THISISNOTAREALKEY1234567890";
    const std::string payload = "contact alice@example.com with key " + secret;
    const pol::PayloadClassification classified = pol::classify_payload(payload);
    CHECK(classified.data_class == pol::DataClass::Secret);
    d = decide(profile("local", "local", std::nullopt), "", payload);
    CHECK(d.allowed);
    CHECK(d.detected_data_class == pol::DataClass::Secret);
    CHECK(d.effective_data_class == pol::DataClass::Internal);
    CHECK(d.sanitized_redaction);
    CHECK(d.redactions >= 2);
    CHECK(d.redacted_payload.find(secret) == std::string::npos);
    CHECK(d.redacted_payload.find("alice@example.com") == std::string::npos);
    CHECK(d.redacted_payload.find("[REDACTED:openai-key]") != std::string::npos);
    CHECK(d.redacted_payload.find("[REDACTED:email]") != std::string::npos);
    CHECK(d.receipt_json.find(secret) == std::string::npos);
    CHECK(d.receipt_json.find("alice@example.com") == std::string::npos);
    CHECK(d.receipt_json.find("openai-key") != std::string::npos);

    /* An undeclared secret payload is sanitized before a non-ZDR cloud egress;
     * the redaction cut-wire sends the detected class unchanged and blocks. */
    d = decide(profile("cloud-a", "cloud", false), "", payload);
    CHECK(d.allowed);
    CHECK(d.status == "ALLOW:redacted");
    d = decide(profile("cloud-a", "cloud", false), "", payload, false, false);
    CHECK(!d.allowed);
    CHECK(d.effective_data_class == pol::DataClass::Secret);

    /* Observable counters: 4 allowed / 6 blocked above. */
    const std::string metrics = pol::egress_metrics_json();
    CHECK(metrics.find("\"allowed\":4") != std::string::npos);
    CHECK(metrics.find("\"blocked\":6") != std::string::npos);
    CHECK(metrics.find("\"redaction_spans\":4") != std::string::npos);

    /* Production transport path: the same policy runs inside call_provider. */
    ::setenv("TEST_PT_EGRESS_KEY", "offline-dummy-not-a-real-key", 1);
    {
        LlmCall call;
        call.spec.name               = "egress-cloud";
        call.spec.kind               = "openai_compatible";
        call.spec.base_url           = "https://cloud.example/v1";
        call.spec.api_key_env        = "TEST_PT_EGRESS_KEY";
        call.spec.caps.zdr_compliant = false;
        call.model                   = "m";
        call.messages                = {{"user", "hello"}};
        call.data_class              = "restricted";
        const LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(!reply.ok);
        CHECK(reply.reason == "NODATA:privacy-zdr-blocked:egress-cloud:non-zdr");
    }
    {
        /* Batch is blocked even when the row claims ZDR. */
        LlmCall call;
        call.spec.name               = "egress-batch";
        call.spec.kind               = "openai_compatible";
        call.spec.base_url           = "https://api.anthropic.com/v1/messages/batches";
        call.spec.api_key_env        = "TEST_PT_EGRESS_KEY";
        call.spec.caps.zdr_compliant = true;
        call.model                   = "m";
        call.messages                = {{"user", "hello"}};
        call.data_class              = "restricted";
        const LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(!reply.ok);
        CHECK(reply.reason ==
              "NODATA:privacy-zdr-blocked:egress-batch:non-zdr-batch-surface");
    }
    {
        /* Allowed local egress redacts detected credentials on the wire. */
        MockHttpServer server(chat_completion_body("ok"));
        CHECK(server.port() > 0);
        const std::string config =
            "[[provider]]\n"
            "name = \"egress-local\"\n"
            "kind = \"openai_compatible\"\n"
            "base_url = \"http://127.0.0.1:" +
            std::to_string(server.port()) +
            "/v1\"\n"
            "api_key_env = \"TEST_PT_EGRESS_KEY\"\n"
            "model_ids = [\"m-local\"]\n"
            "context_window_tokens = 100000\n"
            "priority = 10\n"
            "enabled = true\n";
        Rig rig;
        CHECK(setup(rig, write_config(dir, "egress_local", config)));
        LlmCall call;
        call.spec     = spec_named(rig, "egress-local");
        call.model    = "m-local";
        call.messages = {{"user", "my key is " + secret}};
        const LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(reply.ok);
        const std::vector<std::string> requests = server.requests();
        CHECK(requests.size() == 1);
        if (!requests.empty()) {
            CHECK(requests[0].find(secret) == std::string::npos);
            CHECK(requests[0].find("[REDACTED:openai-key]") != std::string::npos);
        }
    }
    ::unsetenv("TEST_PT_EGRESS_KEY");
}

void test_plan36_zdr_data_class_ladder(const fs::path& dir) {
    namespace pol = cyber::policy;
    pol::reset_egress_metrics();

    const auto profile = [](std::string name, std::string locality,
                            std::optional<bool> zdr,
                            std::optional<int> days = std::nullopt,
                            bool batch = false) {
        pol::ProviderEgressProfile p;
        p.provider       = std::move(name);
        p.locality       = std::move(locality);
        p.zdr_eligible   = zdr;
        p.retention_days = days;
        p.batch_surface  = batch;
        return p;
    };
    const auto decide = [](const pol::ProviderEgressProfile& provider, std::string cls,
                           std::string payload = "hello", bool require_zdr = false,
                           bool redact = true) {
        pol::EgressRequest request;
        request.provider               = provider;
        request.declared_data_class    = std::move(cls);
        request.payload                = std::move(payload);
        request.require_zero_retention = require_zdr;
        request.redact                 = redact;
        return pol::evaluate_egress(request);
    };

    struct ClassCase {
        const char*        label;
        pol::DataClass     cls;
        pol::RetentionFloor floor;
    };
    const std::vector<ClassCase> classes = {
        {"public", pol::DataClass::Public, pol::RetentionFloor::Standard},
        {"internal", pol::DataClass::Internal, pol::RetentionFloor::Standard},
        {"pii", pol::DataClass::Pii, pol::RetentionFloor::ZeroRetention},
        {"confidential", pol::DataClass::Confidential, pol::RetentionFloor::ZeroRetention},
        {"restricted", pol::DataClass::Restricted, pol::RetentionFloor::ZeroRetention},
        {"secret", pol::DataClass::Secret, pol::RetentionFloor::NoStore},
        {"quarantine", pol::DataClass::Quarantine, pol::RetentionFloor::Never},
        {"mystery-label", pol::DataClass::Unknown, pol::RetentionFloor::ZeroRetention},
    };
    struct ModeCase {
        const char*                   label;
        pol::ProviderEgressProfile    profile;
        pol::RetentionMode            mode;
    };
    const std::vector<ModeCase> modes = {
        {"standard", profile("cloud-std", "cloud", false), pol::RetentionMode::Standard},
        {"zdr", profile("cloud-zdr", "cloud", true), pol::RetentionMode::ZeroRetention},
        {"no-store", profile("cloud-ns", "cloud", false, 0), pol::RetentionMode::NoStore},
        {"unknown", profile("cloud-unknown", "cloud", std::nullopt),
         pol::RetentionMode::Unknown},
        {"batch", profile("cloud-batch", "cloud", true, std::nullopt, true),
         pol::RetentionMode::Standard},
    };

    /* Full class x retention matrix: the class floor, not a caller flag,
     * decides admission. Every refusal is typed. */
    for (const ClassCase& c : classes) {
        for (const ModeCase& m : modes) {
            const pol::EgressDecision d = decide(m.profile, c.label);
            bool want = false;
            if (c.floor == pol::RetentionFloor::Standard) {
                want = true; /* standard retention is enough (batch included) */
            } else if (c.floor == pol::RetentionFloor::ZeroRetention) {
                want = pol::retention_mode_rank(m.mode) >=
                       pol::retention_mode_rank(pol::RetentionMode::ZeroRetention);
            } else if (c.floor == pol::RetentionFloor::NoStore) {
                want = pol::retention_mode_rank(m.mode) >=
                       pol::retention_mode_rank(pol::RetentionMode::NoStore);
            } else {
                want = false; /* quarantine never leaves */
            }
            CHECK(d.allowed == want);
            CHECK(d.retention_mode == m.mode);
            CHECK(d.required_retention == c.floor);
            if (!want) {
                CHECK(d.status.rfind("BLOCK:privacy:", 0) == 0);
                CHECK(d.reason.rfind("NODATA:", 0) == 0);
            }
        }
    }

    /* Local processing is not an export: every class is admitted. */
    for (const ClassCase& c : classes) {
        const pol::EgressDecision d =
            decide(profile("local", "local", std::nullopt), c.label);
        CHECK(d.allowed);
    }

    /* A ZDR claim contradicted by a positive retention declaration is
     * resolved to the WORSE fact, never optimistically. */
    pol::EgressDecision d = decide(profile("cloud-conflict", "cloud", true, 30),
                                   "restricted");
    CHECK(!d.allowed);
    CHECK(d.retention_mode == pol::RetentionMode::Standard);
    CHECK(d.retention_conflict);
    CHECK(d.status == "BLOCK:privacy:non-zdr-surface");
    CHECK(d.receipt_json.find("\"retention_conflict\":true") != std::string::npos);

    /* require-zero-retention is satisfied by no-store (stronger) and by ZDR,
     * never by standard retention. */
    CHECK(decide(profile("cloud-ns2", "cloud", false, 0), "internal", "hello", true)
              .allowed);
    CHECK(decide(profile("cloud-zdr2", "cloud", true), "internal", "hello", true)
              .allowed);
    d = decide(profile("cloud-std2", "cloud", false), "internal", "hello", true);
    CHECK(!d.allowed);
    CHECK(d.status == "BLOCK:privacy:zero-retention-required");

    /* Redaction can lower the class; the redaction cut-wire cannot. A secret
     * payload on a ZDR (not no-store) surface is refused without redaction. */
    const std::string secret = "sk-THISISNOTAREALKEY1234567890";
    d = decide(profile("cloud-zdr", "cloud", true), "", "key " + secret, false, false);
    CHECK(!d.allowed);
    CHECK(d.status == "BLOCK:privacy:retention-insufficient");
    CHECK(d.reason == "NODATA:privacy-no-store-required:cloud-zdr:secret");
    d = decide(profile("cloud-zdr", "cloud", true), "", "key " + secret);
    CHECK(d.allowed);
    CHECK(d.sanitized_redaction);
    d = decide(profile("cloud-ns", "cloud", false, 0), "", "key " + secret, false, false);
    CHECK(d.allowed);
    CHECK(d.reason == "MODEL:egress-allowed:no-store");
    CHECK(d.receipt_json.find("\"required_retention\":\"no-store\"") !=
          std::string::npos);

    /* Production transport path: the structural class reaches the egress gate
     * and a Secret class is refused on a merely-ZDR cloud surface. */
    ::setenv("TEST_PT_EGRESS_KEY", "offline-dummy-not-a-real-key", 1);
    {
        LlmCall call;
        call.spec.name               = "egress-secret-zdr";
        call.spec.kind               = "openai_compatible";
        call.spec.base_url           = "https://cloud.example/v1";
        call.spec.api_key_env        = "TEST_PT_EGRESS_KEY";
        call.spec.caps.zdr_compliant = true;
        call.model                   = "m";
        call.messages                = {{"user", "hello"}};
        call.data_class              = "secret";
        const LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(!reply.ok);
        CHECK(reply.reason ==
              "NODATA:privacy-no-store-required:egress-secret-zdr:secret");
    }
    /* Dispatch -> transport propagation: a privacy-flagged dispatch carries
     * its class and hard retention request onto the LlmCall. */
    {
        PoolDispatch dispatch;
        dispatch.data_class     = "restricted";
        dispatch.require_zdr    = true;
        dispatch.privacy_strict = true;
        LlmCall call;
        cyber::fleet::apply_dispatch_request(dispatch, call);
        CHECK(call.data_class == "restricted");
        CHECK(call.require_zero_retention);
        /* The cut-wire: an unflagged dispatch carries neither field. */
        PoolDispatch plain;
        LlmCall plain_call;
        cyber::fleet::apply_dispatch_request(plain, plain_call);
        CHECK(plain_call.data_class.empty());
        CHECK(!plain_call.require_zero_retention);
        /* Isolation controls: each field propagates on its own. data_class
         * alone carries no retention demand; privacy_strict alone and
         * require_zdr alone each demand zero retention; a plain dispatch
         * stays the legacy cut-wire. */
        PoolDispatch class_only;
        class_only.data_class = "confidential";
        LlmCall class_only_call;
        cyber::fleet::apply_dispatch_request(class_only, class_only_call);
        CHECK(class_only_call.data_class == "confidential");
        CHECK(!class_only_call.require_zero_retention);
        PoolDispatch strict_only;
        strict_only.privacy_strict = true;
        LlmCall strict_only_call;
        cyber::fleet::apply_dispatch_request(strict_only, strict_only_call);
        CHECK(strict_only_call.data_class.empty());
        CHECK(strict_only_call.require_zero_retention);
        PoolDispatch zdr_only;
        zdr_only.require_zdr = true;
        LlmCall zdr_only_call;
        cyber::fleet::apply_dispatch_request(zdr_only, zdr_only_call);
        CHECK(zdr_only_call.data_class.empty());
        CHECK(zdr_only_call.require_zero_retention);
        ::unsetenv("TEST_PT_EGRESS_KEY");
    }
    (void)dir;
}

void test_plan36_spend_429_prefix_and_lmstudio_rejection(const fs::path& dir) {
    ::setenv("TEST_PT_P36_KEY", "offline-dummy-not-a-real-key", 1);

    const auto p36_config = [&dir](const std::string& name, const std::string& kind,
                                   const std::string& base_url, const std::string& model,
                                   const std::string& dialect,
                                   const std::string& extra = {}) {
        return write_config(
            dir, name,
            "[[provider]]\n"
            "name = \"" + name + "\"\n"
            "kind = \"" + kind + "\"\n"
            "base_url = \"" + base_url + "\"\n"
            "api_key_env = \"TEST_PT_P36_KEY\"\n"
            "model_ids = [\"" + model + "\"]\n"
            "context_window_tokens = 100000\n"
            "supports_reasoning_effort = false\n" +
            (dialect.empty() ? std::string() : "dialect = \"" + dialect + "\"\n") +
            extra + "priority = 10\n"
            "enabled = true\n");
    };
    const auto call_once = [](const std::string& config, const std::string& name,
                              const std::string& model) {
        Rig rig;
        CHECK(setup(rig, config));
        LlmCall call;
        call.spec = spec_named(rig, name);
        call.model = model;
        call.messages = {{"user", "hello"}};
        return call;
    };

    /* CW_36_14: billing / spend-cap 429 is typed and never retried. */
    {
        MockHttpServer server("{}");
        CHECK(server.port() > 0);
        server.queue_response(
            429, R"JSON({"error":{"code":"enforced_spend_limit_reached","message":"billing spend limit"}})JSON");
        const std::string config = p36_config(
            "p36-spend-gem", "openai_compatible",
            "http://127.0.0.1:" + std::to_string(server.port()), "m-spend", "gemini");
        const LlmCall call = call_once(config, "p36-spend-gem", "m-spend");
        const LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(!reply.ok);
        CHECK(reply.reason.rfind("NODATA:enforced_spend_limit_reached", 0) == 0);
        CHECK(server.requests().size() == 1);
    }
    {
        MockHttpServer server("{}");
        CHECK(server.port() > 0);
        server.queue_response(
            429, R"JSON({"error":{"type":"billing","message":"enforced_spend_limit_reached"}})JSON");
        const std::string config = p36_config(
            "p36-spend-anth", "openai_compatible",
            "http://127.0.0.1:" + std::to_string(server.port()), "m-spend-a", "anthropic");
        const LlmCall call = call_once(config, "p36-spend-anth", "m-spend-a");
        const LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(!reply.ok);
        CHECK(reply.reason.rfind("NODATA:enforced_spend_limit_reached", 0) == 0);
        CHECK(server.requests().size() == 1);
    }

    /* CW_36_15: Q4_K_M cache divergence refuses prefix-cache reuse before wire. */
    {
        const std::string config = p36_config(
            "p36-q4", "openai_compatible", "https://invalid.example/v1",
            "qwen3-8b-Q4_K_M", "openai_compat");
        Rig rig;
        CHECK(setup(rig, config));
        LlmCall call;
        call.spec = spec_named(rig, "p36-q4");
        call.model = "qwen3-8b-Q4_K_M";
        call.messages = {{"user", "hello"}};
        call.require_prefix_reuse = true;
        const LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(!reply.ok);
        CHECK(reply.reason == "NODATA:kv-cache-divergent:Q4_K_M");
        std::string reason;
        CHECK(cyber::fleet::prefix_cache_equivalence_allowed(call.spec, "m-fp16", &reason));
        CHECK(reason.empty());
    }

    /* Retired SubQ fails closed before key lookup / egress. */
    {
        LlmCall call;
        call.spec.name = "subq";
        call.spec.kind = "subq";
        call.spec.base_url = "https://api.subq.ai/v1";
        call.spec.api_key_env = "TEST_PT_P36_KEY";
        call.model = "subq-savant-1.4";
        call.messages = {{"user", "hello"}};
        const LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(!reply.ok);
        CHECK(reply.reason == "NODATA:provider-retired:subq");
    }

    /* LM Studio rejects an undeclared reasoning effort before opening a socket. */
    {
        const std::string config = p36_config(
            "p36-lm-reject", "lmstudio", "http://127.0.0.1:9/v1", "m-local", "");
        Rig rig;
        CHECK(setup(rig, config));
        LlmCall call;
        call.spec = spec_named(rig, "p36-lm-reject");
        call.model = "m-local";
        call.messages = {{"user", "hello"}};
        call.reasoning_effort = "high";
        const LlmReply reply = cyber::fleet::call_provider(call);
        CHECK(!reply.ok);
        CHECK(reply.reason == "NODATA:reasoning-effort-unsupported:high");
    }

    ::unsetenv("TEST_PT_P36_KEY");
}

/* Plan 05 CW_LEVI_ROUTER_UNWIRED: the LEVI 90/10 router is evaluated on the
 * real ModelRouter selection path for 100 tasks. Default is advisory (byte-
 * identical ranking to pre-LEVI); CYBER_LEVI_ROUTER=1 opts into applying the
 * quiet-hours lane (local GPU blocked -> FRONTIER_10). */
void test_levi_router_production_selection(const fs::path& dir) {
    const char* kLeviProviders = R"TOML(
[[provider]]
name = "local-high"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["local-1"]
context_window_tokens = 65536
priority = 50
enabled = true

[[provider]]
name = "cloud-low"
kind = "openai_compatible"
base_url = "https://cloud.example/v1"
api_key_env = "TEST_PT_KEY"
model_ids = ["cloud-1"]
context_window_tokens = 1000000
priority = 10
enabled = true
)TOML";
    const std::string cfg = write_config(dir, "levi_providers", kLeviProviders);
    Rig rig;
    CHECK(setup(rig, cfg));

    /* Pin the router's own sleep-zone clock to an awake local hour so the
     * matched control is not dominated by the host clock. */
    std::time_t now = std::time(nullptr);
    std::tm     local{};
    CHECK(localtime_r(&now, &local) != nullptr);
    local.tm_hour = 14;
    local.tm_min  = 0;
    local.tm_sec  = 0;
    const std::time_t awake = std::mktime(&local);
    rig.router.set_now(static_cast<int64_t>(awake));

    const char* old_levi = std::getenv("CYBER_LEVI_ROUTER");
    const char* old_hour = std::getenv(cyber::fleet::kLocalHourOverrideEnv);
    const bool  had_levi = old_levi != nullptr;
    const bool  had_hour = old_hour != nullptr;
    const std::string saved_levi = had_levi ? old_levi : "";
    const std::string saved_hour = had_hour ? old_hour : "";
    struct RestoreEnv {
        const char* name;
        bool had;
        std::string saved;
        ~RestoreEnv() {
            if (had) ::setenv(name, saved.c_str(), 1);
            else ::unsetenv(name);
        }
    } restore_levi{"CYBER_LEVI_ROUTER", had_levi, saved_levi},
      restore_hour{cyber::fleet::kLocalHourOverrideEnv, had_hour, saved_hour};

    cyber::control::RouteRequest req;
    req.task_class     = "chat";
    req.context_tokens = 128;

    /* (a) matched control: advisory default preserves ranking even when the
     * clock override would block local GPU. */
    ::unsetenv("CYBER_LEVI_ROUTER");
    ::setenv(cyber::fleet::kLocalHourOverrideEnv, "23", 1);
    cyber::fleet::reset_levi_route_telemetry_for_test();
    std::string control_provider;
    bool        deterministic = true;
    for (int i = 0; i < 100; ++i) {
        const cyber::control::RouteChoice c = rig.router.choose(req);
        if (i == 0) control_provider = c.provider;
        if (c.provider != control_provider) deterministic = false;
    }
    check(deterministic,
          "advisory LEVI keeps deterministic provider choice across 100 tasks", __LINE__);
    check(cyber::fleet::levi_route_call_count() == 100,
          "100 production selections invoke LeviFleetRouter::route (count > 0)", __LINE__);
    check(control_provider == "local-high",
          "advisory default preserves pre-LEVI ranking (local-high still chosen)", __LINE__);

    /* (b) explicit enforcement applies the quiet-hours lane. */
    ::setenv("CYBER_LEVI_ROUTER", "1", 1);
    cyber::fleet::reset_levi_route_telemetry_for_test();
    const cyber::control::RouteChoice enforced = rig.router.choose(req);
    check(cyber::fleet::levi_route_call_count() == 1,
          "one production selection invokes LeviFleetRouter::route once", __LINE__);
    check(cyber::fleet::levi_route_last_lane() == "FRONTIER_10",
          "quiet-hours production lane is FRONTIER_10, got: " +
              cyber::fleet::levi_route_last_lane(), __LINE__);
    check(enforced.provider == "cloud-low",
          "quiet-hours enforcement selects the frontier route, got: " +
              enforced.provider, __LINE__);
    check(enforced.ok(), "enforced quiet-hours choice is a valid route", __LINE__);

    ::unsetenv("CYBER_LEVI_ROUTER");
    ::unsetenv(cyber::fleet::kLocalHourOverrideEnv);
}

/* ================= Plan 36: provider WAL authority ================= */

void test_plan36_wal_authority_and_integrity(const fs::path& dir) {
    using namespace cyber::fleet;

    CapabilityMatrix matrix;
    ModelCapabilities alpha;
    alpha.provider          = "alpha";
    alpha.model             = "a-1";
    alpha.supports_tools    = true;
    alpha.context_window    = 8192;
    alpha.zdr_compliant     = true;
    ModelCapabilities beta;
    beta.provider           = "beta";
    beta.model              = "b-1";
    beta.supports_streaming = false;
    matrix.set(alpha);
    matrix.set(beta);
    matrix.set_version(9);

    const std::string control_db = (dir / "plan36_wal_authority" / "control.db").string();
    const std::string frontier   = cyber::storage::derive_frontier_db_path(control_db);
    std::string       err;

    /* (a) WAL-authoritative mode: no JSON sidecar is created at all; the WAL
     * is the only store and a load round-trips through it. */
    CapabilityPersistOptions wal_only;
    wal_only.wal_authoritative = true;
    CHECK(persist_capability_matrix(matrix, control_db, wal_only, &err));
    CHECK(!fs::exists(capability_matrix_path(control_db)));
    CHECK(fs::exists(frontier));

    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(frontier, true, &err));
    CHECK(wal.row_count("provider_capabilities", &err) ==
          static_cast<int64_t>(matrix.size()));
    const auto alpha_kv = wal.get_kv("provider_capabilities",
                                     capability_wal_key(alpha), &err);
    CHECK(alpha_kv.has_value());
    const std::string alpha_old_value = alpha_kv.has_value() ? alpha_kv->value_json : "";
    const int64_t     alpha_old_ts    = alpha_kv.has_value() ? alpha_kv->updated_ts_ns : 0;
    wal.close();

    CapabilityMatrix back;
    CHECK(load_capability_matrix(control_db, &back, &err));
    CHECK(back.size() == matrix.size());
    const ModelCapabilities* back_alpha = back.find("alpha", "a-1");
    CHECK(back_alpha != nullptr);
    if (back_alpha != nullptr) {
        CHECK(capability_row_json(*back_alpha) == capability_row_json(alpha));
    }

    /* (b) the sidecar is a view, never an authority: replay an old sidecar
     * after the WAL moved on and the WAL value still wins. */
    CapabilityMatrix changed = matrix;
    ModelCapabilities alpha_changed = alpha;
    alpha_changed.supports_tools = false;
    changed.set(alpha_changed);
    changed.set_version(12);
    CHECK(persist_capability_matrix(changed, control_db, &err)); /* legacy dual-write */
    {
        std::ofstream replay(capability_matrix_path(control_db), std::ios::trunc);
        replay << matrix.to_json() << '\n';
    }
    CapabilityMatrix replayed;
    CHECK(load_capability_matrix(control_db, &replayed, &err));
    const ModelCapabilities* replayed_alpha = replayed.find("alpha", "a-1");
    CHECK(replayed_alpha != nullptr);
    if (replayed_alpha != nullptr) {
        CHECK(replayed_alpha->supports_tools.has_value());
        CHECK(!*replayed_alpha->supports_tools); /* WAL value, not the replayed sidecar */
        CHECK(capability_row_json(*replayed_alpha) == capability_row_json(alpha_changed));
    }

    /* (c) replay one old WAL row (old value + old snapshot stamp) through the
     * public KV writer: the newer snapshot wins and the stale row is never
     * trusted. */
    {
        cyber::storage::FrontierWalStore rw;
        CHECK(rw.open(frontier, false, &err));
        CHECK(rw.put_kv("provider_capabilities", capability_wal_key(alpha),
                        alpha_old_value, alpha_old_ts, nullptr, &err));
        rw.close();
    }
    CapabilityMatrix after_replay;
    CHECK(load_capability_matrix(control_db, &after_replay, &err));
    CHECK(after_replay.find("alpha", "a-1") == nullptr); /* replayed row rejected */
    CHECK(after_replay.find("beta", "b-1") != nullptr);

    /* (d) tamper one row's envelope through the public KV writer: the embedded
     * matrix_row_sha256 no longer matches the row, so the load fails closed
     * with a typed RED reason instead of trusting it. */
    {
        cyber::storage::FrontierWalStore rw;
        CHECK(rw.open(frontier, false, &err));
        const auto beta_kv = rw.get_kv("provider_capabilities", capability_wal_key(beta), &err);
        CHECK(beta_kv.has_value());
        const int64_t beta_ts = beta_kv.has_value() ? beta_kv->updated_ts_ns : 0;
        std::string tampered = capability_wal_value_json(beta);
        const std::string from = "\"supports_streaming\":false";
        const std::string to   = "\"supports_streaming\":true";
        const std::size_t at   = tampered.find(from);
        CHECK(at != std::string::npos);
        if (at != std::string::npos) tampered.replace(at, from.size(), to);
        CHECK(rw.put_kv("provider_capabilities", capability_wal_key(beta), tampered,
                        beta_ts, nullptr, &err));
        rw.close();
    }
    CapabilityMatrix tampered_out;
    err.clear();
    CHECK(!load_capability_matrix(control_db, &tampered_out, &err));
    CHECK(err.rfind("RED:provider-capability-wal-", 0) == 0);

    /* (e) fail-closed persistence: a WAL path that cannot open is a typed
     * error and the JSON view is never written. */
    const std::string bad_control = (dir / "plan36_wal_fail" / "control.db").string();
    fs::create_directories(cyber::storage::derive_frontier_db_path(bad_control));
    err.clear();
    CHECK(!persist_capability_matrix(matrix, bad_control, &err));
    CHECK(!err.empty());
    CHECK(!fs::exists(capability_matrix_path(bad_control)));

    /* (f) determinism: the same WAL loads to the same canonical JSON. */
    CapabilityMatrix det_a;
    CapabilityMatrix det_b;
    const std::string det_db = (dir / "plan36_wal_det" / "control.db").string();
    CHECK(persist_capability_matrix(matrix, det_db, wal_only, &err));
    CHECK(load_capability_matrix(det_db, &det_a, &err));
    CHECK(load_capability_matrix(det_db, &det_b, &err));
    CHECK(det_a.to_json() == det_b.to_json());
}

/* ================= Plan 36: 429 retry policy ================= */

void test_plan36_429_retry_policy() {
    using namespace cyber::fleet;

    /* Stop classes: billing / spend / usage caps never retry (CW_36_14). */
    for (const char* body : {
             "{\"error\":{\"code\":\"enforced_spend_limit_reached\"}}",
             "insufficient_quota: credit balance exhausted",
             "billing_hard_limit reached",
             "usage_limit exceeded",
         }) {
        const RateLimit429Decision d = decide_http_429_retry(body);
        CHECK(!d.retry);
        CHECK(d.cls == RateLimit429Class::QuotaExhausted);
        CHECK(d.reason.rfind("NODATA:enforced_spend_limit_reached", 0) == 0);
    }

    /* Matched control: a retryable class with no Retry-After keeps the
     * pre-policy seeded exponential backoff (no override). */
    const RateLimit429Decision rpm = decide_http_429_retry("requests per min limit");
    CHECK(rpm.retry);
    CHECK(rpm.cls == RateLimit429Class::RateLimitRpm);
    CHECK(!rpm.honor_retry_after);
    CHECK(rpm.delay_ms == 0);
    CHECK(rpm.reason == "ETransport:ERateLimited:429");

    /* Retry-After is honored (case-insensitive header, whitespace tolerated). */
    const RateLimit429Decision ra =
        decide_http_429_retry("requests per min limit", {{"Retry-After", "2"}});
    CHECK(ra.retry && ra.honor_retry_after && ra.delay_ms == 2000);
    const RateLimit429Decision ra_tpm =
        decide_http_429_retry("tokens per min limit", {{"retry-after", " 1 "}});
    CHECK(ra_tpm.cls == RateLimit429Class::RateLimitTpm);
    CHECK(ra_tpm.retry && ra_tpm.honor_retry_after && ra_tpm.delay_ms == 1000);

    /* Bounded: an absurd Retry-After is capped, never unbounded sleep. */
    const RateLimit429Decision capped =
        decide_http_429_retry("slow down", {{"retry-after", "9999"}});
    CHECK(capped.retry && capped.honor_retry_after && capped.delay_ms == 60000);

    /* An HTTP-date Retry-After is typed not-honored: default backoff stays. */
    const RateLimit429Decision date_form = decide_http_429_retry(
        "slow down", {{"retry-after", "Wed, 21 Oct 2015 07:28:00 GMT"}});
    CHECK(date_form.retry && !date_form.honor_retry_after && date_form.delay_ms == 0);

    /* The provider's explicit veto outranks the class (Anthropic 529). */
    const RateLimit429Decision veto =
        decide_http_429_retry("server is overloaded", {{"x-should-retry", "false"}});
    CHECK(!veto.retry);
    CHECK(veto.reason.find("x-should-retry-false") != std::string::npos);

    /* A transient overload without the veto retries. */
    const RateLimit429Decision overloaded = decide_http_429_retry("server is overloaded");
    CHECK(overloaded.retry);
    CHECK(overloaded.cls == RateLimit429Class::OverloadedTransient);

    /* Determinism: identical input -> identical decision. */
    for (int i = 0; i < 3; ++i) {
        const RateLimit429Decision d =
            decide_http_429_retry("tokens per min", {{"retry-after", "3"}});
        CHECK(d.retry && d.honor_retry_after && d.delay_ms == 3000);
    }
}

/* ================= Plan 36: LIDAR drift in router selection ================= */

void test_plan36_lidar_router_and_receipt(const fs::path& dir) {
    const std::string config = write_config(dir, "plan36_lidar", R"TOML(
[[provider]]
name = "primary"
kind = "openai_compatible"
base_url = "https://primary.example/v1"
model_ids = ["p-model"]
context_window_tokens = 200000
priority = 100
enabled = true
locality = "cloud"

[[provider]]
name = "fallback"
kind = "openai_compatible"
base_url = "https://fallback.example/v1"
model_ids = ["f-model"]
context_window_tokens = 200000
priority = 50
enabled = true
locality = "cloud"
)TOML");

    cyber::control::ModelRouter router;
    std::string err;
    CHECK(router.load(config, err));

    /* Pin an awake local hour so the quiet-hours filter is not the variable. */
    const std::time_t now = std::time(nullptr);
    std::tm           local{};
    CHECK(localtime_r(&now, &local) != nullptr);
    local.tm_hour = 14;
    local.tm_min  = 0;
    local.tm_sec  = 0;
    router.set_now(static_cast<int64_t>(std::mktime(&local)));

    cyber::control::RouteRequest request;
    request.task_class     = "codegen";
    request.goal_kind      = "code";
    request.context_tokens = 1000;

    CHECK(router.choose(request).provider == "primary");
    /* Matched control: no drift, deterministic across repeated ranks. */
    CHECK(router.choose(request).provider == router.choose(request).provider);

    cyber::fleet::LidarCheckResult drift;
    drift.drift_detected  = true;
    drift.status          = "RED:provider-model-drift";
    drift.max_score_delta = 0.42;
    drift.drifted_case_ids.push_back("post_edit_null_guard");
    router.apply_lidar_check("primary", "p-model", drift);
    CHECK(router.lidar_drift_detected("primary", "p-model"));

    std::vector<cyber::control::RouteExclusion> excluded;
    const auto ranked = router.rank(request, &excluded);
    CHECK(!ranked.empty());
    if (!ranked.empty()) CHECK(ranked.front().provider == "fallback");
    bool typed_drift = false;
    for (const auto& ex : excluded) {
        if (ex.provider == "primary" &&
            ex.reason.find("RED:provider-model-drift") != std::string::npos &&
            ex.reason.find("NODATA:model-replaced-unverified") != std::string::npos) {
            typed_drift = true;
        }
    }
    CHECK(typed_drift);
    CHECK(router.choose(request).provider == "fallback");

    /* Routing receipt: the decision is receipted with the drift exclusion and
     * the payload SHA is self-consistent; identical inputs -> identical bytes. */
    std::vector<cyber::control::RoutingReceipt> receipts;
    router.set_routing_receipt_sink(
        [&receipts](const cyber::control::RoutingReceipt& rec, std::string*) {
            receipts.push_back(rec);
            return true;
        });
    (void)router.choose(request);
    (void)router.choose(request);
    CHECK(receipts.size() == 2);
    if (receipts.size() == 2) {
        CHECK(receipts[0].payload_json == receipts[1].payload_json);
        CHECK(receipts[0].receipt_sha256 ==
              cyber::core::sha256_hex(receipts[0].payload_json));
        CHECK(receipts[0].payload_json.find("\"chosen_provider\":\"fallback\"") !=
              std::string::npos);
        CHECK(receipts[0].gates_json.find("\"lidar_drift_ok\":false") !=
              std::string::npos);
        CHECK(receipts[0].payload_json.find("RED:provider-model-drift") !=
              std::string::npos);
        CHECK(receipts[0].gates_json.find("\"privacy_gate\":\"off\"") !=
              std::string::npos);
    }

    /* The same receipt through the WAL sink (routing_receipts table). */
    const std::string receipt_db = (dir / "plan36_routing" / "frontier.db").string();
    router.set_routing_receipt_sink({});
    router.set_routing_receipt_wal_path(receipt_db);
    CHECK(router.routing_receipt_open_error().empty());
    (void)router.choose(request);
    {
        cyber::storage::FrontierWalStore rwal;
        CHECK(rwal.open(receipt_db, true, &err));
        const auto rows = rwal.read_receipts("routing_receipts", 16, &err);
        CHECK(rows.size() == 1);
        if (!rows.empty()) {
            CHECK(rows[0].payload_json.find("\"chosen_provider\":\"fallback\"") !=
                  std::string::npos);
            CHECK(rows[0].payload_json.find("RED:provider-model-drift") !=
                  std::string::npos);
        }
        CHECK(rwal.verify_chain("routing_receipts", &err));
        rwal.close();
    }
    router.set_routing_receipt_wal_path("");

    /* Re-probed and cleared: the primary row is eligible again. */
    router.clear_lidar_drift("primary", "p-model");
    CHECK(!router.lidar_drift_detected("primary", "p-model"));
    CHECK(router.choose(request).provider == "primary");
}

int main() {
    const fs::path    dir        = scratch_dir();
    const std::string multi      = write_config(dir, "providers", kProviders);
    const std::string single     = write_config(dir, "single", kSingleProvider);

    std::cout << "-- url_host --\n";
    test_url_host();
    test_grammar_enforcement_for_dialects();

    std::cout << "\n-- parse_proposals: valid payload returns proposals --\n";
    test_parse_proposals_valid_payload();

    std::cout << "\n-- strip_single_json_fence + fenced proposal validation --\n";
    test_strip_single_json_fence();
    test_fenced_proposal_validation(single);

    std::cout << "\n-- call_provider --\n";
    test_call_provider_no_api_key();
    test_call_provider_unknown_kind();

    std::cout << "\n-- pool proposer: every provider/model dispatched --\n";
    test_pool_proposer_covers_every_provider(multi);

    std::cout << "\n-- pool proposer: survivors kept, failure typed --\n";
    test_pool_proposer_keeps_survivors(multi);

    std::cout << "\n-- pool proposer: a refusal is not a success --\n";
    test_pool_proposer_refusal_is_not_success(multi);

    std::cout << "\n-- pool proposer: all failing --\n";
    test_pool_proposer_all_failing(multi);

    std::cout << "\n-- pool proposer: receipt determinism --\n";
    test_pool_proposer_receipt_deterministic(single);

    std::cout << "\n-- process pool binding: ON/OFF differential --\n";
    test_process_pool_binding_differential(dir);

    std::cout << "\n-- context receipt: model window wins over the 4M row --\n";
    test_context_receipt_honours_model_window();

    std::cout << "\n-- forager: selected sources in the prompt, receipt stable --\n";
    test_forager_selects_into_prompt(dir);

    std::cout << "\n-- forager: cut-wire + no-source is typed, not empty --\n";
    test_forager_cut_wire_and_no_source();

    std::cout << "\n-- forager: fetch failure is typed --\n";
    test_forager_fetch_failure_is_typed();

    std::cout << "\n-- forager: same path for local and cloud models --\n";
    test_forager_is_provider_agnostic();

    std::cout << "\n-- forage fairness: history eviction bounded by the share --\n";
    test_forage_share_bounds_history();

    std::cout << "\n-- forage fairness: bounded at 10/25/50% --\n";
    test_forage_bounded_across_shares();

    std::cout << "\n-- forage fairness: cut-wire exact, share-independent --\n";
    test_forage_cut_wire_exact();

    std::cout << "\n-- forage fairness: negative control at 100% evicts history --\n";
    test_forage_negative_control_huge_share();

    std::cout << "\n-- forage fairness: newest history turns protected --\n";
    test_forage_keeps_recent_turns();

    std::cout << "\n-- models URL alias + nested limit.context precedence --\n";
    test_models_url_and_nested_limit_precedence(dir);

    std::cout << "\n-- lmstudio transport: quiet-unload seam installed --\n";
    test_lmstudio_transport_quiet_seam(dir);

    std::cout << "\n-- reasoning channel: split, never abort --\n";
    test_reasoning_channel_split();

    std::cout << "\n-- bearer: undeclared effort is omitted/refused --\n";
    test_bearer_omits_undeclared_effort(dir);

    std::cout << "\n-- bearer: finish reason and usage cross the seam --\n";
    test_bearer_carries_finish_reason_and_usage(dir);

    std::cout << "\n-- bearer: allowed effort set is enforced --\n";
    test_reasoning_effort_allowed_set(dir);

    std::cout << "\n-- anthropic dialect: wire shape + reply lift --\n";
    test_anthropic_request_and_reply(dir);

    std::cout << "\n-- anthropic dialect: unsupported fields omitted/refused --\n";
    test_anthropic_omits_unsupported_fields(dir);

    std::cout << "\n-- gemini dialect: wire shape + reply lift --\n";
    test_gemini_request_and_reply(dir);

    std::cout << "\n-- gemini dialect: unsupported fields omitted --\n";
    test_gemini_omits_unsupported_fields(dir);

    std::cout << "\n-- dispatch surface: production attempt forwards (anthropic) --\n";
    test_production_attempt_forwards_surface_anthropic(dir);

    std::cout << "\n-- dispatch surface: production attempt forwards (gemini) --\n";
    test_production_attempt_forwards_surface_gemini(dir);

    std::cout << "\n-- dispatch surface: production attempt forwards (openai) --\n";
    test_production_attempt_forwards_surface_openai(dir);

    std::cout << "\n-- dispatch surface: undeclared effort is a typed refusal --\n";
    test_production_attempt_effort_refusal(dir);

    std::cout << "\n-- dialect error taxonomy: EProtocol / 401 fatal / 429 retry --\n";
    test_dialect_error_taxonomy(dir);

    std::cout << "\n-- chat stream gate: opt-in / TTY / --no-stream --\n";
    test_chat_stream_gate();

    std::cout << "\n-- SSE streaming: deltas, typed failure, abort, fallback --\n";
    test_streaming_transport(dir);

    std::cout << "\n-- Plan 36: spend 429 no-retry, prefix divergence, SubQ retired, LM Studio rejection --\n";
    test_plan36_spend_429_prefix_and_lmstudio_rejection(dir);

    std::cout << "\n-- Plan 36: egress data-class policy, ZDR gate, redaction --\n";
    test_plan36_egress_data_class_and_redaction(dir);

    std::cout << "\n-- Plan 36: ZDR data-class ladder, no-store vs ZDR, propagation --\n";
    test_plan36_zdr_data_class_ladder(dir);

    std::cout << "\n-- Plan 36: provider WAL authority, tamper/replay, fail-closed --\n";
    test_plan36_wal_authority_and_integrity(dir);

    std::cout << "\n-- Plan 36: 429 class retry policy (retry-after vs stop) --\n";
    test_plan36_429_retry_policy();

    std::cout << "\n-- Plan 36: LIDAR drift demotes the router row + routing receipt --\n";
    test_plan36_lidar_router_and_receipt(dir);

    std::cout << "\n-- Plan 05: LEVI router production-path selection + quiet-hours lane --\n";
    test_levi_router_production_selection(dir);

    std::cout << "\nprovider_transport: " << g_pass << " passed, " << g_fail << " failed\n";
    return g_fail == 0 ? 0 : 1;
}
