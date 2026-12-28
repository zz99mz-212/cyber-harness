/* test_provider_capabilities - Plan 31 lane P31-PROVIDERCFG.
 *
 * Proves, against real TOML text parsed by ProviderRegistry::load():
 *   1. every declared capability key (supports_reasoning_effort,
 *      allowed/default_reasoning_efforts, temperature_fixed, dialect,
 *      model_windows, headers) reaches the ProviderSpec surface;
 *   2. an absent key is the typed default (false / empty / Unknown), never a
 *      fabricated capability;
 *   3. discovery reads a nested {"limit":{"context":N}} window and merges the
 *      live answer with the static config instead of losing either side;
 *   4. failover ordering drops a local-GPU provider inside the 21:00-09:00
 *      sleep zone and keeps cloud providers.
 *
 * The capability accessors are implemented in src/fleet/provider_registry.cpp.
 * Their declarations belong in provider_registry.hpp, which this lane does not
 * own, so they are declared locally (same convention as
 * provider_transport.cpp); the integration parent moves them into the header.
 */

#include "cyber/model_iso_profile.hpp"
#include "cyber/provider_registry.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace cyber::fleet {

/* Accessors defined in src/fleet/provider_registry.cpp. */
iso::DialectFamily       provider_dialect(const ProviderSpec& spec);
bool                     provider_supports_reasoning_effort(const ProviderSpec& spec);
std::vector<std::string>  provider_allowed_reasoning_efforts(const ProviderSpec& spec);
std::string              provider_default_reasoning_effort(const ProviderSpec& spec);
std::string              provider_reasoning_effort(const ProviderSpec& spec);
bool                     provider_temperature_fixed(const ProviderSpec& spec, double* out);
iso::ModelIsoProfile     provider_iso_profile(const ProviderSpec& spec);
bool                     provider_is_local(const ProviderSpec& spec);
std::vector<ProviderSpec> provider_failover_order_at_hour(
    const std::vector<ProviderSpec>& specs, int local_hour_24);

} // namespace cyber::fleet

namespace {

test_support::ScratchRoot g_scratch;

int g_fail = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";    \
            ++g_fail;                                                   \
        }                                                               \
    } while (0)

namespace fs = std::filesystem;
namespace iso = cyber::iso;
using cyber::fleet::DiscoveredModel;
using cyber::fleet::HttpClient;
using cyber::fleet::HttpResponse;
using cyber::fleet::ProviderRegistry;
using cyber::fleet::ProviderSpec;

std::string scratch_dir() {
    const fs::path dir = g_scratch / "p31_providercfg";
    std::error_code ec;
    fs::create_directories(dir, ec);
    return dir.string();
}

std::string write_file(const std::string& name, const std::string& content) {
    const fs::path path = fs::path(scratch_dir()) / name;
    std::ofstream out(path, std::ios::trunc);
    out << content;
    out.close();
    return path.string();
}

const char* kCapabilityToml = R"TOML(
[[provider]]
name = "dialect-gbnf"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["local-model"]
context_window_tokens = 8192
dialect = "llama_gbnf"
model_windows."local-model" = 8192
headers.user-agent = "fixture/1.0"

[[provider]]
name = "dialect-strict"
kind = "openai_compatible"
base_url = "https://strict.example/v1"
model_ids = ["strict-model"]
supports_reasoning_effort = true
allowed_reasoning_efforts = ["low", "medium"]
default_reasoning_effort = "medium"
temperature_fixed = 0.2
dialect = "openai_strict"
model_windows = { "strict-model" = 32768 }

[[provider]]
name = "dialect-anthropic"
kind = "openai_compatible"
base_url = "https://anthropic.example/v1"
supports_reasoning_effort = true
allowed_reasoning_efforts = ["low", "high"]
default_reasoning_effort = "high"
dialect = "anthropic"

[[provider]]
name = "dialect-gemini"
kind = "openai_compatible"
base_url = "https://gemini.example/v1"
dialect = "gemini"

[[provider]]
name = "dialect-subq"
kind = "subq"
base_url = "https://api.subq.ai/v1"
supports_reasoning_effort = true
allowed_reasoning_efforts = ["low", "high", "max"]
default_reasoning_effort = "max"
temperature_fixed = 1.0
dialect = "subq"

[[provider]]
name = "dialect-compat"
kind = "openai_compatible"
base_url = "https://compat.example/v1"
supports_reasoning_effort = true
dialect = "openai_compat"

[[provider]]
name = "plain"
kind = "openai_compatible"
base_url = "https://plain.example/v1"
)TOML";

std::map<std::string, ProviderSpec> load_specs(const std::string& toml,
                                              const std::string& name) {
    const std::string path = write_file(name, toml);
    ProviderRegistry  registry;
    std::string       err;
    if (!registry.load(path, &err)) {
        std::cerr << "load failed: " << err << "\n";
        ++g_fail;
    }
    std::map<std::string, ProviderSpec> out;
    for (const ProviderSpec& spec : registry.providers()) out[spec.name] = spec;
    return out;
}

bool contains(const std::vector<std::string>& efforts, const std::string& value) {
    return std::find(efforts.begin(), efforts.end(), value) != efforts.end();
}

/* 0 means "no window known", so an absent entry reports a CHECK failure
 * instead of throwing std::out_of_range. */
uint64_t window_of(const ProviderSpec& spec, const std::string& model) {
    const auto it = spec.model_windows.find(model);
    return it == spec.model_windows.end() ? 0 : it->second;
}

void test_dialect_and_capability_matrix() {
    const auto specs = load_specs(kCapabilityToml, "capabilities.toml");
    CHECK(specs.size() == 7);

    const auto& gbnf = specs.at("dialect-gbnf");
    CHECK(cyber::fleet::provider_dialect(gbnf) == iso::DialectFamily::LlamaCppGbnf);
    CHECK(!cyber::fleet::provider_supports_reasoning_effort(gbnf));
    CHECK(cyber::fleet::provider_allowed_reasoning_efforts(gbnf).empty());
    CHECK(cyber::fleet::provider_default_reasoning_effort(gbnf).empty());
    double temperature = 0.0;
    CHECK(!cyber::fleet::provider_temperature_fixed(gbnf, &temperature));
    CHECK(gbnf.headers.at("user-agent") == "fixture/1.0");
    CHECK(window_of(gbnf, "local-model") == 8192);

    const auto& strict = specs.at("dialect-strict");
    CHECK(cyber::fleet::provider_dialect(strict) == iso::DialectFamily::OpenAiStrictSchema);
    CHECK(cyber::fleet::provider_supports_reasoning_effort(strict));
    CHECK(contains(cyber::fleet::provider_allowed_reasoning_efforts(strict), "medium"));
    CHECK(cyber::fleet::provider_default_reasoning_effort(strict) == "medium");
    CHECK(cyber::fleet::provider_reasoning_effort(strict) == "medium");
    CHECK(cyber::fleet::provider_temperature_fixed(strict, &temperature));
    CHECK(temperature == 0.2);
    CHECK(window_of(strict, "strict-model") == 32768);

    const auto& anthropic = specs.at("dialect-anthropic");
    CHECK(cyber::fleet::provider_dialect(anthropic) == iso::DialectFamily::AnthropicMessages);
    CHECK(cyber::fleet::provider_supports_reasoning_effort(anthropic));
    CHECK(cyber::fleet::provider_default_reasoning_effort(anthropic) == "high");

    const auto& gemini = specs.at("dialect-gemini");
    CHECK(cyber::fleet::provider_dialect(gemini) == iso::DialectFamily::GeminiNative);
    /* dialect was declared; capabilities were not -> typed defaults. */
    CHECK(!cyber::fleet::provider_supports_reasoning_effort(gemini));
    CHECK(cyber::fleet::provider_allowed_reasoning_efforts(gemini).empty());
    CHECK(cyber::fleet::provider_reasoning_effort(gemini).empty());

    const auto& subq = specs.at("dialect-subq");
    CHECK(cyber::fleet::provider_dialect(subq) == iso::DialectFamily::SubqSavantReasoning);
    CHECK(cyber::fleet::provider_supports_reasoning_effort(subq));
    CHECK(contains(cyber::fleet::provider_allowed_reasoning_efforts(subq), "max"));
    CHECK(cyber::fleet::provider_reasoning_effort(subq) == "max");
    CHECK(cyber::fleet::provider_temperature_fixed(subq, &temperature));
    CHECK(temperature == 1.0);

    const auto& compat = specs.at("dialect-compat");
    CHECK(cyber::fleet::provider_dialect(compat) == iso::DialectFamily::OpenAiCompatBearer);
    CHECK(cyber::fleet::provider_supports_reasoning_effort(compat));
    /* supports=true but no allowed list: nothing is invented. */
    CHECK(cyber::fleet::provider_allowed_reasoning_efforts(compat).empty());
    CHECK(cyber::fleet::provider_reasoning_effort(compat).empty());

    const auto& plain = specs.at("plain");
    CHECK(cyber::fleet::provider_dialect(plain) == iso::DialectFamily::Unknown);
    CHECK(!cyber::fleet::provider_supports_reasoning_effort(plain));
    CHECK(!cyber::fleet::provider_temperature_fixed(plain, &temperature));

    const iso::ModelIsoProfile profile = cyber::fleet::provider_iso_profile(subq);
    CHECK(profile.provider == "dialect-subq");
    CHECK(profile.dialect == iso::DialectFamily::SubqSavantReasoning);
    CHECK(profile.supports_reasoning_effort);
    CHECK(profile.fixed_temperature.has_value() && *profile.fixed_temperature == 1.0);

    std::cout << "capability matrix: 6 dialects + typed defaults parsed\n";
}

void test_nested_limit_context_and_merge() {
    const std::string toml = R"TOML(
[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
model_ids = ["declared-model"]
context_window_tokens = 200000
model_windows."declared-model" = 131072
)TOML";
    auto specs = load_specs(toml, "nested_context.toml");
    ProviderSpec spec = specs.at("opencode-go");

    const std::string body = R"JSON({"object":"list","data":[
      {"id":"nested-only","limit":{"context":262144,"output":8192}},
      {"id":"flat-wins","context_length":65536,"limit":{"context":999999}},
      {"id":"no-window"}
    ]})JSON";
    const HttpClient http = [&](const std::string& url,
                                const std::map<std::string, std::string>&) {
        CHECK(url == "https://opencode.ai/zen/v1/models");
        return HttpResponse{200, body};
    };

    ProviderRegistry registry;
    std::string err;
    CHECK(registry.load(write_file("nested_context2.toml", toml), &err));
    std::vector<DiscoveredModel> models;
    CHECK(registry.discover_models(spec, http, &err, &models));
    CHECK(models.size() == 3);

    /* Nested limit.context populates the window. Removing the nested-context
     * branch in discover_models() leaves this at 0 and this CHECK fails: that
     * is the non-vacuity anchor for the window test. */
    CHECK(models[0].window_tokens == 262144);
    CHECK(models[0].window_source == "models:limit.context");
    /* An explicit top-level field wins over the nested object. */
    CHECK(models[1].window_tokens == 65536);
    CHECK(models[1].window_source == "models:context_length");
    /* No published window is typed absence, never a guess. */
    CHECK(models[2].window_tokens == 0);
    CHECK(models[2].window_source == "NODATA:window-unknown");

    /* Merge: the live ids are kept and the live windows win ... */
    CHECK(contains(spec.model_ids, "nested-only"));
    CHECK(window_of(spec, "nested-only") == 262144);
    CHECK(window_of(spec, "flat-wins") == 65536);
    /* ... while the declared window for a model the live answer omitted is
     * not lost. */
    CHECK(window_of(spec, "declared-model") == 131072);
    /* A live model without a window does not erase anything. */
    CHECK(spec.model_windows.count("no-window") == 0);

    /* A live answer with no models at all keeps the declared surface. */
    ProviderSpec empty_answer = specs.at("opencode-go");
    const HttpClient empty_http = [](const std::string&,
                                     const std::map<std::string, std::string>&) {
        return HttpResponse{200, R"JSON({"object":"list","data":[]})JSON"};
    };
    CHECK(registry.discover_models(empty_answer, empty_http, &err, nullptr));
    CHECK(empty_answer.model_ids.size() == 1 && empty_answer.model_ids[0] == "declared-model");

    std::cout << "nested limit.context: parsed; live/static merge keeps both\n";
}

void test_sleep_zone_failover() {
    ProviderSpec local;
    local.name     = "lmstudio";
    local.kind     = "lmstudio";
    local.priority = 20;

    ProviderSpec cloud;
    cloud.name     = "opencode-go";
    cloud.kind     = "openai_compatible";
    cloud.priority = 40;

    const std::vector<ProviderSpec> specs = {local, cloud};
    CHECK(cyber::fleet::provider_is_local(local));
    CHECK(!cyber::fleet::provider_is_local(cloud));

    const auto noon = cyber::fleet::provider_failover_order_at_hour(specs, 12);
    CHECK(noon.size() == 2);
    CHECK(noon.front().name == "opencode-go");

    for (const int hour : {22, 23, 0, 8}) {
        const auto sleeping = cyber::fleet::provider_failover_order_at_hour(specs, hour);
        CHECK(sleeping.size() == 1);
        if (sleeping.size() == 1) CHECK(sleeping.front().name == "opencode-go");
    }
    for (const int hour : {9, 20}) {
        const auto awake = cyber::fleet::provider_failover_order_at_hour(specs, hour);
        CHECK(awake.size() == 2);
    }
    /* An unreadable clock is never treated as quiet. */
    CHECK(cyber::fleet::provider_failover_order_at_hour(specs, -1).size() == 2);

    std::cout << "sleep zone: lmstudio excluded at 22:00, cloud kept\n";
}

} // namespace

int main() {
    test_dialect_and_capability_matrix();
    test_nested_limit_context_and_merge();
    test_sleep_zone_failover();
    if (g_fail != 0) {
        std::cerr << g_fail << " check(s) failed\n";
        return 1;
    }
    std::cout << "all provider capability checks passed\n";
    return 0;
}
