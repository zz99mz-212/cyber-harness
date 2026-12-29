#include "cyber/model_portfolio.hpp"
#include "cyber/model_router.hpp"
#include "cyber/model_tuning.hpp"

#include <unistd.h>

#include "scratch_root.hpp"

#include <cmath>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using cyber::control::ModelRouter;
using cyber::control::RouteChoice;
using cyber::control::RouteRequest;
using cyber::fleet::ModelObservation;
using cyber::fleet::ModelPortfolio;
using cyber::fleet::ModelRank;
using cyber::tune::ModelOutcome;
using cyber::tune::ModelTuner;

namespace {

int g_fail = 0;
int g_checks = 0;

#define CHECK(cond)                                                   \
    do {                                                              \
        ++g_checks;                                                   \
        if (!(cond)) {                                                \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                 \
        }                                                             \
    } while (0)

fs::path scratch_dir() {
    static const test_support::ScratchRoot scratch;
    const fs::path dir = scratch.path();
    std::error_code ec;
    fs::create_directories(dir, ec);
    return dir;
}

std::string write_file(const fs::path& dir, const std::string& name,
                       const std::string& text) {
    const fs::path path = dir / name;
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
    out.close();
    return path.string();
}

const char* kRolesCatalog =
    "# name\tprovider\trank\tcontext\tnotes\troles\n"
    "LFM2.5-1.2B-Instruct-Q8_0\tcyber_llama\t20\t128000\tsmall draft\tclassify,fast,draft\n"
    "gemma-4-E4B-it-Q4_K_M\tcyber_llama\t35\t131072\tmid\tgeneral,classify\n"
    "Qwen3.5-9B-Q4_K_M\tcyber_llama\t50\t73728\tdefault\tcode,repair\n"
    "NVIDIA-Nemotron-3-Nano-4B-Q8_0\tcyber_llama\t60\t295936\twide\tresearch,reason,long-context\n"
    "gemma-4-12B-it-QAT-Q4_0\tcyber_llama\t70\t2048\tsmallctx\treason,deep\n"
    "Bonsai-27B-Q1_0\tcyber_llama\t90\t67584\ttop\treason,architecture,deep\n";

std::vector<std::string> all_candidates() {
    return {"LFM2.5-1.2B-Instruct-Q8_0", "gemma-4-E4B-it-Q4_K_M",
            "Qwen3.5-9B-Q4_K_M", "NVIDIA-Nemotron-3-Nano-4B-Q8_0",
            "gemma-4-12B-it-QAT-Q4_0", "Bonsai-27B-Q1_0"};
}

std::string top_model(const std::vector<ModelRank>& ranks) {
    return ranks.empty() ? std::string() : ranks.front().model;
}

void test_task_role_classification() {
    CHECK(ModelPortfolio::task_role("pipeline.synthesis") == "code");
    CHECK(ModelPortfolio::task_role("pipeline.repair") == "code");
    CHECK(ModelPortfolio::task_role("codegen") == "code");
    CHECK(ModelPortfolio::task_role("edit") == "code");
    CHECK(ModelPortfolio::task_role("conductor.deliberate") == "reason");
    CHECK(ModelPortfolio::task_role("deliberate") == "reason");
    CHECK(ModelPortfolio::task_role("reason") == "reason");
    CHECK(ModelPortfolio::task_role("ideation") == "research");
    CHECK(ModelPortfolio::task_role("research") == "research");
    CHECK(ModelPortfolio::task_role("plan") == "research");
    CHECK(ModelPortfolio::task_role("architect") == "research");
    CHECK(ModelPortfolio::task_role("classify") == "classify");
    CHECK(ModelPortfolio::task_role("summar") == "classify");
    CHECK(ModelPortfolio::task_role("extract") == "classify");
    CHECK(ModelPortfolio::task_role("unmatched-task") == "general");
    CHECK(ModelPortfolio::task_role("") == "general");
}

void test_catalog_roles_parse_and_ranking() {
    const fs::path dir = scratch_dir();
    const std::string catalog_path = write_file(dir, "catalog.tsv", kRolesCatalog);
    ModelPortfolio portfolio;
    std::string err;
    CHECK(portfolio.load(catalog_path, &err));
    CHECK(err.empty());
    CHECK(portfolio.loaded());
    CHECK(portfolio.size() == 6);
    const auto* qwen = portfolio.find("cyber_llama", "Qwen3.5-9B-Q4_K_M");
    CHECK(qwen != nullptr);
    if (qwen != nullptr) {
        CHECK(qwen->roles.size() == 2);
        if (qwen->roles.size() == 2) {
            CHECK(qwen->roles[0] == "code");
            CHECK(qwen->roles[1] == "repair");
        }
    }

    const auto candidates = all_candidates();
    const auto code = portfolio.rank("pipeline.synthesis", 1000, "cyber_llama",
                                     candidates, {}, 0.0);
    CHECK(!code.empty());
    CHECK(top_model(code) == "Qwen3.5-9B-Q4_K_M");
    CHECK(!code.empty() && code.front().reason.find("roles=match:code") !=
                               std::string::npos);

    const auto research = portfolio.rank("ideation", 1000, "cyber_llama",
                                         candidates, {}, 0.0);
    CHECK(top_model(research) == "NVIDIA-Nemotron-3-Nano-4B-Q8_0");
    /* Architecture/deep-tagged Bonsai is competitive (second, behind the
     * direct research match with its small rank prior). */
    CHECK(research.size() >= 2);
    if (research.size() >= 2) {
        CHECK(research[1].model == "Bonsai-27B-Q1_0");
    }

    const auto reason = portfolio.rank("conductor.deliberate", 1000, "cyber_llama",
                                       candidates, {}, 0.0);
    CHECK(top_model(reason) == "Bonsai-27B-Q1_0");

    const auto classify = portfolio.rank("classify", 1000, "cyber_llama",
                                         candidates, {}, 0.0);
    CHECK(top_model(classify) == "LFM2.5-1.2B-Instruct-Q8_0");
    CHECK(classify.size() >= 2);
    if (classify.size() >= 2) {
        CHECK(classify[1].model == "gemma-4-E4B-it-Q4_K_M");
        CHECK(classify[1].reason.find("roles=match:classify") != std::string::npos);
    }

    /* A model actually tagged with the mismatching role gets the documented
     * penalty in its reason. */
    const auto code_rows = portfolio.rank("pipeline.synthesis", 1000, "cyber_llama",
                                          {"NVIDIA-Nemotron-3-Nano-4B-Q8_0"}, {}, 0.0);
    CHECK(code_rows.size() == 1);
    if (!code_rows.empty()) {
        CHECK(code_rows.front().reason.find("mismatch(-10.00)") != std::string::npos);
    }

    /* Context exclusion: models below the requested context are not ranked. */
    const auto wide = portfolio.rank("pipeline.synthesis", 100000, "cyber_llama",
                                     candidates, {}, 0.0);
    bool has_qwen = false;
    bool has_nemotron = false;
    for (const ModelRank& r : wide) {
        if (r.model == "Qwen3.5-9B-Q4_K_M") has_qwen = true;
        if (r.model == "NVIDIA-Nemotron-3-Nano-4B-Q8_0") has_nemotron = true;
    }
    CHECK(!has_qwen);
    CHECK(has_nemotron);
}

void test_missing_catalog_typed_and_unloaded() {
    const fs::path dir = scratch_dir();
    ModelPortfolio portfolio;
    std::string err;
    CHECK(!portfolio.load((dir / "missing.tsv").string(), &err));
    CHECK(!portfolio.loaded());
    CHECK(err.rfind("NODATA:model-catalog-unavailable:", 0) == 0);
    CHECK(portfolio.nodata() == err);
    CHECK(portfolio.size() == 0);
    const auto ranks = portfolio.rank("pipeline.synthesis", 1000, "cyber_llama",
                                      {"Qwen3.5-9B-Q4_K_M"}, {}, 1.0);
    CHECK(ranks.empty());

    const std::string malformed = write_file(dir, "bad.tsv", "only-two\tcyber_llama\n");
    CHECK(!portfolio.load(malformed, &err));
    CHECK(err.rfind("NODATA:model-catalog-malformed:line=1", 0) == 0);
    CHECK(!portfolio.loaded());
}

void test_observations_flip_winner() {
    const fs::path dir = scratch_dir();
    /* Two identical code-role models: ranking falls back to name asc until
     * observations reorder them. */
    const std::string catalog_path = write_file(
        dir, "flip.tsv",
        "alpha\tcyber_llama\t50\t80000\t\tcode,repair\n"
        "beta\tcyber_llama\t50\t80000\t\tcode,repair\n");
    ModelPortfolio portfolio;
    std::string err;
    CHECK(portfolio.load(catalog_path, &err));
    const std::vector<std::string> candidates = {"alpha", "beta"};

    const auto baseline = portfolio.rank("pipeline.synthesis", 1000, "cyber_llama",
                                         candidates, {}, 0.0);
    CHECK(top_model(baseline) == "alpha");

    ModelObservation alpha_obs;
    alpha_obs.provider = "cyber_llama";
    alpha_obs.model = "alpha";
    alpha_obs.observations = 10;
    alpha_obs.pulls = 10;
    alpha_obs.success_rate = 0.0;
    alpha_obs.latency_ms = 500.0;
    ModelObservation beta_obs;
    beta_obs.provider = "cyber_llama";
    beta_obs.model = "beta";
    beta_obs.observations = 10;
    beta_obs.pulls = 10;
    beta_obs.success_rate = 1.0;
    beta_obs.latency_ms = 100.0;
    const auto observed = portfolio.rank("pipeline.synthesis", 1000, "cyber_llama",
                                         candidates, {alpha_obs, beta_obs}, 0.0);
    CHECK(top_model(observed) == "beta");
    CHECK(!observed.empty() && observed.front().reason.find("success=") !=
                                   std::string::npos);
    CHECK(!observed.empty() && observed.front().reason.find("latency=") !=
                                   std::string::npos);

    /* An absent catalog model gets neutral 0, typed reason, and sorts after
     * catalog models even when it has a strong observation. */
    ModelObservation ghost_obs;
    ghost_obs.provider = "cyber_llama";
    ghost_obs.model = "ghost";
    ghost_obs.observations = 10;
    ghost_obs.success_rate = 1.0;
    const auto with_ghost = portfolio.rank("pipeline.synthesis", 1000, "cyber_llama",
                                           {"ghost", "beta"}, {ghost_obs}, 0.0);
    CHECK(with_ghost.size() == 2);
    if (with_ghost.size() == 2) {
        CHECK(with_ghost[0].model == "beta");
        CHECK(with_ghost[1].model == "ghost");
        CHECK(!with_ghost[1].cataloged);
        CHECK(with_ghost[1].score == 0.0);
        CHECK(with_ghost[1].reason.rfind("NODATA:model-not-in-catalog:ghost", 0) == 0);
    }
}

void test_exploration_lifts_untried() {
    const fs::path dir = scratch_dir();
    const std::string catalog_path = write_file(
        dir, "explore.tsv",
        "alpha\tcyber_llama\t50\t80000\t\tcode\n"
        "beta\tcyber_llama\t50\t80000\t\tcode\n");
    ModelPortfolio portfolio;
    std::string err;
    CHECK(portfolio.load(catalog_path, &err));
    const std::vector<std::string> candidates = {"alpha", "beta"};

    ModelObservation alpha_obs;
    alpha_obs.provider = "cyber_llama";
    alpha_obs.model = "alpha";
    alpha_obs.observations = 20;
    alpha_obs.pulls = 20;
    alpha_obs.success_rate = 1.0;
    alpha_obs.latency_ms = 0.0;

    const auto no_explore = portfolio.rank("pipeline.synthesis", 1000, "cyber_llama",
                                           candidates, {alpha_obs}, 0.0);
    CHECK(top_model(no_explore) == "alpha");

    const auto explore = portfolio.rank("pipeline.synthesis", 1000, "cyber_llama",
                                        candidates, {alpha_obs}, 10.0);
    CHECK(top_model(explore) == "beta");
    CHECK(!explore.empty() && explore.front().reason.find("explore=") !=
                                  std::string::npos);
}

void test_slow_role_workload_guard() {
    const fs::path dir = scratch_dir();
    const std::string catalog_path = write_file(
        dir, "slow.tsv",
        "normal\tcyber_llama\t50\t100000\t\tresearch\n"
        "slow\tcyber_llama\t60\t100000\t\tresearch,architecture,slow\n");
    ModelPortfolio portfolio;
    std::string err;
    CHECK(portfolio.load(catalog_path, &err));
    const std::vector<std::string> candidates = {"normal", "slow"};
    /* On a short prompt the stronger role match can win despite the small
     * slow penalty. */
    const auto short_prompt = portfolio.rank("research", 500, "cyber_llama",
                                             candidates, {}, 0.0);
    CHECK(top_model(short_prompt) == "slow");
    CHECK(!short_prompt.empty() &&
          short_prompt.front().reason.find("slow=-2.50") != std::string::npos);
    /* On a large prompt the slow workload guard dominates and the fast model
     * is selected instead. */
    const auto long_prompt = portfolio.rank("research", 5000, "cyber_llama",
                                            candidates, {}, 0.0);
    CHECK(top_model(long_prompt) == "normal");
    for (const ModelRank& r : long_prompt) {
        if (r.model == "slow") {
            CHECK(r.reason.find("slow=-25.00") != std::string::npos);
        }
    }
}

void test_small_model_prior() {
    const fs::path dir = scratch_dir();
    const std::string catalog_path = write_file(
        dir, "small.tsv",
        "large\tcyber_llama\t50\t100000\t\tresearch,general\n"
        "tiny\tcyber_llama\t20\t100000\t\tresearch,general,small\n");
    ModelPortfolio portfolio;
    std::string err;
    CHECK(portfolio.load(catalog_path, &err));
    const auto ranks = portfolio.rank("research", 1000, "cyber_llama",
                                      {"large", "tiny"}, {}, 0.0);
    CHECK(top_model(ranks) == "tiny");
    if (!ranks.empty()) {
        CHECK(ranks.front().reason.find("+small(+8.00)") != std::string::npos);
    }
}

void test_determinism() {
    const fs::path dir = scratch_dir();
    const std::string catalog_path = write_file(dir, "det.tsv", kRolesCatalog);
    ModelPortfolio portfolio;
    std::string err;
    CHECK(portfolio.load(catalog_path, &err));
    const auto candidates = all_candidates();
    ModelObservation obs;
    obs.provider = "cyber_llama";
    obs.model = "Qwen3.5-9B-Q4_K_M";
    obs.observations = 3;
    obs.pulls = 3;
    obs.success_rate = 0.667;
    obs.latency_ms = 420.0;
    const auto a = portfolio.rank("pipeline.synthesis", 1000, "cyber_llama",
                                  candidates, {obs}, 1.0);
    const auto b = portfolio.rank("pipeline.synthesis", 1000, "cyber_llama",
                                  candidates, {obs}, 1.0);
    CHECK(a.size() == b.size());
    for (std::size_t i = 0; i < a.size() && i < b.size(); ++i) {
        CHECK(a[i].model == b[i].model);
        CHECK(a[i].score == b[i].score);
        CHECK(a[i].reason == b[i].reason);
    }
}

/* ---- Router integration ---- */

const char* kLocalProviders = R"TOML(
[[provider]]
name = "cyber_llama"
kind = "openai_compatible"
base_url = "http://127.0.0.1:9/v1"
model_ids = ["LFM2.5-1.2B-Instruct-Q8_0", "Qwen3.5-9B-Q4_K_M", "NVIDIA-Nemotron-3-Nano-4B-Q8_0", "Bonsai-27B-Q1_0", "Zeta-27B-Q1_0"]
context_window_tokens = 300000
priority = 50
locality = "local"
enabled = true
)TOML";

const char* kRouterCatalog =
    "LFM2.5-1.2B-Instruct-Q8_0\tcyber_llama\t20\t128000\t\tclassify,fast,draft\n"
    "Qwen3.5-9B-Q4_K_M\tcyber_llama\t50\t73728\t\tcode,repair\n"
    "NVIDIA-Nemotron-3-Nano-4B-Q8_0\tcyber_llama\t60\t295936\t\tresearch,reason,long-context\n"
    "Bonsai-27B-Q1_0\tcyber_llama\t70\t67584\t\treason,architecture,deep\n"
    "Zeta-27B-Q1_0\tcyber_llama\t50\t67584\t\tcode,repair\n";

RouteRequest route_request(std::string task, uint64_t tokens) {
    RouteRequest r;
    r.task_class = std::move(task);
    r.context_tokens = tokens;
    return r;
}

void observe_model(ModelTuner& tuner, const std::string& model, bool ok,
                   double latency_ms, int count) {
    for (int i = 0; i < count; ++i) {
        ModelOutcome out;
        out.provider = "cyber_llama";
        out.model = model;
        out.ok = ok;
        out.latency_ms = latency_ms;
        tuner.observe(out);
    }
}

void test_router_integration(int64_t noon) {
    const fs::path dir = scratch_dir();
    const std::string cfg_path = write_file(dir, "providers.toml", kLocalProviders);
    const std::string catalog_path = write_file(dir, "catalog.tsv", kRouterCatalog);

    ModelPortfolio portfolio;
    std::string err;
    CHECK(portfolio.load(catalog_path, &err));

    ModelRouter router;
    CHECK(router.load(cfg_path, err));
    router.set_now(noon);
    router.set_model_portfolio(&portfolio);

    /* task_model_hint is unchanged by the portfolio. */
    CHECK(router.task_model_hint("pipeline.synthesis") == "qwen3.5-9b");
    CHECK(router.task_model_hint("conductor.deliberate") == "qwen3.5-9b");

    const RouteChoice code = router.choose(route_request("pipeline.synthesis", 1000));
    CHECK(code.provider == "cyber_llama");
    CHECK(code.model == "Qwen3.5-9B-Q4_K_M");
    CHECK(code.reason.find("portfolio=") != std::string::npos);

    const RouteChoice research = router.choose(route_request("ideation", 1000));
    CHECK(research.model == "NVIDIA-Nemotron-3-Nano-4B-Q8_0");

    const auto ranked = router.rank(route_request("pipeline.synthesis", 1000));
    CHECK(!ranked.empty());
    if (!ranked.empty()) {
        CHECK(ranked.front().model == "Qwen3.5-9B-Q4_K_M");
    }

    /* Live tuner observations reorder the models inside the provider. */
    ModelTuner tuner;
    observe_model(tuner, "Zeta-27B-Q1_0", true, 100.0, 10);
    observe_model(tuner, "Qwen3.5-9B-Q4_K_M", false, 100.0, 10);
    router.set_model_tuner(&tuner);
    const RouteChoice observed = router.choose(route_request("pipeline.synthesis", 1000));
    CHECK(observed.model == "Zeta-27B-Q1_0");

    /* A portfolio whose catalog failed to load is disabled: router falls back
     * to the static hint pick (Qwen). */
    ModelPortfolio disabled;
    CHECK(!disabled.load((dir / "missing_catalog.tsv").string(), &err));
    ModelRouter fallback_router;
    CHECK(fallback_router.load(cfg_path, err));
    fallback_router.set_now(noon);
    fallback_router.set_model_portfolio(&disabled);
    const RouteChoice fallback = fallback_router.choose(route_request("pipeline.synthesis", 1000));
    CHECK(fallback.model == "Qwen3.5-9B-Q4_K_M");
    CHECK(fallback.reason.find("portfolio=") == std::string::npos);
}

} // namespace

int main() {
    (void)::setenv("TZ", "UTC", 1);
    ::tzset();
    int64_t noon = 0;
    CHECK(cyber::fleet::parse_iso8601_epoch("2026-06-15T12:00:00Z", &noon));

    test_task_role_classification();
    test_catalog_roles_parse_and_ranking();
    test_missing_catalog_typed_and_unloaded();
    test_observations_flip_winner();
    test_exploration_lifts_untried();
    test_slow_role_workload_guard();
    test_small_model_prior();
    test_determinism();
    test_router_integration(noon);

    std::cout << "test_model_portfolio checks=" << g_checks << " fail=" << g_fail << "\n";
    return g_fail == 0 ? 0 : 1;
}
