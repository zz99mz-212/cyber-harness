/*
 * Config integrity (Lane W2-CONFIG).
 *
 * Every shipped file under config/ is loaded by its REAL loader - never by a
 * re-implementation of one - and then checked for internal consistency:
 *
 *   (a) config/providers.toml   -> cyber::fleet::ProviderRegistry
 *   (b) config/archive/lmstudio.toml.archived-20261222
 *                                  -> historical contract check via
 *                                  cyber::fleet::load_lmstudio_config_toml;
 *                                  the active path config/lmstudio.toml MUST
 *                                  be absent and fail to load (Plan 42)
 *   (c) config/domain_packs/  -> cyber::domain::v2::load_catalog_v2 /
 *                                  parse_catalog_json (each P01..P12 manifest
 *                                  is wrapped in a catalog envelope)
 *   (d) config/mcp_tools*.json -> cyber::json + cyber::capability::mcp_tool_status
 *                                  + the dispatch list in src/surfaces/cyber_mcp.cpp
 *   (e) secret-shape scan over every file under config/ (sk-/subq_/AKIA/Bearer/PEM)
 *
 * Honesty rules encoded here:
 *   - a value the loader does not expose is asserted at the config-text level
 *     and reported as such (never silently treated as loader-verified);
 *   - an absent file is a typed NODATA note, never a vacuous pass;
 *   - the physical-core thread count comes from the real detector, not a guess.
 *
 * Non-vacuity: the same predicates that accept the pristine configs are shown
 * to reject a corrupted one (vram budget above the RX 6600 slab, MALL above
 * 24 MiB, unknown isolation flag, duplicate pack id, secret-shaped line).
 *
 * Run from the repo root (or set CYBER_HARNESS_ROOT). No files are written.
 */

#include "cyber/capability.hpp"
#include "cyber/domain_pack_abi_v2.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/load_profile.hpp"
#include "cyber/model_router.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/subq_client.hpp"

#include "harness_root.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace fs   = std::filesystem;
namespace json = cyber::json;

using cyber::domain::v2::CatalogV2;
using cyber::domain::v2::DomainPackV2;
using cyber::domain::v2::LoadCatalogResult;
using cyber::fleet::HardwareEnvelope;
using cyber::fleet::LmStudioConfig;
using cyber::fleet::LoadProfile;
using cyber::fleet::ProviderRegistry;
using cyber::fleet::ProviderSpec;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& name, const std::string& detail = {}) {
    if (condition) {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << name;
        if (!detail.empty()) std::cerr << " (" << detail << ")";
        std::cerr << "\n";
    }
}

void note(const std::string& text) { std::cout << "[NOTE] " << text << "\n"; }

bool read_text(const fs::path& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    *out = std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
    return !in.bad();
}

std::vector<fs::path> files_under(const fs::path& root, const std::string& prefix,
                                 const std::string& suffix) {
    std::vector<fs::path> out;
    std::error_code ec;
    for (const auto& entry : fs::recursive_directory_iterator(root, ec)) {
        if (ec) break;
        if (!entry.is_regular_file()) continue;
        const std::string name = entry.path().filename().string();
        if (name.rfind(prefix, 0) != 0) continue;
        if (name.size() < suffix.size() ||
            name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
            continue;
        }
        out.push_back(entry.path());
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::size_t count_occurrences(const std::string& haystack, const std::string& needle) {
    std::size_t count = 0;
    for (std::size_t pos = haystack.find(needle); pos != std::string::npos;
         pos = haystack.find(needle, pos + needle.size())) {
        ++count;
    }
    return count;
}

bool contains(const std::vector<std::string>& haystack, const std::string& needle) {
    return std::find(haystack.begin(), haystack.end(), needle) != haystack.end();
}

std::string join(const std::vector<std::string>& items, const char* sep = ", ") {
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out += sep;
        out += items[i];
    }
    return out;
}

const fs::path g_root = fs::path(test_support::harness_root());
const fs::path g_config = g_root / "config";
const fs::path g_archive = g_config / "archive";
const std::string kLegacyLmStudioToml = "lmstudio.toml.archived-20261222";
const std::string kLegacyLmStudioMcpJson = "lmstudio_mcp.json.archived-20261222";

/* Plan 42 INV-42-1 / LT-02 / CW_42_02 config-boundary refusal. A legacy LM
 * Studio config request is typed NODATA:lmstudio-archived and never resolves
 * to a live endpoint or an active default. */
std::string legacy_lmstudio_refusal(const std::string& request) {
    const bool legacy = request == "lmstudio" || request == "lmstudio.toml" ||
                        request == "lmstudio_mcp.json" ||
                        request.rfind("config/lmstudio", 0) == 0 ||
                        request.rfind("config/archive/lmstudio", 0) == 0 ||
                        request.find(":1234") != std::string::npos;
    if (!legacy) return {};
    if (fs::exists(g_config / "lmstudio.toml") ||
        fs::exists(g_config / "lmstudio_mcp.json")) {
        return "RED:active-lmstudio-config-present";
    }
    if (!fs::exists(g_archive / kLegacyLmStudioToml) ||
        !fs::exists(g_archive / kLegacyLmStudioMcpJson)) {
        return "NODATA:lmstudio-archive-missing";
    }
    return "NODATA:lmstudio-archived";
}

/* ====================================================================== */
/* (a) providers.toml -> ProviderRegistry                                  */
/* ====================================================================== */
std::vector<ProviderSpec> g_providers;

void run_providers() {
    std::cout << "\n-- (a) config/providers.toml --\n";
    const fs::path path = g_config / "providers.toml";

    ProviderRegistry reg;
    std::string err;
    const bool loaded = reg.load(path.string(), &err);
    check(loaded, "providers.toml loads through ProviderRegistry",
          loaded ? "" : "NODATA:" + err);
    if (!loaded) return;

    g_providers = reg.providers();
    check(g_providers.size() == 4, "provider count is 4",
          std::to_string(g_providers.size()));

    std::size_t subq_entries = 0;
    bool savant_free_present = false;
    const ProviderSpec* cyber_llama = nullptr;
    const ProviderSpec* lmstudio = nullptr;
    for (const ProviderSpec& spec : g_providers) {
        if (spec.name == "subq" || spec.kind == "subq" ||
            spec.base_url.find("api.subq.ai") != std::string::npos) {
            ++subq_entries;
        }
        if (contains(spec.model_ids, "subq-savant-1.4-free")) {
            savant_free_present = true;
        }
        if (spec.name == "cyber_llama") cyber_llama = &spec;
        if (spec.name == "lmstudio") lmstudio = &spec;
    }
    check(subq_entries == 0, "providers.toml contains zero retired SubQ entries",
          std::to_string(subq_entries));
    check(!savant_free_present,
          "opencode-go does not declare retired subq-savant-1.4-free");

    check(cyber_llama != nullptr, "cyber_llama provider exists");
    if (cyber_llama != nullptr) {
        check(cyber_llama->enabled, "cyber_llama is enabled");
        check(cyber_llama->kind == "openai_compatible",
              "cyber_llama kind is openai_compatible", cyber_llama->kind);
        check(cyber_llama->base_url == "http://127.0.0.1:8080/v1",
              "cyber_llama base_url is http://127.0.0.1:8080/v1",
              cyber_llama->base_url);
        check(cyber_llama->caps.locality == "local",
              "cyber_llama declared locality is local", cyber_llama->caps.locality);
    }
    check(lmstudio != nullptr, "lmstudio provider exists (deprecated, disabled)");
    if (lmstudio != nullptr) {
        check(!lmstudio->enabled, "lmstudio is disabled");
    }
    /* Plan 42 INV-42-1: production routing has no LM Studio endpoint
     * dependency. Only enabled providers matter for runtime routing; the
     * disabled historical lmstudio entry is retained for config compatibility. */
    std::size_t enabled_count = 0;
    std::size_t enabled_lmstudio = 0;
    std::size_t enabled_retired_endpoint = 0;
    for (const ProviderSpec& spec : g_providers) {
        if (!spec.enabled) continue;
        ++enabled_count;
        if (spec.name == "lmstudio" || spec.kind == "lmstudio") ++enabled_lmstudio;
        if (spec.base_url.find(":1234") != std::string::npos ||
            spec.base_url.find("lmstudio") != std::string::npos) {
            ++enabled_retired_endpoint;
        }
    }
    check(enabled_count == 3, "exactly 3 providers are enabled",
          std::to_string(enabled_count));
    check(enabled_lmstudio == 0,
          "providers.toml has zero enabled lmstudio providers",
          std::to_string(enabled_lmstudio));
    check(enabled_retired_endpoint == 0,
          "no enabled provider depends on an LM Studio endpoint",
          std::to_string(enabled_retired_endpoint));
    check(lmstudio == nullptr || !(lmstudio->enabled),
          "lmstudio provider cannot be selected by default");

    /* Local inference is primary; cloud entries remain explicit options or
     * failover when the local provider is unavailable. */
    const ProviderSpec* default_selected = reg.select();
    check(default_selected != nullptr && default_selected->name == "cyber_llama",
          "cyber_llama is the default selected provider",
          default_selected != nullptr ? default_selected->name : "none");
    check(reg.receipt().find("\"reason\":\"default-provider\"") != std::string::npos,
          "default selection is recorded as the configured local default");
    const ProviderSpec* explicit_cloud = reg.select("opencode-go");
    check(explicit_cloud != nullptr && explicit_cloud->name == "opencode-go",
          "cloud provider remains an explicit option");
    {
        ProviderRegistry fallback;
        std::string fallback_err;
        check(fallback.load(path.string(), &fallback_err),
              "providers.toml loads for local-unavailable fallback");
        fallback.mark_unavailable("cyber_llama", "test");
        const ProviderSpec* fallback_selected = fallback.select();
        check(fallback_selected != nullptr &&
                  fallback_selected->name == "opencode-go",
              "cloud is failover only when local is unavailable",
              fallback_selected != nullptr ? fallback_selected->name : "none");
    }

    /* The shipped router config prefers local even against cloud task-class
     * affinity, while keeping cloud rows selectable. */
    {
        cyber::control::ModelRouter router;
        std::string router_err;
        const bool router_loaded = router.load(path.string(), router_err);
        check(router_loaded, "providers.toml loads through ModelRouter",
              router_err);
        if (router_loaded) {
            const cyber::control::LocalityPolicy policy = router.locality_policy();
            check(policy.mode == cyber::control::LocalityPolicyMode::Latency,
                  "shipped locality_policy is latency (local preference)");
            check(policy.local_bonus == 50.0,
                  "shipped locality_local_bonus makes local primary",
                  std::to_string(policy.local_bonus));
            std::time_t   now_t = std::time(nullptr);
            std::tm       local_tm{};
            localtime_r(&now_t, &local_tm);
            local_tm.tm_hour = 12;
            local_tm.tm_min  = 0;
            local_tm.tm_sec  = 0;
            router.set_now(static_cast<int64_t>(std::mktime(&local_tm)));
            cyber::control::RouteRequest req;
            req.task_class     = "codegen";
            req.goal_kind      = "code";
            req.context_tokens = 0;
            const auto chosen = router.choose(req);
            check(chosen.provider == "cyber_llama",
                  "local provider outranks cloud affinity in the shipped router",
                  chosen.provider + "/" + chosen.model + " " + chosen.reason);
        }
    }

    std::set<std::string> names;
    std::size_t models = 0;
    std::size_t window_keys = 0;
    for (const ProviderSpec& spec : g_providers) {
        const std::string tag = "[" + spec.name + "] ";
        check(!spec.name.empty(), tag + "name is non-empty");
        check(names.insert(spec.name).second, tag + "provider name is unique");
        check(!spec.kind.empty(), tag + "kind is non-empty");
        check(!spec.base_url.empty() && spec.base_url.rfind("http", 0) == 0,
              tag + "base_url is an http(s) URL", spec.base_url);
        check(!spec.api_key_env.empty(), tag + "api_key_env names an env var",
              spec.api_key_env);

        std::set<std::string> ids;
        for (const std::string& model : spec.model_ids) {
            check(ids.insert(model).second, tag + "model id is unique: " + model);
            ++models;
        }

        for (const auto& [model, window] : spec.model_windows) {
            ++window_keys;
            check(ids.count(model) == 1,
                  tag + "model_windows key is a declared model id: " + model);
            check(window > 0, tag + "model_windows value is positive: " + model);
        }

        const bool supports = cyber::fleet::provider_supports_reasoning_effort(spec);
        const std::vector<std::string> allowed =
            cyber::fleet::provider_allowed_reasoning_efforts(spec);
        check(supports == !allowed.empty(),
              tag + "supports_reasoning_effort iff allowed set is non-empty",
              "supports=" + std::to_string(supports) + " allowed=" + std::to_string(allowed.size()));
        if (supports) {
            check(!allowed.empty(), tag + "supported reasoning effort enumerates a value");
            const std::string chosen = cyber::fleet::provider_reasoning_effort(spec);
            check(!chosen.empty() && contains(allowed, chosen),
                  tag + "effective reasoning effort is in the allowed set", chosen);
        }

        if (spec.model_ids.empty()) {
            note(tag + "model_ids empty -> NODATA:window-unknown (local server is the authority)");
        }
    }

    note("providers=" + std::to_string(g_providers.size()) +
         " models=" + std::to_string(models) +
         " model_window_keys=" + std::to_string(window_keys));

    /* Listing (a real count, not a claim): every provider and its models. */
    for (const ProviderSpec& spec : g_providers) {
        std::ostringstream line;
        line << spec.name << " kind=" << spec.kind << " ctx=" << spec.context_window_tokens
             << " model_ids=[";
        for (std::size_t i = 0; i < spec.model_ids.size(); ++i) {
            if (i != 0) line << ",";
            line << spec.model_ids[i];
        }
        line << "] model_windows={";
        bool first = true;
        for (const auto& [model, window] : spec.model_windows) {
            if (!first) line << ",";
            first = false;
            line << model << ":" << window;
        }
        line << "} reasoning_effort="
             << (cyber::fleet::provider_supports_reasoning_effort(spec) ? "yes" : "no");
        note(line.str());
    }
}

/* ====================================================================== */
/* (b) archived lmstudio.toml -> LmStudioConfig, plus LoadProfile          */
/*     Plan 42 INV-42-1 / LT-02: active config/lmstudio.toml is removed;   */
/*     the historical copy is read-only under config/archive/ and cannot   */
/*     load from the active path.                                          */
/* ====================================================================== */
void run_lmstudio() {
    std::cout << "\n-- (b) archived config/archive/lmstudio.toml.archived-20261222 --\n";
    check(!fs::exists(g_config / "lmstudio.toml"),
          "active config/lmstudio.toml is absent");
    {
        LmStudioConfig active_cfg;
        std::string active_err;
        const bool active_loaded = cyber::fleet::load_lmstudio_config_toml(
            (g_config / "lmstudio.toml").string(), active_cfg, &active_err);
        check(!active_loaded,
              "archived lmstudio.toml cannot be loaded from the active path",
              active_err);
    }

    const fs::path path = g_archive / kLegacyLmStudioToml;
    std::string text;
    const bool readable = read_text(path, &text);
    check(readable, "archived lmstudio.toml is readable (read-only history)",
          path.string());
    if (!readable) return;

    LmStudioConfig cfg;
    std::string err;
    const bool loaded = cyber::fleet::load_lmstudio_config_toml(path.string(), cfg, &err);
    check(loaded, "archived lmstudio.toml loads only via explicit archive path",
          loaded ? "" : "NODATA:" + err);
    if (!loaded) return;
    note("historical archive only; active production provider is cyber_llama :8080");

    check(cfg.quiet_hours_start == 21 && cfg.quiet_hours_end == 9,
          "quiet hours are exactly 21:00-09:00",
          std::to_string(cfg.quiet_hours_start) + "-" + std::to_string(cfg.quiet_hours_end));
    check(cfg.quiet_hours_start == cyber::fleet::kQuietHoursStartLocal &&
              cfg.quiet_hours_end == cyber::fleet::kQuietHoursEndLocal,
          "quiet hours agree with the shared 21/9 constants");
    check(cyber::fleet::quiet_hours_at(22) && cyber::fleet::quiet_hours_at(8) &&
              !cyber::fleet::quiet_hours_at(14),
          "quiet_hours_at: 22:00 and 08:00 quiet, 14:00 awake");

    check(cfg.vram_budget_mib > 0.0 && cfg.vram_budget_mib <= 7680.0,
          "vram budget <= 7680 MiB", std::to_string(cfg.vram_budget_mib));
    check(cfg.vram_budget_mib <=
              static_cast<double>(cyber::fleet::rx6600::PreparedContract::kVramSlabMaxBytes /
                                  cyber::fleet::kMibBytes),
          "vram budget <= the RX 6600 prepared-contract slab ceiling");
    check(cfg.vram_safety_reserve_mib > 0.0 &&
              cfg.vram_safety_reserve_mib < cfg.vram_budget_mib,
          "safety reserve is positive and below the budget",
          std::to_string(cfg.vram_safety_reserve_mib));
    check(cfg.kv_quant == "q8_0", "kv_quant is q8_0", cfg.kv_quant);
    /* 0 = derive from the resolved model window and reasoning ratio; a pinned
     * literal here would override the per-model derivation in production. The
     * derivation itself is covered by test_lmstudio_client. */
    check(cfg.max_think_tokens == 0, "stage_3a_max_think_tokens is 0 (derive)",
          std::to_string(cfg.max_think_tokens));
    check(cfg.gpu_thermal_ceiling_c == 76.0, "thermal ceiling is 76 C",
          std::to_string(cfg.gpu_thermal_ceiling_c));
    check(cfg.min_residency_dwell_ns == 120ULL * 1000ULL * 1000ULL * 1000ULL,
          "min residency dwell is 120 s");
    check(cfg.base_url == cyber::fleet::LmStudioConfig{}.base_url,
          "base_url is the loopback LM Studio endpoint", cfg.base_url);

    /* max_resident_models is NOT surfaced by load_lmstudio_config_toml (the
     * resolver enforces one resident model in code), so this is a config-text
     * assertion, reported as such rather than as loader-verified. */
    check(count_occurrences(text, "max_resident_models") == 1 &&
              count_occurrences(text, "max_resident_models = 1") == 1,
          "max_resident_models is declared exactly once as 1 (config text; loader ignores it)");

    /* threads == physical cores, proven through the real hardware detector and
     * the real LoadProfile policy. lmstudio.toml has no threads knob: threads
     * are derived, so the invariant is checked where it actually lives. */
    const HardwareEnvelope envelope = cyber::fleet::detect_envelope();
    check(envelope.cpu_cores > 0, "hardware detector reports physical cores",
          std::to_string(envelope.cpu_cores));
    const LoadProfile profile = cyber::fleet::default_profile(envelope, "config-integrity", 0);
    check(profile.threads == envelope.cpu_cores,
          "LoadProfile threads == physical cores",
          std::to_string(profile.threads) + " vs " + std::to_string(envelope.cpu_cores));
    note("hardware: physical_cores=" + std::to_string(envelope.cpu_cores) +
         " online_threads=" + std::to_string(envelope.cpu_threads) +
         " profile_threads=" + std::to_string(profile.threads));

    /* MALL <= 24 MiB and slab <= 7680 MiB against the real contract. */
    using Contract = cyber::fleet::rx6600::PreparedContract;
    check(Contract::kMallMaxBytes == 24ULL * 1024ULL * 1024ULL,
          "MALL ceiling is 24 MiB");
    check(Contract::kVramSlabMaxBytes == 7680ULL * 1024ULL * 1024ULL,
          "VRAM slab ceiling is 7680 MiB");
    std::string reason;
    Contract ok;
    ok.vram_mall_hot_bytes = Contract::kMallMaxBytes;
    ok.vram_slab_bytes     = Contract::kVramSlabMaxBytes;
    check(ok.validate_fail_closed(&reason),
          "a contract at both ceilings is accepted", reason);
    Contract mall_bad;
    mall_bad.vram_mall_hot_bytes = Contract::kMallMaxBytes + 1;
    check(!mall_bad.validate_fail_closed(&reason) &&
              reason == "RED:mall-hot-contract-exceeded",
          "MALL one byte above 24 MiB is rejected", reason);
    Contract slab_bad;
    slab_bad.vram_slab_bytes = Contract::kVramSlabMaxBytes + 1;
    check(!slab_bad.validate_fail_closed(&reason) &&
              reason == "RED:vram-contract-exceeded",
          "slab one byte above 7680 MiB is rejected", reason);

    /* The whole config tree must carry no stale 22:00 quiet-hours constant. */
    std::size_t stale_hits = 0;
    for (const fs::path& file : files_under(g_config, "", "")) {
        std::string content;
        if (!read_text(file, &content)) continue;
        const std::size_t hits = count_occurrences(content, "22:00") +
                                 count_occurrences(content, "quiet_hours_start = 22");
        if (hits != 0) {
            ++stale_hits;
            check(false, "stale 22:00 quiet-hours constant", file.string());
        }
    }
    check(stale_hits == 0, "no 22:00 quiet-hours constant anywhere under config/");
}

/* ====================================================================== */
/* (c) domain packs                                                       */
/* ====================================================================== */
void run_domain_packs() {
    std::cout << "\n-- (c) config/domain_packs --\n";
    const fs::path dir = g_config / "domain_packs";

    const LoadCatalogResult catalog_result =
        cyber::domain::v2::load_catalog_v2(dir / "catalog.v2.json");
    check(catalog_result.ok, "catalog.v2.json loads through the V2 loader",
          catalog_result.error);
    if (!catalog_result.ok) return;

    const CatalogV2& catalog = catalog_result.catalog;
    check(catalog.packs.size() == 12, "catalog declares 12 packs",
          std::to_string(catalog.packs.size()));
    check(!catalog.default_excluded_globs.empty(), "catalog declares default exclusion globs");

    std::set<std::string> catalog_ids;
    for (const DomainPackV2& pack : catalog.packs) {
        check(catalog_ids.insert(pack.pack_id).second,
              "catalog pack id is unique: " + pack.pack_id);
    }

    std::set<std::string> file_ids;
    std::size_t loaded = 0;
    std::size_t nodata = 0;
    for (int n = 1; n <= 12; ++n) {
        char name[32];
        std::snprintf(name, sizeof(name), "P%02d.json", n);
        const fs::path path = dir / name;
        const std::string label = name;

        std::string text;
        check(read_text(path, &text), label + " is readable", path.string());
        if (text.empty()) continue;
        const json::ParseResult parsed = json::parse(text);
        check(parsed.ok, label + " is valid JSON",
              parsed.ok ? "" : json::parse_error_name(parsed.error));

        if (!parsed.ok) continue;
        const json::Value& pack = parsed.value;

        std::string pack_id;
        std::string rights;
        std::vector<std::string> flags;
        std::vector<std::string> languages;
        check(json::read_string(pack, "pack_id", &pack_id) && !pack_id.empty(),
              label + " declares pack_id");
        check(json::read_string(pack, "rights_policy", &rights) && !rights.empty(),
              label + " declares rights_policy", rights);
        check(json::read_strings(pack, "isolation_flags", &flags),
              label + " declares isolation_flags");
        check(json::read_strings(pack, "languages", &languages) && !languages.empty(),
              label + " declares languages");
        const json::Value* stages = pack.find("stages");
        check(stages != nullptr && stages->kind == json::Value::Kind::Array &&
                  !stages->items.empty(),
              label + " declares stages");

        CyberPackRightsPolicyV2 policy = CYBER_RIGHTS_QUARANTINE;
        check(cyber::domain::v2::parse_rights_policy(rights, &policy),
              label + " rights_policy is a known policy", rights);
        std::uint32_t bits = 0;
        std::string flag_err;
        check(cyber::domain::v2::parse_isolation_flags(flags, &bits, &flag_err),
              label + " isolation_flags are known bits", flag_err);

        check(catalog_ids.count(pack_id) == 1,
              label + " pack id is declared by the catalog", pack_id);
        check(file_ids.insert(pack_id).second,
              label + " pack id is unique across files", pack_id);

        /* Real loader: the standalone manifest is fed through the exact
         * catalog entry point (it is the only public per-pack path). */
        const std::string wrapper =
            "{\"schema_version\":\"2.0\",\"abi_version\":2,\"default_excluded_globs\":[],"
            "\"packs\":[" + text + "]}";
        CatalogV2 one;
        std::string load_err;
        if (cyber::domain::v2::parse_catalog_json(wrapper, &one, &load_err)) {
            ++loaded;
            check(one.packs.size() == 1, label + " yields exactly one pack");
            if (one.packs.size() == 1) {
                const DomainPackV2& got = one.packs[0];
                check(got.pack_id == pack_id, label + " loader preserves pack id");
                check(got.rights_policy == policy, label + " loader preserves rights policy");
                check(got.isolation_flags == bits, label + " loader preserves isolation flags");
                std::string manifest_err;
                check(cyber::domain::v2::validate_manifest_v2(got.manifest(), &manifest_err),
                      label + " C manifest validates", manifest_err);
            }
        } else {
            ++nodata;
            check(false, label + " loads through the V2 loader", "NODATA:" + load_err);
        }
    }
    check(loaded == 12, "all 12 standalone manifests load through the V2 loader",
          std::to_string(loaded) + " loaded / " + std::to_string(nodata) + " NODATA");
    check(file_ids == catalog_ids, "the 12 files and the catalog declare the same pack ids",
          std::to_string(file_ids.size()) + " vs " + std::to_string(catalog_ids.size()));

    /* Non-vacuity: a duplicate pack id and an unknown isolation flag are
     * rejected by the same loader that accepted the pristine files. */
    const std::string mandatory_globs =
        "[\".git/**\",\"vendor/**\",\"venv/**\",\"node_modules/**\","
        "\".opencode/state/cwm/**\"]";
    const std::string doubled =
        "{\"schema_version\":\"2.0\",\"abi_version\":2,"
        "\"default_excluded_globs\":" + mandatory_globs + ","
        "\"packs\":[{\"pack_id\":\"P01:dup\",\"rights_policy\":\"OPERATOR_OWNED\","
        "\"isolation_flags\":[],\"languages\":[\"cpp\"],"
        "\"stages\":[{\"name\":\"build\",\"argv\":[\"make\"]}],"
        "\"max_rss_bytes\":1024,\"max_worktrees\":1},"
        "{\"pack_id\":\"P01:dup\",\"rights_policy\":\"OPERATOR_OWNED\","
        "\"isolation_flags\":[],\"languages\":[\"cpp\"],"
        "\"stages\":[{\"name\":\"build\",\"argv\":[\"make\"]}],"
        "\"max_rss_bytes\":1024,\"max_worktrees\":1}]}";
    CatalogV2 dup;
    std::string dup_err;
    check(!cyber::domain::v2::parse_catalog_json(doubled, &dup, &dup_err) &&
              dup_err.rfind("DOMAIN_PACK_V2_DUPLICATE_PACK_ID", 0) == 0,
          "non-vacuity: duplicate pack id is rejected", dup_err);

    const std::string bad_flag =
        "{\"schema_version\":\"2.0\",\"abi_version\":2,"
        "\"default_excluded_globs\":" + mandatory_globs + ","
        "\"packs\":[{\"pack_id\":\"P01:bad\",\"rights_policy\":\"OPERATOR_OWNED\","
        "\"isolation_flags\":[\"NOT_A_REAL_FLAG\"],\"languages\":[\"cpp\"],"
        "\"stages\":[{\"name\":\"build\",\"argv\":[\"make\"]}],"
        "\"max_rss_bytes\":1024,\"max_worktrees\":1}]}";
    CatalogV2 bad;
    std::string bad_err;
    check(!cyber::domain::v2::parse_catalog_json(bad_flag, &bad, &bad_err) &&
              bad_err.rfind("DOMAIN_PACK_V2_UNKNOWN_ISOLATION_FLAG", 0) == 0,
          "non-vacuity: unknown isolation flag is rejected", bad_err);
}

/* ====================================================================== */
/* (d) mcp tool catalogs                                                  */
/* ====================================================================== */
void run_mcp_tools() {
    std::cout << "\n-- (d) config/mcp_tools*.json --\n";
    const std::vector<fs::path> catalogs = files_under(g_config, "mcp_tools", ".json");
    check(!catalogs.empty(), "at least one mcp_tools catalog is shipped");

    std::map<std::string, std::string> advertised_by_file; /* tool -> file */
    std::vector<std::string> v3_tools;
    bool saw_v2 = false;
    bool saw_v3 = false;

    for (const fs::path& path : catalogs) {
        const std::string file = path.filename().string();
        if (file == "mcp_tools.v2.json") saw_v2 = true;
        if (file == "mcp_tools.v3.json") saw_v3 = true;

        std::string text;
        check(read_text(path, &text), file + " is readable");
        const json::ParseResult parsed = json::parse(text);
        check(parsed.ok, file + " is valid JSON",
              parsed.ok ? "" : json::parse_error_name(parsed.error));
        if (!parsed.ok) continue;

        std::string schema;
        check(json::read_string(parsed.value, "schema_version", &schema) && !schema.empty(),
              file + " declares schema_version", schema);

        /* A catalog may extend an earlier one, but the target must actually
         * be shipped: a dangling "extends" is a catalog-integrity failure,
         * not a note (R381 F12 / legacy R54 L-1). */
        std::string extends_target;
        if (json::read_string(parsed.value, "extends", &extends_target) &&
            !extends_target.empty()) {
            check(fs::exists(g_root / extends_target),
                  file + " extends an existing catalog: " + extends_target);
        }

        const json::Value* tools = parsed.value.find("tools");
        check(tools != nullptr && tools->kind == json::Value::Kind::Array,
              file + " declares a tools array");
        if (tools == nullptr || tools->kind != json::Value::Kind::Array) continue;

        std::set<std::string> local;
        for (const json::Value& tool : tools->items) {
            std::string name;
            check(json::read_string(tool, "name", &name) && !name.empty(),
                  file + " tool entry declares a name");
            check(local.insert(name).second, file + " tool name is unique: " + name);
            check(advertised_by_file.emplace(name, file).second,
                  "tool name is not duplicated across catalogs: " + name);
            if (file == "mcp_tools.v3.json") v3_tools.push_back(name);
        }
        note(file + " tools=" + std::to_string(tools->items.size()));
    }

    check(saw_v3, "config/mcp_tools.v3.json is present");
    if (!saw_v2) {
        note("MCP-NOTE: config/mcp_tools.v2.json is not shipped; any 'extends' "
             "target is required to resolve (checked above) and v3 is self-contained");
    }

    /* The canonical advertised table (real API, not a grep). */
    const std::vector<cyber::capability::McpToolStatus>& statuses =
        cyber::capability::mcp_tool_status();
    std::size_t implemented = 0;
    std::size_t typed_nodata = 0;
    std::vector<std::string> nodata_tools;
    std::set<std::string> canonical_names;
    for (const cyber::capability::McpToolStatus& tool : statuses) {
        canonical_names.insert(tool.name);
        if (tool.implemented) {
            ++implemented;
            check(tool.nodata_reason.empty(),
                  "implemented tool carries no NODATA reason: " + tool.name);
        } else {
            ++typed_nodata;
            nodata_tools.push_back(tool.name);
            check(!tool.nodata_reason.empty(),
                  "unimplemented tool carries a typed reason: " + tool.name);
        }
    }
    check(typed_nodata == 3, "exactly 3 advertised tools are typed not-implemented",
          std::to_string(typed_nodata));
    const std::set<std::string> expected_nodata = {
        "harness_model_leaderboard",
        "harness_dispatch_to_local_harness",
        "harness_cognitive_evolve",
    };
    check(std::set<std::string>(nodata_tools.begin(), nodata_tools.end()) == expected_nodata,
          "the 3 typed NODATA tools are the known set", join(nodata_tools));

    /* v3 entries must not re-advertise a canonical name. */
    std::size_t v3_only = 0;
    for (const std::string& name : v3_tools) {
        if (canonical_names.count(name) == 0) ++v3_only;
        else check(false, "v3 tool is not already advertised by the canonical table: " + name);
    }
    check(v3_tools.size() == 39, "v3 catalog advertises 39 extension tools",
          std::to_string(v3_tools.size()));
    for (const char* dag_tool : {"harness_dag_status", "harness_dag_verify",
                                 "harness_dag_append"}) {
        check(std::find(v3_tools.begin(), v3_tools.end(), dag_tool) != v3_tools.end(),
              std::string("v3 catalog advertises ") + dag_tool);
    }

    /* Every advertised tool is either dispatched in cyber_mcp.cpp (grep) or a
     * documented typed NODATA. */
    std::string mcp_source;
    const bool source_read = read_text(g_root / "src" / "surfaces" / "cyber_mcp.cpp", &mcp_source);
    check(source_read, "src/surfaces/cyber_mcp.cpp is readable for the dispatch grep");
    if (source_read) {
        std::size_t dispatched = 0;
        for (const cyber::capability::McpToolStatus& tool : statuses) {
            const bool present = mcp_source.find("\"" + tool.name + "\"") != std::string::npos;
            if (present) ++dispatched;
            check(present || !tool.implemented,
                  "advertised tool is dispatched or typed NODATA: " + tool.name);
        }
        for (const std::string& name : v3_tools) {
            check(mcp_source.find("\"" + name + "\"") != std::string::npos,
                  "v3 advertised tool is dispatched in cyber_mcp.cpp: " + name);
        }
        note("canonical advertised=" + std::to_string(statuses.size()) +
             " dispatched_in_cyber_mcp=" + std::to_string(dispatched) +
             " typed_nodata=" + std::to_string(typed_nodata) +
             " v3_catalog=" + std::to_string(v3_tools.size()) +
             " total_advertised=" + std::to_string(statuses.size() + v3_only));
    }
}

/* ====================================================================== */
/* (e) secret-shape scan                                                  */
/* ====================================================================== */
void run_secret_scan() {
    std::cout << "\n-- (e) secret shapes under config/ --\n";
    struct Pattern {
        const char* label;
        const char* needle;
    };
    static constexpr Pattern kPatterns[] = {
        {"sk-", "sk-"},
        {"subq_", "subq_"},
        {"AKIA", "AKIA"},
        {"Bearer", "Bearer "},
        {"PEM", "-----BEGIN "},
    };

    std::size_t files = 0;
    std::size_t matches = 0;
    for (const fs::path& path : files_under(g_config, "", "")) {
        std::string text;
        if (!read_text(path, &text)) continue;
        ++files;
        for (const Pattern& p : kPatterns) {
            const std::size_t hits = count_occurrences(text, p.needle);
            if (hits != 0) {
                matches += hits;
                check(false, std::string("secret shape ") + p.label + " in " + path.string());
            }
        }
    }
    check(files > 0, "config tree scanned", std::to_string(files) + " files");
    check(matches == 0, "zero secret shapes in config/**",
          std::to_string(matches) + " matches");
    note("files_scanned=" + std::to_string(files) + " secret_shape_matches=" +
         std::to_string(matches));

    /* Non-vacuity: the scanner's predicate catches a planted shape. */
    const std::string planted = "api_key = \"sk-live-0123456789\"\n";
    check(count_occurrences(planted, "sk-") == 1,
          "non-vacuity: a planted sk- shape is detected");
}

/* ====================================================================== */
/* Extra shipped files: retired subq.toml absent; Plan 42 archived legacy  */
/* LM Studio configs read-only under config/archive/, typed refusal.       */
/* ====================================================================== */
void run_other_configs() {
    std::cout << "\n-- other shipped config files (Plan 42 LM Studio purge) --\n";

    check(!fs::exists(g_config / "subq.toml"),
          "retired config/subq.toml is absent");

    /* Plan 42 INV-42-1 / LT-02: neither legacy LM Studio config is active. */
    check(!fs::exists(g_config / "lmstudio.toml"),
          "active config/lmstudio.toml is absent");
    check(!fs::exists(g_config / "lmstudio_mcp.json"),
          "active config/lmstudio_mcp.json is absent");
    check(fs::is_directory(g_archive), "config/archive/ exists");

    const fs::path archived_toml = g_archive / kLegacyLmStudioToml;
    const fs::path archived_mcp = g_archive / kLegacyLmStudioMcpJson;
    check(fs::exists(archived_toml), "archived lmstudio.toml exists", archived_toml.string());
    check(fs::exists(archived_mcp),
          "archived lmstudio_mcp.json exists", archived_mcp.string());
    const fs::path archived_readme = g_archive / "README.md";
    const fs::path archived_manifest = g_archive / "MANIFEST.sha256";
    std::string archive_readme;
    check(read_text(archived_readme, &archive_readme),
          "config/archive/README.md is readable", archived_readme.string());
    check(archive_readme.find("NODATA:lmstudio-archived") != std::string::npos,
          "archive README documents the typed NODATA:lmstudio-archived status");
    std::string manifest_text;
    check(read_text(archived_manifest, &manifest_text),
          "config/archive/MANIFEST.sha256 is readable", archived_manifest.string());
    check(manifest_text.find("3bcddc4ebcea287a6b1086e9de346db15f8a284d2c3594a7a1cb4e88606be759  " +
                             kLegacyLmStudioToml) != std::string::npos,
          "archive manifest pins lmstudio.toml historical SHA-256");
    check(manifest_text.find("dc3b1d2b98975c3f6b5ca23e9c1d5b189dcfd8fd36659ffab3df3269625fcff0  " +
                             kLegacyLmStudioMcpJson) != std::string::npos,
          "archive manifest pins lmstudio_mcp.json historical SHA-256");

    /* The historical MCP launcher is preserved verbatim but only as archive. */
    std::string text;
    check(read_text(archived_mcp, &text), "archived lmstudio_mcp.json is readable");
    const json::ParseResult parsed = json::parse(text);
    check(parsed.ok, "archived lmstudio_mcp.json is valid JSON",
          parsed.ok ? "" : json::parse_error_name(parsed.error));
    if (parsed.ok) {
        const json::Value* servers = parsed.value.find("mcpServers");
        check(servers != nullptr && servers->kind == json::Value::Kind::Object,
              "archived lmstudio_mcp.json declares mcpServers");
        const json::Value* entry = servers != nullptr ? servers->find("cyber-mcp") : nullptr;
        check(entry != nullptr && entry->kind == json::Value::Kind::Object,
              "archived lmstudio_mcp.json declares the cyber-mcp server");
        if (entry != nullptr) {
            std::string command;
            std::vector<std::string> args;
            check(json::read_string(*entry, "command", &command) && !command.empty(),
                  "cyber-mcp command is non-empty", command);
            check(json::read_strings(*entry, "args", &args) && contains(args, "--stdio"),
                  "cyber-mcp runs over stdio");
        }
    }

    /* Typed refusal at the config boundary: a legacy request names the
     * archived status, never a live endpoint or silent default fallback. */
    for (const char* legacy :
         {"lmstudio", "lmstudio.toml", "lmstudio_mcp.json",
          "config/lmstudio.toml", "config/lmstudio_mcp.json",
          "config/archive/lmstudio.toml.archived-20261222",
          "http://127.0.0.1:1234/v1"}) {
        const std::string reason = legacy_lmstudio_refusal(legacy);
        check(reason == "NODATA:lmstudio-archived",
              std::string("legacy request is refused as NODATA:lmstudio-archived: ") + legacy,
              reason);
    }
    check(legacy_lmstudio_refusal("cyber_llama").empty(),
          "non-legacy provider is not refused by the LM Studio archive guard");
    check(legacy_lmstudio_refusal("config/providers.toml").empty(),
          "active providers.toml is not refused by the LM Studio archive guard");

    /* No active production code path requires the archived config files.
     * We assert no quoted literal for the removed active/archive paths exists
     * in src/ or include/ (comments naming historical paths are allowed;
     * cyber_cli's optional find_harness_config("lmstudio.toml") lookup has an
     * inline fallback when the template is absent). */
    std::size_t production_archive_refs = 0;
    for (const fs::path& root : {g_root / "src", g_root / "include"}) {
        std::error_code ec;
        for (const auto& entry : fs::recursive_directory_iterator(root, ec)) {
            if (ec || !entry.is_regular_file()) continue;
            const std::string ext = entry.path().extension().string();
            if (ext != ".cpp" && ext != ".cc" && ext != ".hpp" && ext != ".h") continue;
            std::string content;
            if (!read_text(entry.path(), &content)) continue;
            if (content.find("\"config/lmstudio.toml\"") != std::string::npos ||
                content.find("\"config/lmstudio_mcp.json\"") != std::string::npos ||
                content.find("config/archive/lmstudio") != std::string::npos ||
                content.find("\"config/archive/\"") != std::string::npos) {
                ++production_archive_refs;
                check(false, "production source references archived LM Studio config",
                      entry.path().string());
            }
        }
    }
    check(production_archive_refs == 0,
          "zero production code paths reference archived LM Studio config",
          std::to_string(production_archive_refs));
}

} // namespace

int main() {
    std::cout << "config integrity: root=" << g_root.string() << "\n";
    run_providers();
    run_lmstudio();
    run_domain_packs();
    run_mcp_tools();
    run_secret_scan();
    run_other_configs();
    std::cout << "\nSUMMARY passed=" << g_passed << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
