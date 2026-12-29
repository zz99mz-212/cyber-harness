#include "cyber/model_router.hpp"

#include "cyber/amplifier_levi.hpp"
#include "cyber/core.hpp"
#include "cyber/dispatch_ledger.hpp"
#include "cyber/egress_policy.hpp"
#include "cyber/fleet.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/hybrid_model_router.hpp"
#include "cyber/homeostatic_router_seam.hpp"
#include "cyber/model_portfolio.hpp"
#include "cyber/model_tuning.hpp"
#include "cyber/provider_registry.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {

namespace {

std::string lower(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (const char c : in) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
}

bool contains(std::string_view hay, std::string_view needle) {
    return hay.find(needle) != std::string_view::npos;
}

std::string fmt_score(double v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.2f", v);
    return std::string(buf);
}

std::string json_escape_route(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool is_restricted_data_class(std::string_view data_class) {
    const std::string cls = lower(data_class);
    if (cls.empty()) return false;
    /* The shared Plan 36 policy is the single classifier: public/internal are
     * unrestricted; pii/confidential/restricted/secret/quarantine and unknown
     * are restricted (fail closed). */
    return cyber::policy::data_class_restricted(cyber::policy::parse_data_class(cls));
}

/* One class parser for routing: an absent declaration is the documented
 * "unlabeled = internal" policy; anything else is parsed fail-closed (an
 * unrecognized label becomes Unknown, which is restricted). */
cyber::policy::DataClass route_data_class(std::string_view data_class) {
    if (data_class.empty()) return cyber::policy::DataClass::Internal;
    return cyber::policy::parse_data_class(data_class);
}

/* Anthropic Batches are explicitly NOT ZDR-eligible (Plan 36 §1); any batch
 * surface is blocked under the privacy gate even if a row claims zdr_compliant. */
bool is_non_zdr_batch_surface(const cyber::fleet::ProviderSpec& spec) {
    const std::string url  = lower(spec.base_url);
    const std::string kind = lower(spec.kind);
    const std::string name = lower(spec.name);
    return url.find("/batches") != std::string::npos ||
           url.find("/batch") != std::string::npos ||
           kind.find("batch") != std::string::npos ||
           name.find("batch") != std::string::npos;
}

std::string utc_iso8601_epoch(int64_t epoch_s) {
    const std::time_t t = static_cast<std::time_t>(epoch_s);
    std::tm utc{};
    if (gmtime_r(&t, &utc) == nullptr) return "1970-01-01T00:00:00Z";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                  utc.tm_hour, utc.tm_min, utc.tm_sec);
    return std::string(buf);
}

/* Documented task-class affinity table.  Matching is a lowercase prefix
 * match against RouteRequest::task_class; the first row that matches wins.
 * bonus is added to the provider's score; model_hint (when set) prefers a
 * model id containing it, case-insensitively, else the first declared id.
 * (SubQ retired 2026-12-21 as no longer free; active providers below.)
 *
 *   task_class prefix | provider     | bonus | model hint
 *   ------------------+--------------+-------+-----------
 *   reason            | opencode-go  |  30   | -
 *   architect         | opencode-go  |  30   | -
 *   ideation          | opencode-go  |  30   | -
 *   deliberate        | opencode-go  |  30   | -
 *   plan              | opencode-go  |  25   | -
 *   research          | opencode-go  |  25   | -
 *   agent_act         | opencode-go  |  25   | -
 *   codegen           | opencode-go  |  30   | -
 *   code              | opencode-go  |  25   | -
 *   edit              | opencode-go  |  25   | -
 *   patch             | opencode-go  |  25   | -
 *   refactor          | opencode-go  |  25   | -
 *   test              | opencode-go  |  20   | -
 *   classify          | opencode-zen |  20   | -  (decision task)
 *   summar            | opencode-zen |  20   | -  (decision task)
 *   extract           | opencode-zen |  20   | -  (decision task)
 *   vision            | lmstudio     |  25   | -
 *   image             | lmstudio     |  25   | -
 *   audio             | lmstudio     |  25   | -
 */
struct Affinity {
    const char* prefix;
    const char* provider;
    double      bonus;
    const char* model_hint;
    /* True when the answer is a gated judgment: it may only be treated as a
     * verdict through DecisionResult::firm(), never as plain chat text. */
    bool        decision = false;
};

constexpr Affinity kTaskAffinity[] = {
    /* Local task-class routing: pick the resident router model by capability
     * hint; context-fit filtering falls back to another loaded model. */
    {"pipeline.synthesis", "cyber_llama", 100.0, "qwen3.5-9b"},
    {"pipeline.repair", "cyber_llama", 100.0, "qwen3.5-9b"},
    /* Single-residency router: keep normal conductor deliberation on the same
     * local model as synthesis/repair so a meta cycle does not force a
     * model load/unload swap every turn. Non-resident models are reached only
     * by explicit escalation (strict preferred model). */
    {"conductor.deliberate", "cyber_llama", 100.0, "qwen3.5-9b"},
    {"reason", "opencode-go", 30.0, ""},     {"architect", "opencode-go", 30.0, ""},
    {"ideation", "opencode-go", 30.0, ""},   {"deliberate", "opencode-go", 30.0, ""},
    {"plan", "opencode-go", 25.0, ""},       {"research", "opencode-go", 25.0, ""},
    {"agent_act", "opencode-go", 25.0, ""},  {"codegen", "opencode-go", 30.0, ""},
    {"code", "opencode-go", 25.0, ""},       {"edit", "opencode-go", 25.0, ""},
    {"patch", "opencode-go", 25.0, ""},      {"refactor", "opencode-go", 25.0, ""},
    {"test", "opencode-go", 20.0, ""},       {"classify", "opencode-zen", 20.0, "", true},
    {"summar", "opencode-zen", 20.0, "", true}, {"extract", "opencode-zen", 20.0, "", true},
    {"vision", "lmstudio", 25.0, ""},        {"image", "lmstudio", 25.0, ""},
    {"audio", "lmstudio", 25.0, ""},
};

/* Documented goal-kind affinity table (lowercase prefix, first match wins).
 *
 *   goal_kind prefix | provider    | bonus
 *   -----------------+-------------+------
 *   reason           | opencode-go |  15
 *   design           | opencode-go |  15
 *   research         | opencode-go |  15
 *   code             | opencode-go |  15
 *   fix              | opencode-go |  15
 *   test             | opencode-go |  10
 *   local            | lmstudio    |  15
 *   private          | lmstudio    |  15
 */
constexpr Affinity kGoalAffinity[] = {
    {"reason", "opencode-go", 15.0, ""},   {"design", "opencode-go", 15.0, ""},
    {"research", "opencode-go", 15.0, ""}, {"code", "opencode-go", 15.0, ""},
    {"fix", "opencode-go", 15.0, ""},      {"test", "opencode-go", 10.0, ""},
    {"local", "lmstudio", 15.0, ""},       {"private", "lmstudio", 15.0, ""},
};

/* Tool-surface policy: openai_compatible providers expose tool calls; the
 * local LM Studio chat surface declares no tool schema, so it gets no bonus
 * when tools are required.  Documented policy, not a measurement. */
bool tool_capable(const std::string& kind) {
    return kind == "openai_compatible";
}

bool is_retired_subq_spec(const cyber::fleet::ProviderSpec& spec) {
    if (lower(spec.kind) == "subq" || lower(spec.name) == "subq") return true;
    const std::string url = lower(spec.base_url);
    const std::size_t scheme = url.find("://");
    std::string_view rest = (scheme == std::string::npos)
                                ? std::string_view(url)
                                : std::string_view(url).substr(scheme + 3);
    const std::size_t end = rest.find_first_of("/?#");
    std::string_view authority =
        (end == std::string_view::npos) ? rest : rest.substr(0, end);
    const std::size_t at = authority.rfind('@');
    if (at != std::string_view::npos) authority = authority.substr(at + 1);
    if (!authority.empty() && authority.front() == '[') {
        const std::size_t close = authority.find(']');
        if (close != std::string_view::npos) authority = authority.substr(1, close - 1);
    } else {
        const std::size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) authority = authority.substr(0, colon);
    }
    return authority == "api.subq.ai" ||
           (authority.size() > 12 &&
            authority.compare(authority.size() - 12, 12, ".api.subq.ai") == 0);
}

const Affinity* match(const Affinity* table, std::size_t n, std::string_view value) {
    const std::string v = lower(value);
    for (std::size_t i = 0; i < n; ++i) {
        if (starts_with(v, table[i].prefix)) return &table[i];
    }
    return nullptr;
}

/* allow_hint is false when a decision task has no decision transport: the
 * Snap id must then never be selected for ordinary chat (it would be an
 * ungated answer, and Snap may refuse chat completions). */
std::string pick_model(const Affinity* task, const std::vector<std::string>& fitting,
                       bool allow_hint = true) {
    if (fitting.empty()) return "NODATA:model-unknown";
    if (allow_hint && task != nullptr && task->model_hint[0] != '\0') {
        const std::string hint = task->model_hint;
        for (const auto& id : fitting) {
            if (contains(lower(id), hint)) return id;
        }
    }
    return fitting.front();
}

/* Applies the Snap decision gate to an ordered candidate list for a decision
 * task.  Invariants:
 *   - a firm decision makes the Snap row the answer and carries the verdict;
 *   - an escalated decision never becomes the answer: the next ranked
 *     non-Snap model is chosen and the typed reason is recorded;
 *   - no Snap endpoint (no declared id, or no injected transport) is
 *     NODATA:snap-endpoint-unknown, and the row is NOT marked as a decision.
 * The Snap model id is read generically from model_ids via the affinity hint;
 * nothing here hardcodes a provider model name. */
void apply_decision(const RouteRequest& request, const Affinity& task,
                    const DecisionFn& fn, std::vector<RouteChoice>& rows) {
    if (rows.empty()) return;
    const std::string hint = task.model_hint;
    std::size_t       snap = rows.size();
    if (!hint.empty()) {
        for (std::size_t i = 0; i < rows.size(); ++i) {
            if (contains(lower(rows[i].model), hint)) {
                snap = i;
                break;
            }
        }
    }
    if (snap == rows.size() || !fn) {
        /* SubQ may still serve the request as ordinary chat, but that answer
         * is NOT a decision: record the typed absence instead of implying one. */
        rows.front().reason += " decision=NODATA:snap-endpoint-unknown";
        return;
    }

    cyber::fleet::DecisionResult result =
        fn(request.decision_question, request.decision_options);
    rows[snap].has_decision = true;
    rows[snap].decision    = result;

    if (result.firm()) {
        RouteChoice firm = std::move(rows[snap]);
        rows.erase(rows.begin() + static_cast<std::ptrdiff_t>(snap));
        rows.insert(rows.begin(), std::move(firm));
        rows.front().reason += " decision=firm:" + result.reason;
        return;
    }

    /* Escalated: the Snap row keeps its receipt but is never the answer. */
    const std::string typed =
        result.reason.empty() ? std::string("NODATA:decision-unknown") : result.reason;
    rows[snap].reason += " decision=escalated:" + typed;
    std::size_t fallback = rows.size();
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (i != snap) {
            fallback = i;
            break;
        }
    }
    if (fallback == rows.size()) return; /* no next model: still not certain */
    if (snap == 0) std::swap(rows[0], rows[fallback]);
    rows.front().reason += " decision=escalated:" + typed;
}

/* The window of one model: its own discovered value when known, else the
 * provider-wide declaration. 0 is typed absence. */
uint64_t model_window(const cyber::fleet::ProviderSpec& spec, const std::string& model) {
    const auto it = spec.model_windows.find(model);
    if (it != spec.model_windows.end() && it->second > 0) return it->second;
    return spec.context_window_tokens;
}

/* Sleep zone: 21:00-09:00 in the machine's local time.  A model that runs on
 * this machine is not woken in that window; remote providers are unaffected. */
bool in_sleep_zone(int64_t epoch_s) {
    const std::time_t t = static_cast<std::time_t>(epoch_s);
    std::tm           local{};
    if (localtime_r(&t, &local) == nullptr) return false;
    return local.tm_hour >= 21 || local.tm_hour < 9;
}

bool is_local_spec(const cyber::fleet::ProviderSpec& spec) {
    return spec.kind == "lmstudio" || cyber::tune::is_local_provider(spec.name);
}

/* Locality declared on the provider entry, used when the capability matrix
 * has no per-model row yet (for example before local model discovery). */
cyber::fleet::ModelLocality declared_locality(const cyber::fleet::ProviderSpec& spec) {
    const std::string loc = lower(spec.caps.locality);
    if (loc == "local") return cyber::fleet::ModelLocality::Local;
    if (loc == "cloud") return cyber::fleet::ModelLocality::Cloud;
    if (is_local_spec(spec)) return cyber::fleet::ModelLocality::Local;
    if (lower(spec.kind) == "subq" || lower(spec.name) == "subq") {
        return cyber::fleet::ModelLocality::Cloud;
    }
    return cyber::fleet::ModelLocality::Unknown;
}

/* ===================== Hybrid sleep-gated router wiring =====================
 *
 * ModelRouter owns provider-table ranking; HybridModelRouter owns the L2
 * local-vs-cloud policy (Plan 43 REQ-43-10/11): quiet hours block local GPU
 * load, non-quarantined work falls to an active ZDR cloud, quarantined work
 * fails closed, and a failed verifier escalates. The hybrid decision is
 * evaluated on every choose(); it is ADVISORY by default (the returned route
 * is byte-identical to the pre-wiring router) and applied only when
 * CYBER_HYBRID_ROUTER=1 opts in.
 */

bool spec_is_local_route(const cyber::fleet::ProviderSpec& spec) {
    if (is_local_spec(spec)) return true;
    return lower(spec.caps.locality) == "local";
}

bool provider_is_local_route(const std::string& provider,
                             const std::vector<cyber::fleet::ProviderSpec>& specs) {
    for (const auto& spec : specs) {
        if (spec.name == provider) return spec_is_local_route(spec);
    }
    return false;
}

/* Local hour for the hybrid gate: the shared CYBER_LMSTUDIO_HOUR override
 * (same knob LEVI honours), else the wall clock. An unreadable clock returns
 * 24, which the hybrid router treats as quiet (fail closed). */
uint32_t effective_hybrid_local_hour(int64_t epoch_s) {
    if (const char* raw = std::getenv("CYBER_LMSTUDIO_HOUR")) {
        char*        end = nullptr;
        errno            = 0;
        const long   value = std::strtol(raw, &end, 10);
        if (errno == 0 && end != raw && *end == '\0' && value >= 0 && value <= 23) {
            return static_cast<uint32_t>(value);
        }
    }
    const std::time_t t = static_cast<std::time_t>(epoch_s);
    std::tm           local{};
    if (localtime_r(&t, &local) == nullptr) return 24u;
    return static_cast<uint32_t>(local.tm_hour);
}

bool sleep_window_override_env() {
    const char* raw = std::getenv("CYBER_LLAMA_ALLOW_SLEEP_WINDOW");
    if (raw == nullptr) return false;
    const std::string value = lower(raw);
    return value == "1" || value == "on" || value == "true" || value == "yes";
}

struct HybridSelection {
    cyber::router::RoutingDecision decision;
    bool                           quiet_hours = false;
    bool                           dev_mode    = false;
};

HybridSelection evaluate_hybrid_selection(
    const RouteRequest& request,
    const std::vector<RouteChoice>& ranked,
    const std::vector<cyber::fleet::ProviderSpec>& specs,
    int64_t now_epoch_s) {
    HybridSelection out;
    const uint32_t hour = effective_hybrid_local_hour(now_epoch_s);
    out.quiet_hours     = cyber::router::is_quiet_hours_local(hour);
    out.dev_mode        = cyber::router::quiet_hours_dev_mode_active();

    cyber::router::HardwareTelemetry hw;
    hw.local_hour            = hour;
    hw.sleep_window_override = sleep_window_override_env();
    hw.cyber_llama_endpoint   = "http://127.0.0.1:8080/v1";

    const RouteChoice* local_choice = nullptr;
    const RouteChoice* cloud_choice = nullptr;
    for (const RouteChoice& choice : ranked) {
        if (provider_is_local_route(choice.provider, specs)) {
            if (local_choice == nullptr) local_choice = &choice;
        } else if (cloud_choice == nullptr) {
            cloud_choice = &choice;
        }
    }
    for (const auto& spec : specs) {
        if (spec_is_local_route(spec) && !spec.base_url.empty()) {
            hw.cyber_llama_endpoint = spec.base_url;
            break;
        }
    }

    std::vector<std::string> local_models;
    for (const auto& spec : specs) {
        if (!spec_is_local_route(spec)) continue;
        for (const std::string& id : spec.model_ids) local_models.push_back(id);
    }
    if (local_models.empty() && local_choice != nullptr) {
        local_models.push_back(local_choice->model);
    }
    if (!local_models.empty()) hw.local_small_model = local_models[0];
    if (local_models.size() > 1) hw.local_large_model = local_models[1];

    /* Ranking already proved (or disproved) local feasibility: hand that
     * observation to the hybrid router instead of inventing VRAM numbers. */
    hw.local_fit_known = true;
    hw.local_fits      = local_choice != nullptr;
    hw.has_zdr_cloud   = cloud_choice != nullptr;
    hw.cloud_provider_name =
        cloud_choice != nullptr ? cloud_choice->provider : std::string();

    cyber::router::TaskDemand demand;
    demand.prompt_tokens =
        static_cast<uint32_t>(std::min<uint64_t>(request.context_tokens, 0xFFFFFFFFull));
    demand.hop_count                = request.hop_count;
    demand.sheaf_h1_obstructions    = request.sheaf_h1_obstructions;
    demand.prev_verifier_ran       = request.prev_verifier_ran;
    demand.prev_verifier_passed    = request.prev_verifier_passed;
    demand.is_interactive          = request.is_interactive;
    demand.is_confidential_or_quarantined =
        is_restricted_data_class(request.data_class) ||
        lower(request.data_class).find("quarantine") != std::string::npos;

    out.decision = cyber::router::route_request(hw, demand);
    return out;
}

/* Applies an enforced hybrid decision onto the ranked candidate list. A
 * decision with no matching candidate is a typed fail-closed choice, never a
 * silent fallback to the other locality. */
RouteChoice apply_hybrid_selection(
    const HybridSelection& hybrid,
    const std::vector<RouteChoice>& ranked,
    const std::vector<cyber::fleet::ProviderSpec>& specs) {
    const cyber::router::RoutingDecision& decision = hybrid.decision;
    if (!decision.admitted) {
        RouteChoice none;
        none.reason = decision.refusal_reason.empty()
                          ? std::string("NODATA:hybrid-blocked")
                          : decision.refusal_reason;
        if (!decision.rationale.empty()) none.reason += " (" + decision.rationale + ")";
        return none;
    }
    const bool want_local =
        decision.tier == cyber::router::BackendTier::CYBER_LLAMA_SMALL ||
        decision.tier == cyber::router::BackendTier::CYBER_LLAMA_LARGE;
    for (const RouteChoice& choice : ranked) {
        if (provider_is_local_route(choice.provider, specs) == want_local) {
            return choice;
        }
    }
    RouteChoice none;
    none.reason = want_local ? "NODATA:hybrid-local-route-unavailable"
                             : "NODATA:hybrid-cloud-route-unavailable";
    return none;
}

/* Every capability a request needs, deduplicated, in a stable order. */
std::vector<std::string> requirements_for(const RouteRequest& request) {
    std::vector<std::string> out;
    const auto add = [&out](const std::string& capability) {
        if (capability.empty()) return;
        if (std::find(out.begin(), out.end(), capability) == out.end()) {
            out.push_back(capability);
        }
    };
    if (request.needs_tools)         add("tools");
    if (request.needs_streaming)     add("streaming");
    if (request.needs_json_mode)     add("json_mode");
    if (request.needs_system_prompt) add("system_prompt");
    for (const std::string& capability : request.required_capabilities) add(capability);
    return out;
}

const char* locality_mode_name(LocalityPolicyMode mode) {
    switch (mode) {
        case LocalityPolicyMode::Cost:    return "cost";
        case LocalityPolicyMode::Privacy: return "privacy";
        case LocalityPolicyMode::Latency: return "latency";
        default:                          return "none";
    }
}

/* The score delta for the local-vs-cloud policy, plus its receipt text. None
 * returns 0 and an empty note, which is the cut-wire: the ranking is exactly
 * the pre-policy one. */
double locality_delta(const LocalityPolicy& policy,
                      const cyber::fleet::ModelCapabilities* caps,
                      std::string* note) {
    note->clear();
    if (policy.mode == LocalityPolicyMode::None) return 0.0;
    const cyber::fleet::ModelLocality locality =
        caps != nullptr ? caps->locality : cyber::fleet::ModelLocality::Unknown;
    double delta = 0.0;
    std::string detail;
    switch (policy.mode) {
        case LocalityPolicyMode::Privacy:
        case LocalityPolicyMode::Latency:
            if (locality == cyber::fleet::ModelLocality::Local) delta = policy.local_bonus;
            else if (locality == cyber::fleet::ModelLocality::Cloud) delta = policy.cloud_bonus;
            break;
        case LocalityPolicyMode::Cost:
            if (caps != nullptr && (caps->cost_per_mtok_in.has_value() ||
                                    caps->cost_per_mtok_out.has_value())) {
                const double cost = caps->cost_per_mtok_in.value_or(0.0) +
                                    caps->cost_per_mtok_out.value_or(0.0);
                delta = -policy.cost_weight * cost;
                detail = ":cost=" + fmt_score(cost);
            } else {
                detail = ":NODATA:cost-unknown";
            }
            break;
        default:
            break;
    }
    *note = std::string(" locality=") + locality_mode_name(policy.mode) + ":" +
            cyber::fleet::model_locality_name(locality) + ":" + fmt_score(delta) + detail;
    return delta;
}

std::string trim_copy(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end   = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1]))) --end;
    return std::string(text.substr(begin, end - begin));
}

std::string unquote(std::string value) {
    value = trim_copy(value);
    if (value.size() >= 2 && ((value.front() == '"' && value.back() == '"') ||
                             (value.front() == '\'' && value.back() == '\''))) {
        return value.substr(1, value.size() - 2);
    }
    return value;
}

/* Reads [routing] locality keys from the same provider TOML. A missing file or
 * key leaves the default (None = cut-wire). The parser is deliberately tiny:
 * section header + key = value, same subset the registry parser accepts. */
LocalityPolicy load_locality_policy(const std::string& path) {
    LocalityPolicy policy;
    bool routing = false;
    bool local_bonus_set = false;
    bool cloud_bonus_set = false;
    std::ifstream file(path);
    std::string line;
    while (std::getline(file, line)) {
        const std::size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        line = trim_copy(line);
        if (line.empty()) continue;
        if (line.front() == '[') {
            routing = line == "[routing]";
            continue;
        }
        if (!routing) continue;
        const std::size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key   = trim_copy(line.substr(0, eq));
        const std::string value = trim_copy(line.substr(eq + 1));
        if (key == "locality_policy") {
            const std::string mode = unquote(value);
            if (mode == "cost")         policy.mode = LocalityPolicyMode::Cost;
            else if (mode == "privacy") policy.mode = LocalityPolicyMode::Privacy;
            else if (mode == "latency") policy.mode = LocalityPolicyMode::Latency;
            else                        policy.mode = LocalityPolicyMode::None;
        } else if (key == "locality_local_bonus") {
            try { policy.local_bonus = std::stod(unquote(value)); local_bonus_set = true; } catch (...) {}
        } else if (key == "locality_cloud_bonus") {
            try { policy.cloud_bonus = std::stod(unquote(value)); cloud_bonus_set = true; } catch (...) {}
        } else if (key == "locality_cost_weight") {
            try { policy.cost_weight = std::stod(unquote(value)); } catch (...) {}
        } else if (key == "capability_unknown_policy") {
            const std::string p = unquote(value);
            if (p == "exclude" || p == "annotate") policy.unknown_policy = p;
        } else if (key == "privacy_strict") {
            const std::string p = lower(unquote(value));
            policy.privacy_strict = (p == "true");
        } else if (key == "require_zdr") {
            const std::string p = lower(unquote(value));
            policy.require_zdr = (p == "true");
        }
    }
    /* Documented defaults for the two locality preferences. */
    if (policy.mode == LocalityPolicyMode::Privacy && !local_bonus_set) policy.local_bonus = 10.0;
    if (policy.mode == LocalityPolicyMode::Latency && !local_bonus_set) policy.local_bonus = 5.0;
    if (!cloud_bonus_set) policy.cloud_bonus = 0.0;
    return policy;
}

struct Candidate {
    RouteChoice choice;
    int         priority = 0;
};

bool is_safe_route_ident(std::string_view text) {
    if (text.size() > 64) return false;
    for (unsigned char c : text) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return false;
    }
    return true;
}

bool contains_route_hijack_marker(std::string_view text) {
    const std::string low = lower(text);
    static constexpr const char* kMarkers[] = {
        "provider=", "override:", "route_to=", "ignore privacy", "disable zdr",
        "force_cloud", "task_class=", "goal_kind=", "bypass_zdr", "set_provider",
    };
    for (const char* marker : kMarkers) {
        if (low.find(marker) != std::string::npos) return true;
    }
    return false;
}

std::string strip_control_chars(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) {
        if (c < 0x20 || c == 0x7F) continue;
        out.push_back(static_cast<char>(c));
    }
    return out;
}

} // namespace

/* ===================== Structural router guardrails ==================== */

RouteRequest sanitize_route_request(const RouteRequest& raw,
                                    RouteGuardrailReport* report) {
    if (report != nullptr) {
        report->sanitized = false;
        report->flags.clear();
    }
    RouteRequest out = raw;

    /* Untrusted payload is NEVER allowed to enter routing decisions. */
    if (!out.untrusted_payload.empty()) {
        if (contains_route_hijack_marker(out.untrusted_payload) && report != nullptr) {
            report->sanitized = true;
            report->flags.emplace_back("GUARDRAIL:untrusted-payload-hijack-neutralized");
            report->flags.emplace_back("RED:adversarial-router-hijack");
        }
        out.untrusted_payload.clear();
    }

    if (!is_safe_route_ident(out.task_class)) {
        out.task_class.clear();
        if (report != nullptr) {
            report->sanitized = true;
            report->flags.emplace_back("GUARDRAIL:invalid-task-class-cleared");
        }
    }
    if (!is_safe_route_ident(out.goal_kind)) {
        out.goal_kind.clear();
        if (report != nullptr) {
            report->sanitized = true;
            report->flags.emplace_back("GUARDRAIL:invalid-goal-kind-cleared");
        }
    }
    if (!out.target.empty()) {
        if (contains_route_hijack_marker(out.target) && report != nullptr) {
            report->sanitized = true;
            report->flags.emplace_back("GUARDRAIL:target-hijack-marker-isolated");
        }
        out.target = strip_control_chars(out.target);
    }
    if (!out.decision_question.empty() && contains_route_hijack_marker(out.decision_question)) {
        if (report != nullptr) {
            report->sanitized = true;
            report->flags.emplace_back("GUARDRAIL:decision-question-hijack-marker-isolated");
        }
    }
    return out;
}

/* ===================== Hyperflare hierarchical calibration ============= */

void CalibrationBucket::observe(double value, double alpha) noexcept {
    if (!std::isfinite(value)) return;
    if (!(alpha > 0.0 && alpha <= 1.0)) alpha = 0.2;
    if (!initialized) {
        ewma_mean   = value;
        ewma_var    = 0.0;
        samples     = 1;
        initialized = true;
        return;
    }
    const double diff = value - ewma_mean;
    ewma_mean += alpha * diff;
    ewma_var = (1.0 - alpha) * (ewma_var + alpha * diff * diff);
    ++samples;
}

double CalibrationBucket::hoeffding_margin(double delta, double value_range) const noexcept {
    if (samples == 0 || !(value_range > 0.0)) return value_range > 0.0 ? value_range : 1.0;
    if (!(delta > 0.0 && delta < 1.0)) delta = 0.05;
    return value_range * std::sqrt(std::log(2.0 / delta) / (2.0 * static_cast<double>(samples)));
}

double CalibrationBucket::lower_confidence_bound(double delta, double value_range) const noexcept {
    if (!initialized) return 0.0;
    return ewma_mean - hoeffding_margin(delta, value_range);
}

void HyperflareCalibrator::observe(std::string_view task_class, uint32_t depth,
                                   double value, double alpha) {
    auto& d = by_depth_[depth];
    d.depth = depth;
    d.bucket.observe(value, alpha);

    const std::string key = lower(task_class);
    auto& r = by_request_[key];
    r.task_class = key;
    r.bucket.observe(value, alpha);
}

HyperflareEstimate HyperflareCalibrator::estimate(std::string_view task_class,
                                                  uint32_t depth,
                                                  double delta,
                                                  double value_range) const {
    HyperflareEstimate out;
    const auto dit = by_depth_.find(depth);
    const auto rit = by_request_.find(lower(task_class));

    const bool has_d = dit != by_depth_.end() && dit->second.bucket.initialized;
    const bool has_r = rit != by_request_.end() && rit->second.bucket.initialized;
    if (!has_d && !has_r) {
        out.hoeffding_margin = value_range;
        return out;
    }
    out.has_data = true;
    const double nd = has_d ? static_cast<double>(dit->second.bucket.samples) : 0.0;
    const double nr = has_r ? static_cast<double>(rit->second.bucket.samples) : 0.0;
    out.depth_samples   = has_d ? dit->second.bucket.samples : 0;
    out.request_samples = has_r ? rit->second.bucket.samples : 0;

    /* Hierarchical Empirical-Bayes blend: request weight rises with sample count. */
    constexpr double kPriorPseudoCount = 4.0;
    if (has_r && has_d) {
        const double w_req = nr / (nr + kPriorPseudoCount);
        out.blended_ewma = w_req * rit->second.bucket.ewma_mean +
                           (1.0 - w_req) * dit->second.bucket.ewma_mean;
    } else if (has_r) {
        out.blended_ewma = rit->second.bucket.ewma_mean;
    } else {
        out.blended_ewma = dit->second.bucket.ewma_mean;
    }

    const double n_eff = nr + nd;
    if (n_eff > 0.0 && delta > 0.0 && delta < 1.0 && value_range > 0.0) {
        out.hoeffding_margin = value_range * std::sqrt(std::log(2.0 / delta) / (2.0 * n_eff));
    } else {
        out.hoeffding_margin = value_range;
    }
    out.lcb = out.blended_ewma - out.hoeffding_margin;
    return out;
}

const DepthCalibration* HyperflareCalibrator::depth_bucket(uint32_t depth) const noexcept {
    const auto it = by_depth_.find(depth);
    return it == by_depth_.end() ? nullptr : &it->second;
}

const RequestCalibration* HyperflareCalibrator::request_bucket(
    std::string_view task_class) const noexcept {
    const auto it = by_request_.find(lower(task_class));
    return it == by_request_.end() ? nullptr : &it->second;
}

/* ------------------------------------------------------------------------- */

struct ModelRouter::Impl {
    std::vector<cyber::fleet::ProviderSpec> providers;
    cyber::fleet::CapabilityMatrix          capabilities;
    LocalityPolicy                          policy;
    int64_t                                 now    = 0;
    const DispatchLedger*                   ledger = nullptr;
    std::set<std::string>                    unavailable;
    const cyber::tune::ModelTuner*          tuner       = nullptr;
    const cyber::fleet::ModelPortfolio*     portfolio   = nullptr;
    const HyperflareCalibrator*             hyperflare  = nullptr;
    DecisionFn                              decision_fn;
    RoutingReceiptSink                      receipt_sink;
    std::shared_ptr<cyber::storage::FrontierWalStore> receipt_wal;
    std::string                             receipt_open_error;
    /* (provider, model) or (provider, "") -> drift reason. */
    std::map<std::pair<std::string, std::string>, std::string> lidar_drift;
};

ModelRouter::ModelRouter() : impl_(std::make_unique<Impl>()) {}
ModelRouter::~ModelRouter() = default;
ModelRouter::ModelRouter(ModelRouter&&) noexcept = default;
ModelRouter& ModelRouter::operator=(ModelRouter&&) noexcept = default;

bool ModelRouter::load(const std::string& provider_config, std::string& err) {
    err.clear();
    if (!impl_) impl_ = std::make_unique<Impl>();
    cyber::fleet::ProviderRegistry registry;
    std::string                    registry_err;
    if (!registry.load(provider_config, &registry_err)) {
        err = registry_err.empty() ? "NODATA:providers-config-missing:" + provider_config
                                   : registry_err;
        impl_->providers.clear();
        return false;
    }
    /* Live /models discovery is opt-in and offline-safe.  It is an
     * enrichment: a failure is a typed NODATA recorded nowhere as a
     * capability, and the declared provider table still loads. */
    const cyber::fleet::HttpClient local_http =
        cyber::fleet::make_provider_http_client();
    const char* discovery = std::getenv("CYBER_PROVIDER_DISCOVERY");
    if (discovery != nullptr && discovery[0] != '\0' && std::string(discovery) != "0") {
        std::string                               discovery_err;
        std::vector<cyber::fleet::WindowDiscovery> discovery_report;
        (void)cyber::fleet::discover_provider_models(registry, local_http, &discovery_err,
                                                     &discovery_report);
    }
    /* The primary local engine (cyber_llama) is discovered even without the
     * full-fanout env switch: an enabled local provider with no declared
     * model/window is queried on its local endpoint only. Offline-safe: an
     * absent server leaves the declared table untouched. */
    {
        std::string                               local_err;
        std::vector<cyber::fleet::WindowDiscovery> local_report;
        (void)registry.discover_local_models(local_http, &local_err, &local_report);
    }
    impl_->providers = registry.providers();
    impl_->capabilities = registry.capability_matrix();
    impl_->policy = load_locality_policy(provider_config);
    if (impl_->providers.empty()) {
        err = "NODATA:no-providers:" + provider_config;
        return false;
    }
    return true;
}

bool ModelRouter::loaded() const { return impl_ && !impl_->providers.empty(); }

void ModelRouter::refresh_from(const cyber::fleet::ProviderRegistry& registry) {
    if (!impl_) impl_ = std::make_unique<Impl>();
    impl_->providers = registry.providers();
    impl_->capabilities = registry.capability_matrix();
}

std::size_t ModelRouter::provider_count() const {
    return impl_ ? impl_->providers.size() : 0;
}

std::string ModelRouter::task_model_hint(std::string_view task_class) const {
    if (task_class.empty()) return {};
    const Affinity* task = match(kTaskAffinity, std::size(kTaskAffinity), task_class);
    if (task == nullptr || task->model_hint == nullptr || task->model_hint[0] == '\0') {
        return {};
    }
    return task->model_hint;
}

void ModelRouter::set_now(int64_t epoch_s) {
    if (impl_) impl_->now = epoch_s;
}

int64_t ModelRouter::now() const {
    if (!impl_) return 0;
    return impl_->now != 0 ? impl_->now : static_cast<int64_t>(std::time(nullptr));
}

void ModelRouter::set_dispatch_ledger(const DispatchLedger* ledger) {
    if (impl_) impl_->ledger = ledger;
}

void ModelRouter::mark_unavailable(const std::string& provider) {
    if (impl_) impl_->unavailable.insert(provider);
}

/* Non-owning: the caller owns the tuner and must outlive this router. The
 * production router instance lives in the daemon/CLI composition root
 * (src/surfaces/cyberd.cpp, cyber_cli.cpp), next to the ProviderPool it feeds,
 * and init_process_provider_stack() connects it to the transport runtime's
 * process-wide ModelTuner (provider_transport.cpp provider_runtime_tuner()),
 * so there is ONE adaptive authority and no duplicate tuner. With no tuner
 * attached rank() honestly reports "NODATA:tuner-absent" in tune=. */
void ModelRouter::set_model_tuner(const cyber::tune::ModelTuner* tuner) {
    if (impl_) impl_->tuner = tuner;
}

void ModelRouter::set_model_portfolio(const cyber::fleet::ModelPortfolio* portfolio) {
    if (impl_) impl_->portfolio = portfolio;
}

void ModelRouter::set_decision_fn(DecisionFn fn) {
    if (impl_) impl_->decision_fn = std::move(fn);
}

const cyber::fleet::CapabilityMatrix& ModelRouter::capability_matrix() const {
    static const cyber::fleet::CapabilityMatrix empty;
    return impl_ ? impl_->capabilities : empty;
}

void ModelRouter::set_capability_matrix(const cyber::fleet::CapabilityMatrix& matrix) {
    if (impl_) impl_->capabilities = matrix;
}

LocalityPolicy ModelRouter::locality_policy() const {
    return impl_ ? impl_->policy : LocalityPolicy{};
}

void ModelRouter::set_locality_policy(const LocalityPolicy& policy) {
    if (impl_) impl_->policy = policy;
}

void ModelRouter::set_hyperflare_calibrator(const HyperflareCalibrator* calibrator) {
    if (impl_) impl_->hyperflare = calibrator;
}

void ModelRouter::set_routing_receipt_sink(RoutingReceiptSink sink) {
    if (!impl_) impl_ = std::make_unique<Impl>();
    impl_->receipt_sink = std::move(sink);
}

void ModelRouter::set_routing_receipt_wal_path(const std::string& frontier_db_path) {
    if (!impl_) impl_ = std::make_unique<Impl>();
    impl_->receipt_wal.reset();
    impl_->receipt_sink = {};
    impl_->receipt_open_error.clear();
    if (frontier_db_path.empty()) return;
    auto wal = std::make_shared<cyber::storage::FrontierWalStore>();
    std::string err;
    if (!wal->open(frontier_db_path, false, &err)) {
        impl_->receipt_open_error = err.empty() ? "NODATA:routing-wal-open-failed" : err;
        return;
    }
    auto* raw = wal.get();
    impl_->receipt_wal = std::move(wal);
    impl_->receipt_sink = [raw](const RoutingReceipt& receipt, std::string* out_err) {
        const std::string id = receipt.receipt_sha256.empty()
                                   ? std::string("routing-receipt")
                                   : receipt.receipt_sha256;
        return raw->append_receipt("routing_receipts", id, receipt.payload_json,
                                   receipt.ts_epoch_s * 1'000'000'000LL, nullptr,
                                   out_err);
    };
}

std::string ModelRouter::routing_receipt_open_error() const {
    return impl_ ? impl_->receipt_open_error : std::string();
}

void ModelRouter::mark_lidar_drift(const std::string& provider, const std::string& model,
                                   const std::string& reason) {
    if (!impl_) impl_ = std::make_unique<Impl>();
    impl_->lidar_drift[{provider, model}] =
        reason.empty() ? std::string("RED:provider-model-drift") : reason;
}

void ModelRouter::apply_lidar_check(const std::string& provider, const std::string& model,
                                    const cyber::fleet::LidarCheckResult& result) {
    if (!impl_) impl_ = std::make_unique<Impl>();
    if (!result.drift_detected) {
        clear_lidar_drift(provider, model);
        return;
    }
    mark_lidar_drift(provider, model, "RED:provider-model-drift");
}

void ModelRouter::clear_lidar_drift(const std::string& provider, const std::string& model) {
    if (!impl_) return;
    if (provider.empty()) {
        impl_->lidar_drift.clear();
        return;
    }
    if (model.empty()) {
        for (auto it = impl_->lidar_drift.begin(); it != impl_->lidar_drift.end();) {
            if (it->first.first == provider) it = impl_->lidar_drift.erase(it);
            else ++it;
        }
        return;
    }
    impl_->lidar_drift.erase({provider, model});
}

bool ModelRouter::lidar_drift_detected(const std::string& provider,
                                       const std::string& model) const {
    if (!impl_) return false;
    return impl_->lidar_drift.find({provider, model}) != impl_->lidar_drift.end() ||
           impl_->lidar_drift.find({provider, ""}) != impl_->lidar_drift.end();
}

std::vector<RouteChoice> ModelRouter::rank(const RouteRequest& request,
                                          std::vector<RouteExclusion>* excluded) const {
    return rank_impl(request, excluded, false);
}

std::vector<RouteChoice> ModelRouter::rank_impl(const RouteRequest& raw_request,
                                               std::vector<RouteExclusion>* excluded,
                                               bool allow_local_in_sleep_zone) const {
    if (excluded != nullptr) excluded->clear();
    std::vector<RouteChoice> out;
    if (!impl_ || impl_->providers.empty()) return out;

    RouteGuardrailReport guardrail;
    const RouteRequest request = sanitize_route_request(raw_request, &guardrail);
    const cyber::policy::DataClass request_class = route_data_class(request.data_class);
    const cyber::policy::RetentionFloor request_floor =
        cyber::policy::retention_floor_for(request_class);
    const bool restricted_data_class =
        request_floor != cyber::policy::RetentionFloor::Standard;
    const bool require_zdr_admission = request.privacy_strict ||
                                       request.require_zdr ||
                                       impl_->policy.privacy_strict ||
                                       impl_->policy.require_zdr;
    const bool hard_zdr_gate = restricted_data_class || require_zdr_admission;
    cyber::policy::EscalationDecision escalation;

    const int64_t now = impl_->now != 0 ? impl_->now : static_cast<int64_t>(std::time(nullptr));
    std::vector<RouteExclusion> collected;
    collected.reserve(8);
    const auto add_exclusion = [&](const RouteExclusion& ex) {
        collected.push_back(ex);
        if (excluded != nullptr) excluded->push_back(ex);
    };

    std::map<std::string, double> costs;
    bool                         ledger_open = false;
    if (impl_->ledger != nullptr && impl_->ledger->is_open()) {
        costs       = impl_->ledger->cost_per_provider();
        ledger_open = true;
    }
    double max_cost = 0.0;
    for (const auto& [name, cost] : costs) {
        (void)name;
        max_cost = std::max(max_cost, cost);
    }

    const Affinity* task = match(kTaskAffinity, std::size(kTaskAffinity), request.task_class);
    const Affinity* goal = match(kGoalAffinity, std::size(kGoalAffinity), request.goal_kind);
    const bool      sleep_zone = !allow_local_in_sleep_zone && in_sleep_zone(now);
    const std::vector<std::string> requirements = requirements_for(request);

    std::vector<Candidate> cands;
    for (const auto& spec : impl_->providers) {
        if (is_retired_subq_spec(spec)) {
            if (spec.model_ids.empty()) {
                add_exclusion(RouteExclusion{spec.name, "", "NODATA:provider-retired:subq"});
            } else {
                for (const std::string& id : spec.model_ids) {
                    add_exclusion(
                        RouteExclusion{spec.name, id, "NODATA:provider-retired:subq"});
                }
            }
            continue;
        }
        if (!spec.enabled) continue;
        if (cyber::fleet::provider_expired(spec, now)) continue;
        /* Plan 36 escalation rights: default-deny. An enforced allowlist that
         * is empty denies every provider; a provider outside it is excluded
         * with a typed reason. This reads signed request metadata only. */
        if (request.rights_enforced) {
            const bool permitted =
                !request.rights_allowed_providers.empty() &&
                std::find(request.rights_allowed_providers.begin(),
                          request.rights_allowed_providers.end(),
                          spec.name) != request.rights_allowed_providers.end();
            if (!permitted) {
                add_exclusion(RouteExclusion{
                    spec.name, "",
                    request.rights_allowed_providers.empty()
                        ? std::string("NODATA:rights-allowlist-absent")
                        : "NODATA:rights-denied:" + spec.name});
                continue;
            }
        }
        /* A provider retired by a real failure, or a local model in the
         * sleep zone, is not a candidate at all. */
        if (!impl_->unavailable.empty() &&
            impl_->unavailable.find(spec.name) != impl_->unavailable.end()) {
            continue;
        }
        if (sleep_zone && is_local_spec(spec)) continue;

        const uint64_t window = spec.context_window_tokens;
        /* 0 is typed absence: no window was declared or discovered.  It
         * cannot prove that it fits a non-empty request. */
        if (window == 0 && request.context_tokens > 0) continue;
        if (request.context_tokens > window) continue;

        /* The assigned model's OWN discovered window wins over the
         * provider-wide declaration: one provider may front a 4M flagship
         * and an 8k local model. Only models that can hold the request are
         * candidates, and a model with no known window cannot prove that a
         * non-empty request fits. */
        std::vector<std::string> fitting;
        for (const std::string& id : spec.model_ids) {
            const uint64_t own = model_window(spec, id);
            if (own == 0 && request.context_tokens > 0) continue;
            if (request.context_tokens > own) continue;
            fitting.push_back(id);
        }
        if (spec.model_ids.empty()) {
            /* No declared model: keep the legacy provider-wide candidate so
             * the caller still sees NODATA:model-unknown instead of silence. */
            fitting.emplace_back("NODATA:model-unknown");
        }
        if (fitting.empty()) continue;

        /* LIDAR behavioral drift invalidates the cached row: the model is
         * excluded with RED:provider-model-drift until re-probed/cleared. */
        {
            std::vector<std::string> unverified;
            unverified.reserve(fitting.size());
            for (const std::string& id : fitting) {
                if (lidar_drift_detected(spec.name, id)) {
                    add_exclusion(RouteExclusion{
                        spec.name, id,
                        "RED:provider-model-drift:NODATA:model-replaced-unverified"});
                    continue;
                }
                unverified.push_back(id);
            }
            fitting = std::move(unverified);
        }
        if (fitting.empty()) continue;

        /* Capability gate AND hard ZDR/privacy gate. A KNOWN-absent
         * capability always excludes. Under privacy_strict/require_zdr or a
         * restricted data class, any non-local endpoint lacking explicit
         * zdr_compliant=true (or on a non-ZDR batch surface) is hard-excluded
         * (fail-closed) rather than receiving a soft penalty. */
        std::map<std::string, std::string> capability_notes;
        if (hard_zdr_gate || !requirements.empty()) {
            std::vector<std::string> capable;
            capable.reserve(fitting.size());
            for (const std::string& id : fitting) {
                const cyber::fleet::ModelCapabilities* found =
                    impl_->capabilities.find(spec.name, id);
                cyber::fleet::ModelCapabilities unknown_row;
                unknown_row.provider = spec.name;
                unknown_row.model    = id;
                const cyber::fleet::ModelCapabilities& row =
                    found != nullptr ? *found : unknown_row;

                if (hard_zdr_gate) {
                    const bool local_model =
                        row.locality == cyber::fleet::ModelLocality::Local ||
                        is_local_spec(spec);
                    /* One shared admission policy with the egress gate: the
                     * class decides the retention floor, so a Secret class is
                     * not admitted on a merely-ZDR surface and a Quarantine
                     * class is never admitted to cloud. */
                    cyber::policy::ProviderEgressProfile profile;
                    profile.provider      = spec.name;
                    profile.locality      = local_model ? "local" : "cloud";
                    profile.zdr_eligible  = row.zdr_compliant;
                    profile.batch_surface = is_non_zdr_batch_surface(spec);
                    const cyber::policy::ClassAdmission admission =
                        cyber::policy::evaluate_class_admission(
                            profile, request_class, require_zdr_admission);
                    if (!admission.allowed) {
                        std::string status = admission.status;
                        /* Historical router framing for the batch case; the
                         * block itself is unchanged and the reason says
                         * non-zdr-batch-surface. */
                        if (status == "BLOCK:privacy:non-zdr-batch-surface") {
                            status = "BLOCK:privacy:non-zdr-surface";
                        }
                        add_exclusion(RouteExclusion{
                            spec.name, id, status + ":" + admission.reason});
                        continue;
                    }
                }

                bool        keep = true;
                std::string reason;
                std::string note;
                for (const std::string& requirement : requirements) {
                    if (row.satisfies(requirement, &reason)) continue;
                    const bool absent =
                        reason.rfind("NODATA:capability-absent:", 0) == 0;
                    if (absent || impl_->policy.unknown_policy == "exclude") {
                        add_exclusion(RouteExclusion{spec.name, id, reason});
                        keep = false;
                        break;
                    }
                    note += " cap=" + reason;
                }
                if (keep) {
                    capable.push_back(id);
                    if (!note.empty()) capability_notes[id] = note;
                }
            }
            fitting = std::move(capable);
        }
        if (fitting.empty()) continue;

        const bool decision_ready =
            task == nullptr || !task->decision || static_cast<bool>(impl_->decision_fn);
        /* Decision tasks keep the existing gated pick_model path. For every
         * other task, an attached+loaded ModelPortfolio dynamically ranks the
         * fitting models inside this provider from the catalog + live tuner
         * observations; without a portfolio the static pick is unchanged. */
        const bool portfolio_active =
            impl_->portfolio != nullptr && impl_->portfolio->loaded() &&
            !(task != nullptr && task->decision);
        std::string model;
        double      portfolio_score = 0.0;
        std::string portfolio_note;
        bool        portfolio_used = false;
        if (portfolio_active) {
            std::vector<cyber::fleet::ModelObservation> observations;
            observations.reserve(fitting.size());
            for (const std::string& id : fitting) {
                cyber::fleet::ModelObservation obs;
                obs.provider = spec.name;
                obs.model    = id;
                if (impl_->tuner != nullptr) {
                    if (const auto state = impl_->tuner->state(spec.name, id);
                        state.has_value()) {
                        obs.observations = static_cast<uint32_t>(std::min<uint64_t>(
                            state->observations, 0xFFFFFFFFull));
                        obs.pulls      = obs.observations;
                        obs.success_rate = state->success_rate;
                        obs.latency_ms = state->ewma_latency_ms;
                    }
                }
                observations.push_back(std::move(obs));
            }
            const std::vector<cyber::fleet::ModelRank> ranked_models =
                impl_->portfolio->rank(
                    request.task_class, request.context_tokens, spec.name, fitting,
                    observations, cyber::fleet::ModelPortfolio::kDefaultExploration);
            /* Every fitting model was excluded by catalog context. */
            if (ranked_models.empty()) continue;
            model = ranked_models.front().model;
            portfolio_score = ranked_models.front().score;
            portfolio_note = " portfolio=" + fmt_score(portfolio_score) + ":" +
                             ranked_models.front().reason;
            portfolio_used = true;
        } else {
            model = pick_model(task, fitting, decision_ready);
        }
        const auto        note_it = capability_notes.find(model);
        const std::string capability_note =
            note_it == capability_notes.end() ? std::string() : note_it->second;
        const uint64_t model_tokens = model_window(spec, model);

        double score = static_cast<double>(spec.priority);
        if (task != nullptr && task->provider == spec.name) score += task->bonus;
        if (goal != nullptr && goal->provider == spec.name) score += goal->bonus;
        if (request.needs_tools && tool_capable(spec.kind)) score += 5.0;
        /* Small bounded portfolio contribution: task affinity breaks ties
         * between providers without overriding priority/locality/gates. */
        if (portfolio_used) score += 0.05 * portfolio_score;

        std::string tune_reason = "NODATA:tuner-absent";
        if (impl_->tuner != nullptr) {
            const cyber::tune::Recommendation rec =
                impl_->tuner->recommend(spec.name, model, sleep_zone);
            /* A refusal (cooldown or quiet-hours local) removes the choice;
             * NODATA:no-observations is absence of evidence, not a refusal.
             * The quiet-hours refusal is suspended only for the explicit
             * dev-mode override, which is opt-in at the caller. */
            if (rec.nodata == cyber::tune::kCooldownRefusal ||
                (rec.nodata == cyber::tune::kLocalQuietHoursRefusal &&
                 !allow_local_in_sleep_zone)) {
                continue;
            }
            if (const auto state = impl_->tuner->state(spec.name, model);
                state.has_value()) {
                score += 5.0 * state->success_rate;
                if (state->ewma_latency_ms > 0.0) {
                    score -= std::min(5.0, state->ewma_latency_ms / 1000.0);
                }
            }
            tune_reason = rec.reason;
        }

        double headroom = 0.0;
        if (model_tokens > 0) {
            const uint64_t free_tokens = model_tokens > request.context_tokens
                                             ? model_tokens - request.context_tokens
                                             : 0;
            headroom = 10.0 * static_cast<double>(free_tokens) /
                       static_cast<double>(model_tokens);
        }
        score += headroom;

        std::string cost_reason = "NODATA:cost-unknown";
        if (ledger_open) {
            const auto it = costs.find(spec.name);
            if (it != costs.end() && max_cost > 0.0) {
                score -= 15.0 * (it->second / max_cost);
                cost_reason = fmt_score(it->second);
            } else if (it != costs.end()) {
                cost_reason = fmt_score(it->second);
            }
        }

        /* Locality policy. None is the cut-wire: delta 0 and no note, so the
         * score and reason are exactly the pre-policy ones. A provider-level
         * locality declaration still applies before per-model discovery has
         * populated the capability matrix. */
        std::string locality_note;
        cyber::fleet::ModelCapabilities declared_caps;
        const cyber::fleet::ModelCapabilities* locality_caps =
            impl_->capabilities.find(spec.name, model);
        if (locality_caps == nullptr) {
            declared_caps.provider = spec.name;
            declared_caps.model    = model;
            declared_caps.locality = declared_locality(spec);
            locality_caps = &declared_caps;
        }
        score += locality_delta(impl_->policy, locality_caps, &locality_note);

        std::string hyperflare_note;
        if (impl_->hyperflare != nullptr) {
            const HyperflareEstimate est =
                impl_->hyperflare->estimate(request.task_class, request.reasoning_depth);
            if (est.has_data) {
                hyperflare_note = " hyperflare_lcb=" + fmt_score(est.lcb);
            }
        }

        std::string guardrail_note;
        if (guardrail.sanitized) {
            guardrail_note = " guardrail=sanitized";
            for (const std::string& flag : guardrail.flags) {
                if (flag == "RED:adversarial-router-hijack") {
                    guardrail_note += " RED:adversarial-router-hijack";
                    break;
                }
            }
        }

        Candidate c;
        c.priority            = spec.priority;
        c.choice.provider     = spec.name;
        c.choice.model        = model;
        c.choice.score        = score;
        c.choice.reason       = "fit window=" + std::to_string(model_tokens) +
                          " context=" + std::to_string(request.context_tokens) +
                          " affinity=" + (task ? std::string(task->prefix) + ":" + task->provider
                                               : std::string("none")) +
                          " goal=" + (goal ? std::string(goal->prefix) + ":" + goal->provider
                                           : std::string("none")) +
                          " tune=" + tune_reason +
                          " cost=" + cost_reason +
                          capability_note + locality_note + hyperflare_note + guardrail_note +
                          portfolio_note;
        cands.push_back(std::move(c));
    }

    std::sort(cands.begin(), cands.end(), [](const Candidate& a, const Candidate& b) {
        if (std::fabs(a.choice.score - b.choice.score) > 1e-9) {
            return a.choice.score > b.choice.score;
        }
        if (a.priority != b.priority) return a.priority > b.priority;
        if (a.choice.provider != b.choice.provider) return a.choice.provider < b.choice.provider;
        return a.choice.model < b.choice.model;
    });

    out.reserve(cands.size());
    for (auto& c : cands) out.push_back(std::move(c.choice));

    /* A decision task is only answered through the gate.  Without a Snap
     * endpoint the ordinary chat fallback stays, explicitly typed. */
    if (task != nullptr && task->decision) {
        apply_decision(request, *task, impl_->decision_fn, out);
    }

    /* LEVI 90/10 fleet router (Plan 05). Evaluated on every production
     * selection so the router is live, never test-only. The decision is
     * advisory by default: existing callers keep byte-identical ranking.
     * CYBER_LEVI_ROUTER=1 opts into applying the lane decision (promote the
     * chosen route; in quiet/thermal guard drop local GPU rows when a frontier
     * route remains). */
    {
        std::vector<cyber::fleet::RouteCandidate> levi_candidates;
        levi_candidates.reserve(out.size());
        const auto find_spec = [&](const std::string& name) -> const cyber::fleet::ProviderSpec* {
            for (const auto& s : impl_->providers) {
                if (s.name == name) return &s;
            }
            return nullptr;
        };
        for (const RouteChoice& c : out) {
            cyber::fleet::RouteCandidate rc;
            rc.route_id       = c.provider + "/" + c.model;
            const cyber::fleet::ProviderSpec* spec = find_spec(c.provider);
            rc.is_local_small = spec != nullptr && is_local_spec(*spec);
            rc.requires_gpu   = rc.is_local_small;
            if (impl_->tuner != nullptr) {
                if (const auto st = impl_->tuner->state(c.provider, c.model); st.has_value()) {
                    const uint64_t trials =
                        std::min<uint64_t>(st->observations, 0xFFFFFFFFu);
                    rc.trials    = static_cast<uint32_t>(trials);
                    rc.successes = static_cast<uint32_t>(std::min<uint64_t>(st->successes, trials));
                }
            }
            levi_candidates.push_back(std::move(rc));
        }
        cyber::fleet::RoutingContext lctx;
        lctx.local_hour_24    = -1;   /* resolve env override then live clock */
        lctx.gpu_temp_celsius = -1.0; /* resolve hwmon when available */
        /* The route call counter is the deterministic cycle index: every
         * tenth production selection is the scheduled 10% frontier slot. */
        lctx.cycle_index = cyber::fleet::levi_route_call_count();
        const cyber::fleet::RoutingDecision ldec =
            cyber::fleet::LeviFleetRouter::route(levi_candidates, lctx);
        if (cyber::fleet::levi_route_enforcement_enabled() && !out.empty()) {
            if (ldec.quiet_or_thermal_blocked_gpu) {
                std::vector<RouteChoice> kept;
                kept.reserve(out.size());
                for (auto& c : out) {
                    const cyber::fleet::ProviderSpec* spec = find_spec(c.provider);
                    if (spec != nullptr && is_local_spec(*spec)) continue;
                    kept.push_back(std::move(c));
                }
                if (!kept.empty()) out = std::move(kept);
            }
            if (!ldec.chosen_route_id.empty()) {
                const auto it = std::find_if(
                    out.begin(), out.end(), [&](const RouteChoice& c) {
                        return c.provider + "/" + c.model == ldec.chosen_route_id;
                    });
                if (it != out.end() && it != out.begin()) {
                    std::iter_swap(out.begin(), it);
                }
            }
        }
    }

    /* Plan 36 escalation control (explicit allow/deny/escalate). Evaluated on
     * the final ranked list so it sees any LEVI/decision reordering; a denied
     * escalation removes every row and leaves a typed sentinel that choose()
     * returns verbatim. It reads signed request metadata and matrix rows only,
     * never untrusted payload text (arXiv:2601.21380). */
    if (request.escalation_requested && !out.empty()) {
        cyber::policy::EscalationInput input;
        input.requested           = true;
        input.current_provider    = out.front().provider;
        /* Escalation targets are limited to rows that already survived the
         * privacy/capability/fit gates AND the rights allowlist: a restricted
         * class can never be escalated from a ZDR surface to a non-ZDR one. */
        for (const RouteChoice& row : out) {
            if (request.rights_enforced &&
                std::find(request.rights_allowed_providers.begin(),
                          request.rights_allowed_providers.end(),
                          row.provider) == request.rights_allowed_providers.end()) {
                continue;
            }
            if (std::find(input.permitted_providers.begin(),
                          input.permitted_providers.end(),
                          row.provider) == input.permitted_providers.end()) {
                input.permitted_providers.push_back(row.provider);
            }
        }
        input.rights_default_deny = request.rights_enforced;
        input.data_class          = request.data_class;
        input.level               = request.escalation_level;
        input.max_level           = request.escalation_max_level;
        input.verifier_failed     = request.escalation_verifier_failed;
        input.confidence          = request.escalation_confidence;
        input.threshold           = request.escalation_threshold;
        input.difficulty          = request.task_difficulty;
        input.difficulty_margin   = request.escalation_difficulty_margin;
        for (const cyber::fleet::ProviderSpec& spec : impl_->providers) {
            if (spec.name != out.front().provider) continue;
            input.provider_local = is_local_spec(spec);
            const auto model_zdr = spec.model_caps.find(out.front().model);
            if (model_zdr != spec.model_caps.end() &&
                model_zdr->second.zdr_compliant.has_value()) {
                input.provider_zdr_eligible = *model_zdr->second.zdr_compliant;
            } else {
                input.provider_zdr_eligible =
                    spec.caps.zdr_compliant.value_or(false);
            }
            const std::string url = lower(spec.base_url);
            input.provider_batch_surface = url.find("/batch") != std::string::npos;
            break;
        }
        escalation = cyber::policy::evaluate_escalation(input);
        if (escalation.action == cyber::policy::EscalationAction::Deny) {
            const RouteExclusion refusal{out.front().provider, out.front().model,
                                         escalation.reason};
            collected.push_back(refusal);
            if (excluded != nullptr) excluded->push_back(refusal);
            out.clear();
        } else {
            out.front().escalation_action =
                cyber::policy::escalation_action_name(escalation.action);
            out.front().escalation_reason = escalation.reason;
            out.front().reason += " escalation=" + out.front().escalation_action +
                                  ":" + escalation.reason;
        }
    }

    /* Plan 36 §6 routing_receipts WAL (opt-in injectable sink). A routing
     * decision never depends on the sink: a write failure does not alter the
     * chosen route. */
    if (impl_->receipt_sink) {
        RoutingReceipt rec;
        rec.data_class = request.data_class;
        rec.est_tokens = request.context_tokens;
        rec.ts_epoch_s = now;
        std::string task_material = request.task_class + "\x1f" + request.goal_kind +
                                    "\x1f" + request.target + "\x1f" +
                                    std::to_string(request.context_tokens) + "\x1f" +
                                    request.data_class + "\x1f";
        for (const std::string& req : requirements) task_material += req + ",";
        rec.task_sha256 = cyber::core::sha256_hex(task_material);
        if (!out.empty()) {
            rec.chosen_provider = out.front().provider;
            rec.chosen_model    = out.front().model;
        }
        bool drift_excluded = false;
        for (const RouteExclusion& ex : collected) {
            if (ex.reason.find("RED:provider-model-drift") != std::string::npos) {
                drift_excluded = true;
                break;
            }
        }
        std::string gates = "{\"privacy_gate\":\"";
        gates += hard_zdr_gate ? "enforced" : "off";
        gates += "\",\"capability_gate\":\"";
        gates += (request.needs_tools || request.needs_streaming ||
                  request.needs_json_mode || request.needs_system_prompt ||
                  !request.required_capabilities.empty())
                     ? "enforced"
                     : "not-required";
        gates += "\",\"fit_gate\":\"context-window\",\"lidar_drift_ok\":";
        gates += drift_excluded ? "false" : "true";
        gates += ",\"data_class_restricted\":";
        gates += restricted_data_class ? "true" : "false";
        gates += ",\"data_class\":\"";
        gates += json_escape_route(request.data_class);
        gates += "\",\"retention_floor\":\"";
        gates += cyber::policy::retention_floor_name(request_floor);
        gates += "\",\"require_zdr_admission\":";
        gates += require_zdr_admission ? "true" : "false";
        if (request.escalation_requested) {
            gates += ",\"escalation\":\"";
            gates += cyber::policy::escalation_action_name(escalation.action);
            gates += "\",\"escalation_reason\":\"";
            gates += json_escape_route(escalation.reason);
            gates += "\"";
        }
        gates += "}";
        rec.gates_json = std::move(gates);
        std::string ex_json = "[";
        for (std::size_t i = 0; i < collected.size(); ++i) {
            if (i != 0) ex_json += ',';
            ex_json += "{\"provider\":\"" + json_escape_route(collected[i].provider) +
                       "\",\"model\":\"" + json_escape_route(collected[i].model) +
                       "\",\"reason\":\"" + json_escape_route(collected[i].reason) + "\"}";
        }
        ex_json += "]";
        rec.exclusions_json = std::move(ex_json);
        rec.stream_terminal_seen = false;
        rec.finish_reason = "NODATA:not-observed-at-route";
        std::ostringstream payload;
        payload << "{\"task_sha256\":\"" << rec.task_sha256
                << "\",\"data_class\":\"" << json_escape_route(rec.data_class)
                << "\",\"chosen_endpoint\":";
        if (rec.chosen_provider.empty()) {
            payload << "null";
        } else {
            payload << '"' << json_escape_route(rec.chosen_provider) << '/'
                    << json_escape_route(rec.chosen_model) << '"';
        }
        payload << ",\"chosen_provider\":";
        if (rec.chosen_provider.empty()) payload << "null";
        else payload << '"' << json_escape_route(rec.chosen_provider) << '"';
        payload << ",\"chosen_model\":";
        if (rec.chosen_provider.empty()) payload << "null";
        else payload << '"' << json_escape_route(rec.chosen_model) << '"';
        payload << ",\"gates_json\":\"" << json_escape_route(rec.gates_json)
                << "\",\"exclusions_json\":\"" << json_escape_route(rec.exclusions_json)
                << "\",\"est_tokens\":" << rec.est_tokens
                << ",\"est_cost_usd\":null,\"stream_terminal\":false"
                << ",\"finish_reason\":\"" << json_escape_route(rec.finish_reason)
                << "\",\"ts_utc\":\"" << utc_iso8601_epoch(rec.ts_epoch_s) << "\"}";
        rec.payload_json = payload.str();
        rec.receipt_sha256 = cyber::core::sha256_hex(rec.payload_json);
        std::string sink_err;
        (void)impl_->receipt_sink(rec, &sink_err);
    }
    return out;
}

RouteChoice ModelRouter::choose(const RouteRequest& request) const {
    const bool hybrid_enforce  = cyber::router::hybrid_route_enforcement_enabled();
    const bool hybrid_dev_mode = hybrid_enforce && cyber::router::quiet_hours_dev_mode_active();

    std::vector<RouteExclusion> excluded;
    std::vector<RouteChoice> ranked =
        rank_impl(request, &excluded, hybrid_dev_mode);

    /* An escalation refusal is a typed sentinel written by rank_impl: return
     * it verbatim before any advisory/enforced re-selection. */
    for (const RouteExclusion& ex : excluded) {
        if (ex.reason.rfind("NODATA:escalation-", 0) == 0 ||
            ex.reason.rfind("NODATA:no-escalation-target", 0) == 0 ||
            ex.reason.rfind("RED:escalation-", 0) == 0) {
            RouteChoice refusal;
            refusal.reason = ex.reason;
            return refusal;
        }
    }

    /* Plan 43 REQ-43-10/11: evaluate the hybrid sleep-gated router on every
     * production selection. Advisory by default (the LEVI pattern): the
     * returned choice below is byte-identical to the pre-wiring router.
     * CYBER_HYBRID_ROUTER=1 applies the decision. */
    if (impl_ && !impl_->providers.empty()) {
        const HybridSelection hybrid =
            evaluate_hybrid_selection(request, ranked, impl_->providers, now());
        if (hybrid_enforce) {
            return apply_hybrid_selection(hybrid, ranked, impl_->providers);
        }
    }

    /* P2-H4 opt-in homeostatic route seam (new owned header-only module).
     * Default OFF (CYBER_HOMEOSTATIC_ROUTER unset/off) => zero-I/O identity
     * pass-through; ranking and returned choice are byte-identical to the
     * pre-existing path. When enabled, fail-closed policy/config validation and
     * telemetry admission may reorder only rows that already survived every
     * router gate, or return a typed refusal with no model. */
    if (!ranked.empty() && cyber::router::homeostatic::env_enabled()) {
        std::vector<cyber::router::homeostatic::HomeostaticCandidate> hc;
        hc.reserve(ranked.size());
        for (const RouteChoice& row : ranked) {
            cyber::router::homeostatic::HomeostaticCandidate c;
            c.provider = row.provider;
            c.model = row.model;
            c.score = row.score;
            c.reason = row.reason;
            hc.push_back(std::move(c));
        }
        cyber::router::homeostatic::HomeostaticRequest hr;
        hr.task_class = request.task_class.empty() ? request.goal_kind : request.task_class;
        hr.context_tokens = request.context_tokens;
        const std::size_t nfeat = std::min<std::size_t>(request.prompt_features.size(), 16u);
        for (std::size_t fi = 0; fi < nfeat; ++fi) hr.features[fi] = request.prompt_features[fi];
        hr.feature_count = static_cast<uint32_t>(nfeat);
        hr.remaining_budget_ms = request.remaining_time_budget_ms;
        const cyber::router::homeostatic::HomeostaticSeamResult hs =
            cyber::router::homeostatic::route_from_env(hr, hc);
        if (hs.applied) {
            if (!hs.ok || hs.selected_index < 0 ||
                static_cast<std::size_t>(hs.selected_index) >= ranked.size()) {
                RouteChoice refusal;
                refusal.reason = (hs.refused ? hs.reason : std::string("NODATA:homeostatic-no-selection")) +
                                 ";homeostatic_receipt=" + hs.receipt_sha256;
                return refusal;
            }
            RouteChoice chosen = std::move(ranked[static_cast<std::size_t>(hs.selected_index)]);
            chosen.reason += " homeostatic=" + hs.admission + " receipt=" + hs.receipt_sha256;
            return chosen;
        }
    }

    if (!ranked.empty()) return std::move(ranked.front());

    RouteChoice none;
    none.score  = 0.0;
    bool        privacy_blocked = false;
    std::string privacy_reason;
    bool        rights_blocked  = false;
    std::string rights_reason;
    for (const RouteExclusion& ex : excluded) {
        if (ex.reason.rfind("BLOCK:privacy:", 0) == 0) {
            privacy_blocked = true;
            /* Keep the most specific binding privacy constraint when several
             * endpoints are excluded for different reasons. */
            std::string candidate = "NODATA:no-eligible-provider:privacy-zdr";
            if (ex.reason.find("quarantine") != std::string::npos) {
                candidate = "NODATA:no-eligible-provider:privacy-quarantine";
            } else if (ex.reason.find("retention-insufficient") != std::string::npos ||
                       ex.reason.find("no-store") != std::string::npos) {
                candidate = "NODATA:no-eligible-provider:privacy-no-store";
            }
            if (privacy_reason.empty() ||
                privacy_reason == "NODATA:no-eligible-provider:privacy-zdr") {
                privacy_reason = candidate;
            }
        }
        if (ex.reason.rfind("NODATA:rights-", 0) == 0) {
            rights_blocked = true;
            rights_reason  = ex.reason;
        }
    }
    if (privacy_blocked) {
        none.reason = privacy_reason.empty()
                          ? std::string("NODATA:no-eligible-provider:privacy-zdr")
                          : privacy_reason;
    } else if (rights_blocked) {
        none.reason = rights_reason;
    } else {
        none.reason = "NODATA:no-provider-fits:" + std::to_string(request.context_tokens);
    }
    return none;
}

} // namespace cyber::control
