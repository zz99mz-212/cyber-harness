#include "cyber/provider_pool.hpp"

#include "cyber/amplifier_levi.hpp"
#include "cyber/core.hpp"
#include "cyber/fleet.hpp"
#include "cyber/frontier_sinkhorn_conformal.hpp"
#include "cyber/hybrid_model_router.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/model_tuning.hpp"
#include "cyber/pipeline.hpp"
#include "cyber/speculative.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <exception>
#include <initializer_list>
#include <mutex>
#include <set>
#include <sstream>
#include <string_view>
#include <thread>
#include <utility>

namespace cyber::fleet {

/* ===================== U17 degradation gate =========================
 * Plan 30 §6.17. dispatch_all() is the transport boundary every LLM
 * dispatch crosses, so the 5-rung ladder is enforced here instead of at
 * each caller. The state is process-wide and atomically published by the
 * daemon once per cycle (cyberd calls set_process_degradation()).
 * Defaults are Rung0 / permissive so an embedder or a unit test that never
 * evaluates a rung keeps today's behaviour exactly.
 * =================================================================== */
namespace {

struct DegradationGate {
    std::atomic<int>  rung{0};
    std::atomic<bool> llm_dispatch_allowed{true};
    std::atomic<bool> local_gpu_allowed{true};
    std::atomic<bool> writes_allowed{true};
};

DegradationGate& degradation_gate() {
    static DegradationGate gate;
    return gate;
}

/* The local-GPU provider of this deployment. Cloud providers are everything
 * else; Rung2 (air-gapped) keeps only this one. */
bool is_local_provider(const std::string& provider) { return provider == "lmstudio"; }

} // namespace

void set_process_degradation(cyber::control::DegradationRung rung, bool llm_dispatch_allowed,
                             bool local_gpu_allowed, bool writes_allowed) noexcept {
    DegradationGate& gate = degradation_gate();
    gate.rung.store(static_cast<int>(rung), std::memory_order_release);
    gate.llm_dispatch_allowed.store(llm_dispatch_allowed, std::memory_order_release);
    gate.local_gpu_allowed.store(local_gpu_allowed, std::memory_order_release);
    gate.writes_allowed.store(writes_allowed, std::memory_order_release);
}

cyber::control::DegradationRung process_degradation_rung() noexcept {
    return static_cast<cyber::control::DegradationRung>(
        degradation_gate().rung.load(std::memory_order_acquire));
}

bool process_llm_dispatch_allowed() noexcept {
    return degradation_gate().llm_dispatch_allowed.load(std::memory_order_acquire);
}

bool process_local_gpu_allowed() noexcept {
    return degradation_gate().local_gpu_allowed.load(std::memory_order_acquire);
}

bool process_writes_allowed() noexcept {
    return degradation_gate().writes_allowed.load(std::memory_order_acquire);
}

void reset_process_degradation() noexcept {
    set_process_degradation(cyber::control::DegradationRung::Rung0_FullFrontier, true, true, true);
}

namespace {

constexpr double kEwmaAlpha        = 0.3;
constexpr double kMinTunable       = 1.0;
constexpr double kMaxTunable       = 64.0;
constexpr double kDefaultLowLatencyMs = 1000.0;

std::string lower_copy(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    return out;
}

/* Local-vs-cloud classification used by the hybrid router gate. It matches
 * ModelRouter's spec_is_local_route(): kind/name locality plus an explicit
 * declared locality ("local"). Kept separate from is_local_provider() (the
 * U17 hardcoded local-GPU boundary) so advisory pool behavior is unchanged. */
bool spec_is_local_route(const ProviderSpec& spec) {
    if (spec.kind == "lmstudio" || spec.name == "lmstudio") return true;
    if (cyber::tune::is_local_provider(spec.name)) return true;
    return lower_copy(spec.caps.locality) == "local";
}

bool provider_is_local_route(const std::vector<ProviderSpec>& specs, const std::string& name) {
    for (const ProviderSpec& spec : specs) {
        if (spec.name == name) return spec_is_local_route(spec);
    }
    return name == "lmstudio" || cyber::tune::is_local_provider(name);
}

/* LeviFleetRouter's quiet/thermal guard reasons. When enforcement is on and
 * the chosen route is non-local, local GPU rows must not be reintroduced by
 * the pool's registry failover tail. */
bool levi_quiet_or_thermal_reason(const std::string& reason) {
    return reason.find("sleep-zone") != std::string::npos ||
           reason.find("Quiet/thermal") != std::string::npos ||
           lower_copy(reason).find("thermal") != std::string::npos;
}

/* W4 cross-model independence: the producer identity a Red-Team dispatch must
 * stay away from. Thread-scoped because dispatch_all() ranks on the calling
 * thread before any worker starts, and set_dispatch_exclusion() /
 * clear_dispatch_exclusion() bracket exactly the dispatch they protect (see
 * run_red_team_twin in src/metrology/verifier.cpp). */
struct DispatchExclusion {
    std::string provider;
    std::string model;
};

DispatchExclusion& dispatch_exclusion() {
    static thread_local DispatchExclusion exclusion;
    return exclusion;
}

/* Base family of a model id: lowercased, cut at the first digit so a version
 * or parameter suffix never distinguishes a family ("subq-savant-1.4" and
 * "subq-savant-2.0" are one family; "qwen3.5-9b" is "qwen"). */
std::string model_family(std::string_view model) {
    const std::string lower = lower_copy(model);
    std::string       family;
    for (char ch : lower) {
        if (std::isdigit(static_cast<unsigned char>(ch)) != 0) break;
        family.push_back(ch);
    }
    while (!family.empty() && (family.back() == '-' || family.back() == '_' ||
                               family.back() == '.' || family.back() == '/')) {
        family.pop_back();
    }
    return family.empty() ? lower : family;
}

bool excluded_from_dispatch(const std::string& provider, const std::string& model,
                            const DispatchExclusion& exclusion) {
    if (!exclusion.provider.empty() && provider == exclusion.provider) return true;
    if (!exclusion.model.empty() && model_family(model) == model_family(exclusion.model)) {
        return true;
    }
    return false;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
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

std::string fmt_score(double v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.2f", v);
    return std::string(buf);
}

std::string slug(std::string_view s) {
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c)) {
            out.push_back(static_cast<char>(std::tolower(c)));
        } else if (out.empty() || out.back() != '_') {
            out.push_back('_');
        }
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    return out.empty() ? std::string("unknown") : out;
}

size_t clamp_limit(double v) {
    const double rounded = std::round(v);
    if (!(rounded >= kMinTunable)) return static_cast<size_t>(kMinTunable);
    if (rounded > kMaxTunable) return static_cast<size_t>(kMaxTunable);
    return static_cast<size_t>(rounded);
}

/* Documented start-limit rule: context window sets the base, a parameter token
 * in the model id adjusts for model size. */
size_t base_for_window(uint64_t window) {
    if (window >= 1'000'000) return 4;
    if (window >= 256'000) return 3;
    if (window >= 32'000) return 2;
    return 1;
}

int size_class_adjustment(const std::string& model) {
    const std::string s = lower_copy(model);
    int  params = 0;
    bool found  = false;
    for (size_t i = 0; i < s.size();) {
        if (!std::isdigit(static_cast<unsigned char>(s[i]))) {
            ++i;
            continue;
        }
        size_t j = i;
        while (j < s.size() && std::isdigit(static_cast<unsigned char>(s[j]))) ++j;
        if (j < s.size() && s[j] == 'b' &&
            (j + 1 == s.size() || !std::isalnum(static_cast<unsigned char>(s[j + 1])))) {
            params = std::stoi(s.substr(i, j - i));
            found  = true;
            break;
        }
        i = j;
    }
    if (!found) return 0;
    if (params <= 4) return 1;
    if (params >= 30) return -2;
    if (params >= 9) return -1;
    return 0;
}

/* Plan 30 §7.4.2 DispatchFailureScope: the typed failure taxonomy the pool
 * acts on.  ModelRejected marks ONLY (provider, model) tried; RateOrTransient
 * backs the model off; ProviderFatal retires the provider for this run. */
enum class DispatchFailureScope : uint8_t {
    None            = 0,
    ModelRejected   = 1,
    RateOrTransient = 2,
    ProviderFatal   = 3,
};

bool has_token(const std::string& text, std::initializer_list<const char*> tokens) {
    for (const char* token : tokens) {
        if (text.find(token) != std::string::npos) return true;
    }
    return false;
}

/* Distinguishes a PROVIDER-fatal failure (the endpoint/credential/network is
 * gone: retire the provider for this run) from a MODEL rejection (this model
 * refused / returned a bad schema or empty output / was too small: retry a
 * sibling model on the SAME provider) and from a TRANSIENT failure (429/5xx:
 * back the model off, keep the provider).  A single-model OOM is a model
 * limit, not proof the provider is dead. */
DispatchFailureScope classify_dispatch_failure(const PoolResult& r) {
    if (r.ok) return DispatchFailureScope::None;
    const std::string s = lower_copy(r.reason);
    /* A billing/spend-cap 429 is a hard cap, not a transient rate limit:
     * never retried and never counted as a healable 429. */
    if (has_token(s, {"enforced_spend_limit_reached", "ebilling429", "billing-429"})) {
        return DispatchFailureScope::ProviderFatal;
    }
    /* A validator rejection means the provider answered: always model-level. */
    if (s.find("erejected:") != std::string::npos) return DispatchFailureScope::ModelRejected;
    if (has_token(s, {"401", "403", "unauthorized", "forbidden", "invalid api key",
                      "invalid_api_key", "no-api-key", "no key", "missing_api_key",
                      "dns", "enotfound", "name resolution", "econnrefused",
                      "connection refused", "lease expired", "lease-expired",
                      "expired"})) {
        return DispatchFailureScope::ProviderFatal;
    }
    if (has_token(s, {"429", "rate limit", "rate_limit", "ratelimit", "502", "503", "504",
                      "bad gateway", "service unavailable", "gateway timeout", "timeout",
                      "timed out", "timedout", "stream drop", "stream_drop"})) {
        return DispatchFailureScope::RateOrTransient;
    }
    /* HTTP 500 keeps the historical failover contract: the endpoint answered
     * but failed internally, so it is retired rather than hammered. */
    if (has_token(s, {"500", "internal server error"})) {
        return DispatchFailureScope::ProviderFatal;
    }
    /* Refusal, schema error, empty body, HTTP 400/404/422, single-model OOM,
     * context length, and the documented default. */
    return DispatchFailureScope::ModelRejected;
}

/* True when a transient failure is specifically a rate limit (AIMD keeps the
 * 429 counter separate from generic errors). */
bool is_rate_limit_reason(const PoolResult& r) {
    return has_token(lower_copy(r.reason), {"429", "rate limit", "rate_limit", "ratelimit"});
}

bool is_timeout_reason(const PoolResult& r) {
    return has_token(lower_copy(r.reason), {"timeout", "timed out", "timedout"});
}

/* Content identity of a token stream: SHA-256 over uint32 little-endian, the
 * documented SpecResult receipt. Duplicated here because tokens_digest() is
 * internal to speculative.cpp and not exported by the header. */
std::string token_stream_digest(const std::vector<uint32_t>& tokens) {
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

/* Process-wide call-site registry (G06). Function-local statics keep
 * initialization ordered and destruction out of static-teardown order
 * concerns; the registry is intentionally immortal. */
std::mutex& llm_site_mutex() {
    static std::mutex mutex;
    return mutex;
}

std::set<std::string>& llm_site_ids() {
    static std::set<std::string> ids;
    return ids;
}

std::atomic<bool>& sibling_retry_evidence() {
    static std::atomic<bool> verified{false};
    return verified;
}

} // namespace

/* W4 cross-model independence, pool half. Declared by consumers that own no
 * fleet header (src/metrology/verifier.cpp declares them in namespace
 * cyber::fleet). The exclusion is thread-local and consumed by the next
 * dispatch_all() ranking on this thread; it never retires a provider and never
 * changes the per-model retry-on-reject semantics. */
void set_dispatch_exclusion(std::string_view provider, std::string_view model) {
    DispatchExclusion& exclusion = dispatch_exclusion();
    exclusion.provider.assign(provider);
    exclusion.model.assign(model);
}

void clear_dispatch_exclusion() noexcept {
    DispatchExclusion& exclusion = dispatch_exclusion();
    exclusion.provider.clear();
    exclusion.model.clear();
}

void ProviderPoolRuntime::register_llm_site(std::string_view site_id) {
    if (site_id.empty()) return;
    std::lock_guard<std::mutex> lock(llm_site_mutex());
    llm_site_ids().emplace(site_id);
}

std::vector<std::string> ProviderPoolRuntime::registered_llm_sites() {
    std::lock_guard<std::mutex> lock(llm_site_mutex());
    return std::vector<std::string>(llm_site_ids().begin(), llm_site_ids().end());
}

size_t ProviderPoolRuntime::registered_llm_site_count() {
    std::lock_guard<std::mutex> lock(llm_site_mutex());
    return llm_site_ids().size();
}

bool ProviderPoolRuntime::sibling_retry_verified() {
    return sibling_retry_evidence().load(std::memory_order_acquire);
}

void ProviderPoolRuntime::note_sibling_retry() {
    sibling_retry_evidence().store(true, std::memory_order_release);
}

void ProviderPoolRuntime::reset_for_test() {
    std::lock_guard<std::mutex> lock(llm_site_mutex());
    llm_site_ids().clear();
    sibling_retry_evidence().store(false, std::memory_order_release);
    clear_dispatch_exclusion();
}

/* ------------------------------------------------------------------ */

/* E10 batch assignment seam.  The heavy lifting (log-domain unbalanced
 * Sinkhorn + deterministic Birkhoff rounding) is cyber::frontier's; this
 * function only canonicalises the batch and translates the plan back. */
BatchPlan plan_batch_assignment(const std::vector<BatchTaskCost>& tasks,
                                const std::vector<BatchSlot>&     slots) {
    BatchPlan out;
    if (tasks.empty()) return out;

    /* Canonical order is the determinism proof: tasks by id, slots by
     * (provider, model).  Input permutation never reaches the solver. */
    std::vector<size_t> task_order(tasks.size());
    for (size_t i = 0; i < tasks.size(); ++i) task_order[i] = i;
    std::stable_sort(task_order.begin(), task_order.end(), [&](size_t a, size_t b) {
        if (tasks[a].id != tasks[b].id) return tasks[a].id < tasks[b].id;
        return a < b;
    });
    std::vector<size_t> slot_order(slots.size());
    for (size_t j = 0; j < slots.size(); ++j) slot_order[j] = j;
    std::stable_sort(slot_order.begin(), slot_order.end(), [&](size_t a, size_t b) {
        if (slots[a].provider != slots[b].provider) return slots[a].provider < slots[b].provider;
        if (slots[a].model != slots[b].model) return slots[a].model < slots[b].model;
        return a < b;
    });

    const uint32_t n = static_cast<uint32_t>(task_order.size());
    const uint32_t m = static_cast<uint32_t>(slot_order.size());

    std::vector<BatchAssignment> planned(n);
    if (m == 0) {
        for (uint32_t r = 0; r < n; ++r) {
            planned[r].id     = tasks[task_order[r]].id;
            planned[r].slot   = -1;
            planned[r].reason = "NODATA:capacity-shed";
        }
    } else {
        cyber::frontier::SinkhornProblem problem;
        problem.n_tasks = n;
        problem.m_slots = m;
        problem.cost.assign(static_cast<size_t>(n) * m, cyber::frontier::kInfiniteCost);
        problem.demand.assign(n, 1.0f);
        problem.supply.assign(m, 1.0f);
        problem.slot_capacity.assign(m, 0);
        for (uint32_t c = 0; c < m; ++c) {
            const BatchSlot& s = slots[slot_order[c]];
            /* A zero-capacity slot stays in the problem (so the potentials
             * are well defined) but the rounding can never consume it. */
            problem.supply[c]        = s.capacity > 0 ? static_cast<float>(s.capacity) : 1.0f;
            problem.slot_capacity[c] = static_cast<uint32_t>(s.capacity);
        }
        for (uint32_t r = 0; r < n; ++r) {
            const BatchTaskCost& t = tasks[task_order[r]];
            for (uint32_t c = 0; c < m; ++c) {
                const size_t j = slot_order[c];
                if (j >= t.cost.size()) continue; /* missing => hard floor */
                const double v = t.cost[j];
                if (!std::isfinite(v)) continue;  /* +inf/NaN => hard floor */
                problem.cost[static_cast<size_t>(r) * m + c] = static_cast<float>(v);
            }
        }
        problem.cfg.max_iters = 300;
        problem.cfg.tol       = 1e-7;

        const cyber::frontier::SinkhornResult solved =
            cyber::frontier::solve_unbalanced_sinkhorn(problem);
        out.converged       = solved.converged;
        out.overflow_free   = solved.overflow_free;
        out.primal_dual_gap = solved.primal_dual_gap;

        for (uint32_t r = 0; r < n; ++r) {
            planned[r].id = tasks[task_order[r]].id;
            const int32_t c = solved.valid && r < solved.assigned.size()
                                  ? solved.assigned[r]
                                  : cyber::frontier::kShedSlot;
            if (c < 0 || static_cast<uint32_t>(c) >= m ||
                slots[slot_order[static_cast<size_t>(c)]].capacity == 0) {
                planned[r].slot   = -1;
                planned[r].reason = "NODATA:capacity-shed";
            } else {
                planned[r].slot   = static_cast<int>(slot_order[static_cast<size_t>(c)]);
                planned[r].reason = "MODEL:assigned";
            }
        }
    }

    for (const BatchAssignment& a : planned) {
        if (a.slot < 0) ++out.shed; else ++out.assigned;
    }
    out.assignments = std::move(planned); /* already in task-id order */
    return out;
}

/* ------------------------------------------------------------------ */

std::string ProviderPool::model_key(const std::string& provider, const std::string& model) {
    return provider + "/" + model;
}

std::string ProviderPool::provider_knob(const std::string& provider) {
    return "pool." + slug(provider) + ".max_concurrency";
}

std::string ProviderPool::model_knob(const std::string& provider, const std::string& model) {
    return "pool." + slug(provider) + "." + slug(model) + ".max_concurrency";
}

size_t ProviderPool::default_model_limit(const ProviderSpec& spec, const std::string& model) {
    uint64_t window = spec.context_window_tokens;
    const auto it   = spec.model_windows.find(model);
    if (it != spec.model_windows.end()) window = it->second; /* detected wins */
    const long long base = static_cast<long long>(base_for_window(window));
    const long long adj  = size_class_adjustment(model);
    const long long raw  = base + adj;
    if (raw < 1) return 1;
    if (raw > static_cast<long long>(kMaxTunable)) return static_cast<size_t>(kMaxTunable);
    return static_cast<size_t>(raw);
}

ProviderPool::ProviderPool(ProviderRegistry& registry, cyber::control::ModelRouter& router,
                           PoolLimits limits, cyber::tune::TunableRegistry* tunables)
    : registry_(registry),
      router_(router),
      limits_(std::move(limits)),
      tunables_(tunables != nullptr ? *tunables : cyber::tune::harness_tunables()) {
    if (limits_.max_total == 0) limits_.max_total = 1;
    /* Declared AIMD envelope, clamped to the registry's own [1,64] bound. */
    limits_.aimd_min =
        std::clamp<size_t>(limits_.aimd_min, 1, static_cast<size_t>(kMaxTunable));
    limits_.aimd_max =
        std::clamp<size_t>(limits_.aimd_max, limits_.aimd_min,
                           static_cast<size_t>(kMaxTunable));
    declare_knobs();

    if (!limits_.tunables_path.empty()) {
        std::string err;
        /* Missing file: keep the declared defaults. */
        (void)tunables_.load(limits_.tunables_path, &err);
    }

    for (const ProviderSpec& spec : registry_.providers()) {
        size_t ceiling = std::min<size_t>(limits_.max_total, static_cast<size_t>(kMaxTunable));
        if (const auto t = tunables_.get(provider_knob(spec.name))) ceiling = clamp_limit(t->value);
        provider_ceiling_[spec.name] = ceiling;

        for (const std::string& model : spec.model_ids) {
            Adaptation a;
            a.provider = spec.name;
            a.model    = model;
            if (const auto t = tunables_.get(model_knob(spec.name, model))) {
                a.start_limit = clamp_limit(t->value);
            } else {
                a.start_limit = default_model_limit(spec, model);
            }
            const size_t bound = std::min(ceiling, limits_.aimd_max);
            const size_t floor = std::min(limits_.aimd_min, bound);
            a.start_limit      = std::clamp(a.start_limit, floor, bound);
            a.limit            = a.start_limit;
            adaptation_[model_key(spec.name, model)] = a;
        }
    }
    if (const auto t = tunables_.get("pool.low_latency_ms")) low_latency_ms_ = t->value;
}

void ProviderPool::declare_knobs() {
    for (const ProviderSpec& spec : registry_.providers()) {
        const std::string ceiling_knob = provider_knob(spec.name);
        if (!tunables_.get(ceiling_knob)) {
            double seed = static_cast<double>(limits_.max_total);
            const auto it = limits_.max_concurrent_per_provider.find(spec.name);
            if (it != limits_.max_concurrent_per_provider.end()) {
                seed = static_cast<double>(it->second);
            }
            seed = std::clamp(seed, kMinTunable, kMaxTunable);
            cyber::tune::Tunable t;
            t.name          = ceiling_knob;
            t.group         = "pool";
            t.unit          = "workers";
            t.description   = "Provider-wide ceiling (sum over models) for '" + spec.name + "'.";
            t.value         = seed;
            t.default_value = seed;
            t.min_value     = kMinTunable;
            t.max_value     = kMaxTunable;
            std::string err;
            (void)tunables_.declare(t, &err);
        }

        for (const std::string& model : spec.model_ids) {
            const std::string knob = model_knob(spec.name, model);
            if (tunables_.get(knob)) continue;
            const double seed = static_cast<double>(default_model_limit(spec, model));
            cyber::tune::Tunable t;
            t.name        = knob;
            t.group       = "pool";
            t.unit        = "workers";
            t.description = "Max concurrent dispatches for '" + spec.name + "/" + model +
                            "'; AIMD-adapted from observed rate limits, timeouts, errors and latency.";
            t.value         = seed;
            t.default_value = seed;
            t.min_value     = kMinTunable;
            t.max_value     = kMaxTunable;
            std::string err;
            (void)tunables_.declare(t, &err);
        }
    }

    if (!tunables_.get("pool.low_latency_ms")) {
        cyber::tune::Tunable t;
        t.name          = "pool.low_latency_ms";
        t.group         = "pool";
        t.unit          = "ms";
        t.description   = "A successful dispatch at or below this latency earns an AIMD +1.";
        t.value         = kDefaultLowLatencyMs;
        t.default_value = kDefaultLowLatencyMs;
        t.min_value     = 1.0;
        t.max_value     = 60'000.0;
        std::string err;
        (void)tunables_.declare(t, &err);
    }
}

void ProviderPool::ensure_choice_knob(const std::string& provider, const std::string& model) {
    const std::string key = model_key(provider, model);
    if (adaptation_.find(key) != adaptation_.end()) return;

    const std::string knob = model_knob(provider, model);
    if (!tunables_.get(knob)) {
        cyber::tune::Tunable t;
        t.name        = knob;
        t.group       = "pool";
        t.unit        = "workers";
        t.description = "Max concurrent dispatches for '" + provider + "/" + model +
                        "'; AIMD-adapted from observed rate limits, timeouts, errors and latency.";
        const double seed = 1.0;
        t.value         = seed;
        t.default_value = seed;
        t.min_value     = kMinTunable;
        t.max_value     = kMaxTunable;
        std::string err;
        (void)tunables_.declare(t, &err);
    }
    if (provider_ceiling_.find(provider) == provider_ceiling_.end()) {
        provider_ceiling_[provider] =
            std::min<size_t>(limits_.max_total, static_cast<size_t>(kMaxTunable));
    }

    Adaptation a;
    a.provider    = provider;
    a.model       = model;
    a.start_limit = tunables_.get(knob) ? clamp_limit(tunables_.get(knob)->value) : 1;
    const size_t bound = std::min(ceiling_of(provider), limits_.aimd_max);
    const size_t floor = std::min(limits_.aimd_min, bound);
    a.start_limit      = std::clamp(a.start_limit, floor, bound);
    a.limit            = a.start_limit;
    adaptation_[key] = a;
}

size_t ProviderPool::ceiling_of(const std::string& provider) const {
    const auto it = provider_ceiling_.find(provider);
    if (it != provider_ceiling_.end()) return it->second;
    return std::min<size_t>(limits_.max_total, static_cast<size_t>(kMaxTunable));
}

size_t ProviderPool::limit_of(const std::string& key) const {
    const auto it = adaptation_.find(key);
    return it == adaptation_.end() ? 1 : it->second.limit;
}

void ProviderPool::adapt_locked(const PlanEntry& entry) {
    const auto adapt_one = [this](const PoolResult& r) {
        if (r.provider.empty() || r.model.empty()) return;
        const auto it = adaptation_.find(model_key(r.provider, r.model));
        if (it == adaptation_.end()) return;
        Adaptation& a = it->second;

        const double elapsed = static_cast<double>(r.elapsed_ms);
        if (!a.latency_seen) {
            a.latency_ewma_ms = elapsed;
            a.latency_seen    = true;
        } else {
            a.latency_ewma_ms = kEwmaAlpha * elapsed + (1.0 - kEwmaAlpha) * a.latency_ewma_ms;
        }
        const double observed = r.ok ? 1.0 : 0.0;
        if (!a.success_seen) {
            a.success_rate_ewma = observed;
            a.success_seen     = true;
        } else {
            a.success_rate_ewma = kEwmaAlpha * observed + (1.0 - kEwmaAlpha) * a.success_rate_ewma;
        }

        const size_t before = a.limit;
        /* Declared AIMD envelope: the provider ceiling and the batch's
         * aimd_max both bound growth; aimd_min (never above the bound) is
         * the backoff floor. */
        const size_t bound = std::min(ceiling_of(r.provider), limits_.aimd_max);
        const size_t floor = std::min(limits_.aimd_min, bound);
        std::string  signal;
        if (r.ok) {
            ++a.successes;
            if (elapsed <= low_latency_ms_) {
                if (a.limit < bound) ++a.limit;
                signal = "success";
            } else {
                signal = "success-slow";
            }
        } else {
            switch (classify_dispatch_failure(r)) {
                case DispatchFailureScope::RateOrTransient:
                    if (is_rate_limit_reason(r)) {
                        ++a.rate_limits;
                        signal = "429";
                    } else if (is_timeout_reason(r)) {
                        ++a.timeouts;
                        signal = "timeout";
                    } else {
                        ++a.errors;
                        signal = "transient";
                    }
                    a.limit = std::max<size_t>(floor, a.limit / 2);
                    break;
                case DispatchFailureScope::ModelRejected:
                    if (has_token(lower_copy(r.reason), {"oom", "out of memory", "out_of_memory"})) {
                        ++a.oom;
                        signal = "oom";
                    } else {
                        ++a.errors;
                        signal = "model-rejected";
                    }
                    a.limit = std::max<size_t>(floor, a.limit / 2);
                    break;
                case DispatchFailureScope::ProviderFatal:
                    ++a.errors;
                    a.limit = std::max<size_t>(floor, a.limit / 2);
                    signal  = "provider-fatal";
                    break;
                case DispatchFailureScope::None:
                    break;
            }
        }

        if (a.limit != before) {
            std::string err;
            (void)tunables_.set(model_knob(r.provider, r.model), static_cast<double>(a.limit),
                                cyber::tune::TuneSource::Learned,
                                "AIMD:" + signal + ":" + std::to_string(before) + "->" +
                                    std::to_string(a.limit),
                                &err);
        }
    };

    /* Every attempt teaches the AIMD governor, in attempt order; the final
     * result is the last attempt. */
    if (entry.attempt_results.empty()) {
        adapt_one(entry.result);
    } else {
        for (const PoolResult& r : entry.attempt_results) adapt_one(r);
    }
}

/* ------------------------------------------------------------------ */

std::vector<PoolResult> ProviderPool::dispatch_all(const std::vector<PoolDispatch>& dispatches,
                                                   PoolExecutor                    executor) {
    /* ---- 0. U17 degradation gate ----
     * The rung is read once (atomic snapshot). A rung that forbids LLM
     * dispatch or writes refuses here, before ranking and before any
     * executor call, so no caller can bypass it by owning its own loop. */
    const cyber::control::DegradationRung gate_rung = process_degradation_rung();
    const bool gate_llm                              = process_llm_dispatch_allowed();
    const bool gate_gpu                              = process_local_gpu_allowed();
    const bool gate_writes                           = process_writes_allowed();
    if (!gate_llm || !gate_writes) {
        {
            /* A refused dispatch is not a ranking: clear the previous receipt
             * so ranking_receipt() can never describe a call that did not run. */
            std::lock_guard<std::mutex> lock(mutex_);
            entries_.clear();
            pending_.clear();
        }
        std::vector<PoolResult> refused;
        refused.reserve(dispatches.size());
        for (const PoolDispatch& dispatch : dispatches) {
            PoolResult r;
            r.id     = dispatch.id;
            r.reason = std::string("NODATA:u17-") +
                       std::string(cyber::control::degradation_rung_name(gate_rung)) +
                       (gate_writes ? ":llm-dispatch-forbidden" : ":writes-forbidden");
            refused.push_back(std::move(r));
        }
        std::stable_sort(refused.begin(), refused.end(),
                         [](const PoolResult& a, const PoolResult& b) { return a.id < b.id; });
        return refused;
    }

    /* ---- 0b. W4 cross-model independence snapshot ----
     * Read once on the calling thread; the ranking below drops any choice that
     * would let a Red-Team Judge share the Producer's provider or model
     * family. An empty exclusion is the historical behaviour exactly. */
    const DispatchExclusion exclusion = dispatch_exclusion();

    /* ---- 1. deterministic ranking per dispatch (single-threaded) ---- */
    const std::vector<ProviderSpec> specs = registry_.providers();
    const auto spec_for = [&specs](const std::string& name) -> const ProviderSpec* {
        for (const ProviderSpec& spec : specs) {
            if (spec.name == name) return &spec;
        }
        return nullptr;
    };
    /* Detected per-model window wins; the provider declaration is only the
     * fallback while discovery has not run. */
    const auto fits = [](const ProviderSpec& spec, const std::string& model, uint64_t context) {
        uint64_t window = spec.context_window_tokens;
        const auto it   = spec.model_windows.find(model);
        if (it != spec.model_windows.end()) window = it->second;
        if (window == 0 && context > 0) return false;
        return context <= window;
    };
    /* route is the router row this expansion came from (nullptr for the
     * registry failover tail). Its decision receipt is attached ONLY to the
     * expanded row for the exact model the router answered for - a sibling
     * model of the same provider never inherits it. */
    const auto append_models = [&](std::vector<Choice>& out, const ProviderSpec& spec,
                                   const std::string& preferred, double score,
                                   uint64_t context,
                                   const cyber::control::RouteChoice* route = nullptr) {
        const auto carry = [&](Choice& c, const std::string& model) {
            if (route == nullptr) return;
            if (route->provider != spec.name || route->model != model) return;
            c.reason       = route->reason;
            c.has_decision = route->has_decision;
            c.decision     = route->decision;
        };
        if (spec.model_ids.empty()) {
            Choice c;
            c.provider = spec.name;
            c.model    = preferred.empty() ? std::string("NODATA:model-unknown") : preferred;
            c.score    = score;
            carry(c, c.model);
            out.push_back(std::move(c));
            return;
        }
        std::vector<std::string> ordered;
        if (std::find(spec.model_ids.begin(), spec.model_ids.end(), preferred) !=
            spec.model_ids.end()) {
            ordered.push_back(preferred);
        }
        for (const std::string& model : spec.model_ids) {
            if (model != preferred) ordered.push_back(model);
        }
        for (const std::string& model : ordered) {
            if (!fits(spec, model, context)) continue;
            Choice c;
            c.provider = spec.name;
            c.model    = model;
            c.score    = score;
            carry(c, model);
            out.push_back(std::move(c));
        }
    };

    /* Local providers are the registry's classification, not a hardcoded
     * name.  The 21:00-09:00 sleep zone is always evaluated: the injected
     * local_hour_override (0..23) only REPLACES the clock for tests, it never
     * disables the check.  With nothing injected the documented
     * CYBER_LMSTUDIO_HOUR override then localtime_r() decide, and an
     * unreadable clock (-1) is typed absence - never treated as quiet. */
    const auto is_local_name = [&specs](const std::string& name) {
        for (const ProviderSpec& spec : specs) {
            if (spec.name == name) return provider_is_local(spec);
        }
        return name == "lmstudio";
    };
    const int  local_hour = cyber::fleet::resolve_lmstudio_local_hour(
        limits_.local_hour_override);
    const bool quiet_hours = cyber::fleet::quiet_hours_at(local_hour);
    /* Hybrid/LEVI gates are evaluated per dispatch through ModelRouter::choose.
     * In default advisory mode the gate is off and the pool filters are
     * byte-identical to the pre-wiring path; the dev-mode toggle only suspends
     * the pool sleep filter when hybrid enforcement is active, so the
     * enforced decision (local allowed through the night) is not undone here. */
    const bool hybrid_enforce =
        cyber::router::hybrid_route_enforcement_enabled();
    const bool hybrid_dev_mode =
        hybrid_enforce && cyber::router::quiet_hours_dev_mode_active();
    const bool levi_enforce = cyber::fleet::levi_route_enforcement_enabled();
    const bool sleep_zone  = quiet_hours && !hybrid_dev_mode;

    std::vector<PlanEntry> entries;
    entries.reserve(dispatches.size());
    for (const PoolDispatch& dispatch : dispatches) {
        PlanEntry entry;
        entry.dispatch  = dispatch;
        entry.result.id = dispatch.id;

        cyber::control::RouteRequest request;
        request.task_class     = dispatch.task_class;
        request.context_tokens = dispatch.context_tokens;
        request.decision_question = dispatch.decision_question;
        request.decision_options  = dispatch.decision_options;
        /* A dispatch that carried a tool surface needs tools even when the
         * caller left the flag unset: routing must see the same intent the
         * transport call will. */
        request.needs_tools    = dispatch.wants_tools();
        /* Plan 43 / Plan 05: the pool is a production LLM route, so it must
         * go through choose() (one hybrid + LEVI evaluation per dispatch),
         * never rank() alone. */
        request.data_class            = dispatch.data_class;
        request.privacy_strict        = dispatch.privacy_strict;
        request.require_zdr           = dispatch.require_zdr;
        request.prev_verifier_ran     = dispatch.prev_verifier_ran;
        request.prev_verifier_passed  = dispatch.prev_verifier_passed;
        request.hop_count             = dispatch.hop_count;
        request.sheaf_h1_obstructions = dispatch.sheaf_h1_obstructions;
        request.is_interactive        = dispatch.is_interactive;

        const cyber::control::RouteChoice chosen = router_.choose(request);
        if (chosen.ok()) {
            const ProviderSpec* spec = spec_for(chosen.provider);
            if (spec == nullptr) {
                Choice choice;
                choice.provider     = chosen.provider;
                choice.model        = chosen.model;
                choice.score        = chosen.score;
                choice.reason       = chosen.reason;
                choice.has_decision = chosen.has_decision;
                choice.decision     = chosen.decision;
                entry.choices.push_back(std::move(choice));
            } else {
                append_models(entry.choices, *spec, chosen.model, chosen.score,
                              dispatch.context_tokens, &chosen);
            }
        }
        /* Registry failover tail: providers the router did not select are
         * still usable in failover order when one of their models fits. */
        for (const ProviderSpec& spec : registry_.failover_order_at_hour(local_hour)) {
            const bool seen =
                std::any_of(entry.choices.begin(), entry.choices.end(),
                            [&](const Choice& c) { return c.provider == spec.name; });
            if (seen) continue;
            append_models(entry.choices, spec,
                          spec.model_ids.empty() ? std::string{} : spec.model_ids.front(), 0.0,
                          dispatch.context_tokens);
        }
        /* Sparse-cloud campaigns (CYBER_CLOUD_ESCALATION_ONLY=1): when a
         * local model fits, normal dispatches never fail over to cloud on a
         * local validation/rejection or a provider fan-out pin. Cloud remains
         * reachable for explicit strict escalation or when no local model fits
         * the context. */
        {
            const char* sparse_env = std::getenv("CYBER_CLOUD_ESCALATION_ONLY");
            const bool sparse_cloud =
                sparse_env != nullptr &&
                (std::string(sparse_env) == "1" || std::string(sparse_env) == "true" ||
                 std::string(sparse_env) == "on" || std::string(sparse_env) == "yes");
            if (sparse_cloud && !dispatch.strict_preferred_model) {
                const bool has_local_fit =
                    std::any_of(entry.choices.begin(), entry.choices.end(),
                                [&](const Choice& c) {
                                    return provider_is_local_route(specs, c.provider);
                                });
                if (has_local_fit) {
                    entry.choices.erase(
                        std::remove_if(entry.choices.begin(), entry.choices.end(),
                                       [&](const Choice& c) {
                                           return !provider_is_local_route(specs, c.provider);
                                       }),
                        entry.choices.end());
                }
            }
        }

        /* Explicit provider pin (fan-out producers such as the proposer): keep
         * only the pinned provider's choices so the primary provider is not
         * called once per sweep slot. Empty keeps ranked routing byte-identical. */
        if (!dispatch.preferred_provider.empty()) {
            entry.choices.erase(
                std::remove_if(entry.choices.begin(), entry.choices.end(),
                               [&](const Choice& c) {
                                   return c.provider != dispatch.preferred_provider;
                               }),
                entry.choices.end());
            if (entry.choices.empty() && entry.result.reason.empty()) {
                entry.result.reason =
                    "NODATA:preferred-provider-unavailable:" + dispatch.preferred_provider;
            }
        }
        /* Keep the decision receipt even if a later ranking filter removes
         * the row that carried it: the dispatch must still be able to say
         * "escalated", never imply a certain answer. */
        for (const Choice& c : entry.choices) {
            if (!c.has_decision) continue;
            entry.decision_seen = true;
            entry.decision      = c.decision;
            break;
        }

        /* Enforced hybrid route: the chosen locality is authoritative. A
         * typed refusal clears every candidate and never enters the executor;
         * a cloud choice at quiet hours cannot fall back to a local GPU, and
         * a local choice (e.g. dev mode or a quarantine request) cannot leak
         * to cloud. Advisory mode leaves the ranked choices exactly as-is. */
        if (hybrid_enforce) {
            if (!chosen.ok()) {
                entry.choices.clear();
                entry.result.reason = chosen.reason.empty()
                                          ? std::string("NODATA:hybrid-blocked")
                                          : chosen.reason;
            } else {
                bool want_local =
                    provider_is_local_route(specs, chosen.provider);
                /* PoolLimits::local_hour_override can pin quiet hours for
                 * tests/callers beyond the router's own clock; honour it too. */
                if (quiet_hours && !hybrid_dev_mode) want_local = false;
                entry.choices.erase(
                    std::remove_if(entry.choices.begin(), entry.choices.end(),
                                   [&](const Choice& c) {
                                       return provider_is_local_route(specs, c.provider) !=
                                              want_local;
                                   }),
                    entry.choices.end());
                if (entry.choices.empty()) {
                    if (want_local) {
                        entry.result.reason = "NODATA:hybrid-local-route-unavailable";
                    } else if (quiet_hours && !hybrid_dev_mode) {
                        entry.result.reason = "NODATA:local-model-forbidden-quiet-hours";
                    } else {
                        entry.result.reason = "NODATA:hybrid-cloud-route-unavailable";
                    }
                }
            }
        } else if (levi_enforce && chosen.ok()) {
            /* LEVI's quiet/thermal guard already removed local rows from the
             * router decision; do not reintroduce them via the failover tail. */
            const std::string levi_reason = cyber::fleet::levi_route_last_reason();
            if (!provider_is_local_route(specs, chosen.provider) &&
                levi_quiet_or_thermal_reason(levi_reason)) {
                entry.choices.erase(
                    std::remove_if(entry.choices.begin(), entry.choices.end(),
                                   [&](const Choice& c) {
                                       return provider_is_local_route(specs, c.provider);
                                   }),
                    entry.choices.end());
            }
        }

        /* W4: cross-model independence filters the ranked choices. This is a
         * ranking filter only - a rejected choice still retries a different
         * viable one below, exactly as before. */
        const std::size_t ranked_before_exclusion = entry.choices.size();
        entry.choices.erase(
            std::remove_if(entry.choices.begin(), entry.choices.end(),
                           [&](const Choice& c) {
                               return excluded_from_dispatch(c.provider, c.model, exclusion);
                           }),
            entry.choices.end());

        /* U17: the rung filters the ranked choices at the same boundary.
         * Rung1 (cloud sleep mode) removes every local-GPU provider; Rung2
         * (air-gapped) keeps only the local one. A dispatch whose choices are
         * all filtered keeps a typed reason instead of a bare "no fit". */
        const std::size_t ranked_before_gate = entry.choices.size();
        entry.choices.erase(
            std::remove_if(entry.choices.begin(), entry.choices.end(),
                           [&](const Choice& c) {
                               if (is_local_provider(c.provider)) return !gate_gpu;
                               return gate_rung ==
                                      cyber::control::DegradationRung::Rung2_LocalAirGapped;
                           }),
            entry.choices.end());

        /* Sleep zone: a local-GPU slot is not eligible at 21:00-09:00 while
         * every cloud slot stays eligible. */
        const std::size_t ranked_before_hour = entry.choices.size();
        if (sleep_zone) {
            entry.choices.erase(
                std::remove_if(entry.choices.begin(), entry.choices.end(),
                               [&](const Choice& c) { return is_local_name(c.provider); }),
                entry.choices.end());
        }
        if (entry.choices.empty() && ranked_before_exclusion > 0) {
            if (ranked_before_gate == 0) {
                entry.result.reason = "NODATA:excluded:cross-model-independence";
            } else if (ranked_before_hour == 0) {
                entry.result.reason = std::string("NODATA:u17-") +
                                      std::string(cyber::control::degradation_rung_name(gate_rung)) +
                                      ":provider-forbidden";
            } else {
                /* The typed sleep-zone refusal names the hour actually used
                 * (injected > CYBER_LMSTUDIO_HOUR > clock) so the caller can
                 * tell "slept" from "no capacity". */
                entry.result.reason = cyber::fleet::lmstudio_sleep_zone_reason(local_hour);
            }
        }
        /* Explicit preference is applied only AFTER every gate above: it can
         * reorder surviving choices but never resurrect a model excluded by
         * fit, capabilities, privacy/ZDR, hybrid/LEVI, cross-model or rung
         * filters, and never override a task-class-pinned model affinity.
         * Strict preference (escalation) narrows instead of reordering: only
         * the requested model survives, and its absence is a typed refusal so
         * escalated work never silently falls back to the original model. */
        if (!dispatch.preferred_model.empty()) {
            if (dispatch.strict_preferred_model) {
                entry.choices.erase(
                    std::remove_if(entry.choices.begin(), entry.choices.end(),
                                   [&](const Choice& c) {
                                       return c.model != dispatch.preferred_model;
                                   }),
                    entry.choices.end());
                if (entry.choices.empty() && entry.result.reason.empty()) {
                    entry.result.reason =
                        "NODATA:preferred-model-unavailable:" + dispatch.preferred_model;
                }
            } else if (!entry.choices.empty() &&
                       router_.task_model_hint(dispatch.task_class).empty()) {
                std::stable_partition(entry.choices.begin(), entry.choices.end(),
                                      [&](const Choice& c) {
                                          return c.model == dispatch.preferred_model;
                                      });
            }
        }
        entries.push_back(std::move(entry));
    }

    /* ---- 2. reset shared state and build the pending set ---- */
    /* Canonical scheduling order: the next task is always the smallest
     * dispatch id, never the first input row.  That is what makes the
     * assignment keyed by task id invariant under input permutation. */
    const auto pending_less = [this](size_t a, size_t b) {
        return entries_[a].dispatch.id < entries_[b].dispatch.id;
    };
    {
        std::lock_guard<std::mutex> lock(mutex_);
        entries_ = std::move(entries);
        pending_.clear();
        in_flight_per_provider_.clear();
        in_flight_per_model_.clear();
        dead_.clear();
        in_flight_total_ = 0;
        next_seq_        = 0;
        if (const auto t = tunables_.get("pool.low_latency_ms")) low_latency_ms_ = t->value;

        for (PlanEntry& entry : entries_) {
            for (const Choice& c : entry.choices) ensure_choice_knob(c.provider, c.model);
        }

        seq_order_.resize(entries_.size());
        for (size_t i = 0; i < seq_order_.size(); ++i) seq_order_[i] = i;
        std::stable_sort(seq_order_.begin(), seq_order_.end(), [&](size_t a, size_t b) {
            return entries_[a].dispatch.id < entries_[b].dispatch.id;
        });
        done_.assign(entries_.size(), 0);

        for (size_t i = 0; i < entries_.size(); ++i) {
            PlanEntry& entry = entries_[i];
            if (entry.choices.empty()) {
                entry.result.ok = false;
                if (entry.decision_seen && !entry.decision.firm()) {
                    entry.result.reason =
                        "NODATA:decision-not-firm:NODATA:non-firm-decision:" +
                        (entry.decision.reason.empty()
                             ? std::string("NODATA:decision-unknown")
                             : entry.decision.reason);
                } else if (entry.result.reason.empty()) {
                    /* Every slot is a hard floor for this task: shed it with
                     * a typed reason instead of forcing an assignment. */
                    entry.result.reason = "NODATA:capacity-shed:no-feasible-slot:" +
                                          std::to_string(entry.dispatch.context_tokens);
                }
                if (entry.decision_seen) entry.result.decision = entry.decision;
                entry.assigned = true;
                done_[i]       = 1;
            } else {
                pending_.push_back(i);
            }
        }
        std::sort(pending_.begin(), pending_.end(), pending_less);
        /* Apply the terminal prefix so the replay cursor is never stuck. */
        while (next_seq_ < seq_order_.size() && done_[seq_order_[next_seq_]]) {
            adapt_locked(entries_[seq_order_[next_seq_]]);
            ++next_seq_;
        }
    }

    const auto inflight_model = [this](const std::string& key) -> size_t {
        const auto it = in_flight_per_model_.find(key);
        return it == in_flight_per_model_.end() ? 0 : it->second;
    };
    const auto inflight_provider = [this](const std::string& provider) -> size_t {
        const auto it = in_flight_per_provider_.find(provider);
        return it == in_flight_per_provider_.end() ? 0 : it->second;
    };

    const auto viable = [this](const Choice& c) {
        return dead_.find(c.provider) == dead_.end() &&
               ceiling_of(c.provider) > 0 &&
               limit_of(model_key(c.provider, c.model)) > 0;
    };

    /* A decision row whose receipt is not firm is never dispatched as a
     * certain answer. The router already ranks a fallback ahead of an
     * escalated row; this keeps the pool honest even on a retry. */
    const auto dispatchable = [&](const Choice& c) {
        return viable(c) && !(c.has_decision && !c.decision.firm());
    };

    /* A choice is tried at most once per dispatch: a retry always moves to a
     * different (provider, model). */
    const auto was_tried = [](const PlanEntry& entry, const Choice& c) {
        const std::string key = c.provider + "/" + c.model;
        return std::find(entry.tried.begin(), entry.tried.end(), key) != entry.tried.end();
    };

    const auto has_capacity = [&](const Choice& c) {
        return in_flight_total_ < limits_.max_total &&
               inflight_provider(c.provider) < ceiling_of(c.provider) &&
               inflight_model(model_key(c.provider, c.model)) <
                   limit_of(model_key(c.provider, c.model));
    };

    const auto resolve_impossible = [&]() {
        for (auto it = pending_.begin(); it != pending_.end();) {
            PlanEntry& entry = entries_[*it];
            const bool any_viable =
                std::any_of(entry.choices.begin(), entry.choices.end(),
                            [&](const Choice& c) { return dispatchable(c) && !was_tried(entry, c); });
            if (any_viable) {
                ++it;
                continue;
            }
            entry.result.ok         = false;
            /* A non-firm decision with nowhere to escalate to is a typed
             * refusal, never a silent chat answer. */
            if (entry.decision_seen && !entry.decision.firm() && entry.attempts == 0) {
                entry.result.reason =
                    "NODATA:decision-not-firm:NODATA:non-firm-decision:" +
                    (entry.decision.reason.empty() ? std::string("NODATA:decision-unknown")
                                                   : entry.decision.reason);
            } else {
                /* Never attempted because every ranked slot is a hard floor:
                 * shed with the E10 typed reason.  Attempted-and-failed keeps
                 * the historical all-models-failed contract. */
                entry.result.reason = entry.attempts == 0
                                          ? "NODATA:capacity-shed:all-slots-infeasible"
                                          : "NODATA:all-models-failed";
            }
            if (entry.decision_seen) entry.result.decision = entry.decision;
            entry.result.attempts   = entry.attempts;
            entry.result.attempt_log = entry.attempt_log;
            entry.assigned          = true;
            done_[*it]              = 1;
            it                      = pending_.erase(it);
        }
    };

    const auto assignable = [&]() {
        if (in_flight_total_ >= limits_.max_total) return false;
        for (const size_t idx : pending_) {
            const PlanEntry& entry = entries_[idx];
            for (const Choice& c : entry.choices) {
                if (was_tried(entry, c)) continue;
                if (!dispatchable(c)) continue;
                if (has_capacity(c)) return true;
                if (!limits_.spread) break; /* strict rank: this entry waits */
            }
        }
        return false;
    };

    if (!executor) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const size_t idx : pending_) {
            entries_[idx].result.ok     = false;
            entries_[idx].result.reason = "NODATA:executor-missing";
            done_[idx]                 = 1;
        }
        pending_.clear();
        while (next_seq_ < seq_order_.size() && done_[seq_order_[next_seq_]]) {
            adapt_locked(entries_[seq_order_[next_seq_]]);
            ++next_seq_;
        }
    } else {
        const auto worker = [&]() {
            for (;;) {
                size_t       idx = 0;
                Choice       picked;
                PoolDispatch dispatch;

                {
                    std::unique_lock<std::mutex> lock(mutex_);
                    for (;;) {
                        resolve_impossible();
                        if (pending_.empty()) return;
                        /* Bounded predicate wait: an untimed wait has been
                         * observed to lose the completion wakeup under heavy
                         * scheduling (TSan, and 40-way plain oversubscription),
                         * leaving every worker asleep with pending work and no
                         * call in flight. The predicate stays authoritative;
                         * the timeout only re-checks it. */
                        cv_.wait_for(lock, std::chrono::milliseconds(200),
                                     [&] { return pending_.empty() || assignable(); });
                        if (pending_.empty()) return;
                        if (assignable()) break;
                    }

                    bool found = false;
                    for (auto it = pending_.begin(); it != pending_.end() && !found; ++it) {
                        PlanEntry& entry = entries_[*it];
                        for (const Choice& c : entry.choices) {
                            if (was_tried(entry, c)) continue;
                            if (!dispatchable(c)) continue;
                            if (limits_.spread && !has_capacity(c)) continue;
                            if (!has_capacity(c)) break; /* strict rank: wait for it */
                            idx            = *it;
                            picked         = c;
                            dispatch       = entry.dispatch;
                            entry.assigned = true;
                            ++in_flight_total_;
                            ++in_flight_per_provider_[c.provider];
                            ++in_flight_per_model_[model_key(c.provider, c.model)];
                            pending_.erase(it);
                            found = true;
                            break;
                        }
                    }
                    if (!found) continue;
                }

                PoolResult result;
                const auto start = std::chrono::steady_clock::now();
                try {
                    result = executor(dispatch, picked.provider, picked.model);
                } catch (const std::exception& ex) {
                    result        = PoolResult{};
                    result.ok     = false;
                    result.reason = std::string("EExecutor:") + ex.what();
                } catch (...) {
                    result        = PoolResult{};
                    result.ok     = false;
                    result.reason = "EExecutor:unknown";
                }
                const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);

                result.id       = dispatch.id;
                result.provider = picked.provider;
                result.model    = picked.model;
                if (result.elapsed_ms == 0) {
                    result.elapsed_ms = static_cast<uint64_t>(elapsed.count());
                }

                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    --in_flight_total_;
                    --in_flight_per_provider_[picked.provider];
                    --in_flight_per_model_[model_key(picked.provider, picked.model)];

                    PlanEntry& entry = entries_[idx];
                    const std::string attempt_key = picked.provider + "/" + picked.model;
                    entry.tried.push_back(attempt_key);
                    ++entry.attempts;
                    if (!entry.attempt_log.empty()) entry.attempt_log += ';';
                    entry.attempt_log += attempt_key + ":" +
                                         (result.reason.empty()
                                              ? (result.ok ? std::string("ok")
                                                           : std::string("failed"))
                                              : result.reason);
                    result.attempts    = entry.attempts;
                    result.attempt_log = entry.attempt_log;
                    /* G06 evidence: a failed attempt on one provider followed
                     * by a SUCCESSFUL retry on a DIFFERENT model of the SAME
                     * provider. A cross-provider failover does not count, and
                     * neither does a success on the first try. */
                    if (!entry.attempt_results.empty()) {
                        const PoolResult& previous = entry.attempt_results.back();
                        if (!previous.ok && result.ok &&
                            previous.provider == picked.provider &&
                            previous.model != picked.model) {
                            ProviderPoolRuntime::note_sibling_retry();
                        }
                    }
                    entry.attempt_results.push_back(result);

                    /* Only a PROVIDER-fatal error retires the provider for
                     * the run.  A model rejection (refusal, bad schema,
                     * empty output, 400/404, a single-model OOM) leaves the
                     * provider alive so the task can retry a sibling model;
                     * 429/5xx and timeout only dial the model back. */
                    if (!result.ok &&
                        classify_dispatch_failure(result) ==
                            DispatchFailureScope::ProviderFatal) {
                        const std::string reason = result.reason.empty()
                                                       ? std::string("executor-failed")
                                                       : result.reason;
                        dead_[picked.provider] = reason;
                        registry_.mark_unavailable(picked.provider, reason);
                    }

                    /* A rejected task is retried on a different model while
                     * another ranked choice is still viable. */
                    bool retry = false;
                    if (!result.ok) {
                        for (const Choice& c : entry.choices) {
                            if (was_tried(entry, c)) continue;
                            if (!dispatchable(c)) continue;
                            retry = true;
                            break;
                        }
                    }
                    if (!result.ok && !retry && entry.attempts > 1) {
                        result.reason = "NODATA:all-models-failed";
                    }
                    /* Carry the Snap receipt into the dispatch result. A firm
                     * verdict is claimed only for a successful call on the
                     * decision row; an escalated receipt is recorded as an
                     * escalation, never as a certain answer. */
                    if (result.ok && picked.has_decision && picked.decision.firm()) {
                        result.has_decision = true;
                        result.decision     = picked.decision;
                    } else if (entry.decision_seen && !entry.decision.firm()) {
                        result.decision = entry.decision;
                    }
                    entry.result = result;
                    if (retry) {
                        pending_.push_back(idx);
                        std::sort(pending_.begin(), pending_.end(), pending_less);
                    } else {
                        done_[idx] = 1;
                        while (next_seq_ < seq_order_.size() && done_[seq_order_[next_seq_]]) {
                            adapt_locked(entries_[seq_order_[next_seq_]]);
                            ++next_seq_;
                        }
                    }
                    cv_.notify_all();
                }
            }
        };

        size_t worker_count = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            worker_count = std::min<size_t>(pending_.size(), limits_.max_total);
        }
        std::vector<std::thread> workers;
        workers.reserve(worker_count);
        for (size_t i = 0; i < worker_count; ++i) workers.emplace_back(worker);
        for (std::thread& t : workers) t.join();
    }

    /* Persist adapted limits so the next process starts where this one ended. */
    if (!limits_.tunables_path.empty()) {
        std::string err;
        (void)tunables_.save(limits_.tunables_path, &err);
    }

    /* ---- 3. deterministic result order by dispatch id ---- */
    std::vector<PoolResult> out;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        out.reserve(entries_.size());
        for (PlanEntry& entry : entries_) {
            if (!entry.assigned) {
                entry.result.id     = entry.dispatch.id;
                entry.result.ok     = false;
                entry.result.reason = "NODATA:not-dispatched";
            }
            if (entry.result.id.empty()) entry.result.id = entry.dispatch.id;
            out.push_back(entry.result);
        }
    }
    std::stable_sort(out.begin(), out.end(),
                     [](const PoolResult& a, const PoolResult& b) { return a.id < b.id; });
    return out;
}

std::vector<PoolResult> ProviderPool::dispatch_speculative(
    const std::vector<PoolDispatch>& dispatches, const std::vector<uint32_t>& prompt,
    size_t max_new, SpecTargetFn target, SpecDraftFn draft) {
    /* G06: this is a real pool-backed LLM dispatch producer in this TU. It
     * registers when the path is actually reached, never at link time, so a
     * binary that never calls it reports nothing. */
    ProviderPoolRuntime::register_llm_site("fleet.provider_pool.dispatch_speculative");

    PoolExecutor executor = [this, prompt, max_new, target, draft](
                                const PoolDispatch& dispatch, const std::string& provider,
                                const std::string& model) -> PoolResult {
        PoolResult r;
        r.id                     = dispatch.id;
        r.provider               = provider;
        r.model                  = model;
        r.speculative.task_class = dispatch.task_class;

        const SpeculativeCall call{provider, model, dispatch.speculative.drafter_provider,
                                   dispatch.speculative.drafter_model};

        const auto target_fn = [&target, &call](const std::vector<uint32_t>& prefix) {
            return target(call, prefix);
        };

        /* Target-only fallback: exactly the stream plain greedy decoding emits. */
        const auto decode_target_only = [&](const std::string& reason) {
            cyber::spec::TargetFn plain;
            if (target) plain = target_fn;
            size_t                     calls = 0;
            const std::vector<uint32_t> tokens =
                cyber::spec::greedy_decode(prompt, max_new, plain, &calls);
            r.speculative.ran                   = false;
            r.speculative.reason                = reason;
            r.speculative.target_calls          = calls;
            r.speculative.baseline_target_calls = tokens.size();
            r.output_sha                        = token_stream_digest(tokens);
            r.ok                                = !tokens.empty() || max_new == 0;
            r.reason = r.ok ? std::string("MODEL:served") : std::string("NODATA:empty-response");
        };

        const bool can_speculate = dispatch.speculative.enabled && target && draft &&
                                   dispatch.speculative.draft_k > 0 &&
                                   !dispatch.speculative.drafter_provider.empty() &&
                                   !dispatch.speculative.drafter_model.empty();
        if (!can_speculate) {
            decode_target_only("NODATA:speculative-disabled");
            return r;
        }

        /* Sticky collapse: a task class whose drafter already collapsed is not
         * re-probed.  Target-only completes it with the same typed reason. */
        if (dispatch.speculative.sticky_retire) {
            bool retired_before = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                retired_before = retired_task_classes_.find(dispatch.task_class) !=
                                 retired_task_classes_.end();
            }
            if (retired_before) {
                decode_target_only("NODATA:speculative-retired");
                r.speculative.retired = true;
                return r;
            }
        }

        /* A drafter refusal/error stops drafting for this dispatch only: the
         * target-only stream still completes and the provider stays alive. */
        std::string drafter_failure;
        bool        drafter_stopped = false;
        const cyber::spec::DraftFn guarded_draft =
            [&](const std::vector<uint32_t>& prefix, size_t n) -> std::vector<uint32_t> {
            if (drafter_stopped) return {};
            try {
                return draft(call, prefix, n);
            } catch (const std::exception& ex) {
                drafter_stopped = true;
                drafter_failure = ex.what();
            } catch (...) {
                drafter_stopped = true;
                drafter_failure = "unknown";
            }
            return {};
        };

        const cyber::spec::SpecResult s = cyber::spec::speculate(
            prompt, max_new, dispatch.speculative.draft_k, guarded_draft, target_fn,
            dispatch.speculative.retire_on_collapse);
        SpeculativeReport& rep    = r.speculative;
        rep.ran                   = true;
        rep.draft_proposed        = s.draft_proposed;
        rep.draft_accepted        = s.draft_accepted;
        rep.draft_rejected        = s.draft_rejected;
        rep.acceptance_rate       = s.acceptance_rate;
        rep.target_calls          = s.target_calls;
        rep.baseline_target_calls = s.tokens.size();
        /* The library's exact gate verdict: no re-derivation from counters. */
        rep.retired = s.retired;
        r.output_sha = s.sha256; /* the library's own receipt */
        r.ok         = !s.tokens.empty() || max_new == 0;
        r.reason     = r.ok ? std::string("MODEL:served") : std::string("NODATA:empty-response");
        if (!drafter_failure.empty()) {
            rep.reason = "NODATA:drafter-failed:" + drafter_failure;
        } else if (max_new > 0 && s.draft_proposed == 0) {
            rep.reason = "NODATA:drafter-empty";
        } else if (rep.retired) {
            rep.reason = "NODATA:speculative-retired";
        } else {
            rep.reason = "MODEL:speculative-accepted";
        }
        if (rep.retired && dispatch.speculative.sticky_retire) {
            std::lock_guard<std::mutex> lock(mutex_);
            retired_task_classes_[dispatch.task_class] = rep.reason;
        }
        return r;
    };

    return dispatch_all(dispatches, std::move(executor));
}

std::vector<ProviderStats> ProviderPool::provider_stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ProviderStats>  out;
    out.reserve(adaptation_.size());
    for (const auto& [key, a] : adaptation_) {
        (void)key;
        ProviderStats s;
        s.provider          = a.provider;
        s.model             = a.model;
        s.start_limit       = a.start_limit;
        s.final_limit       = a.limit;
        s.successes         = a.successes;
        s.rate_limits       = a.rate_limits;
        s.timeouts          = a.timeouts;
        s.errors            = a.errors;
        s.oom               = a.oom;
        s.latency_ewma_ms   = a.latency_ewma_ms;
        s.success_rate_ewma = a.success_rate_ewma;
        out.push_back(std::move(s));
    }
    return out;
}

std::string ProviderPool::ranking_receipt() const {
    std::lock_guard<std::mutex> lock(mutex_);

    std::vector<size_t> order(entries_.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        return entries_[a].dispatch.id < entries_[b].dispatch.id;
    });

    std::ostringstream out;
    out << "{\"pool\":{\"dispatches\":" << entries_.size() << "},\"models\":[";
    bool first = true;
    for (const auto& [key, a] : adaptation_) {
        (void)key;
        if (!first) out << ',';
        first = false;
        out << "{\"provider\":\"" << json_escape(a.provider)
            << "\",\"model\":\"" << json_escape(a.model)
            << "\",\"start_limit\":" << a.start_limit
            << ",\"final_limit\":" << a.limit
            << ",\"signals\":{\"successes\":" << a.successes
            << ",\"rate_limits\":" << a.rate_limits
            << ",\"timeouts\":" << a.timeouts
            << ",\"errors\":" << a.errors
            << ",\"oom\":" << a.oom << "}"
            << ",\"latency_ewma_ms\":" << fmt_score(a.latency_ewma_ms)
            << ",\"success_rate_ewma\":" << fmt_score(a.success_rate_ewma) << "}";
    }
    out << "],\"ceilings\":[";
    first = true;
    for (const auto& [provider, ceiling] : provider_ceiling_) {
        if (!first) out << ',';
        first = false;
        out << "{\"provider\":\"" << json_escape(provider) << "\",\"limit\":" << ceiling << "}";
    }
    out << "],\"ranking\":[";
    for (size_t n = 0; n < order.size(); ++n) {
        const PlanEntry& entry = entries_[order[n]];
        if (n != 0) out << ',';
        out << "{\"id\":\"" << json_escape(entry.dispatch.id)
            << "\",\"task_class\":\"" << json_escape(entry.dispatch.task_class)
            << "\",\"context_tokens\":" << entry.dispatch.context_tokens
            << ",\"needs_tools\":" << (entry.dispatch.needs_tools ? "true" : "false")
            << ",\"choices\":[";
        for (size_t r = 0; r < entry.choices.size(); ++r) {
            const Choice& c = entry.choices[r];
            if (r != 0) out << ',';
            out << "{\"rank\":" << (r + 1)
                << ",\"provider\":\"" << json_escape(c.provider)
                << "\",\"model\":\"" << json_escape(c.model)
                << "\",\"score\":" << fmt_score(c.score)
                << ",\"reason\":\"" << json_escape(c.reason)
                << "\",\"has_decision\":" << (c.has_decision ? "true" : "false")
                << ",\"decision\":{\"verdict\":\""
                << decision_verdict_name(c.decision.verdict)
                << "\",\"probability\":" << fmt_score(c.decision.probability)
                << ",\"confidence\":" << fmt_score(c.decision.confidence)
                << ",\"escalated\":" << (c.decision.escalated ? "true" : "false")
                << ",\"firm\":" << (c.decision.firm() ? "true" : "false")
                << ",\"reason\":\"" << json_escape(c.decision.reason) << "\"}}";
        }
        out << "]}";
    }
    out << "]}";
    return out.str();
}

} // namespace cyber::fleet
