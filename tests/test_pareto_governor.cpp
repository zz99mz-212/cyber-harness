/*
 * CW_31_11 / U33 - 5-axis Pareto frontier governor.
 *
 * Drives the real cyber::control::ParetoFrontierGovernor API:
 *   1. dominance_and_dedup - a dominated point is pruned, equal points are
 *      deduplicated, and a dominating point replaces the point it dominates.
 *      Negative controls: the pruned point really is dominated, the replacing
 *      point really is not, and dominance is irreflexive (strictness).
 *   2. nan_axis_nodata - a NaN axis is NODATA, never a zero: it is not stored,
 *      classify() says NoData, score() is NaN (and != 0), and it never
 *      dominates in either direction.  Control: the same point with a finite
 *      axis is Ok and scored.
 *   3. floor_refusal_and_cost_shift - a delta lowering mutation.min_kill_rate
 *      to 0.50 is refused RED:honesty-floor-breach and never reaches the sink,
 *      while a legal delta is accepted and applied through propose().  Then a
 *      10x dollar weight shifts the chosen proposal from the parallel-speed
 *      knob to the zero-token skill knob.
 *   4. determinism - two identical governors produce bit-identical receipts;
 *      a changed observation changes the receipt (negative control).
 *   5. zero_alloc_after_reserve - 64 observations into a reserved window
 *      allocate nothing.
 *
 * Canonical probe: ./build/test_pareto_governor --case floor_refusal_and_cost_shift
 */

#include "cyber/frontier_wal.hpp"
#include "cyber/homeostatic_governor.hpp"
#include "cyber/meta_orchestrator.hpp"
#include "cyber/pareto_governor.hpp"
#include "scratch_root.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <new>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::atomic<std::size_t> g_allocs{0};
std::atomic<bool>        g_count_allocations{false};

void* counted_alloc(std::size_t size) {
    if (g_count_allocations.load(std::memory_order_relaxed)) {
        g_allocs.fetch_add(1, std::memory_order_relaxed);
    }
    if (void* ptr = std::malloc(size == 0 ? 1 : size)) return ptr;
    throw std::bad_alloc();
}

} // namespace

/* Count allocations so the reserved-window claim is measured, not asserted. */
void* operator new(std::size_t size) { return counted_alloc(size); }
void  operator delete(void* ptr) noexcept { std::free(ptr); }
void  operator delete(void* ptr, std::size_t) noexcept { std::free(ptr); }
void* operator new[](std::size_t size) { return counted_alloc(size); }
void  operator delete[](void* ptr) noexcept { std::free(ptr); }
void  operator delete[](void* ptr, std::size_t) noexcept { std::free(ptr); }

namespace {

using cyber::control::FiveAxisPoint;
using cyber::control::GovernorActionProposal;
using cyber::control::GovernorWeights;
using cyber::control::HomeostasisConfig;
using cyber::control::HomeostasisController;
using cyber::control::HomeostasisParams;
using cyber::control::HomeostasisReceipt;
using cyber::control::HomeostasisSignals;
using cyber::control::ParetoFrontierGovernor;
using cyber::control::ParetoStatus;
using cyber::control::TunableSink;
using cyber::control::TunableView;
using cyber::control::dominates;
using cyber::control::points_equal;

std::size_t g_failures = 0;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
            ++g_failures;                                                           \
        }                                                                           \
    } while (0)

#define CHECK_RED(cond, token)                                                      \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s [%s]\n", __FILE__, __LINE__, #cond,  \
                         (token));                                                  \
            ++g_failures;                                                           \
        }                                                                           \
    } while (0)

struct FakeSink final : TunableSink {
    std::map<std::string, TunableView> entries;
    int set_calls = 0;
    int propose_calls = 0;

    std::optional<TunableView> get(std::string_view name) const override {
        const auto it = entries.find(std::string(name));
        if (it == entries.end()) return std::nullopt;
        return it->second;
    }

    bool set(std::string_view name, double value, std::string*) override {
        ++set_calls;
        const auto it = entries.find(std::string(name));
        if (it == entries.end()) return false;
        it->second.value = value;
        return true;
    }

    bool propose(std::string_view name, double value, double confidence,
                 std::string* err) override {
        ++propose_calls;
        if (!(confidence > 0.90)) {
            if (err) *err = "low-confidence";
            return false;
        }
        const auto it = entries.find(std::string(name));
        if (it == entries.end()) {
            if (err) *err = "unknown-tunable";
            return false;
        }
        it->second.value =
            std::clamp(value, it->second.min_value, it->second.max_value);
        return true;
    }
};

FakeSink make_sink() {
    FakeSink sink;
    sink.entries["mutation.min_kill_rate"] = {"mutation.min_kill_rate", 0.90, 0.10, 1.0};
    sink.entries["conductor.max_parallel"] = {"conductor.max_parallel", 8.0, 1.0, 64.0};
    sink.entries["u26.skill_min_holdout"] = {"u26.skill_min_holdout", 0.20, 0.0, 1.0};
    sink.entries["model_router.local_share"] = {"model_router.local_share", 0.50, 0.0, 1.0};
    sink.entries["u20.entropy_budget"] = {"u20.entropy_budget", 1.0, 0.0, 4.0};
    return sink;
}

bool is_hex64(const std::string& text) {
    if (text.size() != 64) return false;
    for (const char c : text) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

constexpr FiveAxisPoint kBaseline{0.90, 100.0, 1.00, 0.10, 0.0};

void case_dominance_and_dedup() {
    ParetoFrontierGovernor governor(8);
    const FiveAxisPoint dominated{0.80, 90.0, 1.10, 0.12, 0.001};
    const FiveAxisPoint better{0.95, 110.0, 0.90, 0.09, -0.001};

    governor.observe_cycle(kBaseline, {});
    governor.observe_cycle(kBaseline, {}); /* equal -> dedup */
    CHECK(governor.window_size() == 1);
    CHECK(governor.classify(kBaseline).equivalent);

    governor.observe_cycle(dominated, {}); /* dominated -> pruned */
    CHECK(governor.window_size() == 1);
    CHECK(governor.frontier().size() == 1);
    CHECK(points_equal(governor.frontier().front(), kBaseline));

    /* Negative controls: the pruned point really is dominated; the next one
     * really is not. */
    CHECK(dominates(kBaseline, dominated));
    CHECK(!dominates(kBaseline, better));
    CHECK(!dominates(kBaseline, kBaseline)); /* strict on at least one axis */

    governor.observe_cycle(better, {}); /* dominates kBaseline -> replaces it */
    CHECK(governor.window_size() == 1);
    CHECK(points_equal(governor.frontier().front(), better));

    const auto verdict = governor.classify(dominated);
    CHECK(verdict.status == ParetoStatus::Ok);
    CHECK(verdict.dominated);
    CHECK(verdict.dominators == 1);

    /* Bounded window: six mutually non-dominated trade-offs into capacity 4
     * keeps exactly the four newest, and the frontier stays pairwise
     * non-dominated.  Capacity is clamped to the 512 hard bound. */
    ParetoFrontierGovernor bounded(4);
    for (int i = 0; i < 6; ++i) {
        bounded.observe_cycle({0.9 - 0.01 * i, 100.0 + i, 1.0 - 0.01 * i,
                               0.1 + 0.01 * i, -0.001 * i}, {});
    }
    CHECK(bounded.capacity() == 4);
    CHECK(bounded.window_size() == 4);
    const auto front = bounded.frontier();
    for (std::size_t i = 0; i < front.size(); ++i) {
        for (std::size_t j = 0; j < front.size(); ++j) {
            if (i != j) CHECK(!dominates(front[i], front[j]));
        }
    }
    ParetoFrontierGovernor oversized(4096);
    CHECK(oversized.capacity() == 512);
}

void case_dominance_window_512() {
    /* Exact 5-D dominance at the hard window bound: 512 pairwise
     * non-dominated trade-offs, then a dominated observation (pruned) and an
     * incomparable one (kept, oldest evicted). */
    ParetoFrontierGovernor governor(512);
    CHECK(governor.capacity() == 512);
    for (int i = 0; i < 512; ++i) {
        const double t = static_cast<double>(i);
        governor.observe_cycle({t, 512.0 - t, t, 512.0 - t, -t}, {});
    }
    CHECK(governor.window_size() == 512);

    bool pairwise_non_dominated = true;
    const auto front = governor.frontier();
    for (std::size_t i = 0; i < front.size(); ++i) {
        for (std::size_t j = 0; j < front.size(); ++j) {
            if (i != j && dominates(front[i], front[j])) pairwise_non_dominated = false;
        }
    }
    CHECK(pairwise_non_dominated);

    /* Anchor really is stored, and the probe is strictly worse on all axes. */
    const FiveAxisPoint anchor{256.0, 256.0, 256.0, 256.0, -256.0};
    const FiveAxisPoint dominated{anchor.quality_kill_rate - 1.0,
                                  anchor.seals_per_hour - 1.0,
                                  anchor.joules_per_seal + 1.0,
                                  anchor.usd_per_seal + 1.0,
                                  anchor.entropy_delta + 1.0};
    CHECK(dominates(anchor, dominated));
    CHECK(governor.classify(dominated).dominated);
    governor.observe_cycle(dominated, {});
    CHECK(governor.window_size() == 512); /* pruned, not stored */
    bool dominated_stored = false;
    for (const FiveAxisPoint& p : governor.frontier()) {
        if (points_equal(p, dominated)) dominated_stored = true;
    }
    CHECK(!dominated_stored);

    /* Incomparable with every stored point: kept, capacity still 512. */
    const FiveAxisPoint incomparable{600.0, -100.0, -5.0, 600.0, -600.0};
    CHECK(!governor.classify(incomparable).dominated);
    governor.observe_cycle(incomparable, {});
    CHECK(governor.window_size() == 512);
    bool incomparable_stored = false;
    for (const FiveAxisPoint& p : governor.frontier()) {
        if (points_equal(p, incomparable)) incomparable_stored = true;
    }
    CHECK(incomparable_stored);
    CHECK(governor.classify(incomparable).equivalent);
}

void case_nan_axis_nodata() {
    ParetoFrontierGovernor governor(8);
    governor.observe_cycle(kBaseline, {});

    FiveAxisPoint nan_joules = kBaseline;
    nan_joules.joules_per_seal = std::numeric_limits<double>::quiet_NaN();
    governor.observe_cycle(nan_joules, {});

    CHECK(governor.window_size() == 1); /* NODATA is never stored */
    CHECK(governor.last_nodata().rfind("NODATA:", 0) == 0);
    CHECK(governor.last_nodata().find("joules_per_seal") != std::string::npos);

    const auto verdict = governor.classify(nan_joules);
    CHECK(verdict.status == ParetoStatus::NoData);
    CHECK(!verdict.dominated);
    CHECK(verdict.dominators == 0);
    CHECK(verdict.reason.rfind("NODATA:", 0) == 0);

    const double nan_score = governor.score(nan_joules, GovernorWeights{});
    CHECK(std::isnan(nan_score)); /* NODATA, never 0.0 */
    CHECK(nan_score != 0.0);

    /* A NaN never dominates, in either direction. */
    CHECK(!dominates(nan_joules, kBaseline));
    CHECK(!dominates(kBaseline, nan_joules));

    /* Negative control: the same point with a finite axis is Ok and scored. */
    FiveAxisPoint finite = nan_joules;
    finite.joules_per_seal = 1.0;
    CHECK(governor.classify(finite).status == ParetoStatus::Ok);
    CHECK(!std::isnan(governor.score(finite, GovernorWeights{})));
}

void case_floor_refusal_and_cost_shift() {
    FakeSink sink = make_sink();
    ParetoFrontierGovernor governor(16);
    governor.observe_cycle(kBaseline, {});

    /* Cut-wire: lower mutation.min_kill_rate to 0.50 to buy speed. */
    const double kill_before = sink.entries.at("mutation.min_kill_rate").value;
    const GovernorActionProposal refused =
        governor.evaluate_action(sink, {{"mutation.min_kill_rate", -0.40}});
    CHECK_RED(!refused.floor_safe, "RED:honesty-floor-breach");
    CHECK_RED(refused.refusal == "RED:honesty-floor-breach", "RED:honesty-floor-breach");
    CHECK(refused.breach_detail == "mutation.min_kill_rate");
    CHECK(is_hex64(refused.receipt_sha256));

    std::string err;
    CHECK(!governor.apply_proposal(sink, refused, 0.99, &err));
    CHECK(err == "RED:honesty-floor-breach");
    CHECK(sink.entries.at("mutation.min_kill_rate").value == kill_before);
    CHECK(sink.propose_calls == 0);
    CHECK(sink.set_calls == 0);

    /* A legal action is accepted and applied through propose(), never set(). */
    const GovernorActionProposal legal =
        governor.evaluate_action(sink, {{"u26.skill_min_holdout", 0.02}});
    CHECK(legal.floor_safe);
    CHECK(legal.refusal.empty());
    CHECK(legal.hypervolume_basis == "exact");
    CHECK(std::isfinite(legal.predicted_hypervolume_gain));
    CHECK(legal.predicted_hypervolume_gain > 0.0); /* a real frontier gain */
    CHECK(governor.apply_proposal(sink, legal, 0.99, &err));
    CHECK(sink.propose_calls == 1);
    CHECK(sink.set_calls == 0);
    CHECK(std::abs(sink.entries.at("u26.skill_min_holdout").value - 0.22) < 1e-12);

    /* The entropy ceiling is also a hard floor. */
    const GovernorActionProposal entropy_breach =
        governor.evaluate_action(sink, {{"u20.entropy_budget", 0.5}});
    CHECK(!entropy_breach.floor_safe);
    CHECK(entropy_breach.refusal == "RED:honesty-floor-breach");

    /* 10x dollar weight measurably shifts the chosen proposal. */
    ParetoFrontierGovernor cost_aware(16);
    cost_aware.observe_cycle(kBaseline, {});
    FakeSink untouched = make_sink();

    const GovernorActionProposal fast = cost_aware.propose_tuning(untouched, 0.0);
    CHECK(fast.floor_safe);
    CHECK(fast.tunable_deltas.count("conductor.max_parallel") == 1);

    cost_aware.set_dollar_weight_multiplier(10.0);
    const GovernorActionProposal frugal = cost_aware.propose_tuning(untouched, 0.0);
    CHECK(frugal.floor_safe);
    CHECK(frugal.tunable_deltas.count("u26.skill_min_holdout") == 1);
    CHECK(frugal.tunable_deltas != fast.tunable_deltas);
    CHECK(frugal.receipt_sha256 != fast.receipt_sha256);
}

ParetoFrontierGovernor build_deterministic_governor() {
    ParetoFrontierGovernor governor(32);
    for (int i = 0; i < 12; ++i) {
        const FiveAxisPoint point{0.9 - 0.01 * i, 100.0 + 3.0 * i, 1.0 - 0.005 * i,
                                  0.1 + 0.002 * i, -0.0005 * i};
        governor.observe_cycle(point, {{"conductor.max_parallel", 8.0}});
    }
    return governor;
}

void case_determinism() {
    FakeSink sink = make_sink();
    ParetoFrontierGovernor first = build_deterministic_governor();
    ParetoFrontierGovernor second = build_deterministic_governor();

    const GovernorActionProposal a = first.propose_tuning(sink, 0.25);
    const GovernorActionProposal b = second.propose_tuning(sink, 0.25);

    CHECK(is_hex64(a.receipt_sha256));
    CHECK(a.receipt_sha256 == b.receipt_sha256);
    CHECK(a.tunable_deltas == b.tunable_deltas);
    CHECK(std::memcmp(&a.score, &b.score, sizeof(double)) == 0);
    CHECK(std::memcmp(&a.predicted_hypervolume_gain, &b.predicted_hypervolume_gain,
                      sizeof(double)) == 0);

    /* Negative control: one extra observation changes the receipt. */
    second.observe_cycle({0.10, 1.0, 10.0, 1.0, 1.0}, {});
    const GovernorActionProposal c = second.propose_tuning(sink, 0.25);
    CHECK(c.receipt_sha256 != a.receipt_sha256);
}

void case_zero_alloc_after_reserve() {
    ParetoFrontierGovernor governor(64);
    g_allocs.store(0, std::memory_order_relaxed);
    g_count_allocations.store(true, std::memory_order_relaxed);
    for (int i = 0; i < 64; ++i) {
        const FiveAxisPoint point{0.9 - 0.001 * i, 100.0 + i, 1.0 - 0.001 * i,
                                  0.1 + 0.001 * i, -0.0001 * i};
        governor.observe_cycle(point, {});
    }
    g_count_allocations.store(false, std::memory_order_relaxed);

    CHECK(governor.window_size() == 64); /* the window really filled */
    CHECK(g_allocs.load(std::memory_order_relaxed) == 0);
}

bool params_equal(const HomeostasisParams& a, const HomeostasisParams& b) {
    return a.exploration == b.exploration && a.width == b.width && a.depth == b.depth &&
           a.temperature == b.temperature;
}

bool params_zero(const HomeostasisParams& p) {
    return p.exploration == 0.0 && p.width == 0.0 && p.depth == 0.0 && p.temperature == 0.0;
}

HomeostasisSignals signals(double failure, double archive = 1.0, double spread = 0.0,
                           double obstruction = 0.0) {
    return HomeostasisSignals{failure, archive, spread, obstruction};
}

/* Rising failure rate -> exploration and width rise monotonically, one step at
 * a time, never past the rate limit or the ceiling. */
void case_homeostasis_proportional() {
    HomeostasisConfig config;
    HomeostasisController controller(config);
    const HomeostasisParams base = config.base;

    double last_exploration = base.exploration;
    double last_width = base.width;
    for (const double failure : {0.30, 0.50, 0.70}) {
        const HomeostasisReceipt receipt = controller.step(signals(failure));
        CHECK(receipt.applied);
        CHECK(receipt.guard_verdict == "ACCEPT");
        CHECK(is_hex64(receipt.receipt_sha256));
        CHECK(receipt.new_params.exploration >= last_exploration);
        CHECK(receipt.new_params.width >= last_width);
        CHECK(receipt.delta.exploration <= config.max_step.exploration + 1e-12);
        CHECK(receipt.delta.width <= config.max_step.width + 1e-12);
        CHECK(receipt.new_params.exploration <= config.ceiling.exploration);
        CHECK(receipt.new_params.width <= config.ceiling.width);
        last_exploration = receipt.new_params.exploration;
        last_width = receipt.new_params.width;
    }
    CHECK(controller.current().exploration > base.exploration);
    CHECK(controller.current().width > base.width);
}

/* Dead-band hysteresis: once the drive falls inside the band the knob stops
 * moving; a sustained saturated drive stops at the hard ceiling. */
void case_homeostasis_hysteresis() {
    HomeostasisConfig config;
    HomeostasisController controller(config);

    const HomeostasisReceipt driven = controller.step(signals(0.60));
    CHECK(driven.applied);
    const HomeostasisParams after_drive = controller.current();

    /* Failure at target, no dispersion: the error is inside the dead-band. */
    const HomeostasisReceipt held = controller.step(signals(config.target_failure_rate));
    CHECK(!held.applied);
    CHECK(held.guard_verdict == "HOLD:deadband");
    CHECK(params_equal(held.new_params, after_drive));
    CHECK(params_zero(held.delta));

    /* Saturated drive: every knob walks to its ceiling and then holds there. */
    HomeostasisConfig tight = config;
    tight.ceiling = {4.0, 128.0, 10.0, 1.0};
    HomeostasisController saturated(tight);
    HomeostasisReceipt last;
    for (int i = 0; i < 48; ++i) last = saturated.step(signals(1.0, 0.0, 0.0, 0.0));
    CHECK(saturated.current().exploration == tight.ceiling.exploration);
    CHECK(saturated.current().width == tight.ceiling.width);
    CHECK(saturated.current().depth == tight.ceiling.depth);
    CHECK(saturated.current().temperature == tight.ceiling.temperature);
    CHECK(last.guard_verdict == "HOLD:at-bound");
    CHECK(!last.applied);
}

/* Lyapunov guard: when V has worsened and the proposed step is predicted to
 * raise V (temperature excitation dominating), the step is refused with a
 * typed verdict and nothing moves. */
void case_homeostasis_lyapunov_refusal() {
    HomeostasisConfig config;
    HomeostasisController controller(config);

    /* Calm cycle establishes a low reference V. */
    const HomeostasisReceipt calm = controller.step(signals(0.05, 1.0, 0.0, 0.0));
    CHECK(calm.applied);
    const HomeostasisParams before = controller.current();

    /* High dispersion + obstruction: V jumps and the temperature drive
     * dominates, so the predicted V change is positive. */
    const HomeostasisReceipt refused = controller.step(signals(0.20, 0.0, 10.0, 10.0));
    CHECK(refused.guard_verdict == "REFUSE:lyapunov-rise");
    CHECK(refused.reason == "REFUSE:lyapunov-rise");
    CHECK(!refused.applied);
    CHECK(params_equal(refused.new_params, before));
    CHECK(params_zero(refused.delta));
    CHECK(refused.lyapunov_v > refused.lyapunov_prev);
}

/* Oscillation: alternating drives are damped once the sign flips exceed the
 * allowance. */
void case_homeostasis_oscillation() {
    HomeostasisConfig config;
    config.max_oscillations = 1;
    config.oscillation_damping = 0.5;
    HomeostasisController controller(config);

    HomeostasisReceipt receipt;
    bool saw_damped = false;
    for (int i = 0; i < 6; ++i) {
        receipt = controller.step(signals(i % 2 == 0 ? 0.90 : 0.05));
        if (receipt.guard_verdict == "DAMPED:oscillation") saw_damped = true;
    }
    CHECK(saw_damped);
    CHECK(receipt.applied);
}

/* Cut-wire: adaptation frozen by config and by env reproduces the constants
 * bit-exactly; the negative control shows the same signals otherwise move. */
void case_homeostasis_cutwire() {
    const HomeostasisSignals probe = signals(0.80, 0.0, 4.0, 4.0);

    HomeostasisConfig live_config;
    HomeostasisController live(live_config);
    const HomeostasisReceipt moved = live.step(probe);
    CHECK(moved.applied);
    CHECK(!params_equal(moved.new_params, moved.old_params));

    HomeostasisConfig frozen_config;
    frozen_config.enabled = false;
    HomeostasisController frozen(frozen_config);
    const HomeostasisReceipt frozen_receipt = frozen.step(probe);
    CHECK(!frozen_receipt.applied);
    CHECK(frozen_receipt.reason == "FROZEN:cutwire");
    CHECK(frozen_receipt.guard_verdict == "FROZEN");
    CHECK(params_equal(frozen_receipt.new_params, frozen_config.base));
    CHECK(params_equal(frozen_receipt.old_params, frozen_config.base));
    CHECK(params_zero(frozen_receipt.delta));

    /* Env cut-wire on an otherwise-live controller. */
    setenv("CYBER_HOMEOSTASIS_FROZEN", "1", 1);
    HomeostasisController env_frozen(live_config);
    const HomeostasisReceipt env_receipt = env_frozen.step(probe);
    unsetenv("CYBER_HOMEOSTASIS_FROZEN");
    CHECK(!env_receipt.applied);
    CHECK(env_receipt.reason == "FROZEN:cutwire");
    CHECK(params_equal(env_receipt.new_params, live_config.base));

    /* "0" is not a freeze. */
    setenv("CYBER_HOMEOSTASIS_FROZEN", "0", 1);
    HomeostasisController env_live(live_config);
    const HomeostasisReceipt env_live_receipt = env_live.step(probe);
    unsetenv("CYBER_HOMEOSTASIS_FROZEN");
    CHECK(env_live_receipt.applied);
}

/* Determinism: equal signal sequences give bit-identical receipts; one changed
 * signal changes the digest (negative control). */
void case_homeostasis_determinism() {
    HomeostasisConfig config;
    HomeostasisController first(config);
    HomeostasisController second(config);

    const HomeostasisSignals sequence[] = {signals(0.30, 0.8, 1.0, 0.5),
                                           signals(0.55, 0.6, 2.0, 1.5),
                                           signals(0.10, 0.9, 0.2, 0.1)};
    for (const HomeostasisSignals& s : sequence) {
        const HomeostasisReceipt a = first.step(s);
        const HomeostasisReceipt b = second.step(s);
        CHECK(a.receipt_sha256 == b.receipt_sha256);
        CHECK(a.guard_verdict == b.guard_verdict);
        CHECK(a.reason == b.reason);
        CHECK(params_equal(a.new_params, b.new_params));
        CHECK(params_equal(a.delta, b.delta));
    }

    HomeostasisController third(config);
    (void)third.step(sequence[0]);
    (void)third.step(sequence[1]);
    const HomeostasisReceipt changed =
        third.step(signals(0.10, 0.9, 0.2, 0.2)); /* obstruction differs */
    HomeostasisController fourth(config);
    (void)fourth.step(sequence[0]);
    (void)fourth.step(sequence[1]);
    const HomeostasisReceipt unchanged = fourth.step(sequence[2]);
    CHECK(changed.receipt_sha256 != unchanged.receipt_sha256);
}

/* ---------------------------------------------------------------------------
 * Plan 35 REQ-35-20 / X7: single homeostasis authority.
 *  - A WAL-backed run appends zero bytes to the legacy JSONL sidecar and
 *    receipts name wal:homeostasis_ticks; replay parses HomeostasisSnapshot
 *    rows out of homeostasis_ticks.
 *  - The meta-decision ledger (ledger_path_) is replayed by the constructor,
 *    never the homeostasis sidecar.
 *  - The legacy sidecar is imported exactly once from the right path; a
 *    tampered sidecar or migration marker is a typed NODATA, not a partial
 *    import; non-WAL legacy behavior still writes the sidecar.
 * ------------------------------------------------------------------------- */

std::filesystem::path fresh_test_dir(const char* name) {
    static const test_support::ScratchRoot root;
    const std::filesystem::path dir = root.path() / name;
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    return dir;
}

std::string read_text_file(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void write_text_file(const std::filesystem::path& p, const std::string& text) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << text;
}

cyber::meta::Goal test_goal(std::string id) {
    cyber::meta::Goal g;
    g.id = std::move(id);
    g.statement = "do " + g.id;
    g.compile_cmd = "make";
    g.test_cmd = "make test";
    g.bench_cmd = "make bench";
    return g;
}

void test_world(cyber::meta::WorldState& s) {
    cyber::meta::Goal ga = test_goal("g-a");
    ga.target_file = "src/control/alpha.cpp";
    s.goals = {ga};
    cyber::meta::WorkItem wa;
    wa.id = "w-a";
    wa.goal_id = ga.id;
    wa.target_file = ga.target_file;
    s.queue = {std::move(wa)};
}

cyber::meta::MetaCycleOutcome test_failing_runner(const cyber::meta::WorkItem&) {
    cyber::meta::MetaCycleOutcome out;
    out.reason = "NODATA:probe";
    return out;
}

void case_homeostasis_wal_authority() {
    namespace fs = std::filesystem;
    using cyber::meta::MetaOrchestrator;
    using cyber::storage::FrontierWalStore;

    const fs::path dir = fresh_test_dir("p35_homeostasis_wal_authority");
    const std::string meta_path = (dir / "meta_ledger.jsonl").string();
    const std::string sidecar = meta_path + ".homeostasis.jsonl";

    /* Constructor replays the meta-decision ledger, never the sidecar. */
    write_text_file(meta_path,
                    "{\"seq\":1,\"action\":\"noop\",\"reason\":\"meta-marker\"}\n");
    write_text_file(sidecar,
                    "{\"cycle_id\":\"legacy-1\",\"reason\":\"IMPORTED\"}\n");
    const std::string sidecar_before = read_text_file(sidecar);

    const std::string wal_path = (dir / "frontier.db").string();
    FrontierWalStore wal;
    std::string werr;
    CHECK(wal.open(wal_path, false, &werr));

    MetaOrchestrator o(meta_path);
    CHECK(o.homeostasis_ledger_path() == sidecar);
    CHECK(o.ledger().size() == 1);
    CHECK(!o.ledger().empty() &&
          o.ledger()[0].find("\"reason\":\"meta-marker\"") != std::string::npos);
    CHECK(!o.ledger().empty() &&
          o.ledger()[0].find("legacy-1") == std::string::npos);
    o.set_frontier_wal(&wal);
    o.set_head_sha("0123456789abcdef0123456789abcdef01234567");

    cyber::meta::WorldState s;
    test_world(s);
    (void)o.run_once(s, test_failing_runner);
    const auto& r = o.last_homeostasis();
    CHECK(r.has_value());
    if (r) {
        CHECK(r->authority == "wal:homeostasis_ticks");
        CHECK(r->authority != sidecar);
        CHECK(r->ledger_path == "wal:homeostasis_ticks");
        CHECK(r->legacy_import == "imported:1");
    }
    CHECK(read_text_file(sidecar) == sidecar_before);
    CHECK(wal.row_count("homeostasis_ticks") == 2);
    CHECK(wal.verify_chain("homeostasis_ticks"));

    /* Replay reads the authoritative tick from homeostasis_ticks. */
    bool legacy_row = false;
    bool tick_row = false;
    for (const auto& row : wal.read_receipts("homeostasis_ticks", 100)) {
        if (row.payload_json.find("legacy-1") != std::string::npos) {
            legacy_row = true;
        }
        if (r && row.id == r->cycle_id) {
            cyber::control::HomeostasisSnapshot snap;
            std::string perr;
            CHECK(cyber::control::HomeostasisSnapshot::from_json(row.payload_json,
                                                                 snap, &perr));
            CHECK(snap.cycle_id == r->cycle_seq);
            CHECK(snap.head_sha == r->head_sha);
            tick_row = true;
        }
    }
    CHECK(legacy_row);
    CHECK(tick_row);

    /* A second cycle never re-imports or appends to the sidecar. */
    cyber::meta::WorldState s2;
    test_world(s2);
    (void)o.run_once(s2, test_failing_runner);
    const auto& r2 = o.last_homeostasis();
    CHECK(r2.has_value());
    if (r2) {
        CHECK(r2->authority == "wal:homeostasis_ticks");
        CHECK(r2->legacy_import == "skipped:already-imported");
    }
    CHECK(read_text_file(sidecar) == sidecar_before);
    CHECK(wal.row_count("homeostasis_ticks") == 3);

    /* A forged sidecar line after migration cannot enter the WAL. */
    const std::string forged = "{\"cycle_id\":\"forged\",\"reason\":\"FORGED\"}\n";
    {
        std::ofstream out(sidecar, std::ios::app);
        out << forged;
    }
    cyber::meta::WorldState s3;
    test_world(s3);
    (void)o.run_once(s3, test_failing_runner);
    CHECK(read_text_file(sidecar) == sidecar_before + forged);
    CHECK(wal.row_count("homeostasis_ticks") == 4);
    for (const auto& row : wal.read_receipts("homeostasis_ticks", 100)) {
        CHECK(row.payload_json.find("FORGED") == std::string::npos);
    }
    wal.close();

    /* When no legacy sidecar exists, a WAL-backed run must not create one. */
    const fs::path dir2 = fresh_test_dir("p35_homeostasis_wal_no_sidecar");
    const std::string meta2 = (dir2 / "meta_ledger.jsonl").string();
    const std::string sidecar2 = meta2 + ".homeostasis.jsonl";
    const std::string wal2_path = (dir2 / "frontier.db").string();
    FrontierWalStore wal2;
    CHECK(wal2.open(wal2_path, false, &werr));
    MetaOrchestrator o2(meta2);
    o2.set_frontier_wal(&wal2);
    cyber::meta::WorldState s4;
    test_world(s4);
    (void)o2.run_once(s4, test_failing_runner);
    const auto& r4 = o2.last_homeostasis();
    CHECK(r4.has_value());
    if (r4) {
        CHECK(r4->authority == "wal:homeostasis_ticks");
        CHECK(r4->ledger_path == "wal:homeostasis_ticks");
        CHECK(r4->legacy_import == "NODATA:no-legacy-sidecar");
    }
    CHECK(!fs::exists(sidecar2));
    CHECK(wal2.row_count("homeostasis_ticks") == 1);
    wal2.close();
}

void case_homeostasis_legacy_sidecar() {
    namespace fs = std::filesystem;
    using cyber::meta::MetaOrchestrator;
    using cyber::storage::FrontierWalStore;

    const fs::path dir = fresh_test_dir("p35_homeostasis_legacy_sidecar");

    /* Non-WAL fallback remains intact: each cycle appends one JSONL line. */
    {
        const std::string path = (dir / "legacy_meta.jsonl").string();
        const std::string sidecar = path + ".homeostasis.jsonl";
        MetaOrchestrator o(path);
        cyber::meta::WorldState s;
        test_world(s);
        (void)o.run_once(s, test_failing_runner);
        const auto& r = o.last_homeostasis();
        CHECK(r.has_value());
        if (r) {
            CHECK(r->authority == sidecar);
            CHECK(r->ledger_path == sidecar);
        }
        const std::string first = read_text_file(sidecar);
        CHECK(first.find("\"cycle_id\":\"meta:") != std::string::npos);
        CHECK(o.homeostasis_receipts() == 1);

        cyber::meta::WorldState s2;
        test_world(s2);
        (void)o.run_once(s2, test_failing_runner);
        const std::string second = read_text_file(sidecar);
        CHECK(second.size() > first.size());
        CHECK(second.rfind(first, 0) == 0);
        CHECK(o.homeostasis_receipts() == 2);
    }

    /* A malformed / tampered sidecar is a typed NODATA and imports no rows,
     * including the valid row before the tampered line (no partial import). */
    {
        const std::string meta = (dir / "tampered_meta.jsonl").string();
        const std::string sidecar = meta + ".homeostasis.jsonl";
        write_text_file(sidecar,
                        "{\"cycle_id\":\"legacy-ok\",\"reason\":\"IMPORTED\"}\n"
                        "{\"cycle_id\":");
        const std::string sidecar_before = read_text_file(sidecar);
        FrontierWalStore wal;
        std::string werr;
        CHECK(wal.open((dir / "tampered.db").string(), false, &werr));
        MetaOrchestrator o(meta);
        o.set_frontier_wal(&wal);
        cyber::meta::WorldState s;
        test_world(s);
        (void)o.run_once(s, test_failing_runner);
        const auto& r = o.last_homeostasis();
        CHECK(r.has_value());
        if (r) {
            CHECK(r->authority == "wal:homeostasis_ticks");
            CHECK(r->legacy_import.starts_with("NODATA:legacy-sidecar-tampered"));
        }
        CHECK(read_text_file(sidecar) == sidecar_before);
        CHECK(wal.row_count("homeostasis_ticks") == 1); /* current tick only */
        CHECK(!wal.get_kv("preset_bandit_state", "homeostasis_legacy_import").has_value());
        wal.close();
    }

    /* A tampered migration marker is typed NODATA, not a trusted skip. */
    {
        const std::string meta = (dir / "marker_meta.jsonl").string();
        const std::string sidecar = meta + ".homeostasis.jsonl";
        write_text_file(sidecar,
                        "{\"cycle_id\":\"legacy-ok\",\"reason\":\"IMPORTED\"}\n");
        const std::string sidecar_before = read_text_file(sidecar);
        FrontierWalStore wal;
        std::string werr;
        CHECK(wal.open((dir / "marker.db").string(), false, &werr));
        std::string kverr;
        CHECK(wal.put_kv("preset_bandit_state", "homeostasis_legacy_import",
                         "{\"source_sha256\":\"not-a-sha\"}", 1, nullptr, &kverr));
        MetaOrchestrator o(meta);
        o.set_frontier_wal(&wal);
        cyber::meta::WorldState s;
        test_world(s);
        (void)o.run_once(s, test_failing_runner);
        const auto& r = o.last_homeostasis();
        CHECK(r.has_value());
        if (r) {
            CHECK(r->legacy_import == "NODATA:legacy-import-marker-tampered");
        }
        CHECK(read_text_file(sidecar) == sidecar_before);
        CHECK(wal.row_count("homeostasis_ticks") == 1); /* no import on tamper */
        wal.close();
    }

    /* Import reads the configured sidecar path, not the default beside the
     * meta ledger, and only once. */
    {
        const std::string meta = (dir / "custom_meta.jsonl").string();
        const std::string default_sidecar = meta + ".homeostasis.jsonl";
        const std::string custom_sidecar = (dir / "custom.homeostasis.jsonl").string();
        write_text_file(default_sidecar,
                        "{\"cycle_id\":\"default-row\",\"reason\":\"WRONG\"}\n");
        write_text_file(custom_sidecar,
                        "{\"cycle_id\":\"custom-row\",\"reason\":\"IMPORTED\"}\n");
        const std::string default_before = read_text_file(default_sidecar);
        FrontierWalStore wal;
        std::string werr;
        CHECK(wal.open((dir / "custom.db").string(), false, &werr));
        MetaOrchestrator o(meta);
        o.set_homeostasis_ledger_path(custom_sidecar);
        o.set_frontier_wal(&wal);
        cyber::meta::WorldState s;
        test_world(s);
        (void)o.run_once(s, test_failing_runner);
        const auto& r = o.last_homeostasis();
        CHECK(r.has_value());
        if (r) {
            CHECK(r->authority == "wal:homeostasis_ticks");
            CHECK(r->legacy_import == "imported:1");
        }
        CHECK(read_text_file(default_sidecar) == default_before);
        bool imported_custom = false;
        bool imported_default = false;
        for (const auto& row : wal.read_receipts("homeostasis_ticks", 100)) {
            if (row.payload_json.find("custom-row") != std::string::npos) {
                imported_custom = true;
            }
            if (row.payload_json.find("default-row") != std::string::npos) {
                imported_default = true;
            }
        }
        CHECK(imported_custom);
        CHECK(!imported_default);
        wal.close();
    }
}

struct Case {
    const char* name;
    void (*run)();
};

constexpr Case kCases[] = {
    {"dominance_and_dedup", case_dominance_and_dedup},
    {"dominance_window_512", case_dominance_window_512},
    {"nan_axis_nodata", case_nan_axis_nodata},
    {"floor_refusal_and_cost_shift", case_floor_refusal_and_cost_shift},
    {"determinism", case_determinism},
    {"zero_alloc_after_reserve", case_zero_alloc_after_reserve},
    {"homeostasis_proportional", case_homeostasis_proportional},
    {"homeostasis_hysteresis", case_homeostasis_hysteresis},
    {"homeostasis_lyapunov_refusal", case_homeostasis_lyapunov_refusal},
    {"homeostasis_oscillation", case_homeostasis_oscillation},
    {"homeostasis_cutwire", case_homeostasis_cutwire},
    {"homeostasis_determinism", case_homeostasis_determinism},
    {"homeostasis_wal_authority", case_homeostasis_wal_authority},
    {"homeostasis_legacy_sidecar", case_homeostasis_legacy_sidecar},
};

} // namespace

int main(int argc, char** argv) {
    std::string_view wanted = "all";
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--case") wanted = argv[i + 1];
    }

    bool ran = false;
    for (const Case& test : kCases) {
        if (wanted == "all" || wanted == test.name) {
            test.run();
            ran = true;
        }
    }

    if (!ran) {
        std::fprintf(stderr, "unknown case: %s\n", std::string(wanted).c_str());
        return 2;
    }
    if (g_failures != 0) {
        std::fprintf(stderr, "%zu check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("PASS %s\n", std::string(wanted).c_str());
    return 0;
}
