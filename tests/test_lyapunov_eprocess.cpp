// tests/test_lyapunov_eprocess.cpp - Plan 12 CP4 (audit task 4).
//
// Groups:
//   1. witness: ISS decrease certifies; a forced increase raises the typed
//      LYAPUNOV_BREACH and latches the fallback; the latch is not cleared by a
//      later good action, only by a 64-hex operator receipt.
//   2. additive: kappa()/admits() keep their documented behaviour.
//   3. per-invariant terms: I1-I4 measured, I5-I8 typed NODATA (NaN, never 0).
//   4. determinism: identical inputs give an identical witness digest.
//   5. e-process: disjoint alpha budget, null-stream false alarm <= alpha in
//      both betting and Hoeffding modes (fixed-seed stream, peek every step),
//      forced breach alarms and latches, NODATA is not an observation.
//
// Build (registration pending):
//   g++ $CXXFLAGS -Iinclude tests/test_lyapunov_eprocess.cpp
//       src/control/governor.cpp -Lbuild -lcyber_harness
//       -Wl,-rpath,$PWD/build -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz
//       -o <scratch>/test_lyapunov_eprocess

#include "cyber/control.hpp"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>

using namespace cyber::control;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_failed;                                                               \
            return false;                                                             \
        }                                                                             \
    } while (0)

constexpr const char* kReleaseReceipt =
    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

ViabilityState safe_state() {
    ViabilityState s;
    s.rss_mib = 100.0;
    s.vram_mib = 1000.0;
    s.queue_depth = 5.0;
    s.error_rate = 0.0;
    s.wip = 2.0;
    s.temp_c = 40.0;
    return s;
}

ViabilityState high_rss_state() {
    ViabilityState s = safe_state();
    s.rss_mib = 249.0; /* inside K, far above the 200 MiB safe RSS reference */
    /* A single coordinate (weight <= 1) can never push kappa above the 1.0
     * safe-basin edge while staying inside its hard limit: the normalized
     * term is at most 1. Two coordinates far above their safe references do
     * (0.9604 RSS + 0.9752 WIP = 1.9356), which is exactly the documented
     * "inside K but outside the safe basin" shape the witness must refuse. */
    s.wip = 15.9; /* inside the hard WIP limit of 16, far above the safe 8 */
    return s;
}

uint64_t splitmix64(uint64_t& state) {
    state += 0x9E3779B97F4A7C15ULL;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double next_unit(uint64_t& state) {
    return static_cast<double>(splitmix64(state) >> 11) *
           (1.0 / 9007199254740992.0);
}

// ---------------------------------------------------------------- group 1 --

bool test_witness_and_latch() {
    LyapunovGovernor governor;
    const LyapDecision good = governor.certify(safe_state(), safe_state(), 0.1, 0.0);
    CHECK(good.witness.certified && good.witness.iss_decrease, "safe step certifies");
    CHECK(!good.fallback_latched && !good.fallback_engaged, "no latch");
    CHECK(good.witness.reason.rfind("LYAPUNOV_OK:", 0) == 0, "typed OK reason");

    const LyapDecision breach =
        governor.certify(safe_state(), high_rss_state(), 0.1, 0.0);
    CHECK(!breach.witness.certified && !breach.witness.iss_decrease, "forced breach");
    CHECK(breach.witness.reason.rfind("LYAPUNOV_BREACH:", 0) == 0, "typed breach");
    CHECK(breach.fallback_engaged && breach.fallback_latched, "fallback latched");
    CHECK(governor.fallback_latched(), "latch persists");

    // A later good action does not silently clear the latch.
    const LyapDecision after = governor.certify(safe_state(), safe_state(), 0.1, 0.0);
    CHECK(after.witness.certified && after.fallback_latched, "latch is sticky");
    CHECK(after.witness.reason == "LYAPUNOV_OK:fallback-still-latched", "held reason");

    CHECK(!governor.release_fallback("short"), "short receipt refused");
    CHECK(!governor.release_fallback(std::string(64, 'A')), "uppercase receipt refused");
    CHECK(governor.fallback_latched(), "still latched");
    CHECK(governor.release_fallback(kReleaseReceipt), "64-hex receipt releases");
    CHECK(!governor.fallback_latched(), "latch cleared");
    return true;
}

// ---------------------------------------------------------------- group 2 --

bool test_existing_behaviour_preserved() {
    LyapunovGovernor governor;
    const ViabilityState current = safe_state();
    ViabilityState proposed = safe_state();
    proposed.rss_mib = 210.0; /* inside K, kappa increases, but inside B */
    std::string why;
    CHECK(governor.admits(current, proposed, &why), "safe-basin increase still admitted");
    CHECK(why.empty(), "no rejection reason");

    ViabilityState outside = safe_state();
    outside.rss_mib = 260.0; /* leaves K */
    CHECK(!governor.admits(current, outside, &why), "outside-K increase rejected");
    CHECK(why.rfind("LYAPUNOV_INCREASE:", 0) == 0, "typed rejection");

    CHECK(governor.kappa(current) == 0.0, "safe box has zero risk");
    CHECK(governor.kappa(outside) >= 4.0, "outside K carries the defect penalty");
    return true;
}

// ---------------------------------------------------------------- group 3 --

bool test_per_invariant_terms() {
    LyapunovGovernor governor;
    const LyapDecision decision =
        governor.certify(safe_state(), high_rss_state(), 0.1, 0.0);
    const LyapWitness& witness = decision.witness;

    CHECK(witness.invariants[static_cast<size_t>(InvariantId::kI1Memory)].measured,
          "I1 measured");
    CHECK(witness.invariants[static_cast<size_t>(InvariantId::kI1Memory)].contribution > 0.0,
          "I1 contribution reflects high RSS");
    for (size_t i = static_cast<size_t>(InvariantId::kI5ProjectQuota);
         i < kInvariantCount; ++i) {
        CHECK(!witness.invariants[i].measured, "I5-I8 unmeasured");
        CHECK(std::isnan(witness.invariants[i].contribution),
              "unmeasured is NaN, never zero");
    }
    CHECK(witness.nodata_invariants.find("i5_project_quota") != std::string::npos,
          "I5 named NODATA");
    CHECK(witness.nodata_invariants.find("i8_judge") != std::string::npos,
          "I8 named NODATA");
    CHECK(witness.nodata_invariants.find("i1_memory") == std::string::npos,
          "I1 is not NODATA");
    return true;
}

// ---------------------------------------------------------------- group 4 --

bool test_witness_determinism() {
    LyapunovGovernor a;
    LyapunovGovernor b;
    const LyapDecision da = a.certify(safe_state(), high_rss_state(), 0.25, 0.5);
    const LyapDecision db = b.certify(safe_state(), high_rss_state(), 0.25, 0.5);
    CHECK(da.witness.witness_sha256_lo == db.witness.witness_sha256_lo,
          "witness digest is deterministic");
    CHECK(da.witness.reason == db.witness.reason, "reason is deterministic");
    CHECK(da.witness.witness_sha256_lo != 0, "digest is populated");
    return true;
}

// ---------------------------------------------------------------- group 4b --

bool test_thermal_reference_configurable() {
    // Defaults preserve the documented 76 C ceiling and 70 C safe reference.
    const ViabilityEnvelope default_env;
    CHECK(default_env.thermal_ceiling_c == 76.0 &&
              default_env.thermal_ceiling_c == kThermalCeilingC,
          "default envelope ceiling is 76 C");
    CHECK(default_env.thermal_safe_c == 70.0 &&
              default_env.thermal_safe_c == kThermalSafeC,
          "default envelope safe reference is 70 C");

    LyapunovGovernor default_gov;
    CHECK(default_gov.thermal_ceiling_c() == 76.0 &&
              default_gov.thermal_safe_c() == 70.0 &&
              default_gov.thermal_status() == "OK",
          "default governor exposes 76/70 and OK status");

    ViabilityState at71 = safe_state();
    at71.temp_c = 71.0;
    CHECK(default_gov.kappa(at71) > 0.0, "default: 71 C is above the 70 C reference");
    ViabilityState at77 = safe_state();
    at77.temp_c = 77.0;
    CHECK(default_gov.invariant_breached(InvariantId::kI4Thermal, at77),
          "default: 77 C breaches the 76 C ceiling");
    CHECK(!default_gov.invariant_breached(InvariantId::kI4Thermal, at71),
          "default: 71 C is a soft-margin excursion, not a hard breach");

    // Adapt to the measured GPU limits: 90 C ceiling / 80 C safe reference.
    CHECK(default_gov.set_thermal_reference(90.0, 80.0),
          "90 C ceiling / 80 C safe accepted");
    CHECK(default_gov.thermal_ceiling_c() == 90.0 &&
              default_gov.thermal_safe_c() == 80.0,
          "thermal reference updated atomically");

    ViabilityState at77_updated = safe_state();
    at77_updated.temp_c = 77.0;
    CHECK(default_gov.kappa(at77_updated) == 0.0,
          "77 C is inside the updated 80 C safe reference");
    CHECK(!default_gov.invariant_breached(InvariantId::kI4Thermal, at77_updated),
          "77 C does not breach the updated 90 C ceiling");
    const LyapDecision warm =
        default_gov.certify(safe_state(), at77_updated, 0.1, 0.0);
    CHECK(warm.witness.certified && warm.witness.iss_decrease &&
              !warm.fallback_latched,
          "77 C step certifies under the updated reference, no latch");

    ViabilityState at81 = safe_state();
    at81.temp_c = 81.0;
    CHECK(default_gov.kappa(at81) > 0.0 && default_gov.kappa(at81) < 4.0,
          "81 C is a soft-margin excursion under 90/80");

    ViabilityState at91 = safe_state();
    at91.temp_c = 91.0;
    CHECK(default_gov.kappa(at91) >= 4.0, "91 C carries the defect penalty");
    CHECK(default_gov.invariant_breached(InvariantId::kI4Thermal, at91),
          "91 C breaches the updated 90 C ceiling");
    const LyapDecision breach =
        default_gov.certify(safe_state(), at91, 0.1, 0.0);
    CHECK(!breach.witness.certified && breach.fallback_engaged &&
              breach.fallback_latched && default_gov.fallback_latched(),
          "91 C breach latches the fallback under the updated reference");

    // Invalid references are rejected without partially mutating state.
    LyapunovGovernor gov;
    CHECK(gov.set_thermal_reference(95.0, 85.0), "valid reference applied");
    CHECK(!gov.set_thermal_reference(80.0, 80.0), "equal safe/ceiling rejected");
    CHECK(!gov.set_thermal_reference(70.0, 80.0), "safe above ceiling rejected");
    CHECK(!gov.set_thermal_reference(-1.0, -2.0), "negative pair rejected");
    CHECK(!gov.set_thermal_reference(std::numeric_limits<double>::quiet_NaN(), 80.0),
          "NaN ceiling rejected");
    CHECK(!gov.set_thermal_reference(90.0, std::numeric_limits<double>::infinity()),
          "infinite safe rejected");
    CHECK(!gov.set_thermal_reference(kThermalCeilingMaxC + 1.0, 80.0),
          "ceiling above 150 C rejected");
    CHECK(gov.thermal_ceiling_c() == 95.0 && gov.thermal_safe_c() == 85.0,
          "rejected updates leave the prior reference intact");
    CHECK(gov.thermal_status() == "OK", "valid state keeps OK status");

    // Invalid envelope thermal pair falls back to conservative defaults typed.
    ViabilityEnvelope bad_env;
    bad_env.thermal_ceiling_c = 60.0;
    bad_env.thermal_safe_c = 70.0;
    const ViabilityKernel bad_kernel(bad_env);
    CHECK(bad_kernel.thermal_status().rfind("NODATA:", 0) == 0,
          "invalid envelope reports typed NODATA status");
    CHECK(bad_kernel.thermal_ceiling_c() == 76.0 &&
              bad_kernel.thermal_safe_c() == 70.0,
          "invalid envelope keeps conservative 76/70 defaults");

    // Witness determinism holds for both default and adapted references.
    LyapunovGovernor a;
    LyapunovGovernor b;
    CHECK(a.set_thermal_reference(90.0, 80.0) &&
              b.set_thermal_reference(90.0, 80.0),
          "determinism governors set 90/80");
    const LyapDecision da = a.certify(safe_state(), at91, 0.25, 0.5);
    const LyapDecision db = b.certify(safe_state(), at91, 0.25, 0.5);
    CHECK(da.witness.witness_sha256_lo == db.witness.witness_sha256_lo &&
              da.witness.witness_sha256_lo != 0,
          "adapted-reference witness digest is deterministic");
    return true;
}

// ---------------------------------------------------------------- group 5 --

bool test_alpha_budget() {
    EProcessConfig config;
    config.total_alpha = 0.08;
    InvariantEProcessMonitor monitor(config);
    CHECK(monitor.config_status() == "OK", "valid config");
    double sum = 0.0;
    for (size_t i = 0; i < kInvariantCount; ++i) {
        const InvariantId id = static_cast<InvariantId>(i);
        CHECK(std::abs(monitor.alpha(id) - 0.08 / 8.0) < 1e-15, "equal split");
        CHECK(monitor.null_probability(id) == monitor.alpha(id), "null defaults to alpha_i");
        sum += monitor.alpha(id);
    }
    CHECK(std::abs(sum - 0.08) < 1e-12, "budgets sum to the total");

    EProcessConfig invalid;
    invalid.total_alpha = 0.0;
    invalid.lambda = -1.0;
    InvariantEProcessMonitor bad(invalid);
    CHECK(bad.config_status().rfind("NODATA:", 0) == 0, "invalid config is typed NODATA");
    return true;
}

bool test_forced_breach() {
    EProcessConfig config;
    config.total_alpha = 0.05;
    InvariantEProcessMonitor monitor(config);
    const InvariantId id = InvariantId::kI1Memory;

    uint32_t steps = 0;
    while (!monitor.alarm(id) && steps < 64) {
        monitor.observe(id, true);
        ++steps;
    }
    CHECK(monitor.alarm(id), "forced breach alarms");
    CHECK(steps < 64, "alarms promptly");
    CHECK(monitor.e_value(id) >= 1.0 / monitor.alpha(id), "Ville threshold crossed");
    const std::string reason = monitor.reason(id);
    CHECK(reason.rfind("LYAPUNOV_BREACH:i1_memory:", 0) == 0, "typed breach reason");

    for (int i = 0; i < 100; ++i) {
        monitor.observe(id, false);
    }
    CHECK(monitor.latched(id), "alarm latches through quiet observations");

    CHECK(!monitor.alarm(InvariantId::kI2Wip), "disjoint process unaffected");
    return true;
}

bool test_nodata_is_not_an_observation() {
    InvariantEProcessMonitor monitor;
    const InvariantId id = InvariantId::kI3Error;
    for (int i = 0; i < 50; ++i) {
        monitor.observe_nodata(id);
    }
    CHECK(monitor.e_value(id) == 1.0, "e-value unchanged by NODATA");
    CHECK(monitor.observations(id) == 0, "no observations recorded");
    CHECK(monitor.nodata_count(id) == 50, "NODATA counted");
    CHECK(!monitor.alarm(id), "NODATA never alarms as health");
    return true;
}

bool test_null_false_alarm(const EProcessMode mode) {
    EProcessConfig config;
    config.total_alpha = 0.05;
    config.lambda = 1.0;
    config.mode = mode;

    constexpr int kTrials = 400;
    constexpr int kSteps = 2000;
    size_t total_alarms = 0;
    for (size_t i = 0; i < kInvariantCount; ++i) {
        const InvariantId id = static_cast<InvariantId>(i);
        InvariantEProcessMonitor monitor(config);
        const double null_p = monitor.null_probability(id);
        const double threshold = 1.0 / monitor.alpha(id);
        int alarms = 0;
        for (int trial = 0; trial < kTrials; ++trial) {
            monitor.reset();
            uint64_t seed = 0x123456789ABCDEFULL + i * 100003ULL +
                            static_cast<uint64_t>(trial) * 7919ULL;
            for (int step = 0; step < kSteps; ++step) {
                const bool breach = next_unit(seed) < null_p;
                monitor.observe(id, breach);
                if (monitor.alarm(id)) {
                    CHECK(monitor.e_value(id) >= threshold,
                          "peek: alarm only above the Ville threshold");
                    ++alarms;
                    break;
                }
            }
        }
        // Ville: P(ever alarm) <= alpha_i = total_alpha / 8. The fixed seed
        // makes this bound deterministic; one alarm of slack absorbs the
        // discrete-count rounding of 400 trials.
        const int bound = static_cast<int>(std::ceil(monitor.alpha(id) * kTrials));
        CHECK(alarms <= bound, "per-invariant false alarms <= alpha_i");
        total_alarms += static_cast<size_t>(alarms);
    }
    CHECK(total_alarms <= static_cast<size_t>(std::ceil(0.05 * kTrials)),
          "total false alarms <= alpha");
    return true;
}

} // namespace

int main() {
    /* Plan 15 canonical cut-wire mode.  The mutation harness
     * (scripts/verify/cutwire_mutation_cut.sh) rebuilds this binary with the
     * production guard disabled and runs exactly the keyed check below: a
     * detected mutation prints RED:<canonical-id> and exits 1 (the cut leg),
     * a surviving mutation exits 0.  The intact binary must exit 0 here. */
    if (const char* cut = std::getenv("CYBER_CUTWIRE_CUT")) {
        if (std::string(cut) == "CW_A12_LYAPUNOV_INCREASE") {
            LyapunovGovernor governor;
            ViabilityState outside = safe_state();
            outside.rss_mib = 260.0; /* leaves K: no safe-basin exemption */
            std::string why;
            const bool admitted = governor.admits(safe_state(), outside, &why);
            if (admitted || why.rfind("LYAPUNOV_INCREASE:", 0) != 0) {
                std::cout << "RED:CW_A12_LYAPUNOV_INCREASE:"
                          << (admitted ? "outside-K-increase-admitted"
                                       : "untyped-rejection:" + why)
                          << "\n";
                return 1;
            }
            std::cout << "CW_A12_LYAPUNOV_INCREASE: rejected with " << why << "\n";
            return 0;
        }
        std::cout << "NODATA:CW_CUT_UNKNOWN:" << cut << "\n";
        return 0;
    }

    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"witness_and_latch", test_witness_and_latch},
        {"existing_behaviour_preserved", test_existing_behaviour_preserved},
        {"per_invariant_terms", test_per_invariant_terms},
        {"witness_determinism", test_witness_determinism},
        {"thermal_reference_configurable", test_thermal_reference_configurable},
        {"alpha_budget", test_alpha_budget},
        {"forced_breach", test_forced_breach},
        {"nodata_is_not_an_observation", test_nodata_is_not_an_observation},
        {"null_false_alarm_betting",
         []() { return test_null_false_alarm(EProcessMode::kBetting); }},
        {"null_false_alarm_hoeffding",
         []() { return test_null_false_alarm(EProcessMode::kHoeffding); }},
    };
    for (const Case& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) {
            ++g_passed;
        }
    }
    std::cout << "tests_passed=" << g_passed << " tests_failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
