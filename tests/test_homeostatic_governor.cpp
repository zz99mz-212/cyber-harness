#include "cyber/dual_supervisor.hpp"
#include "cyber/homeostatic_governor.hpp"

#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <new>
#include <string>
#include <vector>

namespace {
std::atomic<std::size_t> g_alloc_count{0};
std::atomic<bool>        g_count_allocs{false};
} // namespace

void* operator new(std::size_t n) {
    if (g_count_allocs.load(std::memory_order_relaxed)) {
        g_alloc_count.fetch_add(1, std::memory_order_relaxed);
    }
    if (void* p = std::malloc(n == 0 ? 1 : n)) return p;
    throw std::bad_alloc();
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

namespace {

using namespace cyber::control;
using namespace cyber::runtime;

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "        \
                      << (msg) << "\n";                                           \
            return false;                                                         \
        }                                                                         \
    } while (0)

void run_test(const char* name, bool (*fn)()) {
    if (fn()) {
        std::cout << "[PASS] " << name << "\n";
        ++g_passed;
    } else {
        std::cout << "[FAIL] " << name << "\n";
        ++g_failed;
    }
}

MeasurementReceiptSet valid_gate() {
    return MeasurementReceiptSet{
        "sha256:noise-floor-abc",
        "sha256:loop-delay-def",
        "sha256:sat-frac-ghi",
        "sha256:baseline-traj-jkl",
    };
}

ViabilitySample healthy_sample() {
    return ViabilitySample{10.0, 20.0, 0.001, 0.25, 5.0, 100.0};
}

struct EnvGuard {
    const char* name;
    explicit EnvGuard(const char* n, const char* v) : name(n) {
        if (v != nullptr) ::setenv(name, v, 1);
        else ::unsetenv(name);
    }
    ~EnvGuard() { ::unsetenv(name); }
};

bool test_viability_box_and_nodata() {
    ViabilityLimits lim;
    const ViabilitySample ok = healthy_sample();
    CHECK(check_viability(lim, ok).inside(), "healthy sample must be inside");

    ViabilitySample breach = ok;
    breach.p95_latency = lim.p95_latency_max + 1.0;
    const auto bv = check_viability(lim, breach);
    CHECK(bv.status == ViabilityStatus::Breach, "latency > max must breach");
    CHECK(bv.axis == "p95_latency", "breach axis name");
    CHECK(bv.reason == "RED:viability-breach:p95_latency", "breach typed reason");

    ViabilitySample inf_breach = ok;
    inf_breach.wal_lag = std::numeric_limits<double>::infinity();
    const auto ibv = check_viability(lim, inf_breach);
    CHECK(ibv.status == ViabilityStatus::Breach && ibv.axis == "wal_lag",
          "+inf axis must breach");

    ViabilitySample missing = ok;
    missing.error_rate = std::numeric_limits<double>::quiet_NaN();
    const auto mv = check_viability(lim, missing);
    CHECK(mv.status == ViabilityStatus::NoData, "NaN axis must be NoData");
    CHECK(mv.axis == "error_rate", "missing axis name");
    CHECK(mv.reason == "NODATA:viability-missing:error_rate", "missing typed reason");
    return true;
}

bool test_measurement_gate_canonical_csv() {
    CHECK(kMeasurementGateItems.size() == 4, "four canonical items");
    MeasurementReceiptSet empty{};
    const auto v_empty = evaluate_measurement_gate(empty);
    CHECK(!v_empty.tuning_enabled, "empty gate disables tuning");
    CHECK(v_empty.missing.size() == 4, "all four reported missing");
    CHECK(v_empty.reason ==
              "NODATA:measurement-gate-missing:noise_floor,loop_delay,saturation_fraction,baseline_trajectory",
          "canonical CSV order");

    MeasurementReceiptSet partial = valid_gate();
    partial.loop_delay.clear();
    partial.baseline_trajectory = "NODATA:missing-run";
    const auto v_partial = evaluate_measurement_gate(partial);
    CHECK(!v_partial.tuning_enabled, "NODATA digest must fail gate");
    CHECK(v_partial.reason ==
              "NODATA:measurement-gate-missing:loop_delay,baseline_trajectory",
          "missing + NODATA items reported canonically");

    const auto v_ok = evaluate_measurement_gate(valid_gate());
    CHECK(v_ok.tuning_enabled && v_ok.missing.empty() && v_ok.reason.empty(),
          "complete gate enables tuning");
    return true;
}

bool test_cw_35_12_pre_tuning_gate_block_and_differential() {
    PiConfig cfg;
    cfg.u_base = 10.0;
    cfg.kp = 0.5;
    cfg.ki = 0.1;
    cfg.slew_max = 4.0;
    FastPiController ctrl(cfg);

    /* Without receipts: held at u_base, no integration. */
    const PiReceipt r_blocked = ctrl.step(0.0, 20.0, healthy_sample());
    CHECK(!r_blocked.applied, "blocked step must not apply");
    CHECK(r_blocked.u_applied == 10.0, "held at u_base");
    CHECK(ctrl.integral() == 0.0, "integrator frozen while gated");
    CHECK(r_blocked.reason.rfind("HOLD:measurement-gate:NODATA:", 0) == 0,
          "typed gate hold reason");

    /* Flip the knob ON: supply all four receipts -> output moves. */
    ctrl.set_measurement_receipts(valid_gate());
    const PiReceipt r_open = ctrl.step(0.0, 20.0, healthy_sample());
    CHECK(r_open.applied && r_open.reason == "ACCEPT:pi", "open gate enables PI");
    CHECK(r_open.u_applied == 14.0, "moved from 10.0 by slew_max=4.0");
    CHECK(ctrl.integral() != 0.0, "integrator accumulates once gate opens");
    CHECK(r_open.receipt_sha256.size() == 64, "SHA-256 receipt emitted");

    /* Determinism check: identical tick & inputs => identical SHA; different tick/input differs. */
    FastPiController ctrl2(cfg);
    (void)ctrl2.step(0.0, 20.0, healthy_sample()); /* align to tick 2 */
    ctrl2.set_measurement_receipts(valid_gate());
    const PiReceipt r_dup = ctrl2.step(0.0, 20.0, healthy_sample());
    const PiReceipt r_pert = FastPiController(cfg).step(0.0, 20.0, healthy_sample());
    CHECK(r_dup.tick == r_open.tick && r_dup.receipt_sha256 == r_open.receipt_sha256,
          "deterministic SHA");
    CHECK(r_pert.receipt_sha256 != r_open.receipt_sha256, "perturbed input changes SHA");
    return true;
}

bool test_cw_35_01_cutwire_freeze() {
    PiConfig cfg;
    cfg.u_base = 8.0;
    cfg.enabled = false;
    FastPiController disabled_ctrl(cfg);
    disabled_ctrl.set_measurement_receipts(valid_gate());
    const PiReceipt rf = disabled_ctrl.step(0.0, 50.0, healthy_sample());
    CHECK(rf.cut_wire && !rf.applied && rf.reason == "FROZEN:cutwire",
          "enabled=false triggers FROZEN:cutwire");
    CHECK(rf.u_applied == 8.0, "frozen output stays at u_base");

    PiConfig on_cfg;
    on_cfg.u_base = 8.0;
    FastPiController env_ctrl(on_cfg);
    env_ctrl.set_measurement_receipts(valid_gate());
    {
        EnvGuard guard("CYBER_HOMEOSTASIS_FROZEN", "1");
        const PiReceipt re = env_ctrl.step(0.0, 50.0, healthy_sample());
        CHECK(re.cut_wire && !re.applied && re.reason == "FROZEN:cutwire",
              "env var triggers FROZEN:cutwire");
        CHECK(re.u_applied == 8.0, "env-frozen output stays at u_base");
    }
    const PiReceipt ra = env_ctrl.step(0.0, 50.0, healthy_sample());
    CHECK(!ra.cut_wire && ra.applied && ra.reason == "ACCEPT:pi" && ra.u_applied > 8.0,
          "clearing env var restores actuation");
    return true;
}

bool test_l1_safety_invariants_and_anti_windup() {
    PiConfig cfg;
    cfg.u_min = 0.0;
    cfg.u_max = 20.0;
    cfg.u_base = 10.0;
    cfg.slew_max = 3.0;
    cfg.kp = 1.0;
    cfg.ki = 0.5;
    cfg.deadband = 0.2;
    cfg.integral_min = -5.0;
    cfg.integral_max = 5.0;
    cfg.tracking_time_constant = 1.0; /* back-calculation */
    FastPiController pi(cfg);
    pi.set_measurement_receipts(valid_gate());

    /* Deadband hold. */
    const PiReceipt r_db = pi.step(10.0, 10.1, healthy_sample());
    CHECK(r_db.deadband_hold && !r_db.applied && r_db.reason == "HOLD:deadband",
          "inside deadband holds");

    /* Non-finite signal refused. */
    const PiReceipt r_nan =
        pi.step(std::numeric_limits<double>::quiet_NaN(), 10.0, healthy_sample());
    CHECK(!r_nan.applied && r_nan.reason == "REFUSE:non-finite-signal",
          "NaN measurement refused");

    /* Saturated drive exercises back-calculation anti-windup and slew limit. */
    double prev = pi.output();
    for (int i = 0; i < 10; ++i) {
        const PiReceipt r = pi.step(0.0, 100.0, healthy_sample());
        CHECK(r.u_applied >= cfg.u_min && r.u_applied <= cfg.u_max, "bounded output");
        CHECK(std::abs(r.u_applied - prev) <= cfg.slew_max + 1e-12, "slew invariant");
        CHECK(r.integral >= cfg.integral_min && r.integral <= cfg.integral_max,
              "integral clamp invariant");
        CHECK(r.saturated, "large error saturates");
        prev = r.u_applied;
    }

    /* Viability breach brakes toward u_base within slew_max. */
    ViabilitySample bad = healthy_sample();
    bad.cpu_fraction = 0.99;
    const PiReceipt r_brake = pi.step(0.0, 100.0, bad);
    CHECK(!r_brake.applied && r_brake.reason == "REFUSE:viability-breach:cpu_fraction",
          "viability breach refused");
    CHECK(r_brake.u_applied < prev && std::abs(r_brake.u_applied - prev) <= cfg.slew_max + 1e-12,
          "slew-limited brake toward u_base");

    /* Conditional integration mode (Tt <= 0) stops integrating when saturated high. */
    PiConfig ci_cfg = cfg;
    ci_cfg.tracking_time_constant = 0.0;
    FastPiController ci(ci_cfg);
    ci.set_measurement_receipts(valid_gate());
    const PiReceipt ci_r = ci.step(0.0, 100.0, healthy_sample());
    CHECK(ci_r.saturated && ci_r.integral == 0.0,
          "conditional integration freezes integrator while saturated high");
    return true;
}

bool test_cw_35_13_oscillation_trip_and_rearm() {
    PiConfig cfg;
    cfg.u_min = 0.0;
    cfg.u_max = 64.0;
    cfg.u_base = 32.0;
    cfg.kp = 1.0;
    cfg.ki = 0.0;
    cfg.slew_max = 10.0;
    cfg.oscillation_window = 20;
    cfg.oscillation_trip_threshold = 4;
    FastPiController pi(cfg);
    pi.set_measurement_receipts(valid_gate());

    bool tripped = false;
    for (int i = 0; i < 12; ++i) {
        const double measured = (i % 2 == 0) ? 10.0 : 54.0;
        const PiReceipt r = pi.step(measured, 32.0, healthy_sample());
        if (r.cut_wire && r.reason == "CUTWIRE:oscillation-trip") {
            tripped = true;
            break;
        }
    }
    CHECK(tripped && pi.cut_wire_tripped(), "adversarial oscillation must trip cut-wire");

    /* Subsequent tick remains cut-wired. */
    const PiReceipt after = pi.step(30.0, 32.0, healthy_sample());
    CHECK(after.cut_wire && !after.applied && after.reason == "CUTWIRE:oscillation-trip",
          "tripped cut-wire persists");

    /* Re-arm refused without passing measurement gate. */
    CHECK(!pi.clear_cut_wire(MeasurementReceiptSet{}), "missing gate blocks re-arm");
    CHECK(pi.cut_wire_tripped(), "still tripped");

    /* Re-arm succeeds with passing gate. */
    CHECK(pi.clear_cut_wire(valid_gate()), "passing gate re-arms");
    CHECK(!pi.cut_wire_tripped(), "cut-wire cleared");
    const PiReceipt resumed = pi.step(20.0, 32.0, healthy_sample());
    CHECK(!resumed.cut_wire && resumed.applied, "resumed PI actuates");
    return true;
}

bool test_l2_bandit_validation_and_cw_35_14_clucb_floor() {
    std::vector<Preset> all_unval{{"u1", 0.2, 0.01, false}};
    ConservativePresetBandit empty_b(all_unval);
    CHECK(empty_b.preset_count() == 1, "preset_count tracks declared arms");
    const auto none_sel = empty_b.select();
    CHECK(!none_sel.ok && none_sel.reason == "NODATA:no-validated-preset",
          "no validated presets returns NODATA");

    std::vector<Preset> presets{
        {"base", 0.5, 0.05, true},
        {"fast", 0.8, 0.10, true},
        {"rogue", 2.0, 0.90, false},
    };
    BanditConfig bcfg;
    bcfg.baseline_id = "base";
    bcfg.safety_epsilon = 0.05;
    ConservativePresetBandit bandit(presets, bcfg);
    CHECK(bandit.preset_count() == 3, "preset_count == arms_.size()");

    /* Unvalidated and unknown refusals. */
    const auto bad_u = bandit.select_preset("rogue");
    CHECK(!bad_u.ok && bad_u.reason == "REFUSE:unvalidated-preset:rogue",
          "unvalidated preset refused");
    const auto bad_k = bandit.select_preset("ghost");
    CHECK(!bad_k.ok && bad_k.reason == "REFUSE:unknown-preset:ghost",
          "unknown preset refused");
    std::string ref;
    CHECK(!bandit.record_reward("rogue", 10.0, &ref) &&
              ref == "REFUSE:unvalidated-preset:rogue",
          "reward on unvalidated refused");
    CHECK(!bandit.record_reward("base", std::numeric_limits<double>::quiet_NaN(), &ref),
          "non-finite reward refused");
    CHECK(std::isnan(bandit.mean_reward("base")), "unpulled mean is NaN");

    /* Establish baseline reward = 1.0 over 4 pulls; then fast crashes (-5.0)
     * -> nonstationarity drives cumulative reward below (1 - eps) * baseline_mean * total_pulls. */
    for (int i = 0; i < 4; ++i) CHECK(bandit.record_reward("base", 1.0), "base reward");
    CHECK(bandit.record_reward("fast", -5.0), "fast crash reward");
    const auto floor_sel = bandit.select();
    CHECK(floor_sel.ok && floor_sel.preset_id == "base" &&
              floor_sel.reason == "CONSERVATIVE:baseline-floor",
          "CW_35_14 CLUCB safety floor forces baseline");

    /* Differential: recover cumulative reward above floor -> releases baseline lock. */
    CHECK(bandit.record_reward("fast", 20.0), "fast recovery reward");
    const auto rec_sel = bandit.select();
    CHECK(rec_sel.ok && rec_sel.reason != "CONSERVATIVE:baseline-floor" &&
              rec_sel.preset_id == "fast",
          "recovered arm beats baseline under UCB1");
    return true;
}

bool test_l3_qd_zero_authority_and_governor_facade() {
    QualityDiversityArchive archive(4);
    QdProposal p1;
    p1.id = "qd-low";
    p1.kp = 0.4;
    p1.ki = 0.04;
    p1.behavior_descriptor = {0.2, 0.2};
    p1.fitness = 1.0;
    CHECK(!p1.production_authorized(), "L3 proposal never production authorized");
    CHECK(p1.authority == ProposalAuthority::None, "L3 static authority NONE");

    CHECK(archive.add_candidate(p1), "first candidate stored");
    QdProposal p1_worse = p1;
    p1_worse.id = "qd-worse";
    p1_worse.fitness = 0.5;
    CHECK(!archive.add_candidate(p1_worse), "worse fitness rejected");
    QdProposal p1_better = p1;
    p1_better.id = "qd-better";
    p1_better.kp = 1.2;
    p1_better.ki = 0.2;
    p1_better.fitness = 2.5;
    CHECK(archive.add_candidate(p1_better), "better fitness replaces cell elite");

    QdProposal p_nan = p1;
    p_nan.fitness = std::numeric_limits<double>::quiet_NaN();
    CHECK(!archive.add_candidate(p_nan), "NaN fitness rejected");

    const QdProposal m1 = archive.mutate(p1_better, 12345ULL, "child-a");
    const QdProposal m2 = archive.mutate(p1_better, 12345ULL, "child-a");
    const QdProposal m3 = archive.mutate(p1_better, 99999ULL, "child-b");
    CHECK(m1.authority == ProposalAuthority::None && !m1.production_authorized(),
          "mutated child keeps authority NONE");
    CHECK(m1.kp == m2.kp && m1.behavior_descriptor == m2.behavior_descriptor,
          "deterministic mutation per seed");
    CHECK(m1.kp != m3.kp || m1.behavior_descriptor != m3.behavior_descriptor,
          "different seeds mutate differently");

    const Preset unval = preset_from_qd_proposal(m1, false);
    const Preset val = preset_from_qd_proposal(p1_better, true);
    CHECK(!unval.validated && val.validated, "bridge respects independent judge flag");

    /* Facade test: forged unvalidated selection refused; valid validated applied. */
    PiConfig pcfg;
    pcfg.u_base = 8.0;
    pcfg.slew_max = 10.0;
    FastPiController fast(pcfg);
    fast.set_measurement_receipts(valid_gate());
    ConservativePresetBandit bandit({{"base", 0.2, 0.01, true}, unval, val});
    HomeostaticGovernor gov(fast, bandit, archive);

    CHECK(gov.qd_best().has_value() && gov.qd_best()->id == "qd-better",
          "qd_best returns top elite");
    BanditSelection forged{true, unval.id, 999.0, ""};
    CHECK(!gov.apply_selected_preset(forged), "forged unvalidated selection refused");

    const double base_kp = gov.fast().config().kp;
    BanditSelection ok_sel{true, val.id, 1.0, ""};
    CHECK(gov.apply_selected_preset(ok_sel), "validated selection applied");
    CHECK(gov.fast().config().kp == val.kp && gov.fast().config().kp != base_kp,
          "gains moved differentially");
    const PiReceipt r = gov.tick(5.0, 10.0, healthy_sample());
    CHECK(r.applied && r.u_applied > 8.0, "L1 tick actuates with applied L2 preset");
    return true;
}

FullMeasurementReceiptSet valid_9point_gate() {
    return FullMeasurementReceiptSet{
        "sha256:1-sensor-cal",
        "sha256:2-baseline-traj",
        "sha256:3-actuator-step",
        "sha256:4-loop-delay",
        "sha256:5-sat-frac",
        "sha256:6-judge-indep",
        "sha256:7-signed-box",
        "sha256:8-cut-wire",
        "sha256:9-det-replay",
    };
}

bool test_cbf_qp_nan_inf_fail_closed_and_zero_alloc() {
    CbfQpShield shield;
    std::array<double, kCbfMaxDim> u_nom{0.2, 0.3, -0.1, 0.4, 0, 0, 0, 0};
    std::array<double, kCbfMaxDim> u_min{-1.0, -1.0, -1.0, -1.0, 0, 0, 0, 0};
    std::array<double, kCbfMaxDim> u_max{1.0, 1.0, 1.0, 1.0, 0, 0, 0, 0};
    std::array<double, kCbfMaxDim> slew{0.5, 0.5, 0.5, 0.5, 0, 0, 0, 0};
    std::array<double, kCbfMaxDim> prev{0.0, 0.0, 0.0, 0.0, 0, 0, 0, 0};
    std::array<double, kCbfMaxDim> anchor{0.0, 0.1, 0.0, 0.0, 0, 0, 0, 0};

    std::array<CbfBarrierConstraint, 2> barriers{};
    barriers[0].g = {1.0, 1.0, 0.0, 0.0, 0, 0, 0, 0};
    barriers[0].rhs = 0.6;
    barriers[0].h_value = 0.2;
    barriers[1].g = {0.0, 0.0, 1.0, 1.0, 0, 0, 0, 0};
    barriers[1].rhs = 0.5;
    barriers[1].h_value = 0.2;

    /* Benign pass-through. */
    const auto ok_res = shield.filter(u_nom, 4, u_min, u_max, slew, prev, anchor,
                                      barriers.data(), barriers.size());
    CHECK(!ok_res.hard_refusal && !ok_res.nan_rejected && ok_res.qp_converged,
          "benign nominal passes CBF-QP");
    CHECK(std::abs(ok_res.u_safe[0] - 0.2) < 1e-12 &&
              std::abs(ok_res.u_safe[1] - 0.3) < 1e-12,
          "benign nominal unchanged");

    /* Differential: violate barrier halfspace -> cyclic projection satisfies g.u <= rhs. */
    auto viol_nom = u_nom;
    viol_nom[0] = 0.5;
    viol_nom[1] = 0.5;
    const auto proj_res = shield.filter(viol_nom, 4, u_min, u_max, slew, prev, anchor,
                                        barriers.data(), barriers.size());
    CHECK(!proj_res.hard_refusal && proj_res.qp_converged, "barrier projection converges");
    CHECK((proj_res.active_barrier_mask & 1u) != 0, "barrier 0 activated");
    CHECK(proj_res.u_safe[0] + proj_res.u_safe[1] <= 0.6 + 1e-7,
          "projected output satisfies halfspace");
    CHECK(proj_res.intervention_norm > 0.1, "nonzero intervention norm");

    /* Barrier breach (h < 0) -> hard refusal to safe anchor. */
    auto breach_b = barriers;
    breach_b[1].h_value = -0.01;
    const auto br_res = shield.filter(u_nom, 4, u_min, u_max, slew, prev, anchor,
                                      breach_b.data(), breach_b.size());
    CHECK(br_res.hard_refusal && br_res.used_fallback &&
              std::string(br_res.reason) == "RED:cbf-qp-barrier-breach",
          "negative h triggers hard refusal");
    CHECK(std::abs(br_res.u_safe[1] - anchor[1]) < 1e-12, "brakes to safe anchor");

    /* Differential NaN/Inf rejection across control, prev_u, barrier g/rhs/h. */
    const double qnan = std::numeric_limits<double>::quiet_NaN();
    const double pinf = std::numeric_limits<double>::infinity();
    const double ninf = -pinf;
    for (double bad_val : {qnan, pinf, ninf}) {
        auto bad_nom = u_nom;
        bad_nom[2] = bad_val;
        const auto r1 = shield.filter(bad_nom, 4, u_min, u_max, slew, prev, anchor,
                                      barriers.data(), barriers.size());
        CHECK(r1.nan_rejected && r1.hard_refusal && std::string(r1.reason) == "RED:cbf-qp-nan",
              "non-finite u_nom rejected");
        for (std::size_t j = 0; j < 4; ++j) CHECK(std::isfinite(r1.u_safe[j]), "safe anchor finite");

        auto bad_prev = prev;
        bad_prev[0] = bad_val;
        const auto r2 = shield.filter(u_nom, 4, u_min, u_max, slew, bad_prev, anchor,
                                      barriers.data(), barriers.size());
        CHECK(r2.nan_rejected && r2.hard_refusal, "non-finite prev_u rejected");

        auto bad_b = barriers;
        bad_b[0].h_value = bad_val;
        const auto r3 = shield.filter(u_nom, 4, u_min, u_max, slew, prev, anchor,
                                      bad_b.data(), bad_b.size());
        CHECK(r3.nan_rejected && r3.hard_refusal, "non-finite barrier h rejected");

        bad_b = barriers;
        bad_b[0].g[1] = bad_val;
        const auto r4 = shield.filter(u_nom, 4, u_min, u_max, slew, prev, anchor,
                                      bad_b.data(), bad_b.size());
        CHECK(r4.nan_rejected && r4.hard_refusal, "non-finite barrier g rejected");

        bad_b = barriers;
        bad_b[1].rhs = bad_val;
        const auto r5 = shield.filter(u_nom, 4, u_min, u_max, slew, prev, anchor,
                                      bad_b.data(), bad_b.size());
        CHECK(r5.nan_rejected && r5.hard_refusal, "non-finite barrier rhs rejected");
    }

    /* Zero-heap-alloc runtime verification for fast-path core primitives. */
    WelfordScaler ws(8);
    FloquetConfig fcfg;
    fcfg.state_dim = 2;
    fcfg.window = 16;
    FloquetMonodromyDetector flq(fcfg);
    g_alloc_count.store(0, std::memory_order_relaxed);
    g_count_allocs.store(true, std::memory_order_relaxed);
    for (int i = 0; i < 20; ++i) {
        (void)shield.filter(viol_nom, 4, u_min, u_max, slew, prev, anchor,
                            barriers.data(), barriers.size());
        (void)ws.update(static_cast<double>(i) * 0.1);
        (void)flq.push_pair(static_cast<double>(i) * 0.1, -static_cast<double>(i) * 0.05);
    }
    g_count_allocs.store(false, std::memory_order_relaxed);
    CHECK(g_alloc_count.load() == 0, "CBF-QP + Welford + Floquet must perform 0 heap allocs");
    return true;
}

bool test_welford_warmup_and_dual_step_clamp() {
    WelfordScaler ws(8);
    for (int i = 0; i < 7; ++i) {
        CHECK(ws.update(static_cast<double>(i * 2)), "finite sample accepted");
        CHECK(!ws.warmed_up(), "still warming up before 8th sample");
        CHECK(ws.normalize(10.0) == 0.0, "normalize frozen during warmup");
        CHECK(ws.adaptive_scale() == 1.0, "adaptive scale frozen during warmup");
    }
    /* Non-finite sample rejected without corrupting state. */
    CHECK(!ws.update(std::numeric_limits<double>::quiet_NaN()), "NaN rejected");
    CHECK(!ws.update(std::numeric_limits<double>::infinity()), "Inf rejected");
    CHECK(ws.count() == 7, "rejected samples do not advance count");

    CHECK(ws.update(14.0), "8th sample completes warmup");
    CHECK(ws.warmed_up(), "warmed up after 8 samples");
    CHECK(std::abs(ws.mean() - 7.0) < 1e-12, "exact Welford mean");
    CHECK(ws.stddev() > 4.0, "nonzero Welford stddev");
    CHECK(ws.normalize(14.0) > 1.0, "post-warmup normalize yields positive z-score");
    CHECK(ws.adaptive_scale() < 0.3, "post-warmup adaptive scale moves with stddev");

    /* Differential in FastPiController: enable_welford_scaling=true vs false. */
    PiConfig cfg_w;
    cfg_w.u_base = 10.0;
    cfg_w.u_min = 0.0;
    cfg_w.u_max = 100.0;
    cfg_w.kp = 1.0;
    cfg_w.ki = 0.0;
    cfg_w.slew_max = 50.0;
    cfg_w.enable_welford_scaling = true;
    cfg_w.welford_warmup_samples = 4;
    cfg_w.enable_floquet_watchdog = false;
    cfg_w.oscillation_trip_threshold = 0;

    PiConfig cfg_raw = cfg_w;
    cfg_raw.enable_welford_scaling = false;

    FastPiController ctrl_w(cfg_w), ctrl_raw(cfg_raw);
    ctrl_w.set_measurement_receipts(valid_gate());
    ctrl_raw.set_measurement_receipts(valid_gate());

    /* First 3 ticks (warmup): output identical to raw unscaled controller. */
    for (double meas : {0.0, 20.0, 0.0}) {
        const auto rw = ctrl_w.step(meas, 10.0, healthy_sample());
        const auto rr = ctrl_raw.step(meas, 10.0, healthy_sample());
        CHECK(std::abs(rw.u_applied - rr.u_applied) < 1e-12, "warmup freezes scaling");
    }
    /* After 4th sample (large variance): Welford-scaled controller moves differentially. */
    const auto rw4 = ctrl_w.step(20.0, 10.0, healthy_sample());
    const auto rr4 = ctrl_raw.step(20.0, 10.0, healthy_sample());
    CHECK(std::abs(rw4.u_applied - rr4.u_applied) > 1.0,
          "post-warmup Welford scaling differentiates output");

    /* Dual absolute/fractional control-step clamping. */
    const auto frac_bind = clamp_step_dual(2.0, 50.0, 0.0, 100.0, 10.0, 0.25, 1.0, 5.0);
    CHECK(frac_bind.clamped_frac && !frac_bind.clamped_abs, "fractional cap binds at small |u|");
    CHECK(std::abs(frac_bind.u_next - 2.5) < 1e-12, "du = 0.25 * 2.0 = 0.5");

    const auto abs_bind = clamp_step_dual(80.0, 100.0, 0.0, 100.0, 5.0, 0.25, 1.0, 5.0);
    CHECK(abs_bind.clamped_abs && !abs_bind.clamped_frac, "absolute cap binds at large |u|");
    CHECK(std::abs(abs_bind.u_next - 85.0) < 1e-12, "du = abs_slew_max = 5.0");

    const auto nan_c = clamp_step_dual(std::numeric_limits<double>::quiet_NaN(), 10.0,
                                       0.0, 100.0, 5.0, 0.25, 1.0, 12.0);
    CHECK(nan_c.nan_rejected && nan_c.u_next == 12.0, "NaN fails closed to fallback anchor");
    return true;
}

bool test_floquet_monodromy_differential() {
    /* Out-of-bounds parameter rejection. */
    FloquetConfig bad_d;
    bad_d.state_dim = 17;
    FloquetMonodromyDetector bad_det(bad_d);
    CHECK(!bad_det.config_valid(), "d > 16 rejected");
    double zero_state[1] = {0.0};
    CHECK(std::string(bad_det.push(zero_state, 1).reason) == "NODATA:floquet-out-of-bounds",
          "out-of-bounds push returns typed NODATA");

    FloquetConfig bad_w;
    bad_w.window = 65;
    CHECK(!FloquetMonodromyDetector(bad_w).config_valid(), "W > 64 rejected");

    /* 1. Planted 2-cycle: M_3 = -I => |mu + 1| < delta => FLOQUET_OSCILLATION_TRIP. */
    FloquetConfig cfg2;
    cfg2.state_dim = 2;
    cfg2.window = 24;
    cfg2.consec_required = 3;
    FloquetMonodromyDetector det_flip(cfg2);
    bool flip_tripped = false;
    for (int t = 0; t < 16; ++t) {
        const double s = (t % 2 == 0) ? 2.0 : -2.0;
        const auto v = det_flip.push_pair(s, -0.5 * s);
        if (v.trip && std::string(v.flag) == "FLOQUET_OSCILLATION_TRIP" && v.flip_detected) {
            flip_tripped = true;
            break;
        }
    }
    CHECK(flip_tripped && det_flip.tripped(), "planted 2-cycle trips FLOQUET_OSCILLATION_TRIP");

    /* 2. Planted diverging trajectory: rho(M_T) > 1 + delta, lyapunov > 0. */
    FloquetMonodromyDetector det_div(cfg2);
    bool div_tripped = false;
    for (int t = 0; t < 16; ++t) {
        const double g = std::pow(1.25, static_cast<double>(t));
        const auto v = det_div.push_pair(0.5 * g, 0.3 * g);
        if (v.trip && v.instability_detected && v.spectral_radius > 1.05 &&
            v.lyapunov_exponent > 0.0) {
            div_tripped = true;
            break;
        }
    }
    CHECK(div_tripped, "diverging trajectory trips Floquet instability");

    /* 3. Planted Neimark-Sacker torus drift (unit-circle complex conjugate pair). */
    FloquetMonodromyDetector det_ns(cfg2);
    bool ns_tripped = false;
    for (int t = 0; t < 20; ++t) {
        const double theta = 0.7 * static_cast<double>(t);
        const auto v = det_ns.push_pair(std::cos(theta), std::sin(theta));
        if (v.trip && v.neimark_sacker) {
            ns_tripped = true;
            break;
        }
    }
    CHECK(ns_tripped, "Neimark-Sacker drift trips Floquet detector");

    /* 4. Differential: benign convergent trajectory MUST NOT trip. */
    FloquetMonodromyDetector det_conv(cfg2);
    for (int t = 0; t < 24; ++t) {
        const double d = std::pow(0.5, static_cast<double>(t));
        const auto v = det_conv.push_pair(2.0 * d, -1.0 * d);
        CHECK(!v.trip, "benign convergent trajectory never trips Floquet");
    }
    CHECK(!det_conv.tripped(), "convergent detector stays clear");

    /* 5. Differential: damped oscillation (-0.5)^t MUST NOT trip. */
    FloquetMonodromyDetector det_damp(cfg2);
    for (int t = 0; t < 24; ++t) {
        const double d = std::pow(-0.5, static_cast<double>(t));
        const auto v = det_damp.push_pair(2.0 * d, -1.0 * d);
        CHECK(!v.trip, "damped oscillation never trips Floquet");
    }

    /* 6. Constant non-zero steady state MUST NOT trip. */
    FloquetMonodromyDetector det_flat(cfg2);
    for (int t = 0; t < 20; ++t) {
        CHECK(!det_flat.push_pair(5.0, 5.0).trip, "flat steady state never trips");
    }

    /* 7. 3-D Hessenberg+Francis QR solver: diverging vs converging. */
    FloquetConfig cfg3;
    cfg3.state_dim = 3;
    cfg3.window = 24;
    cfg3.consec_required = 3;
    FloquetMonodromyDetector det3_div(cfg3), det3_conv(cfg3);
    bool div3_tripped = false;
    for (int t = 0; t < 18; ++t) {
        const double g = std::pow(1.2, static_cast<double>(t));
        const double c = std::pow(0.5, static_cast<double>(t));
        const double sd[3] = {g, 0.7 * g, -0.4 * g};
        const double sc[3] = {c, 0.7 * c, -0.4 * c};
        if (det3_div.push(sd, 3).trip) div3_tripped = true;
        CHECK(!det3_conv.push(sc, 3).trip, "3-D convergent trajectory never trips");
    }
    CHECK(div3_tripped, "3-D diverging trajectory trips Floquet");

    /* 8. Integration inside FastPiController (sign-flip disabled -> Floquet trips). */
    PiConfig pcfg;
    pcfg.u_base = 32.0;
    pcfg.u_min = 0.0;
    pcfg.u_max = 64.0;
    pcfg.kp = 1.0;
    pcfg.ki = 0.0;
    pcfg.slew_max = 10.0;
    pcfg.oscillation_trip_threshold = 0;
    pcfg.enable_floquet_watchdog = true;
    pcfg.floquet.state_dim = 2;
    pcfg.floquet.window = 24;
    pcfg.floquet.consec_required = 3;
    FastPiController pi(pcfg);
    pi.set_measurement_receipts(valid_gate());
    bool pi_floquet_tripped = false;
    for (int i = 0; i < 20; ++i) {
        const double meas = (i % 2 == 0) ? 10.0 : 54.0;
        const auto r = pi.step(meas, 32.0, healthy_sample());
        if (r.floquet_trip && r.cut_wire && r.reason == "CUTWIRE:FLOQUET_OSCILLATION_TRIP") {
            pi_floquet_tripped = true;
            break;
        }
    }
    CHECK(pi_floquet_tripped, "FastPiController trips CUTWIRE:FLOQUET_OSCILLATION_TRIP");
    return true;
}

bool test_full_9point_measurement_gate_every_single_knob() {
    CHECK(kFullMeasurementGateItems.size() == 9, "nine canonical gate items");
    const FullMeasurementReceiptSet all = valid_9point_gate();
    CHECK(evaluate_full_measurement_gate(all).tuning_enabled, "all 9 present opens gate");

    PiConfig cfg;
    cfg.u_base = 10.0;
    cfg.kp = 0.5;
    cfg.ki = 0.05;
    cfg.slew_max = 4.0;
    FastPiController open_ctrl(cfg);
    open_ctrl.set_full_measurement_receipts(all);
    CHECK(open_ctrl.using_full_9point_gate(), "using 9-point gate");
    const auto r_open = open_ctrl.step(0.0, 20.0, healthy_sample());
    CHECK(r_open.applied && r_open.u_applied > 10.0, "9-point complete enables PI");

    /* Flip each of the 9 items individually to "" and to "NODATA:..." -> must block! */
    std::string FullMeasurementReceiptSet::*fields[9] = {
        &FullMeasurementReceiptSet::sensor_calibration,
        &FullMeasurementReceiptSet::baseline_trajectory,
        &FullMeasurementReceiptSet::actuator_step_probe,
        &FullMeasurementReceiptSet::loop_delay,
        &FullMeasurementReceiptSet::saturation_fraction,
        &FullMeasurementReceiptSet::judge_independence,
        &FullMeasurementReceiptSet::signed_viability_box,
        &FullMeasurementReceiptSet::cut_wire_exercised,
        &FullMeasurementReceiptSet::deterministic_replay,
    };

    for (std::size_t i = 0; i < 9; ++i) {
        for (const char* bad : {"", "NODATA:unmeasured"}) {
            FullMeasurementReceiptSet broken = all;
            broken.*fields[i] = bad;
            const auto v = evaluate_full_measurement_gate(broken);
            CHECK(!v.tuning_enabled, "missing single gate item disables tuning");
            CHECK(v.missing.size() == 1 && v.missing[0] == kFullMeasurementGateItems[i],
                  "exact missing item named");
            FastPiController gated(cfg);
            gated.set_full_measurement_receipts(broken);
            const auto rg = gated.step(0.0, 20.0, healthy_sample());
            CHECK(!rg.applied && rg.u_applied == 10.0 &&
                      rg.reason.rfind("HOLD:measurement-gate:NODATA:", 0) == 0,
                  "controller refuses to tune when any 1 of 9 gates missing");
        }
    }
    return true;
}

bool test_snapshot_wal_json_roundtrip_and_tamper() {
    std::string json;
    std::string expected_sha;
    {
        PiConfig pcfg;
        pcfg.u_base = 8.0;
        pcfg.enable_welford_scaling = false;
        FastPiController fast(pcfg);
        fast.set_full_measurement_receipts(valid_9point_gate());
        ConservativePresetBandit bandit({
            {"base", 0.5, 0.05, true},
            {"fast", 0.9, 0.12, true},
            {"rogue", 2.0, 0.90, false},
        });
        CHECK(bandit.record_reward("base", 1.5), "record base reward");
        CHECK(bandit.record_reward("fast", 2.25), "record fast reward");
        QualityDiversityArchive qd(4);
        HomeostaticGovernor gov(std::move(fast), std::move(bandit), std::move(qd));
        CHECK(gov.apply_selected_preset({true, "fast", 2.25, ""}), "apply fast preset");
        const auto r = gov.tick(4.0, 12.0, healthy_sample());
        expected_sha = r.receipt_sha256;
        const HomeostasisSnapshot snap = gov.snapshot(7, "deadbeef01", "2026-12-21T21:00:00Z");
        json = snap.to_json();
    }

    /* Destroyed-object round-trip equivalence. */
    HomeostasisSnapshot loaded;
    std::string err;
    CHECK(HomeostasisSnapshot::from_json(json, loaded, &err), "valid snapshot parses");
    CHECK(loaded.cycle_id == 7 && loaded.head_sha == "deadbeef01", "cycle/head preserved");
    CHECK(loaded.preset_id == "fast" && loaded.gate_9point_complete, "preset/gate preserved");
    CHECK(loaded.receipt_sha256 == expected_sha, "receipt SHA preserved");
    CHECK(loaded.bandit_arms.size() == 3, "bandit arms round-tripped");

    ConservativePresetBandit restored({
        {"base", 0.5, 0.05, true},
        {"fast", 0.9, 0.12, true},
        {"rogue", 2.0, 0.90, false},
    });
    auto tampered_arms = loaded.bandit_arms;
    tampered_arms[2].pulls = 99;
    tampered_arms[2].cum_reward = 999.0;
    CHECK(restored.restore_state(tampered_arms), "restore accepts declared snapshot");
    CHECK(restored.pulls("fast") == 1 && std::abs(restored.mean_reward("fast") - 2.25) < 1e-12,
          "validated arm state restored");
    CHECK(restored.pulls("rogue") == 0, "unvalidated arm cannot self-promote via restore");

    /* Tamper / fail-closed rejection tests. */
    HomeostasisSnapshot dummy;
    CHECK(!HomeostasisSnapshot::from_json(json.substr(0, json.size() / 2), dummy, &err),
          "truncated JSON rejected");
    CHECK(!HomeostasisSnapshot::from_json(json + " trailing", dummy, &err),
          "trailing garbage rejected");
    std::string bad_num = json;
    const auto pos = bad_num.find("\"measured\":");
    CHECK(pos != std::string::npos, "measured field present");
    bad_num.replace(pos, 15, "\"measured\":NaN");
    CHECK(!HomeostasisSnapshot::from_json(bad_num, dummy, &err), "NaN token rejected");
    return true;
}

bool test_supervisor_6state_fsm_and_coresidency() {
    /* Exhaustive 6x6 transition table check matching nh-daemon-supervisor/src/lib.rs. */
    const std::array<SupervisorState, 6> all_states{
        SupervisorState::Idle,
        SupervisorState::Attaching,
        SupervisorState::Active,
        SupervisorState::Draining,
        SupervisorState::Halted,
        SupervisorState::Indexing,
    };
    CHECK(supervisor_allowed_edges().size() == 7, "7 declared allowed edges");

    for (auto from : all_states) {
        /* AnyToHalted invariant. */
        CHECK(is_valid_supervisor_transition(from, SupervisorState::Halted),
              "AnyToHalted must hold from every state");
        for (auto to : all_states) {
            const bool legal =
                (to == SupervisorState::Halted) ||
                (from == SupervisorState::Idle && to == SupervisorState::Attaching) ||
                (from == SupervisorState::Attaching && to == SupervisorState::Active) ||
                (from == SupervisorState::Attaching && to == SupervisorState::Indexing) ||
                (from == SupervisorState::Indexing && to == SupervisorState::Active) ||
                (from == SupervisorState::Active && to == SupervisorState::Draining) ||
                (from == SupervisorState::Draining && to == SupervisorState::Idle);
            CHECK(is_valid_supervisor_transition(from, to) == legal,
                  "transition table must match nh-daemon-supervisor exactly");
        }
    }

    SupervisorStateMachine fsm;
    CHECK(fsm.state() == SupervisorState::Idle, "initial state is Idle");
    /* Illegal jump Idle -> Active rejected with typed error. */
    const auto bad = fsm.transition_to(SupervisorState::Active);
    CHECK(!bad.ok && bad.error.has_value() &&
              bad.error->reason == "RED:illegal-supervisor-transition:Idle->Active",
          "illegal transition returns typed error");
    CHECK(fsm.state() == SupervisorState::Idle, "state unchanged on illegal transition");

    /* Valid lifecycle: Idle -> Attaching -> Indexing -> Active -> Draining -> Idle -> Halted. */
    CHECK(fsm.transition_to(SupervisorState::Attaching).ok, "Idle->Attaching");
    CHECK(fsm.transition_to(SupervisorState::Indexing).ok, "Attaching->Indexing");
    CHECK(fsm.transition_to(SupervisorState::Active).ok, "Indexing->Active");
    CHECK(fsm.transition_to(SupervisorState::Draining).ok, "Active->Draining");
    CHECK(fsm.transition_to(SupervisorState::Idle).ok, "Draining->Idle");
    CHECK(fsm.halt().ok && fsm.state() == SupervisorState::Halted, "AnyToHalted");
    CHECK(!fsm.transition_to(SupervisorState::Idle).ok, "Halted cannot resume to Idle");
    CHECK(fsm.transition_count() == 6, "transition counter matches successful edges");

    /* MemoryCoResidencyGovernor demote/restore/OOM-refusal. */
    constexpr uint64_t MiB = 1024ULL * 1024ULL;
    constexpr uint64_t GiB = 1024ULL * MiB;
    CoResidencyConfig ccfg;
    ccfg.daemon_budget_bytes = 250ULL * MiB;
    ccfg.total_budget_bytes = 16ULL * GiB;
    ccfg.normal_cache_cap_bytes = 192ULL * MiB;
    ccfg.demoted_cache_cap_bytes = 32ULL * MiB;
    ccfg.daemon_base_overhead_bytes = 48ULL * MiB;
    ccfg.safety_margin_bytes = 512ULL * MiB;

    MemoryCoResidencyGovernor gov(ccfg);
    CHECK(gov.current_cache_cap_bytes() == 192ULL * MiB, "starts at normal cap");
    CHECK(!gov.is_demoted(), "starts non-demoted");

    /* LLM loads -> dynamic demotion to 32 MiB. */
    const auto d_res = gov.update(LlmResidencyState::Resident, 80ULL * MiB, 8ULL * GiB);
    CHECK(d_res.demoted && d_res.allow_llm_load && !d_res.over_budget, "demotes cleanly");
    CHECK(d_res.effective_cache_cap_bytes == 32ULL * MiB, "demoted cap == 32 MiB");
    CHECK(std::string(d_res.reason) == "DEMOTE:llm-resident", "typed demote reason");
    CHECK(gov.demote_count() == 1, "demote counted once");

    /* LLM unloads -> restores normal cap (<= 250 - 48 = 202 MiB). */
    const auto d_rest = gov.update(LlmResidencyState::Unloaded, 80ULL * MiB, 0);
    CHECK(!d_rest.demoted && d_rest.effective_cache_cap_bytes == 192ULL * MiB,
          "restores normal cap on unload");
    CHECK(std::string(d_rest.reason) == "RESTORE:llm-unloaded", "typed restore reason");
    CHECK(gov.restore_count() == 1, "restore counted once");

    /* Pre-load admission refuses OOM-class LLM load. */
    const auto refuse = gov.can_load_llm(16ULL * GiB, 80ULL * MiB);
    CHECK(!refuse.allow_llm_load && refuse.over_budget &&
              std::string(refuse.reason) == "REFUSE:co-residency-oom",
          "pre-load check refuses over-budget LLM");
    const auto allow = gov.can_load_llm(8ULL * GiB, 80ULL * MiB);
    CHECK(allow.allow_llm_load && !allow.over_budget, "pre-load allows within-budget LLM");

    /* Daemon RSS exceeding 250 MiB forces cap=0 and over_budget=true. */
    const auto d_over = gov.update(LlmResidencyState::Unloaded, 260ULL * MiB, 0);
    CHECK(d_over.over_budget && d_over.effective_cache_cap_bytes == 0 && !d_over.allow_llm_load,
          "daemon over 250 MiB forces cap to 0");
    return true;
}

} // namespace

int main() {
    run_test("viability box and NaN nodata", test_viability_box_and_nodata);
    run_test("measurement gate canonical CSV", test_measurement_gate_canonical_csv);
    run_test("CW_35_12 pre-tuning gate block & differential",
             test_cw_35_12_pre_tuning_gate_block_and_differential);
    run_test("CW_35_01 cutwire freeze (config & env)", test_cw_35_01_cutwire_freeze);
    run_test("L1 safety invariants & anti-windup", test_l1_safety_invariants_and_anti_windup);
    run_test("CW_35_13 oscillation trip & re-arm", test_cw_35_13_oscillation_trip_and_rearm);
    run_test("L2 bandit validation & CW_35_14 CLUCB safety floor",
             test_l2_bandit_validation_and_cw_35_14_clucb_floor);
    run_test("L3 QD zero-authority & governor facade",
             test_l3_qd_zero_authority_and_governor_facade);
    run_test("CBF-QP NaN/Inf fail-closed & zero heap alloc",
             test_cbf_qp_nan_inf_fail_closed_and_zero_alloc);
    run_test("Welford warmup & dual abs/frac step clamp",
             test_welford_warmup_and_dual_step_clamp);
    run_test("Floquet monodromy oscillation differential",
             test_floquet_monodromy_differential);
    run_test("full 9-point measurement gate (all 9 knobs)",
             test_full_9point_measurement_gate_every_single_knob);
    run_test("HomeostasisSnapshot WAL JSON round-trip & tamper",
             test_snapshot_wal_json_roundtrip_and_tamper);
    run_test("6-state Supervisor FSM & MemoryCoResidencyGovernor",
             test_supervisor_6state_fsm_and_coresidency);

    std::cout << "test_homeostatic_governor: " << g_passed << " passed, "
              << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
