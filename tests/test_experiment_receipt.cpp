#include "cyber/benchmark_inventor.hpp"
#include "cyber/discovery.hpp"
#include "cyber/experiment_receipt.hpp"
#include "cyber/tournament.hpp"

#include <cmath>
#include <iostream>
#include <limits>
#include <string>

namespace {

using namespace cyber::experiment;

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

ExperimentReceipt make_valid_receipt() {
    ExperimentReceipt r;
    r.experiment_id = "exp:test-01";
    r.hypothesis = "new method beats baseline by >= 0.05";
    r.metric = "paired_score";
    r.direction = "maximize";
    r.decision_rule = "accept iff paired_score >= 0.05 and ci_lo > 0";
    r.baseline_id = "matched-control-base";
    r.seeds = {11ULL, 22ULL};
    r.kill_line = "effect < 0.05";
    r.retire_condition = RetireCondition::defaults().describe();
    r.verdict = ExperimentVerdict::Held;
    r.verdict_reason = "held";
    r.evidence_refs = {"artifact:sha256:abc"};
    ExperimentAblation a;
    a.id = "ablation-a";
    a.effect = -0.12;
    a.verdict = "KEPT";
    r.ablations.push_back(a);
    return r;
}

bool test_compiled_canaries() {
    CHECK(experiment_receipt_self_test_canaries(),
          "compiled experiment_receipt_self_test_canaries() must pass");
    return true;
}

bool test_seal_and_tamper_rejection() {
    ExperimentReceipt r = make_valid_receipt();
    seal_experiment_receipt(r);
    CHECK(validate_experiment_receipt(r).ok, "sealed receipt validates");

    /* Tampered payload SHA fails closed. */
    ExperimentReceipt bad_sha = r;
    bad_sha.payload_sha256[0] = (bad_sha.payload_sha256[0] == 'a') ? 'b' : 'a';
    const auto v_sha = validate_experiment_receipt(bad_sha);
    CHECK(!v_sha.ok && v_sha.reason == "RED:payload-sha-mismatch",
          "tampered payload SHA rejected");

    /* Missing matched control (empty and NODATA) fails closed. */
    ExperimentReceipt no_ctrl = r;
    no_ctrl.baseline_id.clear();
    const auto v_ctrl1 = validate_experiment_receipt(no_ctrl);
    CHECK(!v_ctrl1.ok && v_ctrl1.reason == "NODATA:matched-control-absent",
          "empty baseline rejected");

    ExperimentReceipt nodata_ctrl = r;
    nodata_ctrl.baseline_id = "NODATA:no-baseline";
    const auto v_ctrl2 = validate_experiment_receipt(nodata_ctrl);
    CHECK(!v_ctrl2.ok && v_ctrl2.reason == "NODATA:matched-control-absent",
          "NODATA baseline rejected");

    /* Post-hoc decision-rule drift (CW_35_06 / CW_38_04). */
    ExperimentReceipt drift = r;
    drift.decision_rule = "accept iff paired_score >= 0.0";
    const auto v_drift = validate_experiment_receipt(drift);
    CHECK(!v_drift.ok && v_drift.reason == "RED:preregistration-digest-mismatch",
          "post-hoc decision-rule drift rejected");

    /* Single-seed rejection (CW_38_05) even after re-sealing. */
    ExperimentReceipt one_seed = make_valid_receipt();
    one_seed.seeds = {42ULL};
    seal_experiment_receipt(one_seed);
    const auto v_seed = validate_experiment_receipt(one_seed);
    CHECK(!v_seed.ok && v_seed.reason == "RED:single-seed-insufficient",
          "single seed rejected even when sealed");

    /* Zero seeds with typed seeds_nodata remains valid. */
    ExperimentReceipt zero_seeds = make_valid_receipt();
    zero_seeds.seeds.clear();
    zero_seeds.seeds_nodata = "NODATA:no-seed-registry";
    seal_experiment_receipt(zero_seeds);
    CHECK(validate_experiment_receipt(zero_seeds).ok,
          "zero seeds with typed absence remains valid");

    /* Held without evidence refused. */
    ExperimentReceipt no_ev = make_valid_receipt();
    no_ev.evidence_refs.clear();
    seal_experiment_receipt(no_ev);
    const auto v_ev = validate_experiment_receipt(no_ev);
    CHECK(!v_ev.ok && v_ev.reason == "NODATA:verdict-without-evidence",
          "Held without evidence rejected");

    /* NoData without reason refused. */
    ExperimentReceipt no_reason = make_valid_receipt();
    no_reason.verdict = ExperimentVerdict::NoData;
    no_reason.verdict_reason.clear();
    seal_experiment_receipt(no_reason);
    const auto v_nr = validate_experiment_receipt(no_reason);
    CHECK(!v_nr.ok && v_nr.reason == "NODATA:verdict-reason-absent",
          "NoData without reason rejected");

    /* Retired without pre-registered condition refused. */
    ExperimentReceipt bad_ret = make_valid_receipt();
    bad_ret.retired = true;
    bad_ret.retire_reason = "RETIRED:manual";
    bad_ret.retire_condition = "NODATA:retire-policy-disabled";
    seal_experiment_receipt(bad_ret);
    const auto v_ret = validate_experiment_receipt(bad_ret);
    CHECK(!v_ret.ok && v_ret.reason == "RED:retired-without-pre-registered-condition",
          "retirement without pre-registered condition rejected");
    return true;
}

bool test_observe_retire_round() {
    RetireCondition pol;
    pol.max_rounds_without_improvement = 3;
    pol.min_effect = 0.05;
    pol.max_age_rounds = 10;
    pol.min_evidence = 2;
    pol.enabled = true;

    RetireState st;
    auto u1 = observe_retire_round(st, pol, 0.20);
    CHECK(u1.improved && !u1.retired_now && !u1.state.retired, "first finite improves");
    st = u1.state;

    auto u2 = observe_retire_round(st, pol, 0.22); /* < +0.05 */
    CHECK(!u2.improved && !u2.state.retired && u2.state.rounds_without_improvement == 1,
          "below min_effect increments counter");
    st = u2.state;

    /* Improvement resets counter. */
    auto u3 = observe_retire_round(st, pol, 0.40);
    CHECK(u3.improved && u3.state.rounds_without_improvement == 0,
          "improvement resets stagnation counter");
    st = u3.state;

    /* NaN effect is an observation, never an improvement. */
    auto u4 = observe_retire_round(st, pol, std::numeric_limits<double>::quiet_NaN());
    CHECK(!u4.improved && u4.state.rounds_without_improvement == 1, "NaN increments");
    st = u4.state;
    st = observe_retire_round(st, pol, 0.40).state;
    auto u6 = observe_retire_round(st, pol, 0.40);
    CHECK(u6.retired_now && u6.state.retired, "stagnation retires at threshold");
    CHECK(retire_state_token(u6.state).rfind("RETIRED:max-rounds-without-improvement:", 0) == 0,
          "typed retirement token");

    /* Disabled cut-wire never retires. */
    RetireState off_st;
    const RetireCondition off = RetireCondition::disabled();
    for (int i = 0; i < 20; ++i) {
        off_st = observe_retire_round(off_st, off, 0.1).state;
    }
    CHECK(!off_st.retired, "disabled policy never retires");
    return true;
}

bool test_boundary_fail_closed_gates() {
    /* 1. benchmark_inventor: empty matched_control_desc fails closed via receipt gate. */
    {
        cyber::cognitive::BenchmarkDataset data;
        for (int i = 0; i < 64; ++i) {
            const double x0 = 1.0 + 0.04 * static_cast<double>(i);
            const double x1 = 0.5 + 0.02 * static_cast<double>(i);
            const double noise = 0.05 * static_cast<double>((i % 3) - 1);
            data.calibration.push_back({{x0, x1}, 2.0 * x0 + 3.0 * x1 + noise, 100.0 + i});
            data.holdout.push_back({{x0, x1}, 2.0 * x0 + 3.0 * x1 - noise, 200.0 + i});
        }
        cyber::cognitive::InventedBenchmarkSpec spec;
        spec.discovery_id = "GATE-TEST";
        spec.claim_class = "MEASURED_CANDIDATE";
        spec.matched_control_desc = "calibrated null baseline (constant 7.5)";
        spec.preregistered_mde = 1.0;
        spec.preregistered_power = 0.80;
        spec.preregistered_n = 64;
        spec.kill_line_expr = "effect < 1.0";

        cyber::cognitive::BenchmarkCandidate cand;
        cand.predict = [](const cyber::cognitive::BenchmarkTrial& t) noexcept {
            return t.features.size() < 2 ? 0.0 : 2.0 * t.features[0] + 3.0 * t.features[1];
        };
        cand.matched_control = [](const cyber::cognitive::BenchmarkTrial&) noexcept {
            return 7.5;
        };
        const auto good = cyber::cognitive::invent_and_seal(spec, data, cand);
        CHECK(good.verdict == "BENCHMARK_SEALED",
              std::string("valid control seals, got ") + good.verdict);

        spec.matched_control_desc.clear();
        const auto bad = cyber::cognitive::invent_and_seal(spec, data, cand);
        CHECK(bad.verdict == "RED:experiment-receipt-invalid",
              std::string("empty matched_control_desc fails closed, got ") + bad.verdict);
    }

    /* 2. discovery: NODATA judge_plane fails closed even with operator_override. */
    {
        cyber::discovery::DiscoveryArchive arch;
        cyber::discovery::DiscoveryReceipt r;
        r.domain = "math";
        r.claim = "x = x";
        r.verdict = cyber::discovery::Verdict::Proven;
        r.producer_plane = "discovery/miner";
        r.judge_plane = "NODATA:no-judge";
        r.checks = 10;
        r.held_out = 5;
        r.certificate = "cert;step1";
        cyber::discovery::ArchiveCell cell{"math/gate", r.claim, 1.0, r.verdict};
        cyber::discovery::FabricationContext ctx;
        ctx.operator_override = true;
        ctx.override_reason = "forced";
        CHECK(!cyber::discovery::admit_judged(arch, cell, r, ctx),
              "NODATA judge_plane rejected fail-closed");
        CHECK(!arch.best("math/gate").has_value(), "rejected entry not archived");
    }

    /* 3. tournament: NODATA baseline id rejected fail-closed at archive & winner boundary. */
    {
        cyber::tour::TournamentConfig cfg;
        cfg.max_parallel = 1;
        cyber::tour::Tournament t(cfg);
        cyber::tour::Hypothesis b;
        b.id = "NODATA:bad-base";
        cyber::tour::Hypothesis c;
        c.id = "z-cand";
        CHECK(t.add(b) && t.add(c), "arms added");
        cyber::tour::PrototypeSpec sb;
        sb.hyp = b;
        sb.build_and_measure = [] {
            cyber::tour::PrototypeResult pr;
            pr.ok = true;
            pr.primary_metric = 10.0;
            return pr;
        };
        cyber::tour::PrototypeSpec sc;
        sc.hyp = c;
        sc.build_and_measure = [] {
            cyber::tour::PrototypeResult pr;
            pr.ok = true;
            pr.primary_metric = 20.0;
            return pr;
        };
        t.run({sb, sc});
        CHECK(!t.winner().has_value(), "NODATA baseline cannot produce winner");
        CHECK(t.archive().size() == 0, "NODATA baseline arms blocked from archive");
    }
    return true;
}

} // namespace

int main() {
    run_test("compiled canaries", test_compiled_canaries);
    run_test("seal, tamper, drift, single-seed, missing-control",
             test_seal_and_tamper_rejection);
    run_test("observe_retire_round turnover & cut-wire", test_observe_retire_round);
    run_test("boundary fail-closed gates (benchmark/discovery/tournament)",
             test_boundary_fail_closed_gates);

    std::cout << "test_experiment_receipt: " << g_passed << " passed, "
              << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
