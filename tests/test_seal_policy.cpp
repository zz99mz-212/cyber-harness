/*
 * Seal-policy tests: default adoption, per-goal-kind acceptance, floor
 * enforcement, guarded dynamic adjustment with an append-only ledger, hot
 * reload, canonical sha stability, typed malformed-policy errors and exact
 * missing-leg reporting.
 *
 * The TOST waiver is judged by the exact one-sided Clopper-Pearson 95% lower
 * bound (Plan 30 §7.4.1C), never by the raw point estimate, and only with at
 * least min_mutants_for_waiver compiled mutants.  CW_30_20 (VER-09) is the
 * named cut-wire case `adjusted_kill_rate_and_cp95_lb_085`; every test also
 * runs when the binary is invoked with no arguments.
 */

#include "cyber/json_lite.hpp"
#include "cyber/seal_policy.hpp"

#include "harness_root.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

using namespace cyber::seal;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << message << '\n';
    }
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

std::string scratch(const std::string& name) {
    /* Per-process scratch under $TMPDIR: the old hardcoded
     * /tmp/opencode/l4_2b path belongs to another lane and is deleted by its
     * cleanup, which made this test fail spuriously mid-sweep. */
    static const std::string dir = [] {
        const char* tmp = std::getenv("TMPDIR");
        const std::string base = (tmp != nullptr && *tmp != '\0') ? tmp : "/tmp";
        const std::string d = base + "/cyber_seal_policy." + std::to_string(::getpid());
        std::error_code ec;
        std::filesystem::create_directories(d, ec);
        return d;
    }();
    return dir + "/" + name;
}

void remove_if_present(const std::string& path) {
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

/* Fixtures live in tests/fixtures; $CYBER_FIXTURE_DIR overrides the directory
 * so the cut-wire's non-vacuity can be proved with a violating fixture. */
std::string fixture_dir() {
    if (const char* env = std::getenv("CYBER_FIXTURE_DIR"); env != nullptr && *env != '\0') {
        return env;
    }
    return test_support::harness_root() + "/tests/fixtures";
}

bool read_fixture_json(const std::string& name, cyber::json::Value* out) {
    const std::string path = fixture_dir() + "/" + name;
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::cerr << "[FAIL] cannot open fixture " << path << '\n';
        return false;
    }
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        std::cerr << "[FAIL] fixture " << path
                  << " is not valid JSON: " << cyber::json::parse_error_name(parsed.error)
                  << '\n';
        return false;
    }
    *out = parsed.value;
    return true;
}

void write_text(const std::string& path, const std::string& text) {
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

EvidenceSet full_evidence() {
    EvidenceSet ev;
    for (uint8_t i = 0; i < static_cast<uint8_t>(Leg::Count); ++i) {
        const auto leg = static_cast<Leg>(i);
        if (leg == Leg::Mutation || leg == Leg::Tost) continue;
        ev.set_leg(leg, true);
    }
    ev.mutation_measured = true;
    ev.mutation_kill_rate = 0.95;

    AxisMeasurement latency;
    latency.axis = "latency_ms";
    latency.delta = 0.01; /* slightly slower: 0.01 <= MDE 0.05 */
    latency.mde = 0.05;
    latency.higher_is_better = false;
    latency.measured = true;
    ev.set_axis(latency);
    ev.target_axis = "latency_ms";
    return ev;
}

/* No bench axis + every compensating leg passing.  The mutation leg detail
 * carries the honest denominator ("killed=<k>;mutants=<n>") that the exact
 * Clopper-Pearson waiver consumes. */
EvidenceSet waiver_evidence(std::uint32_t killed, std::uint32_t mutants, double kill_rate) {
    EvidenceSet ev;
    for (uint8_t i = 0; i < static_cast<uint8_t>(Leg::Count); ++i) {
        const auto leg = static_cast<Leg>(i);
        if (leg == Leg::Mutation || leg == Leg::Tost) continue;
        ev.set_leg(leg, true);
    }
    ev.set_leg(Leg::Mutation, true,
               "killed=" + std::to_string(killed) + ";mutants=" + std::to_string(mutants));
    ev.mutation_measured = true;
    ev.mutation_kill_rate = kill_rate;
    ev.tost_measured = false;
    return ev;
}

std::vector<std::string> ledger_lines(const std::string& path) {
    std::ifstream in(path);
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty()) lines.push_back(line);
    }
    return lines;
}

/* 1. A correctness goal adopts with the default policy. */
void test_correctness_adopts() {
    const SealPolicy policy = default_policy();
    std::string err;
    check(validate(policy, &err), "default policy passes the floors: " + err);
    check(policy.rules.size() == 5, "default policy covers all five goal kinds");
    check(policy.sha256 == policy_sha256(policy), "default policy carries its canonical sha");

    const PolicyDecision d = evaluate(policy, GoalKind::Correctness, full_evidence());
    check(d.adopted, "correctness adopts with full evidence and no regression");
    check(d.missing.empty(), "adopted decision has no missing evidence");
    check(d.violated.empty(), "adopted decision has no violations");
    check(d.nodata.empty(), "adopted decision is not NODATA");
    check(contains(d.rule_applied, "correctness"), "rule_applied names the goal kind");
    check(contains(d.rule_applied, "tost=non_inferior"), "correctness rule uses non_inferior");
    check(d.sha256 == policy.sha256, "decision carries the policy sha");
}

/* 2. A performance goal does not adopt without improvement >= MDE. */
void test_performance_requires_improvement() {
    const SealPolicy policy = default_policy();
    EvidenceSet ev = full_evidence();
    ev.axes["latency_ms"].delta = 0.01; /* slower, no improvement */
    const PolicyDecision no = evaluate(policy, GoalKind::Performance, ev);
    check(!no.adopted, "performance does not adopt without improvement");
    check(std::find(no.violated.begin(), no.violated.end(), "tost") != no.violated.end(),
          "performance failure is attributed to the tost leg");

    ev.axes["latency_ms"].delta = -0.10; /* 10% faster, MDE 5% */
    const PolicyDecision yes = evaluate(policy, GoalKind::Performance, ev);
    check(yes.adopted, "performance adopts when improvement exceeds MDE");

    ev.axes.erase("latency_ms");
    const PolicyDecision missing = evaluate(policy, GoalKind::Performance, ev);
    check(!missing.adopted, "performance without the target axis does not adopt");
    check(std::find(missing.missing.begin(), missing.missing.end(), "target_axis") !=
              missing.missing.end(),
          "missing target axis is reported");
}

/* 3. A proposed loosening below a floor is rejected with the exact reason. */
void test_floor_rejection() {
    const SealPolicy current = default_policy();
    SealPolicy next = current;
    next.rules[GoalKind::Correctness].mutation_min_kill_rate = 0.80;

    const std::string ledger = scratch("seal_ledger_reject.tsv");
    remove_if_present(ledger);

    std::string why;
    std::string err;
    check(!propose_change(current, next, ledger, "test-conductor", "loosen mutation", &why, &err),
          "loosening mutation below the floor is rejected");
    check(contains(why, "floor"), "rejection names the floor: " + why);
    check(contains(why, "0.85"), "rejection names the floor value: " + why);
    check(ledger_lines(ledger).empty(), "a rejected change writes nothing to the ledger");

    SealPolicy lower_tost = current;
    lower_tost.rules[GoalKind::Performance].tost_mode = TostMode::NonInferior;
    why.clear();
    check(!propose_change(current, lower_tost, ledger, "test-conductor", "drop improve", &why,
                          &err),
          "a performance goal cannot be lowered below improve");
    check(contains(why, "tost=improve is mandatory"), "performance floor reason is exact: " + why);

    SealPolicy drop_leg = current;
    drop_leg.rules[GoalKind::Safety].required.erase(
        std::remove(drop_leg.rules[GoalKind::Safety].required.begin(),
                    drop_leg.rules[GoalKind::Safety].required.end(), Leg::Honeypots),
        drop_leg.rules[GoalKind::Safety].required.end());
    why.clear();
    check(!propose_change(current, drop_leg, ledger, "test-conductor", "drop honeypots", &why,
                          &err),
          "dropping a required leg is rejected");
    check(contains(why, "honeypots"), "leg rejection names the leg: " + why);
    check(ledger_lines(ledger).empty(), "only accepted changes reach the ledger");
}

/* 4. A stricter change is accepted and recorded. */
void test_stricter_accepted_and_recorded() {
    const SealPolicy current = default_policy();
    SealPolicy next = current;
    next.rules[GoalKind::Performance].mutation_min_kill_rate = 0.97;
    next.rules[GoalKind::Correctness].axis_thresholds["rss_mde_mib"] = 8.0;

    const std::string ledger = scratch("seal_ledger_accept.tsv");
    remove_if_present(ledger);

    std::string why;
    std::string err;
    check(propose_change(current, next, ledger, "test-conductor", "tighten after incident",
                         &why, &err),
          "a stricter change is accepted: " + why + " " + err);
    check(contains(why, "accepted:stricter"), "acceptance is labelled stricter: " + why);

    const std::vector<std::string> lines = ledger_lines(ledger);
    check(lines.size() == 1, "exactly one accepted change is recorded");
    if (lines.size() == 1) {
        check(contains(lines[0], policy_sha256(current)), "ledger records the old sha");
        check(contains(lines[0], policy_sha256(next)), "ledger records the new sha");
        check(contains(lines[0], "test-conductor"), "ledger records who");
        check(contains(lines[0], "tighten after incident"), "ledger records the reason");
    }

    /* A second accepted change appends; it never rewrites. */
    SealPolicy third = next;
    third.rules[GoalKind::Feature].tau_mde_factor = 1.5;
    why.clear();
    check(propose_change(next, third, ledger, "test-conductor", "raise tau", &why, &err),
          "a second stricter change is accepted");
    check(ledger_lines(ledger).size() == 2, "the ledger is append-only");

    /* An unchanged policy is a no-op. */
    why.clear();
    check(!propose_change(current, current, ledger, "test-conductor", "noop", &why, &err),
          "an unchanged policy is rejected");
    check(contains(why, "no-op"), "no-op reason is explicit");

    /* The tighter axis cap is enforced by evaluate(). */
    EvidenceSet ev = full_evidence();
    ev.axes["rss_mde_mib"].axis = "rss_mde_mib";
    ev.axes["rss_mde_mib"].delta = 12.0;
    ev.axes["rss_mde_mib"].mde = 100.0; /* MDE alone would tolerate it */
    ev.axes["rss_mde_mib"].higher_is_better = false;
    ev.axes["rss_mde_mib"].measured = true;
    const PolicyDecision d = evaluate(next, GoalKind::Correctness, ev);
    check(!d.adopted, "the per-axis cap overrides a generous MDE");
    check(std::find(d.violated.begin(), d.violated.end(), "axis:rss_mde_mib") != d.violated.end(),
          "axis violation is named");
}

/* 5. Hot reload picks up a new file without a restart. */
void test_hot_reload() {
    const std::string path = scratch("seal_hot_policy.tsv");
    remove_if_present(path);
    SealPolicy written = default_policy();
    std::string err;
    check(save(path, written, &err), "policy saved for hot reload: " + err);

    SealPolicy live;
    check(reload_if_changed(path, &live, &err), "first reload reads the file: " + err);
    check(live.sha256 == written.sha256, "reloaded policy matches the file");
    check(!reload_if_changed(path, &live, &err), "an unchanged file is not reloaded");

    written.rules[GoalKind::Feature].mutation_min_kill_rate = 0.93;
    check(save(path, written, &err), "modified policy saved: " + err);
    check(reload_if_changed(path, &live, &err), "a changed file is reloaded: " + err);
    check(live.rules[GoalKind::Feature].mutation_min_kill_rate == 0.93,
          "the tuned value is live");
    check(!reload_if_changed(path, &live, &err), "no reload after the change is consumed");
    remove_if_present(path);
}

/* 6. The canonical sha is stable across save/load and insertion order. */
void test_canonical_sha_stable() {
    const SealPolicy a = default_policy();
    const std::string path = scratch("seal_roundtrip.tsv");
    remove_if_present(path);
    std::string err;
    check(save(path, a, &err), "policy saved: " + err);

    SealPolicy b;
    check(load(path, &b, &err), "policy loaded: " + err);
    check(a.sha256 == b.sha256, "save/load preserves the sha");
    check(canonical(a) == canonical(b), "save/load preserves the canonical document");
    check(canonical(a) == canonical(a), "canonical is deterministic");

    SealPolicy c;
    c.version = a.version;
    for (auto it = a.rules.rbegin(); it != a.rules.rend(); ++it) c.rules[it->first] = it->second;
    check(canonical(a) == canonical(c), "canonical is independent of insertion order");
    check(policy_sha256(a) == policy_sha256(c), "sha is independent of insertion order");
    remove_if_present(path);
}

/* 7. A malformed policy is a typed error and leaves the output untouched. */
void test_malformed() {
    const std::string path = scratch("seal_bad_policy.tsv");
    write_text(path, "seal-policy\t1\n"
                     "rule\tcorrectness\tlegs=compile,tests\ttost=non_inferior\tmutation=0.9\n");
    SealPolicy out_policy = default_policy();
    const std::string before = out_policy.sha256;
    std::string err;
    check(!load(path, &out_policy, &err), "a policy missing tau is rejected");
    check(err.rfind("seal-policy:", 0) == 0, "the error is typed: " + err);
    check(contains(err, "tau"), "the error names the missing field: " + err);
    check(out_policy.sha256 == before, "a failed load leaves the output untouched");

    write_text(path, "seal-policy\t1\n"
                     "rule\tbogus\tlegs=mutation,tost\ttost=improve\tmutation=0.9\ttau=1\n");
    err.clear();
    check(!load(path, &out_policy, &err), "an unknown goal kind is rejected");
    check(err.rfind("seal-policy:", 0) == 0, "unknown-kind error is typed: " + err);
    remove_if_present(path);
}

/* 8. evaluate lists exactly the missing legs. */
void test_missing_exactly() {
    const SealPolicy policy = default_policy();
    EvidenceSet ev;
    ev.set_leg(Leg::Compile, true);
    ev.set_leg(Leg::Tests, true);
    /* mutation not measured, no axes, no other legs */

    const PolicyDecision d = evaluate(policy, GoalKind::Correctness, ev);
    check(!d.adopted, "incomplete evidence does not adopt");
    const std::vector<std::string> expected = {"mutation", "abi_parity", "replay",
                                              "honeypots", "tost",  "rollback"};
    check(d.missing == expected, "missing lists exactly the unsupplied legs");
    check(d.violated.empty(), "absent evidence is missing, not violated");
    check(d.satisfied == std::vector<std::string>({"compile", "tests"}),
          "satisfied lists exactly the supplied passing legs");
    check(contains(d.nodata, "NODATA:missing-evidence"), "missing evidence is typed NODATA");
}

/* 9. An in-memory policy cannot bypass the floors. */
void test_in_memory_floor_bypass() {
    SealPolicy policy = default_policy();
    policy.rules[GoalKind::Correctness].mutation_min_kill_rate = 0.10;
    const PolicyDecision d = evaluate(policy, GoalKind::Correctness, full_evidence());
    check(!d.adopted, "an in-memory policy below the floor never adopts");
    check(d.nodata == "NODATA:policy-below-floor", "the bypass attempt is typed NODATA");
}

/* 10. No bench axis: the tost leg is waived only when the mutation evidence
 *     clears the exact one-sided CP 95% lower bound (default 0.85) with at
 *     least 6 mutants, never for a Performance goal and never when a bench
 *     exists.  The CP bar and the mutant minimum are floors: a policy may be
 *     stricter, never looser. */
void test_tost_waiver() {
    const SealPolicy policy = default_policy();

    /* 135/150: CP 95% LB 0.8502 >= 0.85 and 150 >= 6 mutants: adopt.  The
     * 0.90 point estimate alone would have failed the old 0.95 bar. */
    const EvidenceSet ev = waiver_evidence(135, 150, 0.90);
    const PolicyDecision waived = evaluate(policy, GoalKind::Correctness, ev);
    check(waived.adopted, "no bench + CP 95% LB >= 0.85 + >= 6 mutants adopts");
    check(waived.tost_waiver.rfind(
              "tost-waived:no-bench-axis:compensated-by:mutation>=0.85:cp95-lb=", 0) == 0,
          "the waiver reason is exact: " + waived.tost_waiver);
    check(contains(waived.tost_waiver, ":killed=135:mutants=150"),
          "the waiver reason records the counts: " + waived.tost_waiver);
    check(std::find(waived.satisfied.begin(), waived.satisfied.end(), "tost") !=
              waived.satisfied.end(),
          "the waived tost leg is recorded as satisfied");
    check(waived.missing.empty() && waived.violated.empty(),
          "a waived decision has no missing or violated evidence");

    /* 108/120: the 0.90 point estimate clears the rule bar but the CP 95% LB
     * is 0.8430 < 0.85: refuse. */
    const PolicyDecision low_cp = evaluate(policy, GoalKind::Correctness,
                                          waiver_evidence(108, 120, 0.90));
    check(!low_cp.adopted, "CP 95% LB 0.843 refuses the waiver");
    check(low_cp.tost_waiver.empty(), "a refused waiver records no waiver reason");
    check(std::find(low_cp.missing.begin(), low_cp.missing.end(), "tost") != low_cp.missing.end(),
          "a refused waiver leaves tost missing");
    check(contains(low_cp.nodata, "tost-waiver-refused:cp95-lb:"),
          "the CP refusal is typed: " + low_cp.nodata);
    check(contains(low_cp.nodata, "<0.85"), "the CP refusal names the bar: " + low_cp.nodata);

    /* 19/20: a 0.95 point estimate is not evidence; CP 95% LB 0.7839: refuse. */
    const PolicyDecision point_only = evaluate(policy, GoalKind::Correctness,
                                              waiver_evidence(19, 20, 0.95));
    check(!point_only.adopted, "a 0.95 point estimate does not waive");
    check(contains(point_only.nodata, "tost-waiver-refused:cp95-lb:"),
          "the point-estimate refusal is a CP refusal: " + point_only.nodata);

    /* 5/5: a perfect point estimate with only 5 mutants is refused for the
     * mutant minimum before the CP bound is even consulted. */
    const PolicyDecision too_few = evaluate(policy, GoalKind::Correctness,
                                            waiver_evidence(5, 5, 0.95));
    check(!too_few.adopted, "5 mutants never waive");
    check(contains(too_few.nodata, "tost-waiver-refused:insufficient-mutants:5<6"),
          "the mutant-minimum refusal is exact: " + too_few.nodata);

    /* No counts in the mutation detail: refuse rather than fall back to the
     * point estimate. */
    EvidenceSet no_counts = ev;
    no_counts.set_leg(Leg::Mutation, true);
    const PolicyDecision uncounted = evaluate(policy, GoalKind::Correctness, no_counts);
    check(!uncounted.adopted, "a missing mutant denominator refuses the waiver");
    check(contains(uncounted.nodata, "tost-waiver-refused:no-mutant-counts"),
          "the missing-counts refusal is typed: " + uncounted.nodata);

    /* Mutation kill rate below the rule bar never compensates. */
    const PolicyDecision weak_mutation = evaluate(policy, GoalKind::Correctness,
                                                 waiver_evidence(135, 150, 0.89));
    check(!weak_mutation.adopted, "mutation below the rule bar refuses the waiver");
    check(std::find(weak_mutation.violated.begin(), weak_mutation.violated.end(), "mutation") !=
              weak_mutation.violated.end(),
          "the mutation leg is violated, not waived");
    check(contains(weak_mutation.nodata,
                   "tost-waiver-refused:honesty-floor:mutation-rate:"),
          "the below-bar refusal names the honesty floor: " + weak_mutation.nodata);
    check(contains(weak_mutation.nodata, "<0.9"),
          "the honesty-floor refusal names the rule bar: " + weak_mutation.nodata);

    /* Any compensating leg MISSING refuses and is named as missing (typed
     * NODATA, never a RED failure). */
    for (const Leg leg : {Leg::AbiParity, Leg::Replay, Leg::Honeypots, Leg::Rollback}) {
        EvidenceSet gap = ev;
        gap.legs.erase(leg);
        const PolicyDecision d = evaluate(policy, GoalKind::Correctness, gap);
        check(!d.adopted && d.tost_waiver.empty(),
              std::string("missing ") + leg_name(leg) + " refuses the waiver");
        check(contains(d.nodata, std::string("tost-waiver-refused:compensating-leg-missing:") +
                                     leg_name(leg)),
              std::string("missing ") + leg_name(leg) + " is named in the refusal: " +
                  d.nodata);
        check(std::find(d.missing.begin(), d.missing.end(), leg_name(leg)) != d.missing.end(),
              std::string("missing ") + leg_name(leg) + " is typed missing, not violated");
    }

    /* Any compensating leg MEASURED-BUT-FAILED refuses and is named as a RED
     * failure (never a waiver, never silently skipped). */
    for (const Leg leg : {Leg::AbiParity, Leg::Replay, Leg::Honeypots, Leg::Rollback}) {
        EvidenceSet broken = ev;
        broken.set_leg(leg, false, std::string("RED:") + leg_name(leg) + ":failed");
        const PolicyDecision d = evaluate(policy, GoalKind::Correctness, broken);
        check(!d.adopted && d.tost_waiver.empty(),
              std::string("failed ") + leg_name(leg) + " refuses the waiver");
        check(contains(d.nodata, std::string("tost-waiver-refused:compensating-leg-failed:") +
                                     leg_name(leg)),
              std::string("failed ") + leg_name(leg) + " is named in the refusal: " +
                  d.nodata);
        check(std::find(d.violated.begin(), d.violated.end(), leg_name(leg)) !=
                  d.violated.end(),
              std::string("failed ") + leg_name(leg) + " is a violated leg (RED)");
    }

    /* Performance with no bench axis still requires a measured improvement. */
    const PolicyDecision perf = evaluate(policy, GoalKind::Performance, ev);
    check(!perf.adopted, "performance with no bench axis refuses");
    check(perf.tost_waiver.empty(), "performance is never waived");
    check(std::find(perf.missing.begin(), perf.missing.end(), "target_axis") !=
              perf.missing.end(),
          "performance refusal names the missing target axis");

    /* Correctness WITH a bench axis: the normal non-inferiority rule applies. */
    EvidenceSet benched = ev;
    benched.tost_measured = true;
    AxisMeasurement latency;
    latency.axis = "latency_ms";
    latency.delta = 0.01; /* within MDE 0.05 */
    latency.mde = 0.05;
    latency.higher_is_better = false;
    latency.measured = true;
    benched.set_axis(latency);
    benched.target_axis = "latency_ms";
    const PolicyDecision normal = evaluate(policy, GoalKind::Correctness, benched);
    check(normal.adopted, "correctness with a bench adopts under the normal rule");
    check(normal.tost_waiver.empty(), "a measurable bench is never waived");

    benched.axes["latency_ms"].delta = 0.10; /* regression beyond MDE */
    const PolicyDecision regressed = evaluate(policy, GoalKind::Correctness, benched);
    check(!regressed.adopted, "a bench regression refuses even with compensating evidence");
    check(regressed.tost_waiver.empty(), "a bench regression is not waived");

    /* A stricter rule raises the mutation bar but never lowers the CP bar:
     * the waiver reason still reports the CP bar (0.85). */
    SealPolicy strict = policy;
    strict.rules[GoalKind::Correctness].mutation_min_kill_rate = 0.97;
    const PolicyDecision below_strict = evaluate(strict, GoalKind::Correctness,
                                                waiver_evidence(135, 150, 0.96));
    check(!below_strict.adopted, "mutation 0.96 is below a stricter 0.97 rule bar");
    const PolicyDecision above_strict = evaluate(strict, GoalKind::Correctness,
                                                waiver_evidence(135, 150, 0.98));
    check(above_strict.adopted &&
              above_strict.tost_waiver.rfind(
                  "tost-waived:no-bench-axis:compensated-by:mutation>=0.85:", 0) == 0,
          "the waiver reason reports the CP bar, not the rule bar: " +
              above_strict.tost_waiver);

    /* Waiver floors are enforced in memory too: the CP bar cannot go below
     * 0.85 and the mutant minimum cannot go below 6. */
    SealPolicy loose_cp = policy;
    loose_cp.rules[GoalKind::Correctness].axis_thresholds["@seal.tost_cp95_lb"] = 0.80;
    std::string floor_err;
    check(!validate(loose_cp, &floor_err), "an in-memory CP bar below 0.85 is rejected");
    check(contains(floor_err, "tost_waiver_clopper_pearson_lb"),
          "the CP floor error is exact: " + floor_err);
    const PolicyDecision loose_cp_d = evaluate(loose_cp, GoalKind::Correctness, ev);
    check(!loose_cp_d.adopted && loose_cp_d.nodata == "NODATA:policy-below-floor",
          "an in-memory CP bar below the floor never adopts");

    SealPolicy loose_mutants = policy;
    loose_mutants.rules[GoalKind::Correctness].axis_thresholds["@seal.min_mutants"] = 5.0;
    floor_err.clear();
    check(!validate(loose_mutants, &floor_err), "an in-memory mutant minimum below 6 is rejected");
    check(contains(floor_err, "min_mutants_for_waiver"),
          "the mutant floor error is exact: " + floor_err);
    const PolicyDecision loose_mutants_d = evaluate(loose_mutants, GoalKind::Correctness, ev);
    check(!loose_mutants_d.adopted && loose_mutants_d.nodata == "NODATA:policy-below-floor",
          "an in-memory mutant minimum below the floor never adopts");

    /* The shipped .cyber/seal_policy parses to the honest 0.85 sealing bar and
     * the exact CP waiver parameters.  Run from the repository root (as the
     * Makefile test target and the CW_30_20 command do). */
    SealPolicy shipped;
    std::string err;
    const bool shipped_loaded = load(".cyber/seal_policy", &shipped, &err);
    check(shipped_loaded, "the shipped .cyber/seal_policy loads: " + err);
    if (shipped_loaded) {
        bool all_085 = true;
        for (const auto& [kind, rule] : shipped.rules) {
            (void)kind;
            all_085 = all_085 && rule.mutation_min_kill_rate == 0.85;
        }
        check(all_085, "every shipped rule seals at mutation_min_kill_rate 0.85");
        const auto it = shipped.rules.find(GoalKind::Correctness);
        check(it != shipped.rules.end(), "the shipped policy has a correctness rule");
        if (it != shipped.rules.end()) {
            const auto cp = it->second.axis_thresholds.find("@seal.tost_cp95_lb");
            const auto conf = it->second.axis_thresholds.find("@seal.tost_confidence");
            const auto minm = it->second.axis_thresholds.find("@seal.min_mutants");
            check(cp != it->second.axis_thresholds.end() && cp->second == 0.85,
                  "the shipped CP waiver bar is 0.85");
            check(conf != it->second.axis_thresholds.end() && conf->second == 0.95,
                  "the shipped CP confidence is 0.95");
            check(minm != it->second.axis_thresholds.end() && minm->second == 6.0,
                  "the shipped mutant minimum is 6");
        }
    }

    /* A malformed floors document is a typed refusal, never a permissive
     * default, and it leaves the output policy untouched. */
    const std::string path = scratch("seal_bad_floors.tsv");
    SealPolicy out_policy = default_policy();
    const std::string before = out_policy.sha256;

    struct BadFloors {
        const char* document;
        const char* names;
    };
    const BadFloors bad[] = {
        {"[floors]\nmin_mutants_for_waiver = 5\n", "min_mutants_for_waiver"},
        {"[floors]\ntost_waiver_clopper_pearson_lb = 0.80\n", "tost_waiver_clopper_pearson_lb"},
        {"[floors]\nmutation_min_kill_rate = 0.10\n", "mutation_min_kill_rate"},
        {"[floors]\nverifier_calibration_min_power = 0.50\n",
         "verifier_calibration_min_power"},
        {"[floors]\nno_such_floor = 1\n", "unknown key"},
        {"[floors]\ntost_waiver_confidence = 1.0\n", "tost_waiver_confidence"},
    };
    for (const BadFloors& b : bad) {
        write_text(path, b.document);
        err.clear();
        check(!load(path, &out_policy, &err),
              std::string("a malformed floors document is refused: ") + b.names);
        check(err.rfind("seal-policy:", 0) == 0, "the floors error is typed: " + err);
        check(contains(err, b.names), std::string("the floors error names '") + b.names +
                                         "': " + err);
        check(out_policy.sha256 == before,
              "a refused floors document leaves the output policy untouched");
    }
    remove_if_present(path);
}

/* CW_30_20 (VER-09) cut-wire: RED:seal:raw-kill-rate-or-point-estimate-waiver.
 * The waiver is granted from the exact one-sided CP 95% lower bound >= 0.85
 * with >= 6 mutants, so a raw/point estimate can neither grant a waiver the
 * bound refuses nor skip the mutant minimum.  Fails if the old 0.95
 * point-estimate bar (or an unguarded point estimate) returns. */
void test_cutwire_adjusted_kill_rate_and_cp95_lb_085() {
    const SealPolicy policy = default_policy();

    /* The fixture is a real diff-mutator report: mutated lines that no test
     * covers survive without being counted, so sealing must consume the
     * adjusted rate (killed / covered-and-killed) and never the raw rate
     * (killed / all compiled mutants). */
    cyber::json::Value doc;
    check(read_fixture_json("diff_mutator_uncovered_lines.json", &doc),
          "CW_30_20 fixture loads");

    double mutants_raw = 0.0;
    double killed_raw = 0.0;
    double survived_covered = 0.0;
    double survived_uncovered = 0.0;
    double min_kill_rate = 0.0;
    check(cyber::json::read_number(doc, "mutants", &mutants_raw), "fixture declares mutants");
    check(cyber::json::read_number(doc, "killed", &killed_raw), "fixture declares killed");
    check(cyber::json::read_number(doc, "survived_covered", &survived_covered),
          "fixture declares survived_covered");
    check(cyber::json::read_number(doc, "survived_uncovered", &survived_uncovered),
          "fixture declares survived_uncovered");
    check(cyber::json::read_number(doc, "min_kill_rate", &min_kill_rate),
          "fixture declares min_kill_rate");

    const cyber::json::Value* uncovered = doc.find("uncovered_lines");
    check(uncovered != nullptr && uncovered->kind == cyber::json::Value::Kind::Array,
          "fixture records the uncovered lines");
    if (uncovered != nullptr && uncovered->kind == cyber::json::Value::Kind::Array) {
        check(uncovered->items.size() == static_cast<std::size_t>(survived_uncovered),
              "every uncovered survivor has a recorded line");
    }

    const double raw = mutants_raw > 0.0 ? killed_raw / mutants_raw : 0.0;
    const double covered_and_killed = killed_raw + survived_covered;
    const double adjusted = covered_and_killed > 0.0 ? killed_raw / covered_and_killed : 0.0;
    check(raw < min_kill_rate, "the raw kill rate is below the sealing bar");
    check(adjusted >= min_kill_rate, "the adjusted kill rate clears the sealing bar");

    EvidenceSet ev = full_evidence();
    ev.mutation_kill_rate = raw;
    const PolicyDecision from_raw = evaluate(policy, GoalKind::Correctness, ev);
    check(!from_raw.adopted, "a raw kill rate never seals");
    check(std::find(from_raw.violated.begin(), from_raw.violated.end(), "mutation") !=
              from_raw.violated.end(),
          "the raw kill rate is a mutation violation");
    ev.mutation_kill_rate = adjusted;
    const PolicyDecision from_adjusted = evaluate(policy, GoalKind::Correctness, ev);
    check(from_adjusted.adopted, "the adjusted kill rate seals");

    /* Exact CP 95% lower bound probes from the fixture.  Each records the
     * killed/mutants denominator and the raw point estimate, so the test can
     * prove the bound (not the estimate) decides. */
    const cyber::json::Value* cases = doc.find("waiver_cases");
    check(cases != nullptr && cases->kind == cyber::json::Value::Kind::Array &&
              cases->items.size() == 4,
          "fixture declares the four CP-bound probes");
    if (cases == nullptr || cases->kind != cyber::json::Value::Kind::Array) return;
    for (const cyber::json::Value& c : cases->items) {
        double killed = 0.0;
        double total = 0.0;
        double point = 0.0;
        bool expected = false;
        std::string refusal;
        const bool fields = cyber::json::read_number(c, "killed", &killed) &&
                            cyber::json::read_number(c, "mutants", &total) &&
                            cyber::json::read_number(c, "point_estimate", &point) &&
                            cyber::json::read_bool(c, "expected_waiver", &expected) &&
                            cyber::json::read_string(c, "refusal", &refusal);
        check(fields, "CP probe is well formed");
        if (!fields) continue;
        const std::string tag = std::to_string(static_cast<std::uint32_t>(killed)) + "/" +
                                std::to_string(static_cast<std::uint32_t>(total));
        const PolicyDecision d =
            evaluate(policy, GoalKind::Correctness,
                     waiver_evidence(static_cast<std::uint32_t>(killed),
                                     static_cast<std::uint32_t>(total), point));
        check(d.adopted == expected, "CW_30_20 " + tag +
                                         (expected ? " is waived" : " is refused"));
        if (expected) {
            check(contains(d.tost_waiver, "compensated-by:mutation>=0.85"),
                  "CW_30_20 " + tag + " waives at the 0.85 CP bar: " + d.tost_waiver);
            check(contains(d.tost_waiver,
                           ":killed=" + std::to_string(static_cast<std::uint32_t>(killed)) +
                               ":mutants=" + std::to_string(static_cast<std::uint32_t>(total))),
                  "CW_30_20 " + tag + " records its counts: " + d.tost_waiver);
            check(d.nodata.empty(), "CW_30_20 " + tag + " is not NODATA");
        } else {
            check(d.tost_waiver.empty(), "CW_30_20 " + tag + " records no waiver reason");
            check(contains(d.nodata, "tost-waiver-refused:" + refusal),
                  "CW_30_20 " + tag + " refuses via " + refusal + ": " + d.nodata);
            if (refusal == "cp95-lb") {
                check(point >= 0.85,
                      "CW_30_20 " + tag +
                          ": the point estimate clears 0.85 but the exact CP bound refuses");
            }
        }
    }
}

/* 11. The exact CP 95% lower bound matches an independently computed
 *     reference (exact binomial tail, separate implementation) and has the
 *     documented degenerate behavior. */
void test_clopper_pearson_reference() {
    struct Ref {
        std::uint32_t killed;
        std::uint32_t mutants;
        double        lb;
    };
    /* Solved from P(Bin(n, p) >= k) == 0.05 by bisection in an independent
     * Python implementation (math.comb, no log-gamma, no shared code).  For
     * k == n the closed form is 0.05^(1/n), which these values satisfy. */
    const Ref refs[] = {
        {6, 6, 0.606962231002917},   {12, 12, 0.779077808054444},
        {18, 18, 0.846682446042722}, {19, 19, 0.854131496687756},
        {135, 150, 0.850198374163600}, {108, 120, 0.843016486071840},
        {19, 20, 0.783893835793153}, {5, 5, 0.549280271653059},
    };
    for (const Ref& r : refs) {
        const double got = clopper_pearson_lower_bound(r.killed, r.mutants, 0.05);
        const std::string tag = std::to_string(r.killed) + "/" + std::to_string(r.mutants);
        check(std::abs(got - r.lb) <= 1e-9,
              "CP 95% LB " + tag + " = " + std::to_string(got) + " (reference " +
                  std::to_string(r.lb) + ")");
    }

    /* Degenerate inputs are typed zeros, never a fabricated pass. */
    check(clopper_pearson_lower_bound(0, 10, 0.05) == 0.0, "0 kills has an LB of exactly 0");
    check(clopper_pearson_lower_bound(5, 0, 0.05) == 0.0, "no mutants has an LB of exactly 0");
    check(clopper_pearson_lower_bound(6, 5, 0.05) == 0.0,
          "killed > mutants has an LB of exactly 0");
    check(clopper_pearson_lower_bound(19, 20, 0.05) >
              clopper_pearson_lower_bound(18, 20, 0.05),
          "the LB is monotone in the kill count");
}

/* 12. The TOST waiver's CP boundary: the exact bound, not a point estimate,
 *     decides, and every waiver parameter is a one-way floor. */
void test_tost_waiver_cp_boundary() {
    const SealPolicy policy = default_policy();

    /* 6/6: perfect point estimate, CP LB 0.607 < 0.85.  The mutant minimum
     * (6) is satisfied, so this is specifically the bound refusing. */
    PolicyDecision d = evaluate(policy, GoalKind::Correctness, waiver_evidence(6, 6, 1.0));
    check(!d.adopted, "6/6 with a perfect point estimate is refused");
    check(contains(d.nodata, "tost-waiver-refused:cp95-lb:"),
          "6/6 is refused by the CP bound: " + d.nodata);
    check(!contains(d.nodata, "insufficient-mutants"),
          "6/6 is not refused for the mutant minimum");
    check(contains(d.nodata, "<0.85"), "6/6 refusal names the 0.85 bar: " + d.nodata);

    /* 12/12: CP LB 0.779 < 0.85 -> refused (the prompt's "~0.735" is the
     * wrong value; the exact one-sided bound is 0.7791 and the verdict is the
     * same). */
    d = evaluate(policy, GoalKind::Correctness, waiver_evidence(12, 12, 1.0));
    check(!d.adopted, "12/12 is refused");
    check(contains(d.nodata, "tost-waiver-refused:cp95-lb:"),
          "12/12 is refused by the CP bound: " + d.nodata);

    /* 18/18: CP LB 0.8467, just below the bar. */
    d = evaluate(policy, GoalKind::Correctness, waiver_evidence(18, 18, 1.0));
    check(!d.adopted, "18/18 is refused just below the bar");

    /* 19/19: CP LB 0.8541 >= 0.85 -> the first perfect score that clears. */
    d = evaluate(policy, GoalKind::Correctness, waiver_evidence(19, 19, 1.0));
    check(d.adopted, "19/19 clears the exact CP bound");
    check(contains(d.tost_waiver, "killed=19:mutants=19"),
          "19/19 waiver records its counts: " + d.tost_waiver);

    /* The old hardcoded 0.95 point estimate is unreachable as a bar:
     * a 0.95 point estimate is refused (19/20, CP 0.784), while a 0.90 point
     * estimate is waived (135/150, CP 0.8502) - a 0.95 bar would have refused
     * the latter. */
    d = evaluate(policy, GoalKind::Correctness, waiver_evidence(19, 20, 0.95));
    check(!d.adopted, "a 0.95 point estimate does not waive");
    d = evaluate(policy, GoalKind::Correctness, waiver_evidence(135, 150, 0.90));
    check(d.adopted, "a 0.90 point estimate waives when the CP bound clears 0.85");

    /* A policy may raise min_mutants; a CP-passing case then fails on counts. */
    SealPolicy stricter = policy;
    stricter.rules[GoalKind::Correctness].axis_thresholds["@seal.min_mutants"] = 20.0;
    d = evaluate(stricter, GoalKind::Correctness, waiver_evidence(19, 19, 1.0));
    check(!d.adopted, "a raised mutant minimum refuses 19/19");
    check(contains(d.nodata, "insufficient-mutants:19<20"),
          "the raised-minimum refusal is exact: " + d.nodata);

    /* A policy may raise the CP bar; a floor-passing case then fails the bound. */
    stricter = policy;
    stricter.rules[GoalKind::Correctness].axis_thresholds["@seal.tost_cp95_lb"] = 0.86;
    d = evaluate(stricter, GoalKind::Correctness, waiver_evidence(19, 19, 1.0));
    check(!d.adopted, "a raised CP bar refuses 19/19");
    check(contains(d.nodata, "tost-waiver-refused:cp95-lb:"),
          "the raised-bar refusal is a CP refusal: " + d.nodata);
}

/* 13. S05 bug 2 / F02: when coverage is measurable the adjusted kill rate is
 *     authoritative.  A high raw rate can never seal an unadjusted low one. */
void test_mutation_rate_authority() {
    SealPolicy policy = default_policy();
    policy.rules[GoalKind::Correctness].mutation_min_kill_rate = 0.85;
    policy.sha256 = policy_sha256(policy);

    /* Coverage OK: adjusted 0.71 is authoritative even though the raw rate is
     * 0.92 and the legacy single-rate field carries the raw number. */
    EvidenceSet ev = full_evidence();
    ev.set_mutation_report(0.92, 0.71, "OK");
    ev.mutation_kill_rate = 0.92; /* a caller that forwards the raw rate */
    PolicyDecision d = evaluate(policy, GoalKind::Correctness, ev);
    check(!d.adopted, "raw 0.92 / adjusted 0.71 with coverage OK is refused");
    check(std::find(d.violated.begin(), d.violated.end(), "mutation") != d.violated.end(),
          "the adjusted rate is a mutation violation");

    ev.set_mutation_report(0.92, 0.85, "OK");
    ev.mutation_kill_rate = 0.92;
    check(evaluate(policy, GoalKind::Correctness, ev).adopted,
          "adjusted 0.85 clears the 0.85 bar");

    ev.set_mutation_report(0.92, 0.849, "OK");
    ev.mutation_kill_rate = 0.92;
    check(!evaluate(policy, GoalKind::Correctness, ev).adopted,
          "adjusted 0.849 is refused");

    /* Coverage unmeasurable: the adjusted rate is undefined, the raw rate is
     * the honest one. */
    ev.set_mutation_report(0.92, 0.71, "NODATA:coverage-unmeasurable:no-profdata");
    check(evaluate(policy, GoalKind::Correctness, ev).adopted,
          "without coverage the raw 0.92 is the honest rate");

    /* Coverage OK but only the raw denominator supplied: refuse, never fall
     * back to the raw estimate. */
    EvidenceSet ambiguous = full_evidence();
    ambiguous.mutation_measured = true;
    ambiguous.mutation_raw_kill_rate = 0.92;
    ambiguous.mutation_coverage_status = "OK";
    ambiguous.mutation_kill_rate = 0.92;
    d = evaluate(policy, GoalKind::Correctness, ambiguous);
    check(!d.adopted, "coverage OK without the adjusted rate is refused");
    check(contains(d.nodata,
                   "NODATA:mutation-rate-ambiguous:coverage-ok-without-adjusted"),
          "the ambiguous rate is typed NODATA: " + d.nodata);
}

/* 14. A missing .cyber/seal_policy either fails closed or falls back to a
 *     default that is never weaker than the floors - and says so. */
void test_absent_policy_never_weakens() {
    const std::string absent = scratch("absent/seal_policy");
    remove_if_present(absent);

    SealPolicy policy;
    std::string status;
    std::string err;
    check(load_or_default(absent, &policy, &status, &err),
          "a missing policy yields the explicit default: " + err);
    check(status == "NODATA:seal-policy-absent:default-policy",
          "the missing policy is reported as NODATA, not silently: " + status);
    check(validate(policy, &err), "the default is floor-valid: " + err);
    for (const auto& [kind, rule] : policy.rules) {
        check(rule.mutation_min_kill_rate >= kFloorMutationKillRate,
              std::string("the default for ") + goal_kind_name(kind) +
                  " is never below the 0.85 floor");
    }

    /* load() itself fails closed: a caller that ignores the status cannot get
     * a policy from a missing file. */
    SealPolicy untouched = default_policy();
    const std::string before = untouched.sha256;
    err.clear();
    check(!load(absent, &untouched, &err), "load() of a missing policy is a refusal");
    check(err.rfind("seal-policy:", 0) == 0, "the refusal is typed: " + err);
    check(untouched.sha256 == before, "a refused load leaves the policy untouched");

    /* The default's waiver bar is the 0.85 floor, not an unstated weaker one. */
    const PolicyDecision low =
        evaluate(policy, GoalKind::Correctness, waiver_evidence(108, 120, 0.90));
    check(!low.adopted, "the default CP bar refuses 108/120 (CP 0.843)");
    const PolicyDecision high =
        evaluate(policy, GoalKind::Correctness, waiver_evidence(135, 150, 0.90));
    check(high.adopted, "the default CP bar accepts 135/150 (CP 0.8502)");

    /* The default mutation bar is at least the floor - in fact stricter. */
    EvidenceSet at_floor = full_evidence();
    at_floor.mutation_kill_rate = kFloorMutationKillRate;
    check(!evaluate(policy, GoalKind::Correctness, at_floor).adopted,
          "the default mutation bar is stricter than the floor (0.90 > 0.85)");
}

/* 15. F03: a measured verifier power below 0.67 blocks sealing. */
void test_verifier_power_blocks() {
    const SealPolicy policy = default_policy();
    EvidenceSet ev = full_evidence();

    ev.verifier_power = -1.0; /* not measured */
    check(evaluate(policy, GoalKind::Correctness, ev).adopted,
          "an unmeasured verifier is not judged by the seal policy");

    ev.verifier_power = kFloorVerifierPower; /* 0.67 exactly */
    check(evaluate(policy, GoalKind::Correctness, ev).adopted,
          "power 0.67 is at the floor and passes");

    ev.verifier_power = 0.66;
    PolicyDecision d = evaluate(policy, GoalKind::Correctness, ev);
    check(!d.adopted, "power 0.66 blocks sealing");
    check(std::find(d.violated.begin(), d.violated.end(), "verifier_power") != d.violated.end(),
          "the underpowered verifier is named");
    check(d.nodata == "NODATA:verifier-power-below-floor",
          "the block is typed NODATA: " + d.nodata);

    ev.verifier_power = 0.0;
    check(!evaluate(policy, GoalKind::Correctness, ev).adopted, "power 0.0 blocks sealing");
    ev.verifier_power = 1.0;
    check(evaluate(policy, GoalKind::Correctness, ev).adopted, "power 1.0 passes");

    /* A policy may raise the verifier floor, never lower it. */
    SealPolicy strict = policy;
    strict.rules[GoalKind::Correctness].axis_thresholds["@seal.verifier_power"] = 0.80;
    ev.verifier_power = 0.75;
    check(!evaluate(strict, GoalKind::Correctness, ev).adopted,
          "a raised verifier floor refuses 0.75");
    ev.verifier_power = 0.80;
    check(evaluate(strict, GoalKind::Correctness, ev).adopted,
          "0.80 clears the raised floor");

    SealPolicy loose = policy;
    loose.rules[GoalKind::Correctness].axis_thresholds["@seal.verifier_power"] = 0.50;
    std::string err;
    check(!validate(loose, &err), "an in-memory verifier floor below 0.67 is rejected");
    check(contains(err, "verifier_calibration_min_power"),
          "the verifier floor error is exact: " + err);
}

/* 10b. The honeypot leg is a hard compensating leg of the no-bench waiver:
 *      passing honeypot evidence takes it, a POISONED honeypot is a RED
 *      refusal (never a waiver), an absent one stays typed NODATA, and a
 *      Performance goal is never waived even with passing honeypots. */
void test_honeypot_waiver_leg() {
    const SealPolicy policy = default_policy();

    const PolicyDecision pass =
        evaluate(policy, GoalKind::Correctness, waiver_evidence(135, 150, 0.90));
    check(pass.adopted && !pass.tost_waiver.empty(),
          "passing honeypot evidence takes the no-bench waiver");

    EvidenceSet poisoned = waiver_evidence(135, 150, 0.90);
    poisoned.set_leg(Leg::Honeypots, false, "RED:honeypot-decoy:missed");
    const PolicyDecision refuse = evaluate(policy, GoalKind::Correctness, poisoned);
    check(!refuse.adopted && refuse.tost_waiver.empty(),
          "a poisoned honeypot refuses the waiver");
    check(std::find(refuse.violated.begin(), refuse.violated.end(), "honeypots") !=
              refuse.violated.end(),
          "a poisoned honeypot is a violated leg (RED), not missing evidence");
    check(contains(refuse.nodata, "tost-waiver-refused:compensating-leg-failed:honeypots"),
          "the poisoned honeypot refusal is typed: " + refuse.nodata);

    EvidenceSet absent = waiver_evidence(135, 150, 0.90);
    absent.legs.erase(Leg::Honeypots);
    const PolicyDecision gap = evaluate(policy, GoalKind::Correctness, absent);
    check(!gap.adopted && gap.tost_waiver.empty(),
          "absent honeypot evidence never takes the waiver");
    check(contains(gap.nodata, "NODATA:missing-evidence") && contains(gap.nodata, "honeypots"),
          "absent honeypot evidence stays typed NODATA: " + gap.nodata);
    check(contains(gap.nodata, "tost-waiver-refused:compensating-leg-missing:honeypots"),
          "the absent honeypot is named, not silently skipped: " + gap.nodata);

    const PolicyDecision perf =
        evaluate(policy, GoalKind::Performance, waiver_evidence(135, 150, 0.90));
    check(!perf.adopted && perf.tost_waiver.empty(),
          "Performance is never waived even with passing honeypot evidence");
}

struct NamedTest {
    const char* name;
    void (*run)();
};

const NamedTest kTests[] = {
    {"correctness_adopts", test_correctness_adopts},
    {"performance_requires_improvement", test_performance_requires_improvement},
    {"floor_rejection", test_floor_rejection},
    {"stricter_accepted_and_recorded", test_stricter_accepted_and_recorded},
    {"hot_reload", test_hot_reload},
    {"canonical_sha_stable", test_canonical_sha_stable},
    {"malformed", test_malformed},
    {"missing_exactly", test_missing_exactly},
    {"in_memory_floor_bypass", test_in_memory_floor_bypass},
    {"tost_waiver_clopper_pearson", test_tost_waiver},
    {"honeypot_waiver_leg", test_honeypot_waiver_leg},
    {"adjusted_kill_rate_and_cp95_lb_085", test_cutwire_adjusted_kill_rate_and_cp95_lb_085},
    {"clopper_pearson_reference", test_clopper_pearson_reference},
    {"tost_waiver_cp_boundary", test_tost_waiver_cp_boundary},
    {"mutation_rate_authority", test_mutation_rate_authority},
    {"absent_policy_never_weakens", test_absent_policy_never_weakens},
    {"verifier_power_blocks", test_verifier_power_blocks},
};

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> requested;
    bool list = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case") {
            if (i + 1 >= argc) {
                std::cerr << "test_seal_policy: --case requires a name\n";
                return 2;
            }
            requested.emplace_back(argv[++i]);
        } else if (arg == "--list") {
            list = true;
        } else {
            std::cerr << "test_seal_policy: unknown argument '" << arg << "'\n";
            return 2;
        }
    }

    if (list) {
        for (const NamedTest& t : kTests) std::cout << t.name << '\n';
        return 0;
    }

    if (requested.empty()) {
        for (const NamedTest& t : kTests) t.run();
    } else {
        for (const std::string& name : requested) {
            const NamedTest* found = nullptr;
            for (const NamedTest& t : kTests) {
                if (name == t.name) {
                    found = &t;
                    break;
                }
            }
            if (found == nullptr) {
                std::cerr << "test_seal_policy: unknown case '" << name << "'\n";
                return 2;
            }
            const int before = g_failed;
            found->run();
            if (g_failed == before) {
                std::cout << "PASS:" << name << '\n';
            } else {
                std::cerr << "RED:seal:raw-kill-rate-or-point-estimate-waiver\n";
            }
        }
    }

    std::cout << "seal_policy: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
