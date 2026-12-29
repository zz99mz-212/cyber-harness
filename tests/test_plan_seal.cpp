#include "cyber/plan_seal.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

using namespace cyber::planseal;

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

int g_failures = 0;

void check(bool cond, const char* what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

bool near(double a, double b) { return (a > b ? a - b : b - a) < 1e-12; }

bool contains(const std::vector<std::string>& values, const std::string& needle) {
    return std::find(values.begin(), values.end(), needle) != values.end();
}

CycleReceipt cycle(std::string id, std::string criteria, bool sealed,
                   std::string reason = {}) {
    CycleReceipt c;
    c.cycle_id    = std::move(id);
    c.plan_id     = "plan-1";
    c.goal_id     = "goal-1";
    c.target      = "src/x.cpp";
    c.criteria_id = std::move(criteria);
    c.sealed      = sealed;
    c.reason      = std::move(reason);
    c.verdict     = sealed ? "SEALED" : "REFUSED";
    c.sha256      = std::string(64, sealed ? 'a' : 'b');
    return c;
}

PlanSealRequest request(std::vector<std::string> criteria, std::size_t min_cycles = 1,
                        bool require_all = true) {
    PlanSealRequest r;
    r.plan_id             = "plan-1";
    r.kind                = cyber::metrology::GoalKind::Feature;
    r.acceptance_criteria = std::move(criteria);
    r.min_cycles          = min_cycles;
    r.require_all_cycles  = require_all;
    return r;
}

cyber::metrics::SealCensus make_census(
    const std::vector<std::pair<std::string, int>>& refusals, int seals = 1) {
    cyber::metrics::SealMetrics m;
    for (const auto& [reason, count] : refusals) {
        for (int i = 0; i < count; ++i) {
            cyber::metrics::CycleSample s;
            s.reason    = reason;
            s.attempted = true;
            s.sealed    = false;
            m.record(s);
        }
    }
    for (int i = 0; i < seals; ++i) {
        cyber::metrics::CycleSample s;
        s.attempted = true;
        s.sealed    = true;
        m.record(s);
    }
    return m.census();
}

PlanSealReceipt refused_receipt(std::vector<std::string> criteria,
                                std::string refused_reason) {
    return evaluate(request(std::move(criteria)),
                    {cycle("c1", "compile", true),
                     cycle("c2", "", false, std::move(refused_reason))});
}

/* Declares one fixture tunable into a fully local registry, so a dial test
 * never depends on the harness's real defaults. */
void declare_tunable(cyber::tune::TunableRegistry& reg, const char* name, double value,
                     double lo, double hi) {
    cyber::tune::Tunable t;
    t.name          = name;
    t.group         = "test";
    t.unit          = "units";
    t.description   = "plan-seal dial fixture";
    t.value         = value;
    t.default_value = value;
    t.min_value     = lo;
    t.max_value     = hi;
    t.source        = cyber::tune::TuneSource::CodeDefault;
    t.revision      = 0;
    std::string err;
    check(reg.declare(t, &err), "fixture tunable declares");
}

/* ------------------------------------------------------------------ */
/* Plan sealing                                                        */
/* ------------------------------------------------------------------ */

void test_three_cycle_plan_seals() {
    const auto r = evaluate(
        request({"compile", "tests", "abi"}, 3),
        {cycle("c1", "compile", true), cycle("c2", "tests", true),
         cycle("c3", "abi", true)});
    check(r.sealed, "3-cycle plan with full coverage seals");
    check(r.verdict == "SEALED", "verdict SEALED");
    check(r.cycles == 3 && r.sealed_cycles == 3, "cycle counts");
    check(r.satisfied.size() == 3, "all criteria satisfied");
    check(r.missing.empty() && r.violated.empty(), "nothing missing or violated");
    check(r.criterion_cycle.size() == 3, "criterion -> cycle map");
    check(r.criterion_cycle.at("tests") == "c2", "criterion maps to covering cycle");
    check(r.sha256.size() == 64, "receipt is sha256 bound");
    check(to_json(r).find("\"sealed\":true") != std::string::npos, "json carries the seal");
}

void test_refused_cycle_blocks() {
    const auto r = refused_receipt({"compile"}, "t4-repair-exhausted");
    check(!r.sealed, "a refused cycle blocks the plan");
    check(r.verdict == "REFUSED", "verdict REFUSED");
    check(contains(r.violated, "violated:c2:t4-repair-exhausted"),
          "typed refusal reason is preserved verbatim");
    check(r.satisfied.size() == 1 && r.missing.empty(), "criterion still covered");

    /* A refusal is a violation even when not every cycle is required. */
    const auto loose = evaluate(request({"compile"}, 1, false),
                               {cycle("c1", "compile", true),
                                cycle("c2", "", false, "no-oracle")});
    check(!loose.sealed, "refusal blocks even with require_all_cycles=false");
}

void test_uncovered_criterion_missing() {
    const auto r = evaluate(request({"compile", "tests"}),
                            {cycle("c1", "compile", true)});
    check(!r.sealed, "uncovered criterion cannot seal");
    check(contains(r.missing, "tests"), "missing names the uncovered criterion");
    check(!contains(r.missing, "compile"), "covered criterion is not missing");
    check(r.verdict == "REFUSED", "verdict REFUSED");
}

void test_no_criteria_is_nodata() {
    const auto r = evaluate(request({}), {cycle("c1", "compile", true)});
    check(!r.sealed, "a plan with no criteria never seals");
    check(r.verdict == "NODATA:no-acceptance-criteria", "typed NODATA verdict");
}

void test_min_cycles() {
    const auto r = evaluate(request({"compile"}, 3), {cycle("c1", "compile", true)});
    check(!r.sealed, "fewer than min_cycles cannot seal");
    check(r.verdict == "NODATA:insufficient-cycles", "typed insufficient-cycles verdict");
}

void test_require_all_cycles_flag() {
    const std::vector<CycleReceipt> cycles = {cycle("c1", "compile", true),
                                              cycle("c2", "", false)};
    const auto strict = evaluate(request({"compile"}, 1, true), cycles);
    check(!strict.sealed, "unsealed cycle blocks when all cycles are required");
    check(contains(strict.violated, "violated:c2:unsealed"), "typed unsealed violation");

    const auto loose = evaluate(request({"compile"}, 1, false), cycles);
    check(loose.sealed, "unsealed, non-refused cycle is tolerated when not required");
}

void test_determinism() {
    const std::vector<CycleReceipt> cycles = {
        cycle("c3", "abi", true), cycle("c1", "compile", true),
        cycle("c2", "tests", true), cycle("c4", "", false, "t4-repair-exhausted")};
    const auto first  = evaluate(request({"compile", "tests", "abi"}, 1), cycles);
    const auto second = evaluate(request({"compile", "tests", "abi"}, 1), cycles);

    std::vector<CycleReceipt> reversed(cycles.rbegin(), cycles.rend());
    const auto shuffled = evaluate(request({"compile", "tests", "abi"}, 1), reversed);

    check(first.sha256 == second.sha256, "same input -> same receipt hash");
    check(first.sha256 == shuffled.sha256, "cycle order does not change the receipt");
    check(canonical(first) == canonical(second), "canonical document is byte-stable");
}

/* ------------------------------------------------------------------ */
/* Dialing                                                             */
/* ------------------------------------------------------------------ */

void test_healthy_census_proposes_nothing() {
    cyber::tune::TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    const auto receipt = evaluate(request({"compile"}), {cycle("c1", "compile", true)});
    const auto dials   = propose_dials(receipt, make_census({}, 5), reg);
    check(dials.empty(), "healthy census proposes no dial");
}

void test_dials_follow_evidence_and_bounds() {
    cyber::tune::TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    const auto receipt = refused_receipt({"compile"}, "t4-repair-exhausted");

    /* Dominant T4/splice -> more repair rounds, inside the declared bounds. */
    {
        const auto dials = propose_dials(receipt, make_census({{"t4-repair-exhausted", 6},
                                                              {"no-oracle", 1}}, 2), reg);
        const auto it = std::find_if(dials.begin(), dials.end(), [](const Dial& d) {
            return d.tunable == "seal.repair_rounds";
        });
        check(it != dials.end(), "T4 dominance raises seal.repair_rounds");
        if (it != dials.end()) {
            check(it->value > 3.0, "dial raises the value");
            check(it->value >= it->min && it->value <= it->max, "dial stays in bounds");
            check(it->max == 32.0 && it->min == 0.0, "dial cites registry bounds");
            check(it->why.find("t4/splice=6") != std::string::npos,
                  "dial cites the census numbers that motivated it");
        }
    }

    /* Conductor truncation -> more conductor parallelism. */
    {
        const auto dials = propose_dials(
            receipt, make_census({{"conductor-nodes-truncated", 2}}), reg);
        const auto it = std::find_if(dials.begin(), dials.end(), [](const Dial& d) {
            return d.tunable == "conductor.max_parallel";
        });
        check(it != dials.end(), "truncation raises conductor.max_parallel");
        if (it != dials.end()) {
            check(it->value > 2.0 && it->value <= it->max, "conductor dial in bounds");
        }
    }

    /* Recall / no-oracle -> wider ANN beam. */
    {
        const auto dials = propose_dials(receipt, make_census({{"no-oracle", 4}}), reg);
        const auto it = std::find_if(dials.begin(), dials.end(), [](const Dial& d) {
            return d.tunable == "hnsw.ef_search";
        });
        check(it != dials.end(), "no-oracle raises hnsw.ef_search");
        if (it != dials.end()) {
            check(it->value > 82.0 && it->value <= it->max, "ef_search dial in bounds");
        }
    }

    /* A non-dominant family is not tuned. */
    {
        const auto dials = propose_dials(receipt, make_census({{"t4-repair-exhausted", 1},
                                                              {"rss", 5}}, 0), reg);
        const auto it = std::find_if(dials.begin(), dials.end(), [](const Dial& d) {
            return d.tunable == "retry.max_attempts";
        });
        check(it == dials.end(), "minority reason does not move a dial");
    }
}

void test_truncation_prefers_parallelism_knob() {
    /* Fixture A: the node ceiling AND both parallelism knobs are declared,
     * each below its maximum so a wrong lookup surfaces as a visible dial.
     * conductor.max_parallel must win the ordered tie-break. */
    cyber::tune::TunableRegistry reg;
    declare_tunable(reg, "conductor.max_nodes", 64.0, 4.0, 256.0);
    declare_tunable(reg, "conductor.max_parallel", 2.0, 1.0, 256.0);
    declare_tunable(reg, "tournament.max_parallel", 2.0, 1.0, 256.0);

    const auto receipt = refused_receipt({"compile"}, "conductor-nodes-truncated");
    const auto census  = make_census({{"conductor-nodes-truncated", 2}}, 0);
    const auto dials   = propose_dials(receipt, census, reg);

    check(dials.size() == 1, "A: truncation with every knob yields exactly one dial");
    if (dials.size() == 1) {
        check(dials.front().tunable == "conductor.max_parallel",
              "A: truncation dials conductor.max_parallel");
        check(dials.front().tunable != "conductor.max_nodes",
              "A: truncation never dials the node ceiling");
        check(dials.front().value > 2.0, "A: truncation raises max_parallel");
    }

    /* Control (non-vacuous): with the conductor parallelism knob absent, the
     * ordered list must fall through to tournament.max_parallel - never back
     * to the node ceiling, which is declared and raisable here. */
    cyber::tune::TunableRegistry fallback_reg;
    declare_tunable(fallback_reg, "conductor.max_nodes", 64.0, 4.0, 256.0);
    declare_tunable(fallback_reg, "tournament.max_parallel", 2.0, 1.0, 256.0);
    const auto fallback = propose_dials(receipt, census, fallback_reg);
    check(fallback.size() == 1, "A-control: fallback yields exactly one dial");
    if (fallback.size() == 1) {
        check(fallback.front().tunable == "tournament.max_parallel",
              "A-control: ordered list falls to tournament.max_parallel");
        check(fallback.front().tunable != "conductor.max_nodes",
              "A-control: node ceiling is never the fallback");
    }
}

void test_truncation_without_parallelism_knob_is_nodata() {
    /* Fixture B: only the node ceiling is declared (plus an unrelated knob).
     * It must NOT be borrowed as a parallelism fallback: the row is a typed
     * absence, and the directive keeps it as evidence without parking. */
    cyber::tune::TunableRegistry reg;
    declare_tunable(reg, "conductor.max_nodes", 64.0, 4.0, 256.0);
    declare_tunable(reg, "retry.max_attempts", 3.0, 1.0, 64.0);

    const auto receipt = refused_receipt({"compile"}, "conductor-nodes-truncated");
    const auto census  = make_census({{"conductor-nodes-truncated", 4}}, 0);
    const auto dials   = propose_dials(receipt, census, reg);

    check(dials.size() == 1, "B: missing parallelism knob yields one typed row");
    if (dials.size() == 1) {
        check(dials.front().tunable.rfind("NODATA:", 0) == 0,
              "B: missing parallelism knob is typed NODATA");
        check(dials.front().tunable.find("conductor-parallelism") != std::string::npos,
              "B: NODATA names the conductor-parallelism family");
        check(dials.front().tunable != "conductor.max_nodes",
              "B: node ceiling is never a parallelism fallback");
        check(dials.front().why.find("conductor.max_nodes") != std::string::npos,
              "B: NODATA why says the node ceiling is not parallelism");
    }

    const auto d = derive_directive(receipt, census, reg);
    check(d.dial_proposals.empty(), "B: NODATA row is not carried as a dial");
    check(d.reason.find("NODATA:conductor-parallelism") != std::string::npos,
          "B: directive reason records the typed absence");
    check(d.evidence.find("NODATA:conductor-parallelism") != std::string::npos,
          "B: directive evidence records the typed absence");
    check(d.reason.find("decision=nodata") != std::string::npos,
          "B: repeated gap with no knob records decision=nodata");
    check(!d.park, "B: a missing knob does not park the plan");
}

void test_truncation_empty_registry_is_typed_absence() {
    cyber::tune::TunableRegistry reg; /* nothing declared */
    const auto receipt = refused_receipt({"compile"}, "conductor-nodes-truncated");
    const auto dials =
        propose_dials(receipt, make_census({{"conductor-nodes-truncated", 2}}, 0), reg);

    check(!dials.empty(), "C: empty registry still reports typed absence");
    bool saw_parallel_nodata = false;
    bool all_nodata          = true;
    for (const Dial& d : dials) {
        if (d.tunable.rfind("NODATA:", 0) != 0) all_nodata = false;
        if (d.tunable.find("conductor-parallelism") != std::string::npos) {
            saw_parallel_nodata = true;
        }
    }
    check(all_nodata, "C: empty registry yields only typed absence");
    check(saw_parallel_nodata, "C: conductor-parallelism absence is present");
}

void test_apply_dials() {
    cyber::tune::TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);

    Dial good;
    good.tunable = "retry.max_attempts";
    good.value   = 5.0;
    good.min     = 1.0;
    good.max     = 64.0;
    good.why     = "test:t4-dominant";

    std::string err;
    check(apply_dials(reg, {good}, &err), "in-bounds dial applies");
    const auto applied = reg.get("retry.max_attempts");
    check(applied && near(applied->value, 5.0), "value applied");
    check(applied && applied->source == cyber::tune::TuneSource::Measured,
          "source is Measured");
    check(reg.ledger().find("test:t4-dominant") != std::string::npos,
          "reason reaches the audited ledger");

    Dial bad = good;
    bad.value = 1000.0;
    err.clear();
    check(!apply_dials(reg, {bad}, &err), "out-of-bounds dial is refused");
    check(err.find("out-of-bounds") != std::string::npos, "typed out-of-bounds error");
    const auto unchanged = reg.get("retry.max_attempts");
    check(unchanged && near(unchanged->value, 5.0), "refused dial leaves value untouched");

    Dial unknown = good;
    unknown.tunable = "does.not.exist";
    err.clear();
    check(!apply_dials(reg, {unknown}, &err), "unknown tunable is refused");
    check(err.find("unknown-tunable") != std::string::npos, "typed unknown-tunable error");
}

/* ------------------------------------------------------------------ */
/* Research directive                                                  */
/* ------------------------------------------------------------------ */

void test_refused_plan_yields_directive() {
    cyber::tune::TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    const auto receipt = refused_receipt({"compile"}, "t4-repair-exhausted");
    const auto census  = make_census({{"t4-repair-exhausted", 3}}, 1);
    const auto d       = derive_directive(receipt, census, reg);

    check(d.plan_id == "plan-1", "directive keeps the plan id");
    check(d.gap == "violated:c2:t4-repair-exhausted", "gap is the exact blocker");
    check(d.evidence.find("violated:c2:t4-repair-exhausted") != std::string::npos,
          "evidence quotes the exact violation");
    check(d.evidence.find("verdict=REFUSED") != std::string::npos,
          "evidence carries the verdict");
    check(!d.hypothesis_space.empty(), "hypothesis space is non-empty");
    check(contains(d.hypothesis_space, "repair-synthesis"),
          "repair-synthesis is proposed for a T4 gap");
    check(!d.dial_proposals.empty(), "T4 dominance yields a dial proposal");
    check(d.suggested_goal_kind == "correctness", "suggested kind is correctness");
    check(!d.park, "a fixable plan does not park");

    const std::string json = directive_to_json(d);
    check(json.front() == '{' && json.back() == '}', "directive serializes to JSON");
    check(json.find("\"gap\":\"violated:c2:t4-repair-exhausted\"") != std::string::npos,
          "JSON carries the gap");
    check(json.find("\"dial_proposals\":[") != std::string::npos,
          "JSON nests the dial proposals");
}

void test_missing_gap_hypotheses() {
    cyber::tune::TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    const auto receipt = evaluate(request({"compile", "tests"}),
                                  {cycle("c1", "compile", true)});
    const auto d = derive_directive(receipt, make_census({}), reg);
    check(d.gap == "missing:tests", "gap names the uncovered criterion");
    check(d.evidence.find("missing=tests") != std::string::npos,
          "evidence lists the missing criterion exactly");
    check(contains(d.hypothesis_space, "extend-oracle"),
          "a missing criterion suggests extending the oracle");
    check(contains(d.hypothesis_space, "add-bench-axis"),
          "a missing criterion suggests a bench axis");
}

void test_repeated_gap_tightens() {
    cyber::tune::TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    /* No criteria at all, and the census keeps refusing: tighten the policy. */
    const auto receipt = evaluate(request({}), {cycle("c1", "", false, "ambiguous")});
    const auto d       = derive_directive(receipt, make_census({{"ambiguous", 4}}), reg);

    check(d.reason.find("decision=tighten") != std::string::npos,
          "repeated gap records the tighten decision");
    check(d.dial_proposals.size() == 1, "tighten proposes exactly one dial");
    if (d.dial_proposals.size() == 1) {
        const Dial& dial = d.dial_proposals.front();
        check(dial.tunable == "mutation.min_kill_rate", "tightens the mutation floor");
        check(dial.value > dial.min && dial.value <= dial.max, "tighten stays in bounds");
        check(dial.why.find("stricter evidence") != std::string::npos,
              "tighten records why");
    }
}

void test_repeated_gap_loosens_within_floors() {
    cyber::tune::TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    std::string err;
    check(reg.set("mutation.min_kill_rate", 0.95, cyber::tune::TuneSource::Operator,
                  "test:setup", &err),
          "test raises the mutation floor above its minimum");

    const auto receipt = evaluate(request({"compile"}),
                                  {cycle("c1", "compile", true),
                                   cycle("c2", "", false, "unclassifiable-gap")});
    const auto d = derive_directive(receipt, make_census({{"unclassifiable-gap", 4}}), reg);

    check(d.reason.find("decision=loosen") != std::string::npos,
          "repeated gap with no resource dial loosens the policy");
    check(d.dial_proposals.size() == 1, "loosen proposes exactly one dial");
    if (d.dial_proposals.size() == 1) {
        const Dial& dial = d.dial_proposals.front();
        check(dial.tunable == "mutation.min_kill_rate", "loosens the mutation floor");
        check(dial.value >= dial.min && dial.value < 0.95, "loosen moves down but in bounds");
        check(dial.min == 0.85, "loosen never goes below the code floor");
    }
}

void test_unachievable_plan_parks() {
    cyber::tune::TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    /* Default registry: every policy knob is already at its floor, and the
     * repeated gap matches no resource dial family. */
    const auto receipt = evaluate(request({"compile"}),
                                  {cycle("c1", "compile", true),
                                   cycle("c2", "", false, "unclassifiable-gap")});
    const auto d = derive_directive(receipt, make_census({{"unclassifiable-gap", 4}}), reg);

    check(d.park, "unachievable plan parks");
    check(d.reason.find("park") != std::string::npos, "park reason is recorded");
    check(d.dial_proposals.empty(), "parked directive carries no dials");
    check(!d.hypothesis_space.empty(), "parked directive keeps its hypotheses");
    check(d.suggested_goal_kind == "refactor", "parked plan suggests a refactor goal");
}

void test_sealed_plan_has_no_directive() {
    cyber::tune::TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    const auto receipt = evaluate(request({"compile"}), {cycle("c1", "compile", true)});
    const auto d       = derive_directive(receipt, make_census({{"t4", 9}}), reg);
    check(d.gap.empty(), "sealed plan yields no gap");
    check(d.hypothesis_space.empty(), "sealed plan yields no hypothesis");
    check(d.dial_proposals.empty(), "sealed plan yields no dials");
    check(!d.park, "sealed plan is not parked");
}

void test_directive_determinism() {
    cyber::tune::TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    const auto receipt = refused_receipt({"compile"}, "t4-repair-exhausted");
    const auto census  = make_census({{"t4-repair-exhausted", 3}}, 1);
    const auto first   = derive_directive(receipt, census, reg);
    const auto second  = derive_directive(receipt, census, reg);
    check(directive_to_json(first) == directive_to_json(second),
          "directive JSON is deterministic");
}

/* ------------------------------------------------------------------ */
/* Evolution step                                                      */
/* ------------------------------------------------------------------ */

struct EvolutionFixture {
    cyber::tune::TunableRegistry registry;
    cyber::seal::SealPolicy      policy = cyber::seal::default_policy();

    EvolutionFixture() { cyber::tune::declare_harness_tunables(registry); }
};

void test_evolve_sealed_plan() {
    EvolutionFixture f;
    auto census = make_census({{"t4-repair-exhausted", 9}}, 1);
    const auto step =
        evolve_once(request({"compile"}), {cycle("c1", "compile", true)}, census,
                    f.registry, f.policy);

    check(step.decision == "evolved", "sealed plan evolves");
    check(step.receipt.sealed, "step carries the sealed receipt");
    check(step.dials.empty() && step.applied.empty(), "sealed plan has no dials");
    check(step.directive.gap.empty(), "sealed plan has no directive gap");
    check(step.sha256.size() == 64, "step is sha256 bound");
}

void test_evolve_refused_plan_directs() {
    EvolutionFixture f;
    auto census = make_census({{"t4-repair-exhausted", 6}, {"no-oracle", 1}}, 2);
    const auto step = evolve_once(
        request({"compile"}),
        {cycle("c1", "compile", true), cycle("c2", "", false, "t4-repair-exhausted")},
        census, f.registry, f.policy);

    check(step.decision == "directed", "refused plan with an applied dial is directed");
    check(!step.directive.gap.empty(), "directed step carries a directive");
    check(!step.applied.empty(), "at least one dial applied");
    check(step.dials.size() >= step.applied.size(), "dials holds the proposals");

    for (const Dial& dial : step.applied) {
        const auto tunable = f.registry.get(dial.tunable);
        check(tunable.has_value(), "applied dial names a declared tunable");
        if (tunable) {
            check(near(tunable->value, dial.value), "applied dial reached the registry");
            check(tunable->value >= tunable->min_value &&
                      tunable->value <= tunable->max_value,
                  "applied dial stays in bounds");
        }
        check(dial.why.rfind("refused:", 0) != 0, "applied dial is not tagged refused");
    }
    check(f.registry.ledger().find("census") != std::string::npos,
          "applied dial went through the audited ledger");
}

void test_evolve_refuses_floor_break() {
    EvolutionFixture f;
    std::string err;
    check(f.registry.set("mutation.min_kill_rate", 0.90,
                         cyber::tune::TuneSource::Operator, "test:setup", &err),
          "test raises the mutation knob above its floor");

    auto census = make_census({{"unclassifiable-gap", 4}});
    const auto step = evolve_once(
        request({"compile"}),
        {cycle("c1", "compile", true), cycle("c2", "", false, "unclassifiable-gap")},
        census, f.registry, f.policy);

    check(step.decision == "held", "a floor-breaking dial leaves the step held");
    check(step.applied.empty(), "nothing applied");
    check(!step.dials.empty(), "the refused proposal is kept");

    bool refused_recorded = false;
    for (const Dial& dial : step.dials) {
        if (dial.why.rfind("refused:", 0) == 0) refused_recorded = true;
    }
    check(refused_recorded, "refused dial records its reason");
    check(step.directive.evidence.find("refused-dial=") != std::string::npos,
          "directive evidence records the refused dial");

    const auto knob = f.registry.get("mutation.min_kill_rate");
    check(knob && near(knob->value, 0.90), "refused dial left the value untouched");

    Dial out_of_bounds;
    out_of_bounds.tunable = "retry.max_attempts";
    out_of_bounds.value   = 1000.0;
    out_of_bounds.min     = 1.0;
    out_of_bounds.max     = 64.0;
    std::string reason;
    check(!dial_allowed(out_of_bounds, f.registry, f.policy,
                        cyber::metrology::GoalKind::Feature, &reason),
          "out-of-bounds dial is refused");
    check(reason.find("out-of-bounds") != std::string::npos,
          "typed out-of-bounds reason");

    Dial below_floor;
    below_floor.tunable = "mutation.min_kill_rate";
    below_floor.value   = 0.85;
    below_floor.min     = 0.85;
    below_floor.max     = 1.0;
    reason.clear();
    check(!dial_allowed(below_floor, f.registry, f.policy,
                        cyber::metrology::GoalKind::Feature, &reason),
          "below-floor dial is refused");
    check(reason.find("below-floor") != std::string::npos, "typed below-floor reason");
}

void test_evolve_honesty_floor_breach() {
    EvolutionFixture f;

    /* Dial contract: a mutation floor below 0.85 is an honesty breach, not a
     * generic bounds error. */
    Dial breach;
    breach.tunable = "mutation.min_kill_rate";
    breach.value   = 0.50;
    breach.min     = 0.85;
    breach.max     = 1.0;
    std::string reason;
    check(!dial_allowed(breach, f.registry, f.policy,
                        cyber::metrology::GoalKind::Performance, &reason),
          "lowering the mutation floor below 0.85 is refused");
    check(reason.find("RED:honesty-floor-breach") != std::string::npos,
          "refusal is the honesty-floor breach");
    check(reason.find("below-floor") != std::string::npos, "typed below-floor class");

    /* End to end through evolve_once.  A fixture registry whose minimum is
     * 0.0 lets the loosen policy propose 0.81 from 0.86; evolve_once must
     * refuse it and leave the registry untouched. */
    cyber::tune::TunableRegistry reg;
    declare_tunable(reg, "mutation.min_kill_rate", 0.86, 0.0, 1.0);
    cyber::seal::SealPolicy policy = cyber::seal::default_policy();
    auto census = make_census({{"unclassifiable-gap", 4}});
    const auto step = evolve_once(
        request({"compile"}),
        {cycle("c1", "compile", true), cycle("c2", "", false, "unclassifiable-gap")},
        census, reg, policy);

    check(step.decision == "held", "a floor-breaking action leaves the step held");
    check(step.applied.empty(), "nothing applied");
    bool breach_recorded = false;
    for (const Dial& dial : step.dials) {
        if (dial.why.find("RED:honesty-floor-breach") != std::string::npos) {
            breach_recorded = true;
        }
    }
    check(breach_recorded, "the refused proposal carries RED:honesty-floor-breach");
    check(step.directive.evidence.find("refused-dial=mutation.min_kill_rate") !=
              std::string::npos,
          "directive evidence records the refused dial");
    const auto knob = reg.get("mutation.min_kill_rate");
    check(knob && near(knob->value, 0.86) && knob->revision == 0,
          "refused action left value and revision untouched");
}

void test_evolve_writes_only_through_registry() {
    EvolutionFixture f;

    std::map<std::string, std::pair<double, uint64_t>> before;
    for (const auto& t : f.registry.all()) before[t.name] = {t.value, t.revision};
    const std::string ledger_before = f.registry.ledger();

    auto census = make_census({{"t4-repair-exhausted", 6}, {"no-oracle", 1}}, 2);
    const auto step = evolve_once(
        request({"compile"}),
        {cycle("c1", "compile", true), cycle("c2", "", false, "t4-repair-exhausted")},
        census, f.registry, f.policy);
    check(step.decision == "directed", "fixture directs at least one dial");
    check(!step.applied.empty(), "fixture applied at least one dial");

    for (const auto& t : f.registry.all()) {
        const auto it = before.find(t.name);
        if (it == before.end()) continue;
        uint64_t expected_writes = 0;
        for (const Dial& d : step.applied) {
            if (d.tunable == t.name) ++expected_writes;
        }
        check(t.revision == it->second.second + expected_writes,
              "each accepted action is exactly one registry write");
        if (expected_writes == 0) {
            check(t.value == it->second.first, "no dial, no field mutation");
        }
    }

    const std::string ledger_after = f.registry.ledger();
    const auto newlines = [](const std::string& s) {
        return std::count(s.begin(), s.end(), '\n');
    };
    check(newlines(ledger_after) - newlines(ledger_before) ==
              static_cast<long>(step.applied.size()),
          "every accepted action reached the audited ledger");
}

void test_evolve_parks() {
    EvolutionFixture f;
    auto census = make_census({{"unclassifiable-gap", 4}});
    const auto step = evolve_once(
        request({"compile"}),
        {cycle("c1", "compile", true), cycle("c2", "", false, "unclassifiable-gap")},
        census, f.registry, f.policy);

    check(step.decision == "parked", "unlevered repeated gap parks");
    check(step.directive.park, "directive is parked");
    check(step.dials.empty() && step.applied.empty(), "parked step carries no dials");
    check(step.directive.reason.find("park") != std::string::npos,
          "park reason is recorded");
}

void test_evolution_step_jsonl_roundtrip() {
    EvolutionFixture f;
    auto census = make_census({{"t4-repair-exhausted", 6}}, 1);
    const auto step = evolve_once(
        request({"compile"}),
        {cycle("c1", "compile", true), cycle("c2", "", false, "t4-repair-exhausted")},
        census, f.registry, f.policy);
    check(step.decision == "directed", "round-trip fixture is directed");

    const std::string path = kScratch + "/evolution_step_test.jsonl";
    std::remove(path.c_str());
    std::string err;
    check(append_step(path, step, &err), "step appends to the JSONL ledger");

    EvolutionStep loaded;
    check(load_last(path, &loaded), "the last step loads back");
    check(to_json(loaded) == to_json(step), "round-trip is byte-identical");
    check(loaded.sha256 == step.sha256, "round-trip preserves the hash");
    check(loaded.applied.size() == step.applied.size(),
          "round-trip preserves applied dials");
    check(loaded.directive.evidence == step.directive.evidence,
          "round-trip preserves evidence");

    EvolutionFixture f2;
    auto census2 = make_census({{"t4-repair-exhausted", 1}}, 1);
    const auto step2 =
        evolve_once(request({"compile"}), {cycle("c1", "compile", true)}, census2,
                    f2.registry, f2.policy);
    check(append_step(path, step2, &err), "second step appends");
    EvolutionStep newest;
    check(load_last(path, &newest), "newest step loads");
    check(newest.decision == "evolved", "load_last returns the newest line");

    std::remove(path.c_str());
}

void test_evolution_step_determinism() {
    const auto run = []() {
        EvolutionFixture f;
        auto census = make_census({{"t4-repair-exhausted", 6}, {"no-oracle", 2}}, 1);
        return evolve_once(
            request({"compile"}),
            {cycle("c1", "compile", true), cycle("c2", "", false, "t4-repair-exhausted")},
            census, f.registry, f.policy);
    };
    const auto first  = run();
    const auto second = run();
    check(first.sha256 == second.sha256, "equal inputs -> equal step hash");
    check(to_json(first) == to_json(second), "equal inputs -> equal step JSON");
    check(dials_to_json(first.dials) == dials_to_json(second.dials),
          "equal inputs -> identical dial proposals");
    check(dials_to_json(first.applied) == dials_to_json(second.applied),
          "equal inputs -> identical applied set");
}

} // namespace

int main() {
    test_three_cycle_plan_seals();
    test_refused_cycle_blocks();
    test_uncovered_criterion_missing();
    test_no_criteria_is_nodata();
    test_min_cycles();
    test_require_all_cycles_flag();
    test_determinism();

    test_healthy_census_proposes_nothing();
    test_dials_follow_evidence_and_bounds();
    test_truncation_prefers_parallelism_knob();
    test_truncation_without_parallelism_knob_is_nodata();
    test_truncation_empty_registry_is_typed_absence();
    test_apply_dials();

    test_refused_plan_yields_directive();
    test_missing_gap_hypotheses();
    test_repeated_gap_tightens();
    test_repeated_gap_loosens_within_floors();
    test_unachievable_plan_parks();
    test_sealed_plan_has_no_directive();
    test_directive_determinism();

    test_evolve_sealed_plan();
    test_evolve_refused_plan_directs();
    test_evolve_refuses_floor_break();
    test_evolve_honesty_floor_breach();
    test_evolve_writes_only_through_registry();
    test_evolve_parks();
    test_evolution_step_jsonl_roundtrip();
    test_evolution_step_determinism();

    if (g_failures != 0) {
        std::fprintf(stderr, "%d plan-seal check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("plan_seal: all checks passed\n");
    return 0;
}
