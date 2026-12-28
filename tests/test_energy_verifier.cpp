/*
 * B288 - energy-vector verifier loop.
 *
 * Cases:
 *   hard_term_vetoes_best_scalar - a candidate with the best (lowest) scalar
 *     score but a non-zero hard clause term is rejected; the hard-zero
 *     candidate is accepted.  A MODEL term arriving hard is demoted.
 *   model_term_never_hard - a MODEL-only violation never blocks acceptance.
 *   repair_reduces_failing_term - repair feedback (typed counterexamples)
 *     drives the specific failing term from 1 to 0 in round 1.
 *   budget_exhaustion - NODATA:verifier-exhausted at the call cap, no accept.
 *   cutwire_k1_no_repair_equals_single_pass - K=1, no repair: exactly one
 *     model call, same candidate as greedy single-pass.
 *   negative_control_disabled_verifier - verifier_enabled=false accepts a
 *     known-bad candidate the enabled verifier rejects (the verifier does
 *     the work).
 *   determinism - identical runs hash identical; a changed seed changes it.
 *   invalid_config_and_missing_seams - typed NODATA, zero model calls.
 *   text_checker_terms - built-in checker emits stable typed terms.
 *   fixture_measurement - 200 seeded tasks: energy loop vs greedy vs blind
 *     best-of-N at an equal per-task call cap (printed).
 *
 * Canonical probe: ./build/pB288/test_energy_verifier
 */

#include "cyber/energy_verifier.hpp"

#include <cmath>
#include <cstddef>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace cyber::energy;

int g_fail = 0;
int g_pass = 0;

void check(bool cond, const char* expr, int line) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::cerr << "FAIL line " << line << ": " << expr << "\n";
    }
}
#define CHECK(x) check(static_cast<bool>(x), #x, __LINE__)

EnergyTerm term(const char* id, EnergyKind kind, double v, bool hard,
                TermProvenance prov = TermProvenance::Deterministic,
                std::string ce = {}) {
    EnergyTerm t;
    t.id = id;
    t.kind = kind;
    t.value = v;
    t.hard = hard;
    t.provenance = prov;
    t.counterexample = std::move(ce);
    return t;
}

const EnergyTerm* find_term(const CandidateRecord& r, const char* id) {
    for (const auto& t : r.terms) {
        if (t.id == id) return &t;
    }
    return nullptr;
}

TextVerifierSpec ok_spec() {
    TextVerifierSpec s;
    s.required_tokens = {"OK"};
    return s;
}

void test_hard_term_vetoes_best_scalar() {
    /* A: hard clause violation with model.score=0 (scalar 1.0).  B: hard-zero
     * with worse soft model.score=50 (scalar 5.0 at weight 0.1).  A has the
     * strictly lower scalar yet must still lose on its hard clause term. */
    Checker checker = [](const Candidate& c) {
        if (c.id == "A") {
            return std::vector<EnergyTerm>{
                term("clause.required", EnergyKind::ClauseViolation, 1.0, true,
                     TermProvenance::Deterministic, "missing:OK"),
                term("model.score", EnergyKind::ModelScore, 0.0, true,
                     TermProvenance::Model)};
        }
        return std::vector<EnergyTerm>{
            term("clause.required", EnergyKind::ClauseViolation, 0.0, true),
            term("model.score", EnergyKind::ModelScore, 50.0, false,
                 TermProvenance::Model)};
    };
    Proposer proposer = [](std::size_t i, std::uint64_t, const std::vector<EnergyTerm>&, int) {
        return Candidate{i == 0 ? "A" : "B", i == 0 ? "bad" : "OK"};
    };
    EnergyVerifierConfig cfg;
    cfg.k_candidates = 2;
    cfg.max_repair_rounds = 0;
    cfg.seed = 7;
    EnergyReceipt r = run_energy_verifier(cfg, proposer, checker);
    CHECK(r.accepted_ok());
    CHECK(r.accepted && r.accepted->id == "B");
    CHECK(r.model_calls == 2);
    CHECK(r.candidates.size() == 2);
    /* A really did have the best scalar... */
    CHECK(r.candidates[0].scalar < r.candidates[1].scalar);
    /* ...its MODEL term was demoted from hard... */
    const EnergyTerm* mt = find_term(r.candidates[0], "model.score");
    CHECK(mt != nullptr && mt->demoted_from_hard && !mt->effective_hard());
    /* ...and it was still rejected on the hard clause term. */
    CHECK(!r.candidates[0].hard_zero);
    CHECK(r.candidates[1].accepted);
    std::cout << r.energy_table();
}

void test_model_term_never_hard() {
    Checker checker = [](const Candidate&) {
        return std::vector<EnergyTerm>{
            term("model.score", EnergyKind::ModelScore, 5.0, true,
                 TermProvenance::Model)};
    };
    Proposer proposer = [](std::size_t, std::uint64_t, const std::vector<EnergyTerm>&, int) {
        return Candidate{"only", "anything"};
    };
    EnergyVerifierConfig cfg;
    cfg.k_candidates = 1;
    cfg.max_repair_rounds = 0;
    EnergyReceipt r = run_energy_verifier(cfg, proposer, checker);
    CHECK(r.accepted_ok());
    CHECK(r.candidates[0].hard_zero);
    CHECK(r.candidates[0].terms[0].demoted_from_hard);
}

void test_repair_reduces_failing_term() {
    Checker checker = make_text_checker(ok_spec());
    bool saw_clause_feedback = false;
    Proposer proposer = [&](std::size_t, std::uint64_t,
                            const std::vector<EnergyTerm>& ce, int round) {
        if (round == 0) return Candidate{"draft", "no token here"};
        for (const auto& t : ce) {
            if (t.id == "clause.required" && t.is_violated()) saw_clause_feedback = true;
        }
        return Candidate{"repaired", "OK now {done}"};
    };
    EnergyVerifierConfig cfg;
    cfg.k_candidates = 1;
    cfg.max_repair_rounds = 2;
    cfg.repair_width = 1;
    cfg.seed = 3;
    EnergyReceipt r = run_energy_verifier(cfg, proposer, checker);
    CHECK(r.accepted_ok());
    CHECK(r.accepted && r.accepted->id == "repaired");
    CHECK(r.rounds_used == 1);
    CHECK(r.model_calls == 2);
    CHECK(saw_clause_feedback);
    const EnergyTerm* before = find_term(r.candidates[0], "clause.required");
    const EnergyTerm* after = find_term(r.candidates[1], "clause.required");
    CHECK(before && before->value == 1.0);
    CHECK(after && after->value == 0.0);
    std::cout << r.energy_table();
}

void test_budget_exhaustion() {
    Checker checker = make_text_checker(ok_spec());
    Proposer proposer = [](std::size_t i, std::uint64_t, const std::vector<EnergyTerm>&, int) {
        return Candidate{"bad" + std::to_string(i), "still bad"};
    };
    EnergyVerifierConfig cfg;
    cfg.k_candidates = 2;
    cfg.max_repair_rounds = 5;
    cfg.max_model_calls = 3;
    EnergyReceipt r = run_energy_verifier(cfg, proposer, checker);
    CHECK(!r.accepted_ok());
    CHECK(r.verdict == "NODATA:verifier-exhausted");
    CHECK(r.nodata == "NODATA:verifier-exhausted");
    CHECK(!r.accepted.has_value());
    CHECK(r.model_calls == 3);
    CHECK(r.candidates.size() == 3);
    /* Round exhaustion (no call cap) is the same typed verdict. */
    cfg.max_model_calls = 0;
    cfg.max_repair_rounds = 1;
    r = run_energy_verifier(cfg, proposer, checker);
    CHECK(r.verdict == "NODATA:verifier-exhausted");
    CHECK(r.model_calls == 3); /* 2 initial + 1 repair */
}

void test_cutwire_k1_equals_single_pass() {
    Checker checker = make_text_checker(ok_spec());
    Proposer proposer = [](std::size_t, std::uint64_t, const std::vector<EnergyTerm>&, int) {
        return Candidate{"candidate", "missing required word"};
    };
    EnergyVerifierConfig cfg;
    cfg.k_candidates = 1;
    cfg.max_repair_rounds = 0;
    cfg.seed = 11;
    EnergyReceipt verified = run_energy_verifier(cfg, proposer, checker);
    EnergyReceipt greedy = run_greedy_single_pass(cfg, proposer);
    CHECK(verified.model_calls == 1);
    CHECK(greedy.model_calls == 1);
    CHECK(greedy.accepted && verified.candidates[0].id == greedy.accepted->id);
    CHECK(greedy.accepted && greedy.accepted->text == "missing required word");
    CHECK(!verified.accepted_ok()); /* K=1,no-repair verified == single-pass judged */
    CHECK(verified.verdict == "NODATA:verifier-exhausted");
}

void test_negative_control_disabled_verifier() {
    Checker checker = make_text_checker(ok_spec());
    Proposer proposer = [](std::size_t, std::uint64_t, const std::vector<EnergyTerm>&, int) {
        return Candidate{"known-bad", "definitely missing the token"};
    };
    EnergyVerifierConfig cfg;
    cfg.k_candidates = 1;
    cfg.max_repair_rounds = 0;
    /* Enabled: rejected. */
    EnergyReceipt on = run_energy_verifier(cfg, proposer, checker);
    CHECK(!on.accepted_ok());
    /* Cut-wire: the same known-bad candidate is accepted unchecked. */
    cfg.verifier_enabled = false;
    EnergyReceipt off = run_energy_verifier(cfg, proposer, checker);
    CHECK(off.accepted_ok());
    CHECK(off.verdict == "ACCEPTED:no-verifier-cutwire");
    CHECK(off.accepted && off.accepted->id == "known-bad");
    CHECK(off.candidates.size() == 1 && off.candidates[0].terms.empty());
}

void test_determinism() {
    auto run_once = [](std::uint64_t seed) {
        Checker checker = make_text_checker(ok_spec());
        Proposer proposer = [seed](std::size_t i, std::uint64_t derived,
                                   const std::vector<EnergyTerm>&, int) {
            (void)seed;
            (void)derived;
            return Candidate{"c" + std::to_string(i),
                             i == 2 ? "OK" : "nope"};
        };
        EnergyVerifierConfig cfg;
        cfg.k_candidates = 3;
        cfg.max_repair_rounds = 0;
        cfg.seed = seed;
        return run_energy_verifier(cfg, proposer, checker);
    };
    EnergyReceipt a = run_once(42);
    EnergyReceipt b = run_once(42);
    CHECK(a.sha256 == b.sha256);
    CHECK(a.canonical_payload() == b.canonical_payload());
    CHECK(a.sha256.size() == 64);
    EnergyReceipt c = run_once(43);
    CHECK(c.sha256 != a.sha256); /* seed is receipt-bound (negative control) */
    EnergyReceipt d = run_once(42);
    d.candidates[0].terms[0].value = 99.0; /* tamper changes the payload */
    CHECK(cyber::energy::scalarise(d.candidates[0].terms) != a.candidates[0].scalar);
}

void test_invalid_config_and_missing_seams() {
    Checker checker = make_text_checker(ok_spec());
    int calls = 0;
    Proposer proposer = [&](std::size_t, std::uint64_t, const std::vector<EnergyTerm>&, int) {
        ++calls;
        return Candidate{"x", "OK"};
    };
    EnergyVerifierConfig cfg;
    cfg.weights.clause = -1.0;
    EnergyReceipt r = run_energy_verifier(cfg, proposer, checker);
    CHECK(r.verdict == "NODATA:invalid-config");
    CHECK(calls == 0);
    cfg.weights.clause = std::nan("");
    r = run_energy_verifier(cfg, proposer, checker);
    CHECK(r.verdict == "NODATA:invalid-config");
    CHECK(calls == 0);
    cfg.weights.clause = 1.0;
    r = run_energy_verifier(cfg, Proposer{}, checker);
    CHECK(r.verdict == "NODATA:no-proposer");
    r = run_energy_verifier(cfg, proposer, Checker{});
    CHECK(r.verdict == "NODATA:no-checker");
    CHECK(calls == 0);
    /* Non-finite / negative checker values become hard violations. */
    Checker bad = [](const Candidate&) {
        return std::vector<EnergyTerm>{
            term("test.x", EnergyKind::TestFailure, std::nan(""), true)};
    };
    cfg.k_candidates = 1;
    cfg.max_repair_rounds = 0;
    r = run_energy_verifier(cfg, proposer, bad);
    CHECK(r.verdict == "NODATA:verifier-exhausted");
    CHECK(r.candidates[0].terms[0].value == 1.0);
}

void test_text_checker_terms() {
    TextVerifierSpec spec;
    spec.required_tokens = {"OK", "DONE"};
    spec.forbidden_tokens = {"SECRET"};
    spec.contradiction_pairs = {{"alpha", "beta"}};
    spec.max_bytes = 10;
    Checker checker = make_text_checker(spec);
    Candidate c{"c", "OK alpha beta SECRET NODATA:x {unclosed"};
    std::vector<EnergyTerm> terms = checker(c);
    CHECK(terms.size() == 6);
    CHECK(terms[0].id == "clause.required" && terms[0].value == 1.0); /* DONE */
    CHECK(terms[1].id == "clause.forbidden" && terms[1].value == 1.0);
    CHECK(terms[2].id == "kg.contradiction" && terms[2].value == 1.0);
    CHECK(terms[3].id == "compile.syntax" && terms[3].value == 1.0);
    CHECK(terms[4].id == "nodata.count" && terms[4].value == 1.0);
    CHECK(terms[5].id == "budget.length" && terms[5].value > 0.0);
    Candidate good{"g", "OK DONE"};
    terms = checker(good);
    for (const auto& t : terms) CHECK(t.value == 0.0);
    /* Kind names round-trip. */
    for (int i = 0; i < static_cast<int>(EnergyKind::Count); ++i) {
        auto k = static_cast<EnergyKind>(i);
        auto back = parse_energy_kind(energy_kind_name(k));
        CHECK(back && *back == k);
    }
}

void test_fixture_measurement() {
    EnergyVerifierConfig cfg;
    cfg.k_candidates = 4;
    cfg.max_repair_rounds = 1;
    cfg.repair_width = 1;
    cfg.seed = 42;
    const std::size_t tasks = 200;
    FixtureMeasurement m = measure_fixture(tasks, 42, cfg);
    std::cout << "fixture: " << m.describe() << "\n";
    CHECK(m.tasks == tasks);
    CHECK(m.greedy_calls == tasks);
    CHECK(m.energy_calls <= tasks * 5);
    CHECK(m.blind_calls == tasks * 5);
    /* The verifier loop must beat greedy single-pass and blind sampling at
     * the same per-task cap - otherwise the mechanism earns nothing. */
    CHECK(m.energy_passed > m.greedy_passed);
    CHECK(m.energy_passed >= m.blind_passed);
    /* Mock proposal success is ~35% per attempt, so greedy lands near 35%. */
    CHECK(m.greedy_passed > tasks / 5 && m.greedy_passed < tasks / 2);
}

} // namespace

int main(int argc, char** argv) {
    const std::string which = argc > 1 ? argv[1] : "";
    auto run = [&](const char* name, void (*fn)()) {
        if (which.empty() || which == name) {
            std::cout << "case " << name << "\n";
            fn();
        }
    };
    run("hard_term_vetoes_best_scalar", test_hard_term_vetoes_best_scalar);
    run("model_term_never_hard", test_model_term_never_hard);
    run("repair_reduces_failing_term", test_repair_reduces_failing_term);
    run("budget_exhaustion", test_budget_exhaustion);
    run("cutwire_k1_no_repair_equals_single_pass", test_cutwire_k1_equals_single_pass);
    run("negative_control_disabled_verifier", test_negative_control_disabled_verifier);
    run("determinism", test_determinism);
    run("invalid_config_and_missing_seams", test_invalid_config_and_missing_seams);
    run("text_checker_terms", test_text_checker_terms);
    run("fixture_measurement", test_fixture_measurement);

    std::cout << "energy_verifier: " << g_pass << " passed, " << g_fail << " failed\n";
    return g_fail == 0 ? 0 : 1;
}
