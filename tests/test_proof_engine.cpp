/* Plan 25 - restricted proof engine tests (directive D9, item "R").
 *
 * Every positive verdict is checked to be PROVED_RESTRICTED, never a bare
 * PROVED: a finite-domain or numerically-checked proof is not a theorem. */

#include "cyber/proof_engine.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

/* The test is the independent judge of the z3-backed certificates: it runs its
 * own z3 queries instead of trusting the engine's helper. */
#if defined(__has_include)
#  if __has_include(<z3++.h>)
#    include <z3++.h>
#    define TEST_HAS_Z3 1
#  endif
#endif

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool cond, const char* what) {
    ++g_checks;
    if (!cond) {
        ++g_failures;
        std::cerr << "FAIL: " << what << '\n';
    }
}

bool is_prime(std::int64_t n) {
    if (n < 2) return false;
    for (std::int64_t d = 2; d * d <= n; ++d) {
        if (n % d == 0) return false;
    }
    return true;
}

/* Test-local serialization of every certificate field, used for the
 * byte-identical determinism check. */
std::string serialize(const cyber::proof::Certificate& c) {
    std::ostringstream os;
    os << c.claim_id << '|' << cyber::proof::to_string(c.cls) << '|' << c.verdict << '|'
       << c.premises << '|' << c.domain << '|' << c.counterexample << '|'
       << c.has_counterexample << '|' << c.checks << '|' << c.reason << '|' << c.sha256;
    return os.str();
}

cyber::proof::Claim sum_odd_claim() {
    cyber::proof::Claim c;
    c.id = "sum-first-n-odd";
    c.statement = "sum_{k=1..n}(2k-1) == n^2";
    c.predicate = [](std::int64_t n) {
        std::int64_t sum = 0;
        for (std::int64_t k = 1; k <= n; ++k) sum += 2 * k - 1;
        return sum == n * n;
    };
    c.lo = 0;
    c.hi = 64;
    return c;
}

} // namespace

int main() {
    using cyber::proof::Certificate;
    using cyber::proof::Claim;
    using cyber::proof::ProofClass;
    using cyber::proof::prove_claim;

    /* 1. Induction: sum of the first n odd numbers = n^2, restricted. */
    {
        const Claim c = sum_odd_claim();
        const Certificate cert = prove_claim(c, ProofClass::Induction, 64);
        check(cert.verdict == "PROVED_RESTRICTED", "odd-sum induction admits restricted proof");
        check(cert.cls == ProofClass::Induction, "odd-sum certificate names Induction");
        check(cert.domain == "[0,64]", "odd-sum certificate names its finite domain");
        check(!cert.premises.empty(), "odd-sum certificate carries a premise");
        check(cert.sha256.size() == 64, "odd-sum certificate is SHA-bound");
        std::cout << "test1 odd-sum: verdict=" << cert.verdict << " cls="
                  << cyber::proof::to_string(cert.cls) << " domain=" << cert.domain
                  << " checks=" << cert.checks << '\n';
    }

    /* 2. Refutation: n^2 + n + 41 is not prime for every n in a window. */
    {
        Claim c;
        c.id = "euler-polynomial-prime";
        c.statement = "n^2 + n + 41 is prime for all n in [0,100]";
        c.predicate = [](std::int64_t n) { return is_prime(n * n + n + 41); };
        c.lo = 0;
        c.hi = 100;
        const Certificate cert = prove_claim(c, ProofClass::Induction, 64);
        check(cert.verdict == "REFUTED", "false prime claim is refuted");
        check(cert.has_counterexample, "refutation carries a counterexample flag");
        check(cert.counterexample == 40, "counterexample is n=40 (41^2)");
        check(!c.predicate(cert.counterexample), "counterexample actually fails the predicate");
        check(cert.sha256.size() == 64, "refutation certificate is SHA-bound");
        std::cout << "test2 euler: verdict=" << cert.verdict << " witness="
                  << cert.counterexample << " checks=" << cert.checks << '\n';
    }

    /* 3. Finite exhaustion on [0,100]. */
    {
        Claim c;
        c.id = "square-dominates";
        c.statement = "n^2 >= n for all n in [0,100]";
        c.predicate = [](std::int64_t n) { return n * n >= n; };
        c.lo = 0;
        c.hi = 100;
        const Certificate cert = prove_claim(c, ProofClass::FiniteExhaustion, 1);
        check(cert.verdict == "PROVED_RESTRICTED", "finite exhaustion proves on [0,100]");
        check(cert.cls == ProofClass::FiniteExhaustion, "certificate names FiniteExhaustion");
        check(cert.domain == "[0,100]", "exhaustion certificate states its domain");
        check(cert.checks == 101, "exhaustion evaluated every point exactly once");
        std::cout << "test3 exhaustion: verdict=" << cert.verdict << " domain=" << cert.domain
                  << " checks=" << cert.checks << '\n';
    }

    /* 4. Empty and oversized domains are NODATA, never PROVED. */
    {
        Claim empty;
        empty.id = "empty";
        empty.predicate = [](std::int64_t) { return true; };
        empty.lo = 5;
        empty.hi = 4;
        const Certificate e = prove_claim(empty, ProofClass::FiniteExhaustion, 1);
        check(e.verdict == "NODATA", "empty domain is NODATA");
        check(e.reason == "NODATA:empty-domain", "empty domain has typed reason");
        check(e.verdict != "PROVED_RESTRICTED", "empty domain is never proved");

        Claim huge;
        huge.id = "huge";
        huge.predicate = [](std::int64_t) { return true; };
        huge.lo = 0;
        huge.hi = 10'000'000;
        const Certificate h = prove_claim(huge, ProofClass::FiniteExhaustion, 1);
        check(h.verdict == "NODATA", "oversized domain is NODATA");
        check(h.reason == "NODATA:domain-too-large", "oversized domain has typed reason");
        check(h.verdict != "PROVED_RESTRICTED", "oversized domain is never proved");
        std::cout << "test4 nodata: empty=" << e.reason << " oversized=" << h.reason << '\n';
    }

    /* 5. Finite data is never upgraded to an unconditional theorem. */
    {
        const Claim c = sum_odd_claim();
        const Certificate cert = prove_claim(c, ProofClass::Induction, 64);
        check(cert.verdict == "PROVED_RESTRICTED", "general claim stays restricted");
        check(cert.verdict != "PROVED", "general claim is not labelled PROVED");
        check(!cert.premises.empty(), "restricted proof must state its premise");
        check(cert.premises.find("not an unconditional theorem") != std::string::npos,
              "premise says it is not an unconditional theorem");
        check(cert.domain.front() == '[' && cert.domain.back() == ']',
              "restricted proof names a finite domain");
        std::cout << "test5 honesty: verdict=" << cert.verdict << '\n';
    }

    /* 6. Determinism: two runs serialize byte-identically. */
    {
        const Claim c = sum_odd_claim();
        const Certificate a = prove_claim(c, ProofClass::Induction, 64);
        const Certificate b = prove_claim(c, ProofClass::Induction, 64);
        check(serialize(a) == serialize(b), "two runs produce identical certificates");
        check(a.sha256 == b.sha256, "two runs produce identical certificate SHA");
        std::cout << "test6 determinism: sha=" << a.sha256.substr(0, 16) << "...\n";
    }

    /* 7. InvariantMonotone: upward-closed truth set on a window. */
    {
        Claim c;
        c.id = "invariant";
        c.predicate = [](std::int64_t n) { return n >= 3; };
        c.lo = 3;
        c.hi = 10;
        const Certificate cert = prove_claim(c, ProofClass::InvariantMonotone, 8);
        check(cert.verdict == "PROVED_RESTRICTED", "monotone invariant admits restricted proof");
        check(cert.cls == ProofClass::InvariantMonotone, "certificate names InvariantMonotone");
        std::cout << "test7 invariant: verdict=" << cert.verdict << " domain=" << cert.domain << '\n';
    }

    /* 8. RewriteNormalization: confluence of the bounded term set. */
    {
        Claim c;
        c.id = "rewrite";
        c.predicate = [](std::int64_t) { return true; };
        c.lo = 0;
        c.hi = 3;
        const Certificate cert = prove_claim(c, ProofClass::RewriteNormalization, 4);
        check(cert.verdict == "PROVED_RESTRICTED", "rewrite normalization admits restricted proof");
        check(cert.cls == ProofClass::RewriteNormalization,
              "certificate names RewriteNormalization");
        std::cout << "test8 rewrite: verdict=" << cert.verdict << " domain=" << cert.domain
                  << " checks=" << cert.checks << '\n';
    }

    /* 9. A non-total predicate is NODATA with a typed reason. */
    {
        Claim c;
        c.id = "partial";
        c.predicate = [](std::int64_t n) -> bool {
            if (n >= 5) throw std::runtime_error("undefined");
            return true;
        };
        c.lo = 0;
        c.hi = 10;
        const Certificate cert = prove_claim(c, ProofClass::Induction, 8);
        check(cert.verdict == "NODATA", "non-total predicate is NODATA");
        check(cert.reason == "NODATA:predicate-not-total", "non-total predicate has typed reason");
        std::cout << "test9 partial: verdict=" << cert.verdict << " reason=" << cert.reason << '\n';
    }

    /* 10. A false induction claim, valid below 20 and failing at 25, is
     * refuted by the real z3 step query. The declared domain stops at 19, so
     * the bounded numeric search cannot see 25: the witness can only come from
     * z3, and the certificate class says so (Induction, not the numeric
     * CounterexampleSearch). */
    {
        Claim c;
        c.id = "square-bound-600";
        c.statement = "(define-fun P ((n Int)) Bool (<= (* n n) 600))";
        c.predicate = [](std::int64_t n) { return n * n <= 600; };
        c.lo = 0;
        c.hi = 19;
        const Certificate cert = prove_claim(c, ProofClass::Induction, 64);
        check(cert.verdict == "REFUTED", "z3 refutes the false induction claim");
        check(cert.has_counterexample, "z3 refutation carries a witness");
        check(cert.counterexample == 25, "z3 witness is n=25 (24^2 <= 600 < 25^2)");
        check(cert.counterexample > c.hi, "witness lies outside the numerically scanned domain");
        check(!c.predicate(cert.counterexample), "witness independently fails the predicate");
        check(cert.cls == ProofClass::Induction,
              "refutation is classed Induction (z3), not the numeric search");
        check(cert.checks == 21,
              "no duplicate numeric loop: 20 scan points + 1 witness re-check");
        std::cout << "test10 z3-refute: verdict=" << cert.verdict << " witness="
                  << cert.counterexample << " cls=" << cyber::proof::to_string(cert.cls)
                  << " checks=" << cert.checks << '\n';
    }

    /* 11. A valid identity is PROVED_RESTRICTED by z3 and the certificate is
     * independently re-checked: exact __int128 evaluation of the identity plus
     * a from-scratch z3 query written here, not the engine's. */
    {
        Claim c;
        c.id = "binomial-square";
        c.statement =
            "(define-fun P ((n Int)) Bool (= (* (+ n 1) (+ n 1)) (+ (* n n) (* 2 n) 1)))";
        c.predicate = [](std::int64_t n) {
            const __int128 lhs = static_cast<__int128>(n + 1) * (n + 1);
            const __int128 rhs = static_cast<__int128>(n) * n + 2 * n + 1;
            return lhs == rhs;
        };
        c.lo = 0;
        c.hi = 64;

        if (!cyber::proof::z3_available()) {
            const Certificate absent = prove_claim(c, ProofClass::Induction, 64);
            check(absent.verdict == "NODATA", "without z3 the identity is NODATA");
            check(absent.reason == "NODATA:z3-unavailable", "typed absent-solver reason");
            std::cout << "test11 identity: NODATA:z3-unavailable (no fake pass)\n";
        } else {
            const Certificate cert = prove_claim(c, ProofClass::Induction, 64);
            check(cert.verdict == "PROVED_RESTRICTED", "identity is PROVED_RESTRICTED");
            check(cert.verdict != "PROVED", "identity is never a bare PROVED");
            check(cert.cls == ProofClass::Induction, "identity certificate names Induction");
            check(cert.domain == "[0,unbounded)", "z3 proof states its unbounded domain");
            check(cert.premises.find("z3") != std::string::npos,
                  "premise names the z3 discharge");
            check(cert.premises.find("not an unconditional theorem") != std::string::npos,
                  "premise admits it is not unconditional");
            check(cert.reason == "restricted-z3-structural-induction",
                  "typed restricted-z3 reason");
            check(cert.sha256.size() == 64, "z3 certificate is SHA-bound");

            /* Independent re-check 1: exact arithmetic, no solver. */
            bool exact = true;
            for (std::int64_t n = c.lo; n <= 512; ++n) {
                const __int128 lhs = static_cast<__int128>(n + 1) * (n + 1);
                const __int128 rhs = static_cast<__int128>(n) * n + 2 * n + 1;
                if (lhs != rhs) exact = false;
            }
            check(exact, "identity re-checked exactly (__int128) over [0,512]");

            /* Independent re-check 2: our own z3 query (combined formulation). */
#if TEST_HAS_Z3
            z3::context ctx;
            z3::solver solver(ctx);
            solver.from_string(
                "(define-fun P ((n Int)) Bool (= (* (+ n 1) (+ n 1)) (+ (* n n) (* 2 n) 1)))\n"
                "(assert (not (P 0)))\n"
                "(declare-const k Int)\n"
                "(assert (>= k 0))\n"
                "(assert (P k))\n"
                "(assert (not (P (+ k 1))))\n");
            check(solver.check() == z3::unsat,
                  "independent z3 re-check: base and step conjoined are unsat");
#else
            std::cout << "test11 independent z3 re-check: NODATA:z3-unavailable\n";
#endif
            std::cout << "test11 identity: verdict=" << cert.verdict << " domain="
                      << cert.domain << " sha=" << cert.sha256.substr(0, 16) << "...\n";
        }
    }

    /* 12. z3 disabled: the same claim is NODATA:z3-unavailable, never a pass. */
    {
        Claim c;
        c.id = "z3-disabled";
        c.statement =
            "(define-fun P ((n Int)) Bool (= (* (+ n 1) (+ n 1)) (+ (* n n) (* 2 n) 1)))";
        c.predicate = [](std::int64_t n) {
            return static_cast<__int128>(n + 1) * (n + 1) ==
                   static_cast<__int128>(n) * n + 2 * n + 1;
        };
        c.lo = 0;
        c.hi = 8;
        const Certificate cert = prove_claim(c, ProofClass::Induction, 64, false);
        check(cert.verdict == "NODATA", "z3-disabled induction is NODATA");
        check(cert.reason == "NODATA:z3-unavailable", "z3-disabled reason is typed");
        check(cert.verdict != "PROVED_RESTRICTED", "z3-disabled is never a fake pass");
        std::cout << "test12 z3-disabled: verdict=" << cert.verdict
                  << " reason=" << cert.reason << '\n';
    }

    /* 13. A z3 refutation whose witness does not falsify the C++ predicate is
     * a certificate mismatch: NODATA:certificate-rejected, never REFUTED. */
    {
        Claim c;
        c.id = "model-mismatch";
        c.statement = "(define-fun P ((n Int)) Bool (<= n 3))";
        c.predicate = [](std::int64_t n) { return n <= 10; };
        c.lo = 0;
        c.hi = 8;
        const Certificate cert = prove_claim(c, ProofClass::Induction, 64);
        check(cert.verdict == "NODATA",
              "z3 verdict contradicted by the predicate is rejected");
        check(cert.reason == "NODATA:certificate-rejected", "typed rejected-certificate reason");
        check(!cert.has_counterexample, "no witness is emitted from a rejected certificate");
        std::cout << "test13 mismatch: verdict=" << cert.verdict << " reason=" << cert.reason
                  << '\n';
    }

    /* ======================================================================
     * Vacuity audit: mutating the subject must kill the proof.
     * ==================================================================== */
    using cyber::proof::VacuityOptions;
    using cyber::proof::VacuityReceipt;
    using cyber::proof::VacuityRequest;

    const auto print_matrix = [](const VacuityReceipt& r) {
        std::cout << "  vacuity-matrix spec=" << r.claim_id << " base=" << r.base.verdict
                  << " mutants=" << r.mutants.size() << " killed=" << r.killed
                  << " survivors=" << r.survived << " unresolved=" << r.unresolved
                  << " verdict=" << r.verdict << '\n';
        for (const auto& m : r.mutants) {
            std::cout << "    mutant=" << m.id << " verdict=" << m.verdict
                      << " reason=" << m.reason << '\n';
        }
    };

    /* 14. A deliberately vacuous spec (ensures true) is VACUOUS and refused:
     * every mutant of the subject still satisfies the spec. */
    {
        VacuityRequest req;
        req.claim_id = "vacuous-ensures-true";
        req.subject  = [](std::int64_t n) { return n * n; };
        req.spec     = [](std::int64_t, std::int64_t) { return true; };
        req.lo       = 0;
        req.hi       = 16;

        VacuityOptions opt;
        opt.preferred    = ProofClass::FiniteExhaustion;
        opt.max_steps    = 64;
        opt.mutant_steps = 64;
        const VacuityReceipt r = cyber::proof::audit_vacuity(req, opt);
        print_matrix(r);

        check(r.base.verdict == "PROVED_RESTRICTED", "the vacuous spec is accepted without the audit");
        check(r.verdict == "VACUOUS", "ensures true is marked VACUOUS");
        check(r.verdict != "NON_VACUOUS", "a vacuous spec is never non-vacuous");
        check(r.survived > 0, "a vacuous spec has surviving mutants");
        check(r.killed + r.survived + r.unresolved == r.mutants.size(),
              "every mutant has exactly one disposition");
        check(r.reason.rfind("VACUOUS:surviving-mutant:", 0) == 0, "typed VACUOUS reason");
        check(r.sha256.size() == 64, "vacuity receipt is SHA-bound");
    }

    /* 15. A real spec (result == n*n) is NON_VACUOUS: every semantics-changing
     * mutant is killed. */
    {
        VacuityRequest req;
        req.claim_id = "real-square-spec";
        req.subject  = [](std::int64_t n) { return n * n; };
        req.spec     = [](std::int64_t n, std::int64_t r) { return r == n * n; };
        req.lo = 0;
        req.hi = 16;

        VacuityOptions opt;
        opt.preferred    = ProofClass::FiniteExhaustion;
        opt.max_steps    = 64;
        opt.mutant_steps = 64;
        const VacuityReceipt r = cyber::proof::audit_vacuity(req, opt);
        print_matrix(r);

        check(r.base.verdict == "PROVED_RESTRICTED", "the real spec is accepted");
        check(r.verdict == "NON_VACUOUS", "a real spec survives the audit");
        check(r.survived == 0, "no mutant survives a real spec");
        check(r.unresolved == 0, "no mutant is unresolved for a real spec");
        check(r.killed == r.mutants.size(), "every mutant is killed");
        check(r.reason == "NON_VACUOUS:killed=6/6", "the reason documents the kill fraction");
    }

    /* 16. A proof that times out on a mutant is typed, never passed: with a
     * zero mutant budget every mutant proof is budget-exhausted. */
    {
        VacuityRequest req;
        req.claim_id = "mutant-timeout";
        req.subject  = [](std::int64_t n) { return n * n; };
        req.spec     = [](std::int64_t, std::int64_t) { return true; };
        req.lo       = 0;
        req.hi       = 16;

        VacuityOptions opt;
        opt.preferred    = ProofClass::Induction;
        opt.max_steps    = 64;
        opt.mutant_steps = 0; /* every mutant gets no budget */
        const VacuityReceipt r = cyber::proof::audit_vacuity(req, opt);
        print_matrix(r);

        check(r.base.verdict == "PROVED_RESTRICTED", "the base proof still succeeds");
        check(r.verdict == "NODATA", "budget-exhausted mutants are typed absence");
        check(r.verdict != "NON_VACUOUS", "a timed-out mutant is never a pass");
        check(r.killed == 0, "a timed-out mutant is never counted killed");
        check(r.survived == 0, "a timed-out mutant is never counted surviving");
        check(r.unresolved == r.mutants.size(), "every mutant is unresolved");
        check(r.reason.rfind("NODATA:vacuity-inconclusive:", 0) == 0,
              "the inconclusive reason is typed");
        check(r.reason.find("insufficient-steps") != std::string::npos,
              "the budget exhaustion is named in the reason");
        bool every_typed = true;
        for (const auto& m : r.mutants) {
            every_typed = every_typed && m.verdict == "NODATA" &&
                          m.reason.rfind("NODATA:", 0) == 0;
        }
        check(every_typed, "each unresolved mutant carries a typed NODATA reason");
    }

    /* 17. Negative control: with the audit disabled the vacuous spec gets the
     * old accept back, so the VACUOUS verdict above is caused by the audit. */
    {
        VacuityRequest req;
        req.claim_id = "vacuous-negative-control";
        req.subject  = [](std::int64_t n) { return n * n; };
        req.spec     = [](std::int64_t, std::int64_t) { return true; };
        req.lo       = 0;
        req.hi       = 16;

        VacuityOptions opt;
        opt.enabled      = false;
        opt.preferred    = ProofClass::FiniteExhaustion;
        opt.max_steps    = 64;
        opt.mutant_steps = 64;
        const VacuityReceipt r = cyber::proof::audit_vacuity(req, opt);
        print_matrix(r);

        check(r.verdict == "SKIPPED", "disabled audit is reported as skipped");
        check(r.reason == "NODATA:vacuity-audit-disabled", "disabled audit has a typed reason");
        check(r.base.verdict == "PROVED_RESTRICTED",
              "negative control reproduces the old accept");
        check(r.mutants.empty(), "disabled audit runs no mutants");
    }

    /* 18. Acceptance gate (default ON): a real spec is ACCEPTED only when the
     * base proof succeeds AND the audit is NON_VACUOUS. */
    {
        VacuityRequest req;
        req.claim_id = "accept-real";
        req.subject  = [](std::int64_t n) { return n * n; };
        req.spec     = [](std::int64_t n, std::int64_t r) { return r == n * n; };
        req.lo = 0;
        req.hi = 16;

        VacuityOptions opt;
        opt.preferred    = ProofClass::FiniteExhaustion;
        opt.max_steps    = 64;
        opt.mutant_steps = 64;
        const auto a = cyber::proof::accept_claim(req, opt);
        std::cout << "  acceptance-real: " << a.verdict << " reason=" << a.reason << '\n';

        check(a.accepted, "a real spec is accepted by the gate");
        check(a.verdict == "ACCEPTED", "the acceptance verdict is ACCEPTED");
        check(a.base.verdict == "PROVED_RESTRICTED", "the base proof succeeded");
        check(a.vacuity.verdict == "NON_VACUOUS", "the audit is non-vacuous");
        check(a.reason.rfind("ACCEPTED:", 0) == 0, "the accept reason is typed");
    }

    /* 19. The gate refuses a vacuous spec and names the surviving mutant. */
    {
        VacuityRequest req;
        req.claim_id = "accept-vacuous";
        req.subject  = [](std::int64_t n) { return n * n; };
        req.spec     = [](std::int64_t, std::int64_t) { return true; };
        req.lo = 0;
        req.hi = 16;

        VacuityOptions opt;
        opt.preferred    = ProofClass::FiniteExhaustion;
        opt.max_steps    = 64;
        opt.mutant_steps = 64;
        const auto a = cyber::proof::accept_claim(req, opt);
        std::cout << "  acceptance-vacuous: " << a.verdict << " reason=" << a.reason << '\n';

        check(!a.accepted, "a vacuous spec is refused by the gate");
        check(a.verdict == "REFUSED", "the refusal verdict is REFUSED");
        check(a.base.verdict == "PROVED_RESTRICTED", "the base proof alone would have accepted");
        check(a.reason.rfind("REFUSED:VACUOUS:surviving-mutant:", 0) == 0,
              "the refusal reason is typed VACUOUS");
        bool names_survivor = false;
        for (const auto& m : a.vacuity.mutants) {
            if (m.verdict == "SURVIVED" && a.reason.find(m.id) != std::string::npos) {
                names_survivor = true;
            }
        }
        check(names_survivor, "the refusal names the surviving mutant");
    }

    /* 20. An inconclusive audit is typed absence, never an accept. */
    {
        VacuityRequest req;
        req.claim_id = "accept-inconclusive";
        req.subject  = [](std::int64_t n) { return n * n; };
        req.spec     = [](std::int64_t, std::int64_t) { return true; };
        req.lo = 0;
        req.hi = 16;

        VacuityOptions opt;
        opt.preferred    = ProofClass::Induction;
        opt.max_steps    = 64;
        opt.mutant_steps = 0; /* every mutant is budget-exhausted */
        const auto a = cyber::proof::accept_claim(req, opt);
        std::cout << "  acceptance-inconclusive: " << a.verdict << " reason=" << a.reason << '\n';

        check(!a.accepted, "an inconclusive audit is not accepted");
        check(a.verdict == "NODATA", "an inconclusive audit is typed NODATA");
        check(a.reason.rfind("NODATA:", 0) == 0, "the inconclusive reason is typed");
        check(a.vacuity.verdict == "NODATA", "the audit itself is NODATA");
    }

    /* 21. Cut-wire (env) restores the old accept: the vacuous spec is accepted
     * again, so the refusal above is caused by the audit. */
    {
        VacuityRequest req;
        req.claim_id = "accept-cutwire";
        req.subject  = [](std::int64_t n) { return n * n; };
        req.spec     = [](std::int64_t, std::int64_t) { return true; };
        req.lo = 0;
        req.hi = 16;

        VacuityOptions opt;
        opt.preferred    = ProofClass::FiniteExhaustion;
        opt.max_steps    = 64;
        opt.mutant_steps = 64;

        setenv("CYBER_VACUITY_AUDIT", "0", 1);
        const bool enabled_under_wire = cyber::proof::vacuity_audit_enabled();
        const auto a = cyber::proof::accept_claim(req, opt);
        unsetenv("CYBER_VACUITY_AUDIT");
        std::cout << "  acceptance-cutwire: " << a.verdict << " reason=" << a.reason << '\n';

        check(!enabled_under_wire, "the cut-wire disables the audit");
        check(a.accepted, "the cut-wire reproduces the old accept");
        check(a.verdict == "ACCEPTED", "the cut-wire verdict is ACCEPTED");
        check(a.vacuity.verdict == "SKIPPED", "the cut-wire skips the audit");
        check(cyber::proof::vacuity_audit_enabled(), "the audit is back on after the wire clears");
    }

    /* 22. The mutant cap bounds the work and never manufactures NON_VACUOUS:
     * a truncated all-killed prefix is NODATA, not a certificate. */
    {
        VacuityRequest req;
        req.claim_id = "accept-mutant-cap";
        req.subject  = [](std::int64_t n) { return n * n; };
        req.spec     = [](std::int64_t n, std::int64_t r) { return r == n * n; };
        req.lo = 0;
        req.hi = 16;

        VacuityOptions opt;
        opt.preferred    = ProofClass::FiniteExhaustion;
        opt.max_steps    = 64;
        opt.mutant_steps = 64;
        opt.max_mutants  = 2;
        const auto a = cyber::proof::accept_claim(req, opt);
        std::cout << "  acceptance-cap: " << a.verdict << " reason=" << a.reason << '\n';

        check(a.vacuity.mutants.size() == 2, "only the capped mutants are audited");
        check(!a.accepted, "a truncated audit is not accepted");
        check(a.verdict == "NODATA", "a truncated audit is typed NODATA");
        check(a.reason.rfind("NODATA:mutant-cap:", 0) == 0, "the cap reason is typed");
    }

    /* ======================================================================
     * CW_SMT_TIMEOUT_IS_NODATA: a forced solver deadline is typed absence.
     * ==================================================================== */
    /* 23. With fewer than the two induction-obligation steps the SMT path is a
     * forced timeout: NODATA:smt-timeout, never a pass and never a refutation.
     * The same claim still proves under the normal budget. */
    {
        Claim c;
        c.id = "smt-deadline";
        c.statement = "(define-fun P ((n Int)) Bool (= (+ n n) (* 2 n)))";
        c.predicate = [](std::int64_t n) { return n + n == 2 * n; };
        c.lo = 0;
        c.hi = 8;

        const Certificate forced = prove_claim(c, ProofClass::Induction,
                                               cyber::proof::kSmtObligationSteps - 1);
        check(forced.verdict == "NODATA", "forced SMT deadline is NODATA");
        check(forced.cls == ProofClass::NoData, "forced SMT deadline names NoData");
        check(!forced.has_counterexample, "forced SMT deadline carries no witness");
        check(forced.verdict != "PROVED_RESTRICTED" && forced.verdict != "REFUTED",
              "a timed-out solver is never a pass or a refutation");
        if (cyber::proof::z3_available()) {
            check(forced.reason == "NODATA:smt-timeout",
                  "forced SMT deadline is the typed timeout");
        } else {
            check(forced.reason == "NODATA:z3-unavailable", "absent solver stays typed");
        }
        check(forced.sha256.size() == 64, "timeout certificate is SHA-bound");

        const Certificate zero = prove_claim(c, ProofClass::Induction, 0);
        check(zero.verdict == "NODATA", "zero-step SMT budget is NODATA");

        const Certificate normal = prove_claim(c, ProofClass::Induction, 64);
        if (cyber::proof::z3_available()) {
            check(normal.verdict == "PROVED_RESTRICTED", "normal SMT proof still works");
        } else {
            check(normal.reason == "NODATA:z3-unavailable", "absent solver stays typed");
        }
        std::cout << "test23 smt-deadline: forced=" << forced.reason
                  << " normal=" << normal.verdict << '\n';
    }

    /* ======================================================================
     * CW_JUDGE_PRODUCER_COLLISION: judge identity must be independent.
     * ==================================================================== */
    using cyber::proof::IdentityVerdict;
    using cyber::proof::JudgeIdentity;

    const auto producer_identity = [] {
        JudgeIdentity id;
        id.agent_id           = "producer-agent";
        id.code_sha256        = std::string(64, 'a');
        id.plane              = "L3_producer";
        id.command_sha256     = std::string(64, 'b');
        id.receipt_sha256     = std::string(64, 'c');
        id.write_capabilities = {"wal:write", "kg:edge"};
        return id;
    };
    const auto judge_identity = [] {
        JudgeIdentity id;
        id.agent_id           = "judge-agent";
        id.code_sha256        = std::string(64, 'd');
        id.plane              = "L5_judge";
        id.command_sha256     = std::string(64, 'e');
        id.receipt_sha256     = std::string(64, 'f');
        id.write_capabilities = {"wal:read"};
        return id;
    };

    /* 24. A genuinely independent judge is clear. */
    {
        const auto r = cyber::proof::check_judge_producer_identity(producer_identity(),
                                                                   judge_identity());
        check(r.verdict == IdentityVerdict::Clear, "independent identities are clear");
        check(r.reason == "CLEAR", "clear identity reason is typed");
    }

    /* 25. Each overlap axis collides with its own typed RED reason. */
    {
        const JudgeIdentity p = producer_identity();
        const auto expect_collision = [&p](JudgeIdentity j, const std::string& reason,
                                           const char* what) {
            const auto r = cyber::proof::check_judge_producer_identity(p, j);
            check(r.verdict == IdentityVerdict::Collision, what);
            check(r.reason == reason, what);
        };
        {
            JudgeIdentity j = judge_identity();
            j.agent_id = p.agent_id;
            expect_collision(j, "RED:JUDGE_PRODUCER_COLLISION:agent", "same agent collides");
        }
        {
            JudgeIdentity j = judge_identity();
            j.code_sha256 = p.code_sha256;
            expect_collision(j, "RED:JUDGE_PRODUCER_COLLISION:code", "same code SHA collides");
        }
        {
            JudgeIdentity j = judge_identity();
            j.plane = p.plane;
            expect_collision(j, "RED:JUDGE_PRODUCER_COLLISION:plane", "same plane collides");
        }
        {
            JudgeIdentity j = judge_identity();
            j.command_sha256 = p.command_sha256;
            j.receipt_sha256 = p.receipt_sha256;
            expect_collision(j, "RED:JUDGE_PRODUCER_COLLISION:receipt",
                             "same command and receipt SHA collide");
        }
        {
            JudgeIdentity j = judge_identity();
            j.write_capabilities = {"wal:write"};
            expect_collision(j, "RED:JUDGE_PRODUCER_COLLISION:capability:wal:write",
                             "shared write capability collides");
        }

        /* A missing required field is typed absence, never a clear. */
        JudgeIdentity partial = judge_identity();
        partial.plane.clear();
        const auto missing = cyber::proof::check_judge_producer_identity(p, partial);
        check(missing.verdict == IdentityVerdict::NoData, "missing judge plane is NODATA");
        check(missing.reason == "NODATA:judge-identity-missing:judge-plane",
              "missing judge plane is typed");
    }

    /* 26. The acceptance gate runs the identity check: a collision is refused,
     * a partial identity is NODATA, and a clear pair still accepts. */
    {
        VacuityRequest req;
        req.claim_id = "judge-collision";
        req.subject  = [](std::int64_t n) { return n * n; };
        req.spec     = [](std::int64_t n, std::int64_t r) { return r == n * n; };
        req.lo = 0;
        req.hi = 16;

        VacuityOptions opt;
        opt.preferred    = ProofClass::FiniteExhaustion;
        opt.max_steps    = 64;
        opt.mutant_steps = 64;
        opt.producer_identity = producer_identity();
        opt.judge_identity    = producer_identity(); /* same identity */

        const auto collided = cyber::proof::accept_claim(req, opt);
        check(!collided.accepted, "a colliding judge is not accepted");
        check(collided.verdict == "REFUSED", "a colliding judge is REFUSED");
        check(collided.reason == "RED:JUDGE_PRODUCER_COLLISION:agent",
              "the refusal carries the typed RED reason");
        check(collided.vacuity.verdict == "SKIPPED",
              "the audit does not run after an identity collision");

        opt.judge_identity.reset();
        const auto partial = cyber::proof::accept_claim(req, opt);
        check(!partial.accepted, "a partial identity is not accepted");
        check(partial.verdict == "NODATA", "a partial identity is NODATA");
        check(partial.reason == "NODATA:judge-identity-missing",
              "a partial identity is typed");

        opt.judge_identity = judge_identity();
        const auto clear = cyber::proof::accept_claim(req, opt);
        check(clear.accepted, "a clear identity pair keeps the gate working");
        check(clear.verdict == "ACCEPTED", "a clear identity pair is ACCEPTED");
    }

    std::cout << (g_failures == 0 ? "ALL PASS" : "FAILURES") << ": " << (g_checks - g_failures)
              << '/' << g_checks << " checks passed\n";
    return g_failures == 0 ? 0 : 1;
}
