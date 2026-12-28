/* Plan 25 - certify the dimensionality framework's combinatorial identities.
 *
 * This is the harness using itself: every claim below is handed to the
 * restricted proof engine (include/cyber/proof_engine.hpp) and only accepted
 * if the engine returns PROVED_RESTRICTED over an explicit finite domain.
 *
 * HONESTY: a finite-domain certificate is a proof on that domain only.  It is
 * NOT an unconditional theorem.  Every claim that cannot be certified prints
 * NODATA with the engine's typed reason; nothing is ever forced to a pass.
 */

#include "cyber/proof_engine.hpp"
#include "cyber/substrate12d.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) {
        ++g_failures;
        std::cerr << "FAIL: " << what << '\n';
    }
}

/* Exact binomial coefficient for the small n used here (n <= 64).  Every
 * intermediate division is exact, so this is exact integer arithmetic. */
std::int64_t choose(std::int64_t n, std::int64_t k) {
    if (k < 0 || k > n) return 0;
    if (k > n - k) k = n - k;
    std::int64_t r = 1;
    for (std::int64_t i = 1; i <= k; ++i) {
        r = r * (n - k + i) / i;
    }
    return r;
}

struct Outcome {
    std::string id;
    std::string expected;
    cyber::proof::Certificate cert;
};

/* Runs one claim, asserts the expected verdict (and class when asked), and
 * prints every field the mission requires. */
Outcome run_claim(const cyber::proof::Claim& claim,
                  cyber::proof::ProofClass preferred,
                  std::size_t max_steps,
                  const std::string& expected_value,
                  const char* expected_verdict,
                  bool check_class,
                  cyber::proof::ProofClass expected_class) {
    using cyber::proof::Certificate;
    using cyber::proof::ProofClass;
    using cyber::proof::to_string;

    const Certificate cert = cyber::proof::prove_claim(claim, preferred, max_steps);

    bool ok = cert.verdict == expected_verdict;
    if (check_class && ok) ok = cert.cls == expected_class;
    ok = ok && cert.sha256.size() == 64 && !cert.premises.empty() && !cert.domain.empty();
    check(ok, claim.id + " expected " + expected_verdict);

    std::cout << "\n[" << claim.id << "] " << claim.statement << '\n'
              << "  expected " << expected_value << "  (finite-domain certificate, "
                 "not an unconditional theorem)\n"
              << "  verdict=" << cert.verdict << " class=" << to_string(cert.cls)
              << " domain=" << cert.domain << " checks=" << cert.checks << '\n';
    if (cert.verdict == "NODATA") {
        std::cout << "  reason=" << cert.reason << '\n';
    } else if (cert.has_counterexample) {
        std::cout << "  counterexample=" << cert.counterexample << '\n';
    }
    std::cout << "  premises: " << cert.premises << '\n'
              << "  sha256: " << cert.sha256 << '\n';

    return Outcome{claim.id, expected_value, cert};
}

} // namespace

int main() {
    using cyber::proof::Claim;
    using cyber::proof::ProofClass;
    using cyber::substrate::kCubeSize;
    using cyber::substrate::kGen2Slots;
    using cyber::substrate::kPlaneCount;
    using cyber::substrate::kSym2Slots;

    std::cout << "=== dimensionality identities certified by the restricted proof "
                 "engine ===\n"
                 "(every positive verdict is PROVED_RESTRICTED on a finite domain; "
                 "none is an unconditional theorem)\n";

    Outcome rows[8];

    /* 1. C(n,2) = n(n-1)/2, n in [1,64]; the 12-axis plane count is 66. */
    {
        Claim c;
        c.id = "planes-C(n,2)";
        c.statement = "C(n,2) = n(n-1)/2 for n in [1,64]; at n=12 this is 66";
        c.predicate = [](std::int64_t n) { return choose(n, 2) == n * (n - 1) / 2; };
        c.lo = 1;
        c.hi = 64;
        rows[0] = run_claim(c, ProofClass::FiniteExhaustion, 64, "66 at n=12",
                            "PROVED_RESTRICTED", true, ProofClass::FiniteExhaustion);
        check(choose(12, 2) == 66, "C(12,2) == 66");
        check(kPlaneCount == 66, "substrate kPlaneCount == 66");
    }

    /* 2. Symmetric rank-2 independent components = n(n+1)/2; 78 at n=12. */
    {
        Claim c;
        c.id = "sym2-n(n+1)/2";
        c.statement =
            "symmetric rank-2 independent components = n(n+1)/2 for n in [1,64]; "
            "at n=12 this is 78";
        c.predicate = [](std::int64_t n) {
            std::int64_t count = 0;
            for (std::int64_t i = 0; i < n; ++i)
                for (std::int64_t j = i; j < n; ++j) ++count;
            return count == n * (n + 1) / 2;
        };
        c.lo = 1;
        c.hi = 64;
        rows[1] = run_claim(c, ProofClass::FiniteExhaustion, 64, "78 at n=12",
                            "PROVED_RESTRICTED", true, ProofClass::FiniteExhaustion);
        check(12 * 13 / 2 == 78, "12*13/2 == 78");
        check(kSym2Slots == 78, "substrate kSym2Slots == 78");
    }

    /* 3. General rank-2 = n^2; 144 at n=12. */
    {
        Claim c;
        c.id = "gen2-n^2";
        c.statement = "general rank-2 independent components = n^2 for n in [1,64]; "
                      "at n=12 this is 144";
        c.predicate = [](std::int64_t n) {
            std::int64_t count = 0;
            for (std::int64_t i = 0; i < n; ++i)
                for (std::int64_t j = 0; j < n; ++j) ++count;
            return count == n * n;
        };
        c.lo = 1;
        c.hi = 64;
        rows[2] = run_claim(c, ProofClass::FiniteExhaustion, 64, "144 at n=12",
                            "PROVED_RESTRICTED", true, ProofClass::FiniteExhaustion);
        check(12 * 12 == 144, "12*12 == 144");
        check(kGen2Slots == 144, "substrate kGen2Slots == 144");
    }

    /* 4. Coordinate k-subspaces = C(12,k): 220, 495, 924 for k = 3,4,6.
     *    Domain is k in [0,12]; the predicate enumerates all 2^12 masks. */
    {
        Claim c;
        c.id = "subspaces-C(12,k)";
        c.statement =
            "coordinate k-subspaces of 12 axes = C(12,k) for k in [0,12]; "
            "C(12,3)=220, C(12,4)=495, C(12,6)=924";
        c.predicate = [](std::int64_t k) {
            std::int64_t count = 0;
            for (std::uint32_t mask = 0; mask < 4096u; ++mask) {
                if (std::popcount(mask) == static_cast<int>(k)) ++count;
            }
            return count == choose(12, k);
        };
        c.lo = 0;
        c.hi = 12;
        rows[3] = run_claim(c, ProofClass::FiniteExhaustion, 64, "220/495/924",
                            "PROVED_RESTRICTED", true, ProofClass::FiniteExhaustion);
        check(choose(12, 3) == 220, "C(12,3) == 220");
        check(choose(12, 4) == 495, "C(12,4) == 495");
        check(choose(12, 6) == 924, "C(12,6) == 924");
    }

    /* 5. Riemann independent components = n^2(n^2-1)/12; 1716 at n=12.
     *    Domain n in [2,32].  Predicate certifies (a) 12 divides n^2(n^2-1)
     *    (integrality) and (b) the closed form equals an independent counting
     *    identity C(D+1,2) - C(n,4) with D = C(n,2) (pair-space symmetric
     *    forms minus the Bianchi image). */
    {
        Claim c;
        c.id = "riemann-n^2(n^2-1)/12";
        c.statement =
            "Riemann independent components = n^2(n^2-1)/12 for n in [2,32] "
            "(integral); at n=12 this is 1716 and equals C(67,2)-C(12,4)";
        c.predicate = [](std::int64_t n) {
            const std::int64_t nn = n * n;
            const std::int64_t num = nn * (nn - 1);
            if (num % 12 != 0) return false;
            const std::int64_t formula = num / 12;
            const std::int64_t d = n * (n - 1) / 2;
            const std::int64_t pairspace = d * (d + 1) / 2;
            const std::int64_t bianchi = choose(n, 4);
            return formula == pairspace - bianchi;
        };
        c.lo = 2;
        c.hi = 32;
        rows[4] = run_claim(c, ProofClass::FiniteExhaustion, 64, "1716 at n=12",
                            "PROVED_RESTRICTED", true, ProofClass::FiniteExhaustion);
        check(12 * 12 * (12 * 12 - 1) / 12 == 1716, "n^2(n^2-1)/12 at 12 == 1716");
    }

    /* 6. The 66 planes equal dim so(12) = n(n-1)/2. */
    {
        Claim c;
        c.id = "so(n)-adjoint";
        c.statement = "dim so(n) = n(n-1)/2 = C(n,2) for n in [1,64]; at n=12 the "
                      "adjoint has 66 = the 66 planes";
        c.predicate = [](std::int64_t n) {
            std::int64_t entries = 0;
            for (std::int64_t i = 0; i < n; ++i)
                for (std::int64_t j = i + 1; j < n; ++j) ++entries;
            return entries == n * (n - 1) / 2 && entries == choose(n, 2);
        };
        c.lo = 1;
        c.hi = 64;
        rows[5] = run_claim(c, ProofClass::FiniteExhaustion, 64, "66 at n=12",
                            "PROVED_RESTRICTED", true, ProofClass::FiniteExhaustion);
        check(12 * 11 / 2 == 66, "dim so(12) == 66");
    }

    /* 7. FWHT over 2^12 is an involution of order 2: H(H(x)) = 4096*x.
     *    Domain [0,4095] indexes the standard basis e_i of R^4096.  Checking
     *    H^2 on a basis certifies it on the whole space by linearity, but the
     *    certificate itself is only the finite basis check. */
    {
        Claim c;
        c.id = "fwht-4096-involution";
        c.statement =
            "unnormalised FWHT over 2^12 satisfies H(H(x)) = 4096*x; certified on "
            "the 4096 standard basis vectors (complete by linearity)";
        c.predicate = [](std::int64_t idx) {
            std::array<std::int32_t, kCubeSize> v{};
            v[static_cast<std::size_t>(idx)] = 1;
            cyber::substrate::fwht4096_scalar(v.data());
            cyber::substrate::fwht4096_scalar(v.data());
            for (std::uint32_t i = 0; i < kCubeSize; ++i) {
                const std::int32_t want = (i == static_cast<std::uint32_t>(idx)) ? 4096 : 0;
                if (v[i] != want) return false;
            }
            return true;
        };
        c.lo = 0;
        c.hi = 4095;
        rows[6] = run_claim(c, ProofClass::FiniteExhaustion, 64,
                            "H^2 = 4096*I on the basis", "PROVED_RESTRICTED", true,
                            ProofClass::FiniteExhaustion);
    }

    /* 8. Euler-type sanity: sum_{k=0..n} C(n,k) = 2^n for n in [0,12];
     *    at n=12 the sum is 4096 = 2^12. */
    {
        Claim c;
        c.id = "euler-2^n";
        c.statement = "sum of C(n,k) over k=0..n = 2^n for n in [0,12]; at n=12 "
                      "the sum is 4096 = 2^12";
        c.predicate = [](std::int64_t n) {
            std::int64_t sum = 0;
            for (std::int64_t k = 0; k <= n; ++k) sum += choose(n, k);
            std::int64_t pow = 1;
            for (std::int64_t i = 0; i < n; ++i) pow *= 2;
            return sum == pow;
        };
        c.lo = 0;
        c.hi = 12;
        rows[7] = run_claim(c, ProofClass::FiniteExhaustion, 64, "4096 at n=12",
                            "PROVED_RESTRICTED", true, ProofClass::FiniteExhaustion);
        std::int64_t sum = 0;
        for (std::int64_t k = 0; k <= 12; ++k) sum += choose(12, k);
        check(sum == 4096, "sum C(12,k) == 4096");
    }

    /* Certificate summary table. */
    std::cout << "\n=== certificate table ===\n"
              << "| claim | expected | verdict | class | domain | checks | sha256 |\n"
              << "|---|---|---|---|---|---|---|\n";
    for (const Outcome& o : rows) {
        std::cout << "| " << o.id << " | " << o.expected << " | " << o.cert.verdict << " | "
                  << cyber::proof::to_string(o.cert.cls) << " | " << o.cert.domain << " | "
                  << o.cert.checks << " | " << o.cert.sha256 << " |\n";
    }

    std::cout << "\n" << (g_failures == 0 ? "ALL PASS" : "FAILURES") << ": "
              << (g_checks - g_failures) << '/' << g_checks << " checks passed\n";
    return g_failures == 0 ? 0 : 1;
}
