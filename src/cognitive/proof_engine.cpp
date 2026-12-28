#include "cyber/proof_engine.hpp"

#include "cyber/core.hpp"
#include "cyber/egraph.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace cyber::proof {
namespace {

using i64 = std::int64_t;
using i128 = __int128_t;

/* Z3 availability is a build fact: the harness links libz3 and the Z3-backed
 * induction backend in cyber::cognitive requires the z3 headers.  It is
 * queried with __has_include so an odd build cannot silently pretend. */
#if defined(__has_include)
#  if __has_include(<z3++.h>)
#    define CYBER_PROOF_Z3_PRESENT 1
#  endif
#endif
#ifndef CYBER_PROOF_Z3_PRESENT
#  define CYBER_PROOF_Z3_PRESENT 0
#endif
constexpr bool kZ3CompiledIn = CYBER_PROOF_Z3_PRESENT != 0;

/* Hard safety cap on a single proof attempt.  The caller's max_steps still
 * bounds the work; this only prevents an absurd max_steps from looping for
 * effectively forever.  It is a tighter bound, never a looser one. */
constexpr std::size_t kHardCheckCap = 5'000'000;
constexpr std::size_t kHardStepCap = 1'000'000;

std::size_t search_budget(std::size_t max_steps) noexcept {
    if (max_steps > std::numeric_limits<std::size_t>::max() / 1000) {
        return kHardCheckCap;
    }
    return std::min(max_steps * 1000, kHardCheckCap);
}

std::size_t proof_steps(std::size_t max_steps) noexcept {
    return std::min(max_steps, kHardStepCap);
}

std::string domain_string(i64 lo, i64 hi) {
    return "[" + std::to_string(lo) + "," + std::to_string(hi) + "]";
}

bool fits_i64(i128 v) noexcept {
    return v >= static_cast<i128>(std::numeric_limits<i64>::min()) &&
           v <= static_cast<i128>(std::numeric_limits<i64>::max());
}

/* Canonical, deterministic serialization: keys are sorted, values are
 * rendered without locale or pointer identity.  The certificate SHA is taken
 * over exactly this string. */
std::string canonical_payload(const Certificate& c) {
    std::ostringstream os;
    os << "checks=" << c.checks
       << ";claim_id=" << c.claim_id
       << ";cls=" << to_string(c.cls)
       << ";counterexample=" << c.counterexample
       << ";domain=" << c.domain
       << ";has_counterexample=" << (c.has_counterexample ? "true" : "false")
       << ";premises=" << c.premises
       << ";reason=" << c.reason
       << ";verdict=" << c.verdict;
    return os.str();
}

void finish(Certificate& c) { c.sha256 = cyber::core::sha256_hex(canonical_payload(c)); }

enum class Eval { Ok, Threw };

Eval eval_predicate(const Claim& claim, i64 n, bool& out) {
    try {
        out = claim.predicate(n);
        return Eval::Ok;
    } catch (...) {
        return Eval::Threw;
    }
}

/* Window end for the step-based classes: the largest n <= hi reachable from lo
 * in `steps` increments.  Computed in i128 so no signed overflow is possible. */
i64 window_end(i64 lo, i64 hi, std::size_t steps) noexcept {
    if (steps == 0) return lo;
    const i128 want = static_cast<i128>(lo) + static_cast<i128>(steps);
    if (want >= static_cast<i128>(hi)) return hi;
    return static_cast<i64>(want);
}

Certificate nodata(const Claim& claim, std::size_t checks, const std::string& reason) {
    Certificate c;
    c.claim_id = claim.id;
    c.cls = ProofClass::NoData;
    c.verdict = "NODATA";
    c.domain = domain_string(claim.lo, claim.hi);
    c.checks = checks;
    c.reason = reason;
    finish(c);
    return c;
}

/* ==========================================================================
 * RewriteNormalization: a tiny arithmetic term grammar
 * ==========================================================================
 *
 * Grammar:  e := n | 0 | 1 | 2 | e + e | e * e
 * Rewrite rules (left to right, terminating):
 *   0 + x -> x        x + 0 -> x
 *   1 * x -> x        x * 1 -> x
 *   0 * x -> 0        x * 0 -> 0
 *   x + y -> y + x    when x > y   (ordered, canonical)
 *   x * y -> y * x    when x > y
 *   (x + y) + z -> x + (y + z)     (right associated)
 *   (x * y) * z -> x * (y * z)
 *
 * The check is local confluence over a bounded, deterministic term set (all
 * terms up to kRewriteMaxNodes), which by Newman's lemma gives confluence on
 * that set because the system terminates.  Every element of a normal-form
 * class must also make the claim's predicate agree over the window.
 */

constexpr std::size_t kRewriteMaxNodes = 4;
constexpr std::size_t kRewriteMaxTerms = 4000;
constexpr int kRewriteStepLimit = 512;

enum RTermKind { RVar = 0, RConst = 1, RAdd = 2, RMul = 3 };

struct RTerm {
    int kind = RVar;
    i64 value = 0;
    int a = -1;
    int b = -1;
};

class TermArena {
public:
    int var() { return intern(RVar, 0, -1, -1); }
    int constant(i64 v) { return intern(RConst, v, -1, -1); }
    int add(int a, int b) { return intern(RAdd, 0, a, b); }
    int mul(int a, int b) { return intern(RMul, 0, a, b); }

    const RTerm& at(int id) const { return terms_[static_cast<std::size_t>(id)]; }
    std::size_t size() const noexcept { return terms_.size(); }

private:
    int intern(int kind, i64 value, int a, int b) {
        const std::array<long long, 4> key{kind, value, a, b};
        auto it = index_.find(key);
        if (it != index_.end()) return it->second;
        const int id = static_cast<int>(terms_.size());
        terms_.push_back(RTerm{kind, value, a, b});
        index_.emplace(key, id);
        return id;
    }

    std::vector<RTerm> terms_;
    std::map<std::array<long long, 4>, int> index_;
};

bool is_const(const TermArena& ar, int id, i64 v) {
    const RTerm t = ar.at(id);
    return t.kind == RConst && t.value == v;
}

/* All one-step reducts at every position.  The arena may grow while a reduct
 * is built, so every node is copied out before interning. */
void collect_reducts(TermArena& ar, int id, std::vector<int>& out) {
    const RTerm t = ar.at(id);
    if (t.kind == RAdd) {
        if (is_const(ar, t.a, 0)) out.push_back(t.b);
        if (is_const(ar, t.b, 0)) out.push_back(t.a);
        if (t.a > t.b) out.push_back(ar.add(t.b, t.a));
        const RTerm l = ar.at(t.a);
        if (l.kind == RAdd) out.push_back(ar.add(l.a, ar.add(l.b, t.b)));
        std::vector<int> ra;
        collect_reducts(ar, t.a, ra);
        for (int r : ra) out.push_back(ar.add(r, t.b));
        std::vector<int> rb;
        collect_reducts(ar, t.b, rb);
        for (int r : rb) out.push_back(ar.add(t.a, r));
    } else if (t.kind == RMul) {
        if (is_const(ar, t.a, 1)) out.push_back(t.b);
        if (is_const(ar, t.b, 1)) out.push_back(t.a);
        if (is_const(ar, t.a, 0) || is_const(ar, t.b, 0)) out.push_back(ar.constant(0));
        if (t.a > t.b) out.push_back(ar.mul(t.b, t.a));
        const RTerm l = ar.at(t.a);
        if (l.kind == RMul) out.push_back(ar.mul(l.a, ar.mul(l.b, t.b)));
        std::vector<int> ra;
        collect_reducts(ar, t.a, ra);
        for (int r : ra) out.push_back(ar.mul(r, t.b));
        std::vector<int> rb;
        collect_reducts(ar, t.b, rb);
        for (int r : rb) out.push_back(ar.mul(t.a, r));
    }
}

int normalize(TermArena& ar, int id) {
    for (int step = 0; step < kRewriteStepLimit; ++step) {
        std::vector<int> reducts;
        collect_reducts(ar, id, reducts);
        if (reducts.empty()) return id;
        id = reducts.front();
    }
    return id; /* bounded: reported as non-normalizing by the caller */
}

bool eval_term(const TermArena& ar, int id, i64 n, i64& out) {
    const RTerm t = ar.at(id);
    if (t.kind == RVar) {
        out = n;
        return true;
    }
    if (t.kind == RConst) {
        out = t.value;
        return true;
    }
    i64 a = 0;
    i64 b = 0;
    if (!eval_term(ar, t.a, n, a) || !eval_term(ar, t.b, n, b)) return false;
    const i128 v = t.kind == RAdd ? static_cast<i128>(a) + b
                                 : static_cast<i128>(a) * b;
    if (!fits_i64(v)) return false;
    out = static_cast<i64>(v);
    return true;
}

Certificate prove_rewrite(const Claim& claim, i64 wend, std::size_t& checks) {    TermArena ar;
    std::vector<int> all;
    std::set<int> seen;
    std::vector<std::vector<int>> by_size(kRewriteMaxNodes + 1);

    auto add_term = [&](int id, std::size_t sz) -> bool {
        if (seen.insert(id).second) {
            if (seen.size() > kRewriteMaxTerms) return false;
            by_size[sz].push_back(id);
            all.push_back(id);
        }
        return true;
    };

    add_term(ar.var(), 1);
    add_term(ar.constant(0), 1);
    add_term(ar.constant(1), 1);
    add_term(ar.constant(2), 1);

    for (std::size_t sz = 3; sz <= kRewriteMaxNodes; ++sz) {
        for (std::size_t s1 = 1; s1 + 1 < sz; ++s1) {
            const std::size_t s2 = sz - 1 - s1;
            for (int a : by_size[s1]) {
                for (int b : by_size[s2]) {
                    if (!add_term(ar.add(a, b), sz) || !add_term(ar.mul(a, b), sz)) {
                        return nodata(claim, checks, "NODATA:term-set-too-large");
                    }
                }
            }
        }
    }

    /* Local confluence: every one-step reduct normalizes to the same form. */
    std::map<int, std::vector<int>> classes;
    for (int id : all) {
        const int nf = normalize(ar, id);
        std::vector<int> reducts;
        collect_reducts(ar, id, reducts);
        for (int r : reducts) {
            ++checks;
            if (normalize(ar, r) != nf) {
                return nodata(claim, checks, "NODATA:rewrite-not-confluent");
            }
        }
        classes[nf].push_back(id);
    }

    /* Predicate invariance across each normal-form class over the window. */
    for (const auto& [nf, members] : classes) {
        (void)nf;
        for (i64 n = claim.lo;; ++n) {
            std::vector<bool> values;
            values.reserve(members.size());
            for (int id : members) {
                i64 v = 0;
                if (!eval_term(ar, id, n, v)) {
                    return nodata(claim, checks, "NODATA:rewrite-overflow");
                }
                bool pv = false;
                ++checks;
                if (eval_predicate(claim, v, pv) == Eval::Threw) {
                    return nodata(claim, checks, "NODATA:predicate-not-total");
                }
                values.push_back(pv);
            }
            for (std::size_t i = 1; i < values.size(); ++i) {
                if (values[i] != values[0]) {
                    return nodata(claim, checks, "NODATA:rewrite-unsound");
                }
            }
            if (n == wend) break;
        }
    }

    Certificate c;
    c.claim_id = claim.id;
    c.cls = ProofClass::RewriteNormalization;
    c.verdict = "PROVED_RESTRICTED";
    c.domain = domain_string(claim.lo, wend) + " x terms(nodes<=" +
               std::to_string(kRewriteMaxNodes) + ")";
    c.checks = checks;
    c.premises =
        "rewrite system {0+x->x, x+0->x, 1*x->x, x*1->x, 0*x->0, x*0->0, "
        "ordered commutativity, right associativity} is locally confluent on the "
        "bounded term set; predicate agrees across every normal-form class over "
        "the window; restricted to that finite set, not an unconditional theorem";
    c.reason = "restricted-rewrite-normalization";
    finish(c);
    return c;
}

/* ==========================================================================
 * Induction over the natural numbers, discharged by Z3
 * ==========================================================================
 *
 * A Claim whose `statement` carries an SMT-LIB model of the predicate -
 *   (define-fun P ((n Int)) Bool ...)
 * - is proved by the two genuine induction obligations:
 *   base:  P(0)
 *   step:  forall k >= 0. P(k) => P(k+1)
 * Both are negated and handed to Z3; unsat on each side is a proof of
 * P(n) for every n >= 0 *in that SMT model*. The model is caller-supplied,
 * so the verdict stays PROVED_RESTRICTED, never an unconditional theorem.
 *
 * A Claim that only carries a C++ predicate keeps the bounded numeric
 * window check: without a symbolic encoding of the lambda there is nothing
 * for Z3 to reason about, and finite sampling is never upgraded to a proof.
 */
bool is_smt_predicate(std::string_view statement) noexcept {
    return statement.find("(define-fun P") != std::string_view::npos;
}

Certificate prove_induction_smt(const Claim& claim, std::size_t checks) {
    cyber::cognitive::EGraphArena arena;
    const cyber::cognitive::SaturationReceipt receipt =
        arena.prove_structural_induction(claim.statement);

    Certificate c;
    c.claim_id = claim.id;
    c.cls = ProofClass::Induction;
    c.domain = "[0,unbounded)";
    c.checks = checks;

    if (receipt.status == "PROVED_RESTRICTED") {
        c.verdict = "PROVED_RESTRICTED";
        c.premises =
            "z3 structural induction: base P(0) and step forall k>=0: P(k) => P(k+1) "
            "were both unsat over the caller-supplied SMT model; restricted to that "
            "model, not an unconditional theorem about the C++ predicate; "
            "z3-obligations-sha256=" +
            receipt.z3_certificate_sha256;
        c.reason = "restricted-z3-structural-induction";
    } else if (receipt.status.rfind("REFUTED:", 0) == 0) {
        c.premises = "a z3 model of the supplied SMT encoding refutes the claim";
        c.reason = "counterexample-found";
        const std::string_view status = receipt.status;
        const std::size_t at = status.find("witness=");
        bool parsed = false;
        if (at != std::string_view::npos) {
            const std::string_view digits = status.substr(at + 8);
            i64 witness = 0;
            const auto [ptr, ec] =
                std::from_chars(digits.data(), digits.data() + digits.size(), witness);
            if (ec == std::errc() && ptr == digits.data() + digits.size()) {
                c.counterexample = witness;
                c.has_counterexample = true;
                parsed = true;
            }
        }
        if (!parsed) {
            /* A refutation without a numeral witness is not a refutation we can
             * report: the caller gets typed absence, never an empty REFUTED. */
            c.cls = ProofClass::NoData;
            c.verdict = "NODATA";
            c.reason = "NODATA:z3-witness-unavailable";
        } else {
            c.verdict = "REFUTED";
        }
    } else {
        c.cls = ProofClass::NoData;
        c.verdict = "NODATA";
        /* The bounded solver's `unknown` answer is a deadline/incompleteness
         * answer: it is surfaced with the typed timeout token, never as a
         * generic failure that could read as "no finding". */
        const bool undecided = receipt.status == "NODATA:z3-unknown" ||
                               receipt.status == "NODATA:z3-base-unknown" ||
                               receipt.status == "NODATA:z3-step-unknown";
        if (undecided) {
            c.reason = "NODATA:smt-timeout";
            c.premises = "bounded z3 solver returned unknown (" + receipt.status +
                         "): no proof and no refutation was produced";
        } else {
            c.reason = receipt.status; /* already "NODATA:<reason>" */
        }
    }
    finish(c);
    return c;
}

/* Independent re-check of a z3-backed certificate (producer != judge: the z3
 * run is the producer, this is the judge).  It never repeats the solver query;
 * it confronts the returned object with the C++ predicate and the declared
 * domain, which the solver never saw.
 *   - REFUTED: the witness must actually falsify the C++ predicate;
 *   - PROVED_RESTRICTED: the C++ predicate must still hold at every point of
 *     the declared finite domain (bounded by the same search budget) and the
 *     certificate must be premise-carrying and SHA-bound.
 * Anything else is NODATA:certificate-rejected - the solver's verdict is
 * dropped, never returned on trust. */
Certificate recheck_z3_certificate(const Claim& claim, Certificate cert,
                                   std::size_t& checks, std::size_t budget) {
    if (cert.verdict == "REFUTED") {
        if (!cert.has_counterexample) {
            return nodata(claim, checks, "NODATA:z3-witness-unavailable");
        }
        bool value = false;
        ++checks;
        if (eval_predicate(claim, cert.counterexample, value) == Eval::Threw) {
            return nodata(claim, checks, "NODATA:predicate-not-total");
        }
        if (value) {
            return nodata(claim, checks, "NODATA:certificate-rejected");
        }
        cert.checks = checks;
        cert.premises += "; witness falsifies the C++ predicate";
        finish(cert);
        return cert;
    }
    if (cert.verdict == "PROVED_RESTRICTED") {
        if (cert.premises.empty() || cert.sha256.empty() || cert.domain.empty()) {
            return nodata(claim, checks, "NODATA:certificate-rejected");
        }
        bool checked_all = false;
        for (i64 n = claim.lo;; ++n) {
            if (checks >= budget) break;
            bool value = false;
            ++checks;
            if (eval_predicate(claim, n, value) == Eval::Threw) {
                return nodata(claim, checks, "NODATA:predicate-not-total");
            }
            if (!value) {
                return nodata(claim, checks, "NODATA:certificate-rejected");
            }
            if (n == claim.hi) {
                checked_all = true;
                break;
            }
        }
        if (!checked_all) {
            /* The judge could not cover the declared domain, so the solver's
             * verdict stays unjudged: typed absence, never the z3 verdict. */
            return nodata(claim, checks, "NODATA:insufficient-steps");
        }
        cert.checks = checks;
        cert.premises += "; C++ predicate re-checked on the declared domain";
        finish(cert);
        return cert;
    }
    return cert; /* NODATA carries its own typed reason */
}

/* ==========================================================================
 * Vacuity audit helpers
 * ========================================================================== */

constexpr std::size_t kMutantScanCap = 10'000;

std::string join_tokens(const std::vector<std::string>& items, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out.append(sep);
        out += items[i];
    }
    return out;
}

i64 clamp_i64(i128 v) noexcept {
    if (v > static_cast<i128>(std::numeric_limits<i64>::max())) {
        return std::numeric_limits<i64>::max();
    }
    if (v < static_cast<i128>(std::numeric_limits<i64>::min())) {
        return std::numeric_limits<i64>::min();
    }
    return static_cast<i64>(v);
}

/* Canonical, deterministic serialization of the vacuity receipt. */
std::string vacuity_payload(const VacuityReceipt& r) {
    std::ostringstream os;
    os << "base=" << r.base.sha256 << ";claim_id=" << r.claim_id;
    for (const auto& m : r.mutants) {
        os << ";mutant=" << m.id << '|' << m.verdict << '|' << m.reason << '|'
           << m.certificate.sha256;
    }
    os << ";reason=" << r.reason << ";verdict=" << r.verdict;
    return os.str();
}

void finish_vacuity(VacuityReceipt& r) {
    r.sha256 = cyber::core::sha256_hex(vacuity_payload(r));
}

} // namespace

const char* to_string(ProofClass cls) noexcept {
    switch (cls) {
        case ProofClass::FiniteExhaustion: return "FiniteExhaustion";
        case ProofClass::Induction: return "Induction";
        case ProofClass::InvariantMonotone: return "InvariantMonotone";
        case ProofClass::RewriteNormalization: return "RewriteNormalization";
        case ProofClass::CounterexampleSearch: return "CounterexampleSearch";
        case ProofClass::NoData: return "NoData";
    }
    return "NoData";
}

bool z3_available() noexcept { return kZ3CompiledIn; }

IdentityCheck check_judge_producer_identity(const JudgeIdentity& producer,
                                            const JudgeIdentity& judge) {
    IdentityCheck out;

    /* A required field that is absent is typed absence - a missing identity
     * can never be reported as clear. */
    const auto missing = [&out](std::string_view field, const std::string& value) {
        if (!value.empty()) return false;
        out.verdict = IdentityVerdict::NoData;
        out.reason = "NODATA:judge-identity-missing:" + std::string(field);
        return true;
    };
    if (missing("producer-agent", producer.agent_id) ||
        missing("judge-agent", judge.agent_id) ||
        missing("producer-code", producer.code_sha256) ||
        missing("judge-code", judge.code_sha256) ||
        missing("producer-plane", producer.plane) ||
        missing("judge-plane", judge.plane)) {
        return out;
    }

    const auto collide = [&out](std::string_view field) {
        out.verdict = IdentityVerdict::Collision;
        out.reason = "RED:JUDGE_PRODUCER_COLLISION:" + std::string(field);
        return out;
    };

    if (producer.agent_id == judge.agent_id) return collide("agent");
    if (producer.code_sha256 == judge.code_sha256) return collide("code");
    if (producer.plane == judge.plane) return collide("plane");
    /* Replaying the producer's exact command and returning its exact receipt
     * is a collision even when the agent and plane strings differ. */
    if (!producer.command_sha256.empty() &&
        producer.command_sha256 == judge.command_sha256 &&
        !producer.receipt_sha256.empty() &&
        producer.receipt_sha256 == judge.receipt_sha256) {
        return collide("receipt");
    }
    for (const std::string& cap : producer.write_capabilities) {
        if (cap.empty()) continue;
        for (const std::string& jcap : judge.write_capabilities) {
            if (cap == jcap) return collide("capability:" + cap);
        }
    }

    out.verdict = IdentityVerdict::Clear;
    out.reason = "CLEAR";
    return out;
}

Certificate prove_claim(const Claim& claim, ProofClass preferred, std::size_t max_steps,
                        bool allow_z3) {
    if (!claim.predicate) return nodata(claim, 0, "NODATA:predicate-missing");
    if (claim.lo > claim.hi) return nodata(claim, 0, "NODATA:empty-domain");

    const std::size_t budget = search_budget(max_steps);
    const i128 domain_size =
        static_cast<i128>(claim.hi) - static_cast<i128>(claim.lo) + 1;

    /* ---- 1. Mandatory counterexample search over the declared domain. ----
     * Bounded and deterministic: at most `budget` predicate evaluations. */
    std::size_t checks = 0;
    bool searched_all = true;
    for (i64 n = claim.lo;; ++n) {
        if (checks >= budget) {
            searched_all = false;
            break;
        }
        bool value = false;
        ++checks;
        if (eval_predicate(claim, n, value) == Eval::Threw) {
            return nodata(claim, checks, "NODATA:predicate-not-total");
        }
        if (!value) {
            Certificate c;
            c.claim_id = claim.id;
            c.cls = ProofClass::CounterexampleSearch;
            c.verdict = "REFUTED";
            c.domain = domain_string(claim.lo, claim.hi);
            c.counterexample = n;
            c.has_counterexample = true;
            c.checks = checks;
            c.premises = "witness evaluated by the claim predicate";
            c.reason = "counterexample-found";
            finish(c);
            return c;
        }
        if (n == claim.hi) break;
    }

    /* ---- 2. Attempt a proof in the requested restricted class. ---- */
    switch (preferred) {
        case ProofClass::FiniteExhaustion: {
            if (domain_size > static_cast<i128>(budget)) {
                return nodata(claim, checks, "NODATA:domain-too-large");
            }
            if (!searched_all) {
                /* Only possible when budget was zero. */
                return nodata(claim, checks, "NODATA:insufficient-steps");
            }
            Certificate c;
            c.claim_id = claim.id;
            c.cls = ProofClass::FiniteExhaustion;
            c.verdict = "PROVED_RESTRICTED";
            c.domain = domain_string(claim.lo, claim.hi);
            c.checks = checks;
            c.premises =
                "every point of the finite domain evaluated; a finite-domain proof "
                "is a proof on that domain only";
            c.reason = "restricted-finite-exhaustion";
            finish(c);
            return c;
        }

        case ProofClass::Induction:
            if (is_smt_predicate(claim.statement)) {
                if (!allow_z3 || !kZ3CompiledIn) {
                    return nodata(claim, checks, "NODATA:z3-unavailable");
                }
                /* CW_SMT_TIMEOUT_IS_NODATA: the two induction obligations
                 * (base + step) cost kSmtObligationSteps.  With less budget -
                 * or with the counterexample search already at the budget -
                 * the solver run is a forced timeout, never a verdict. */
                if (max_steps < kSmtObligationSteps || checks >= budget) {
                    return nodata(claim, checks, "NODATA:smt-timeout");
                }
                Certificate cert = prove_induction_smt(claim, checks);
                return recheck_z3_certificate(claim, std::move(cert), checks, budget);
            }
            [[fallthrough]];
        case ProofClass::InvariantMonotone: {
            const std::size_t steps = proof_steps(max_steps);
            if (steps == 0) return nodata(claim, checks, "NODATA:insufficient-steps");
            const i64 wend = window_end(claim.lo, claim.hi, steps);
            /* p(lo) is true: the search started at lo and found no witness. */
            for (i64 n = claim.lo; n < wend; ++n) {
                bool pn = false;
                bool pn1 = false;
                ++checks;
                if (eval_predicate(claim, n, pn) == Eval::Threw) {
                    return nodata(claim, checks, "NODATA:predicate-not-total");
                }
                ++checks;
                if (eval_predicate(claim, n + 1, pn1) == Eval::Threw) {
                    return nodata(claim, checks, "NODATA:predicate-not-total");
                }
                if (!pn1) {
                    /* p(n+1) is false: a genuine witness, independent of p(n). */
                    Certificate c;
                    c.claim_id = claim.id;
                    c.cls = ProofClass::CounterexampleSearch;
                    c.verdict = "REFUTED";
                    c.domain = domain_string(claim.lo, claim.hi);
                    c.counterexample = n + 1;
                    c.has_counterexample = true;
                    c.checks = checks;
                    c.premises = "witness evaluated by the claim predicate";
                    c.reason = "counterexample-found";
                    finish(c);
                    return c;
                }
            }
            Certificate c;
            c.claim_id = claim.id;
            c.cls = preferred;
            c.verdict = "PROVED_RESTRICTED";
            c.domain = domain_string(claim.lo, wend);
            c.checks = checks;
            if (preferred == ProofClass::Induction) {
                c.premises =
                    "base p(lo) checked; step p(n)->p(n+1) checked numerically on "
                    "[lo," + std::to_string(wend) +
                    "]; restricted induction, not an unconditional theorem";
                c.reason = "restricted-induction";
            } else {
                c.premises =
                    "invariant rule: p(lo) holds and the truth set is upward closed "
                    "(p(n)->p(n+1)) on [lo," + std::to_string(wend) +
                    "], so p holds there by induction; restricted, not an "
                    "unconditional theorem";
                c.reason = "restricted-invariant-monotone";
            }
            finish(c);
            return c;
        }

        case ProofClass::RewriteNormalization: {
            const std::size_t steps = proof_steps(max_steps);
            if (steps == 0) return nodata(claim, checks, "NODATA:insufficient-steps");
            const i64 wend = window_end(claim.lo, claim.hi, steps);
            return prove_rewrite(claim, wend, checks);
        }

        case ProofClass::CounterexampleSearch:
        case ProofClass::NoData:
            break;
    }

    return nodata(claim, checks, "NODATA:no-class-applies");
}

/* ==========================================================================
 * Vacuity audit
 * ========================================================================== */

std::vector<SubjectMutant> default_subject_mutants() {
    return {
        {"M1:successor", [](i64 n) { return clamp_i64(static_cast<i128>(n) + 1); }},
        {"M2:predecessor", [](i64 n) { return clamp_i64(static_cast<i128>(n) - 1); }},
        {"M3:double", [](i64 n) { return clamp_i64(static_cast<i128>(n) * 2); }},
        {"M4:zero", [](i64) { return i64{0}; }},
        {"M5:negate", [](i64 n) { return clamp_i64(-static_cast<i128>(n)); }},
        {"M6:square-plus-one",
         [](i64 n) { return clamp_i64(static_cast<i128>(n) * n + 1); }},
    };
}

VacuityReceipt audit_vacuity(const VacuityRequest& request, const VacuityOptions& options) {
    VacuityReceipt receipt;
    receipt.claim_id = request.claim_id;

    const Subject subject = request.subject;
    const Specification spec = request.spec;
    if (!subject || !spec) {
        receipt.verdict = "NODATA";
        receipt.reason  = !subject ? "NODATA:subject-missing" : "NODATA:specification-missing";
        finish_vacuity(receipt);
        return receipt;
    }

    /* The composite claim is built here, so the base proof and the mutants are
     * judged against exactly the same specification. */
    Claim base;
    base.id        = request.claim_id;
    base.statement = request.statement;
    base.predicate = [subject, spec](i64 n) { return spec(n, subject(n)); };
    base.lo        = request.lo;
    base.hi        = request.hi;
    receipt.base   = prove_claim(base, options.preferred, options.max_steps);

    /* Negative control: audit disabled reproduces the old accept. */
    if (!options.enabled) {
        receipt.verdict = "SKIPPED";
        receipt.reason  = "NODATA:vacuity-audit-disabled";
        finish_vacuity(receipt);
        return receipt;
    }

    /* Only an accepted certificate is audited: there is no vacuity question
     * for a refuted or absent proof. */
    if (receipt.base.verdict != "PROVED_RESTRICTED") {
        receipt.verdict = "NODATA";
        receipt.reason  = "NODATA:no-accepted-base-proof";
        finish_vacuity(receipt);
        return receipt;
    }

    const std::vector<SubjectMutant> all_mutants =
        options.mutants.empty() ? default_subject_mutants() : options.mutants;
    if (all_mutants.empty()) {
        receipt.verdict = "NODATA";
        receipt.reason  = "NODATA:vacuity-no-mutants";
        finish_vacuity(receipt);
        return receipt;
    }
    /* Bounded audit: only `max_mutants` mutants run.  The remainder is counted
     * so a truncated audit can never certify NON_VACUOUS below. */
    const std::size_t mutant_count =
        options.max_mutants == 0 ? all_mutants.size()
                                : std::min(options.max_mutants, all_mutants.size());
    const std::size_t unaudited = all_mutants.size() - mutant_count;

    for (std::size_t i = 0; i < mutant_count; ++i) {
        const SubjectMutant& m = all_mutants[i];
        MutantVerdict mv;
        mv.id = m.id.empty() ? ("mutant-" + std::to_string(i)) : m.id;

        if (!m.subject) {
            mv.verdict = "NODATA";
            mv.reason  = "NODATA:mutant-missing";
            ++receipt.unresolved;
            receipt.mutants.push_back(std::move(mv));
            continue;
        }

        /* 1. A mutant must actually change the subject: an equivalent mutant
         * proves nothing about the specification and is never counted killed.
         * The scan is bounded; "no difference found" is typed, not a claim of
         * equivalence. */
        bool changed = false;
        std::string scan_reason;
        try {
            std::size_t scanned = 0;
            for (i64 n = request.lo;; ++n) {
                if (scanned >= kMutantScanCap) {
                    scan_reason = "NODATA:mutant-equivalence-unproven";
                    break;
                }
                if (m.subject(n) != subject(n)) {
                    changed = true;
                    break;
                }
                ++scanned;
                if (n == request.hi) break;
            }
        } catch (...) {
            scan_reason = "NODATA:mutant-not-total";
        }
        if (!changed) {
            mv.verdict = "NODATA";
            mv.reason  = scan_reason.empty() ? "NODATA:mutant-not-semantics-changing"
                                            : scan_reason;
            ++receipt.unresolved;
            receipt.mutants.push_back(std::move(mv));
            continue;
        }

        /* 2. Re-prove the SAME specification against the mutated subject. */
        Claim mutant_claim;
        mutant_claim.id        = request.claim_id + "#" + mv.id;
        mutant_claim.statement = request.statement;
        mutant_claim.predicate = [spec, ms = m.subject](i64 n) { return spec(n, ms(n)); };
        mutant_claim.lo        = request.lo;
        mutant_claim.hi        = request.hi;

        const std::size_t steps = m.steps != 0 ? m.steps : options.mutant_steps;
        mv.certificate = prove_claim(mutant_claim, options.preferred, steps);
        if (mv.certificate.verdict == "PROVED_RESTRICTED") {
            mv.verdict = "SURVIVED";
            mv.reason  = mv.certificate.reason;
            ++receipt.survived;
        } else if (mv.certificate.verdict == "REFUTED") {
            mv.verdict = "KILLED";
            mv.reason  = mv.certificate.reason;
            ++receipt.killed;
        } else {
            mv.verdict = "NODATA";
            mv.reason  = mv.certificate.reason.empty() ? "NODATA:no-verdict"
                                                       : mv.certificate.reason;
            ++receipt.unresolved;
        }
        receipt.mutants.push_back(std::move(mv));
    }

    /* 3. Verdict.  A survivor means the spec accepts buggy code: VACUOUS and
     * refused.  Unresolved mutants (timeout, non-total, ...) are typed absence,
     * never a pass. */
    if (receipt.survived > 0) {
        std::vector<std::string> ids;
        for (const auto& m : receipt.mutants) {
            if (m.verdict == "SURVIVED") ids.push_back(m.id);
        }
        receipt.verdict = "VACUOUS";
        receipt.reason  = "VACUOUS:surviving-mutant:" + join_tokens(ids, ",");
    } else if (receipt.unresolved > 0) {
        std::vector<std::string> entries;
        for (const auto& m : receipt.mutants) {
            if (m.verdict == "NODATA") entries.push_back(m.id + ":" + m.reason);
        }
        receipt.verdict = "NODATA";
        receipt.reason  = "NODATA:vacuity-inconclusive:" + join_tokens(entries, ";");
    } else {
        receipt.verdict = "NON_VACUOUS";
        receipt.reason  = "NON_VACUOUS:killed=" + std::to_string(receipt.killed) + "/" +
                         std::to_string(receipt.mutants.size());
    }
    /* A cap that hid mutants must never turn into a non-vacuity certificate:
     * the kill fraction only covers the audited prefix. */
    if (receipt.verdict == "NON_VACUOUS" && unaudited > 0) {
        receipt.verdict = "NODATA";
        receipt.reason  = "NODATA:mutant-cap:" + std::to_string(unaudited) + "-unaudited";
    }
    finish_vacuity(receipt);
    return receipt;
}

/* ==========================================================================
 * Proof acceptance
 * ========================================================================== */

bool vacuity_audit_enabled() noexcept {
    const char* wire = std::getenv("CYBER_VACUITY_AUDIT");
    if (wire == nullptr || *wire == '\0') return true;
    std::string value(wire);
    for (char& c : value) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return !(value == "0" || value == "false" || value == "off" || value == "no");
}

ProofAcceptance accept_claim(const VacuityRequest& request, const VacuityOptions& options) {
    ProofAcceptance out;

    /* CW_JUDGE_PRODUCER_COLLISION: the identity separation is a hard boundary,
     * independent of the vacuity cut-wire.  A collision is refused before any
     * proof work; a partial identity is typed absence. */
    if (options.producer_identity.has_value() || options.judge_identity.has_value()) {
        if (!options.producer_identity.has_value() || !options.judge_identity.has_value()) {
            out.verdict = "NODATA";
            out.reason  = "NODATA:judge-identity-missing";
        } else {
            const IdentityCheck identity = check_judge_producer_identity(
                *options.producer_identity, *options.judge_identity);
            if (identity.verdict != IdentityVerdict::Clear) {
                out.verdict =
                    identity.verdict == IdentityVerdict::Collision ? "REFUSED" : "NODATA";
                out.reason = identity.reason;
            }
        }
        if (!out.verdict.empty()) {
            /* The audit was not run: carry the gate's typed reason, never a
             * vacuity verdict. */
            out.vacuity.claim_id = request.claim_id;
            out.vacuity.verdict  = "SKIPPED";
            out.vacuity.reason   = out.reason;
            return out;
        }
    }

    VacuityOptions effective = options;
    effective.enabled = options.enabled && vacuity_audit_enabled();
    out.vacuity       = audit_vacuity(request, effective);
    out.base          = out.vacuity.base;

    /* Cut-wire: exactly the pre-audit accept, decided by the base certificate. */
    if (!effective.enabled) {
        if (out.base.verdict == "PROVED_RESTRICTED") {
            out.accepted = true;
            out.verdict  = "ACCEPTED";
            out.reason   = "ACCEPTED:vacuity-audit-disabled:" + out.base.reason;
        } else if (out.base.verdict == "REFUTED") {
            out.verdict = "REFUSED";
            out.reason  = "REFUSED:" + out.base.reason;
        } else {
            out.verdict = "NODATA";
            out.reason  = out.base.reason.empty() ? "NODATA:no-base-verdict" : out.base.reason;
        }
        return out;
    }

    if (out.base.verdict == "REFUTED") {
        out.verdict = "REFUSED";
        out.reason  = "REFUSED:" + out.base.reason;
        return out;
    }
    if (out.base.verdict != "PROVED_RESTRICTED") {
        out.verdict = "NODATA";
        out.reason  = out.base.reason.empty() ? "NODATA:no-base-verdict" : out.base.reason;
        return out;
    }

    if (out.vacuity.verdict == "NON_VACUOUS") {
        out.accepted = true;
        out.verdict  = "ACCEPTED";
        out.reason   = "ACCEPTED:" + out.vacuity.reason;
    } else if (out.vacuity.verdict == "VACUOUS") {
        /* Typed refusal: the reason names the surviving mutant(s). */
        out.verdict = "REFUSED";
        out.reason  = "REFUSED:" + out.vacuity.reason;
    } else {
        /* Typed absence - never accepted as verified. */
        out.verdict = "NODATA";
        out.reason  = out.vacuity.reason.empty() ? "NODATA:no-audit-verdict"
                                                : out.vacuity.reason;
    }
    return out;
}

/* ABI guard: the header is the single declaration authority and must describe
 * exactly this definition.  If a second prove_claim overload (for example the
 * historical 3-argument form) is ever declared again, taking the address here
 * becomes ambiguous and this TU fails to compile - instead of leaving callers
 * with an undefined reference that has to be papered over with link flags. */
static_assert(std::is_same_v<decltype(&prove_claim),
                             Certificate (*)(const Claim&, ProofClass, std::size_t, bool)>,
              "prove_claim must have exactly one 4-argument ABI");

} // namespace cyber::proof
