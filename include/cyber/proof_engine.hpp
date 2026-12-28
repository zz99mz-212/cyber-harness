#pragma once

/*
 * Plan 25 - restricted proof engine (directive D9, item "R").
 *
 * The generative half of the discovery loop: a mined claim is turned into a
 * certificate by (1) searching the declared finite domain for a counterexample,
 * (2) attempting a proof inside one documented *restricted* class, and
 * (3) admitting the result or returning a typed NODATA.
 *
 * There is no general theorem prover here.  Every positive verdict is
 * PROVED_RESTRICTED: it holds on a stated finite domain, or under a stated
 * premise that was itself only checked numerically.  It is never an
 * unconditional theorem.  A finite-domain proof is a proof on that domain only.
 *
 * Proof classes (all classical, all deterministic):
 *   - CounterexampleSearch: used for the mandatory refutation pass and for the
 *     REFUTED verdict; a witness is always recorded.
 *   - Induction:            base p(n0) plus the step p(n) -> p(n+1).  When the
 *                           claim's statement carries an SMT-LIB model
 *                           `(define-fun P ((n Int)) Bool ...)` both obligations
 *                           are discharged by the real Z3 solver; otherwise the
 *                           step is checked numerically on a bounded window.
 *                           Conditional either way.
 *   - FiniteExhaustion:     every point of [lo, hi] evaluated; size-bounded.
 *   - InvariantMonotone:    the truth set of p is upward closed on the window
 *                           and p(lo) holds, so p holds there by induction.
 *   - RewriteNormalization: a small arithmetic term grammar is normalized and
 *                           checked for local confluence on a bounded term
 *                           set; p must agree across every normal-form class
 *                           over the window.
 *   - NoData:               nothing applies; `reason` is a typed token.
 *
 * NODATA is never a pass.  Every reason starts with "NODATA:" and comes from
 * the closed vocabulary used below.
 */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace cyber::proof {

enum class ProofClass {
    FiniteExhaustion,
    Induction,
    InvariantMonotone,
    RewriteNormalization,
    CounterexampleSearch,
    NoData
};

const char* to_string(ProofClass cls) noexcept;

struct Claim {
    std::string id;
    std::string statement;
    std::function<bool(std::int64_t)> predicate; /* total over the domain */
    std::int64_t lo = 0;
    std::int64_t hi = 0; /* inclusive */
};

struct Certificate {
    std::string claim_id;
    ProofClass cls = ProofClass::NoData;
    std::string verdict; /* "PROVED_RESTRICTED" | "REFUTED" | "NODATA" */
    std::string premises;
    std::string domain;
    std::int64_t counterexample = 0;
    bool has_counterexample = false;
    std::size_t checks = 0;
    std::string reason; /* typed token for NODATA, short tag otherwise */
    std::string sha256; /* SHA-256 of the canonical serialization */
};

/* z3 availability in this build.  The harness links libz3 and the Z3-backed
 * induction backend is compiled in when the z3 headers are present.  When it
 * is unavailable every Z3-dependent request returns NODATA:z3-unavailable -
 * never a fake pass. */
bool z3_available() noexcept;

/* ============================================================================
 * Deterministic SMT deadline (CW_SMT_TIMEOUT_IS_NODATA)
 * ============================================================================
 *
 * The Z3-backed induction path discharges exactly two obligations: the base
 * P(0) and the step forall k >= 0. P(k) => P(k+1).  Each obligation costs one
 * step from the caller's proof budget, so a request carrying fewer than
 * kSmtObligationSteps is a *forced timeout*: it returns the typed
 * NODATA:smt-timeout before any solver work, never a pass, a refutation or a
 * generic failure.  The guard is a step budget, not a wall clock, so it is
 * deterministic and testable; it is the injectable seam the cut-wire drives.
 *
 * A solver answer of `unknown` (the bounded solver hit its own deadline or
 * could not decide) is also surfaced as NODATA:smt-timeout - never dressed up
 * as "no finding".  A dead-guard UNSAT comes with the UNSAT proof digest in
 * the certificate premises; there is no heuristic score. */
inline constexpr std::size_t kSmtObligationSteps = 2;

/* Attempts a restricted proof of `claim`.  A counterexample search over the
 * declared domain always runs first and is bounded by max_steps * 1000
 * predicate evaluations (saturating).  A found witness always wins: no proof
 * is ever claimed after a counterexample.
 *
 * A z3-backed verdict is re-checked before it is returned: a REFUTED witness
 * must actually falsify the C++ predicate, and a PROVED_RESTRICTED verdict is
 * only kept when the C++ predicate agrees on the declared domain and the
 * certificate is SHA-bound.  A failed re-check is NODATA:certificate-rejected,
 * never the solver's verdict.
 *
 * `allow_z3 == false` refuses the Z3-backed induction path with the typed
 * NODATA:z3-unavailable, so the absent-solver behaviour is exercisable
 * deterministically instead of being asserted. */
Certificate prove_claim(const Claim& claim,
                        ProofClass preferred = ProofClass::Induction,
                        std::size_t max_steps = 64, bool allow_z3 = true);

/* ============================================================================
 * Judge / producer identity separation (CW_JUDGE_PRODUCER_COLLISION)
 * ============================================================================
 *
 * A judge is only a judge when it is not the producer.  The separation is
 * measured over the identity tuple - agent id, code SHA, plane, command SHA,
 * receipt SHA and the declared write capabilities - never assumed from a role
 * name:
 *
 *   - same agent id                              -> RED:JUDGE_PRODUCER_COLLISION:agent
 *   - same code SHA                              -> RED:JUDGE_PRODUCER_COLLISION:code
 *   - same plane                                 -> RED:JUDGE_PRODUCER_COLLISION:plane
 *   - same command SHA AND same receipt SHA      -> RED:JUDGE_PRODUCER_COLLISION:receipt
 *   - a shared write capability                  -> RED:JUDGE_PRODUCER_COLLISION:capability:<cap>
 *
 * A missing required field is typed absence, never a clear:
 * NODATA:judge-identity-missing:<field>.  Command/receipt SHA and the
 * capability list are optional (a judge may not declare them); the required
 * fields are agent id, code SHA and plane on both sides.
 */
struct JudgeIdentity {
    std::string agent_id;
    std::string code_sha256;
    std::string plane;
    std::string command_sha256; /* optional */
    std::string receipt_sha256; /* optional */
    std::vector<std::string> write_capabilities; /* optional */
};

enum class IdentityVerdict {
    Clear,
    Collision,
    NoData,
};

struct IdentityCheck {
    IdentityVerdict verdict = IdentityVerdict::NoData;
    /* "CLEAR" | "RED:JUDGE_PRODUCER_COLLISION:<field>" |
     * "NODATA:judge-identity-missing:<field>" */
    std::string reason;
};

IdentityCheck check_judge_producer_identity(const JudgeIdentity& producer,
                                            const JudgeIdentity& judge);

/* ============================================================================
 * Vacuity audit (specification vacuity)
 * ============================================================================
 *
 * A claim is `spec o subject`: the specification judged against what the code
 * under proof produced.  A proof of that composite says nothing about how
 * tightly the spec constrains the subject - `ensures true` is discharged by
 * every subject, buggy or not - so an accepted certificate alone is not
 * evidence that the specification means anything.
 *
 * The audit mutates the SUBJECT (the code), keeps the SPEC fixed, and re-proves
 * each mutant:
 *   - a mutant that still proves is a SURVIVOR => the spec is VACUOUS: refuse;
 *   - a mutant whose proof is refuted is KILLED;
 *   - a mutant whose proof returns NODATA (budget/timeout, non-total, ...) is
 *     UNRESOLVED: recorded with its typed reason, never counted as killed and
 *     never counted as a pass.
 * A specification is NON_VACUOUS only when every semantics-changing mutant was
 * killed.  Anything less is VACUOUS or a typed NODATA, never an accept.
 *
 * A mutant that does not actually change the subject on the scanned domain is
 * dropped with a typed reason instead of being counted as killed: an
 * equivalent mutant proves nothing about the specification.
 */

using Subject = std::function<std::int64_t(std::int64_t)>;
using Specification = std::function<bool(std::int64_t, std::int64_t)>;

struct SubjectMutant {
    std::string id;
    Subject     subject;
    std::size_t steps = 0; /* 0 = VacuityOptions::mutant_steps */
};

struct VacuityRequest {
    std::string   claim_id = "vacuity";
    std::string   statement;   /* optional SMT-LIB model, as in Claim */
    Subject       subject;
    Specification spec;
    std::int64_t  lo = 0;
    std::int64_t  hi = 0; /* inclusive */
};

struct VacuityOptions {
    bool                      enabled = true; /* false = negative control: old accept */
    ProofClass                preferred = ProofClass::FiniteExhaustion;
    std::size_t               max_steps = 64;    /* base proof budget */
    std::size_t               mutant_steps = 16; /* per mutant unless overridden */
    /* Upper bound on the mutants that are actually audited.  0 = audit every
     * supplied/default mutant.  A truncated audit never certifies NON_VACUOUS:
     * the unaudited remainder is reported as a typed NODATA. */
    std::size_t               max_mutants = 0;
    std::vector<SubjectMutant> mutants;          /* empty = default_subject_mutants() */
    /* Optional judge/producer identity (CW_JUDGE_PRODUCER_COLLISION).  When
     * either side is supplied the acceptance gate runs
     * check_judge_producer_identity before any proof work: a collision is
     * refused with its typed RED reason, a partial identity is NODATA.  When
     * neither is supplied the check is not requested (backwards compatible). */
    std::optional<JudgeIdentity> producer_identity;
    std::optional<JudgeIdentity> judge_identity;
};

struct MutantVerdict {
    std::string id;
    std::string verdict; /* "KILLED" | "SURVIVED" | "NODATA" */
    std::string reason;  /* certificate reason, or the typed NODATA token */
    Certificate certificate;
};

struct VacuityReceipt {
    std::string claim_id;
    std::string verdict; /* "NON_VACUOUS" | "VACUOUS" | "NODATA" | "SKIPPED" */
    std::string reason;  /* typed token / summary */
    Certificate base;    /* the unaudited certificate */
    std::vector<MutantVerdict> mutants; /* in mutation order: the matrix */
    std::size_t killed = 0;
    std::size_t survived = 0;
    std::size_t unresolved = 0;
    std::string sha256; /* SHA-256 of the canonical receipt */
};

/* Deterministic default mutation set over the subject: successor, predecessor,
 * double, constant zero, negate, square+1.  Arithmetic is clamped to int64 so a
 * mutation never invokes signed overflow. */
std::vector<SubjectMutant> default_subject_mutants();

/* Audits `request` for specification vacuity.  The base proof runs first; the
 * audit only applies to an accepted (PROVED_RESTRICTED) base certificate.
 * `options.enabled == false` returns verdict SKIPPED carrying the unaudited
 * base certificate - the negative control that reproduces the old accept. */
VacuityReceipt audit_vacuity(const VacuityRequest& request,
                             const VacuityOptions& options = {});

/* ============================================================================
 * Proof acceptance (base proof AND non-vacuity)
 * ============================================================================
 *
 * The acceptance gate: a proof is accepted only when the base proof succeeds
 * (PROVED_RESTRICTED) AND the vacuity audit is NON_VACUOUS.
 *
 *   ACCEPTED  base proved and every audited mutant killed;
 *   REFUSED   base refuted, or the audit is VACUOUS (the reason names the
 *             surviving mutant(s));
 *   NODATA    the base proof or the audit is a typed absence - never a pass.
 *
 * Cut-wire: CYBER_VACUITY_AUDIT=0 (or "false") restores the pre-audit accept
 * (base certificate only), and VacuityOptions::enabled == false does the same
 * in-process.  The default is the audit ON.
 */
struct ProofAcceptance {
    bool           accepted = false;
    std::string    verdict; /* "ACCEPTED" | "REFUSED" | "NODATA" */
    std::string    reason;  /* typed token / summary */
    Certificate    base;    /* the base certificate */
    VacuityReceipt vacuity; /* full audit receipt (SKIPPED under the cut-wire) */
};

inline constexpr std::string_view kVacuityAuditCutWire = "CYBER_VACUITY_AUDIT";

/* True unless the cut-wire environment variable disables the audit. */
bool vacuity_audit_enabled() noexcept;

ProofAcceptance accept_claim(const VacuityRequest& request,
                             const VacuityOptions& options = {});

} // namespace cyber::proof
