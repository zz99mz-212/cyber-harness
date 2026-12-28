#pragma once

/*
 * Dynamic seal policy (cyber::seal)
 * =================================
 *
 * "Sealing a task" is the decision that a goal's evidence is good enough to
 * accept.  This module makes that decision a first-class, versioned POLICY
 * DOCUMENT instead of a hard-coded if-chain, so the harness can tune how it
 * defines acceptance per goal kind, per axis and per project - while a set of
 * code-level FLOORS makes it impossible to silently weaken the definition.
 *
 * Document format (canonical TSV, one record per line)
 * ----------------------------------------------------
 *   seal-policy<TAB>1
 *   rule<TAB><goal-kind><TAB>legs=<a,b,...><TAB>tost=<mode><TAB>mutation=<rate><TAB>tau=<factor>[<TAB>axis=<name>:<cap>,...]
 *
 *   - `<goal-kind>` is one of performance, correctness, feature, refactor,
 *     safety (case-insensitive on input, lowercase on output).
 *   - `legs` is the required-leg set: compile, tests, mutation, abi_parity,
 *     replay, honeypots, tost, rollback.
 *   - `tost` is none | non_inferior | improve.
 *   - `mutation` is the minimum mutation kill rate the rule demands.
 *   - `tau` is the multiplier on the target axis MDE for an `improve` rule.
 *   - `axis` maps an axis name to the maximum allowed regression (absolute
 *     cap, in the axis's own units).  An empty list is written as `axis=`.
 *
 * Blank lines and lines beginning with '#' are ignored.  Records are emitted
 * sorted (goal kind by ordinal, legs by ordinal, axis names lexicographically)
 * with shortest round-trip numbers, so `canonical()` is byte-stable for equal
 * policies and its SHA-256 is the policy identity.
 *
 * Floors (code constants, never policy-tunable)
 * ---------------------------------------------
 *   - mutation kill rate >= 0.85 for every rule, and the mutation leg is
 *     mandatory (a rule cannot drop mutation to evade the floor);
 *   - tau_mde_factor >= 1.0;
 *   - a Performance goal must use tost=improve, i.e. it must still improve
 *     the target axis by at least MDE (tau >= 1);
 *   - every non-Performance goal must use at least tost=non_inferior, i.e. it
 *     still forbids a regression beyond MDE;
 *   - a `tost` leg requires a non-none tost mode.
 * A policy may be STRICTER than these, never looser.  load(), evaluate() and
 * propose_change() all re-check them, so an in-memory policy cannot bypass
 * them either.
 *
 * TOST waiver (not a floor change)
 * --------------------------------
 * For a non-Performance goal whose rule requires the tost leg at
 * non_inferior, when NO bench axis was measurable (EvidenceSet::tost_measured
 * is false and no axis is measured) the tost leg may be WAIVED only when the
 * compensating evidence is present and passing:
 *   - mutation measured with kill rate >= the rule's mutation bar,
 *   - abi_parity, replay, honeypots and rollback all measured and passing,
 *   - the mutation leg detail carries the honest denominator
 *     "killed=<k>;mutants=<n>" with mutants >= min_mutants_for_waiver (6), and
 *   - the exact one-sided Clopper-Pearson 95% lower bound of killed/mutants is
 *     >= tost_waiver_clopper_pearson_lb (0.85).
 * A raw/point estimate is never sufficient: a perfect 5/5 is compatible with a
 * true kill rate as low as 0.55.  The decision then records the exact reason
 * "tost-waived:no-bench-axis:compensated-by:mutation>=<cp-bar>:cp95-lb=<lb>:
 * killed=<k>:mutants=<n>".  A refusal is typed in PolicyDecision::nodata as
 * "tost-waiver-refused:{no-mutant-counts|insufficient-mutants:k<n|cp95-lb:lb<bar|
 * honesty-floor:mutation-rate:rate<bar|compensating-leg-missing:<leg>|
 * compensating-leg-failed:<leg>}".  A failed compensating leg (a poisoned
 * honeypot, a broken ABI/replay/rollback) is a RED refusal, never a waiver.
 * A Performance goal is never waivable: tost=improve still requires a measured
 * improvement.  When a bench axis IS measurable the normal TOST rule applies.
 *
 * The CP bar and the mutant minimum are FLOORS: .cyber/seal_policy may raise
 * them (tost_waiver_clopper_pearson_lb, min_mutants_for_waiver) but never lower
 * them.  They ride in Rule::axis_thresholds under reserved '@seal.*' names, so
 * they are part of the policy identity but are never treated as measured axes.
 *
 * Mutation rate authority (S05 bug 2 / F02)
 * ----------------------------------------
 * A mutator can report two rates: the RAW rate (killed / every compiled
 * mutant) and the ADJUSTED rate (killed / covered-and-killed).  Uncovered
 * survivors are not evidence that a test would kill them, so the raw rate can
 * only OVERSTATE the kill rate.  When the coverage denominator is measurable
 * (EvidenceSet::mutation_coverage_status == "OK") the adjusted rate is
 * authoritative and evaluate() uses it even if the legacy single-rate field
 * carries the raw number.  If a caller supplies the raw rate but not the
 * adjusted one under an "OK" coverage status the decision is refused with
 * "NODATA:mutation-rate-ambiguous:coverage-ok-without-adjusted" - it never
 * falls back to the raw estimate.  Without a measurable coverage denominator
 * the adjusted rate is undefined and the raw rate is used.
 *
 * Verifier power (F03)
 * --------------------
 * A MEASURED verifier power score below 0.67 (the immutable U02 floor) blocks
 * sealing: the decision is not adopted and its reason is
 * "NODATA:verifier-power-below-floor".  An unmeasured score is not judged here
 * (the verifier lane owns that NODATA); a policy may raise the floor with the
 * reserved '@seal.verifier_power' key, never lower it.
 *
 * Missing policy document
 * -----------------------
 * load() is a typed refusal when the file is absent; load_or_default() is the
 * explicit fallback: it returns default_policy() together with
 * "NODATA:seal-policy-absent:default-policy" and never a policy weaker than
 * the code floors (the default is floor-validated before it is returned).
 */

#include "cyber/metrology.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::seal {

inline constexpr uint32_t kPolicyVersion = 1;

/* Code floors.  Not policy fields; a policy can only be stricter. */
inline constexpr double kFloorMutationKillRate = 0.85;
inline constexpr double kFloorTauMdeFactor    = 1.0;
/* U02/F03: a verifier whose measured power over the 3 synthetic perturbations
 * is below 2/3 cannot distinguish a real fix from a vacuous one. */
inline constexpr double kFloorVerifierPower = 0.67;

/* Default append-only change ledger (TSV: old_sha, new_sha, who, reason). */
inline constexpr std::string_view kDefaultLedgerPath = ".cyber/seal_policy_ledger.tsv";

/* Reuse the harness's goal taxonomy (cyber::metrology::GoalKind). */
using GoalKind = cyber::metrology::GoalKind;

const char* goal_kind_name(GoalKind kind) noexcept;
bool        goal_kind_from_string(std::string_view name, GoalKind* out) noexcept;

/* A required evidence leg.  `Mutation` and `Tost` are evaluated from the
 * dedicated EvidenceSet fields (mutation rate, axis measurements); the other
 * legs come from EvidenceSet::legs. */
enum class Leg : uint8_t {
    Compile = 0,
    Tests,
    Mutation,
    AbiParity,
    Replay,
    Honeypots,
    Tost,
    Rollback,
    Count
};

const char* leg_name(Leg leg) noexcept;
bool        leg_from_string(std::string_view name, Leg* out) noexcept;

/* How the TOST leg is judged.
 *   None        - no TOST requirement.
 *   NonInferior - no measured axis may regress beyond its MDE.
 *   Improve     - the target axis must improve by at least tau * MDE. */
enum class TostMode : uint8_t { None = 0, NonInferior, Improve, Count };

const char* tost_mode_name(TostMode mode) noexcept;
bool        tost_mode_from_string(std::string_view name, TostMode* out) noexcept;

/* Per-goal-kind rule. */
struct Rule {
    std::vector<Leg>              required; /* sorted, unique */
    double                       mutation_min_kill_rate = kFloorMutationKillRate;
    TostMode                     tost_mode = TostMode::None;
    double                       tau_mde_factor = kFloorTauMdeFactor;
    std::map<std::string, double> axis_thresholds; /* axis -> max regression */
};

/* Versioned, serializable policy document.  `sha256` is the hash of
 * canonical(*this); it is filled by load()/save()/default_policy(). */
struct SealPolicy {
    uint32_t             version = kPolicyVersion;
    std::map<GoalKind, Rule> rules;
    std::string          sha256;
};

/* Evidence supplied to evaluate(). */
struct LegEvidence {
    bool        present = false;
    bool        passed = false;
    std::string detail;
};

struct AxisMeasurement {
    std::string axis;
    double      delta = 0.0; /* candidate - baseline, signed */
    double      mde = 0.0;
    bool        higher_is_better = true;
    bool        measured = true;
};

struct EvidenceSet {
    std::map<Leg, LegEvidence>            legs;
    std::map<std::string, AxisMeasurement> axes;
    std::string                          target_axis; /* required for improve */
    double                               mutation_kill_rate = -1.0;
    bool                                 mutation_measured = false;
    /* The mutator's full verdict.  mutation_raw_kill_rate counts every
     * compiled mutant, mutation_adjusted_kill_rate only reachable ones.
     * mutation_coverage_status is "OK" when the adjusted denominator was
     * measurable (then the adjusted rate is authoritative) or a
     * "NODATA:coverage-unmeasurable:<reason>" string otherwise.  A negative
     * rate means "not supplied".  set_mutation_report() fills all three. */
    double                               mutation_raw_kill_rate = -1.0;
    double                               mutation_adjusted_kill_rate = -1.0;
    std::string                          mutation_coverage_status;
    /* Whether a TOST/bench axis was measurable for this goal.  False is the
     * "no bench axis" case: a non-performance goal may then have its tost leg
     * waived (never Performance) when the compensating evidence below is all
     * measured and passing.  A measured axis also counts as a bench axis. */
    bool                                 tost_measured = false;
    /* Measured U02 verifier power (3 synthetic perturbations).  Negative means
     * not measured; a measured score below the 0.67 floor blocks sealing. */
    double                               verifier_power = -1.0;

    void set_leg(Leg leg, bool passed, std::string detail = {});
    void set_axis(AxisMeasurement measurement);
    /* Records the mutation triple.  When coverage_status == "OK" the adjusted
     * rate becomes the authoritative mutation_kill_rate; otherwise the raw
     * rate is used because the adjusted one is undefined. */
    void set_mutation_report(double raw_kill_rate, double adjusted_kill_rate,
                             std::string coverage_status);
};

/* The outcome of applying a policy to one goal's evidence.  `satisfied`,
 * `missing` and `violated` list leg / axis names; `missing` is exactly the
 * evidence that was not supplied, `violated` exactly what failed. */
struct PolicyDecision {
    bool                     adopted = false;
    std::vector<std::string> satisfied;
    std::vector<std::string> missing;
    std::vector<std::string> violated;
    std::string              rule_applied;
    std::string              nodata;
    std::string              sha256;
    /* Exact waiver reason when the tost leg was waived because no bench axis
     * was measurable and the compensating evidence cleared the exact CP 95%
     * lower bound, e.g. "tost-waived:no-bench-axis:compensated-by:
     * mutation>=0.85:cp95-lb=0.850198...:killed=135:mutants=150".  Empty when
     * no waiver was granted.  It is recorded in the P5 receipt. */
    std::string              tost_waiver;
};

/* Default policy: every kind requires all legs, mutation >= 0.90, tau = 1;
 * Performance uses improve, the other kinds use non_inferior. */
SealPolicy default_policy();

/* Canonical TSV document (ends with '\n').  Ignores SealPolicy::sha256. */
std::string canonical(const SealPolicy& policy);

/* SHA-256 of canonical(policy). */
std::string policy_sha256(const SealPolicy& policy);

/* Exact one-sided Clopper-Pearson lower bound for `killed` successes in
 * `total` trials at one-sided confidence 1 - alpha (alpha = 0.05 -> 95%).
 * It is the p solving P(Bin(total, p) >= killed) == alpha, computed exactly
 * from the binomial upper tail (no normal approximation).  Returns 0 for
 * total == 0, killed == 0 or killed > total.  This is the honest bar for a
 * TOST waiver: a point estimate can look perfect while a small mutant set is
 * still compatible with a much lower true kill probability. */
double clopper_pearson_lower_bound(std::uint32_t killed, std::uint32_t total,
                                   double alpha = 0.05) noexcept;

/* Parse + floor-validate.  On failure returns false and sets `err` to a typed
 * `seal-policy:<class>:<detail>` message.  On success fills `sha256`. */
bool load(const std::string& path, SealPolicy* policy, std::string* err);

/* Explicit fallback for a missing document.  When `path` does not exist this
 * returns default_policy() (floor-validated, never weaker than the immutable
 * floors) and sets `status` to
 * "NODATA:seal-policy-absent:default-policy".  Any other outcome is exactly
 * load(): a typed refusal in `err`, or the loaded policy with an empty
 * `status`. */
bool load_or_default(const std::string& path, SealPolicy* policy, std::string* status,
                     std::string* err);

/* Writes canonical(policy) atomically (write + rename). */
bool save(const std::string& path, const SealPolicy& policy, std::string* err);

/* Floor check only (no I/O). */
bool validate(const SealPolicy& policy, std::string* err);

/* Applies the rule for `kind` to `evidence`.  Never adopts when the rule is
 * missing or below a floor. */
PolicyDecision evaluate(const SealPolicy& policy, GoalKind kind, const EvidenceSet& evidence);

/* Proposed dynamic adjustment with a guard.  Accepted iff the next policy
 * passes every floor AND no rule is removed, no required leg is removed and no
 * TOST mode is lowered.  Numeric thresholds may move either way while they
 * stay within the floors; a downward move is recorded verbatim so it can never
 * be silent.  Every accepted change is appended to the ledger before the call
 * returns true.  `why` receives the exact accept/reject reason, `err` a typed
 * I/O or validation error. */
bool propose_change(const SealPolicy& current, const SealPolicy& next,
                    std::string* why, std::string* err);

/* Same, with an explicit ledger path, author and reason. */
bool propose_change(const SealPolicy& current, const SealPolicy& next,
                    const std::string& ledger_path, std::string_view who,
                    std::string_view reason, std::string* why, std::string* err);

/* Hot reload keyed by (mtime, sha256) in a process-local registry: returns
 * true and replaces *policy only when the file's canonical content changed. */
bool reload_if_changed(const std::string& path, SealPolicy* policy, std::string* err);

} // namespace cyber::seal
