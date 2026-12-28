#pragma once

/*
 * Plan-level sealing and measured dialing (cyber::planseal)
 * =========================================================
 *
 * A single cycle seals one function change.  A PLAN is bigger: a whole
 * upgrade, a new feature, or a macro-architecture/subsystem change.  This
 * module decides whether a plan's acceptance criteria are actually covered by
 * SEALED cycles, and then turns measured sealing outcomes into bounded
 * tunable proposals.
 *
 * Plan seal semantics
 * -------------------
 * A PlanSealRequest carries the plan's acceptance criteria and a policy:
 *   - min_cycles        minimum number of cycles the plan must have run;
 *   - require_all_cycles when true (default), every cycle must be sealed, not
 *                       just the ones that cover a criterion.
 *
 * A CycleReceipt covers the criterion named by its `criteria_id`.  The
 * evaluation is deliberately conservative:
 *   - a plan seals only when EVERY acceptance criterion is covered by at
 *     least one SEALED cycle, at least `min_cycles` cycles ran, every
 *     required cycle sealed, and no cycle was refused;
 *   - an uncovered criterion is listed as `missing:<criterion>`;
 *   - a refused cycle is listed as `violated:<cycle>:<reason>` (the reason is
 *     the cycle's typed refusal reason, never invented);
 *   - an unsealed cycle with no reason is `violated:<cycle>:unsealed` only
 *     when require_all_cycles is true;
 *   - a plan with no acceptance criteria is
 *     `NODATA:no-acceptance-criteria` and is NEVER sealed - absence of
 *     criteria is not evidence of success.
 *
 * `criterion_cycle` maps each covered criterion to the lexicographically
 * smallest sealed cycle id covering it, so the receipt does not depend on the
 * order the cycles were supplied in.  `sha256` is the SHA-256 of the canonical
 * receipt document (see canonical()) and excludes itself.
 *
 * Cycle attribution
 * -----------------
 * evaluate() consumes exactly the cycles the caller supplies for the plan.
 * CycleReceipt::plan_id is provenance carried by the cycle, not a filter:
 * silently dropping a mismatched receipt would hide an integrity problem.
 * Callers that hold cycles from several plans select the plan's cycles first.
 *
 * Dialing
 * -------
 * propose_dials() only proposes a change when the census carries evidence for
 * it, and it always stays inside the bounds declared by the TunableRegistry:
 *   - dominant T4/splice refusals   -> raise repair rounds / max attempts;
 *   - conductor-nodes-truncated    -> raise conductor nodes / parallelism;
 *   - recall misses or no-oracle   -> raise ef_search / oracle search width;
 *   - a healthy census             -> no proposal at all.
 * A knob that is not declared in the registry is skipped, never invented.
 * Each Dial::why cites the census numbers that motivated it and the bounds.
 *
 * apply_dials() is the only mutator: it applies dials through
 * TunableRegistry::set() with TuneSource::Measured and the dial's own reason,
 * after refusing the whole batch if any dial is unknown, non-finite or out of
 * bounds.
 *
 * Research directive
 * ------------------
 * A failure to seal is never a dead end.  derive_directive() turns a non-sealed
 * receipt into the next goal for the conductor:
 *   - `gap` is the first exact blocker (`missing:<criterion>` or the first
 *     `violated:<cycle>:<reason>`), or the verdict when there is none;
 *   - `evidence` quotes the exact missing/violated entries (never a summary);
 *   - `hypothesis_space` is a deterministic non-empty set of attack angles
 *     (extend-oracle, add-bench-axis, reclassify-goal, repair-synthesis,
 *     decompose-target, tighten-policy) selected from the gap;
 *   - `dial_proposals` are the bounded dials from propose_dials();
 *   - a repeated gap (>= 3 census refusals with the same reason) either keeps
 *     the resource dials, loosens a policy knob within its declared floors
 *     (`decision=loosen`), tightens it for a criteria-less plan
 *     (`decision=tighten`), or parks the plan when no lever is left
 *     (`park=true`, reason recorded) so the conductor retires it instead of
 *     looping.
 * A SEALED receipt yields an EMPTY directive (`gap` empty, `hypothesis_space`
 * empty): the conductor treats an empty gap as "no new goal".  A parked
 * directive carries no dial proposals.
 *
 * Evolution step
 * --------------
 * evolve_once() closes the self-evolution loop as ONE callable unit: it
 * evaluates the plan seal, turns a refusal into a research directive, and
 * applies the directive's dials through the registry's audited path.  The
 * returned EvolutionStep records the whole decision:
 *   - sealed plan                 -> decision "evolved" (no dials, no applied);
 *   - refused plan + applied dial -> decision "directed";
 *   - refused plan, no dial applied (all refused) -> decision "held";
 *   - refused plan whose directive parks -> decision "parked".
 * `dials` holds every proposed dial (a refused one keeps its proposal with a
 * `refused:<reason>; ` prefix on `why`), `applied` holds exactly the dials the
 * registry accepted, and the refusal reasons are also appended to
 * `directive.evidence` as `refused-dial=<tunable>:<reason>`.  A dial is
 * refused when it is unknown, non-finite, outside the registry bounds, or
 * below the effective floor: the registry minimum, the code floor from
 * seal_policy.hpp, and - for a policy knob - the floor currently declared by
 * the SealPolicy rule for the plan's goal kind.  A dial can therefore raise or
 * tighten a knob, but can never leave its bounds or lower a floor.
 *
 * The step is persisted as ONE JSONL line (append-only) by append_step(); the
 * last line is restored by load_last(), which re-derives the step hash and
 * refuses a line whose hash does not match its content.  `sha256` is the
 * SHA-256 of the canonical step document (decision, receipt hash, dial
 * tables and directive), so equal steps are byte-identical.
 */

#include "cyber/metrology.hpp"
#include "cyber/seal_metrics.hpp"
#include "cyber/seal_policy.hpp"
#include "cyber/tunables.hpp"

#include <cstddef>
#include <map>
#include <string>
#include <vector>

namespace cyber::planseal {

/* One cycle's seal receipt as consumed by the plan evaluator. */
struct CycleReceipt {
    std::string cycle_id;
    std::string plan_id;
    std::string goal_id;
    std::string target;
    std::string criteria_id; /* the acceptance criterion this cycle covers */
    bool        sealed = false;
    std::string verdict;
    std::string reason; /* typed refusal reason when !sealed */
    std::string sha256;
};

/* What must be true for a plan to seal. */
struct PlanSealRequest {
    std::string                        plan_id;
    cyber::metrology::GoalKind         kind = cyber::metrology::GoalKind::Correctness;
    std::vector<std::string>           acceptance_criteria;
    std::size_t                        min_cycles = 1;
    bool                               require_all_cycles = true;
};

/* The plan seal decision and its evidence. */
struct PlanSealReceipt {
    std::string              plan_id;
    bool                     sealed = false;
    std::vector<std::string> satisfied;
    std::vector<std::string> missing;
    std::vector<std::string> violated;
    /* criterion -> the sealed cycle covering it (lexicographically smallest). */
    std::map<std::string, std::string> criterion_cycle;
    std::size_t              cycles        = 0;
    std::size_t              sealed_cycles = 0;
    std::string              verdict;
    std::string              sha256;
};

/* A bounded, evidence-cited tunable proposal. */
struct Dial {
    std::string tunable;
    double      value = 0.0;
    double      min   = 0.0;
    double      max   = 0.0;
    std::string why;
};

/* The next research goal for the conductor after a failed plan seal. */
struct ResearchDirective {
    std::string              plan_id;
    std::string              gap;
    std::string              evidence;
    std::vector<std::string> hypothesis_space;
    std::string              suggested_goal_kind;
    std::vector<Dial>        dial_proposals;
    bool                     park = false;
    std::string              reason;
};

/* Seal decision for a plan.  Deterministic and order-independent. */
PlanSealReceipt evaluate(const PlanSealRequest& request,
                         const std::vector<CycleReceipt>& cycles);

/* Bounded tunable proposals derived from a plan receipt and the seal census.
 * Returns an empty vector when the census shows no problem to tune. */
std::vector<Dial> propose_dials(const PlanSealReceipt& receipt,
                                const cyber::metrics::SealCensus& census,
                                const cyber::tune::TunableRegistry& registry);

/* Applies dials through the registry's audited set path (Measured source,
 * reason taken from Dial::why).  Refuses the whole batch on an unknown knob,
 * a non-finite value or a value outside the declared bounds.  On failure
 * returns false and sets `err` to a typed
 * `planseal:apply:<class>:<detail>` message. */
bool apply_dials(cyber::tune::TunableRegistry& registry,
                 const std::vector<Dial>& dials, std::string* err);

/* Next research goal after a failed seal.  Empty gap means no directive
 * (the receipt was SEALED).  Deterministic for equal inputs. */
ResearchDirective derive_directive(const PlanSealReceipt& receipt,
                                   const cyber::metrics::SealCensus& census,
                                   const cyber::tune::TunableRegistry& registry);

/* Canonical JSON of the directive, field order fixed, dials nested. */
std::string directive_to_json(const ResearchDirective& directive);

/* One complete turn of the self-evolution loop.  `receipt` is the plan seal
 * decision, `dials` every proposed dial, `applied` the subset the registry
 * accepted, `directive` the next research goal (empty when sealed), and
 * `decision` one of evolved | held | directed | parked.  `sha256` is the hash
 * of the canonical step document (excludes itself). */
struct EvolutionStep {
    PlanSealReceipt  receipt;
    std::vector<Dial> dials;
    std::vector<Dial> applied;
    ResearchDirective directive;
    std::string       decision; /* evolved|held|directed|parked */
    std::string       sha256;
};

/* One turn of the loop: evaluate the plan seal; when sealed return "evolved";
 * otherwise derive the directive, apply its dials one by one through the
 * audited registry path, and return "parked" if the directive parks,
 * "directed" if at least one dial was applied, "held" otherwise.  `census`
 * supplies the evidence and is not modified.  `policy` supplies the current
 * per-kind floors for policy knobs and is not modified. */
EvolutionStep evolve_once(const PlanSealRequest& request,
                          const std::vector<CycleReceipt>& cycles,
                          cyber::metrics::SealCensus& census,
                          cyber::tune::TunableRegistry& registry,
                          cyber::seal::SealPolicy& policy);

/* True when `dial` is a legal change: a declared tunable, a finite value
 * inside the registry bounds, and not below the effective floor (registry
 * minimum, code floor, and the SealPolicy rule floor for `kind`).  On refusal
 * returns false and sets `reason` to a typed
 * `planseal:dial:<class>:<detail>` message. */
bool dial_allowed(const Dial& dial, const cyber::tune::TunableRegistry& registry,
                  const cyber::seal::SealPolicy& policy,
                  cyber::metrology::GoalKind kind, std::string* reason);

/* Canonical single-line JSON of the step (sha256 included). */
std::string to_json(const EvolutionStep& step);

/* Appends `to_json(step)` plus a newline to `path` (append-only, never
 * truncates).  Typed `planseal:step:<class>:<detail>` error on failure. */
bool append_step(const std::string& path, const EvolutionStep& step,
                 std::string* err = nullptr);

/* Loads the LAST complete JSONL line of `path` into `step`.  Returns false on
 * a missing/empty file, an unparsable line, or a line whose recorded sha256
 * does not match its content. */
bool load_last(const std::string& path, EvolutionStep* step);

/* Canonical line-oriented document of the receipt (excludes sha256). */
std::string canonical(const PlanSealReceipt& receipt);

/* SHA-256 of canonical(receipt). */
std::string receipt_sha256(const PlanSealReceipt& receipt);

/* Deterministic JSON renderings for receipts and the dial table. */
std::string to_json(const PlanSealReceipt& receipt);
std::string dials_to_json(const std::vector<Dial>& dials);

} // namespace cyber::planseal
