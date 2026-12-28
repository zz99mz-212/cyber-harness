#pragma once

// Plan-corpus ingestion into the Macro-Architecture Graph (MAG).
//
// The MAG built from the workspace index is code-only: every node is
// Observed and there are no Requirement / Plan / Invariant / Capability
// nodes, so the architecture planner has nothing to rank. This module reads
// the plan corpus (plans/plans/*.md plus the master in plans/) and the
// optional capability registry and adds typed, receipt-less nodes and edges.
//
// Honesty rules:
//   - a plan/requirement/invariant read from prose has no receipt, so its
//     evidence is `NoData` with reason `NODATA:no-receipt`;
//   - a capability takes its evidence from the registry state, never from the
//     fact that its name appeared;
//   - nothing is fabricated: only ids that literally occur in the text (or in
//     the registry) become nodes.
//
// Determinism: files are processed in sorted order and the graph serializes
// sorted, so the same inputs produce byte-identical `MacroArchGraph::to_json()`.

#include <cstddef>
#include <string>
#include <vector>

#include "cyber/macro_graph.hpp"

namespace cyber::arch {

struct PlanIngestStats {
    std::size_t plans = 0;
    std::size_t requirements = 0;
    std::size_t invariants = 0;
    std::size_t capabilities = 0;
    std::size_t edges = 0;
    std::size_t skipped = 0;
    std::string nodata_reason;
};

// Ingest `plans_dir/plans/*.md` and the master `.md` files directly under
// `plans_dir` into `out`.
//
// Node/edge shape:
//   plan:<NN>                  Plan        (NN = two-digit filename prefix)
//   req:<NN>:<REQID>           Requirement (owns edge from the plan)
//   inv:<NN>:<CW_NAME>         Invariant   (owns edge from the plan)
//   req -> inv                 DependsOn   (both ids on the same line)
//
// Provenance: every plan-derived node carries `source` (file basename),
// `source_rel` (path relative to the plans directory) and - for ids, sections
// and code references - `line` (1-based first mention).  Evidence stays
// `NoData` with reason `NODATA:no-receipt`: a mention in prose is not a
// receipt, and the absence is typed rather than implied.
//
// `plan:master` is used for a root document with no numeric prefix (the
// master architecture register); its owning_plan is `master`.
//
// On a missing directory returns false, sets
// `stats->nodata_reason = "NODATA:plans-unavailable"` and leaves `out`
// unchanged. On success returns true and clears `err`.
bool ingest_plans_into_mag(const std::string& plans_dir, MacroArchGraph& out,
                           PlanIngestStats* stats = nullptr, std::string* err = nullptr);

/* ============================================================================
 * Plan clauses: the smallest unit of declared work inside a plan.
 *
 * A clause is admissible only when it names the master plane it belongs to,
 * the plan that owns it, and the MAG node it acts on (R20, "no isolated
 * work"). A clause missing one of the three is refused with
 * `CW_R20_NO_ORPHAN_WORK:<field>`; a clause whose fields are present but
 * unreadable (unknown plane, control characters, unresolvable target) is
 * typed NODATA. Nothing is fabricated: the target must already be a node.
 * ========================================================================== */

struct PlanClause {
    std::string master_plane;  // "L0".."L10"
    std::string owning_plan;   // plan namespace key, e.g. "30"
    std::string target;        // id of an existing MAG node
    std::string clause_id;     // optional stable id; derived from target+plane
    std::string statement;     // optional prose (never part of the identity)
};

struct PlanClauseStats {
    std::size_t ingested = 0;  // new WorkItem nodes
    std::size_t skipped  = 0;  // WorkItem already present (idempotent re-ingest)
    std::size_t refused  = 0;  // missing a mandatory field
    std::size_t edges    = 0;  // edges added
    std::vector<std::string> refusals;   // typed reason per refused clause, in order
    std::string nodata_reason;           // first malformed/unresolvable clause
};

// Map each admissible clause to one WorkItem node:
//   work:<owning_plan>:<clause_id>  WorkItem  (master_plane, owning_plan set)
// plus `plan:<owning_plan> -> work` Owns (when that Plan node exists) and
// `work -> target` DependsOn. Ingesting the same clauses twice is idempotent:
// an existing WorkItem is counted as skipped and never duplicated.
//
// Returns true when the clause list was processed (per-clause outcomes live in
// `stats`); `err` receives the first problem in this order: NODATA, refusal.
bool ingest_plan_clauses(const std::vector<PlanClause>& clauses, MacroArchGraph& out,
                         PlanClauseStats* stats = nullptr, std::string* err = nullptr);

// Ingest a flat JSON object mapping capability name -> state string. Accepted
// states: `Observed`, `Reachable`, `Target`, `NoData`, `NoData:<reason>` and
// `NODATA:<reason>`. Capability nodes are `cap:<name>` with kind Capability.
// A capability whose name contains `plan:<NN>`, `plan-<NN>`, `plan_<NN>` or
// `Plan <NN>` is attached to that plan with an Owns edge when the plan exists.
//
// A missing file returns false with
// `stats->nodata_reason = "NODATA:capability-registry-unavailable"`; a
// malformed registry returns false with
// `stats->nodata_reason = "NODATA:capability-registry-malformed"`. `out` is
// unchanged on either failure.
bool ingest_capability_registry(const std::string& json_path, MacroArchGraph& out,
                                PlanIngestStats* stats = nullptr, std::string* err = nullptr);

} // namespace cyber::arch
