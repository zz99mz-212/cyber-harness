#pragma once

// Plan routing: how much plan a piece of work actually deserves.
//
// The harness must not flatten every request into the same task list. A one
// file typo fix is a Task; "upgrade the GUI" spans a subsystem with its own
// build/test surface and needs a Subsystem plan; a brand-new subsystem or a
// goal crossing several architecture planes needs a Macro plan that first
// GATHERS EVIDENCE (workspace index, project memory, accounting over the source
// roots, session bus, universal memory, capability manifest, existing plans)
// and then decomposes into many Subsystem children - one per discovered
// concern - tied together by an explicit unification section.
//
// Honesty rules (AGENTS.md section 2):
//   - every reason names concrete evidence: the normalized path set, the
//     inferred architecture planes, the thresholds crossed, or the existing
//     plan ids the goal overlaps;
//   - a missing input or source is typed NODATA:<source>:<reason>, never
//     guessed and never silently skipped. A directory is only called "new"
//     when filesystem probing says it does not exist (or probing is disabled,
//     which is reported as such);
//   - a plan is never created without acceptance criteria AND a proof bar. An
//     ungrounded concern is dropped into `nodata` as
//     NODATA:missing-acceptance:<scope> (expand() enforces the same rule on
//     every child it recurses into);
//   - a child is never created without an integration declaration. An orphan
//     is rejected as NODATA:orphan-subsystem:<scope>;
//   - a Macro plan is never capped to one child: it fans out to at least two,
//     and every concern past RouterConfig::max_children is reported as
//     NODATA:children-truncated:<dropped>@max:<cap>;
//   - overlapping an existing plan id prefers EXTENDING that plan (recorded as
//     `extend:<id>`), following the repository's root-not-another-file law;
//   - deterministic: paths/planes are normalized and sorted, sources are read
//     in sorted order, reasons are canonicalized for the digest, and the
//     SHA-256 is over a canonical serialization, so two equal requests yield
//     the same digest regardless of path order.

#include <cstddef>
#include <string>
#include <vector>

namespace cyber::plan {

/* ============================================================================
 * 1. Request / decision vocabulary
 * ========================================================================== */

// Coarse to fine. Count is a sentinel, never a decision.
enum class PlanLevel { Macro = 0, Subsystem, Module, Task, Count };

const char* to_string(PlanLevel level) noexcept;

struct PlanRequest {
    std::string              goal;
    std::vector<std::string> target_paths;
    std::vector<std::string> constraints;
    std::vector<std::string> existing_plan_ids;
    std::string              seed;
};

// One child plan. `scope` is a path prefix (or a documented planned scope when
// the directory does not exist yet). `acceptance` and `proof_bar` are what make
// it a plan instead of a wish. `derived_from` names the evidence source(s) that
// produced it, and `integration_paths` is the required wiring declaration:
//   plane:<plane>            the architecture plane it belongs to
//   exposes:<interface>      what it offers to the rest of the harness
//   consumes:<interface>     what it depends on
//   hands:<data>             data it produces for others
//   takes:<data>             data it needs from others
struct SubplanRequest {
    PlanLevel                level = PlanLevel::Module;
    std::string              scope;
    std::string              title;
    std::vector<std::string> acceptance;
    std::vector<std::string> proof_bar;
    std::string              owner_hint;
    std::string              derived_from;
    std::vector<std::string> integration_paths;
};

// How children connect to each other and to existing harness modules.
struct UnificationLink {
    std::string from;
    std::string to;
    std::string interface_name;
    std::string data;
};

struct Unification {
    std::vector<std::string>   planes;          // sorted, one per child plane
    std::vector<UnificationLink> links;         // child <-> child, child <-> harness
    std::vector<std::string>   harness_modules; // existing modules the plan plugs into
    std::string                summary;
};

// A harness-level capability the plan needs before dependent work can run.
// A prerequisite is emitted first and forces a replan once it is available.
struct PrerequisiteUpgrade {
    std::string capability;
    std::string module;
    std::string reason;
    std::string acceptance;
};

struct PlanDecision {
    PlanLevel                  level = PlanLevel::Module;
    bool                       needs_subplan = false;
    std::vector<std::string>   reasons;
    std::vector<SubplanRequest> children;
    std::vector<std::string>   nodata;
    Unification                unification;
    // Harness upgrades that must land before the deferred children can be
    // planned; when non-empty `replan_after` is true.
    std::vector<PrerequisiteUpgrade> prerequisite_upgrades;
    bool                       replan_after = false;
    std::string                sha256;
};

/* ============================================================================
 * 2. Router configuration
 * ========================================================================== */

struct RouterConfig {
    // "spans > N files/dirs" -> Subsystem. Default 3 means four or more.
    std::size_t subsystem_min_paths = 3;
    // "crosses > K architecture planes" -> Macro. Default 2 means three or
    // more distinct planes.
    std::size_t macro_min_planes = 2;
    // Hard cap on emitted children per decision. A plan with children never
    // collapses to one child (the effective floor is 2). Concerns beyond the
    // cap are never dropped silently: the decision records
    // NODATA:children-truncated:<dropped>@max:<cap>.
    std::size_t max_children = 32;

    // Root used to resolve relative target paths for existence probing.
    std::string repo_root = ".";
    // When false, path existence is not probed: an unknown directory is then
    // treated as planned (with a typed NODATA) instead of "new" or "existing".
    bool probe_filesystem = true;

    // Evidence sources for Macro requests. An empty path is NODATA:<source>:
    // not-supplied; a path that does not open is NODATA:<source>:<reason>.
    std::string              workspace_db;         // workspace index (read-only)
    std::string              project_memory_path;  // transcript file or directory
    std::string              session_bus_db;       // session bus findings (read-only)
    std::string              universal_memory_db;  // solved units (read-only)
    std::vector<std::string> source_roots;          // accounting roots; empty = targets or include/cyber+src

    // Bounds. Truncation is reported, never silent.
    std::size_t max_repos = 16;
    std::size_t max_rows = 512;

    // Capabilities the harness already has. Empty means "derive from the
    // capability manifest" (include/cyber headers and known subsystem roots).
    // A child whose required capability is not in this set is deferred behind a
    // PrerequisiteUpgrade and the decision sets replan_after.
    std::vector<std::string> available_capabilities;

    // Cut-wire for the acceptance gate. Default false: a concern that cannot be
    // grounded is never emitted as a plan. When true, an ungrounded concern is
    // emitted with empty acceptance/proof so expand() can demonstrate that it
    // types the absence (NODATA:missing-acceptance:<scope>) instead of silently
    // planning it. Never enable this in production.
    bool emit_ungrounded_for_cutwire = false;
    // Cut-wire for the integration gate: strips integration_paths so the
    // rejection (NODATA:orphan-subsystem:<scope>) can be exercised. Never
    // enable this in production.
    bool omit_integration_for_cutwire = false;
    // Cut-wire for the prerequisite gate: strips a prerequisite's acceptance so
    // the absence is typed (NODATA:prerequisite-missing-acceptance:<cap>).
    bool omit_prerequisite_acceptance_for_cutwire = false;
};

/* ============================================================================
 * 3. Routing
 * ========================================================================== */

// Decide the plan level for `request`. Documented rule order (first match):
//   1. a directory-like target that does not exist (and is not a known
//      subsystem root)  -> Macro ("new subsystem")
//   2. the goal declares a new subsystem/module/service and no known
//      subsystem target is present -> Macro
//   3. more than cfg.macro_min_planes distinct architecture planes
//                        -> Macro
//   4. any directory-like target, or more than cfg.subsystem_min_paths targets
//                        -> Subsystem
//   5. exactly one file-like target -> Task
//   6. otherwise -> Module
// Macro and Subsystem set needs_subplan=true and carry children; Task and
// Module carry none.
//
// Concern discovery for a Macro/Subsystem decision reads the actual target:
//   - architecture planes (one Subsystem per plane for a cross-plane Macro);
//   - immediate top-level directories (build/output dirs excluded);
//   - build targets parsed from Makefile/makefile/GNUmakefile and CMakeLists;
//   - capability manifest entries (include/cyber/<name>.hpp and
//     <target>/include/<surface>);
//   - test surfaces (<target>/tests, or tests/ files matching the name);
//   - for a target that does not exist yet, meaningful goal tokens plus the
//     lifecycle defaults interface/implementation/tests.
// A Macro decision additionally gathers evidence (see RouterConfig) and adds
// one evidence-backed Subsystem per discovered area. A concern with its own
// known build/test surface is promoted to a Subsystem child, and every child
// is routed again by expand(). Overlap with existing_plan_ids adds
// `overlap:<id>:<tokens>` and `extend:<id>` reasons at every level
// (root-not-another-file).
PlanDecision route(const PlanRequest& request, const RouterConfig& config = {});

// Recursively route children until the level is Task or `max_depth` is
// reached. The root is depth 0 and is always returned. The result is a flat
// pre-order vector; each decision carries `depth:<n>` in its reasons (the root
// included) so a caller can audit the cap. A child with no acceptance criteria
// or no proof bar is removed from expansion and recorded on its parent as
// NODATA:missing-acceptance:<scope>; it is never silently emitted.
std::vector<PlanDecision> expand(const PlanRequest& request, std::size_t max_depth = 3);

// Same expansion with an explicit router configuration (repo root for
// existence probes, evidence sources, thresholds, and the acceptance
// cut-wire). expand() is exactly expand_with(request, RouterConfig{}, max_depth).
std::vector<PlanDecision> expand_with(const PlanRequest& request,
                                      const RouterConfig& config,
                                      std::size_t max_depth = 3);

/* ============================================================================
 * 3b. Work-item routing to owning plans (CW_R20_NO_ORPHAN_WORK)
 * ========================================================================== */

// One plan declaration: a plan id and the master plane whose work it owns.
struct PlanDecl {
    std::string id;
    std::string master_plane;
};

// One work item asking to be routed. `plan_id` is the plan it claims.
struct WorkItemRef {
    std::string work_id;
    std::string plan_id;
};

// One accepted route: the item inherits its owning plan's master plane.
struct RoutedWork {
    std::string work_id;
    std::string owning_plan;
    std::string master_plane;
};

// Routes a set of work items to their owning plans. Honesty rules:
//   - duplicate plan ids are refused as NODATA:duplicate-plan:<id>: the plan
//     set is ambiguous, so nothing is routed (never a silent merge);
//   - a plan without a master plane is refused as
//     NODATA:plan-without-plane:<id>;
//   - a work item naming an undeclared plan is refused as
//     NODATA:no-owning-plan:<work>:<plan> and is never routed to a default;
//   - a routed item keeps input order and inherits its plan's master plane.
// Plan declaration order never matters: the set is normalized by id.
class PlanRouter {
public:
    explicit PlanRouter(std::vector<PlanDecl> plans);

    // False when the declared plan set is unusable; error() says why.
    bool ok() const noexcept { return error_.empty(); }
    const std::string& error() const noexcept { return error_; }
    const std::vector<PlanDecl>& plans() const noexcept { return plans_; }

    // Route one item. On refusal returns false and sets *err to the typed
    // reason; *out is left untouched. Never falls back to a default plan.
    bool route(const WorkItemRef& item, RoutedWork* out, std::string* err) const;

    struct Report {
        std::vector<RoutedWork> routed;   // input order of accepted items
        std::vector<std::string> refused;  // typed reasons, input order
        bool ok() const noexcept { return refused.empty(); }
    };
    // Route every item in input order, collecting refusals.
    Report route_all(const std::vector<WorkItemRef>& items) const;

private:
    std::vector<PlanDecl> plans_;  // sorted by id, unique when ok()
    std::string error_;
};

/* ============================================================================
 * 4. Output / determinism
 * ========================================================================== */

// Canonical digest over level, needs_subplan, sorted reasons, sorted nodata,
// the unification section and the ordered children (every child field
// included). The sha256 field itself is never part of the material, so the
// digest is not self-referential.
std::string canonical_sha(const PlanDecision& decision);

// Deterministic Markdown tree for an operator or a plan receipt.
std::string to_markdown(const PlanDecision& decision);

} // namespace cyber::plan
