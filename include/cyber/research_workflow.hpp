#pragma once

/*
 * Research workflow - exploratory R&D as a first-class Conductor phase.
 *
 * The engineering loop turns a known target into a patch, a build and a
 * receipt. This module covers the OTHER half of "make it advanced": a question
 * with no known answer. It runs a fixed, observable pipeline
 *
 *   Frame -> Survey -> Hypothesize -> Experiment -> Verify -> Consolidate -> Publish
 *
 * over caller-injected hooks, and writes every outcome into Universal Memory so
 * ANY project sharing the store can recall it.
 *
 * Honesty rules (AGENTS.md section 2):
 *   - A hypothesis is SUPPORTED only when an INDEPENDENT verifier returns a
 *     Pass verdict carrying a receipt digest. The workflow never promotes its
 *     own experiment result: producer != judge.
 *   - No hook is a typed NODATA for that step. A missing experiment hook means
 *     no artifact and no promotion - it is never simulated.
 *   - Only a SUPPORTED artifact with evidence is promoted to Verified.
 *     REFUTED and INCONCLUSIVE units stay Candidate with the reason recorded.
 *   - Determinism: hypotheses are ordered by id, experiments are processed in
 *     that same order, and the report digest is a canonical text hash over the
 *     question, the artifacts and the typed absences. The wall-clock deadline
 *     can only cancel work; it never enters the digest.
 *   - `max_parallel` is a hard upper bound. Experiments beyond it are drained
 *     in order before the next one launches, so the observable order is fixed.
 *
 * Consolidation mapping (Universal Memory):
 *   problem  = question text + " :: " + hypothesis title
 *   approach = the experiment method string
 *   tags     = research, shared (when publish_shared), project:<p>,
 *              question:<id>, verdict:<v>
 *   state    = Candidate on remember; Verified only after a successful
 *              promote() of a SUPPORTED artifact.
 */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "cyber/self_ideation.hpp"
#include "cyber/tournament.hpp"
#include "cyber/verifier.hpp"

namespace cyber::umem {
class UniversalMemory;
} // namespace cyber::umem

namespace cyber::bus {
class SessionBus;
} // namespace cyber::bus

namespace cyber::research {

/* The pipeline steps. Count is the sentinel, never a step. */
enum class ResearchStep {
    Frame = 0,
    Survey,
    Hypothesize,
    Experiment,
    Verify,
    Consolidate,
    Publish,
    Count
};

const char* research_step_name(ResearchStep step) noexcept;

/* A research question. `focus` reuses the self-ideation campaign taxonomy so a
 * question can be routed to the same portfolio that named it. */
struct ResearchQuestion {
    std::string              id;
    std::string              text;
    std::string              project;
    std::vector<std::string> constraints;
    invent::CampaignKind     focus = invent::CampaignKind::Discovery;
};

struct ResearchConfig {
    std::size_t   max_hypotheses = 6;  /* 0 = unbounded */
    std::size_t   max_experiments = 4; /* 0 = unbounded */
    std::size_t   max_parallel = 2;    /* hard upper bound; 0 is treated as 1 */
    std::uint64_t deadline_ns = 0;     /* budget from run() start; 0 = none */
    std::string   memory_db;          /* opened only when Hooks::memory is null */
    std::string   project;            /* overrides ResearchQuestion::project */
    bool          publish_shared = true;
};

/* One experiment/verification outcome. `verdict` is one of the three literals
 * SUPPORTED, REFUTED, INCONCLUSIVE; `state` is Verified only after a successful
 * promotion into shared memory, otherwise Candidate. */
struct ResearchArtifact {
    std::string question_id;
    std::string hypothesis_id;
    std::string method;
    std::string evidence;
    std::string result;
    std::string verdict; /* SUPPORTED | REFUTED | INCONCLUSIVE */
    std::string state;   /* Verified | Candidate */
    std::string sha256;
};

struct ResearchReport {
    std::vector<ResearchArtifact> artifacts;
    std::vector<std::string>      nodata;
    std::string                   sha256;
    std::size_t                   published = 0; /* SUPPORTED units tagged shared and promoted */
    std::vector<std::string>      steps;         /* observable trace, excluded from sha256 */
};

/* ============================================================================
 * Research campaign director
 *
 * A single bounded pass answers one question shallowly. A CAMPAIGN keeps
 * expanding the search space over several rounds:
 *
 *   - round 1 is expanded from the question;
 *   - every later round is expanded from the PREVIOUS round's artifacts:
 *       SUPPORTED   -> refinement / expansion axes,
 *       REFUTED     -> alternative-mechanism axes,
 *       INCONCLUSIVE-> a narrower scope or a new-oracle axis;
 *   - an axis is identified by its seed id. It is never revisited unless its
 *     evidence string (mechanism|source) changed; a changed axis is re-run
 *     under a round-qualified id so no artifact id collides;
 *   - if any previous artifact was non-INCONCLUSIVE, the next round is forced
 *     to contain at least one axis that was not in the previous round: when the
 *     expansion hook returns only known axes the director synthesises one
 *     deterministic expansion axis from the first decisive artifact.
 *
 * Controls and kill lines:
 *   - every experiment must beat its control by the documented margin
 *     kControlSeparationMargin (relative improvement of primary_metric) before
 *     it can be SUPPORTED. No control hook means typed NODATA and at most
 *     INCONCLUSIVE - never SUPPORTED.
 *   - a pre-registered kill line is a literal token/phrase. It triggers when it
 *     occurs in any artifact's verdict, result, evidence or method text; the
 *     campaign then stops with stop_reason "Killed:<line>;evidence=...".
 *
 * Simulation experiments: when Hooks::simulate is set it is the experiment for
 * each axis. It returns a theory-space prediction and an optional observation;
 * with no observation the axis is INCONCLUSIVE (NODATA:no-observation). A
 * residual |predicted - observed| / sigma <= kSimulationResidualThreshold is a
 * passing prototype; the primary metric is 1 / (1 + residual).
 *
 * MODEL information gain (documented, reproducible):
 *   Each explored axis is one draw from the 3-symbol verdict alphabet
 *   {SUPPORTED, REFUTED, INCONCLUSIVE}. The prior is uniform, so
 *   H0 = log2(3) bits per axis. The posterior is the empirical verdict
 *   distribution of the campaign, H1 = -sum_v p_v log2(p_v). Then
 *       information_gain_bits = N * (H0 - H1),   N = axes explored,
 *   rounded to 6 decimals. It is a MODEL of surprise reduction, not a claim of
 *   truth.
 * ========================================================================== */

inline constexpr double kControlSeparationMargin = 0.02;
inline constexpr double kSimulationResidualThreshold = 3.0;

struct ResearchCampaign {
    std::string              id;
    std::string              question;
    std::string              project;
    std::size_t              rounds = 3;
    std::size_t              breadth = 4;
    std::uint64_t            round_deadline_ns = 0; /* per-round budget; 0 = none */
    std::vector<std::string> pre_registered_kill_lines;
    bool                     require_control = true;
    std::size_t              max_expansions = 4; /* child build attempts; 0 = none */
    std::size_t              max_depth = 2;      /* expansion tree depth */
};

/* A deterministic theory-space simulation probe: a predicted observable value,
 * an optional measured observation and its uncertainty. */
struct SimulationProbe {
    bool        has_observation = false;
    double      predicted = 0.0;
    double      observed = 0.0;
    double      sigma = 0.0;
    std::string note;
};

/* ============================================================================
 * Scope expansion
 *
 * A campaign does not stop because something it needs does not exist. When an
 * axis is INCONCLUSIVE for a missing capability it emits a ScopeNeed and a
 * child (prerequisite) step builds that capability first; the parent then
 * resumes the axis with the new capability. An insufficient existing tool is
 * expressed as why = "upgrade:<module>" so the child upgrades it instead of
 * duplicating it.
 *
 * Bounds: ResearchCampaign::max_expansions counts every child build attempt
 * (successful or not) and max_depth bounds the expansion tree (an axis is
 * depth 0, its first prerequisite depth 1, ...). A need that cannot be built
 * is recorded with its reason and the parent keeps its remaining axes; a need
 * dropped at the cap is recorded as NODATA:max-expansions and its sub-question
 * is still listed. Nothing is silently dropped.
 * ========================================================================== */

enum class NeedKind { Simulation = 0, Tooling, Audit, Benchmark, Dataset, Oracle, Count };

const char* need_kind_name(NeedKind kind) noexcept;

struct ScopeNeed {
    NeedKind    kind = NeedKind::Oracle;
    std::string what;
    std::string why;      /* "upgrade:<module>" marks an upgrade, not a new tool */
    std::string evidence;
    double      priority = 0.0;
};

struct ScopeExpansion {
    std::vector<ScopeNeed>   needs;
    std::vector<std::string> new_sub_questions;
    bool                     expanded = false;
};

/* Result of the child prerequisite step. */
struct ScopeOutcome {
    bool        built = false;
    std::string result; /* capability receipt text, or NODATA:<reason> */
    std::string sha256;
};

/* One node of the recorded expansion tree. */
struct ScopeExpansionRecord {
    std::size_t depth = 0;
    std::string requester; /* parent axis id */
    ScopeNeed   need;
    bool        built = false;
    std::string outcome; /* child result / typed reason */
    std::string resumed; /* parent verdict after the child, when resumed */
};

struct CampaignReport {
    std::size_t rounds_run = 0;
    std::size_t axes_explored = 0;
    std::size_t unique_axes = 0;
    double      information_gain_bits = 0.0;
    std::string stop_reason;
    std::string sha256;
    /* Scope expansion record, in deterministic order. */
    std::vector<ScopeExpansionRecord> expansions;
    std::vector<std::string>          sub_questions;
    /* Typed decisions taken because an axis was not a dead end:
     *   "prerequisite:<kind>:<what>:depth=<d>:outcome=<text>"
     *       an INCONCLUSIVE axis asked for a missing capability;
     *   "alt-mechanism:<axis>:{provided|synthesized}[:NODATA:breadth]"
     *       a REFUTED axis produced an alternative-mechanism seed for the
     *       next round. Deterministic; part of the campaign receipt. */
    std::vector<std::string>          followups;
    std::size_t                       expansions_built = 0;
};

/* Caller-owned capabilities. Each may be empty: the corresponding step then
 * records a typed NODATA and is skipped.
 *
 * `experiment` is the sandboxed prototype seam: it must be safe to run
 * concurrently up to ResearchConfig::max_parallel and must not mutate shared
 * state. `verify` is the independent judge: it must be a different
 * implementation from `experiment`, and its verdict digest is the only thing
 * that can support a claim. */
struct Hooks {
    std::function<std::vector<invent::InventionSeed>(const ResearchQuestion&)> hypothesize;
    std::function<tour::PrototypeResult(const tour::Hypothesis&)>              experiment;
    std::function<verify::Verdict(const verify::Claim&, const std::string& method)> verify;
    umem::UniversalMemory* memory = nullptr;
    /* Optional shared session bus.  When open it is consulted at Survey and
     * every artifact is published to it at Publish through a BusSink. */
    cyber::bus::SessionBus* bus = nullptr;

    /* Campaign seams (all optional; a missing one is a typed NODATA). */
    /* Expands one round from the previous round's artifacts. */
    std::function<std::vector<invent::InventionSeed>(
        const ResearchCampaign&, std::size_t round,
        const std::vector<ResearchArtifact>& previous)> expand;
    /* Null/baseline prototype for the same axis. Required for SUPPORTED. */
    std::function<tour::PrototypeResult(const tour::Hypothesis&)> control;
    /* Deterministic theory-space simulation; takes precedence over experiment. */
    std::function<SimulationProbe(const tour::Hypothesis&)> simulate;

    /* Scope expansion seams (optional).
     * `scope` inspects an inconclusive artifact and proposes what to build or
     * upgrade; an empty proposal falls back to the NODATA-derived needs.
     * `build_scope` is the child prerequisite step: it builds (or upgrades) one
     * need and returns its capability receipt. */
    std::function<ScopeExpansion(const ResearchCampaign&, const ResearchArtifact&,
                                 std::size_t depth)> scope;
    std::function<ScopeOutcome(const ScopeNeed&, std::size_t depth)> build_scope;
};

class ResearchWorkflow {
public:
    ResearchWorkflow(ResearchConfig config, Hooks hooks);

    /* Runs the pipeline for one question. Never throws for a hook failure: a
     * throwing hook becomes a typed NODATA artifact. */
    ResearchReport run(const ResearchQuestion& question);

    /* Runs a multi-round campaign (see the campaign director notes above).
     * Deterministic for deterministic hooks: the deadline can only stop work,
     * it never enters the digest. */
    CampaignReport run_campaign(const ResearchCampaign& campaign);

private:
    ResearchConfig config_;
    Hooks          hooks_;
};

/* SHA-256 over the canonical artifact text (all fields except sha256). */
std::string artifact_sha256(const ResearchArtifact& artifact);

/* Deterministic table: hypothesis | verdict | state | method | result. */
std::string artifact_table(const ResearchReport& report);

} // namespace cyber::research
