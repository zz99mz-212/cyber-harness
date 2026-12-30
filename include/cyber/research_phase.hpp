#pragma once

/*
 * Research/planning phase (cyber::research)
 * =========================================
 *
 * The FIRST thing the harness does, before dispatching any engineering work:
 * gather everything it already knows, then design before building.
 *
 * One run is a resumable SessionDag (Plan 30 W1, R0-R10):
 *   R0_IngestDelta        discovers every agent-session store (OpenCode,
 *                         Codex, Antigravity, ...) and ingests them READ-ONLY
 *                         into one project-scoped memory DB (cyber::ingest),
 *                         then folds per-project transcripts;
 *   {R1_SessionCluster, R2_WorkspaceRefresh, R3_WebSurvey,
 *    R4_BlackboardSurvey} fan out: genuine prompts are projected into 12-D
 *                         cells, the local workspace is indexed/folded into a
 *                         MAG, allowlisted web literature is fetched through
 *                         the five-point NetRails with provenance receipts,
 *                         and the session bus / universal memory / native-gap
 *                         ledger are surveyed;
 *   R5_SheafAudit         joins them and audits the MAG 1-skeleton (H^1,
 *                         contradictions, unwired capabilities, orphans,
 *                         cycles) with the interned cellular sheaf over
 *                         plane/ABI/schema restriction maps; obstruction
 *                         witnesses become origin='sheaf_h1' reconciliation
 *                         plans in R9;
 *   R6_FrontierIdeationNode executes the operator's 6-Part Frontier Mandate and
 *                         invents an architecture delta from the MAG's own
 *                         observations PLUS mechanism themes distilled from
 *                         folded lifetime sessions, plans and rights-known
 *                         corpus, against the plan corpus (cyber::invent);
 *   R7_AdversarialCritique attacks every candidate (structural critic plus an
 *                         injected independent critic);
 *   R8_ScopeExpansion    runs ResearchWorkflow::run_campaign with ScopeNeed
 *                         recursion to max_depth 2;
 *   R9_PlanSynthesis     records the macro architecture plan, persists every
 *                         existing goal as a CONSTRAINT row (evidence about
 *                         the current state, never the plan), and persists each
 *                         delta item as a PROPOSED plan row carrying its
 *                         measured novelty and acceptance test, after reading
 *                         earlier sessions' rows back;
 *   R10_BlackboardPublish publishes to the session bus / universal memory and
 *                         an optional cockpit snapshot sink.
 *
 * Every node checkpoints its typed summary under
 * <root>/.cyber/research/<run_key>/ and the DAG state in SQLite, so a campaign
 * resumes (Options::resume_dag) instead of restarting.
 *
 * The ledger is the cross-session shared memory the user asked for: every
 * session reads the same rows and appends its own run/finding/plan revision.
 * Rows are never silently dropped; an unavailable source is a typed NODATA.
 *
 * The plan does not mirror what already exists. Goals are constraints; the
 * proposed rows are the invented architecture. Sessions and workspace plans are
 * EVIDENCE about mechanisms, tooling, workflows and technology a harness needs;
 * they are distilled into seeds, never copied into plan rows. A delta item is
 * persisted only when it carries an acceptance test, does not restate an
 * existing goal (same target signature, or near-duplicate text), and targets
 * this harness (a target outside the harness root is NODATA:not-harness-scope);
 * anything else is a typed NODATA, never a fabricated plan row.
 *
 * Honesty rules:
 *   - Source databases are never written (cyber::ingest guarantees this).
 *   - No plan row is created for a goal that does not exist.
 *   - Novelty is the Candidate's measured distance from the plan corpus; it is
 *     recorded, never asserted.
 *   - `mag` counts are NODATA when no workspace index is configured.
 *   - An empty delta still succeeds: macro:1, proposed:0, constraints:<n>,
 *     with a typed reason.
 *   - The ledger receipt is the SHA-256 of the canonical summary.
 */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "cyber/research_workflow.hpp"
#include "cyber/self_ideation.hpp"
#include "cyber/web_research.hpp"

namespace cyber::research {

/* One provenance receipt for a web claim: what was claimed, where it came
 * from, when that URL was fetched and the SHA-256 of the fetched body. A
 * passage without all four fields is never emitted as a claim. */
struct WebProvenance {
    std::string   claim;
    std::string   url;
    std::uint64_t fetch_ts_ns = 0;
    std::string   content_sha256;
};

/* The MAG audit result produced by R5_SheafAudit.
 *
 * `h1` is the dimension of the cycle space of the MAG's 1-skeleton
 * (E - V + C, clamped at 0): a combinatorial H^1, a real invariant of the
 * graph, not an SVD. `gap0`/`gap1`/`complex_error` come from the interned
 * cellular-sheaf SVD (or an injected SheafAuditor). The default auditor builds
 * one restriction map per MAG edge from the plane/ABI/schema invariants each
 * endpoint declares: a channel both endpoints declare incompatibly collapses
 * to the zero map, so an irreducible disagreement is an H^1 obstruction.
 *
 * `sheaf_witnesses` holds the highest-energy obstruction witnesses as
 * `plane_a=..|plane_b=..|node_a=..|node_b=..|edge=..|residual=..`. When the
 * report is trusted and `h1 > 0`, R9_PlanSynthesis turns each witness into one
 * `architecture_plan` row with `origin='sheaf_h1'`, `scope_level='subsystem'`
 * and a stable `title_slug` dedupe key. A clamped or empty audit is a typed
 * NODATA note on the research run, never a fabricated zero. */
struct SheafAudit {
    std::size_t              h1 = 0;
    std::size_t              contradictions = 0;
    std::size_t              unwired = 0;
    std::size_t              orphans = 0;
    std::size_t              cycles = 0;
    double                   gap0 = 0.0;
    double                   gap1 = 0.0;
    double                   complex_error = 0.0;
    std::string              model = "NODATA:no-cellular-sheaf";
    std::vector<std::string> obstruction_ids;
    /* Extension: interned-sheaf detail (R5_SheafAudit). */
    std::vector<std::string> sheaf_witnesses;
    std::size_t              sheaf_dim_h1 = 0; /* spectral H^1, 0 when clamped/NODATA */
    bool                     sheaf_clamped = false;
    std::size_t              audited_nodes = 0; /* vertices in the bounded window */
    std::size_t              audited_edges = 0; /* contract edges actually solved */
    bool                     window_truncated = false;
};

using SheafAuditor = std::function<SheafAudit(const arch::MacroArchGraph&)>;

struct Options {
    std::string harness_root = ".";
    /* Workspace symbol index (SQLite). Empty => typed NODATA for the MAG. */
    std::string workspace_db;
    /* Project-scoped agent memory store. Defaults under <root>/.cyber. */
    std::string memory_db;
    /* Architecture ledger (shared across sessions). Defaults under .cyber. */
    std::string ledger_db;
    /* Where folded project transcripts are written. */
    std::string project_memory_dir;
    /* Extra agent stores (file or directory) beyond the per-user defaults. */
    std::vector<std::string> extra_agent_paths;
    /* Restrict memory attribution to one project root. Empty => every project. */
    std::string project_root;
    std::size_t max_mag_symbols = 60000;
    /* 0 = all discovered sources. */
    std::size_t max_sources = 0;
    /* Plan corpus used for ideation signatures. Empty => <root>/plans. */
    std::string plans_dir;
    /* Extra corpus roots (workspace plans, prior local work). Rights-gated by
     * the corpus scanner: material without a RIGHTS sidecar is never mined. */
    std::string corpus_dir;
    /* Cap on invented candidates per run (0 = unbounded, matching invent()).
     * The default is unbounded: a static cap would truncate the proposer's
     * list, and Plan 30 P45 forbids artificial candidate caps. A caller that
     * needs a bound sets it explicitly. */
    std::size_t max_ideation_candidates = 0;
    /* Optional external ideator (an LLM). It only PROPOSES: invent() still
     * measures novelty, critiques the acceptance test and dedupes the result,
     * and this phase still refuses any proposal that is not harness-scoped. */
    invent::IdeationProposer proposer;

    /* R9 proposed-plan target grounding (opt-in). When true, R9 proposed plans
     * must target an existing regular file under harness_root after stripping
     * a synthetic MAG `repo_<id>:` prefix; missing/synthetic/out-of-root
     * targets are skipped with typed NODATA reasons. When false, legacy
     * behaviour is preserved. */
    bool validate_plan_targets = false;

    /* ---- R0-R10 SessionDag driver -------------------------------------
     * The phase runs as a resumable DAG
     *   R0_IngestDelta -> {R1_SessionCluster, R2_WorkspaceRefresh,
     *                      R3_WebSurvey, R4_BlackboardSurvey}
     *   -> R5_SheafAudit -> R6_FrontierIdeationNode -> R7_AdversarialCritique
     *   -> R8_ScopeExpansion -> R9_PlanSynthesis -> R10_BlackboardPublish
     * and checkpoints every node in SQLite plus per-node artifact files under
     * <harness_root>/.cyber/research/<run_key>/. */
    std::string   dag_state_db;    /* default <root>/.cyber/research_dag.db */
    bool          resume_dag = false; /* continue a previous run of the same campaign */
    std::uint32_t dag_max_parallel = 1; /* DAG admissions; 1 keeps the trace serial */
    /* Relative budget from run() start; 0 = none. On expiry pending nodes are
     * skipped with NODATA:deadline and the run can be resumed. */
    std::uint64_t dag_deadline_ns = 0;

    /* ---- Named research campaign --------------------------------------
     * A campaign is a persisted research effort: an id, a focus, the R0-R10
     * DAG checkpoint directory, a status and a receipt under
     * <harness_root>/.cyber/research/campaigns/<id>/.
     *
     * An empty campaign_id keeps the flat research-phase behaviour. A
     * non-empty id selects the campaign; an unknown id is refused with
     * NODATA:unknown-campaign:<id> before any node runs unless campaign_create
     * is set, which creates the record. Once the campaign has a checkpoint, a
     * rerun resumes it (resume_dag is implied), so a sealed node is never
     * re-executed.
     *
     * campaign_focus is an explicit input of the DAG: R6 receives it as an
     * ideation seed, R8 carries it into the campaign question and expansion
     * seeds, and both node checkpoints plus the campaign receipt record
     * focus_sha256. It is also a versioned component of the DAG content
     * identity (compute_run_key + the canonical SessionDag spec), so:
     *   - an absent focus is the legacy identity: a checkpoint made before
     *     the focus existed still resumes when the focus is absent;
     *   - a changed focus never silently resumes an incompatible checkpoint:
     *     the stale checkpoint tree is dropped, the run starts fresh and
     *     reports NODATA:campaign-focus-changed:fresh-run;
     *   - an unchanged focus resumes normally.
     * An empty focus has nothing to consume and stays
     * NODATA:focus-not-consumed; a non-empty focus that did not reach R6/R8
     * (or had no proposer to interpret it) is the same typed reason with a
     * suffix, never a silent pass. */
    std::string campaign_id;
    std::string campaign_focus;
    bool        campaign_create = false;

    /* Cooperative cancellation authority for the whole DAG. It is polled
     * before every node is admitted, after every node returns, and inside the
     * long-running node loops (streaming corpus mining, ideation's proposer
     * call, the R7/R9 item loops, the R8 campaign hooks). A true value stops
     * the run: the node that was reached is checkpointed with
     * `NODATA:research-cancelled:<node>` and `status=cancelled`, no further
     * node is admitted, and PhaseResult::ok is false.
     *
     * When empty, the process-wide ingest control token
     * (cyber::ingest::ingest_control().cancel) is the authority. That token is
     * exactly what cyberd's SIGTERM handler sets, so the daemon's signal
     * handler remains the single source of truth and this phase installs no
     * handler of its own. Only the cancel flag is consulted, not an ingest
     * deadline: a bounded ingest must not cancel a later research run.
     *
     * A cancelled run checkpoints honestly (per-node artifacts + DAG SQLite
     * state + <dag_dir>/cancel.receipt) and IS resumable through resume_dag:
     * the reached node was interrupted, not failed, so it is retried while
     * already-completed nodes are never re-executed. The exception is a node
     * whose checkpoint records partial non-idempotent side effects: that
     * resume is refused with NODATA:resume-node-not-idempotent:<node> and a
     * fresh run is required. A resumed run records resumed_from=<node> and
     * the original cancel reason in <dag_dir>/resume.receipt. */
    std::function<bool()> cancel;

    /* R5: optional interned cellular-sheaf auditor (Plan 30 lane L2.4). When
     * unset, the audit is the invariant-based interned sheaf over the MAG. */
    SheafAuditor sheaf_audit;

    /* R5 sheaf window and reconciliation budget (Plan 30 §5.1, §9.3.1).
     *
     * The audit runs over a deterministic id-ordered window of at most
     * `sheaf_max_nodes` MAG vertices and `sheaf_max_edges` contract edges, so
     * one run can never exceed a documented edge/plane budget (0 = unbounded;
     * the sheaf's own dense-solve cap then reports a typed NODATA instead of
     * an OOM). At most `sheaf_max_witnesses` highest-energy obstruction
     * witnesses become reconciliation rows per run. The defaults (64 nodes x
     * 3 invariant channels = 192 <= 256 SVD columns) keep the dense solve
     * inside InternedCellularSheaf's caps. */
    std::size_t sheaf_max_nodes = 64;
    std::size_t sheaf_max_edges = 192;
    std::size_t sheaf_max_witnesses = 8;
    double      sheaf_rank_tol = 1e-9;

    /* R7: optional adversarial critic (must be a different model/provider
     * than the R6 proposer). Non-empty reasons reject the candidate. The
     * deterministic structural critic always runs as well. */
    std::function<std::vector<std::string>(const invent::Candidate&)> critic;

    /* ---- R3_WebSurvey (all optional; unset is a typed NODATA) --------- */
    std::vector<std::string> web_hosts; /* allowlist; empty => survey skipped */
    std::string              web_query;
    std::string              web_search_url_template =
        "https://search.invalid/search?q={query}";
    /* The caller owns the socket. Every URL is screened by the five-point
     * NetRails before this fetcher is invoked and its bytes are screened
     * again after. */
    cyber::web::Fetcher web_fetcher;
    /* host -> resolved address. Empty (the default) is a typed EDNS denial,
     * so no socket is ever opened without an explicit resolver. */
    std::function<std::string(const std::string& host)> web_resolve;

    /* ---- R4_BlackboardSurvey (all optional) --------------------------- */
    std::string session_bus_db;
    std::string universal_memory_db;
    std::string native_gaps_ledger; /* JSONL ledger path */
    std::string native_gaps_cursor; /* mtime:size:sha cursors */

    /* ---- R8_ScopeExpansion ------------------------------------------- */
    /* Hooks for the ResearchWorkflow campaign (max_depth is forced to 2). An
     * empty `expand` is replaced by one derived from the R6/R7 candidates. */
    Hooks       campaign_hooks;
    std::size_t campaign_rounds = 2;
    std::size_t campaign_breadth = 4;
    std::size_t campaign_max_expansions = 8;

    /* ---- R10_BlackboardPublish --------------------------------------- */
    /* Optional cockpit snapshot sink (the caller owns the UI). */
    std::function<void(const std::string& snapshot_json)> publish_snapshot;
};

struct PhaseResult {
    bool        ok = false;
    std::string nodata;
    std::size_t sources = 0;
    std::size_t records = 0;
    std::size_t sessions = 0;
    std::size_t projects_folded = 0;
    std::size_t mag_nodes = 0;
    std::size_t mag_edges = 0;
    std::size_t macro_plans = 0;
    /* Proposed delta rows. Kept under its historical surface name; the daemon,
     * CLI and MCP report it as `subsystem_plans`. */
    std::size_t subsystem_plans = 0;
    /* Existing goals persisted as constraint rows (scale=constraint,
     * status=legacy). They are evidence, never the plan. */
    std::size_t constraint_plans = 0;
    /* Mechanism seeds distilled from folded session memory, the harness plan
     * corpus and any rights-known extra corpus. They are evidence about what a
     * harness needs, never plan text to copy. */
    std::size_t evidence_seeds = 0;
    /* Top-level candidates invented and unified delta items kept. */
    std::size_t ideated_candidates = 0;
    std::size_t delta_items = 0;
    /* SHA-256 of the unified delta; empty exactly when the delta has no items. */
    std::string delta_sha;
    /* Deterministic one-line summary: plans=macro:1,proposed:N,constraints:M. */
    std::string plan_summary;
    std::string ledger_sha;

    /* ---- SessionDag observability (never claims) --------------------- */
    std::size_t dag_nodes = 0;      /* nodes that reached Succeeded */
    bool        dag_resumed = false;
    std::size_t prior_plans = 0;    /* earlier proposed plan rows read back */
    std::size_t prior_findings = 0; /* earlier ideated_delta findings read back */
    std::size_t frontier_parts = 0; /* 6-Part Frontier Mandate parts answered */
    std::size_t web_receipts = 0;   /* (claim,url,fetch_ts,content_sha256) rows */
    std::size_t campaign_expansions = 0;
    /* Deterministic digest of the R8 campaign report (excludes wall clock and
     * deadline). Two runs over identical inputs produce the same value, so it
     * is the digest a resumed run must reproduce. */
    std::string campaign_sha;
    std::size_t session_clusters = 0; /* distinct 12-D cells of genuine prompts */
    std::size_t sheaf_h1 = 0;         /* H^1 of the audited MAG complex (0 when clamped) */
    std::size_t sheaf_plans = 0;      /* architecture_plan rows with origin='sheaf_h1' */

    /* ---- Cancellation receipt (never a silent partial success) ------------
     * `cancelled` is true when a cancel request stopped this run;
     * `cancelled_node` is the node that was reached when it was observed (the
     * first in DAG order when several were admitted). The run is never ok, and
     * the nodes that completed before the stop are still reported above. */
    bool        cancelled = false;
    std::string cancelled_node;
    /* Set when this run resumed a previously cancelled run: the first node
     * that was retried and the reason recorded by the original cancellation.
     * A run that resumed nothing leaves both empty. */
    std::string resumed_from;
    std::string prior_cancel_reason;

    /* ---- G05 research-loop counters (Plan 30 §7.1.2) ---------------------
     * Every value is a measurement of this run, never a constant:
     *   proposals_llm   ideas the injected ideation proposer actually returned
     *                   (0 with NODATA:no-llm-proposer when none is set);
     *   proposals_tpl   deterministic template candidates that survived
     *                   ranking into the final pool (the proposer fallback);
     *   pipe_collisions proposals dropped as duplicates by the ideation
     *                   dedupe key (the "|||" class);
     *   goals_dispatched GoalStore rows the architecture-ledger bridge promoted
     *                   (source='architecture_ledger:<plan_id>'), read from
     *                   the GoalStore, not from the ledger's own status claim.
     * The counters are also persisted on the research_run row. */
    std::size_t proposals_llm = 0;
    std::size_t proposals_tpl = 0;
    std::size_t pipe_collisions = 0;
    std::size_t goals_dispatched = 0;
};

/* Runs the phase. Never throws; a failure is a typed NODATA in the result. */
PhaseResult run(const Options& options, std::string* err = nullptr);

} // namespace cyber::research
