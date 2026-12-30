#pragma once

#include "cyber/bottleneck.hpp"
#include "cyber/context_manager.hpp"
#include "cyber/freedom.hpp"
#include "cyber/engineering_pool.hpp"
#include "cyber/homeostatic_governor.hpp"
#include "cyber/model_escalation.hpp"
#include "cyber/pareto_governor.hpp"
#include "cyber/session_dag.hpp"
#include "cyber/target_oracle.hpp"
#include "cyber/taste.hpp"
#include "cyber/tournament.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::arch {
class MacroArchGraph;
} // namespace cyber::arch

namespace cyber::storage {
class FrontierWalStore;
} // namespace cyber::storage

/* The invention stack (self_ideation.hpp) is consumed here; only its types are
 * named, so the header stays light and the implementation includes it. */
namespace cyber::invent {
struct Seed;
struct ArchitectureDelta;
} // namespace cyber::invent

namespace cyber::meta {

/* The Conductor sits ABOVE the 7-phase R&D pipeline.
 *
 * Separation of powers:
 *   - the Conductor DECIDES WHAT to run,
 *   - the pipeline EXECUTES HOW,
 *   - the verifier JUDGES,
 *   - the upgrader APPLIES.
 *
 * `step()` is a pure function of the world state: it never judges its own
 * dispatch and never marks work sealed. Only a runner outcome carrying a
 * non-empty receipt hash can move an item to Sealed.
 */

/* A goal is Active until it is sealed or superseded; a Retired goal is kept
 * for the audit trail but never dispatches again. */
enum class GoalState : uint8_t { Active = 0, Retired };

const char* goal_state_name(GoalState state) noexcept;

struct Goal {
    std::string              id;
    std::string              statement;
    std::string              master_plane;  /* L0..L10 */
    std::string              owning_plan;   /* e.g. "07" */
    std::vector<std::string> success_criteria;
    /* Primary target inherited from the goals file or a MAG gap. */
    std::string              target_file;
    std::string              target_symbol;
    /* Per-goal verification tooling carried through the store. */
    std::string              compile_cmd;
    std::string              test_cmd;
    std::string              bench_cmd;
    /* Lifecycle. A retired goal never dispatches. */
    GoalState                state = GoalState::Active;
    std::string              retire_reason;
    std::string              receipt_sha;
    std::string              source;       /* e.g. "goals.tsv", "mag" */
    uint64_t                 created_ns = 0;
    uint64_t                 updated_ns = 0;
    /* How many times architecture planning has expanded this goal into work.
     * Bounded by the Conductor so a plan can never grow the queue forever. */
    uint32_t                 expansions = 0;
    /* Parking: an exhausted goal (escalated, every work item terminal, and a
     * Replan would add no new signature) is parked so the Conductor cannot
     * churn on it. Only a real state change - a new receipt, an operator
     * revision or a goal revision - unparks it. */
    bool                     parked = false;
    std::string              park_reason;
    /* Expansion patches that were dropped because their signature already
     * existed under this goal. A high count is evidence the plan is saturated. */
    uint32_t                 skipped_expansions = 0;
    /* Architecture-driven revisions applied to this goal. A revision rewrites
     * the statement and queues a NEW (file, symbol) work set derived from the
     * MAG. It is bounded so a stalled goal cannot churn forever. */
    uint32_t                 revisions = 0;
    uint32_t                 revision_budget = 3;
    /* Current expansion cap. A revision grants a fresh but shrinking budget:
     * 0 revisions -> 3 expansions, 1 -> 2, 2 -> 1, 3+ -> 1. */
    uint32_t                 expansion_cap = 3;
    /* Goal-set version. Incremented by every accepted self-amendment; the
     * previous values are kept by the amendment for provenance. */
    uint32_t                 version = 1;
    /* Candidate symbols the goal may target. When non-empty the Conductor
     * ranks them with cyber::oracle::suggest_target and never picks a
     * NoOracle target while a Resolvable one exists for this goal. */
    std::vector<std::string> candidate_symbols;
    /* Typed absence recorded when the candidate set could not be derived
     * (e.g. NODATA:candidates:target-unreadable:<file>). Empty on success. */
    std::string              candidate_nodata;
    /* Prerequisite chain (see PrerequisiteSpec). A goal whose
     * prerequisite_goal_id is set waits on that prerequisite goal: it is
     * parked while the prerequisite runs and resumes only when it succeeds. */
    std::string              prerequisite_goal_id; /* goal this goal waits on */
    std::string              prerequisite_of;      /* parent, when this goal IS a prerequisite */
    uint32_t                 prerequisite_depth = 0;
    bool                     prerequisite_done = false;
    bool                     prerequisite_ok = false;
    std::string              prerequisite_result; /* receipt on success, reason on failure */
    /* Typed absences recorded by the plan router/decomposer on this goal
     * (newline-joined). A child concern that could not be grounded is kept
     * here, never silently dropped. */
    std::string              plan_nodata;
};

enum class WorkState : uint8_t {
    Pending = 0,
    Running,
    Sealed,
    FailedNodata,
    Abandoned,
    Escalated,
};

const char* work_state_name(WorkState state) noexcept;

struct WorkItem {
    std::string id;
    std::string goal_id;
    std::string target_file;
    std::string target_symbol;
    /* Per-item verification tooling. Empty means "use the run defaults". */
    std::string compile_cmd;
    std::string test_cmd;
    std::string bench_cmd;
    uint32_t    attempts = 0;
    std::string last_reason;
    WorkState   state = WorkState::Pending;
    /* Consecutive failures with the same normalized failure_class. Reset on a
     * seal or on a different failure. Drives the blocker->prerequisite loop. */
    uint32_t    repeated_failures = 0;
    std::string last_failure_class;
    /* Work ids this item must wait for (dependency edges from a plan
     * decomposition). Empty means "no ordering constraint beyond the queue".
     * select_head admits this item only when every id resolves to a queue item
     * in WorkState::Sealed (terminal success). A dependency id missing from the
     * queue is excluded as NODATA:depends-on-unknown, never assumed complete:
     * typed absence is not a pass, and sealed items stay in the queue. Cycles
     * are refused as NODATA:depends-on-cycle instead of followed. */
    std::vector<std::string> depends_on;
    /* Goal contract carried with the work so a runner can pass it straight to
     * the pipeline cycle without re-looking-up the goal: concrete statement,
     * owning plan id and master plane (L0..L10). Empty when a caller built a
     * bare item; consumers then fall back to the Goal lookup. */
    std::string statement;
    std::string owning_plan;
    std::string master_plane;
    /* Model override applied on a local escalation: when non-empty the runner
     * dispatches this work strictly to this model (ProviderPool strict
     * preference) instead of the task-class default, and the pipeline never
     * silently falls back to the original model for this item. */
    std::string model_override;
};

/* ============================================================================
 * Exploration allocator: a bounded UCB1 bandit over dispatch arms
 *
 * select_head() is greedy: it ranks admissible work items by a deterministic
 * heuristic (selection_score) and breaks ties by id. That is exploitative only:
 * an arm that looks good by the current heuristic is chosen forever and the
 * alternatives are never tried. This allocator adds a bounded exploration term
 * ON TOP of that score:
 *
 *   ucb(item) = selection_score(item) + reward_mean(arm)
 *               + exploration * sqrt(ln(N + 2) / (n + 1))
 *
 * where n is the arm's recorded pulls and N the recorded total. An arm is the
 * stable feature of the work: its target module (directory of target_file),
 * else the goal's master plane, else the goal id. Pulls and rewards are
 * recorded in BanditLedger (persisted by GoalStore) whenever an outcome is
 * applied, so the estimate survives a restart.
 *
 * Invariants (never weakened by exploration):
 *   - the bandit only ranks items that already passed every admissibility gate
 *     (pending/failed state, not excluded, goal not parked/retired, goal has
 *     tooling, no open prerequisite). A hard refusal is never overruled.
 *   - exploration == 0 is the cut-wire: selection is EXACTLY the legacy greedy
 *     comparator (score desc, id asc), with no bandit arithmetic at all.
 *   - the choice is deterministic: same world state, same seed, same pick. The
 *     seed only perturbs the tie-break among equal UCB values.
 * ========================================================================== */

/* Per-arm statistics. reward_mean is derived, never stored. */
struct BanditArm {
    uint32_t pulls = 0;
    double   reward_sum = 0.0;

    double reward_mean() const noexcept {
        return pulls == 0 ? 0.0 : reward_sum / static_cast<double>(pulls);
    }
};

/* Durable arm statistics carried by WorldState and persisted by GoalStore. */
struct BanditLedger {
    std::map<std::string, BanditArm> arms; /* bounded by BanditConfig::max_arms */
    uint64_t total_pulls = 0;
};

/* Hard bound on the arm ledger: past this the least-pulled arm is evicted.
 * One constant, so the selection path, the outcome recorder and tests agree. */
inline constexpr std::size_t kBanditArmCap = 128;

/* Exploration coefficient and deterministic seed. */
struct BanditConfig {
    double   exploration = 0.0; /* 0 = cut-wire: legacy greedy selection */
    uint64_t seed = 0;          /* recorded tie-break seed */
};

/* ============================================================================
 * Homeostatic adaptation of the conductor's search knobs
 * ============================================================================
 *
 * One meta/pipeline cycle is measured with HomeostasisSignals and the
 * HomeostasisController (pareto_governor.hpp) proposes a bounded move of four
 * knobs. `exploration` is mirrored into BanditConfig::exploration, the UCB
 * coefficient select_head() consumes. The other three are the pipeline's
 * search knobs published here for the pipeline caller (working-set width,
 * retrieval/plan depth, sampling temperature); they are deliberately NOT
 * silently mapped onto unrelated limits such as the operator's context budget.
 * Every value actually written is mirrored into the JSONL receipt.
 *
 * Derivation is honest:
 *   failure_rate      this cycle's attempted/sealed receipts (0 with a typed
 *                      note when the cycle attempted nothing)
 *   archive_occupancy bandit arm ledger size / kBanditArmCap
 *   score_spread      max-min selection_score over live queue candidates
 *                      (0 with a typed note when fewer than two exist)
 *   obstruction_energy sheaf H^1 dimension when the MAG cohomology solves;
 *                      otherwise 0 with a typed NODATA reason
 */
struct HomeostasisKnobs {
    double exploration = 0.0;
    double width = 64.0;
    double depth = 8.0;
    double temperature = 0.2;
};

/* One persisted homeostatic decision. cycle_id names the meta ledger cycle it
 * closed; head_sha is the code HEAD when the caller supplied it, else the
 * typed absence "NODATA:head-sha:unsupplied" (never a synthesized hash). */
struct HomeostasisCycleRecord {
    uint64_t                              cycle_seq = 0;
    std::string                           cycle_id;
    std::string                           head_sha;
    cyber::control::HomeostasisSignals    signals{};
    std::string                           signal_nodata; /* newline-joined typed absences */
    cyber::control::HomeostasisParams     old_params{};
    cyber::control::HomeostasisParams     new_params{};
    HomeostasisKnobs                      applied{};
    std::string                           reason;
    std::string                           guard_verdict;
    /* Typed absence for a knob that cannot reach a consumer in this cycle
     * (e.g. a fixed-temperature provider). Empty means every applied knob had
     * a consumer. */
    std::string                           consumer_nodata;
    std::string                           receipt_sha256;
    std::string                           ledger_path; /* "" or typed NODATA when not written */
    /* Authority that persisted this receipt: "wal:homeostasis_ticks" when a
     * frontier WAL is attached, else the legacy JSONL path. */
    std::string                           authority;
    /* Typed outcome of the one-time legacy sidecar import. Empty when no WAL
     * is attached, "skipped:already-imported" after the first migration. */
    std::string                           legacy_import;
};

/* The auditable rationale of one selection, recorded with the decision. */
struct BanditChoice {
    std::string arm;               /* stable arm feature */
    uint32_t    pulls = 0;          /* pulls of this arm BEFORE this selection */
    double      reward_mean = 0.0;  /* reward estimate of this arm */
    double      exploration_bonus = 0.0;
    double      ucb = 0.0;          /* score + exploration * bonus */
    int         base_score = 0;     /* selection_score, the exploitation term */
    double      exploration = 0.0;
    uint64_t    seed = 0;
    uint64_t    total_pulls = 0;
    std::size_t admissible = 0;     /* admissible items the bandit ranked */
    bool        explored = false;   /* pick differs from the greedy pick */
};

/* ============================================================================
 * Release planning: plan everything first, then push the work out.
 *
 * A ReleasePlan is the full, ordered decomposition of the current goal set and
 * architecture gaps. It is validated before ANY item may be dispatched. Each
 * item carries its own tooling, expected gate and dial budget, so an unsealed
 * outcome can be classified and dialled toward a pass instead of being retried
 * blindly. A version is stamped only from a ready ReleaseRecord.
 * ========================================================================== */

struct PlanItem {
    std::string              id;
    std::string              goal_id;
    std::string              target_file;
    std::string              target_symbol;
    std::string              owning_plan;
    std::string              compile_cmd;
    std::string              test_cmd;
    std::string              bench_cmd;
    std::vector<std::string> depends_on;
    std::string              expected_gate;
    uint32_t                 dial_rounds = 0;
    /* planned|running|passed|blocked|retired */
    std::string              state = "planned";
    std::string              last_reason;
};

struct ReleasePlan {
    std::string              release_id;
    uint32_t                 version = 1;
    std::vector<PlanItem>    items;
    std::string              plan_sha256;
    bool                     validated = false;
    std::vector<std::string> validation_findings;
    /* Typed receipts for items removed from the executable plan
     * ("excluded:NODATA:no-tooling:<item>"). An exclusion never invalidates the
     * whole plan; only structural errors do. */
    std::vector<std::string> exclusions;
    /* The removed items, kept so the executor can abandon their queue work
     * precisely instead of dispatching it. Not part of the digest. */
    std::vector<PlanItem>    excluded_items;
};

struct ReleaseRecord {
    uint32_t                 version = 0;
    std::string              release_id;
    std::string              plan_sha256;
    size_t                   items_passed = 0;
    size_t                   items_blocked = 0;
    size_t                   items_retired = 0;
    std::string              readiness;   /* production-ready | NODATA:<why> */
    std::vector<std::string> blockers;
    std::string              receipt_sha;
};

/* ============================================================================
 * Goal self-audit and amendment: the goal set is not static.
 *
 * audit_goals() classifies what is wrong with the goal set; amendments are
 * proposals that only take effect through apply_amendment(), which enforces the
 * invariants (a sealed goal is immutable, tooling cannot be cleared to force a
 * dispatch, a target must exist, a signature must stay unique) and appends a
 * receipt-shaped ledger entry with the previous values as prev_* provenance.
 * ========================================================================== */

struct GoalAuditFinding {
    std::string goal_id;
    /* missing-target | invalid-tooling | duplicate | stale-sealed |
     * out-of-scope | unactionable */
    std::string finding_class;
    std::string detail;
    std::string severity; /* error | warn | info */
};

struct GoalAmendment {
    std::string goal_id;
    /* add | retire | retarget | retool | reword */
    std::string action;
    std::map<std::string, std::string> fields;
    std::string rationale;
    std::string evidence;
};

struct WorldState {
    std::vector<Goal>              goals;
    std::vector<WorkItem>          queue;           /* order is priority */
    std::map<std::string, uint32_t> failure_counts; /* keyed by exact reason */
    uint64_t                       budget_cycles = 0; /* 0 = unbounded */
    uint64_t                       cycles_used = 0;
    double                         quench_q = 1.0;
    bool                           operator_stop = false;
    /* Digest of the operator brief the caller loaded. The Conductor never
     * reads files itself; it carries the digest so every decision is traceable
     * to the exact brief it was made under. */
    std::string                    brief_sha256;
    /* Plan-first release state. The plan is compiled once, validated, then
     * carried across cycles while its items are dialled to a pass. */
    std::optional<ReleasePlan>      release_plan;
    std::vector<ReleaseRecord>      releases;       /* stamped versions v1..vN */
    uint32_t                       release_version = 0; /* highest stamped */
    /* Blocker->prerequisite loop bounds. A work item that fails with the same
     * typed reason `blocker_threshold` times is not retried again: a
     * prerequisite goal is created (bounded by max_prerequisite_depth) and the
     * original is parked until it resolves. max_parked_goals bounds how many
     * goals may be parked; a truncation is a typed NODATA, never silence. */
    uint32_t                       blocker_threshold = 2;
    uint32_t                       max_prerequisite_depth = 3;
    uint32_t                       max_parked_goals = 64;
    /* Exploration allocator statistics. Persisted by GoalStore (its own
     * tables, same transaction) and updated by apply_outcome: one pull per
     * applied outcome, reward 1 for a receipted seal and 0 otherwise. */
    BanditLedger                   bandit;
};

/* Ideation seam: an AI or a workspace index may propose amendments. They are
 * still only applied through apply_amendment(). */
using AmendmentSource = std::function<std::vector<GoalAmendment>(const WorldState&)>;

enum class MetaAction : uint8_t {
    Dispatch = 0,
    Retry,
    Escalate,
    Abandon,
    Replan,
    ProposeUpgrade,
    Stop,
    NoData,
};

const char* meta_action_name(MetaAction action) noexcept;

/* ============================================================================
 * Blocker -> prerequisite and oracle-ranked target selection
 *
 * A repeated typed blocker is not retried forever. After `blocker_threshold`
 * identical failures the Conductor derives a PREREQUISITE goal that fixes the
 * cause, chosen by the blocker family:
 *
 *   no-oracle            -> "extend oracle for <symbol>"
 *                           (or retarget when the oracle refuses the shape)
 *   rss / abi-unmeasurable -> "make <axis> measurable"
 *   T4 splice / compile   -> "repair synthesis for <failure class>"
 *   tost-not-adopted      -> "reclassify goal or pick an axis with headroom"
 *
 * The prerequisite runs first; its receipt is attached to the original goal,
 * which resumes only on success. A failed prerequisite parks the original with
 * the reason (it is never silently dropped). Depth and parked-goal count are
 * bounded and a truncation is a typed NODATA.
 * ========================================================================== */

struct PrerequisiteSpec {
    std::string id;             /* deterministic prerequisite goal id */
    std::string goal_id;        /* the blocked parent goal */
    std::string cause;          /* no-oracle|unmeasurable-axis|synthesis|tost */
    std::string reason;         /* the typed blocker that triggered it */
    std::string statement;      /* the prerequisite goal statement */
    std::string target_file;
    std::string target_symbol;
    uint32_t    depth = 1;
};

/* Maps a blocker reason to a prerequisite cause, or "" when the reason is not
 * one of the four fixable families. Deterministic, case-insensitive. */
std::string prerequisite_cause_for(const std::string& reason);

/* Deterministic id for the prerequisite of (parent, cause). Two identical
 * failures therefore name the same prerequisite and it is created once. */
std::string prerequisite_goal_id(const std::string& parent_goal_id,
                                 const std::string& cause);

/* One symbol ranked by the target oracle. */
struct TargetChoice {
    bool                                  chosen = false;
    std::string                           file;
    std::string                           symbol;
    std::string                           reason;
    std::vector<cyber::oracle::OracleScore> ranking; /* best first */
    /* True when ranking stopped after the first Resolvable candidate. The
     * choice is still optimal (no later candidate can have a better tier),
     * but the recorded ranking is an honest prefix, not the full list. */
    bool                                  ranking_prefix = false;
};

/* Bounded LRU cache of oracle resolution results, keyed by
 * (target file, symbol, source-file sha256). A repeat cycle for the same
 * source reuses the previous tier/reason; when the source digest changes the
 * old entry is invalidated (a miss, never a stale hit). The cache is a pure
 * optimisation: it stores only what resolve_oracle() returned. */
struct OracleResolutionCacheStats {
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t invalidations = 0; /* entries dropped because the source changed */
    std::size_t entries = 0;
    std::size_t capacity = 0;
};

class OracleResolutionCache {
public:
    explicit OracleResolutionCache(std::size_t capacity = 4096);

    /* Returns the cached score for the exact (file, symbol, source_sha) key.
     * A different source_sha for the same (file, symbol) is a miss and counts
     * as an invalidation of the stale entry. */
    std::optional<cyber::oracle::OracleScore> lookup(const std::string& file,
                                                     const std::string& symbol,
                                                     const std::string& source_sha);
    void store(const std::string& file, const std::string& symbol,
               const std::string& source_sha,
               const cyber::oracle::OracleScore& score);
    OracleResolutionCacheStats stats() const;
    void clear();

private:
    struct Entry {
        std::string                      source_sha;
        cyber::oracle::OracleScore       score;
        uint64_t                         tick = 0;
    };
    static std::string key(const std::string& file, const std::string& symbol);
    std::map<std::string, Entry> entries_;
    std::size_t                 capacity_;
    uint64_t                    tick_ = 0;
    OracleResolutionCacheStats  stats_;
};

/* Ranks the goal's candidate symbols (plus its current target) with
 * cyber::oracle::suggest_target. The chosen symbol is the best non-NoOracle
 * entry; `chosen` is false only when every candidate is NoOracle.
 *
 * When `cache` is non-null each symbol's resolution is memoised under
 * (target file, symbol, source-file sha256), so a second cycle over an
 * unchanged source does not re-resolve it. */
TargetChoice rank_goal_targets(const Goal& goal,
                               const cyber::oracle::OracleOptions& options,
                               OracleResolutionCache* cache = nullptr);

const char* oracle_tier_name(cyber::oracle::OracleTier tier) noexcept;

/* Derives a bounded (<=16), deterministic candidate-symbol list for one
 * target file. The workspace index is consulted first (when `workspace_db`
 * names a readable index); otherwise the harness symbol extractor scans the
 * file. An unreadable target yields an empty list and
 * NODATA:candidates:target-unreadable:<file>. */
std::vector<std::string> derive_candidate_symbols(const std::string& target_file,
                                                  const std::string& repo_root,
                                                  const std::string& workspace_db,
                                                  std::string* nodata = nullptr);

/* A re-scoping of a goal derived from the architecture. The Conductor may
 * rewrite what a goal asks for; it may not rewrite the judge. */
struct GoalRevision {
    std::string goal_id;
    std::string statement;
    std::string target_file;
    std::string target_symbol;
    std::string evidence;
};

/* ============================================================================
 * Bottleneck-first discovery loop
 *
 * The conductor's planning is greedy today; this phase replaces the single
 * guess with a measured, bounded tournament:
 *   1. diagnose an attached workload (or record NODATA:bottleneck-unmeasurable
 *      and fall back to the ordinary planning path),
 *   2. turn the report's next experiments and the goal text into orthogonal
 *      hypotheses (repair | narrow | new-oracle | new-axis | simulation | audit),
 *   3. rank them with encoded taste - a prior only, never a promotion,
 *   4. prototype each in an isolated sandbox (the caller injects the build
 *      callback, so no test compiles anything), and
 *   5. select a winner from the tournament's Pareto front. Only a winner
 *      becomes a plan revision, and the receipt is recorded in the ledger.
 *
 * No winner (no improvement, every prototype failed, no sandbox) means NO plan
 * revision and a typed reason. A failed or timed-out prototype never blocks
 * the others. The loop is bounded by max_hypotheses / max_parallel / deadline.
 * ========================================================================== */

struct DiscoveryConfig {
    size_t   max_hypotheses = 6;      /* hard cap; 0 = keep every hypothesis */
    size_t   max_parallel = 2;
    uint64_t deadline_ns = 0;          /* 0 = no deadline */
    double   min_improvement = 0.02;
    uint64_t prototype_timeout_ns = 0; /* 0 = no per-prototype timeout */
    int      diagnose_repeats = 5;
    uint64_t seed = 0;                 /* tie-break ordering; same seed = same order */
};

struct DiscoveryHypothesis {
    std::string id;        /* h01.. in ranked order (stable for equal inputs) */
    std::string kind;      /* repair|narrow|new-oracle|new-axis|simulation|audit */
    std::string thesis;    /* what we believe */
    std::string mechanism; /* how a prototype would test it */
    std::string source;    /* provenance: bottleneck:<class>:<sha> or goal:<id> */
    double      taste = 0.0; /* taste::score_text: a prior, not a receipt */
    double      prior = 0.5; /* tournament prior in [0,1], derived from taste */
};

struct DiscoveryRequest {
    Goal goal;
    /* Exactly one of these attaches a measurable bottleneck. `report` is for a
     * caller that already diagnosed (e.g. replaying a persisted receipt); it
     * takes precedence and diagnose() is not re-run. */
    const cyber::diag::WorkloadSpec*     workload = nullptr;
    const cyber::diag::BottleneckReport* report = nullptr;
    /* Caller-owned prototype sandboxes. Each spec matches a ranked hypothesis
     * by `hyp.id`: an exact hypothesis id, a kind name, or "@rank<N>" (1-based).
     * Each spec is used at most once, in caller order. No match => no
     * prototype for that hypothesis, and no spec at all => typed NODATA. */
    std::vector<cyber::tour::PrototypeSpec> prototypes;
    cyber::taste::TasteProfile              taste = cyber::taste::default_taste_profile();
    DiscoveryConfig                        config;
};

struct DiscoveryResult {
    std::string goal_id;
    std::string statement;
    bool        measured = false;    /* a bottleneck report was available */
    std::string bottleneck_class;    /* bottleneck_class_name(report.cls) */
    std::string bottleneck_sha;      /* report.sha256 when diagnosed */
    std::string bottleneck_nodata;   /* typed absence when not measurable */
    std::vector<std::string> evidence;
    std::vector<std::string> next_experiments;
    std::vector<DiscoveryHypothesis> hypotheses; /* ranked, deterministic */
    /* Aggregate taste prior of the ranked set (cyber::taste::rank). It is a
     * receipt field and a tie-break only: it never promotes a candidate. */
    double taste_rank = 0.0;
    std::vector<cyber::tour::PrototypeResult> results;
    std::vector<size_t> pareto;                   /* indices into results */
    std::optional<size_t> winner;
    std::string winner_id;                       /* empty when no winner */
    std::string selection_nodata;                 /* typed reason when no winner */
    std::optional<GoalRevision> revision;         /* only when a winner exists */
    std::string tournament_sha;
    std::string receipt_sha;
    uint64_t    ledger_seq = 0;
};

/* Turns a goal and a bottleneck report into ranked, orthogonal hypotheses
 * (at most one per kind, filled from the goal text when the report is thin).
 * Pure and deterministic: same inputs + same seed => same order. */
std::vector<DiscoveryHypothesis> derive_hypotheses(
    const Goal& goal, const cyber::diag::BottleneckReport& report,
    const cyber::taste::TasteProfile& taste, const DiscoveryConfig& config);

/* Plan 29 cut-wire identifiers (CW_A29_*). They name the honesty controls the
 * discovery loop must pass; a name enumerates the control, it does not claim
 * it is proven. The two-sided cut side lives in the contract registry, which
 * is owned by the metrology lane. */
enum class DiscoveryCutwire : uint8_t {
    UnanchoredGoal = 0,
    UngroundedDiagnosis,
    UnanchoredHypothesis,
    PrototypeLeak,
    SelfJudged,
    TastePromotes,
    UnearnedWinner,
    ReceiptWithoutJudge,
    OrphanRevision,
    MemoryTamper,
    RetrievalNondeterministic,
    ProjectMemoryBleed,
    Count,
};

const char* discovery_cutwire_name(DiscoveryCutwire cutwire) noexcept;

/* ============================================================================
 * Planning context: every durable source the Conductor consults before it
 * plans, assembled deterministically and bounded by a token budget.
 *
 * A source that was not supplied is a typed NODATA entry, never a silent
 * empty list.  Project-memory transcripts are summarized as counts and
 * themes only: raw prompt text is never copied into the context (or a ledger).
 * ========================================================================== */

struct ContextSourceConfig {
    std::string   project_memory_dir;   /* directory of folded markdown transcripts */
    std::string   session_bus_db;       /* shared session-bus SQLite ledger */
    std::string   universal_memory_db;  /* shared universal-memory SQLite store */
    std::string   workspace_db;         /* workspace index (semantic / lexical) */
    std::string   project;              /* bus/umem project filter */
    std::size_t   semantic_ef = 64;     /* HNSW search breadth */
    std::size_t   max_items = 6;        /* per source */
    std::size_t   max_transcripts = 64; /* project-memory files read */
    std::uint64_t token_budget = 800;   /* hard cap over all entries */
};

struct ContextEntry {
    std::string   id;         /* provenance-tagged: pm:theme, bus:finding, um:unit, hnsw:symbol, ws:symbol */
    std::string   provenance; /* source path / mechanism that produced it */
    std::string   summary;    /* bounded, redacted, thematic text */
    std::uint64_t tokens = 0;  /* deterministic content-only estimate */
};

struct ContextAssembly {
    std::vector<ContextEntry> entries;
    std::vector<std::string>  nodata; /* typed absence, one or more per missing source */
    std::uint64_t            tokens_used = 0;
    std::string              sha256; /* digest over entries + nodata (deterministic) */

    std::vector<std::string> ids() const;
};

/* ============================================================================
 * Dynamic context budget
 * ============================================================================
 *
 * One budget is resolved at startup from the selected provider's real window
 * (ctxm::LimitRegistry: SubQ Savant 4M, LM Studio discovered, a configured
 * provider row, or the policy default labelled NODATA). Every consumer -
 * deliberator prompt, synthesis, repair and the conductor working set - is
 * sized from this one value instead of a hardcoded cap.
 *
 * usable_tokens is the ceiling; high_water_tokens is the informational
 * window * high_water_fraction value the default was derived from. A caller
 * override replaces usable_tokens but never the provenance.
 */
struct ContextBudget {
    uint64_t    usable_tokens = 0;
    uint64_t    high_water_tokens = 0;
    std::size_t max_items = 64;
    /* "provider-window:<provider>/<model>" or "flag:--context-token-budget". */
    std::string source;

    bool operator==(const ContextBudget&) const = default;
};

/* Resolves the budget for (provider, model). override_tokens == 0 means "use
 * the provider window high-water"; the value is clamped to the usable window
 * when the window is known, so a flag can never exceed the physical window.
 * A limit carrying NODATA still yields the policy-default budget and keeps the
 * typed reason in `source`. */
ContextBudget resolve_context_budget(const cyber::ctxm::LimitRegistry& limits,
                                     const std::string& provider,
                                     const std::string& model,
                                     uint64_t override_tokens = 0,
                                     std::size_t max_items = 64);

/* One labelled section of a prompt competing for the budget. `weight` drives
 * the proportional share, `minimum` is reserved first, `requested` is the
 * content's own token cost (0 = no content, section is skipped). */
struct BudgetSection {
    std::string name;
    uint64_t    weight = 1;
    uint64_t    minimum = 0;
    uint64_t    requested = 0;
    uint64_t    allocated = 0; /* output */
    bool        truncated = false;
};

struct BudgetAllocation {
    uint64_t                   total = 0;
    std::vector<BudgetSection> sections;

    uint64_t allocated() const;
};

/* Deterministic proportional allocation with minimums.
 *
 *   1. Each present section (requested > 0) is reserved its minimum, in order,
 *      while the total lasts; a section that cannot get its minimum is
 *      truncated to what is left.
 *   2. The remainder is shared by weight over the sections that still want
 *      more, one token at a time in a deterministic largest-remainder pass.
 *   3. No section ever exceeds `requested`, and the sum never exceeds
 *      `usable_tokens`.
 *
 * Order is preserved, so two runs over the same input allocate identically.
 */
BudgetAllocation allocate_budget(uint64_t usable_tokens,
                                 std::vector<BudgetSection> sections);

/* Typed, bounded truncation: the head of `text` plus an explicit
 * "...[NODATA:truncated:<label>:kept=<kept>/<total>-bytes]" marker. Returns the
 * text unchanged (and marker-free) when it already fits. */
std::string truncate_typed(std::string_view text, std::size_t cap,
                           const std::string& label);

/* A rendered deliberator section: the label and its budgeted body. */
struct BudgetedSection {
    std::string name;
    std::string text;
    uint64_t    tokens = 0;
    bool        truncated = false;
};

/* Splits an assembled planning context (project-memory themes, session-bus
 * findings, universal-memory units, HNSW/workspace symbols) and an optional
 * MAG Focus projection into labelled sections, sized from the budget with
 * proportional allocation and per-section minimums. A cut section carries the
 * typed truncation marker. */
std::vector<BudgetedSection> budget_context_sections(
    const ContextAssembly& ctx, const std::string& mag_projection,
    const ContextBudget& budget);

/* Renders budget_context_sections() as prompt text, one labelled block per
 * section. Empty sections are omitted. */
std::string render_budgeted_context(const std::vector<BudgetedSection>& sections);

/* ============================================================================
 * Graph-driven self-model
 * ============================================================================
 *
 * When a MAG is available the Conductor asks it what the target IS: its
 * callers and callees, its enclosing class, related symbols and the invariants
 * its callers rely on. Those become explicit must-preserve behaviours in the
 * synthesis prompt, and every node consulted is recorded as "graph:node:<id>"
 * in the receipt. Without a graph (or without a resolvable target) the result
 * carries a typed NODATA - never a silent empty.
 */
struct GraphSelfModel {
    std::string              target_node;
    std::string              enclosing_class;
    std::vector<std::string> caller_ids;
    std::vector<std::string> callee_ids;
    std::vector<std::string> related_ids;
    std::vector<std::string> must_preserve;   /* human-readable invariants */
    std::vector<std::string> graph_node_ids;  /* "graph:node:<id>", sorted, unique */
    std::string              nodata;         /* typed reason when incomplete */

    std::string to_text() const;
};

/* Resolves the target by (file, symbol, name) against the graph's node ids and
 * attrs ("file", "path", "symbol", "name"), then walks incoming/outgoing edges
 * one hop. Deterministic: nodes are visited in sorted id order and the output
 * lists are sorted. */
GraphSelfModel derive_graph_self_model(const cyber::arch::MacroArchGraph& mag,
                                       const std::string& target_file,
                                       const std::string& target_symbol);

/* ============================================================================
 * Phase handoff audit
 * ============================================================================
 *
 * Each phase publishes typed artifacts and the next phase consumes them. The
 * audit fails when a produced field is never consumed (lost) or a consumed
 * field has no recorded producer (recomputed/unrecorded). Values are opaque
 * typed strings ("NODATA:<reason>" is a value, not an absence of a record).
 */
struct PhaseArtifact {
    std::string phase;  /* P0..P6 */
    std::string field;  /* e.g. "oracle.tier" */
    std::string value;  /* typed value or NODATA:<reason> */
    std::string source; /* where it was produced/consumed */
};

struct PhaseHandoffReceipt {
    std::vector<PhaseArtifact> produced;
    std::vector<PhaseArtifact> consumed;
    std::vector<std::string>   lost;       /* phase.field produced, never consumed */
    std::vector<std::string>   unrecorded; /* phase.field consumed, no producer */
    bool                       complete = false;
    std::string                sha256;

    std::string to_text() const;
};

PhaseHandoffReceipt audit_phase_handoff(std::vector<PhaseArtifact> produced,
                                       std::vector<PhaseArtifact> consumed);

/* ============================================================================
 * Prompt caps derived from the budget
 * ============================================================================
 *
 * PromptCaps is PURELY PROPORTIONAL to ContextBudget::usable_tokens: every
 * section is a documented fraction of the discovered window, converted to
 * bytes with the same 4-bytes-per-token estimate the context manager documents
 * (kPromptBytesPerToken). There is NO absolute ceiling below the window, so a
 * 4M-token model gets megabyte-scale file/definition/previous caps instead of
 * the old fixed 12000/6000/6000 bytes.
 *
 * The fractions of one prompt do not sum to 1 (synthesis wants more than the
 * whole window), so they are NORMALIZED: each section gets
 * floor(usable * fraction / sum(fractions)), which keeps the sum of every
 * section cap <= usable_tokens for every window, large or tiny. A window of 0
 * yields all-zero caps (no window: nothing can be derived - resolve a
 * ContextBudget first), never a silent fixed fallback.
 *
 *   synthesis weights: includes 6, signature 3, definition 18, file 40,
 *                      brief 10, helpers 4, diagnostics 12, previous 24
 *   repair weights:    includes 6, signature 3, definition 18, previous 24,
 *                      diagnostics 12, brief 10, file 20, helpers 4
 */
inline constexpr uint64_t kPromptBytesPerToken = 4;

struct PromptCaps {
    std::size_t includes = 0;
    std::size_t signature = 0;
    std::size_t definition = 0;
    std::size_t file = 0;
    std::size_t brief = 0;
    std::size_t helpers = 0;
    std::size_t diagnostics = 0;
    std::size_t previous = 0;
    uint64_t    usable_tokens = 0;

    /* Sum of the section caps in tokens (they are byte caps, every one a
     * multiple of kPromptBytesPerToken). Never exceeds usable_tokens. */
    uint64_t total_tokens() const noexcept {
        const uint64_t bytes = static_cast<uint64_t>(includes) +
                               static_cast<uint64_t>(signature) +
                               static_cast<uint64_t>(definition) +
                               static_cast<uint64_t>(file) +
                               static_cast<uint64_t>(brief) +
                               static_cast<uint64_t>(helpers) +
                               static_cast<uint64_t>(diagnostics) +
                               static_cast<uint64_t>(previous);
        return bytes / kPromptBytesPerToken;
    }
};

PromptCaps synthesis_prompt_caps(const ContextBudget& budget);
PromptCaps repair_prompt_caps(const ContextBudget& budget);

struct MetaDecision {
    MetaAction  action = MetaAction::NoData;
    std::string work_id;
    std::string reason;
    std::string proposal_json;
    /* Digest of the operator brief this decision was made under (empty when
     * no brief was loaded). */
    std::string brief_sha256;
    /* Fog Context Engine working set around the actionable WorkItem. Empty
     * when no Macro-Architecture Graph was supplied (the old behaviour). */
    std::vector<std::string> context_ids;
    /* The assembled planning context summaries behind context_ids, so a
     * deliberator sees content and not just identifiers. Empty when no
     * context source was supplied. */
    std::vector<ContextEntry> context_entries;
    uint64_t                  context_tokens_used = 0;
    uint64_t                  context_token_budget = 0;
    /* Graph-driven self-model of the actionable target: callers/callees,
     * enclosing class, related symbols and must-preserve behaviours. Its
     * graph_node_ids are recorded in the receipt; nodata is typed when the
     * graph or the target could not be resolved. */
    GraphSelfModel graph_self;
    /* Bounded Focus projection of the MAG around the target, set for
     * Dispatch/Retry only. Empty when there is nothing to project. */
    std::string mag_projection;
    /* Optional AI-authored revision of a goal. It changes WHAT work is done,
     * never whether it is sealed: the verifier still decides that. */
    std::optional<GoalRevision> revision;
    /* A deterministic follow-up item derived from a failure family: the ORACLE
     * (test) for a compile/type failure, or a narrower target for a no-diff
     * failure. step() only decides; run_once materializes and dedupes it by
     * signature. */
    std::optional<WorkItem> follow_up;
    /* Retrospective note recorded with the decision: what to try instead when
     * a goal escalates. Empty when there is nothing to say. */
    std::string hypothesis;
    /* Set when the policy concludes a goal should be retired. run_once applies
     * it (step() never mutates the world). */
    std::string retire_goal_id;
    std::string retire_reason;
    /* Set when a deterministic policy wants a goal parked (not retired);
     * run_once applies it to the mutable world. */
    std::string park_goal_id;
    std::string park_goal_reason;
    /* Closure metadata. Set by run_once only when the runner returned a sealed
     * outcome carrying a non-empty receipt: the ledger then records a
     * machine-readable closure line (goal, work, receipt, plan/REQ). A seal
     * without a receipt never sets this. */
    bool        closure = false;
    std::string closure_plan;        /* owning plan of the closed goal, if known */
    std::string closure_requirement; /* REQ id parsed from the work id, if any */
    /* Plan-first view. `release` carries the current validated plan so the
     * ledger can record it once; `plan_ready` is false while it fails
     * validation (nothing may dispatch then). */
    bool                     plan_ready = false;
    std::optional<ReleasePlan> release;
    /* Dial metadata for an unsealed outcome: the classified failure family,
     * the next dial action and the round it was derived at. */
    std::string              dial_action;
    std::string              dial_class;
    uint32_t                 dial_round = 0;
    /* Ranked discovery hypotheses consulted for this decision (id:kind). */
    std::vector<std::string> discovery_hypotheses;
    /* Set when a ready record stamped a production version this cycle. */
    std::optional<ReleaseRecord> release_record;
    /* A prerequisite goal to materialize before the blocked goal runs again. */
    std::optional<PrerequisiteSpec> prerequisite;
    /* Oracle target ranking consulted for this decision, best first:
     * "<tier>:<symbol>:<reason>". */
    std::vector<std::string> target_ranking;
    /* Exploration rationale for the selected head: arm, pulls, reward
     * estimate, exploration bonus and whether exploration beat the greedy
     * pick. Absent when no work item was selectable. */
    std::optional<BanditChoice> bandit;
    /* Exploration rationale for the selected goal revision: the same arm
     * statistics, over revision arms ("rev:plane:Lx" / "rev:plan:07" /
     * "rev:goal:<id>"). Absent when no revision candidate was admissible.
     * Recorded next to `bandit` so one decision line explains both
     * allocations. */
    std::optional<BanditChoice> revision_bandit;
};

/* One dial step derived from an unsealed outcome. Pure: the caller owns the
 * counter and decides whether to apply the action or block the item. */
struct DialDecision {
    std::string failure_class; /* compile|splice|mutation|tost|no-diff|rights|control|exception */
    std::string dial_action;   /* repair|narrow|new-oracle|new-axis|simulation|audit */
    uint32_t    round = 0;
    bool        blocked = false;
    std::string reason;
};

/* Classifies an unsealed reason and derives the next dial action. `prior` is
 * the rounds already spent on the item; at `cap` (default 5) the item blocks
 * with an honest reason instead of dialling forever. */
DialDecision derive_dial(const std::string& reason, uint32_t prior, uint32_t cap = 5);

/* ============================================================================
 * Conductor DAG: the Conductor's own execution substrate.
 *
 * The R&D phased pipeline is only ONE node kind.  Every dispatched unit of
 * conductor work (goal work, an audit dial, a retool/amendment, a new-oracle
 * dial, planning/meta-survey) is a node with its own durable session.  Nodes
 * run on cyber::dag::SessionDag: topological order, bounded parallelism,
 * per-node retries, steering and crash-safe resume from one SQLite state.
 *
 * The phase pipeline is not replaced: a Pipeline node's executor invokes it.
 * ========================================================================== */

enum class ConductorNodeKind : uint8_t {
    Pipeline = 0,
    Audit,
    Retool,
    Oracle,
    Planning,
    /* A governed side effect (shell, file read/write/edit, build, test,
     * launch) executed through the FreedomEnvelope. This is what lets the
     * conductor do real work outside the 7-phase R&D pipeline. */
    Act,
    Count
};

const char* conductor_node_kind_name(ConductorNodeKind kind) noexcept;

struct ConductorNodeSpec {
    std::string              id;
    ConductorNodeKind        kind = ConductorNodeKind::Pipeline;
    std::string              goal_id;
    std::string              work_id;
    std::string              prompt;      /* bounded instruction, never raw prompt history */
    std::vector<std::string> depends_on;  /* conductor node ids */
    std::string              target_file;
    std::string              target_symbol;
    /* Act nodes only: the governed action request. action_kind is one of
     * shell|read|write|edit|build|test|launch (ActionRequest::Kind). */
    std::string              action_kind;
    std::string              action_target;
    std::string              action_payload;
    std::string              action_cwd;
    /* Runtime-only: the text artifacts produced by this node's dependencies,
     * filled by run_conductor_dag from the SessionDag inputs. Never persisted
     * as part of the node identity. Act nodes substitute them for {DEPS}. */
    std::vector<std::string> input_texts;
    uint32_t                 max_attempts = 3;
};

struct ConductorDagLimits {
    std::size_t max_nodes = 64;
    /* Tunable upper bound used when derive_max_nodes is set. */
    std::size_t max_nodes_cap = 512;
    /* When true max_nodes is ignored and the cap is derived from the release
     * plan's ready-node count (bounded by max_nodes_cap). Truncation beyond
     * the cap stays a typed NODATA. */
    bool        derive_max_nodes = false;
    std::size_t max_parallel = 2;
    /* 0 preserves legacy behavior (all derived nodes in one DAG); >0 caps
     * nodes planned/executed per conductor run_once wave so the meta-loop
     * re-plans between waves. */
    std::size_t wave_nodes = 0;
    uint64_t    deadline_ns = 0; /* relative to start; 0 = none */
};

/* Effective node bound for one plan: the explicit max_nodes, or when
 * derive_max_nodes is set, min(max_nodes_cap, ready-node count). */
std::size_t conductor_node_limit(const ReleasePlan& plan,
                                 const ConductorDagLimits& limits);

struct ConductorNodeOutcome {
    bool                     ok = false;
    std::string              nodata;   /* typed reason when !ok */
    std::string              receipt;  /* receipt sha when ok */
    std::vector<std::string> artifacts; /* bounded text outputs */
};

/* Steering is applied at the DAG's next safe boundary (queued nodes only). */
using ConductorSteer = std::function<bool(const std::string& node_id,
                                          const std::string& command)>;

using ConductorNodeExecutor =
    std::function<ConductorNodeOutcome(const ConductorNodeSpec&, const ConductorSteer&)>;

struct ConductorNodeRecord {
    std::string id;
    std::string kind;
    std::string session_id;
    std::string state;
    uint32_t    attempts = 0;
    std::string nodata;
};

struct ConductorDagResult {
    bool        ran = false;
    std::string nodata; /* typed truncation / deadline / run error */
    std::vector<ConductorNodeRecord> nodes;
    std::string receipt;
    std::size_t max_parallel_observed = 0;
};

/* Derives nodes from a validated release plan: one node per executable plan
 * item, kind from the item's dial route (pipeline by default), dependencies
 * from the plan's prerequisite graph plus goal ordering.  Bounded by
 * limits.max_nodes; every dropped node is a typed NODATA line. */
std::vector<ConductorNodeSpec> plan_conductor_nodes(
    const WorldState& state, const ReleasePlan& plan, const ConductorDagLimits& limits,
    std::vector<std::string>* nodata = nullptr);

/* Runs (or resumes) the conductor DAG in `state_db`.  The executor is
 * caller-owned: tests inject fakes, cyberd injects the real pipeline/audit/
 * retool/oracle work.  Truncation, deadline and run failures are typed. */
ConductorDagResult run_conductor_dag(const std::vector<ConductorNodeSpec>& nodes,
                                     const ConductorDagLimits& limits,
                                     ConductorNodeExecutor executor,
                                     const std::string& state_db,
                                     bool resume = false);

/* Compiles the full release plan from active goals, the work queue and the
 * architecture gaps: tooling is inherited, missing tooling is derived for a
 * C++ target (or the item is excluded with a typed receipt), signatures are
 * deduped, items are topologically ordered and every item carries an expected
 * gate. Deterministic and bounded by max_items (0 = unbounded). */
ReleasePlan compile_release_plan(WorldState& state,
                                 const cyber::arch::MacroArchGraph* mag,
                                 size_t max_items);

/* Rejects a plan with a duplicate id/signature, an unknown dependency or a
 * dependency cycle. A toolless item is excluded at compile time, not a
 * structural invalidation. */
bool validate_release_plan(const WorldState& state, const ReleasePlan& plan,
                           std::string* why);

/* A plan is production ready only when every item is passed (a sealed receipt
 * with a gate report) or explicitly retired with a receipt, no NODATA blocker
 * remains, and the plan itself validated. */
bool is_production_ready(const ReleasePlan& plan,
                         const std::vector<WorkItem>& queue, std::string* why);

/* The next production version. Returns the current stamped version when the
 * plan is not ready; a ready plan yields current+1 (v1 -> v2). */
uint32_t next_version(const WorldState& state, const ReleasePlan& plan,
                      const std::vector<WorkItem>& queue, std::string* why);

/* Stamps a ready plan as the next production version. Returns nullopt and a
 * typed reason when the plan is not ready; never invents a version. */
std::optional<ReleaseRecord> stamp_release(WorldState& state,
                                           const ReleasePlan& plan,
                                           const std::vector<WorkItem>& queue,
                                           std::string* why);

/* Canonical, deterministic JSON (sorted keys, item order preserved). */
std::string release_plan_to_json(const ReleasePlan& plan);
std::string release_record_to_json(const ReleaseRecord& record);

/* Optional AI deliberation seam.
 *
 * The Conductor has freedom to THINK: a deliberator may revise the
 * deterministic policy decision (another action, another work item, replan,
 * escalate, pause, propose an upgrade) using any bounded reasoning it likes.
 * It has no authority to CERTIFY: it cannot seal work, judge its own output,
 * or apply an upgrade - those stay with the verifier and the 4-leg gate.
 * Returning a decision with `NoData` keeps the policy decision. */
using Deliberator = std::function<MetaDecision(
    const WorldState&, const cyber::arch::MacroArchGraph*, const MetaDecision&)>;

/* Evidence envelope handed to the upgrade authority.
 *
 * Every field defaults to "not measured". A producer must set a field only
 * from a real observation: a zero is not evidence. The Conductor itself never
 * fills these - it only forwards the envelope it was given. */
struct UpgradeEvidence {
    std::string   patch_sha;
    std::string   staging_dir;
    bool          build_ok = false;
    bool          abi_ok = false;
    bool          replay_measured = false;
    std::uint32_t honeypots_passed = 0;
    std::uint32_t honeypot_fp = 0;
    double        mutation_kill_rate = 0.0;
    bool          tost_measured = false;
    double        rss_delta_mib = 0.0;
    double        csr_latency_delta_ms = 0.0;
    double        seal_overhead_delta_ms = 0.0;
};

struct UpgradeHandoffResult {
    bool        approved = false;
    std::string refusal_code;
    std::string detail;
};

/* Injected by the caller. The Conductor invokes it (from run_once, never from
 * the pure step()) only when the policy decision is ProposeUpgrade. */
using UpgradeHandoff = std::function<UpgradeHandoffResult(const UpgradeEvidence&)>;

/* Refines a SelfUpgradeController leg refusal with the first field that is
 * still at its "not measured" default. It never turns a refusal into an
 * approval, and an "OK" without TOST evidence becomes LEG4_TOST_NODATA. */
std::string refine_upgrade_refusal(const std::string& gate_code,
                                  const UpgradeEvidence& evidence);

/* What the executed cycle reported. `sealed` without a receipt is not a seal. */
struct MetaCycleOutcome {
    bool        sealed = false;
    std::string reason;
    std::string receipt_sha;
};

using CycleRunner = std::function<MetaCycleOutcome(const WorkItem&)>;

/* One plan-routing decision the Conductor applied to its goal set. Every field
 * is also written to the ledger as a `plan_decision` record, so a decision can
 * be audited after the fact: the level, how many concerns became child goals,
 * whether a prerequisite forces a replan, how many unification links the plan
 * declares, and the plan's own digest. `nodata` carries the typed absences
 * (a concern that could not be grounded, a truncated decomposition, ...) that
 * were recorded on the parent goal. */
struct GoalPlanStep {
    std::string              goal_id;
    std::string              level; /* Macro | Subsystem | Module | Task */
    std::size_t              children = 0;
    std::size_t              child_goals_created = 0;
    std::size_t              work_items_created = 0;
    bool                     replan_after = false;
    std::size_t              prerequisite_upgrades = 0;
    std::size_t              unification_links = 0;
    std::string              sha256;
    std::vector<std::string> nodata;
    /* Set when the goal was too large for one cycle and was decomposed into
     * atomic leaves; `leaves` is the accepted leaf count. */
    bool                     decomposed = false;
    std::size_t              leaves = 0;
    std::string              decomposition_sha;
    /* Deep engineering-design plan synthesized for this goal (design-only,
     * evidence-bound, persisted under <repo>/.cyber/design_plans/). The path
     * and digest ride the plan_decision ledger entry so the design artifact is
     * traceable to the goal and evidence it came from. */
    std::string              design_plan_id;
    std::string              design_plan_path;
    std::string              design_plan_sha256;
    std::size_t              design_sections = 0;
    std::size_t              design_requirements = 0;
    std::size_t              design_cutwires = 0;
    std::size_t              design_kill_gates = 0;
    std::size_t              design_lines = 0;
};

/* Bounds for the plan-router/decomposer integration. The defaults are the
 * production values; a test may tighten them to exercise typed truncation. */
struct GoalPlanningLimits {
    std::size_t max_goals = 128;
    /* A routed goal with more children than this is decomposed into leaves. */
    std::size_t decompose_threshold = 6;
    std::size_t decomposition_max_depth = 3;
    std::size_t decomposition_max_units = 48;
    std::size_t decomposition_max_branches = 8;
    /* Evidence roots for routing. Empty repo_root uses the oracle repo root;
     * empty source_roots uses include/cyber + src under it. */
    std::string              repo_root;
    std::vector<std::string> source_roots;
};

/* Durable goal store (SQLite). It owns only goal lifecycle state; the work
 * queue is reconstructed from the goals on load. Every save is a single
 * transaction, so a crash leaves the previous complete store, never a partial
 * one, and a goal is never lost. */
class GoalStore {
public:
    explicit GoalStore(std::string path);
    ~GoalStore();
    GoalStore(const GoalStore&) = delete;
    GoalStore& operator=(const GoalStore&) = delete;

    bool open(std::string* err = nullptr);
    bool close();
    bool is_empty(bool* empty, std::string* err = nullptr) const;

    /* Imports a goals.tsv: id, master_plane, owning_plan, target_file,
     * target_symbol, statement[, compile_cmd, test_cmd, bench_cmd]. When
     * `repo_root` is supplied, candidate symbols are derived per goal from its
     * target file before the store is written. */
    bool import_tsv(const std::string& tsv_path, std::string* err = nullptr,
                    const std::string& repo_root = {},
                    const std::string& workspace_db = {});

    /* Fills Goal::candidate_symbols for every active goal that has a target
     * file and no candidates yet (bounded <=16, deterministic). A target that
     * cannot be read leaves the list empty and records
     * Goal::candidate_nodata = NODATA:candidates:target-unreadable:<file>.
     * `nodata` (when non-null) receives one line per goal that could not be
     * populated. */
    static void populate_candidates(WorldState& state, const std::string& repo_root,
                                    const std::string& workspace_db,
                                    std::vector<std::string>* nodata = nullptr);

    /* Replaces state.goals and rebuilds a one-item queue per Active goal. */
    bool load(WorldState& state, std::string* err = nullptr) const;
    /* Mirrors every goal into the store in one transaction. */
    bool save(const WorldState& state, std::string* err = nullptr);

    const std::string& path() const noexcept { return path_; }

private:
    struct Impl;
    std::string path_;
    std::unique_ptr<Impl> impl_;
};

class MetaOrchestrator {
public:
    explicit MetaOrchestrator(std::string ledger_path = {},
                              UpgradeHandoff upgrade_handoff = {});

    /* Pure policy. Never mutates the world and never seals anything.
     *
     * With a MAG the decision also carries an FCE-selected working set around
     * the actionable WorkItem (and, for Dispatch/Retry, a bounded Focus
     * projection). A null graph reproduces the pre-MAG behaviour exactly:
     * context_ids stays empty. The token budget is a hard cap inside FCE. */
    MetaDecision step(const WorldState& state,
                      const cyber::arch::MacroArchGraph* mag = nullptr,
                      uint64_t context_token_budget = 800) const;

    /* Applies a runner outcome: attempts, state and failure counts.
     * A `sealed` outcome without a receipt is downgraded to FailedNodata.
     *
     * Closure on seal: a sealed outcome WITH a receipt (a) marks the item
     * Sealed, (b) retires the owning goal once every item under it is sealed,
     * storing the receipt on the goal, and (c) when a MAG is supplied, upgrades
     * the target node(s) evidence to Observed with the receipt as the evidence
     * reason. The MAG is owned mutably by the caller but exposed as const so
     * planning stays pure; committing evidence on a real receipt is the one
     * place this method writes through it. A seal with an empty receipt never
     * closes anything. */
    static void apply_outcome(WorldState& state, const std::string& work_id,
                              const MetaCycleOutcome& outcome,
                              const cyber::arch::MacroArchGraph* mag = nullptr);

    /* One turn of the meta loop: decide, optionally run, apply, record.
     * When the decision is ProposeUpgrade the injected handoff is invoked
     * with `upgrade_evidence`; its verdict is written to proposal_json.
     * `mag` and `context_token_budget` are forwarded to step().
     *
     * `ideation_seeds` is the invention-stack input harvested by the caller
     * (MAG gaps, plan register, corpus mechanisms, prompt themes). When it is
     * non-null, a Replan or all-parked NoData cycle runs invent()+unify() and
     * consumes the resulting ArchitectureDelta through apply_ideation_delta().
     * No I/O happens in step(): the seeds are already materialized, and the
     * delta is applied here (run_once), never in the pure policy. */
    MetaDecision run_once(WorldState& state, const CycleRunner& runner,
                          const UpgradeEvidence& upgrade_evidence = {},
                          const cyber::arch::MacroArchGraph* mag = nullptr,
                          uint64_t context_token_budget = 800,
                          const std::vector<cyber::invent::Seed>* ideation_seeds = nullptr,
                          const std::vector<std::string>* ideation_plan_signatures = nullptr,
                          const DiscoveryRequest* discovery = nullptr);

    void set_upgrade_handoff(UpgradeHandoff handoff);

    /* Durable planning-context sources.  When any source is supplied, every
     * planning cycle assembles a bounded, provenance-tagged context and records
     * its ids on the decision.  Missing sources become typed NODATA. */
    void set_context_sources(ContextSourceConfig sources);
    ContextAssembly assemble_context(const Goal& goal) const;

    /* Model-escalation queue: when enabled, work that exhausts its local
     * repair/attempt budget (or is parked/retired for synthesis-quality
     * refusal) is queued for the next strictly-better model in the catalog
     * instead of being silently abandoned. The persistent queue is loaded on
     * configuration and applied to matching WorkItems at the start of every
     * run_once, restoring overrides across restarts. Returns false with a
     * typed NODATA error when the catalog or queue cannot be loaded; the
     * legacy (no-escalation) policy is kept in that case. */
    bool set_escalation_config(EscalationConfig config, std::string* err = nullptr);
    const EscalationConfig& escalation_config() const noexcept {
        return escalation_config_;
    }
    const std::vector<EscalationEntry>& escalations() const noexcept {
        return escalation_entries_;
    }
    /* Applies pending/claimed/exhausted entries from the persistent queue to
     * the matching WorkItems. Returns human-readable transition notes (each
     * also appended to the ledger). */
    std::vector<std::string> apply_model_escalations(WorldState& state);

    /* Bound on the FCE working set (graph items) selected per decision.
     * Defaults to 64; 0 falls back to the default. */
    void set_context_max_items(std::size_t items);

    /* Opt-in: route the release plan through the conductor DAG instead of the
     * single-item dispatch switch.  Default off keeps the existing behaviour. */
    void set_conductor_dag(bool enabled, std::string state_db,
                           ConductorDagLimits limits = {});

    /* Opt-in target validation root. When non-empty, relative target files are
     * resolved against this root and must exist as regular files for plan
     * compilation, goal audit/amendment and MAG goal mining. Empty preserves
     * the legacy cwd-relative checks. */
    void set_target_validation_root(std::string root);

    /* Queue one free-form conductor node for the next conductor run. The
     * queue is consumed once, so a relaunch does not replay it. Act nodes run
     * through the injected FreedomEnvelope, never directly. */
    void enqueue_conductor_node(ConductorNodeSpec node);

    /* Convenience wrapper for a single governed action node. */
    void enqueue_conductor_action(std::string action_kind, std::string target,
                                  std::string payload = {}, std::string cwd = {});

    /* Run a standalone DAG of conductor nodes. Act nodes execute through the
     * FreedomEnvelope; every other kind is a typed NODATA here (this entry
     * point has no world state). Returns the full DAG receipt. */
    ConductorDagResult run_conductor_actions(const std::vector<ConductorNodeSpec>& nodes,
                                             ConductorDagLimits limits = {});

    /* Options used when ranking a goal's candidate symbols with the target
     * oracle. The default is repo_root ".". */
    void set_oracle_options(cyber::oracle::OracleOptions options);

    /* Exploration coefficient for head selection. exploration == 0 (the
     * default) is the cut-wire: exact legacy greedy selection. */
    void set_bandit_config(BanditConfig config);
    const BanditConfig& bandit_config() const noexcept { return bandit_config_; }

    /* Homeostatic controller configuration. The default is enabled with its
     * baseline rebased on the live knobs, so the first step is relative to
     * today's behaviour. Setting a config also resets the controller history. */
    void set_homeostasis_config(cyber::control::HomeostasisConfig config);
    const cyber::control::HomeostasisConfig& homeostasis_config() const noexcept {
        return homeostasis_config_;
    }
    /* The knobs currently in force (written by the last cycle's step). */
    const HomeostasisKnobs& homeostasis_knobs() const noexcept { return homeostasis_knobs_; }
    /* Whether the active sampling provider honours a temperature knob. SubQ
     * fixes temperature at 1, so a SubQ-backed cycle sets this false and the
     * receipt records NODATA:not-applicable:temperature-fixed-at-1 instead of
     * pretending the temperature knob applied. Default true (local LM Studio). */
    void set_homeostasis_temperature_applicable(bool applicable) noexcept {
        homeostasis_temperature_applicable_ = applicable;
    }
    bool homeostasis_temperature_applicable() const noexcept {
        return homeostasis_temperature_applicable_;
    }
    /* The last cycle's typed decision, including its signals and receipt. */
    const std::optional<HomeostasisCycleRecord>& last_homeostasis() const noexcept {
        return last_homeostasis_;
    }
    /* Legacy JSONL sidecar. Defaults to <ledger_path>.homeostasis.jsonl beside
     * the control ledger; empty ledger_path means no durable file (typed).
     * When a frontier WAL is attached the sidecar is READ-ONLY: it is imported
     * once into `homeostasis_ticks` and never appended to again (Plan 35
     * REQ-35-20, single-writer authority). Without a WAL it remains the
     * durable fallback so a standalone orchestrator still receipts its steps. */
    void set_homeostasis_ledger_path(std::string path);
    const std::string& homeostasis_ledger_path() const noexcept {
        return homeostasis_ledger_path_;
    }
    std::size_t homeostasis_receipts() const noexcept { return homeostasis_receipts_; }
    /* Code HEAD recorded with each receipt. Empty => the typed absence is
     * recorded instead of a synthesized hash. */
    void set_head_sha(std::string head_sha) { head_sha_ = std::move(head_sha); }
    const std::string& head_sha() const noexcept { return head_sha_; }

    /* Optional companion frontier.db WAL store (Plan 32-39). When attached,
     * govern_homeostasis() persists HomeostasisSnapshot rows into
     * `homeostasis_ticks` and preset bandit state into `preset_bandit_state`. */
    void set_frontier_wal(cyber::storage::FrontierWalStore* wal) noexcept {
        frontier_wal_ = wal;
    }
    cyber::storage::FrontierWalStore* frontier_wal() const noexcept { return frontier_wal_; }
    cyber::control::HomeostaticGovernor& homeostatic_governor() noexcept { return governor_; }
    const cyber::control::HomeostaticGovernor& homeostatic_governor() const noexcept {
        return governor_;
    }

    /* Runs the bottleneck-first discovery phase for one goal and records its
     * receipt in the ledger. Returns a plan revision only when a tournament
     * winner beats the baseline by min_improvement; otherwise the typed reason
     * is in selection_nodata and revision stays empty. Taste ranks hypotheses
     * but never promotes an unmeasured result. */
    DiscoveryResult discover(const DiscoveryRequest& request);

    /* Grants the Conductor deliberation latitude without granting authority.
     * The deliberator runs inside step() after the deterministic policy and
     * before context selection / planning. Empty = pure policy. */
    void set_deliberator(Deliberator deliberator);

    /* Governed actuation seam. The Conductor never touches the world directly:
     * every side effect goes through the injected FreedomEnvelope, which owns
     * the policy, the approval hook and the audit ledger. A null actuator is a
     * typed NoData, never an implicit fallback to an unguarded path. */
    void set_actuator(cyber::free::FreedomEnvelope* actuator);
    /* Shared engineering substrate. When set, conductor Pipeline/Act nodes are
     * submitted into the pool (which owns its own concurrency and DAG
     * dependencies) instead of running inline; world-state mutation still
     * happens on the conductor thread after the task completes. */
    void set_engineering_pool(cyber::control::EngineeringPool* pool);
    cyber::free::ActionResult act(cyber::free::ActionRequest request);

    /* Turns a validated architecture proposal into new Pending work items.
     * Each goal expands at most kMaxExpansions times, so planning cannot grow
     * the queue without bound. Returns the number of items appended. */
    size_t expand_from_architecture(WorldState& state, const cyber::arch::MacroArchGraph& mag);

    /* Plan-router expansion of the goal set. For every active, unparked goal
     * with expansion budget left, asks cyber::plan::route() how much plan the
     * goal deserves, using the configured evidence sources (workspace index,
     * project memory, session bus, universal memory, source roots, capability
     * manifest). A Macro/Subsystem decision becomes child goals (acceptance,
     * proof bar and integration paths carried in success_criteria) plus their
     * queued work; a child that could not be grounded is recorded on the
     * parent's plan_nodata, never dropped. A goal too large for one cycle is
     * additionally decomposed with cyber::decomp::decompose() and its atomic
     * leaves become separate work items with dependency edges. Every decision
     * is appended to the ledger (level, children, replan_after, prerequisites,
     * unification links, sha). Returns one GoalPlanStep per routed goal.
     *
     * Runs only after set_context_sources() has supplied the Conductor's
     * durable planning sources, so the evidence is real, not fabricated. */
    std::vector<GoalPlanStep> expand_goal_plans(WorldState& state);

    /* Synthesizes and persists a deep, evidence-bound engineering design plan
     * for every active, unparked goal in `state`, independent of whether this
     * cycle routes a Replan. Each newly written or changed plan is recorded as
     * a top-level "design_plan" ledger entry carrying goal_id, path and SHA.
     * Cached by goal fields plus target-file size/mtime so repeated cycles do
     * not redo unchanged work. Returns the number of plans written this call. */
    std::size_t synthesize_goal_design_plans(WorldState& state);

    /* Tightens or widens the bounds used by expand_goal_plans(). */
    void set_goal_planning_limits(GoalPlanningLimits limits);

    /* Ideates new goals from architecture gaps: a Requirement with no
     * Implements/Evidences edge, a Contradicts endpoint, an unwired Capability,
     * or a NoData node that names a file/symbol. Deterministic (MAG node id
     * order), deduplicated against existing goals and work signatures, and
     * capped per cycle and in total. Returns the ids created. This mutates the
     * world, so it is called from run_once - never from step(). */
    std::vector<std::string> mine_goals_from_mag(
        WorldState& state, const cyber::arch::MacroArchGraph& mag,
        std::vector<std::string>* notes = nullptr);

    /* Append-only durable record. Returns the sequence number. */
    uint64_t record(const MetaDecision& decision, const std::string& receipt_sha,
                    const std::string& goal_id = {});

    /* Re-reads the ledger file (or the in-memory copy) and validates that it is
     * a contiguous, parseable decision sequence. */
    bool replay(std::vector<std::string>* lines = nullptr) const;

    const std::vector<std::string>& ledger() const noexcept { return ledger_; }

    /* Audits the active goal set, deterministically ordered by (goal id,
     * class). Filesystem existence of a target is checked under repo_root
     * (allowed here, never in step()). */
    std::vector<GoalAuditFinding> audit_goals(
        const WorldState& state, const cyber::arch::MacroArchGraph* mag,
        const std::string& repo_root) const;

    /* Applies one amendment through the invariant gate. Refuses a sealed goal,
     * a target that does not exist, a duplicate signature, or an amendment that
     * would clear tooling. On success increments the goal version and appends
     * a receipt-shaped ledger entry carrying prev_* provenance. */
    bool apply_amendment(WorldState& state, const GoalAmendment& amendment,
                         std::string* why);

    /* Derives bounded, deduped amendments from audit findings, MAG gaps and
     * the optional AmendmentSource seam. It only proposes: every proposal
     * still goes through apply_amendment(). */
    std::vector<GoalAmendment> generate_amendments(
        const WorldState& state, const cyber::arch::MacroArchGraph* mag,
        const std::string& repo_root, size_t cap = 3) const;

    /* Consumes a unified architecture delta from the invention stack. Applies
     * at most two items per call, in delta order, deduplicated by target
     * signature against existing goals, queued work and earlier items of the
     * same delta. An item is applied ONLY when it carries a non-empty
     * acceptance test: it becomes an "add" amendment through
     * apply_amendment() (the same invariant gate), with the delta SHA,
     * candidate id, operator, scale and acceptance test recorded as evidence.
     * Returns the created goal ids and appends a human-readable note per
     * applied or rejected item (`ideated_delta=<sha> item=<id> scale=<s>`).
     * This mutates the world; it is called from run_once, never from step(). */
    std::vector<std::string> apply_ideation_delta(
        WorldState& state, const cyber::invent::ArchitectureDelta& delta,
        std::string* note);

    void set_amendment_source(AmendmentSource source);

    static bool is_retryable_reason(const std::string& reason);

    /* Parses a requirement id (e.g. "REQ-A01-01") out of a work id that
     * encodes one (e.g. "wi-goal:...-req:01:REQ-A01-01"). Returns empty when
     * the work id carries no requirement. Deterministic, no allocation beyond
     * the returned substring. */
    static std::string requirement_from_work_id(const std::string& work_id);

    /* Stable key for a failure reason: drops trailing diagnostics such as
     * " [hole=1 ttc=0]" so repeats of the same failure accumulate. */
    static std::string failure_class(const std::string& reason);

private:
    /* step() with a work id excluded from queue-head selection. Used by
     * run_once to move on after a cycle exception instead of re-picking the
     * item that just failed. Keeps step() pure: no state is mutated. */
    MetaDecision step_impl(const WorldState& state,
                           const cyber::arch::MacroArchGraph* mag,
                           uint64_t context_token_budget,
                           const std::string& exclude_work_id) const;

    /* Parks every exhausted goal. Returns the ids parked by this call so the
     * caller can record them in the ledger reason. Never expands a parked
     * goal and never unparks one. */
    std::vector<std::string> park_exhausted_goals(
        WorldState& state, const cyber::arch::MacroArchGraph* mag);

    /* Executes one Act node through the FreedomEnvelope. Never touches world
     * state, so it is safe to run outside the conductor's state mutex. */
    ConductorNodeOutcome execute_conductor_act(const ConductorNodeSpec& node);

    /* Measures one finished cycle, runs exactly one control step and applies
     * the bounded result. Always returns a typed record; the ledger write is
     * best-effort and its failure is recorded as NODATA, never swallowed. */
    HomeostasisCycleRecord govern_homeostasis(
        const WorldState& state, const MetaDecision& decision,
        const cyber::arch::MacroArchGraph* mag,
        std::size_t attempted, std::size_t failed);

    /* Appends a payload (without the seq/braces envelope) as one ledger line.
     * Returns the sequence number. */
    uint64_t append_ledger_line(const std::string& payload);

    /* One-time import of the legacy `.homeostasis.jsonl` sidecar into the
     * attached frontier WAL. Reads `homeostasis_ledger_path_` (never the meta
     * decision ledger), validates every row before writing, and is idempotent:
     * the marker `homeostasis_legacy_import` in `preset_bandit_state` records
     * the source digest, so a later edit or forgery of the sidecar can never
     * re-enter the authoritative store. Returns a typed status:
     * "imported:<n>", "skipped:already-imported", "NODATA:no-legacy-sidecar",
     * "NODATA:no-wal", "NODATA:legacy-sidecar-tampered:<line>" or a typed
     * failure. */
    std::string import_legacy_homeostasis_jsonl(int64_t ts_ns);

    std::string              ledger_path_;
    std::vector<std::string> ledger_;
    uint64_t                 seq_ = 0;
    UpgradeHandoff           upgrade_handoff_;
    Deliberator              deliberator_;
    AmendmentSource          amendment_source_;
    cyber::free::FreedomEnvelope* actuator_ = nullptr;
    cyber::control::EngineeringPool* engineering_pool_ = nullptr;
    ContextSourceConfig     context_sources_;
    bool                     context_sources_set_ = false;
    std::size_t              context_max_items_ = 64;
    bool                     conductor_enabled_ = false;
    std::string              conductor_state_db_;
    ConductorDagLimits       conductor_limits_;
    std::string              target_validation_root_;
    std::vector<ConductorNodeSpec> conductor_extra_nodes_;
    cyber::oracle::OracleOptions oracle_options_;
    BanditConfig             bandit_config_;
    OracleResolutionCache    oracle_cache_;
    GoalPlanningLimits       goal_planning_limits_;
    /* goal id -> signature of the last synthesized deep design plan. */
    std::map<std::string, std::string> design_plan_signatures_;
    cyber::control::HomeostasisConfig     homeostasis_config_;
    cyber::control::HomeostasisController homeostasis_;
    HomeostasisKnobs                      homeostasis_knobs_;
    bool                                  homeostasis_temperature_applicable_ = true;
    std::optional<HomeostasisCycleRecord>  last_homeostasis_;
    std::string                           homeostasis_ledger_path_;
    std::string                           head_sha_;
    std::size_t                           homeostasis_receipts_ = 0;
    cyber::storage::FrontierWalStore*     frontier_wal_ = nullptr;
    cyber::control::HomeostaticGovernor   governor_;
    /* Model escalation state. The catalog is loaded once at configuration
     * time; the queue is persisted after every transition. */
    EscalationConfig              escalation_config_;
    std::vector<CatalogModel>     escalation_catalog_;
    std::vector<EscalationEntry>  escalation_entries_;
    bool                          escalation_io_ok_ = false;
    std::string                   escalation_io_nodata_;
    bool try_escalate_decision(WorldState& state, MetaDecision& d,
                               std::string* goal_id_out = nullptr);
    bool persist_escalations();
};

/* Turns a gate rejection into the concrete next instruction for the model.
 * Empty when the reason carries no actionable class. */
std::string repair_directive_for_reason(const std::string& reason);

} // namespace cyber::meta
