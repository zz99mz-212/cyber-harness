#pragma once

/* ============================================================================
 * Bounded divergent-search tournament (cyber::tour)
 *
 * The single greedy plan -> edit -> test loop is replaced by a tournament:
 * several orthogonal hypotheses are prototyped in isolated sandboxes and
 * pitted against hard measurements, then a Pareto selection is made with a
 * SHA-bound receipt.
 *
 * Honesty rules:
 *   - a prototype that fails or times out is recorded as NODATA, never as 0;
 *   - a winner requires min_improvement over the baseline, otherwise there is
 *     no winner (NODATA:no-improvement) -- the least-bad is never a "win";
 *   - the receipt covers hypotheses + measured results, not wall-clock noise.
 *
 * Isolation: two prototype paths exist and neither calls fork().
 *   - an in-process closure (PrototypeSpec::build_and_measure) runs on a
 *     pinned worker thread; a hung closure is cancelled with a bounded grace
 *     and then reported as a typed NODATA (a thread cannot be SIGKILLed);
 *   - an external prototype runs through posix_spawnp inside a Landlock
 *     domain, optionally in a U01 shadow worktree, in its own process group,
 *     and is SIGKILLed (whole group) on per-prototype timeout or deadline.
 * The caller's build_and_measure function must be thread-safe: it may run
 * concurrently with other prototypes. No shared mutable state survives.
 * ========================================================================== */

#include "cyber/experiment_receipt.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::tour {

/* ---- evidence grades ----------------------------------------------------
 * Ordered provenance for the MAP-Elites archive. Only a strict outranking may
 * replace an occupant: PROVED_RESTRICTED > MEASURED_CANDIDATE > MODEL > NODATA.
 * Equal grades never dominate, however much better the fitness is. */
enum class EvidenceGrade : std::uint8_t {
    Nodata = 0,            /* absence of evidence (never a zero) */
    Model = 1,             /* modelled / predicted, not measured */
    MeasuredCandidate = 2, /* measured, not independently proved */
    ProvedRestricted = 3,  /* proved on a named, restricted domain */
};

const char* evidence_grade_name(EvidenceGrade grade) noexcept;

/* Strict dominance: true only when `a` outranks `b`. Equal grades are false. */
bool evidence_grade_dominates(EvidenceGrade a, EvidenceGrade b) noexcept;

/* One MAP-Elites occupant: a behaviour cell and the best evidence that reached
 * it. `fitness` is recorded for provenance but is NEVER the replacement rule
 * across equal grades. */
struct ArchiveCandidate {
    std::string   id;
    std::string   cell;    // behaviour descriptor (MAP-Elites cell key)
    EvidenceGrade grade = EvidenceGrade::Nodata;
    double        fitness = 0.0; // maximize; informational only
    std::string   artifact_sha;
};

/* MAP-Elites archive: exactly one occupant per cell. offer() replaces the
 * occupant only on strict evidence-grade dominance; an equal (or lower) grade
 * is rejected. A NODATA candidate may fill an EMPTY cell (a recorded dead end)
 * but can never displace anything. */
class MapElitesArchive {
public:
    bool offer(ArchiveCandidate candidate);
    std::optional<ArchiveCandidate> occupant(std::string_view cell) const;
    std::size_t                     size() const { return cells_.size(); }
    /* Occupants in ascending cell order (deterministic). */
    std::vector<ArchiveCandidate> cells() const;

private:
    std::map<std::string, ArchiveCandidate, std::less<>> cells_;
};

/* Typed provenance of a prototype. It replaces the free-form
 * Hypothesis::source string as the authority; the legacy string is still
 * honoured (and default-populated from the typed fields) for old callers. */
enum class HypothesisSource : std::uint8_t {
    Unspecified = 0, // infer from `spawn` / legacy `source` / the callback
    Callback,        // in-process build_and_measure closure
    Process,         // external process in a plain working directory
    Worktree,        // external process in a U01 shadow git worktree
};

/* Structured, shell-free description of an external prototype. When `repo`
 * and `task_id` are both set the prototype runs inside a U01 shadow worktree
 * of that repository; otherwise it runs in `cwd` (default "."). `argv[0]` is
 * resolved on PATH by posix_spawnp. */
struct SpawnSpec {
    std::string              repo;    // worktree: repository root
    std::string              task_id; // worktree: U01 task id
    std::vector<std::string> argv;    // shell-free command line
    std::uint64_t            timeout_ms = 0; // 0 = TournamentConfig::prototype_timeout_ns
    std::string              cwd;    // plain process directory when repo/task_id are empty
};

struct Hypothesis {
    std::string id;        // stable ordering / receipt identity
    std::string thesis;    // what we believe
    /* Legacy free-form fields. Still honoured when `spawn` is unset. When
     * `spawn` is set they are default-populated from it (only if empty), so
     * existing readers and receipt_sha256() keep working unchanged. */
    std::string mechanism; // how the prototype tests it
    std::string source;    // provenance of the idea
    double      prior = 0.5;
    HypothesisSource        origin = HypothesisSource::Unspecified;
    std::optional<SpawnSpec> spawn; // explicit structured spawn (preferred)
    /* Lineage: the hypothesis this one extends, empty for a root. Set by
     * Tournament::extend(); the parent is never removed. */
    std::string parent_id;
    /* MAP-Elites behaviour descriptor for the archive. Empty means the
     * hypothesis id is the cell. Two hypotheses with the same cell compete
     * for one archive slot; the best-graded one is retained. */
    std::string cell;
    /* Pre-registered kill line on relative improvement over the baseline.
     * NaN (the default) means no kill line was registered. A finite value is
     * fixed before the run and recorded in the receipt. */
    double kill_line = std::numeric_limits<double>::quiet_NaN();
};

struct PrototypeResult {
    bool        ok = false;
    double      primary_metric = 0;   // maximize
    double      secondary_metric = 0;  // minimize (e.g. memory)
    double      secondary_metric2 = 0; // minimize (e.g. latency)
    uint64_t    wall_ms = 0;
    std::string artifact_sha;
    std::string nodata; // typed absence, e.g. NODATA:timeout
    /* Paired primary-metric samples, one per replicate, in acquisition order.
     * Empty means a single point measurement (the legacy selection path). */
    std::vector<double> replicates;
    /* Provenance for the archive. A failed result is always Nodata. */
    EvidenceGrade grade = EvidenceGrade::MeasuredCandidate;
    /* Set by the tournament after the run when the arm's relative improvement
     * fell below its pre-registered kill line. A killed arm is still measured;
     * the flag and reason are recorded, never silently dropped. */
    bool        killed = false;
    std::string kill_reason;

    EvidenceGrade effective_grade() const noexcept {
        return ok ? grade : EvidenceGrade::Nodata;
    }
};

struct PrototypeSpec {
    Hypothesis                     hyp;
    std::function<PrototypeResult()> build_and_measure; // runs in an isolated sandbox
};

/* ---- minimum-improvement policy -----------------------------------------
 * The 2% relative bar the tournament uses to declare a winner is a
 * documented heuristic, NOT a measured smallest-effect-of-interest.  This
 * type carries its provenance so a selection can never present the heuristic
 * as calibrated evidence:
 *
 *   MODEL:...       the historical 0.02 default; no measured SESOI
 *   CALIBRATED:...  measured (e.g. paired MDE) and bound to a sealed
 *                   calibration receipt SHA
 *   OPERATOR:...    an operator-chosen value with a stated rationale
 *   NODATA:...      no specified bar; a selection must refuse
 *
 * A tournament configured with require_calibrated_min_improvement refuses to
 * emit a winner unless the policy is CALIBRATED with a receipt SHA. */
inline constexpr double kModelDefaultMinImprovement = 0.02;

enum class MinImprovementSource : std::uint8_t {
    Unspecified = 0,  /* no typed bar: NODATA, never a silent 0.02 */
    ModelDefault,     /* documented heuristic; not a measured SESOI */
    Calibrated,       /* measured and receipt-bound */
    OperatorExplicit, /* operator value + rationale */
};

const char* min_improvement_source_name(MinImprovementSource source) noexcept;

struct MinImprovementPolicy {
    MinImprovementSource source = MinImprovementSource::ModelDefault;
    double      value = kModelDefaultMinImprovement;
    std::string justification;      /* short rationale (typed prefix) */
    std::string calibration_sha256; /* Calibrated only: sealed receipt payload */

    static MinImprovementPolicy model_default();
    static MinImprovementPolicy unspecified();
    static MinImprovementPolicy operator_explicit(double value,
                                                  std::string justification);
    static MinImprovementPolicy calibrated(double value,
                                          std::string calibration_sha256,
                                          std::string justification);

    /* A measured policy is CALIBRATED *and* carries a receipt SHA. */
    bool measured() const noexcept {
        return source == MinImprovementSource::Calibrated &&
               calibration_sha256.size() == 64;
    }
    /* Typed token for a receipt: "MODEL:...", "CALIBRATED:...",
     * "OPERATOR:..." or "NODATA:min-improvement-unspecified". */
    std::string describe() const;
};

struct TournamentConfig {
    size_t   max_hypotheses = 6;
    size_t   max_parallel = 2;
    uint64_t deadline_ns = 0;             // budget from run() start; 0 = no deadline
    double   min_improvement = kModelDefaultMinImprovement; // relative bar == the MDE
    /* Typed provenance of min_improvement.  The default is explicitly MODEL,
     * never presented as a measured SESOI. */
    MinImprovementPolicy min_improvement_policy = MinImprovementPolicy::model_default();
    /* When true, winner() refuses (NODATA:min-improvement-uncalibrated) unless
     * min_improvement_policy is CALIBRATED with a receipt SHA. */
    bool     require_calibrated_min_improvement = false;
    uint64_t prototype_timeout_ns = 0;    // per-prototype wall budget; 0 = none
    double   alpha = 0.05;                // TOST / Holm family significance level
    size_t   min_pairs = 2;               // paired replicates needed to engage TOST
    /* Turnover policy (Plan 29 retire/turnover).  The default is the documented
     * conservative policy; RetireCondition::disabled() is the cut-wire that
     * reproduces the pre-retirement behaviour exactly. */
    cyber::experiment::RetireCondition retire;
};

/* Paired evidence of one branch against the baseline, in relative units:
 *   r_i = (candidate_i - baseline_i) / max(|baseline_i|, 1e-12)
 * (primary metric is maximize; secondary metrics are not part of the test).
 * `p_value` is the one-sided superiority p for H0: mean(r) <= 0.
 * `p_tost` is the equivalence p against the [-mde, +mde] margin (computed from
 * the same paired-t interval; it is reported, not used to select, because
 * equivalence alone is satisfied by a no-op). `ci_lo`/`ci_hi` are the paired-t
 * (1 - 2*alpha) interval; `ci_lo > 0` is the "CI clear of 0" requirement. */
struct PairedTost {
    std::size_t pairs = 0;
    double      mean_delta = 0.0;
    double      sd = 0.0;
    double      se = 0.0;
    double      ci_lo = 0.0;
    double      ci_hi = 0.0;
    double      p_value = 1.0;
    double      p_tost = 1.0;
    double      p_holm = 1.0;
    double      detected_mde = 0.0; // paired MDE at 80% power for these samples
    bool        powered = false;   // the design can detect the configured MDE
    bool        accepted = false;
    /* "PASS" | "FAIL:<reason>" | "NODATA:<reason>" */
    std::string verdict = "NODATA:no-measurement";
};

/* Paired relative TOST / superiority evidence. Both arrays must hold `n`
 * matched samples with n >= 2. Malformed input is a typed NODATA, never a
 * fabricated pass. */
PairedTost paired_tost(const double* baseline, const double* candidate,
                       std::size_t n, double mde, double alpha = 0.05);

/* Holm-Bonferroni step-down over PairedTost::p_value for the whole family.
 * Sets p_holm, then accepted = (verdict is not NODATA) && powered && pairs >= 2
 * && mean_delta >= mde && ci_lo > 0 && p_holm < alpha. A tied or regressed arm
 * is never accepted. */
void holm_adjust_tost(std::vector<PairedTost>& family, double mde,
                      double alpha = 0.05);

class Tournament {
public:
    explicit Tournament(TournamentConfig cfg);

    /* Register a hypothesis. Returns false at capacity or on duplicate id. */
    bool add(Hypothesis h);

    /* Extend a registered parent with a child hypothesis: the parent is kept
     * (never replaced) and the child records parent_id lineage. The child id
     * must be new and non-empty; a child that already names a different
     * parent is refused. Returns false on any of those, or at capacity. */
    bool extend(std::string_view parent_id, Hypothesis child);

    /* Root..id ancestry following parent_id (empty when id is unknown). */
    std::vector<std::string> lineage(std::string_view id) const;

    /* Registered hypothesis ids, in registration order. */
    std::vector<std::string> hypothesis_ids() const;

    /* Round-robin revisit: the registered hypothesis with the fewest
     * cumulative trials, ties broken by id. Archived losers stay registered,
     * so a later round can always revisit them. Retired hypotheses are skipped
     * unless include_retired is set (the explicit revisit). nullopt when no
     * active hypothesis remains. */
    std::optional<std::string> next_candidate() const;
    std::optional<std::string> next_candidate(bool include_retired) const;

    /* Turnover view.  A hypothesis retires when the configured
     * RetireCondition holds; it stays registered and archived (queryable),
     * it is only removed from default re-selection. */
    bool is_retired(std::string_view id) const;
    std::string retire_reason(std::string_view id) const;
    std::vector<std::string> retired_ids() const;
    std::vector<std::string> active_ids() const;
    const cyber::experiment::RetireCondition& retire_condition() const {
        return cfg_.retire;
    }

    /* Cumulative trials per hypothesis id across every run() of this object. */
    std::size_t trial_count(std::string_view id) const;

    /* Ids killed at their pre-registered kill line in the last run, ascending. */
    const std::vector<std::string>& killed() const { return killed_; }

    /* Execute the specs (bounded by max_hypotheses, ordered by hypothesis id)
     * and return results in that same deterministic order. The first
     * successfully measured result is the baseline for improvement checks. */
    std::vector<PrototypeResult> run(const std::vector<PrototypeSpec>& specs);

    /* Indices into run()'s result vector that are non-dominated on
     * (primary maximize, secondary minimize, secondary2 minimize). Failed or
     * NODATA results are excluded. Ascending index order. */
    std::vector<size_t> pareto_front() const;

    /* Front member with the best primary metric, subject to
     * min_improvement over the baseline. nullopt on no improvement; the
     * typed reason is then available via selection_nodata(). */
    std::optional<size_t> winner() const;
    const std::string&    selection_nodata() const;

    /* Effective typed provenance of the selection bar (see
     * MinImprovementPolicy).  Never empty. */
    const MinImprovementPolicy& min_improvement_policy() const {
        return cfg_.min_improvement_policy;
    }

    /* Paired TOST evidence from the last winner() call, aligned with results().
     * Empty unless the baseline carried >= min_pairs paired replicates. */
    const std::vector<PairedTost>& selection_evidence() const { return selection_evidence_; }

    /* MAP-Elites archive owned by this tournament (see MapElitesArchive). */
    MapElitesArchive&       archive() { return archive_; }
    const MapElitesArchive& archive() const { return archive_; }

    /* SHA-256 over the canonical hypothesis+result text. Deterministic for
     * equal inputs and equal measurements (wall_ms excluded). */
    std::string receipt_sha256() const;

    /* Unified experiment receipt for this run, derived from the registered
     * design and the measured results.  It is carried beside receipt_sha256()
     * and never changes the tournament content address.  A field the
     * tournament genuinely lacks (seeds, retire condition) is a typed
     * NODATA, never a fabricated value. */
    cyber::experiment::ExperimentReceipt experiment_receipt() const;

    const std::vector<PrototypeResult>& results() const { return results_; }
    size_t peak_parallel() const { return peak_parallel_; }

private:
    TournamentConfig              cfg_;
    /* add() may race run(): the registry is only ever touched under this
     * mutex, and run() works from a snapshot taken at its start. */
    mutable std::mutex            hypotheses_mu_;
    std::vector<Hypothesis>       hypotheses_; // guarded by hypotheses_mu_
    std::vector<PrototypeSpec>    specs_;
    std::vector<PrototypeResult>  results_;
    mutable std::string           selection_nodata_;
    mutable std::vector<PairedTost> selection_evidence_;
    MapElitesArchive              archive_;
    /* Cumulative trials per id: drives the round-robin revisit order. */
    std::map<std::string, std::size_t, std::less<>> trial_counts_;
    /* Turnover state per hypothesis id (guarded by hypotheses_mu_). */
    std::map<std::string, cyber::experiment::RetireState, std::less<>>
        retire_states_;
    std::vector<std::string>      killed_;
    size_t                        peak_parallel_ = 0;
};

/* ---- harness2 blind anonymization & strict grading ---------------------- */

struct BlindAssignment {
    std::string candidate_id;
    std::string blind_id; /* "A".."Z", then "AA".."ZZ" if > 26 */
    std::string sort_key; /* sha256_hex(seed + "\x1f" + candidate_id) */
};

/* Deterministic SHA-seeded candidate anonymization. Permuting `candidate_ids`
 * yields the exact same candidate_id -> blind_id mapping. Returned in
 * ascending blind-slot order (A, B, C, ...). */
std::vector<BlindAssignment> assign_blind_ids(
    const std::vector<std::string>& candidate_ids,
    std::string_view seed);

/* Strict pass-rate grade. Returns std::nullopt (NODATA) when total <= 0,
 * passed < 0, or passed > total. Never coerces missing grades to 0.0. */
std::optional<double> has_grade(std::int64_t passed, std::int64_t total) noexcept;

/* ---- Propose-Probe-Compose (INV / DOM) candidate pairing ---------------- */

enum class PairRelation : std::uint8_t {
    Invariant = 0, /* INV: preserves shared contract/metric without regression */
    Dominates,     /* DOM: first strictly beats second on measured objectives */
    Dominated,     /* second strictly beats first */
    Incomparable   /* Pareto trade-off */
};

const char* pair_relation_name(PairRelation rel) noexcept;

struct CandidateProbe {
    std::string id;
    bool        ok = false;
    double      primary_metric = 0.0;
    double      secondary_metric = 0.0;
    std::string invariant_signature;
};

struct CandidatePair {
    std::string  first_id;
    std::string  second_id;
    PairRelation relation = PairRelation::Incomparable;
    std::string  commit_order_first;
    std::string  commit_order_second;
    std::string  pair_sha256;
};

CandidatePair classify_candidate_pair(const CandidateProbe& a,
                                      const CandidateProbe& b);

std::vector<CandidatePair> compose_propose_probe_pairs(
    const std::vector<CandidateProbe>& probes);

/* ---- dual-denominator honest failure analytics -------------------------- */

enum class TerminalClass : std::uint8_t {
    Sealed = 0,
    GenuineFailure,
    CandidateLostTournament,
    RetryInProgress,
    ReapedByRestart,
    NoPrimaryTestBlocked
};

const char* terminal_class_name(TerminalClass cls) noexcept;
std::optional<TerminalClass> parse_terminal_class(std::string_view name) noexcept;
bool is_neutral_terminal_class(TerminalClass cls) noexcept;

struct DualDenominatorStats {
    std::size_t           sealed = 0;
    std::size_t           genuine_failure = 0;
    std::size_t           neutral_lost_tournament = 0;
    std::size_t           neutral_retry_in_progress = 0;
    std::size_t           neutral_reaped_by_restart = 0;
    std::size_t           neutral_no_primary_test_blocked = 0;
    std::size_t           all_terminal = 0;
    std::optional<double> raw_rate;              /* sealed / all_terminal */
    std::optional<double> quality_adjusted_rate; /* sealed / (sealed + genuine_failure) */
    std::string           nodata_reason;
};

DualDenominatorStats compute_dual_denominator_stats(
    const std::vector<TerminalClass>& outcomes);

/* ---- telemetry-driven dynamic steering brief-change gate ---------------- */

struct SteeringBriefCheck {
    bool        ok = false;
    std::string code;   /* "OK" | "CW_STEERING_STALE" | "NODATA:brief-sha-absent" */
    std::string detail;
};

SteeringBriefCheck verify_brief_mutated(std::string_view before_sha,
                                        std::string_view after_sha);

} // namespace cyber::tour
