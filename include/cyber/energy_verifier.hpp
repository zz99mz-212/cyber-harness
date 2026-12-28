#pragma once

/* ============================================================================
 * Auditable energy-vector verifier loop (B288; B280 report M1, section 5/8)
 *
 * Harness-native completion of best-of-N / self-consistency: a producer
 * (frozen model, or any proposer callback) proposes K candidates; a
 * deterministic verifier owned by a different plane computes a TYPED ENERGY
 * VECTOR per candidate (clause violations, compile/test errors, KG
 * contradictions, NODATA count, budget overruns).  The vector is scalarised
 * ONLY to order the search; acceptance requires every hard term to be zero,
 * so a candidate with the best scalar score is still rejected when a hard
 * term is non-zero.  On failure, bounded repair/resample rounds feed the
 * failing hard terms back to the proposer as typed counterexamples; budget
 * or round exhaustion escalates as NODATA:verifier-exhausted.  Every run
 * emits a SHA-256-bound receipt over candidates, energy vectors, weights,
 * seeds, rounds and the verdict.
 *
 * Honesty floors:
 *   - energy terms are computed by the verifier callback (deterministic,
 *     producer-independent), never by the producing model;
 *   - a term with provenance MODEL is never hard (a hard flag on a MODEL
 *     term is demoted and recorded in the receipt);
 *   - missing proposer/checker, invalid config, or exhaustion is a typed
 *     NODATA, never a pass and never a fabricated zero;
 *   - verifier_enabled=false is the explicit cut-wire: it accepts the first
 *     proposal unchecked (negative control proving the verifier does work).
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::energy {

enum class EnergyKind : std::uint8_t {
    ClauseViolation = 0, /* required clause/token absent, forbidden present */
    CompileError,        /* compile/type/syntax errors (deterministic check) */
    TestFailure,         /* deterministic test/checker failures */
    KgContradiction,     /* mutually exclusive facts both asserted */
    NoData,              /* NODATA markers / missing evidence slots */
    BudgetOverrun,       /* length/cost overrun beyond the configured budget */
    ModelScore,          /* learned scorer output: soft, never hard */
    Count
};

const char* energy_kind_name(EnergyKind kind) noexcept;
std::optional<EnergyKind> parse_energy_kind(std::string_view name) noexcept;

enum class TermProvenance : std::uint8_t {
    Deterministic = 0, /* computed by a harness-owned deterministic checker */
    Model = 1          /* learned/model scorer: labelled MODEL, never hard */
};

inline constexpr char kVerdictAccepted[] = "ACCEPTED";
inline constexpr char kVerdictExhausted[] = "NODATA:verifier-exhausted";
inline constexpr char kVerdictInvalidConfig[] = "NODATA:invalid-config";
inline constexpr char kVerdictNoProposer[] = "NODATA:no-proposer";
inline constexpr char kVerdictNoChecker[] = "NODATA:no-checker";
inline constexpr char kVerdictCutWire[] = "ACCEPTED:no-verifier-cutwire";

/* One typed energy term.  `value` is a count (>= 0 from any sane checker;
 * a negative or non-finite value is sanitised to a hard failure value of 1
 * by evaluate_candidate so it can never slip through as "less than zero"). */
struct EnergyTerm {
    std::string     id;            /* stable term id, e.g. "clause.required" */
    EnergyKind      kind = EnergyKind::ClauseViolation;
    double          value = 0.0;   /* violation count for this term */
    double          weight = 1.0;  /* scalarisation weight (search order only) */
    bool            hard = true;   /* hard terms must be zero to accept */
    bool            demoted_from_hard = false; /* MODEL term arrived hard */
    TermProvenance  provenance = TermProvenance::Deterministic;
    std::string     counterexample; /* typed evidence for repair/feedback */
    bool is_violated() const noexcept { return value != 0.0; }
    bool effective_hard() const noexcept {
        return hard && provenance == TermProvenance::Deterministic;
    }
};

/* Scalarisation weights per kind.  Documented defaults; the effective
 * weights actually used are echoed into every receipt.  Scalarisation is
 * used ONLY for search order (which eligible candidate wins, which failed
 * candidate seeds a repair round) - never for acceptance. */
struct EnergyWeights {
    double clause = 1.0;
    double compile = 1.0;
    double test = 1.0;
    double kg = 1.0;
    double nodata = 1.0;
    double budget = 1.0;
    double model = 0.1; /* soft prior: small, and incapable of overriding hard */
    double weight_for(EnergyKind kind) const noexcept;
    bool valid() const noexcept; /* all finite and >= 0 */
    std::string describe() const; /* canonical "clause=1,..." for receipts */
};

struct Candidate {
    std::string id;
    std::string text; /* code / artefact body the checker judges */
};

struct EvaluatedCandidate {
    Candidate              candidate;
    std::vector<EnergyTerm> terms;
    double                 scalar = 0.0; /* search-order scalarisation only */
    bool                   hard_zero = false;
    bool                   eligible() const noexcept { return hard_zero; }
};

/* Producer seam.  attempt_index is the global proposal counter (0-based);
 * derived_seed is config.seed mixed with round/attempt (recorded logic, see
 * run_energy_verifier); counterexamples are the failing hard terms of the
 * current best failed candidate (empty in round 0). */
using Proposer = std::function<Candidate(std::size_t attempt_index,
                                         std::uint64_t derived_seed,
                                         const std::vector<EnergyTerm>& counterexamples,
                                         int round)>;
/* Deterministic, producer-independent verifier seam. */
using Checker = std::function<std::vector<EnergyTerm>(const Candidate&)>;

struct EnergyVerifierConfig {
    std::size_t    k_candidates = 4;      /* proposals in round 0 (>= 1) */
    int            max_repair_rounds = 2; /* bounded repair rounds after round 0 */
    std::size_t    repair_width = 1;      /* proposals per repair round (>= 1) */
    std::uint64_t  max_model_calls = 0;   /* total budget; 0 = unbounded */
    std::uint64_t  seed = 0;              /* recorded; derived per attempt */
    EnergyWeights  weights{};             /* echoed into the receipt */
    bool           verifier_enabled = true; /* false = cut-wire (accept first) */
    /* Budget term for built-in checkers that need one; 0 = no length budget. */
    std::size_t    max_candidate_bytes = 0;
};

/* One candidate as recorded in the receipt (text carried by its SHA only,
 * plus the full text of the accepted candidate beside the receipt). */
struct CandidateRecord {
    std::string              id;
    int                      round = 0;
    std::size_t              attempt_index = 0;
    std::uint64_t            derived_seed = 0;
    std::string              text_sha256;
    std::vector<EnergyTerm>  terms;
    double                   scalar = 0.0;
    bool                     hard_zero = false;
    bool                     accepted = false;
};

struct EnergyReceipt {
    std::vector<CandidateRecord> candidates; /* every evaluated candidate */
    std::optional<Candidate>     accepted;   /* set iff verdict is ACCEPTED* */
    std::string                  verdict;    /* ACCEPTED | NODATA:<reason> */
    std::string                  nodata;     /* empty iff accepted */
    int                          rounds_used = 0;
    std::uint64_t                model_calls = 0;
    std::uint64_t                seed = 0;
    std::string                  weights;    /* EnergyWeights::describe() */
    std::string                  sha256;     /* over canonical_payload() */
    bool accepted_ok() const noexcept {
        return verdict.rfind("ACCEPTED", 0) == 0;
    }
    /* Canonical receipt text (no wall-clock, no pointers): equal runs over
     * equal proposals/checker outputs hash equal. */
    std::string canonical_payload() const;
    /* Human-readable energy table, one line per candidate. */
    std::string energy_table() const;
};

/* Evaluate one candidate: stamps weights by kind, demotes hard MODEL terms,
 * sanitises non-finite/negative values into hard violations, scalarises. */
EvaluatedCandidate evaluate_candidate(const Candidate& candidate,
                                      const Checker& checker,
                                      const EnergyWeights& weights);

/* Scalarisation over already-evaluated terms (sum of weight*value). */
double scalarise(const std::vector<EnergyTerm>& terms) noexcept;

/* The best failed candidate's violated hard terms (repair feedback). */
std::vector<EnergyTerm> failing_hard_terms(const EvaluatedCandidate& evaluated);

/* Run the loop.  Deterministic given (config, proposer, checker): the
 * proposer receives derived_seed = mix(seed, round, attempt_index), and
 * tie-breaks are (scalar, candidate id, attempt index). */
EnergyReceipt run_energy_verifier(const EnergyVerifierConfig& config,
                                  const Proposer& proposer,
                                  const Checker& checker);

/* Greedy single-pass baseline at the same seam: exactly one proposal with
 * the round-0 seed, accepted unchecked.  Used for equal-budget fixture
 * comparisons and as the cut-wire reference. */
EnergyReceipt run_greedy_single_pass(const EnergyVerifierConfig& config,
                                     const Proposer& proposer);

/* ------------------------------------------------------------------ */
/* Built-in deterministic text checker                                  */
/* ------------------------------------------------------------------ */

/* Deterministic checks over candidate text.  Every check always emits its
 * term (zero when satisfied) so the energy vector shape is stable. */
struct TextVerifierSpec {
    std::vector<std::string> required_tokens;      /* clause.required */
    std::vector<std::string> forbidden_tokens;     /* clause.forbidden */
    std::vector<std::pair<std::string, std::string>> contradiction_pairs; /* kg */
    bool        check_balanced_brackets = true;    /* compile.syntax */
    bool        count_nodata_markers = true;       /* nodata.count */
    std::size_t max_bytes = 0;                     /* budget.length (0=off) */
};

/* Builds a checker emitting, in order: clause.required, clause.forbidden,
 * kg.contradiction, compile.syntax, nodata.count, budget.length (the last
 * only when max_bytes > 0).  All terms are Deterministic. */
Checker make_text_checker(TextVerifierSpec spec);

/* Fixture measurement helper: over `tasks` deterministic mock proposals,
 * compares greedy single-pass vs the energy loop at an equal per-task call
 * cap.  Returns counts; the mock producer is seeded and reproducible. */
struct FixtureMeasurement {
    std::size_t tasks = 0;
    std::size_t greedy_passed = 0;
    std::size_t energy_passed = 0;
    std::size_t blind_passed = 0; /* K blind samples, last one taken unchecked */
    std::uint64_t greedy_calls = 0;
    std::uint64_t energy_calls = 0;
    std::uint64_t blind_calls = 0;
    std::string describe() const;
};

FixtureMeasurement measure_fixture(std::size_t tasks, std::uint64_t seed,
                                   const EnergyVerifierConfig& config);

} // namespace cyber::energy
