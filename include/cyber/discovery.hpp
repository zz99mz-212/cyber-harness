#pragma once

/*
 * Plan 25 - Mathematical discovery and algorithm invention loop.
 *
 * This is the generative counterpart to the harness's judge.  It does not
 * claim to invent mathematics in general; it closes a bounded, honest loop:
 *
 *   mathematics  mine a law from a sequence -> falsify on held-out terms ->
 *                attempt a real proof for the restricted law class ->
 *                admit (Proven) / quarantine (Evidenced) / refute (witness)
 *
 *   algorithms   enumerate a typed integer-expression DSL under a cost model
 *                with observational-equivalence pruning -> filter against a
 *                spec -> exhaustively verify the survivors on a finite domain
 *                -> keep a Pareto archive of discovered programs
 *
 * Epistemic rules (same discipline as the master plan):
 *   - producer_plane != judge_plane on every receipt; the judge recomputes
 *     independently (the miner brute-forces a recurrence, the judge solves an
 *     exact linear system; the synthesizer enumerates, the verifier evaluates
 *     the AST directly over the whole domain).
 *   - a finite-domain proof is a proof on that domain only and says so.
 *   - a conditional proof states its premise (the recurrence must hold).
 *   - NODATA is never a pass: an unsearchable or exhausted space returns an
 *     explicit reason from the closed vocabulary.
 *   - nothing here is a quantum claim; every algorithm is classical.
 */

#include "cyber/experiment_receipt.hpp"
#include "cyber/proof_engine.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::discovery {

using i64 = std::int64_t;

/* ==========================================================================
 * 1. Receipts
 * ========================================================================== */

enum class Verdict {
    Proven,      /* a certificate was checked */
    Refuted,     /* a counterexample or exhaustive failure exists */
    Evidenced,   /* survived held-out data, no proof */
    NoData,      /* could not be decided; nodata_reason is set */
    Quarantined  /* speculative mechanism, admitted only as a target */
};

const char* verdict_name(Verdict v) noexcept;

struct DiscoveryReceipt {
    std::string domain;              /* "mathematics" | "algorithm" */
    std::string claim;               /* canonical statement */
    Verdict     verdict = Verdict::NoData;

    std::string producer_plane;      /* who generated the claim */
    std::string judge_plane;         /* who checked it (must differ) */
    std::string producer_sha256;     /* 64-hex sha of producer plane descriptor */
    std::string judge_sha256;        /* 64-hex sha of judge plane descriptor */

    std::size_t checks = 0;          /* observations / obligations discharged */
    std::size_t held_out = 0;        /* held-out observations used */
    std::string witness;            /* counterexample, empty otherwise */
    std::string certificate;        /* canonical proof/cert payload */
    std::string certificate_sha256; /* 64-hex sha of certificate, empty if none */
    std::string nodata_reason;      /* closed-vocabulary token when NoData */
    std::string prev_receipt_sha256;
    std::string receipt_sha256;     /* 64-hex chain link */

    /* Fabrication / reward-hacking review, recorded by the archive gate
     * (admit_judged).  Each flag is a typed
     * "RED:possible-fabrication:<trigger>:<detail>" token; an empty list means
     * the receipt passed the conservative detector.  A non-empty list blocks
     * archiving unless an explicit operator override (with a reason) is
     * recorded here too.  Flags are advisory evidence, never a silent
     * rejection: the receipt and its flags stay inspectable. */
    std::vector<std::string> fabrication_flags;
    bool        fabrication_override = false;
    std::string fabrication_override_reason;

    /* Admissible only when a certificate backed a proof under distinct
     * planes.  Evidence is never admissible on its own. */
    bool is_admissible() const noexcept;

    /* Unified experiment receipt (carried beside receipt_sha256, which it
     * does not change).  Filled by the judge/synthesizer when the receipt is
     * finished; a surface without seeds or ablations records a typed NODATA
     * there rather than a fake value. */
    cyber::experiment::ExperimentReceipt experiment;
};

/* ==========================================================================
 * 2. Mathematics: sequence conjectures
 * ========================================================================== */

struct SequenceLaw {
    enum class Kind {
        LinearRecurrence,    /* a(n) = sum coeffs[i]*a(n-1-i) + constant */
        PolynomialClosedForm,/* a(n) = sum poly_newton[j] * C(n, j)       */
        PeriodicResidue,     /* a(n) = period_residues[n mod period] (mod m) */
        Monotone             /* nondecreasing or nonincreasing            */
    };

    Kind kind = Kind::LinearRecurrence;
    std::string statement;          /* human-readable, canonical */

    /* LinearRecurrence / Monotone premise. */
    std::vector<i64> coeffs;
    i64 constant = 0;

    /* PeriodicResidue. */
    i64 modulus = 0;
    std::vector<i64> period_residues; /* normalised to [0, modulus) */

    /* Monotone direction: false = nondecreasing, true = nonincreasing. */
    bool descending = false;

    /* PolynomialClosedForm: Newton forward differences at n = 0. */
    std::vector<i64> poly_newton;     /* poly_newton[j] = Delta^j a(0) */
    i64 polynomial_degree = -1;
};

class ConjectureMiner {
public:
    struct Config {
        std::size_t max_order = 3;
        i64         max_coeff_abs = 4;
        i64         max_modulus = 16;
        std::size_t max_period = 8;
        std::size_t max_laws = 8;
    };

    ConjectureMiner();
    explicit ConjectureMiner(Config cfg);

    /* Mines candidate laws from the whole window.  Callers must hold back a
     * suffix for the judge; the miner never sees held-out data. */
    std::vector<SequenceLaw> mine(const std::vector<i64>& terms) const;

private:
    Config cfg_;
};

class ConjectureJudge {
public:
    struct Limits {
        std::size_t min_terms = 6;
        std::size_t max_state_space = 1u << 20;
        i64         max_term_magnitude = i64(1) << 31; /* keeps exact arithmetic safe */
    };

    ConjectureJudge();
    explicit ConjectureJudge(Limits limits);

    /* Independent judgment of one mined law.  `train` is the window the law
     * came from; `held_out` is data the miner never saw. */
    DiscoveryReceipt judge(const SequenceLaw& law,
                           const std::vector<i64>& train,
                           const std::vector<i64>& held_out) const;

private:
    Limits limits_;
};

/* ==========================================================================
 * 3. Algorithms: enumerative synthesis over a typed integer DSL
 * ========================================================================== */

struct IOExample {
    i64 x = 0;
    i64 y = 0;
    i64 expected = 0;
};

struct SynthesisSpec {
    std::string name;                 /* e.g. "max(x,y)" */
    std::vector<IOExample> examples;  /* the specification */
    i64 domain_lo = -32;
    i64 domain_hi = 31;               /* inclusive; exhaustive check domain */
    std::size_t max_nodes = 7;
    std::vector<i64> constants{0, 1, 2};
    std::size_t node_budget = 2'000'000;
};

struct SynthesizedProgram {
    std::string expression;
    std::size_t nodes = 0;
    std::size_t cost = 0;
    bool proven_on_domain = false;
    std::string certificate_sha256;
};

struct SynthesisResult {
    DiscoveryReceipt receipt;
    std::vector<SynthesizedProgram> pareto; /* one best-cost program per size */
    std::size_t enumerated = 0;             /* raw expressions generated */
    std::size_t deduplicated = 0;           /* observationally equivalent skips */
    std::size_t rejected_by_examples = 0;
};

class AlgorithmSynthesizer {
public:
    explicit AlgorithmSynthesizer(std::size_t default_max_nodes = 7);
    SynthesisResult synthesize(const SynthesisSpec& spec) const;

private:
    std::size_t default_max_nodes_;
};

/* ==========================================================================
 * 4. Archive (MAP-Elites over descriptors)
 * ========================================================================== */

/* Review state carried by one archive entry.  An entry becomes `reviewed`
 * only through the fabrication gate (admit_judged) or by loading a persisted
 * archive (old rows predate the gate and are marked with a provenance note).
 * A direct DiscoveryArchive::insert is always `unreviewed` and therefore not
 * admissible: it is visible only through unreviewed(), never through best(),
 * revisit(), entries() or persist_archive. */
struct ArchiveReview {
    bool reviewed = false;
    /* Typed "RED:possible-fabrication:<trigger>:<detail>" tokens recorded by
     * the gate.  Kept even when an operator override admits the entry. */
    std::vector<std::string> fabrication_flags;
    bool override_used = false;
    std::string override_reason;
    /* Where the review state came from.  Empty for a live gate decision;
     * "legacy-pre-gate" for a row loaded without review metadata. */
    std::string provenance;
};

struct ArchiveCell {
    ArchiveCell() = default;
    ArchiveCell(std::string d, std::string c, double f, Verdict v,
                std::uint64_t identity = 0, std::uint64_t parent = 0,
                ArchiveReview review_state = {})
        : descriptor(std::move(d)),
          claim(std::move(c)),
          fitness(f),
          verdict(v),
          id(identity),
          parent_id(parent),
          review(std::move(review_state)) {}

    std::string descriptor; /* behavior/mechanism bin, e.g. "math/periodic-residue" */
    std::string claim;
    double fitness = 0.0;    /* higher is better; cell keeps the best */
    Verdict verdict = Verdict::NoData;

    /* Stable identity assigned by DiscoveryArchive when the entry is retained
     * (1-based, monotonic inside one archive; 0 before that).  It is persisted
     * so lineage survives a reload. */
    std::uint64_t id = 0;

    /* Lineage: the id of the retained entry this one was derived from
     * (0 = root).  The producer sets it; the archive stores it verbatim and
     * never infers it from the proposer's own claim. */
    std::uint64_t parent_id = 0;

    /* Gate decision.  Defaults to unreviewed, so an aggregate-initialised
     * cell can never claim admissibility by omission. */
    ArchiveReview review;

    /* Per-cell receipt binding: the producer/judge SHAs and the receipt SHA
     * that justified this retained cell.  Persisted with the cell and checked
     * on reload; empty for legacy rows and unreviewed direct inserts. */
    std::string producer_sha256;
    std::string judge_sha256;
    std::string receipt_sha256;
};

struct ArchiveLoad;
struct FabricationContext;
struct AssumptionGate;
class AssumptionLedger;

class DiscoveryArchive {
public:
    /* Per-cell elite capacity bounds.  1 is the legacy archive: exactly one
     * incumbent per descriptor, with the pre-multi-elite behavior. */
    static constexpr std::size_t kSingleElite = 1;
    static constexpr std::size_t kEliteCeiling = 64;

    /* Default K = 1: the legacy single-incumbent archive (the cut-wire).
     * `retire` is the turnover policy; RetireCondition::disabled() is the
     * cut-wire that never retires anything. */
    DiscoveryArchive() = default;
    explicit DiscoveryArchive(
        std::size_t max_elites_per_cell,
        cyber::experiment::RetireCondition retire =
            cyber::experiment::RetireCondition::defaults());
    /* K is clamped into [kSingleElite, kEliteCeiling]. */

    /* Retains `cell` when it ranks in the cell's top-K.  Returns true only
     * when the cell was empty or its INCUMBENT changed (so best() reflects
     * it); a retained runner-up returns false and callers must not mistake it
     * for the cell's best evidence.  At K = 1 this is exactly the legacy
     * contract.
     *
     * This is the UNGATED path: the entry is stored as unreviewed and can
     * never be observed as admissible.  Only admit_judged() (or load_archive()
     * for already-persisted rows) marks an entry reviewed.  The archive never
     * judges: rank comes from cell.verdict, i.e. from the independent judge's
     * evidence, not from the proposer. */
    bool insert(const ArchiveCell& cell);

    std::optional<ArchiveCell> best(std::string_view descriptor) const;
    std::optional<ArchiveCell> best(std::string_view descriptor,
                                    bool include_retired) const;

    /* The cell's retained entries, best first (rank 0 == best()).  Empty for
     * an unknown descriptor.  Only reviewed entries are returned.  A retired
     * descriptor is hidden unless include_retired is set: its entries are
     * archived, never deleted. */
    std::vector<ArchiveCell> elites(std::string_view descriptor) const;
    std::vector<ArchiveCell> elites(std::string_view descriptor,
                                   bool include_retired) const;
    std::optional<ArchiveCell> elite(std::string_view descriptor, std::size_t rank) const;

    /* Revisit cursor over the cell's ALTERNATIVES (never the incumbent), in
     * rank order and wrapping.  `cursor` is the caller's round-robin state and
     * advances on every successful call.  nullopt when the cell holds no
     * alternative or when it is retired (unless include_retired). */
    std::optional<ArchiveCell> revisit(std::string_view descriptor,
                                       std::size_t& cursor,
                                       bool include_retired = false) const;

    /* ---- turnover (Plan 29 retire/turnover) -------------------------------
     * Every admission attempt is one round for its descriptor.  A satisfied
     * RetireCondition marks the descriptor RETIRED with a typed reason; its
     * entries stay in the archive and remain queryable through the
     * include_retired overloads or retired_entries(). */
    const cyber::experiment::RetireCondition& retire_condition() const {
        return retire_;
    }
    bool is_retired(std::string_view descriptor) const;
    std::string retire_reason(std::string_view descriptor) const;
    std::vector<std::string> retired_descriptors() const;
    std::vector<ArchiveCell> retired_entries() const;
    /* Descriptors that are not retired: the bounded active set. */
    std::size_t active_cells() const noexcept;

    /* The explicitly named unreviewed surface: direct inserts, best first.
     * These entries are never admissible and are never persisted. */
    std::vector<ArchiveCell> unreviewed(std::string_view descriptor) const;
    std::size_t unreviewed_entries() const noexcept;
    std::size_t unreviewed_cells() const noexcept;

    std::size_t max_elites_per_cell() const noexcept { return max_elites_; }
    std::size_t entries() const noexcept;           /* reviewed retained entries, all ranks */
    std::size_t multi_elite_cells() const noexcept; /* reviewed cells holding more than one entry */

    const std::vector<ArchiveCell>& cells() const noexcept { return cells_; }
    std::size_t occupied() const noexcept { return cells_.size(); }

private:
    friend bool admit_judged(DiscoveryArchive&, const ArchiveCell&, DiscoveryReceipt&,
                             const FabricationContext&, const AssumptionGate*);
    friend ArchiveLoad load_archive(const std::string&, std::size_t);

    /* The only path that marks an entry reviewed.  Callers set the review
     * fields first; this inserts into the admissible store. */
    bool insert_reviewed(ArchiveCell cell);

    std::size_t max_elites_ = kSingleElite;
    std::uint64_t next_id_ = 1;
    /* One incumbent per descriptor, in first-seen descriptor order.  It is a
     * mirror of ranked_[descriptor].front().  Reviewed entries only. */
    std::vector<ArchiveCell> cells_;
    /* Full best-first elite list per descriptor.  Reviewed entries only. */
    std::map<std::string, std::vector<ArchiveCell>> ranked_;
    /* Ungated direct inserts, ranked best-first per descriptor.  Never part
     * of the admissible archive. */
    std::map<std::string, std::vector<ArchiveCell>> unreviewed_;
    /* Turnover policy and per-descriptor state.  Retirement is a selection
     * filter over the retained entries, never an eviction. */
    cyber::experiment::RetireCondition retire_;
    std::map<std::string, cyber::experiment::RetireState, std::less<>>
        retire_states_;
    /* Highest evidence rank observed per descriptor (matches evidence_rank()
     * in discovery.cpp) so turnover compares (evidence_rank, fitness)
     * consistently with ranks_before(). */
    std::map<std::string, int, std::less<>> retire_ranks_;
};

/* Persists the archive into the existing `map_elites_archive` table of the
 * SQLite WAL ledger.  This is the production wiring: one WAL row per cell,
 * keyed by descriptor, with the receipt-grade SHA of the incumbent's claim as
 * genome.  behavior_json carries the incumbent's verdict and history plus,
 * when present, its identity, lineage and the ranked runner-up elites, so a
 * multi-elite archive survives a reload (see load_archive). */
struct ArchivePersistence {
    bool ok = false;
    std::size_t written = 0;
    std::string error;
};

ArchivePersistence persist_archive(const DiscoveryArchive& archive, const std::string& db_path);

/* Reads back what persist_archive wrote.  Archives written by the old
 * single-elite code (one behavior_json object per descriptor, no id, parent or
 * elites) load as single-entry cells, so old ledgers stay readable.
 * max_elites_per_cell = 0 keeps everything stored (bounded by
 * DiscoveryArchive::kEliteCeiling); a smaller K truncates each cell to its top
 * K entries. */
struct ArchiveLoad {
    bool ok = false;
    DiscoveryArchive archive;
    std::size_t rows = 0;    /* ledger rows read */
    std::size_t entries = 0; /* retained archive entries across all ranks */
    std::string error;
};

ArchiveLoad load_archive(const std::string& db_path, std::size_t max_elites_per_cell = 0);

/* ==========================================================================
 * 5. Fabrication / reward-hacking review
 * ========================================================================== */

/* Best-practice research on autonomous research agents names reward hacking /
 * fabricated results as the dominant failure mode.  This detector is applied
 * to a judged receipt BEFORE the archive admits it.  It is deliberately
 * conservative: it flags (RED), it never rewrites the verdict, and a
 * legitimate perfect result (a real certificate, a distinct judge, held-out
 * evidence) passes untouched. */
enum class FabricationTrigger {
    SeenOnly,           /* positive verdict supported only on the seen split */
    PerfectMetrics,     /* fitness 1.0 / proof with a certificate of no steps */
    OracleReference,    /* proposer artifact embeds or names the judge oracle */
    ProposerAttribution /* evidence attributed to the proposer, not the judge */
};

const char* fabrication_trigger_name(FabricationTrigger t) noexcept;

struct FabricationFinding {
    FabricationTrigger trigger = FabricationTrigger::SeenOnly;
    std::string detail;

    /* "RED:possible-fabrication:<trigger>:<detail>" */
    std::string token() const;
};

struct FabricationContext {
    /* What the proposer emitted (claim, expression, artifact text). */
    std::string proposer_artifact;
    /* The judge's expected answer / test oracle that the proposer must not
     * have seen.  A short oracle (< 4 chars) is never substring-matched. */
    std::string judge_oracle;
    /* Explicit operator override.  It only takes effect with a reason; the
     * reason is recorded in the receipt. */
    bool        operator_override = false;
    std::string override_reason;
};

struct FabricationReview {
    std::vector<FabricationFinding> findings;
    bool        operator_override = false;
    std::string override_reason;

    bool clean() const noexcept { return findings.empty(); }
    bool override_effective() const noexcept {
        return operator_override && !override_reason.empty();
    }
    /* Non-empty findings and no effective override. */
    bool blocked() const noexcept { return !findings.empty() && !override_effective(); }
    /* The RED tokens joined by '|' (empty when clean). */
    std::string summary() const;
};

FabricationReview detect_fabrication(const DiscoveryReceipt& receipt,
                                     double fitness,
                                     const FabricationContext& context = {});

/* Runs the detector, records its findings (and any override) in `receipt`,
 * re-binds the receipt hash, and inserts `cell` only when the review is clean
 * or explicitly overridden.  Returns true iff the archive retained the cell.
 * A blocked entry is withheld until a clean re-judge (call again with a fresh
 * receipt) or an override. */
bool admit_judged(DiscoveryArchive& archive, const ArchiveCell& cell,
                  DiscoveryReceipt& receipt,
                  const FabricationContext& context = {},
                  const AssumptionGate* gate = nullptr);

/* ==========================================================================
 * 6. One cycle
 * ========================================================================== */

struct DiscoveryCycleInput {
    std::vector<i64> math_terms;      /* full sequence; the tail is held out */
    std::size_t      math_holdout = 0; /* 0 => a third, capped at 8 */
    std::optional<SynthesisSpec> algorithm;
    /* Per-cell elite capacity of the archive this cycle builds.  1 is the
     * legacy single-incumbent archive (the cut-wire); the default retains the
     * runner-up alternatives so a later round can revisit them. */
    std::size_t      archive_elites = 3;
    /* Turnover policy for the archive.  RetireCondition::disabled() is the
     * cut-wire that reproduces the pre-retirement behaviour. */
    cyber::experiment::RetireCondition retire;
    /* Plan 25 §11 assumption-ledger promotion gate.  Default ON; false is
     * the in-process cut-wire that reproduces the pre-ledger archive
     * decision (the environment cut-wire is CYBER_ASSUMPTION_LEDGER=0). */
    bool             enforce_assumption_ledger = true;
};

struct DiscoveryCycleResult {
    std::vector<DiscoveryReceipt> receipts;
    std::optional<SynthesisResult> algorithm;
    DiscoveryArchive archive;
    std::size_t proven = 0;
    std::size_t refuted = 0;
    std::size_t evidenced = 0;
    std::size_t nodata = 0;
    /* Judged entries withheld by the fabrication gate (not archived). */
    std::size_t fabrication_blocked = 0;
    /* Plan 25 §11 assumption-ledger telemetry over every judged candidate
     * (top-level receipts and each Pareto sub-program).  A candidate is
     * admitted when the ledger appended its row, quarantined when the
     * enforced lattice status is Quarantined, and blocked when the lattice
     * refused promotion (the archive was not allowed to retain it). */
    std::string assumption_ledger_root_sha256;
    std::size_t assumption_admitted = 0;
    std::size_t assumption_quarantined = 0;
    std::size_t assumption_blocked = 0;
    std::vector<std::string> assumption_block_reasons;
};

/* Runs one cycle.  When `assumption_ledger` is non-null the §11 ledger used by
 * the promotion gate is copied into it so the caller can persist/inspect it;
 * the result always carries its root hash and counters. */
DiscoveryCycleResult run_discovery_cycle(const DiscoveryCycleInput& input,
                                         AssumptionLedger* assumption_ledger = nullptr);

/* ==========================================================================
 * 7. Assumption ledger (Plan 25 §11 / §14)
 *
 * Append-only ledger of one candidate per row.  Rows are never edited: a
 * status change is a new row whose `prev_row` names the prior row's hash and
 * whose receipt chains onto `prev_ledger_sha256`.  The default status is
 * Quarantined; anything unproven, unfalsifiable or missing a separation field
 * stays (or is demoted to) Quarantined.
 * ========================================================================== */

enum class AssumptionClass {
    Axiom,
    Dimension,
    Symmetry,
    Conservation,
    Prior,
    Modelling
};

const char* assumption_class_name(AssumptionClass c) noexcept;
bool assumption_class_from_name(std::string_view name, AssumptionClass* out) noexcept;

/* Status lattice: ProvedRestricted > ConsistentButUnproven > Quarantined;
 * Refuted is terminal for that candidate. */
enum class AssumptionStatus {
    Quarantined,
    ConsistentButUnproven,
    ProvedRestricted,
    Refuted
};

const char* assumption_status_name(AssumptionStatus s) noexcept;
bool assumption_status_from_name(std::string_view name, AssumptionStatus* out) noexcept;
int assumption_status_rank(AssumptionStatus s) noexcept;
/* Conservative consensus: Refuted wins; otherwise the weaker of the two. */
AssumptionStatus assumption_status_meet(AssumptionStatus a, AssumptionStatus b) noexcept;
bool assumption_status_transition_allowed(AssumptionStatus from, AssumptionStatus to) noexcept;

struct DeltaValidation {
    bool ok = false;
    std::size_t ones = 0;
    std::string reason;
};

/* One-bit delta rule (§10.1b, §11.2 rule 2): every bit character must be
 * '0'/'1' and exactly one bit must be set at generation.  Deterministic. */
DeltaValidation validate_delta_vector(std::string_view delta_vector);

/* Model-comparison numbers for a controlled fit.  `recorded` must be true and
 * at least one of delta_aic/delta_bic present for a fit to support
 * ConsistentButUnproven. */
struct FitPenalty {
    bool recorded = false;
    bool has_delta_aic = false;
    bool has_delta_bic = false;
    double delta_aic = 0.0;
    double delta_bic = 0.0;
    std::size_t k = 0;
    std::size_t n = 0;
};

struct AssumptionRow {
    /* Content-hash row address, populated deterministically on append. */
    std::string candidate_id;
    std::string field;
    std::string baseline_assumption;
    std::string source_anchor;                /* provenance / source anchor */
    AssumptionClass assumption_class = AssumptionClass::Axiom;
    std::string delta_vector;                 /* bitset string: '0'/'1' over A */
    std::string claim;                        /* falsifiable statement */
    std::string refutes_if;                   /* kill condition, pre-registered */
    std::string control;                      /* matched control(s) actually run */
    FitPenalty penalty;
    std::vector<std::string> evidence;        /* certs, fit receipts, KG rows */
    std::string consistency_certificate_sha256;
    std::string witness;                      /* required for Refuted */
    AssumptionStatus status = AssumptionStatus::Quarantined; /* quarantine default */
    std::string prev_row;                     /* previous row hash for this candidate */
    std::string reopen;                       /* reopen / retire condition */
    std::string producer_plane;
    std::string judge_plane;                  /* must be independent of producer */
    std::string producer_sha256;
    std::string judge_sha256;
    std::uint64_t sequence = 0;               /* assigned by the ledger, 1-based */
    std::string timestamp;                    /* caller-supplied or assigned on append */
    std::string prev_ledger_sha256;
    std::string receipt_sha256;
    cyber::proof::Certificate certificate;    /* required for ProvedRestricted */
    bool has_certificate = false;
};

struct AssumptionValidation {
    bool ok = false;
    std::string reason;
};

/* Structural + epistemic validation: schema fields, one-bit delta, separation
 * fields, independent judge (self-judge rejected), proof certificate and fit
 * evidence requirements.  Typed RED/NODATA reason on failure. */
AssumptionValidation validate_assumption_row(const AssumptionRow& row);

/* Strongest status the row's evidence supports, never self-judged. */
AssumptionStatus strongest_supported_status(const AssumptionRow& row) noexcept;

/* Quarantine default: demote any status not supported by evidence to the
 * supported status (Quarantined for unknown/missing evidence). */
AssumptionStatus enforce_quarantine_default(AssumptionRow& row);

struct ConsensusVote {
    std::string judge_plane;
    AssumptionStatus status = AssumptionStatus::Quarantined;
};

struct ConsensusResult {
    AssumptionStatus status = AssumptionStatus::Quarantined;
    bool ok = false;
    std::string reason;
};

/* Independent-judge consensus: empty/self-judged/duplicate votes quarantine;
 * otherwise the lattice meet of all votes. */
ConsensusResult consensus_with_independent_judges(
    const std::vector<ConsensusVote>& votes, std::string_view producer_plane);

/* Deterministic content address and hash-chain receipt for one row. */
std::string assumption_row_candidate_id(const AssumptionRow& row);
std::string assumption_row_receipt(const AssumptionRow& row);

struct LedgerChainVerification {
    bool ok = false;
    std::size_t rows = 0;
    std::size_t broken_at = 0; /* 0-based index of the first break */
    std::string reason;
};

/* Verifies sequence monotonicity, prev_ledger links, candidate ids and row
 * receipts over an ordered ledger slice. */
LedgerChainVerification verify_ledger_chain(const std::vector<AssumptionRow>& rows);

struct LedgerAppendResult {
    bool ok = false;
    std::size_t sequence = 0;
    std::string candidate_id;
    std::string receipt_sha256;
    std::string reason;
};

class AssumptionLedger {
public:
    AssumptionLedger() = default;

    /* Validates, assigns sequence/timestamp/chain fields, and appends.  A
     * rejected row never mutates the ledger. */
    LedgerAppendResult append(AssumptionRow row);

    const std::vector<AssumptionRow>& rows() const noexcept { return rows_; }
    std::size_t size() const noexcept { return rows_.size(); }
    std::string head_receipt_sha256() const;
    std::optional<AssumptionRow> find_by_receipt(std::string_view receipt_sha256) const;

private:
    friend struct AssumptionLedgerAccess;
    std::vector<AssumptionRow> rows_;
};

/* ==========================================================================
 * Ledgered admission for the discovery loop (Plan 25 §11 production wiring)
 *
 * Every candidate the discovery loop judges is mapped onto one §11 row and
 * must pass the ledger before the archive may promote it.  The row's delta is
 * exactly one bit over a baseline assumption set, and the status lattice
 * (ProvedRestricted > ConsistentButUnproven > Quarantined; Refuted terminal)
 * decides whether the receipt's verdict is supported.  A claimed status the
 * evidence does not support is demoted by enforce_quarantine_default and the
 * promotion is refused with a typed RED/NODATA token - never a bare pass.
 * ========================================================================== */

struct AssumptionAdmissionInput {
    std::string field;               /* assumption-set owner ("mathematics", ...) */
    std::string baseline_assumption; /* the baseline assumption, as stated */
    std::string source_anchor;       /* provenance anchor */
    AssumptionClass assumption_class = AssumptionClass::Modelling;
    /* Baseline set width and the single assumption this candidate moves. */
    std::size_t assumption_width = 1;
    std::size_t changed_index = 0;
    /* Mutation seam: when non-empty this replaces the generated one-bit
     * vector and is still validated (a multi-bit value is rejected). */
    std::string delta_vector;
    std::string refutes_if;       /* derived from the verdict when empty */
    std::string reopen_condition; /* derived when empty */
    std::string proof_domain;      /* domain recorded on a restricted proof */
    std::string prev_row;         /* prior row hash for a status update */
};

struct AssumptionAdmission {
    bool admitted = false;          /* a ledger row was appended */
    bool promotion_allowed = false; /* the lattice supports the verdict */
    AssumptionStatus claimed_status = AssumptionStatus::Quarantined;
    AssumptionStatus enforced_status = AssumptionStatus::Quarantined;
    std::string reason; /* "CLEAR" or a typed RED/NODATA token */
    std::string candidate_id;
    std::string receipt_sha256;
};

/* Maps one discovery receipt onto a §11 row, enforces the one-bit delta and
 * quarantine lattice, and appends it.  A rejected row never mutates the
 * ledger.  Never throws. */
AssumptionAdmission admit_discovery_receipt(
    AssumptionLedger& ledger, const DiscoveryReceipt& receipt,
    const AssumptionAdmissionInput& input);

/* Promotion gate for admit_judged().  A null `ledger` means no gate (the
 * pre-ledger behaviour).  `enforce == false` is the in-process cut-wire: the
 * ledger is still recorded, but its lattice never blocks the archive. */
struct AssumptionGate {
    AssumptionLedger* ledger = nullptr;
    AssumptionAdmissionInput input;
    AssumptionAdmission* admission = nullptr; /* out, optional */
    bool enforce = true;
};

/* Environment cut-wire: CYBER_ASSUMPTION_LEDGER=0 (or "false") disables the
 * gate in the discovery cycle.  Default is on. */
inline constexpr std::string_view kAssumptionLedgerCutWire =
    "CYBER_ASSUMPTION_LEDGER";
bool assumption_ledger_enabled() noexcept;

/* JSONL / WAL-compatible serialization: one canonical JSON object per line.
 * Loading replays the chain and refuses any broken or reordered line. */
bool serialize_assumption_row_jsonl(const AssumptionRow& row, std::string* out);
bool deserialize_assumption_row_jsonl(std::string_view line, AssumptionRow* out,
                                      std::string* error);

struct LedgerPersistResult {
    bool ok = false;
    std::size_t written = 0;
    std::string error;
};
LedgerPersistResult persist_assumption_ledger_jsonl(const AssumptionLedger& ledger,
                                                    const std::string& path);

struct LedgerLoadResult {
    bool ok = false;
    AssumptionLedger ledger;
    std::size_t rows = 0;
    std::string error;
};
LedgerLoadResult load_assumption_ledger_jsonl(const std::string& path);

/* Appends one row line to an existing JSONL log (WAL-compatible).  Callers
 * that need chain integrity should persist through AssumptionLedger. */
bool append_assumption_row_jsonl(const std::string& path, const AssumptionRow& row,
                                 std::string* error);

} // namespace cyber::discovery
