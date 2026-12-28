#pragma once

/*
 * cyber::modellab - CPU-native model laboratory.
 *
 * One interface, one registry, many model families.  Every family is a
 * ModelType: it forwards token sequences to logits, exposes a Q16 hidden
 * state, emits a deterministic receipt, and trains with local credit (no
 * autograd tape).
 *
 * Honesty contract:
 *   - a family that is not implemented returns NODATA:family-not-implemented
 *     from train_step and an empty logit vector from forward; it never
 *     fabricates a result;
 *   - bits_per_byte is always reported against matched controls
 *     (uniform_bpb, ngram_bpb), never on its own;
 *   - a trained model is only ever described by its measured bits-per-byte.
 */

#include "cyber/statistics.hpp"

#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::modellab {

/* ============================================================================
 * Families
 * ========================================================================== */

enum class ModelFamily : uint8_t {
    TransformerDecoder = 0,
    Ssm,
    LinearAttention,
    HdcSdm,
    Hopfield,
    GraphMessagePassing,
    MixtureOfExperts,
    ByteRecurrent,
    TensorNetworkMps,
    Hybrid,
    Count = 10
};

inline constexpr uint32_t kModelFamilyCount = static_cast<uint32_t>(ModelFamily::Count);

/* Stable human name, e.g. "transformer-decoder". */
const char* family_name(ModelFamily family) noexcept;

/* True only for families with a real implementation registered below. */
bool family_implemented(ModelFamily family) noexcept;

/* The exact NODATA string returned by an unimplemented family. */
inline constexpr const char* kNodataFamilyNotImplemented =
    "NODATA:family-not-implemented";

/* ============================================================================
 * Specs and results
 * ========================================================================== */

struct ModelSpec {
    ModelFamily family   = ModelFamily::TransformerDecoder;
    uint32_t    layers   = 1;
    uint32_t    width    = 8;
    uint32_t    heads    = 1;
    uint32_t    vocab    = 8;
    uint32_t    context  = 8;
    uint64_t    seed     = 0;
    std::string variant;
};

struct ForwardOutput {
    std::vector<float>   logits;      /* row-major [positions][vocab] */
    std::vector<int32_t> hidden_q16;  /* Q16 hidden state */
    double               energy = 0.0;
    std::string          receipt_sha256;
};

struct TrainStepResult {
    double      loss     = 0.0;
    double      grad_norm = 0.0;
    bool        applied  = false;
    std::string nodata_reason;
};

/* ============================================================================
 * Common interface
 * ========================================================================== */

class ModelType {
public:
    virtual ~ModelType();

    virtual const char* name() const = 0;
    virtual ModelFamily family() const = 0;
    virtual uint64_t parameter_count() const = 0;
    virtual ForwardOutput forward(const std::vector<uint32_t>& tokens) const = 0;
    virtual TrainStepResult train_step(const std::vector<uint32_t>& tokens, double lr) = 0;
    virtual std::string architecture_receipt() const = 0;

    /*
     * Optional weight snapshot for validation-based early stopping.  The
     * default is a typed no-op (false = NODATA:snapshot-not-supported); a
     * family that overrides it must round-trip save_state -> load_state
     * exactly.  This never touches the held-out split.
     */
    virtual bool save_state() { return false; }
    virtual bool load_state() { return false; }
};

/* ============================================================================
 * Registry
 * ========================================================================== */

using Factory = std::function<std::unique_ptr<ModelType>(const ModelSpec&)>;

/* Register or replace the factory for a family. */
void register_family(ModelFamily family, Factory factory);

/* Instantiate a family.  Unknown/unimplemented families yield a NodataModel
 * (never nullptr), so callers always get an explicit NODATA object. */
std::unique_ptr<ModelType> create(const ModelSpec& spec);

/* All registered families in enum order (the built-ins register all 10). */
std::vector<ModelFamily> list_families();

/* ============================================================================
 * Evaluation and matched controls
 * ========================================================================== */

/*
 * Next-token bits-per-byte over `corpus`.
 *
 * Each token is counted as one byte (exact for a byte-level corpus; a stated
 * lower bound for a multi-byte subword corpus).  The model is scored on the
 * T-1 next-byte predictions.  A 95% normal-approximation interval for the
 * mean bits-per-byte is written to `ci` when non-null (using
 * cyber::stats::normal_quantile).  The interval assumes i.i.d. per-token
 * contributions; serial correlation is NOT corrected, so it is nominal and
 * can be optimistic on strongly autocorrelated corpora.  Returns NaN and an
 * invalid interval when the model produces no usable logits.
 */
double bits_per_byte(ModelType& model, const std::vector<uint32_t>& corpus,
                     stats::Interval* ci = nullptr);

/* Matched control 1: a uniform distribution over `vocab` symbols. */
double uniform_bpb(uint32_t vocab);

/* Matched control 2 (legacy): an add-one smoothed n-gram model of the corpus,
 * scored in-sample (counts and evaluation are the same stream).  Kept for
 * callers that want the historical number; it is optimistic because it
 * memorises the stream it scores.  Use ngram_bpb_from for a fair control. */
double ngram_bpb(const std::vector<uint32_t>& corpus, uint32_t order);

/*
 * Fair matched control: an add-k smoothed n-gram model whose counts come
 * ONLY from `train`, scored on the disjoint `eval` stream.
 *
 *   - k is chosen from a fixed grid by 5-fold contiguous cross-validation on
 *     `train` (the fold being scored is never in its own counts);
 *   - the vocabulary is the set of symbols seen in `train`.  Any `eval`
 *     symbol not in it maps to a single reserved OOV id, which has zero
 *     training count and therefore only the add-k mass k / (tot + k*V), with
 *     V = |train vocab| + 1;
 *   - an unseen context has tot = 0, so p = 1/V (uniform over the vocabulary).
 * The chosen k is written to `smoothing_k` when non-null.  Returns NaN when
 * either stream is shorter than `order`.
 */
double ngram_bpb_from(const std::vector<uint32_t>& train,
                      const std::vector<uint32_t>& eval, uint32_t order,
                      double* smoothing_k = nullptr);

/* ============================================================================
 * Fixed-point kernels (exposed for independent-oracle parity tests)
 * ========================================================================== */

namespace kernel {

/* Q16 dot product: sum_i (a[i] * b[i]) >> 16, accumulated in int64.
 * The AVX2 path and the scalar oracle use different accumulation orders and
 * must agree bit-for-bit (integer addition is exact). */
int64_t dot_q16_avx2(const int32_t* a, const int32_t* b, uint32_t n) noexcept;
int64_t dot_q16_scalar(const int32_t* a, const int32_t* b, uint32_t n) noexcept;

/* Runtime dispatch: AVX2 when the host attests it, scalar otherwise. */
int64_t dot_q16(const int32_t* a, const int32_t* b, uint32_t n) noexcept;

} // namespace kernel

/* ============================================================================
 * Generative grammar: expressions and theory parameter vectors
 *
 * The grammar is a real generative model alphabet, not a lookup table.  A
 * sentence is a prefix (Polish) arithmetic expression over the variables
 * x, y, n, t, the integers [-4, 4], and the operators + - * ^ neg sin cos exp
 * sqrt.  Validity is a one-counter pushdown condition (`need` expression
 * slots remain), so constrained decoding is exact and cheap.
 *
 * Parameter vectors use the same alphabet with a small record grammar:
 *   <p> (name value)* </p>
 * where each value is one of nine quantized levels over the tunable's range.
 * Quantization is documented in encode_params; encode(decode(encode(v))) is
 * idempotent (the token stream round-trips exactly).
 * ========================================================================== */

namespace grammar {

enum Token : uint32_t {
    kBos = 0,
    kEnd = 1,
    kNumberBase = 2, /* kNumberBase + (v - kNumberMin), v in [kNumberMin, kNumberMax] */
    kVarX = 11,
    kVarY = 12,
    kVarN = 13,
    kVarT = 14,
    kAdd = 15,
    kSub = 16,
    kMul = 17,
    kPow = 18,
    kNeg = 19,
    kSin = 20,
    kCos = 21,
    kExp = 22,
    kSqrt = 23,
    kParamBegin = 24,
    kParamEnd = 25,
    kParamK = 26,
    kParamM = 27,
    kParamMu = 28,
    kParamValueBase = 29, /* kParamValueBase + level, level in [0, kParamLevels-1] */
    kCount = 38
};

inline constexpr int kNumberMin = -4;
inline constexpr int kNumberMax = 4;
inline constexpr uint32_t kParamLevels = 9;

/* A parsed expression tree. `op` is the operator token id for Unary/Binary. */
struct Expr {
    enum class Kind : uint8_t { Number, Variable, Unary, Binary };
    Kind kind = Kind::Number;
    int64_t number = 0;
    uint32_t var = 0; /* 0=x, 1=y, 2=n, 3=t */
    uint32_t op = 0;
    std::vector<Expr> children;
};

/* Stable token spelling (e.g. "n", "+", "v3"). */
const char* token_text(uint32_t token) noexcept;
const std::vector<std::string>& vocabulary();
uint32_t vocab_size() noexcept;
const char* variable_name(uint32_t var) noexcept;

/* True when every token is a legal continuation of a prefix sentence. */
bool prefix_valid(const std::vector<uint32_t>& tokens);

/* True when the sentence is a complete expression terminated by kEnd. */
bool is_complete(const std::vector<uint32_t>& tokens);

/*
 * The set of legal next tokens for `prefix`, pruned so that the sentence can
 * still close within `remaining` further tokens (UINT32_MAX means unbounded).
 */
std::vector<uint32_t> allowed_next(const std::vector<uint32_t>& prefix,
                                  uint32_t remaining = UINT32_MAX);

std::optional<Expr> parse(const std::vector<uint32_t>& tokens);
std::vector<uint32_t> serialize(const Expr& expr);
std::string to_infix(const Expr& expr);
std::optional<Expr> from_infix(std::string_view text);
double evaluate(const Expr& expr, double x, double y, double n, double t);

/* Parameter-vector record grammar. */
using ParamRange = std::pair<double, double>;
std::vector<uint32_t> encode_params(
    const std::map<std::string, double>& values,
    const std::map<std::string, ParamRange>& ranges);
std::map<std::string, double> decode_params(
    const std::vector<uint32_t>& tokens,
    const std::map<std::string, ParamRange>& ranges);

} // namespace grammar

/* ============================================================================
 * Generative training, proposal and the propose -> verify -> learn loop
 * ========================================================================== */

/*
 * A deterministic seed corpus built from the law grammar in Plan 25
 * (linear recurrence, polynomial closed form, periodic residue, monotone),
 * encoded as prefix expressions.  It is the repo's own grammar, not a
 * downloaded dataset.
 */
std::vector<std::vector<uint32_t>> seed_expression_corpus();

struct TrainingReport {
    ModelFamily family = ModelFamily::TransformerDecoder;
    uint64_t parameters = 0;
    std::size_t train_tokens = 0;
    std::size_t heldout_tokens = 0;
    std::size_t validation_tokens = 0;
    std::size_t steps = 0;
    double train_bpb = std::numeric_limits<double>::quiet_NaN();
    double validation_bpb = std::numeric_limits<double>::quiet_NaN();
    double heldout_bpb = std::numeric_limits<double>::quiet_NaN();
    stats::Interval heldout_ci{};
    double uniform_control = std::numeric_limits<double>::quiet_NaN();
    double ngram_control = std::numeric_limits<double>::quiet_NaN();
    double ngram_smoothing = std::numeric_limits<double>::quiet_NaN();
    bool beats_uniform = false;
    bool beats_ngram = false;
    /*
     * Honest verdict.  BeatsNgram requires the 95% CI upper bound of the
     * held-out bpb to sit below the n-gram control, not merely its point
     * estimate; BeatsUniform only requires beating the uniform control.
     * NoData is the typed absence: no usable held-out measurement.
     */
    enum class Verdict : uint8_t { NoData = 0, BeatsUniform = 1, BeatsNgram = 2 };
    Verdict verdict_kind = Verdict::NoData;
    /* "LEARNS" only when the held-out bpb beats at least one control;
     * otherwise a typed "NODATA:<reason>". */
    std::string verdict;
};

/*
 * Train `spec` on the first sequences and hold out the last
 * `holdout_sequences`.  Local-credit training only.
 *
 * Split layout (indices into `sequences`):
 *   [0, N - holdout - validation)         train
 *   [N - holdout - validation, N - holdout) validation
 *   [N - holdout, N)                     held-out
 * The validation split (when validation_sequences > 0) is used for early
 * stopping with best-weight restore; the held-out split is touched exactly
 * once, at the end, and never for a decision.  The held-out bpb carries a
 * nominal 95% normal interval (cyber::stats).  The matched controls are
 * uniform(vocab) and the fair cross-split n-gram model of the training stream
 * scored on the held-out stream (ngram_bpb_from), never an in-sample fit.
 */
TrainingReport train_generative(const ModelSpec& spec,
                                const std::vector<std::vector<uint32_t>>& sequences,
                                std::size_t steps, double lr,
                                std::size_t holdout_sequences,
                                std::size_t validation_sequences = 0);

/*
 * Grammar-constrained ancestral sampling from `model` (deterministic in
 * `seed`).  Every returned sentence is complete and parses.
 */
std::vector<std::vector<uint32_t>> sample_expression_candidates(
    ModelType& model, std::size_t count, std::size_t max_len, uint64_t seed);

/* Evidence rank lattice, mirroring the Plan-25 archive discipline. */
enum class EvidenceRank : uint8_t {
    NoData = 0,
    Rejected = 1,
    Evidenced = 2,
    InvariantChecked = 3,
    CertifiedRestricted = 4
};

const char* evidence_rank_name(EvidenceRank rank) noexcept;

struct CandidateRecord {
    std::string domain;  /* "math" | "physics" */
    std::string claim;   /* canonical statement */
    std::vector<uint32_t> tokens;
    std::string verdict; /* CERTIFIED_RESTRICTED | INVARIANT_CHECKED | REJECTED | QUARANTINED */
    std::string detail;  /* certificate class/domain, drift, counterexample... */
    std::string certificate_sha256;
    EvidenceRank rank = EvidenceRank::NoData;
    double fitness = 0.0;
    bool archived = false;
    /* Physics split accounting.  A trajectory is one SimulationRequest
     * (initial state + integration window), integrated deterministically.
     * training_checks counts the seen trajectories, held_out_checks the
     * disjoint ones.
     *
     * The parameter split is a second, disjoint held-out axis: neighbouring
     * theory-parameter vectors inside the theory's legal [lower, upper] range,
     * never the proposed vector itself, each integrated over the held-out
     * trajectories.  param_held_out_checks counts the vectors actually
     * evaluated, param_held_out_digest is the sha256 of that vector set and
     * param_held_out_witness is the first vector that failed (empty on pass).
     * The two axes are always labelled apart; the receipt reports their sum
     * (held_out_checks + param_held_out_checks) as held_out.
     *
     * split is the typed outcome:
     *   "HELD-OUT PASS" | "TRAIN-ONLY" | "HELD-OUT FAIL" | "PARAM-RANGE" | "NODATA".
     * Math records leave these at zero / empty. */
    std::size_t training_checks = 0;
    std::size_t held_out_checks = 0;
    std::size_t param_held_out_checks = 0;
    bool held_out_failed = false;
    std::string split;
    std::string param_held_out_digest;
    std::string param_held_out_witness;

    /* Math acceptance (base proof AND specification non-vacuity).  These are
     * the cyber::proof::ProofAcceptance fields, recorded on the candidate so
     * the audit is part of its durable evidence rather than a transient log:
     *   acceptance       "ACCEPTED" | "REFUSED" | "NODATA";
     *   vacuity_verdict  "NON_VACUOUS" | "VACUOUS" | "NODATA" | "SKIPPED"
     *                    (SKIPPED under the CYBER_VACUITY_AUDIT=0 cut-wire);
     *   vacuity_reason   the typed reason - a VACUOUS refusal names the
     *                    surviving mutant(s) - and, for a base refutation, the
     *                    certificate reason;
     *   vacuity_sha256   SHA-256 of the audit receipt.
     * Physics records leave them empty. */
    std::string acceptance;
    std::string vacuity_verdict;
    std::string vacuity_reason;
    std::string vacuity_sha256;
};

/* Plan-25 archive boundary for one already-verified record, against a fresh
 * archive: true when the record became an admissible (reviewed) entry.  It is
 * the same rule the loop applies, so a caller can judge one record without
 * running a whole round.  A vacuous refusal is never admissible.  Sets
 * rec.archived to the result. */
bool archive_verified(CandidateRecord& rec);

/* Verify one candidate in isolation (used by the loop and by tests).
 * Math claims go through cyber::proof on the closed interval [lo, hi];
 * physics claims go through the invariant-drift check. */
CandidateRecord verify_math_claim(const std::vector<uint32_t>& tokens,
                                  std::int64_t lo, std::int64_t hi);
CandidateRecord verify_physics_claim(
    const std::vector<uint32_t>& tokens,
    const std::map<std::string, grammar::ParamRange>& ranges,
    double tolerance);

struct LoopConfig {
    ModelSpec spec;
    std::size_t train_steps = 20;
    double lr = 512.0;
    std::size_t holdout_sequences = 2;
    std::size_t proposals = 6;
    std::size_t max_candidate_len = 14;
    std::size_t retrain_steps = 8;
    double physics_tolerance = 1e-3;
    std::int64_t domain_lo = -8;
    std::int64_t domain_hi = 8;
    uint64_t seed = 0xC1BE2026ULL;

    /* Math specification-vacuity audit (cyber::proof::VacuityOptions).  The
     * audit is ON by default and CYBER_VACUITY_AUDIT=0 is its cut-wire.
     * `vacuity_max_mutants == 0` audits every mutant; a truncated audit is a
     * typed NODATA, never an accept. */
    bool vacuity_enabled = true;
    std::size_t vacuity_max_steps = 64;    /* base-proof budget */
    std::size_t vacuity_mutant_steps = 16; /* per-mutant proof budget */
    std::size_t vacuity_max_mutants = 0;   /* 0 = audit every mutant */
};

struct LoopReport {
    TrainingReport training;
    std::size_t proposed = 0;
    std::size_t certified = 0;        /* math finite-domain certificates */
    std::size_t invariant_checked = 0; /* physics invariant within tolerance */
    std::size_t rejected = 0;
    std::size_t quarantined = 0;
    std::vector<CandidateRecord> records;
    /* Admissible (reviewed) archive cells: only entries that passed the
     * Plan-25 fabrication gate. */
    std::size_t archived_cells = 0;
    /* Provisional candidates kept on the explicit unreviewed surface.  They
     * are inspectable but never counted as admissible. */
    std::size_t unreviewed_cells = 0;
    TrainingReport retrained;
    std::string verdict;
};

/*
 * One deterministic round: train, sample grammar-constrained math and
 * parameter-vector physics candidates, verify each (restricted proof for
 * math, invariant drift for physics), archive by evidence rank, then retrain
 * with the accepted candidates.  A "CERTIFIED_RESTRICTED" record is a proof
 * on the stated finite domain only; "INVARIANT_CHECKED" is numerical evidence
 * on one trajectory, never a proof of the theory.
 */
LoopReport run_propose_verify_learn(const LoopConfig& config);

/* ============================================================================
 * Plan 13 §4/§5/§16 · SDM and Hopfield matched-control evaluation
 *
 * Production-callable equal-byte comparison harnesses for REQ-A13-03
 * (SDM vs HNSW/IVF-like control at matched resident bytes) and REQ-A13-04
 * (modern Hopfield eviction/consolidation vs LRU/H2O at equal KV bytes).
 *
 * Honesty contract:
 *   - a control that is not run returns NODATA:control-not-run;
 *   - too few paired samples returns NODATA:insufficient-samples;
 *   - SDM given more resident bytes than its control is RED and
 *     CW_A13_SDM_BYTES_UNMATCHED (no recall/latency advantage is emitted);
 *   - an unmatched or non-TOST-significant Hopfield comparison is RED
 *     CW_A13_HOPFIELD_FREE_LUNCH with retire_recommended = true;
 *   - an advantage is claimed only when bytes are exactly matched, paired
 *     samples meet min_samples, the caller-supplied SESOI/alpha are valid,
 *     and the paired TOST/SESOI confidence bound excludes zero beyond SESOI.
 *   - these are classical deterministic CPU algorithms; no quantum speedup
 *     is claimed.
 * ========================================================================== */

inline constexpr const char* kPlan13EpistemicTag =
    "classical_cpu_deterministic;no_quantum_speedup_claimed";
inline constexpr const char* kPlan13NoDataControlNotRun = "NODATA:control-not-run";
inline constexpr const char* kPlan13NoDataInsufficientSamples =
    "NODATA:insufficient-samples";
inline constexpr const char* kPlan13NoDataInvalidConfig = "NODATA:invalid-config";
inline constexpr const char* kPlan13NoDataControlBytesUnmatched =
    "NODATA:control-bytes-unmatched";
inline constexpr const char* kPlan13RedSdmBytesUnmatched =
    "RED:CW_A13_SDM_BYTES_UNMATCHED";
inline constexpr const char* kPlan13RedHopfieldFreeLunch =
    "RED:CW_A13_HOPFIELD_FREE_LUNCH";

struct SdmControlConfig {
    /* SDM geometry (Plan 13 §16 integer path: binary addresses + int16 counters). */
    uint32_t address_bits = 128;
    uint32_t data_bits = 32;
    uint32_t locations = 256;
    uint32_t hamming_radius = 0; /* 0 => smallest radius for 8 expected activations */
    int16_t counter_clamp = 32767;
    uint32_t stored_patterns = 64;
    uint32_t trials = 8;
    uint32_t noise_flips = 0;
    uint64_t seed = 0x13A13D3DULL;

    /* IVF/HNSW-like control: coarse centroid lists + bit-packed key/value records.
     * By default the control receives the exact SDM resident byte budget; an
     * explicit budget may be supplied (and is rejected if it breaks equality). */
    uint32_t control_lists = 4;
    uint32_t control_nprobe = 2;
    std::optional<uint64_t> control_byte_budget = std::nullopt;

    /* Pre-registered statistical gate (the caller sets these before calling). */
    double sesoi = 0.02;
    double alpha = 0.05;
    uint32_t min_samples = 8;
    bool control_enabled = true;
};

struct SdmControlResult {
    bool evaluated = false;
    bool sdm_valid = false;
    bool control_valid = false;
    bool bytes_matched = false;
    bool cutwire_red = false;
    bool advantage_claimed = false;
    bool retire_recommended = false;
    bool all_finite = false;
    std::string verdict;
    std::string reason;
    std::string claim_tag = kPlan13EpistemicTag;
    uint32_t samples = 0;
    uint64_t sdm_bytes = 0;
    uint64_t control_bytes = 0;
    double sesoi = 0.0;
    double alpha = 0.05;
    double sdm_recall = std::numeric_limits<double>::quiet_NaN();
    double control_recall = std::numeric_limits<double>::quiet_NaN();
    double mean_recall_diff = std::numeric_limits<double>::quiet_NaN();
    double sdm_work_units_per_query = std::numeric_limits<double>::quiet_NaN();
    double control_work_units_per_query = std::numeric_limits<double>::quiet_NaN();
    double sdm_latency_us_per_query = std::numeric_limits<double>::quiet_NaN();
    double control_latency_us_per_query = std::numeric_limits<double>::quiet_NaN();
    uint64_t sdm_hits = 0;
    uint64_t control_hits = 0;
    uint64_t total_probes = 0;
    cyber::stats::TostResult tost;
    cyber::stats::Interval sdm_recall_cp;
    cyber::stats::Interval control_recall_cp;
};

/*
 * Deterministic equal-byte SDM vs IVF-like control comparison.  Recall is exact
 * data-word recovery per noisy query; latency is reported both in deterministic
 * work units (gate-safe) and wall-clock microseconds per query (informational).
 */
SdmControlResult evaluate_sdm_against_control(const SdmControlConfig& config);

struct HopfieldControlConfig {
    /* KV geometry: each key is key_dim floats plus a 4-byte value id. */
    uint32_t key_dim = 16;
    uint32_t pattern_slots = 32;
    uint32_t stream_length = 64;
    uint32_t distinct_items = 8;
    uint32_t queries = 32;
    double query_noise = 0.0;
    float beta = 8.0f;
    float hopfield_min_prob = 0.5f;
    float control_min_cosine = 0.5f;
    uint64_t seed = 0x13A13F1EULL;
    uint32_t control_slots = 0; /* 0 => derived from equal KV bytes */
    uint32_t lru_slots = 0;     /* 0 => derived from equal KV bytes */
    uint32_t h2o_slots = 0;     /* 0 => derived from equal KV bytes */
    std::optional<uint64_t> control_byte_budget = std::nullopt;

    /* Pre-registered statistical gate (set before calling; never tuned post hoc). */
    double sesoi = 0.02;
    double alpha = 0.05;
    uint32_t min_samples = 8;
    bool control_enabled = true;
};

struct HopfieldControlResult {
    bool evaluated = false;
    bool hopfield_valid = false;
    bool lru_valid = false;
    bool h2o_valid = false;
    bool bytes_matched = false;
    bool cutwire_red = false;
    bool advantage_claimed = false;
    bool retire_recommended = false;
    bool all_finite = false;
    std::string verdict;
    std::string reason;
    std::string claim_tag = kPlan13EpistemicTag;
    uint32_t samples = 0;
    uint64_t hopfield_bytes = 0;
    uint64_t lru_bytes = 0;
    uint64_t h2o_bytes = 0;
    double sesoi = 0.0;
    double alpha = 0.05;
    double hopfield_utility = std::numeric_limits<double>::quiet_NaN();
    double lru_utility = std::numeric_limits<double>::quiet_NaN();
    double h2o_utility = std::numeric_limits<double>::quiet_NaN();
    double mean_diff_vs_lru = std::numeric_limits<double>::quiet_NaN();
    double mean_diff_vs_h2o = std::numeric_limits<double>::quiet_NaN();
    uint64_t hopfield_hits = 0;
    uint64_t lru_hits = 0;
    uint64_t h2o_hits = 0;
    uint64_t total_queries = 0;
    cyber::stats::TostResult tost_vs_lru;
    cyber::stats::TostResult tost_vs_h2o;
    cyber::stats::Interval hopfield_utility_cp;
    cyber::stats::Interval lru_utility_cp;
    cyber::stats::Interval h2o_utility_cp;
};

/*
 * Deterministic equal-KV-byte Hopfield consolidation/eviction evaluation against
 * LRU and H2O-style controls.  A comparison that does not show a matched
 * TOST/SESOI advantage emits RED:CW_A13_HOPFIELD_FREE_LUNCH and recommends
 * retirement (no free-lunch claim).
 */
HopfieldControlResult evaluate_hopfield_against_controls(const HopfieldControlConfig& config);

/* ============================================================================
 * Plan 13 §5/§6 · typed retirement of frontier memory mechanisms
 *
 * A matched-control result that does not clear its pre-registered TOST/SESOI
 * gate retires the mechanism: no production retrieval or KV eviction path may
 * select it and no capability receipt may claim an advantage for it.  The
 * retirement is a typed record, not a comment and not a runtime switch:
 * production consumers ask plan13_select_memory_backend(), and forcing a
 * retired mechanism on is the corresponding CW_A13_ cut-wire (RED, selects
 * nothing, claims nothing).
 * ========================================================================== */

enum class Plan13Mechanism : uint8_t { Sdm = 0, Hopfield = 1, Count = 2 };

enum class Plan13MechanismState : uint8_t {
    Retired = 0,     /* matched control showed no advantage; production disabled */
    Active = 1,      /* a passing matched-control receipt exists for this build */
    Quarantined = 2, /* no control run: NODATA, never enabled */
};

struct Plan13Retirement {
    Plan13Mechanism mechanism = Plan13Mechanism::Sdm;
    Plan13MechanismState state = Plan13MechanismState::Quarantined;
    bool production_enabled = false;
    bool advantage_allowed = false;
    const char* disable_flag = "";
    const char* verdict = "";
    const char* reason = "";
};

const char* plan13_mechanism_name(Plan13Mechanism mechanism) noexcept;
const char* plan13_mechanism_state_name(Plan13MechanismState state) noexcept;
Plan13Retirement plan13_retirement(Plan13Mechanism mechanism) noexcept;

/* True iff production may select the mechanism.  There is deliberately no
 * runtime override: re-enabling requires a new matched-control receipt and a
 * reissued retirement record in a new build. */
bool plan13_mechanism_enabled(Plan13Mechanism mechanism) noexcept;

/* Production memory-policy selection.
 *
 * `EpisodicRetrieval` admits SDM or its IVF/HNSW-like control; `KvEviction`
 * admits Hopfield or the LRU/H2O controls.  A retired frontier mechanism is
 * never selected: the matched classical control is returned together with the
 * typed retirement record.  `force_frontier` models a caller (or an env flag)
 * trying to bypass retirement: the request is RED, selects nothing and claims
 * nothing.  An unpaired use/backend is a typed NODATA, never a guess. */
enum class Plan13MemoryUse : uint8_t { EpisodicRetrieval = 0, KvEviction = 1 };

enum class Plan13MemoryBackend : uint8_t {
    None = 0,
    Sdm = 1,
    Hopfield = 2,
    IvfHnsw = 3,
    Lru = 4,
    H2o = 5,
};

struct Plan13MemorySelection {
    Plan13MemoryUse use = Plan13MemoryUse::EpisodicRetrieval;
    Plan13MemoryBackend requested = Plan13MemoryBackend::None;
    Plan13MemoryBackend selected = Plan13MemoryBackend::None;
    bool frontier_requested = false;
    bool frontier_selected = false;
    bool retired = false;
    bool cutwire_red = false;
    bool advantage_claimed = false;
    std::string verdict;
    std::string reason;
    std::string disable_flag;
};

const char* plan13_memory_use_name(Plan13MemoryUse use) noexcept;
const char* plan13_memory_backend_name(Plan13MemoryBackend backend) noexcept;

Plan13MemorySelection plan13_select_memory_backend(
    Plan13MemoryUse use, Plan13MemoryBackend requested,
    bool force_frontier = false);

} // namespace cyber::modellab
