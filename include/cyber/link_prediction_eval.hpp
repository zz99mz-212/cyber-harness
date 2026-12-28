#pragma once

/* ============================================================================
 * Plan 04 - deterministic, pre-registered link-prediction evaluation harness
 *
 * Covers the measurement surface behind:
 *   REQ-D04-01  12-D sparse embedding improves link prediction (held-out MRR)
 *   REQ-D04-02  66-plane relation channel beats dense (link-prediction MRR)
 *   REQ-D04-06  PPR ranking beats degree/BFS (recall@k / downstream accuracy)
 *   REQ-D04-07  12-D/66-plane features improve change classification (F1)
 *   CW_A04_SYNTHETIC_PROVENANCE   provenance must come from a real receipt
 *   CW_A04_CONNECTED_FRACTION_UNEVIDENCED  no evidence-less metric claim
 *
 * Design rules (Plan 04 §6/§7.2 and the harness honesty laws):
 *   - A metric is never a bare pass. Every verdict is typed and every result
 *     carries a canonical-JSON payload and its SHA-256 receipt digest.
 *   - Held-out data is required for a measured verdict. Without it the result
 *     is NODATA:no-heldout-corpus, never a zero or a pass.
 *   - A tampered pre-registration / dataset, a train/test leak, or a
 *     provenance digest mismatch is RED:, not a warning.
 *   - Missing provenance is NODATA:provenance-absent (Plan 04 §7.2).
 *   - The synthetic fixture mode is labelled SYNTHETIC and its verdict is
 *     MODEL:synthetic-corpus. It is a unit-test fixture, not a benchmark.
 *   - Statistics are the deterministic cyber::stats primitives (Ch 15):
 *     paired TOST and exact Clopper-Pearson intervals. This module adds no
 *     second implementation of either.
 * ========================================================================== */

#include "cyber/statistics.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::linkpred {

inline constexpr char kPreregSchema[] = "cyber.link_prediction.prereg.v1";
inline constexpr char kCorpusSchema[] = "cyber.link_prediction.corpus.v1";
inline constexpr char kPredictionsSchema[] = "cyber.link_prediction.predictions.v1";
inline constexpr char kReceiptSchema[] = "cyber.link_prediction.receipt.v1";

inline constexpr char kMeasuredLabel[] = "MEASURED";
inline constexpr char kSyntheticLabel[] = "SYNTHETIC";

/* ----------------------------------------------------------------------------
 * Identity, provenance and epoch
 * ------------------------------------------------------------------------- */
enum class Metric : std::uint8_t { Mrr = 0, HitsAtK = 1 };

const char* metric_name(Metric metric) noexcept;
std::optional<Metric> parse_metric(std::string_view text) noexcept;

/* Strict lowercase SHA-256 hex (64 characters). */
bool is_sha256_hex(std::string_view hex) noexcept;

/* Plan 04 §7.2: every row carries a producer/evidence identity. `epoch_id`
 * names the index epoch (Plan 04 §7.2, Plan 19 registry), `source_repo` and
 * `source_commit` bind the claim to a repository state, and `evidence_sha256`
 * is the SHA-256 of the evidence bundle (here: the corpus content digest). */
struct Provenance {
    std::string source_repo;
    std::string source_commit;
    std::string epoch_id;
    std::string evidence_sha256;
};

bool provenance_identity_complete(const Provenance& provenance) noexcept;
bool provenance_complete(const Provenance& provenance) noexcept;

/* ----------------------------------------------------------------------------
 * Pre-registration
 * ------------------------------------------------------------------------- */
struct Prereg {
    std::string  schema{kPreregSchema};
    std::string  experiment_id;
    std::string  hypothesis;
    std::string  dataset_sha256;  /* digest of the held-out corpus */
    std::string  split_id;        /* e.g. "train:64/valid:8/test:32" */
    std::uint64_t seed = 0;
    Metric       metric = Metric::Mrr;
    std::uint32_t hits_k = 10;    /* used by Hits@k */
    double       equivalence_lower = -0.02; /* TOST SESOI lower bound */
    double       equivalence_upper = 0.02;  /* TOST SESOI upper bound */
    double       alpha = 0.05;
    std::string  control_id;
    Provenance   provenance;
    /* Seal over prereg_canonical_json(); empty means unsealed. */
    std::string  prereg_sha256;
};

/* Canonical JSON of every pre-registered field except the seal itself. */
std::string prereg_canonical_json(const Prereg& prereg);
std::string prereg_sha256(const Prereg& prereg);
void        seal_prereg(Prereg& prereg);

/* ----------------------------------------------------------------------------
 * Corpus and predictions
 * ------------------------------------------------------------------------- */
struct Corpus {
    std::string schema{kCorpusSchema};
    std::string dataset_id;
    std::string split_id;
    std::string label{kMeasuredLabel}; /* MEASURED | SYNTHETIC */
    Provenance  provenance;
    std::vector<std::string> train_edge_ids;
    std::vector<std::string> test_edge_ids; /* held-out */
};

struct RankedQuery {
    std::string   query_id;     /* the held-out edge id */
    std::uint32_t rank = 0;         /* 1-based candidate rank, 0 = missed */
    std::uint32_t control_rank = 0; /* 1-based matched-control rank, 0 = missed */
};

struct Predictions {
    std::string schema{kPredictionsSchema};
    std::vector<RankedQuery> queries;
};

bool corpus_is_synthetic(const Corpus& corpus) noexcept;

/* Canonical JSON is order-independent for the edge sets (sorted) so a corpus
 * digest identifies content, not insertion order. */
std::string corpus_canonical_json(const Corpus& corpus);
std::string corpus_content_sha256(const Corpus& corpus);
std::string predictions_canonical_json(const Predictions& predictions);
std::string predictions_sha256(const Predictions& predictions);

/* ----------------------------------------------------------------------------
 * Metrics and paired statistics
 * ------------------------------------------------------------------------- */
struct RankMetrics {
    double        mrr = 0.0;
    double        hits_at_k = 0.0;
    std::uint64_t hits = 0;
    std::uint64_t n = 0;
};

/* MRR / Hits@k over one ranking column (candidate or matched control). */
RankMetrics rank_metrics(const std::vector<RankedQuery>& queries,
                         std::uint32_t k, bool control) noexcept;

/* Per-query score vector: reciprocal rank (MRR) or the 0/1 hit indicator. */
std::vector<double> per_query_scores(const std::vector<RankedQuery>& queries,
                                     Metric metric, std::uint32_t k,
                                     bool control);

struct TostOutcome {
    bool   valid = false;
    bool   equivalent = false;
    double diff = cyber::stats::kNaN; /* mean(candidate - control) */
    double ci_lo = cyber::stats::kNaN;
    double ci_hi = cyber::stats::kNaN;
    double p_lower = cyber::stats::kNaN;
    double p_upper = cyber::stats::kNaN;
};

/* Paired TOST against asymmetric equivalence bounds (lower, upper):
 *   H0_lower: diff <= lower, H0_upper: diff >= upper.
 * Equivalent iff both one-sided p-values < alpha, i.e. the (1-2*alpha) CI lies
 * inside (lower, upper). n < 2, unequal lengths, non-finite input, lower >=
 * upper or alpha outside (0, 0.5) -> valid == false.
 *
 * Implemented by centring on (lower+upper)/2 and delegating to the
 * deterministic cyber::stats::tost_paired margin test; the shift leaves the
 * standard error unchanged and the reported diff/CI are shifted back. */
TostOutcome paired_equivalence_tost(const std::vector<double>& candidate,
                                    const std::vector<double>& control,
                                    double lower, double upper,
                                    double alpha) noexcept;

/* Typed verdict policy. Never returns a bare success token. */
std::string classify_link_verdict(const TostOutcome& tost, bool heldout,
                                  bool synthetic) noexcept;

/* ----------------------------------------------------------------------------
 * Evaluation receipt
 * ------------------------------------------------------------------------- */
struct Evaluation {
    std::string schema{kReceiptSchema};
    std::string verdict; /* RED: | NODATA: | MODEL: | PASS: | FAIL: | INCONCLUSIVE: */
    std::string label;   /* MEASURED | MODEL | NODATA | RED */
    bool        measured = false; /* true only for a measured verdict */
    RankMetrics candidate;
    RankMetrics control;
    TostOutcome tost;
    cyber::stats::Interval hits_ci; /* exact Clopper-Pearson for candidate Hits@k */
    std::uint64_t leaked_edges = 0;
    std::string dataset_sha256;
    std::string predictions_sha256;
    std::string prereg_sha256;
    Provenance  provenance;
    std::string receipt_sha256;

    /* Canonical payload (everything except receipt_sha256). */
    std::string payload_json() const;
    /* Canonical payload plus the receipt seal. */
    std::string to_json() const;
};

/* Full fail-closed evaluation. Check order (documented):
 *   pre-registration shape -> provenance -> seal -> corpus shape ->
 *   corpus provenance -> dataset digest -> evidence/epoch identity ->
 *   train/test leak -> held-out presence -> predictions -> metrics/TOST.
 * Every returned Evaluation has a receipt_sha256. */
Evaluation evaluate_link_prediction(const Prereg& prereg, const Corpus& corpus,
                                    const Predictions& predictions);

/* ----------------------------------------------------------------------------
 * Deterministic synthetic fixture (MODEL only)
 * ------------------------------------------------------------------------- */
enum class SyntheticMode : std::uint8_t { ModelBetter = 0, ModelWorse = 1, Tied = 2 };

struct SyntheticFixture {
    Prereg      prereg;
    Corpus      corpus;
    Predictions predictions;
};

/* Deterministic tiny fixture for unit tests. The corpus label is SYNTHETIC
 * and the evaluation verdict can never be PASS. */
SyntheticFixture make_synthetic_fixture(std::uint64_t seed = 7,
                                        SyntheticMode mode = SyntheticMode::ModelBetter,
                                        std::size_t n_queries = 32);

} // namespace cyber::linkpred
