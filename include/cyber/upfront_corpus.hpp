#pragma once

/*
 * cyber::upfront - "train the harness upfront?" experiment.
 *
 * The operator question: can every local database, session store and
 * workspace index be leveraged to train the harness upfront?
 *
 * This module answers it with a measurement, never an assertion:
 *
 *   1. build_corpus() reads the real local sources READ-ONLY - the harness
 *      agent-history ledger (only interactions with stored text; a
 *      hashes-only record is typed NODATA, never an empty-but-ok document),
 *      the workspace index (repo/file/symbol names, qnames and languages) and
 *      the plan corpus (every .md under plans/, recursively).  Documents are deduplicated by content
 *      sha256 and carry provenance {source, id, sha256, tokens}.  The held-out
 *      split is assigned BY DOCUMENT (never by token).
 *
 *   2. train_upfront() trains cyber::modellab on the train documents and
 *      scores the held-out documents once.  The matched controls are
 *      uniform(vocab) and a fair n-gram control whose counts come ONLY from
 *      the train split.  The verdict is BeatsUniform / BeatsNgram / NoData.
 *
 *   3. export_upfront_distill_manifest() emits the accepted (train-split,
 *      high-value) documents in cyber::learn's distillation JSONL schema.
 *
 *   4. answer_upfront_question() states the measured conclusion together with
 *      the corpus size and training cost; anything unmeasured stays NODATA.
 *
 * Honesty contract:
 *   - no model is described as having learned anything without its measured
 *     bits-per-byte and the matched controls;
 *   - a missing source is NODATA:<reason>, never zero;
 *   - the held-out split is never used for a decision or exported.
 */

#include "cyber/model_lab.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::upfront {

/* ============================================================================
 * Corpus
 * ========================================================================== */

enum class CorpusSource : uint8_t { AgentHistory = 0, WorkspaceIndex = 1, PlanCorpus = 2 };

inline constexpr uint32_t kCorpusSourceCount = 3;

const char* corpus_source_name(CorpusSource source) noexcept;

struct CorpusDocument {
    CorpusSource          source = CorpusSource::PlanCorpus;
    std::string           id;     /* stable provenance identity */
    std::string           sha256; /* sha256 of `text` (dedupe key) */
    std::string           text;   /* raw document text */
    std::vector<uint32_t> tokens; /* byte-level tokens, 0..255 */
    bool                  heldout = false;
};

/*
 * Per-source census.  `status` is "FOUND" or "NODATA:<reason>".  A source that
 * is found but contributes no text (e.g. a hashes-only agent ledger) is FOUND
 * with nodata_records > 0 and documents == 0 - the absence is typed, not zero.
 */
struct SourceCensus {
    CorpusSource            source = CorpusSource::AgentHistory;
    bool                    found = false;
    std::string             status = "NODATA:not-probed";
    uint64_t                records_seen = 0;
    uint64_t                documents = 0;
    uint64_t                duplicates = 0;
    uint64_t                nodata_records = 0;
    uint64_t                text_bytes = 0;
    uint64_t                tokens = 0;
    std::vector<std::string> nodata_lines; /* bounded, summarized reasons */
};

struct CorpusManifest {
    std::vector<CorpusDocument> documents; /* deduplicated, deterministic order */
    std::vector<SourceCensus>  sources;
    uint32_t                   vocab = 256;
    std::string                tokenizer = "byte";
    double                     heldout_fraction = 0.10;
    uint64_t                   total_tokens = 0;
    uint64_t                   train_tokens = 0;
    uint64_t                   heldout_tokens = 0;
    uint64_t                   train_documents = 0;
    uint64_t                   heldout_documents = 0;
    std::string                digest; /* sha256 over the canonical manifest rows */
    std::vector<std::string>   nodata_lines;
};

/*
 * Bounds are explicit: the full local workspace index holds hundreds of
 * thousands of files, so the corpus is capped and every dropped item is
 * counted as a bound, never silently forgotten.  An empty path disables that
 * source.
 */
struct CorpusOptions {
    std::filesystem::path history_db;
    std::filesystem::path workspace_db;
    std::filesystem::path plans_root;
    double                heldout_fraction = 0.10;
    uint64_t              heldout_seed = 0xC0FFEEULL;
    uint64_t              max_documents_per_source = 512;
    uint64_t              max_tokens_per_document = 2048;
    uint64_t              max_total_tokens = 65536;
};

/*
 * Read the three sources read-only, tokenize, dedupe and split.  Deterministic:
 * identical inputs produce an identical manifest digest.
 */
CorpusManifest build_corpus(const CorpusOptions& options);

/* Documents of each split, in manifest order (train first, held-out last). */
std::vector<std::vector<uint32_t>> train_sequences(const CorpusManifest& manifest);
std::vector<std::vector<uint32_t>> heldout_sequences(const CorpusManifest& manifest);

/* Canonical text serialization and its inverse (lossless round-trip). */
std::string serialize_manifest(const CorpusManifest& manifest);
std::optional<CorpusManifest> parse_manifest(std::string_view text);

/* ============================================================================
 * Bounded training run
 * ========================================================================== */

struct UpfrontTraining {
    modellab::TrainingReport model;
    modellab::TrainingReport::Verdict verdict = modellab::TrainingReport::Verdict::NoData;
    std::string verdict_text;
    uint64_t    parameters = 0;
    uint64_t    train_tokens = 0;
    uint64_t    heldout_tokens = 0;
    uint32_t    vocab = 0;
    double      seconds = 0.0; /* measured wall time of this run */
};

/*
 * Train `spec` on the train split and score the held-out split once.  The
 * n-gram control is fit on the train split only (never in-sample).  `spec`'s
 * vocab must cover the corpus alphabet (byte corpus -> vocab >= 256).
 */
UpfrontTraining train_upfront(const CorpusManifest& manifest, const modellab::ModelSpec& spec,
                              std::size_t steps, double lr);

/* ============================================================================
 * Distillation export
 * ========================================================================== */

/*
 * Accepted documents = train-split documents with >= min_tokens tokens (the
 * held-out split is never exported).  The result is cyber::learn's canonical
 * distillation JSONL manifest (schema cyber.distill.v1), consumable by the
 * model-learning pipeline.  Returns NODATA:<reason> as the manifest line when
 * nothing is accepted.
 */
std::string export_upfront_distill_manifest(const CorpusManifest& manifest,
                                            uint64_t min_tokens = 64);

/* ============================================================================
 * Operator answer
 * ========================================================================== */

/*
 * The measured conclusion: corpus size, training time, held-out bpb with its
 * interval, the controls and the verdict.  `retrieval_bpb` is a measured
 * retrieval baseline when one exists; pass NaN (the default) when retrieval
 * has not been measured on this corpus - the answer then says so instead of
 * inventing a comparison.
 */
std::string answer_upfront_question(const CorpusManifest& manifest,
                                    const UpfrontTraining& training,
                                    double retrieval_bpb = stats::kNaN);

} // namespace cyber::upfront
