#pragma once

/*
 * Prompt ideation (Plan 02 §23-25, Plan 18 §17).
 *
 * Turns the operator's prompt history into typed, ranked, architecture-ready
 * candidates. The chain is:
 *
 *   prompt records -> domain classification -> clause decomposition
 *                  -> ranked IdeationCandidate -> overdelivery proposals
 *
 * Invariants:
 *   - Deterministic: containers are ordered, scores are rounded, JSON keys are
 *     sorted, and the batch digest is a sorted join. Two equal corpora yield
 *     byte-identical output regardless of input order.
 *   - Typed absence: a record without stored text is NODATA, never an empty
 *     prompt that reads as "nothing was asked". A candidate without a resolved
 *     target file carries an empty target list and a NODATA verdict; it is
 *     never given a fabricated path.
 *   - No claim of implementation: a candidate and an overdelivery entry are
 *     proposals. They never assert that the work is done.
 *   - Rights: text is read only from the history ledger the caller already
 *     populated under consent; this module never opens a source store and
 *     never writes.
 */

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::ideate {

/* ============================================================================
 * 1. Prompt records
 * ========================================================================== */

struct PromptRecord {
    std::string user_id;
    std::string project;
    std::string session;
    std::string project_path; /* source project root, when the store knows it */
    std::string text;
    uint64_t    ts_ns = 0;
    std::string sha256;
    /* local|foreign. Empty until assigned by assign_origin_scopes(). */
    std::string origin_scope;
};

/* The harness is the only thing this module ideates for. All prompt corpora may
 * be read for themes, but work is scoped to harness_root. A relative target is
 * resolved against harness_root. An empty harness_root means "no location
 * policy supplied": a candidate with a target then cannot be proven in scope. */
struct ScopePolicy {
    std::string harness_root;
    std::string harness_project_id;
};

/* local when project_path resolves under harness_root (or, when the path is
 * unknown, project == harness_project_id); foreign otherwise. */
std::string origin_scope_for(const ScopePolicy& scope, const PromptRecord& record);

/* Fills PromptRecord::origin_scope for every record. */
void assign_origin_scopes(std::vector<PromptRecord>& records, const ScopePolicy& scope);

/* Reads user-prompt records that carry stored text out of a HistoryStore
 * SQLite ledger (read-only). Only kind='user_prompt' rows are prompts; the
 * ledger's assistant_final and tool_call rows are never returned. Records that
 * are hashes-only are never guessed: when no user prompt has text the call
 * returns false and `nodata` is "NODATA:hashes-only" when nothing has text at
 * all, or "NODATA:no-user-prompts" when text exists only for non-prompt kinds
 * (also "NODATA:history-empty", "NODATA:history-db-missing",
 * "NODATA:history-db-unreadable", "NODATA:history-schema-missing",
 * "NODATA:sqlite-unavailable"). A negative stored epoch is clamped to 0, never
 * wrapped into a huge unsigned timestamp. On success `nodata` is cleared and
 * the return value is true. */
bool load_prompt_text(const std::string& history_db, std::vector<PromptRecord>* out,
                      std::string* nodata);

/* ============================================================================
 * 2. Domain classification
 * ========================================================================== */

enum class Domain { Technology = 0, Physics, Math, Systems, Meta, Unknown };

const char* domain_name(Domain domain) noexcept;

struct DomainClassification {
    Domain      domain = Domain::Unknown;
    double      confidence = 0.0;
    /* Matched lexicon terms, in table order (deterministic). */
    std::vector<std::string> evidence_terms;
    /* Every non-zero domain score, highest first then name. */
    std::vector<std::pair<std::string, double>> scores;
};

/* Weighted keyword + phrase classifier. The lexicon and weights live in the
 * implementation; matching is lowercase token / phrase based and fully
 * deterministic. `Unknown` is returned when the best score is below the
 * minimum evidence floor or when two domains tie - an ambiguous prompt is not
 * forced into a domain. Confidence is (best/total) * (best/(best+2)). */
DomainClassification classify_domain(std::string_view text);

/* ============================================================================
 * 3. Clause decomposition
 * ========================================================================== */

struct Clause {
    std::string              raw;
    std::string              normalized; /* lowercase, punctuation stripped, stopwords removed */
    std::vector<std::string> directives; /* build, implement, ensure, prove, measure, ... */
    std::vector<std::string> objects;    /* remaining content terms */
    std::vector<std::string> constraints;/* bounded, receipt, avx2, 12d, deterministic, ... */
};

/* Splits on sentence terminators, semicolons and newlines (a '.' inside a path
 * or a decimal does not split), then normalizes and dedupes by normalized
 * clause. Order of first appearance is preserved. */
std::vector<Clause> decompose_clauses(std::string_view text);

/* ============================================================================
 * 4. Candidates
 * ========================================================================== */

struct IdeationCandidate {
    std::string              id;
    std::string              title;
    std::string              narrative;
    std::string              domain_name;
    std::string              source_project;
    std::string              source_prompt_sha;
    std::vector<std::string> evidence_terms;
    std::vector<std::string> target_files_guess;
    std::string              proposed_plane;
    std::string              proposed_plan;
    double                   score = 0.0;
    /* Ranking aid only: occurrences x project diversity x (1 + 0.1 x challenge
     * depth). It never asserts that the candidate is implemented. */
    double                   frontier_score = 0.0;
    uint32_t                 occurrences = 0;
    std::vector<std::string> example_shas;
    /* local | external-capability. external-capability means the candidate is a
     * borrowed theme from a foreign project: target empty, no foreign path. */
    std::string              source_scope;
    std::string              verdict; /* CANDIDATE | NODATA:<reason> */
};

/* True only when a resolved target lies under harness_root, or when the
 * candidate is a theme-only external-capability candidate with an empty target
 * and the typed verdict NODATA:target-unresolved. An out-of-scope target is
 * rejected with NODATA:out-of-scope-project:<project> in the candidate verdict. */
bool in_scope(const ScopePolicy& scope, const IdeationCandidate& candidate);

/* Ranks deduplicated clauses by
 *   occurrences x domain weight x project diversity x recency decay
 * (recency is relative to the newest prompt in the corpus, half-life 30 days).
 * `known_planes` is the only source of a proposed plane; a domain with no
 * matching plane yields an empty plane and a NODATA verdict. Target files are
 * only taken from path-like tokens that literally appear in a LOCAL prompt; a
 * foreign prompt contributes themes only. The result is sorted (frontier score
 * desc, score desc, id asc) and truncated to `max_candidates` (0 = unbounded). */
std::vector<IdeationCandidate> decompose_prompts(
    const std::vector<PromptRecord>& prompts,
    const std::vector<std::string>& known_planes, const ScopePolicy& scope = {},
    std::size_t max_candidates = 16);

/* Canonical JSON with sorted keys and fixed number formatting. */
std::string to_canonical_json(const IdeationCandidate& candidate);

/* One SHA-256 over the canonical JSON of every candidate, sorted by id. */
std::string batch_digest(const std::vector<IdeationCandidate>& candidates);

/* ============================================================================
 * 5. Overdelivery
 * ========================================================================== */

struct Overdelivery {
    std::string ask;
    std::string beyond_ask;
    std::string justification;
    std::string proposed_test;
};

/* For each candidate, derives what a top professional would add beyond the
 * literal ask, each with a falsifiable test. Every entry is a proposal: the
 * justification states that it is not implemented. Bounded to four entries. */
std::vector<Overdelivery> overdeliver(const IdeationCandidate& candidate);

/* ============================================================================
 * 6. Assumption challenge
 * ========================================================================== */

struct AssumptionChallenge {
    std::string assumption;
    std::string why_it_may_be_wrong;
    std::string breaking_experiment;
    std::string recommendation;
};

/* At least one challenge per candidate, never empty. Combines domain templates,
 * prompt-language cues (industry, narrative, assume, why, impossible, standard,
 * parallel, files, test, fast) and always attacks an assumption in the
 * OPERATOR's own ask. Every challenge carries a concrete breaking experiment;
 * none of them claims the work is done. Bounded to six entries. */
std::vector<AssumptionChallenge> challenge_assumptions(const IdeationCandidate& candidate);

/* ============================================================================
 * 7. Latent intent
 *
 * The operator rarely says everything he wants. This section reads a prompt
 * corpus for the behaviours and aspects that were implied but not asked for
 * explicitly, and turns them into evidence-cited, ranked upgrade intents.
 *
 * Signal extraction (deterministic, documented):
 *   quality-bar   verbs and adverbs that raise the bar rather than name a task:
 *                 ensure/properly/completely/end-to-end (completeness),
 *                 never/always/must (invariant), high fidelity/advanced/next
 *                 generation (frontier), unified (unification),
 *                 deterministic (determinism), clean room (isolation),
 *                 verify/prove (verification), measure (measurement);
 *   contrast      "not just X but Y" / "not only X but (also) Y" / "instead of
 *                 X": Y (or the alternative to X) is the latent intent;
 *   universal     everything/all/every/every last/whole -> completeness;
 *   correction    a leading "no", or "wrong"/"again" anywhere -> a theme the
 *                 harness keeps missing;
 *   process       orchestrate/fan out/in parallel/monitor/relaunch/dev mode ->
 *                 autonomy.
 *
 * Themes are grouped by a normalized key: lowercase, stopwords removed,
 * minimally stemmed (ing/ed/es/s), sorted and deduped. Occurrences count one
 * per prompt that carries a theme (not per word), and contexts are the distinct
 * normalized clauses. Evidence quotes are REAL substrings of an input clause,
 * trimmed and truncated to max_quote_chars; they are never paraphrased.
 *
 * Confidence MODEL (not a measurement), 6 decimals:
 *   frequency = min(1, occurrences / 5)
 *   diversity = min(1, contexts / 3)
 *   recency   = mean normalized position of the occurrences in the corpus
 *               (0 = oldest prompt, 1 = newest; 1 when the corpus has one item)
 *   confidence = 0.50*frequency + 0.30*diversity + 0.20*recency
 * Recency reads the input as chronological, so a permutation of the corpus may
 * change confidence by design; equal input yields a byte-identical report.
 *
 * Honesty: an intent needs occurrences >= min_occurrences AND a real evidence
 * quote. Anything below the floor is counted in `dropped` (theme -> count),
 * never emitted. An empty (or all-blank) corpus is NODATA:no-prompts; a corpus
 * with no signal at all is NODATA:no-intent-signals.
 *
 * Taxonomy (theme -> target modules; a documented routing hint, never a claim):
 *   determinism   src/core, src/metrology
 *   verification  src/metrology/verifier.cpp, src/metrology
 *   autonomy      src/control/meta_orchestrator.cpp, src/control/session_dag.cpp
 *   unification   src/control/plan_router.cpp, src/control
 *   completeness  src/control/plan_router.cpp, src/storage
 *   frontier      src/cognitive/model_lab.cpp, src/fortress
 *   measurement   src/metrology, src/metrology/tost_pmu.cpp
 *   honesty       src/core, src/metrology
 *   isolation     src/fortress, src/sandbox
 *   invariant     src/core, src/metrology
 *   correction    src/metrology/verifier.cpp, src/control
 *   default       src/control
 * ========================================================================== */

struct IntentConfig {
    /* An intent below this many occurrences is dropped, not emitted. */
    std::size_t min_occurrences = 2;
    /* 0 = unbounded, matching the candidate chain. */
    std::size_t max_intents = 0;
    /* Evidence quotes are truncated to this many characters (a prefix of a
     * real clause, so still a substring). */
    std::size_t max_quote_chars = 160;
    /* Contexts kept per intent (sorted, first N). */
    std::size_t max_contexts = 8;
};

struct LatentIntent {
    std::string id; /* normalized theme sha */
    std::string theme, inferred_need;
    std::string evidence_quote; /* a REAL substring of an input, <= 160 chars */
    std::size_t occurrences = 0;
    double      confidence = 0;
    std::vector<std::string> target_modules, contexts;
};

struct IntentReport {
    std::vector<LatentIntent>      intents;
    std::map<std::string, size_t>  dropped;
    std::vector<std::string>      nodata;
    std::string                   sha256;
};

/* Ranks latent intents from a prompt corpus. Sorted by (confidence desc,
 * occurrences desc, id asc), then capped at max_intents. */
IntentReport infer_latent_intents(const std::vector<std::string>& prompts,
                                  const IntentConfig& config = {});

} // namespace cyber::ideate
