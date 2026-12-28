#pragma once

/* Clause-level mask-repair (B289, harness diffusion M2).
 *
 * Whole-answer resampling wastes model calls on drafts that are mostly
 * right. This module localizes a verifier's typed failures to whole
 * CLAUSES (lines / typed clause nodes, never tokens), masks only the
 * worst spans with an explicit placeholder, asks an injected infill
 * callback to fill those placeholders given the surviving context plus
 * the typed counterexamples, splices the fills back, and re-verifies.
 * A fill is never presented as a repair until the verifier re-checks
 * the spliced draft clean.
 *
 * Termination is one of:
 *   - verifier-clean            -> AcceptedClean (the only mask-repair accept)
 *   - fixed-point               -> StallFixedPoint (same mask re-selected,
 *                                  typed NODATA)
 *   - budget-exhausted          -> BudgetExhausted (typed NODATA listing the
 *                                  remaining failures)
 *   - damage too widespread     -> DegradedToResampling (honest: the repair
 *                                  path declines and, when a whole-answer
 *                                  resampler is injected, falls back to it,
 *                                  labelled as resampling, never as repair)
 *   - repair disabled           -> DisabledRejected
 *
 * Every mask/fill writes a receipt {span, reason, before_sha, after_sha,
 * verdict}. Protected lines (error:/path/hunk-header shaped lines) are
 * never removed silently: by default they are not maskable at all, and
 * when cfg.mask_protected is set their exact removed text is recorded
 * in the receipt.
 *
 * Selection is deterministic: failures are scored
 * severity * (2 - confidence) (violated clause x low confidence),
 * grouped by expanded clause span, sorted by score descending with a
 * stable (start_line, clause_id) tie-break. Same draft + same verifier
 * + same callbacks + same seed => byte-identical trace.
 */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::clause_repair {

/* One typed verifier failure against one clause span. Lines are 1-based
 * inclusive; when start_line == 0 the byte span [byte_start, byte_end)
 * is used and expanded outward to whole clauses. confidence is the
 * verifier's confidence in the clause as-is, in [0,1] (low confidence
 * clauses are masked first); severity weights the clause. */
struct VerifierFailure {
    std::string clause_id;       /* typed, e.g. "CLAUSE:arithmetic-op" */
    std::string reason;          /* typed counterexample text */
    std::uint32_t start_line = 0;
    std::uint32_t end_line = 0;
    std::size_t byte_start = 0;
    std::size_t byte_end = 0;
    double confidence = 0.5;
    double severity = 1.0;
};

struct VerifierReport {
    std::vector<VerifierFailure> failures;
    bool clean() const noexcept { return failures.empty(); }
};

using VerifierFn = std::function<VerifierReport(std::string_view draft)>;

/* One masked clause span: whole lines, with their byte range. */
struct ClauseSpan {
    std::uint32_t start_line = 0; /* 1-based inclusive */
    std::uint32_t end_line = 0;   /* 1-based inclusive */
    std::size_t byte_start = 0;
    std::size_t byte_end = 0;     /* half-open, includes line terminators */
    std::string clause_id;        /* worst failure id covering this span */
    double score = 0.0;
    bool protected_line = false;
};

struct InfillRequest {
    std::string masked_text;      /* draft with every selected span masked */
    std::string placeholder;      /* this span's explicit placeholder */
    ClauseSpan span;
    std::vector<VerifierFailure> counterexamples; /* failures on this span */
    std::string surviving_context;                /* == masked_text */
    std::uint64_t seed = 0;
    std::uint32_t step = 0;
};

/* Returns the fill text for the placeholder. Empty = no fill. */
using InfillFn = std::function<std::string(const InfillRequest& req)>;

/* Whole-answer resampler (fallback only, never labelled repair). */
using ResampleFn = std::function<std::string(std::uint64_t seed, std::uint32_t attempt)>;

struct ClauseRepairConfig {
    bool enabled = true;
    std::uint32_t max_steps = 4;
    std::uint32_t max_spans_per_step = 3;
    /* Degrade to resampling when the masked share exceeds this fraction
     * of clauses (or bytes) -- patching most of a draft is resampling
     * with extra steps and must be labelled as such. */
    double degrade_clause_fraction = 0.35;
    double degrade_byte_fraction = 0.35;
    std::uint64_t seed = 0;
    bool mask_protected = false;
    std::vector<std::string> protected_markers = {
        "@@", "--- ", "+++ ", "error:", "ERROR:", "path="};
};

enum class ClauseRepairOutcome : std::uint8_t {
    AcceptedClean = 0,      /* mask-repair fill re-verified clean */
    AcceptedViaResampling,  /* degraded; whole resample re-verified clean */
    StallFixedPoint,
    BudgetExhausted,
    DegradedToResampling,   /* declined to mask-repair; no clean resample */
    DisabledRejected,
    NoVerifier,
    NoInfillCallback,
    AlreadyClean,
    Count
};

const char* clause_repair_outcome_name(ClauseRepairOutcome outcome) noexcept;

/* {span, reason, before_sha, after_sha, verdict} per mask/fill. */
struct MaskReceipt {
    std::uint32_t step = 0;
    ClauseSpan span;
    std::string reason;           /* worst covering failure id + reason */
    std::string before_sha;       /* sha256 of the span text before masking */
    std::string after_sha;        /* sha256 of the fill spliced in */
    std::string draft_before_sha; /* sha256 of the whole draft before the step */
    std::string draft_after_sha;  /* sha256 of the whole draft after splicing */
    std::string placeholder;
    std::string verdict;          /* filled-unverified -> verified-* after re-check */
    bool protected_line = false;
    std::string removed_text;     /* exact removed clause text (protected lines) */
};

struct ClauseRepairResult {
    bool accepted = false; /* true ONLY after a clean re-verification */
    ClauseRepairOutcome outcome = ClauseRepairOutcome::BudgetExhausted;
    std::string typed_reason; /* NODATA:/outcome detail; empty when accepted clean */
    std::string text;         /* final draft; when !accepted it is NOT a repair */
    std::vector<MaskReceipt> receipts;
    std::vector<VerifierFailure> remaining_failures;
    std::vector<std::string> trace_lines;
    std::uint64_t model_calls = 0;     /* infill calls */
    std::uint64_t resample_calls = 0;  /* whole-answer resample calls */
    std::uint64_t verifier_calls = 0;
    bool degraded = false;
    std::uint64_t protected_removals_recorded = 0;
    double elapsed_seconds = 0.0;
};

struct ResamplingResult {
    bool accepted = false;
    std::string text;
    std::uint64_t model_calls = 0;
    std::uint64_t verifier_calls = 0;
    double elapsed_seconds = 0.0;
};

/* --- span helpers (exported for tests / pipeline reuse) --- */

bool is_protected_line(std::string_view line,
                       const std::vector<std::string>& markers);

/* Expands a failure (line- or byte-addressed) to a whole-clause span in
 * `text`. Returns false when the span does not intersect the text. */
bool expand_failure_to_clause(std::string_view text, const VerifierFailure& failure,
                              const std::vector<std::string>& protected_markers,
                              ClauseSpan* out);

/* Groups overlapping failures, scores them, sorts worst-first, caps at
 * `max_spans`. Deterministic. Clause spans in the result are disjoint
 * and sorted by start_line for masking, carrying their score. */
std::vector<ClauseSpan> select_worst_spans(std::string_view text,
                                           const std::vector<VerifierFailure>& failures,
                                           std::uint32_t max_spans,
                                           const std::vector<std::string>& protected_markers);

std::string mask_placeholder(std::uint32_t index, const ClauseSpan& span);

/* Replaces every selected span (descending byte order) with its
 * placeholder line. `placeholders` receives them in span order. */
std::string mask_spans(std::string_view text, const std::vector<ClauseSpan>& spans,
                       std::vector<std::string>* placeholders);

/* Replaces each placeholder (first occurrence, in span order) by its
 * fill. Fills are spliced verbatim; a fill still containing any of the
 * placeholders is left as-is so the verifier sees it fail. */
std::string splice_fills(std::string_view masked_text,
                         const std::vector<std::string>& placeholders,
                         const std::vector<std::string>& fills);

std::string mask_receipt_to_line(const MaskReceipt& receipt);

/* --- the loop --- */

ClauseRepairResult run_clause_repair(std::string_view draft, const VerifierFn& verifier,
                                     const InfillFn& infill,
                                     const ClauseRepairConfig& cfg = {},
                                     const ResampleFn& resampler = {});

/* Baseline for comparison: whole-answer resampling. Each attempt is one
 * full model call; accepted only on a clean verification. */
ResamplingResult run_whole_resampling(const VerifierFn& verifier, const ResampleFn& resampler,
                                      std::uint32_t max_calls, std::uint64_t seed = 0);

} // namespace cyber::clause_repair
