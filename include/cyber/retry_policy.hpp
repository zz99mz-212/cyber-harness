#pragma once

/*
 * Dynamic retry / relaunch control for the conductor.
 *
 * This is not a fixed loop count.  The controller works a documented STRATEGY
 * SPACE, one rung per attempt:
 *
 *   retry -> narrow-scope -> alternate-approach -> decompose -> reformulate
 *         -> new-oracle -> escalate
 *
 * Every rung is either ATTEMPTED (the attempt's instruction changes and names
 * the rung) or explicitly RULED OUT with a reason (for example "no oracle
 * hook" or "target not decomposable").  A repeated diagnostic never stops the
 * controller by itself: it advances to the next rung.  The controller stops
 * only when every rung has been attempted or ruled out, or on a fatal error /
 * a hard budget.  The conductor can add new rungs at runtime with
 * `extend_options()`, so a stop is never final while a new option can be added.
 *
 * Contract
 * --------
 *  - `Fatal` is never retried.  `Success` is terminal.  `NoProgress` is a
 *    signal, not a stop: it advances the strategy space like any other failure.
 *  - Identical diagnostics (normalized: trimmed, whitespace-collapsed,
 *    lower-cased) are reported in the instruction and drive the ladder; they do
 *    not terminate the run.
 *  - `options_exhausted()` is true only when every rung is attempted or ruled
 *    out.  The typed stop reason is `NODATA:options-exhausted`.
 *  - Attempt/time budget exhaustion is typed: `NODATA:retry-budget-exhausted`.
 *  - Backoff is a pure function of the attempt number and a seed: no sleeps in
 *    library code, and the same seed always yields the same delay sequence.
 *  - `extend()` raises the attempt ceiling (recorded in the receipt),
 *    `extend_options()` adds strategy rungs, and `reconfigure()` takes effect
 *    on the next decision.
 *  - `receipt()` is canonical JSON: sorted keys, no insignificant whitespace,
 *    one row per attempt with its SHA-256, outcome, instruction delta, the full
 *    option table with each rung's outcome, and the final decision.
 */

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::retry {

struct RetryPolicy {
    uint32_t max_attempts      = 3;
    uint64_t backoff_base_ms   = 250;
    uint64_t backoff_max_ms    = 8000;
    /* Fractional jitter in [0,1]: a delay d is scaled by (1 +/- jitter) and
     * then capped at backoff_max_ms.  0 = the exact exponential sequence
     * base, 2*base, 4*base, ... capped at max. */
    double   jitter            = 0.2;
    /* Retained for configuration compatibility.  A repeated diagnostic no
     * longer stops the run; the strategy ladder governs no-progress behavior.
     * The value is still surfaced when an instruction reports a repeat. */
    uint32_t no_progress_limit = 2;
    bool     escalate_on_repeat = true;
};

struct RetryBudget {
    uint32_t max_total_attempts = 16;
    uint64_t max_total_ms       = 0; /* 0 = unbounded */
};

enum class AttemptOutcome { Success, Retryable, Fatal, NoProgress };

/* Stable machine-readable name, e.g. "Retryable". */
const char* attempt_outcome_name(AttemptOutcome outcome) noexcept;

/* ------------------------------------------------- typed transport taxonomy
 *
 * HTTP statuses are classified once, here, so every transport agrees:
 *
 *   429, 408 (timeout), and every 5xx (502/503/504 included) -> Retryable
 *   400, 401, 403, 404 and every other 4xx              -> Fatal (no retry)
 *   0 ("no HTTP status observed")                      -> Fatal
 *
 * A transport timeout is retryable even when it carries no HTTP status.
 * `extra_attempts` is what one classification grants on its own; a bounded
 * executor still stops at RetryPolicy::max_attempts.
 */
struct RetryClass {
    AttemptOutcome outcome        = AttemptOutcome::Fatal;
    uint32_t       extra_attempts = 0;
    std::string    reason; /* "http:429", "http:503", "timeout", "http:400" */

    bool retryable() const noexcept { return outcome == AttemptOutcome::Retryable; }
};

RetryClass classify_http_status(int http_status) noexcept;

/* `timed_out` wins over the status: a timeout is retryable even with status 0. */
RetryClass classify_transport(int http_status, bool timed_out) noexcept;

/* Original narrow entry point kept for existing transport callers. */
AttemptOutcome http_attempt_outcome(int http_status) noexcept;

/* ------------------------------------------- strictly bounded retry loop
 *
 * The transport-facing counterpart of RetryController: the controller
 * decides, this loop executes.  It performs at most max(1, max_attempts)
 * calls, never sleeps, and never retries a non-Retryable outcome.  Delays come
 * from RetryController::backoff_ms, hence they are deterministic in
 * (attempt, seed, policy) and bounded by [backoff_base_ms, backoff_max_ms]
 * once past the first retry.
 */
struct RetryStepResult {
    AttemptOutcome outcome    = AttemptOutcome::Retryable;
    std::string     error;      /* typed last error, e.g. "http:503" */
    uint64_t        elapsed_ms = 0;
};

struct RetryRunResult {
    AttemptOutcome       outcome      = AttemptOutcome::Retryable;
    uint32_t             attempts     = 0;
    uint64_t             delay_sum_ms = 0;
    std::string          last_error;
    std::vector<uint64_t> delays_ms;

    bool success() const noexcept { return outcome == AttemptOutcome::Success; }
};

using RetryAttemptFn = std::function<RetryStepResult(uint32_t attempt)>;

RetryRunResult execute_with_retry(const RetryPolicy& policy, uint64_t seed,
                                  const RetryAttemptFn& attempt);

struct Attempt {
    uint32_t       n = 0;
    std::string    instruction;
    std::string    diagnostics;
    AttemptOutcome outcome = AttemptOutcome::Retryable;
    uint64_t       elapsed_ms = 0;
    std::string    sha256; /* filled by record() when empty */
};

/* The documented default strategy ladder, in order. */
std::vector<std::string> default_option_ladder();

class RetryController {
public:
    explicit RetryController(RetryPolicy policy, RetryBudget budget, uint64_t seed = 0);

    /* Decides whether the attempt `a` may be followed by another one.
     * On false, `why` (when non-null) receives the typed reason; on true it is
     * cleared.  `a` may or may not already have been passed to record(). */
    bool should_retry(const Attempt& a, std::string* why) const;

    /* Instruction for the attempt after `a`.  Always differs from the
     * previous attempt's instruction, names the next strategy rung, folds in
     * the diagnostics, and reports repeated diagnostics. */
    std::string next_instruction(const Attempt& a) const;

    /* Appends an attempt and marks the strategy rung named by its instruction
     * (or the next pending rung) as attempted.  Returns false (and records
     * nothing) when `n` is non-zero and not greater than the last recorded
     * attempt number.  A zero `n` is assigned the next sequence number, and an
     * empty `sha256` is filled from the attempt's canonical payload. */
    bool record(Attempt a);

    /* Grants `extra_attempts` more attempts for this run (conductor decision). */
    void extend(uint32_t extra_attempts, std::string reason);

    /* Appends new strategy rungs at runtime.  Duplicate and empty names are
     * ignored.  The added rungs start as pending. */
    void extend_options(std::vector<std::string> options);

    /* Explicitly rules a pending rung out, with the reason recorded in the
     * receipt.  Returns false when the rung is unknown or no longer pending. */
    bool rule_out_option(std::string_view name, std::string reason);

    /* True only when every rung is attempted or ruled out. */
    bool options_exhausted() const;

    /* Replaces the policy; effective on the next decision. */
    void reconfigure(RetryPolicy policy);

    std::vector<Attempt> history() const;
    std::string          receipt() const;

    /* Delay before attempt `attempt_number` (1-based; attempt 1 has no delay).
     * Deterministic in (attempt_number, seed, policy). */
    uint64_t backoff_ms(uint32_t attempt_number) const;

    /* Ceiling on attempts: max(policy.max_attempts, rung count) plus runtime
     * extensions (saturating).  The strategy space is never cut short by the
     * policy's attempt cap alone. */
    uint32_t allowed_attempts() const;

    const RetryPolicy& policy() const noexcept { return policy_; }
    const RetryBudget& budget() const noexcept { return budget_; }

private:
    struct Option {
        enum class Status { Pending, Attempted, RuledOut };
        std::string name;
        Status      status = Status::Pending;
        uint32_t    attempt = 0;
        std::string reason;
    };

    uint32_t streak(const Attempt& a) const;
    Option*  find_pending(std::string_view name);
    void     mark_attempt(uint32_t n, const std::string& instruction);

    RetryPolicy policy_;
    RetryBudget budget_;
    uint64_t    seed_ = 0;
    uint32_t    extra_attempts_ = 0;
    std::vector<Attempt> history_;
    std::vector<Option>  options_;
    struct Extension {
        uint32_t    extra = 0;
        std::string reason;
    };
    std::vector<Extension> extensions_;
};

} // namespace cyber::retry
