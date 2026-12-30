#pragma once

/*
 * Bounded seal-repair policy (cyber::seal)
 * ========================================
 *
 * When a cycle fails to seal, the conductor may run at most M bounded repair
 * attempts.  This module is the PURE policy that decides what one attempt is
 * allowed to change - never the bar:
 *
 *   - `directive_for_reason()` maps the exact typed P5/T4 rejection to one
 *     fixed action.  The set is closed; an unrecognized reason is a typed STOP
 *     (`NODATA:repair-policy-unknown:<reason>`), never a blind retry.
 *   - `MutationEvidence` carries the mutator's survivor rows (line / kind /
 *     classification / bounded before-after mutant line text) plus the
 *     coverage status, kill rate and exclusion count.
 *     `serialize_mutation_evidence()` renders a BOUNDED prompt block (byte cap,
 *     entry cap, control characters stripped) and `filter_excluded()` drops the
 *     survivors that are not evidence against the oracle (PROVEN_EQUIVALENT,
 *     UNREACHABLE).
 *   - `SealAttemptLedger` is the attempt accounting: one row per attempt, a
 *     hard cap M, and the invariant that `sealed` can only be true for an
 *     attempt whose action was not STOP.
 *
 * A repair may change only the target symbol/file (bounded), the diff scope
 * (narrower), the oracle (stronger or re-resolved), the synthesis prompt or
 * the attempt metadata.  `SealRepairDirective` deliberately has NO threshold
 * field: there is nothing to lower.  The mutation bar stays
 * max(cfg.min_kill_rate, kFloorMutationKillRate) wherever it is evaluated.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::seal {

/* The closed action set.  `Stop` is the fail-closed default. */
enum class SealRepairAction : std::uint8_t {
    Stop = 0,
    RepairSplice,
    RetargetSymbol,
    NarrowDiff,
    RequestNewSynthesis,
    RefreshOracle,
    NewAxis,
    MoreSamples,
    ReclassifyGoal,
    TransportRetry,
    Count
};

const char* seal_repair_action_name(SealRepairAction action) noexcept;
bool        seal_repair_action_from_string(std::string_view name,
                                          SealRepairAction* out) noexcept;

/* One attempt's instruction.  `reason_to_record` is the exact typed reason
 * that goes into the attempt ledger (for an unknown reason it is the typed
 * `NODATA:repair-policy-unknown:...` record).  `consumes_attempt` is false
 * only for a retryable provider transport failure: that is a retry inside the
 * same seal attempt, not a new one.  `detail` is a bounded, human-readable
 * explanation - never a threshold and never a blob of evidence. */
struct SealRepairDirective {
    SealRepairAction action = SealRepairAction::Stop;
    std::string      reason_to_record;
    bool             consumes_attempt = true;
    std::string      detail;
    /* Classified refusal family (compile|splice|oracle|mutation|tost|rights|
     * integrity|authority|control|budget|transport|no-diff|exception|unknown).
     * The action still carries the authority; this lets callers derive a
     * stable family from the same classification without re-parsing. */
    std::string      failure_class;
    /* Canonical, bounded repeat key: diagnostic tails, hashes and numeric
     * values are normalized so the same refusal is detectable across attempts
     * even when its log line varies. */
    std::string      refusal_signature;
    /* True only when the action is a no-attempt transient retry. */
    bool             transient = false;
};

/* Canonical repeat key for any typed refusal reason. Deterministic, bounded,
 * locale-independent; preserves the leading vocabulary so distinct refusal
 * classes never collide while normalizing volatile line numbers, rates,
 * timestamps and hex digests. */
std::string canonical_refusal_signature(std::string_view reason);

/* Deterministic refusal family for a typed reason. Never invents a class:
 * an unrecognized reason is "unknown" (which maps to a typed STOP). */
std::string classify_refusal_reason(std::string_view reason);

/* Escalation for a refusal seen `repeat_count` times (including the current
 * attempt). Repeating a repair action cannot be the whole policy: each repeat
 * advances one rung along a deterministic finite ladder until it either
 * reaches a different action or an honest STOP carrying a typed
 * `NODATA:refusal-stuck:<signature>` record. Hard STOPs are never changed. */
SealRepairDirective escalate_repeated_refusal(const SealRepairDirective& directive,
                                              std::uint32_t repeat_count);

/* Fixed policy table (see DESIGN W25-SEALDESIGN 3.3):
 *
 *   T4_CLAIM_SYNTH_REJECTED                   -> REPAIR_SPLICE
 *                                               (RETARGET_SYMBOL if the target
 *                                                is not a real definition, or
 *                                                synthesis produced no
 *                                                candidate / no fixable
 *                                                structure; REQUEST_NEW_SYNTHESIS
 *                                                for a duplicate/no-diff/no-change
 *                                                candidate)
 *   offline-no-template / no-fixable-structure -> RETARGET_SYMBOL
 *   RED:NO_MUTANTS                           -> RETARGET_SYMBOL when the
 *                                               target is not a real
 *                                               definition, else NARROW_DIFF
 *                                               (then re-synthesize)
 *   no-covered-mutants / coverage-line-missing -> REFRESH_ORACLE, then narrow
 *   no-viable-mutants                        -> RETARGET_SYMBOL
 *   RED:MUTATION_BELOW_85PCT                  -> REQUEST_NEW_SYNTHESIS
 *   tost-not-adopted                         -> NEW_AXIS / MORE_SAMPLES /
 *                                               RECLASSIFY (sub-selected from
 *                                               the named policy leg)
 *   provider transport NODATA (leading or
 *   nested inside a phase rejection)         -> TRANSPORT_RETRY
 *                                               (consumes_attempt = false)
 *   SABOTAGE / rights / Landlock             -> STOP
 *   anything else                            -> STOP with a typed record
 *
 * The function is total and pure: same inputs, same directive.
 */
SealRepairDirective directive_for_reason(std::string_view typed_reason,
                                         bool real_definition);

/* One surviving mutant as the prompt needs it.  `classification` is the
 * mutator's own label (SURVIVED_COVERED, SUSPECTED_EQUIVALENT,
 * PROVEN_EQUIVALENT, UNREACHABLE, ...).  `before` and `after` are the bounded
 * before/after mutant line text from the mutator (empty when unavailable);
 * the serializer applies its own field cap and control-character stripping. */
struct MutationSurvivor {
    std::uint32_t line = 0;
    std::string   kind;
    std::string   classification;
    std::string   before = {};
    std::string   after = {};
};

/* Bounded mutation evidence for the next synthesis prompt.  `excluded` is the
 * mutator's honest count of mutants it removed from the adjusted denominator
 * (unreachable + provably equivalent); it is preserved in the block. */
struct MutationEvidence {
    std::vector<MutationSurvivor> survivors;
    std::string                   coverage_status;
    double                        kill_rate = 0.0;
    std::uint32_t                 excluded = 0;

    /* Drops survivors whose classification is PROVEN_EQUIVALENT or
     * UNREACHABLE - neither is evidence against the oracle.  Returns how many
     * rows were dropped; `excluded` is not modified (it is the mutator's
     * count, not ours). */
    std::size_t filter_excluded();
};

/* Hard bounds for the rendered block. */
struct MutationPromptCaps {
    std::size_t max_bytes = 2048;
    std::size_t max_entries = 32;
    std::size_t max_field_bytes = 96;
};

/* Renders the bounded `[PRIOR_SEAL_REJECTION]` prompt block.  Guarantees:
 *   - size() <= caps.max_bytes (0 when max_bytes == 0);
 *   - at most caps.max_entries survivor rows;
 *   - every field is capped and contains no control characters;
 *   - when rows are dropped, a typed `[TRUNCATED dropped=<n> ...]` marker is
 *     emitted when it fits.
 * Deterministic for equal inputs.
 */
std::string serialize_mutation_evidence(const MutationEvidence& evidence,
                                        const MutationPromptCaps& caps = {});

/* ============================================================================
 * Durable shrink-retry ladder
 * ============================================================================
 *
 * The shrink ladder (attempt count, current hole cap, typed reason) must
 * survive a process boundary: the daemon builds a new pipeline per meta cycle,
 * so an in-memory repair context is not enough.  The pipeline persists this
 * record by GOAL identity in its control WAL (table `shrink_retry_state`) and
 * merges it with any in-process context.  The merge is monotone: the ladder
 * never rewinds and the cap never widens.
 */
struct ShrinkRetryRecord {
    uint32_t    attempt = 0;
    uint32_t    hole_cap_tokens = 0;
    std::string typed_reason;
};

/* Stable goal identity.  The per-cycle hns_id cannot key a ladder that
 * outlives the cycle; the project + plan/goal id + the target it drives can. */
std::string shrink_retry_goal_key(std::string_view project_id,
                                 std::string_view plan_id,
                                 std::string_view target_file,
                                 std::string_view target_symbol);

/* Merges the in-process state (`has_request`) with the durable record
 * (`has_durable`).  The higher attempt wins; at an equal attempt the smaller
 * nonzero cap wins (never widen), and the typed reason follows the winning
 * source.  An empty side is the identity. */
ShrinkRetryRecord merge_shrink_retry(bool has_request,
                                    const ShrinkRetryRecord& request,
                                    bool has_durable,
                                    const ShrinkRetryRecord& durable);

/* One recorded attempt. */
struct SealAttemptRecord {
    std::uint32_t    attempt = 0;
    SealRepairAction action = SealRepairAction::Stop;
    std::string      reason;
    bool             sealed = false;
};

/* Attempt accounting.  `attempt` is the next attempt index: 0 is the original
 * cycle, 1..max_attempts are the repairs, so a ledger admits at most
 * max_attempts + 1 rows.  `sealed` is written only by a successful record. */
struct SealAttemptLedger {
    std::uint32_t                  attempt = 0;
    std::uint32_t                  max_attempts = 0;
    bool                           sealed = false;
    std::vector<SealAttemptRecord> records;

    /* Appends one row.  Refuses (leaving the ledger untouched, with a typed
     * message in *err when err != nullptr) when the ledger is exhausted or
     * when the attempt is claimed sealed for a STOP action.  A TRANSPORT_RETRY
     * row does not advance `attempt`. */
    bool record(SealRepairAction action, std::string reason, bool sealed_outcome,
                std::string* err = nullptr);

    /* No more attempts may be recorded: sealed, or every index consumed. */
    bool exhausted() const noexcept;

    /* Attempts still recordable (0 when exhausted). */
    std::uint32_t remaining() const noexcept;

    /* Rows already recorded with the same canonical refusal signature. */
    std::uint32_t count_refusal_signature(std::string_view signature) const noexcept;

    const SealAttemptRecord* last() const noexcept;
};

} // namespace cyber::seal
