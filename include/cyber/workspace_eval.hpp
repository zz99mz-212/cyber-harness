#pragma once

/*
 * Plan 19 §12 / Plan 20 §2.9-§3 measurement surface: cross-repository
 * precision receipt over a hand-labelled edge set, plus promotion/triage
 * receipt counts and a dry-run replay.
 *
 * This module is a read-only evaluator.  It consumes snapshots of the
 * workspace proposal representation (`cyber::kg::Proposal`), the persisted
 * promotion audit rows (`cyber::kg::PromotionAuditRow`) and the concept-miner
 * audit (`cyber::kg::PromotionAudit`).  It never opens the workspace ledger,
 * never promotes a proposal and never mutates production state.
 *
 * Honesty rules (Plan 16 §2.2a, REQ-A20-18/19/20):
 *  - No labelled edge set is `NODATA:no-labelled-edge-set`, never a pass and
 *    never a fabricated zero.
 *  - A malformed label is `NODATA:malformed-labelled-edge`; a duplicate
 *    (from_uid, to_uid) label is `RED:duplicate-labelled-edge` - a label set
 *    with two contradictory verdicts for one edge cannot be scored.
 *  - A proposed edge that the labelled set does not accept is a false
 *    positive: "unlabelled" is not evidence of correctness.  The receipt
 *    counts those rows separately (`unlabelled`).
 *  - A labelled set with no accepted edge has no recall: the field stays NaN
 *    and `recall_state` is `NODATA:no-positive-labels`.
 *  - Precision is certified only by the one-sided 95 % Clopper-Pearson lower
 *    bound (`cyber::stats::clopper_pearson`), never by the point estimate.
 *  - Every receipt carries a deterministic, order-independent SHA-256 over its
 *    canonical row and the sorted input digests; a tampered receipt fails
 *    `verify_receipt()`.
 *  - The shipped `oracles/workspace_labeled_edges.tsv` is a hand-written
 *    FIXTURE, not a benchmark: its default label is `MODEL:fixture` and it can
 *    never produce a `MEASURED` claim.
 */

#include "cyber/concept_miner.hpp"
#include "cyber/symbol_resolver.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::workspace_eval {

/* One hand-labelled edge pair.  `accepted` is the independent ground truth
 * (the reviewer's verdict), never the triage queue's own opinion. */
struct LabelledEdge {
    std::string from_uid;
    std::string to_uid;
    bool        accepted = false;
    std::string basis; /* optional label provenance, e.g. "lsp-definition" */
};

/* One edge the matcher/producer proposed or promoted. */
struct ProposedEdge {
    std::string from_uid;
    std::string to_uid;
    std::string basis;
};

/* The triage queue as counts.  `suppressed + promoted == proposed` holds by
 * construction; `unreceipted` counts promotions that no open proposal
 * justifies (REQ-A20-20 violation). */
struct TriageCounts {
    uint64_t proposed = 0;    /* unique proposal candidate pairs */
    uint64_t promoted = 0;    /* candidate pairs with a promotion audit row */
    uint64_t suppressed = 0;  /* proposed - promoted */
    uint64_t unreceipted = 0; /* promotion rows with no originating proposal */
};

/* "OK:no-proposals" | "OK:zero-promoted-baseline" | "OK:triage" |
 * "RED:unreceipted-promotion". */
std::string triage_state(const TriageCounts& counts);

struct EvalConfig {
    double      precision_floor = 0.99; /* CP95 lower bound required to PASS */
    std::string label = "MODEL:fixture"; /* MEASURED only from a real labelled set */
    TriageCounts triage;
};

struct EvalReceipt {
    /* "OK" | "NODATA:<reason>" | "RED:<reason>" */
    std::string status = "NODATA:not-run";
    /* "PASS:cross-repo-precision" | "RED:cross-repo-precision-below-floor" |
     * "NODATA:<reason>". */
    std::string verdict = "NODATA:not-run";
    std::string label = "MODEL:fixture";

    uint64_t labelled = 0;   /* labelled edge pairs */
    uint64_t positives = 0;  /* labelled accepted pairs */
    uint64_t proposed = 0;   /* unique proposed pairs */
    uint64_t true_positives = 0;
    uint64_t false_positives = 0; /* contradicted + unlabelled proposed pairs */
    uint64_t false_negatives = 0; /* accepted pairs never proposed */
    uint64_t unlabelled = 0;      /* proposed pairs absent from the labelled set */

    /* NaN is a typed absence, never a zero.  `recall_state` and `status`
     * carry the reason. */
    double      precision = 0.0;
    double      recall = 0.0;
    std::string recall_state = "NODATA:not-run";
    double      cp95_lower = 0.0;
    double      precision_floor = 0.99;

    TriageCounts triage;
    std::string  triage_state = "OK:no-proposals";

    /* Canonical single-line row and its SHA-256 receipt. */
    std::string row;
    std::string receipt_sha256;
    /* Digests of the sorted inputs the row was measured over. */
    std::string labelled_sha256;
    std::string proposed_sha256;

    bool ok() const noexcept { return status == "OK"; }
};

/* Parse the labelled-edge TSV:
 *   from_uid <TAB> to_uid <TAB> accepted(0|1) <TAB> basis
 * Blank lines and '#' comments are skipped.  Returns false with a typed
 * `error` ("NODATA:..." | "RED:...") on a malformed or duplicate row; `out`
 * then holds no partial set. */
bool parse_labelled_tsv(std::string_view text,
                        std::vector<LabelledEdge>& out,
                        std::string* error);

/* Evaluate proposed edges against the labelled set.  Deterministic and
 * order-independent: inputs are canonicalised (sorted, proposals deduped)
 * before any count is taken. */
EvalReceipt evaluate_edges(const std::vector<LabelledEdge>& labelled,
                           const std::vector<ProposedEdge>& proposed,
                           EvalConfig config = {});

/* Snapshot helpers over the production representations (read-only). */
std::vector<ProposedEdge> proposed_edges_from_proposals(
    const std::vector<cyber::kg::Proposal>& proposals);
std::vector<ProposedEdge> promoted_edges_from_audit(
    const std::vector<cyber::kg::PromotionAuditRow>& promotions);

/* Triage counts for a proposal snapshot plus the promotion audit rows that
 * claim to have drained it.  Never writes to either input. */
TriageCounts snapshot_triage(
    const std::vector<cyber::kg::Proposal>& proposals,
    const std::vector<cyber::kg::PromotionAuditRow>& promotions,
    std::vector<ProposedEdge>* proposed_out = nullptr);

/* Counts as reported by the concept miner's own promotion audit.  The
 * miner's proposed and suppressed pairs both entered triage, so the queue is
 * their sum; a queue entry is suppressed exactly when it was not promoted.
 * Its `promoted` is contractually 0; any promotion is unreceipted by
 * construction and turns triage_state into a RED. */
TriageCounts triage_from_audit(const cyber::kg::PromotionAudit& audit);

/* Evaluate the promoted edges of a workspace snapshot (the edges that need a
 * precision certificate) against the labelled set, with the triage counts of
 * the same snapshot in the receipt. */
EvalReceipt evaluate_workspace_snapshot(
    const std::vector<cyber::kg::Proposal>& proposals,
    const std::vector<cyber::kg::PromotionAuditRow>& promotions,
    const std::vector<LabelledEdge>& labelled,
    EvalConfig config = {});

struct ReplayReceipt {
    std::string status = "NODATA:not-run"; /* OK | NODATA | RED */
    std::string first_sha256;
    std::string replay_sha256;
    EvalReceipt first;
    EvalReceipt replay;

    bool deterministic() const noexcept {
        return status == "OK" && !first_sha256.empty() &&
               first_sha256 == replay_sha256;
    }
};

/* Dry-run replay: evaluate the same inputs twice, once in the given order and
 * once reversed, and compare receipt SHAs.  No state is written. */
ReplayReceipt dry_run_replay(const std::vector<LabelledEdge>& labelled,
                             const std::vector<ProposedEdge>& proposed,
                             EvalConfig config = {});

/* Exact one-sided 95 % Clopper-Pearson lower bound of successes/trials.
 * NaN for trials == 0 or successes > trials. */
double cp95_lower(uint64_t successes, uint64_t trials);

/* Canonical text hashed into `receipt_sha256` (row + sorted input digests). */
std::string canonical_receipt_input(const EvalReceipt& receipt);

/* Recompute the row and SHA from the receipt's own fields.  False when the
 * receipt was tampered with (or is structurally incomplete). */
bool verify_receipt(const EvalReceipt& receipt);

} // namespace cyber::workspace_eval
