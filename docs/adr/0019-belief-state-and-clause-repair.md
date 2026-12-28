# ADR-0019: Belief-state memory and clause-level mask repair

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** control plane owner, verification owner, synthesis owner
- **Confidence:** medium
- **Supersedes:** none

## Context

Long autonomous synthesis and repair loops lose epistemic discipline in two ways:
(1) raw transcripts grow unboundedly and repeat already-refuted claims without
distinguishing receipt-backed facts from guesses, and (2) whole-answer resampling
wastes model calls discarding mostly-correct drafts when only one or two clauses
violated the verifier. Without a typed, hash-chained belief store and localized
clause repair, a loop cannot prove what flipped a belief or restrict edits to the
failing spans.

## Options considered

1. **Raw transcript replay + full resampling** - simple, but repeats refuted
   claims and wastes calls on whole-draft rewrites.
2. **Unchecked summary memory + token-level masking** - compresses context, but
   lets unsupported flips mutate memory and breaks clause structure during infill.
3. **Surprise-gated belief state + clause-level mask repair (chosen)** - durable
   memory admits only justified state transitions, and repair localizes strictly
   to verifier-flagged clauses with explicit receipts.

## Decision

`include/cyber/belief_state.hpp` defines `cyber::control::belief::BeliefState`
with four typed clause states (`Verified`, `Open`, `Contradicted`, `NoData`).
Durable writes via `apply()` pass a surprise gate requiring a genuine state
flip and sufficient typed evidence (`EvidenceKind::VerifierReceipt` for
`Verified`/`Contradicted`); rejected proposals are never appended to the
hash-chained entry log. Prompt conditioning via `condition_context()` is opt-in
and reproduces the raw transcript byte-for-byte when disabled (cut-wire).

`include/cyber/clause_repair.hpp` defines `cyber::clause_repair::run_clause_repair()`.
It maps verifier failures strictly to whole-clause spans, protects marker lines
(`@@`, `--- `, `+++ `, `error:`, `ERROR:`, `path=`) by default, writes a
`MaskReceipt` (`before_sha`, `after_sha`, `verdict`) per step, and degrades
explicitly to `DegradedToResampling` when masked share exceeds configured
thresholds. No fill is accepted until the verifier re-checks the spliced draft
clean.

## Consequences

- **Positive:** refuted facts stay visibly contradicted with receipt provenance;
  tampering with belief history is detected at the exact index; repair calls
  target failing clauses deterministically.
- **Negative:** this in-core belief record cites evidence references rather than
  verifying them against on-disk KG storage (`NODATA:belief-state-not-wired-to-kg`);
  clause repair falls back to resampling when damage is widespread.
- **Backout:** pass `use_belief_state = false` to `condition_context()` and set
  `ClauseRepairConfig::enabled = false` to restore raw transcripts and
  whole-answer resampling.

## Evidence

`include/cyber/belief_state.hpp`, `src/control/belief_state.cpp`,
`include/cyber/clause_repair.hpp`, `src/control/clause_repair.cpp`,
`tests/test_belief_state.cpp`, `tests/test_clause_repair.cpp`.
