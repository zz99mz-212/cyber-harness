# ADR-0053: Unified Refusal Engine, Canonical Signatures, and Bounded Repeat Escalation

- **Date:** 2026-12-28
- **Status:** Accepted (implementation + unit regressions observed in `test_seal_repair`, `test_plan02_failure_disposition`, `test_meta_orchestrator`, `test_autonomous_pipeline`; live campaign receipts pending)
- **Deciders:** Control / Seal Policy / Meta-Orchestrator / Verification
- **Confidence:** high for deterministic classification/escalation semantics; live sealed-cycle impact remains `TARGET` until campaign receipts exist.
- **Supersedes:** none (extends ADR `0001` control/seal discipline and `0002` refusal handling)

## Context

Refusal handling was duplicated across `cyber::seal::directive_for_reason`,
`cyber::control::classify_failure`, `cyber::meta::derive_dial`,
`cyber::meta::repair_directive_for_reason`, and
`MetaOrchestrator::is_retryable_reason`. The copies disagreed on production
vocabulary (`no-oracle`, `line-not-covered`, compile/ABI refusals, control-gate
holds, case-folded rights refusals), and repeat detection compared raw reason
prefixes, so changing numbers such as `rate=0.42` or `n=12` made the same
refusal look new and could burn the repair/expansion budget without escalating.

## Decision

1. **One refusal policy authority.** `cyber::seal::classify_refusal_reason`
   and `directive_for_reason` classify all typed refusals case-insensitively
   into stable families (compile, splice, oracle, mutation, tost, rights,
   integrity, authority, control, budget, transport, no-diff, exception,
   unknown) and map them to the existing closed `SealRepairAction` set. Unknown
   reasons remain a typed `STOP` with `NODATA:repair-policy-unknown:`.
2. **Canonical repeat signatures.** `canonical_refusal_signature` produces a
   bounded, deterministic, locale-independent key that strips `[...]`
   diagnostics, normalizes `key=value` numeric values and hex digests, and
   collapses whitespace/control characters. `SealAttemptLedger` counts prior
   unsealed rows by this signature.
3. **Finite escalation, never blind retry.** `escalate_repeated_refusal`
   advances repeated actions one rung per repeat until a different action or a
   typed `STOP` whose ledger record is `NODATA:refusal-stuck:<signature>...`.
   Hard stops (rights, integrity, authority, unknown, control, budget) and
   already-STOP directives are never changed. Transient transport/control-gate
   refusals remain non-attempt-consuming on first occurrence and stop honestly
   if repeated without progress.
4. **Production consumption.** `seal_repair_step` escalates through the
   ledger; `derive_dial` classifies through the engine; `repair_directive_for_reason`
   renders structured steering from the same decision; `is_retryable_reason`
   fails closed on hard-stop families; `MetaOrchestrator::failure_class` strips
   trailing volatile `key=value` diagnostic segments for stable repeat counts;
   `FailureDisposition::classify_failure` recognizes the expanded production
   tokens.

## Consequences

- **Positive:** all refusal surfaces agree on family/action/hard-stop semantics;
  a changing diagnostic tail can no longer hide a stuck loop; repeated repair
  actions escalate deterministically to a distinct action or typed STOP; the
  mutation bar and seal thresholds are unchanged.
- **Negative:** additional public policy helpers were added to
  `include/cyber/seal_repair.hpp` (baseline recorded in
  `docs/adr/api-baseline.txt` and `docs/adr/fitness-manifest.tsv`); callers that
  previously relied on an unrecognized reason yielding an ad hoc directive now
  receive the shared hard-stop/steering semantics.
- **Backout:** revert the helper wiring in `seal_repair_step`, `derive_dial`,
  `repair_directive_for_reason`, `is_retryable_reason`, and `failure_class`;
  the closed action set and threshold fields remain unchanged.

## Evidence

- `include/cyber/seal_repair.hpp`, `src/control/seal_repair.cpp`,
  `src/control/autonomous_pipeline.cpp`, `src/control/failure_disposition.cpp`,
  `src/control/meta_orchestrator.cpp`.
- Regressions: `tests/test_seal_repair.cpp`,
  `tests/test_plan02_failure_disposition.cpp`,
  `tests/test_meta_orchestrator.cpp`, `tests/test_autonomous_pipeline.cpp`.
- Status: unit tests are the observed evidence; no sealed campaign receipt is
  claimed by this ADR and any live metric remains `TARGET`/`NODATA` until a
  sealed receipt exists.
