# ADR-0022: Shared experiment receipt validation and retirement policy

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** metrology owner, discovery owner, assurance owner
- **Confidence:** high
- **Supersedes:** none

## Context

Multiple R&D surfaces (benchmark inventor, frontier arena, hypothesis tournament,
discovery) evolved distinct receipt structs. Without a shared structural
validator, a surface could alter its decision rule after observing results, omit
a matched control, report a positive verdict without evidence references, or keep
stalled hypotheses alive indefinitely.

## Options considered

1. **Per-surface ad-hoc validators** - duplicates honesty checks and drifts
   across subsystems.
2. **Replace every surface receipt schema** - breaks existing persisted receipt
   content addresses and digests.
3. **Sidecar shared receipt + deterministic retirement policy (chosen)** -
   preserves existing surface digests while enforcing one pre-registration,
   control, evidence, and turnover contract beside them.

## Decision

`include/cyber/experiment_receipt.hpp` defines `cyber.experiment_receipt.v1`
(`ExperimentReceipt`), sealed strictly in order via `seal_experiment_receipt()`
(pre-registration digest over design fields first, full `payload_sha256` second).
`validate_experiment_receipt()` refuses missing/NODATA `baseline_id`, missing
`decision_rule`, tampered pre-registration or payload digests, positive/killed/rejected
verdicts lacking `evidence_refs`, and `NoData` verdicts lacking a typed reason.
`observe_retire_round()` enforces a conservative `RetireCondition` (default:
4 rounds without `>= 0.02` improvement, `min_evidence = 2`, `max_age_rounds = 64`),
with `RetireCondition::disabled()` as the explicit cut-wire.

## Consequences

- **Positive:** post-hoc decision-rule edits fail closed; matched controls and
  evidence links are checked uniformly; stalled directions retire cleanly.
- **Negative:** structural validation alone never promotes a claim — callers
  must still verify the underlying external artifacts and measurements.
- **Backout:** keep `RetireCondition::enabled = false` to freeze turnover; leave
  sidecar validation observational while existing per-surface receipts stay intact.

## Evidence

`include/cyber/experiment_receipt.hpp`, `src/control/experiment_receipt.cpp`,
`tests/test_benchmark_inventor.cpp`, `tests/test_discovery.cpp`,
`tests/test_frontier_arena.cpp`, `tests/test_tournament.cpp`.
