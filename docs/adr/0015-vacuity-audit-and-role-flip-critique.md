# ADR-0015: Vacuity audit for proofs and role-flip critique receipts

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** proof owner, conversation owner, judge owner
- **Confidence:** medium
- **Supersedes:** none

## Context

Two different "passes" can be empty. A proof can succeed vacuously: the
specification never rejects anything, the subject was never exercised, or a
trivially broken subject would still satisfy it. And a self-review can be
misled by role labels: a reviewer told an artifact is its own output misses a
bug it catches when the identical artifact is attributed to the user. Both are
cases where a green-looking result carries no information.

`include/cyber/proof_engine.hpp` now adds `VacuityRequest`, `VacuityOptions`,
`VacuityReceipt`, `SubjectMutant`, `default_subject_mutants`, `audit_vacuity`,
`accept_claim`, `ProofAcceptance` and `kVacuityAuditCutWire`.
`include/cyber/conversation.hpp` adds `CritiqueTurn`, `CritiqueReceipt`,
`make_critique_turn`, `dispatch_critique_turn`, `persist_critique_receipt`,
`kCritiqueRoleFlipMarker`, `ConversationStore::append_critique_receipt` and
`critique_receipts`.

## Options considered

1. **Accept the base certificate** - simplest, but a vacuous proof passes.
2. **Random mutation only** - finds some vacuity, but is non-deterministic and
   cannot be receipted reproducibly.
3. **Deterministic mutant audit with an explicit vacuity verdict, plus a
   durable role-flip receipt (chosen)** - reproducible, receipted, honest about
   inconclusive cases.

## Decision

`audit_vacuity` runs a deterministic mutant set (`default_subject_mutants`)
against the specification and produces a `VacuityReceipt` with per-mutant
`MutantVerdict`s (`killed`, `survived`, `unresolved`) and a SHA-256.
`accept_claim` accepts only when there is a base certificate *and* the audit does
not leave the claim vacuous; otherwise it returns a `ProofAcceptance` with a
typed reason from the closed vocabulary (`NODATA:specification-missing`,
`NODATA:subject-missing`, `NODATA:vacuity-no-mutants`, `NODATA:mutant-cap`,
`NODATA:mutant-missing`, `NODATA:mutant-not-total`,
`NODATA:mutant-not-semantics-changing`, `NODATA:mutant-equivalence-unproven`,
`NODATA:no-base-verdict`, `NODATA:no-accepted-base-proof`,
`NODATA:vacuity-inconclusive`, `NODATA:no-audit-verdict`,
`NODATA:start-spins-size-mismatch`). `kVacuityAuditCutWire` disables the audit
for a controlled comparison; `vacuity_audit_enabled` reports it.

The critique role flip is deterministic and text-preserving: the artifact body
is byte-identical and only its outer attribution changes, behind the typed
`[CRITIQUE-ROLE-FLIP:v1]` marker. The original turn is never mutated;
`CritiqueReceipt` binds `original_sha256` and `prompt_sha256` and is append-only
in the conversation store, so a flip can be audited after the fact.

## Consequences

- **Positive:** a vacuous proof is no longer a pass; a role flip is recoverable
  and attributable; every inconclusive case is typed rather than green.
- **Negative:** the audit costs an extra deterministic run and adds a large
  NODATA vocabulary (mutant-*, vacuity-*); mutant equivalence is often
  unproven, which is correctly reported as NODATA rather than assumed.
- **Backout:** set the audit cut-wire to disable the vacuity pass; stop calling
  `make_critique_turn` to keep the plain turn. Both leave the base certificate
  path intact.

## Evidence

`include/cyber/proof_engine.hpp`, `include/cyber/conversation.hpp`,
`include/cyber/model_lab.hpp`,
`src/cognitive/proof_engine.cpp`, `src/control/conversation.cpp`;
`tests/test_proof_engine.cpp`, `tests/test_conversation.cpp`.
