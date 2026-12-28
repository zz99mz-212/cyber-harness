# ADR-0003: Producer is never the judge; receipts are sealed

- **Date:** 2026-12-20
- **Status:** Accepted
- **Confidence:** high
- **Supersedes:** none

## Context

A plane that grades its own output will pass itself. The architecture already
forbids this in several compiled places: the model-isomorphism judge refuses a
receipt whose producer and judge planes are equal with
`RED:PRODUCER_IS_JUDGE` (`include/cyber/model_iso.hpp`), the upgrade path
separates `proposer` identity from an independent `verifier` and refuses a
receipt produced by the judge itself (`include/cyber/upgrade.hpp`), and the
subagent ledger stores the parent's decision without ever grading it
(`include/cyber/subagent_ledger.hpp`). The master plan states the same rule:
"L5 judges L2-L4 and never produces what it judges"
(`plans/MASTER-ARCHITECTURE-AND-PRODUCTION-LOOP.md`).

## Options considered

1. **Producer != judge with sealed receipts** - the producer emits an
   artifact, an independent judge emits a verdict, both are hashed.
2. **Self-grading** - one plane both produces and approves.
3. **Human-only judging** - correct but not scalable and not reproducible.

## Decision

Every claim that can be adopted must have a **sealed receipt** whose producer
identity differs from its judge identity. The judge may read the artifact and
the pre-registered rule; it may not be the producer. A refusal is a typed
verdict (`RED:PRODUCER_IS_JUDGE`), not a warning. Receipts are immutable once
sealed; a re-run produces a new receipt, never an edit.

## Consequences

- **Positive:** no plane can promote its own work; every promotion is
  independently reproducible.
- **Negative:** more plumbing (two identities, two artifacts); a judge must be
  maintained separately from the producer.
- **Backout:** none; this is an honesty floor.

## Evidence

`include/cyber/model_iso.hpp`; `include/cyber/upgrade.hpp`;
`include/cyber/subagent_ledger.hpp`; `AGENTS.md` §2.2 and §2.7.
