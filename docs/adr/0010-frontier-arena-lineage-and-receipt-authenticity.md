# ADR-0010: Frontier-arena experiment lineage and receipt authenticity

- **Date:** 2026-12-20
- **Status:** Accepted
- **Confidence:** medium
- **Supersedes:** none

## Context

The frontier arena (`include/cyber/frontier_arena.hpp`, implemented in
`src/cognitive/frontier_arena.cpp`) records every trial - promotion and
mutation alike - as a content-addressed receipt. Four gaps appeared as the
arena matured:

- **Lineage was not hashed.** A mutation receipt could carry a parent ansatz
  that was not covered by its content address, so a re-rooted or doctored
  parent still hashed consistently. v1 receipts must keep their exact hash,
  but a lineaged receipt needs a v2 payload that covers the lineage fields.
- **Lineage resolution could loop.** A persisted node list (which the arena
  itself cannot corrupt) could still contain a cycle or a dangling parent; a
  resolver that walks parents must refuse rather than spin or fabricate a
  root.
- **The portfolio was not receipt-derived.** A cross-engine view computed from
  in-memory engine state cannot be reproduced from a loaded receipt stream.
- **Receipts were trusted on load.** A persisted stream was parsed without
  re-deriving the decision or re-checking the hash, so a forged-but-consistent
  receipt could load.

An operator-key HMAC adds authenticity where a key exists, but most receipts
are unsigned. The honesty rule is that a consistent content address is never
authentication.

## Options considered

1. **Keep v1 payloads only** - simplest, but lineage stays outside the hash
   and a parent can be altered without changing the address.
2. **Resolver that assumes a well-formed DAG** - fast, but a persisted cycle
   hangs or silently re-roots; violates typed absence.
3. **Lenient loader trusting the stored hash** - accepts tampered receipts.
4. **v2 hashed lineage + cycle-refusing resolver + receipt-derived portfolio +
   strict loader + optional HMAC (chosen)** - each gap closed without censoring
   a negative receipt.
5. **Require HMAC on every receipt** - would make keyless operation impossible
   and would turn "no key" into a hard failure instead of typed NODATA.

## Decision

Lineaged receipts use a v2 canonical payload in which the lineage fields are
covered by the SHA-256 (`canonical_lineage_receipt_payload`,
`compute_lineage_receipt_sha256`); the v1 payload is unchanged so pre-lineage
receipts keep their hash. `resolve_ansatz_lineage` is pure, cycle-refusing and
depth-bounded, returning `NODATA:<reason>` (absent, unknown, mutate-parent-
absent, lineage-cycle, lineage-depth-exceeded) instead of a fabricated root.
`receipt_portfolio` derives the cross-engine view from receipts alone, with
deterministic ordering and typed NODATA for missing numeric fields.
`load_arena_receipts` validates every receipt - exact schema field set,
recomputed hash, recomputed decision, rebuilt ansatz registry - and refuses on
the first violation with `NODATA:<reason>@<index>` (or `RED:...@<index>`).
Receipt authenticity is an operator-key HMAC over a domain-separated payload
(`kReceiptSignatureDomain`), carried beside the hash; `sign_receipt_payload`
signs when the key exists and `verify_receipt_signature` reports
`Authenticated`, `UnverifiedUnsigned`, `UnverifiedNoKey`,
`RefusedTampered` or `RefusedMalformed`. A consistent content address alone is
never `Authenticated`; an absent key is typed NODATA, not a pass or a failure.

## Consequences

- **Positive:** lineage tampering is detectable through the hash; a persisted
  cycle is refused instead of hanging; the portfolio is reproducible from the
  receipt stream; forged receipts are refused on load; signing degrades to
  typed NODATA when no key is present.
- **Negative:** v2 receipts are larger and the loader re-derives work the
  writer already did; signed chains require strictly increasing Lamport
  sequences, so an unsigned receipt neither advances nor resets the chain;
  authenticity is only as strong as the operator key's custody.
- **Backout:** v1 receipts remain loadable and hash-stable, so the lineage and
  signing layers can be disabled by a superseding ADR without invalidating
  existing receipts.

## Evidence

`include/cyber/frontier_arena.hpp`; `src/cognitive/frontier_arena.cpp`;
`tests/test_frontier_arena.cpp`.
