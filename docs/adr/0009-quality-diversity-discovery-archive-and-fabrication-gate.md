# ADR-0009: Quality-diversity discovery archive with a fabrication gate

- **Date:** 2026-12-20
- **Status:** Accepted
- **Confidence:** medium
- **Supersedes:** none

## Context

The discovery loop (`include/cyber/discovery.hpp`, implemented in
`src/cognitive/discovery.cpp`) keeps a MAP-Elites archive over behaviour
descriptors. The original archive held exactly one incumbent per descriptor,
which throws away every runner-up: a later round had nothing to revisit and a
mutation had no ancestor to point at. Three forces now require more:

- **Bounded multi-elite per cell.** A descriptor cell should keep a small
  ranked set (the elite plus alternatives), not just the best, so a revisit
  cursor can round-robin the alternatives without ever displacing the
  incumbent. The capacity must be bounded and deterministic, and `K = 1` must
  remain exactly the legacy contract (the cut-wire).
- **Lineage.** An entry needs a stable identity and the id of the entry it was
  derived from, persisted so lineage survives a reload. The archive stores the
  producer's `parent_id` verbatim; it never infers lineage from the proposer's
  own claim.
- **Fabrication / reward-hacking review.** Autonomous research agents
  fabricate results. A judged receipt must be screened before the archive
  admits it, with a conservative detector that flags (RED) but never silently
  rewrites the verdict.

Backward compatibility matters because existing ledgers were written by the
single-elite code and must stay readable.

## Options considered

1. **Unbounded archive per cell** - maximal recall, but no memory bound and a
   non-deterministic retention order; rejects the "bounded and deterministic"
   invariant.
2. **Single incumbent only (status quo)** - simple and already persisted, but
   discards alternatives, cannot express lineage, and has no place to record a
   fabrication finding.
3. **Bounded K-elite archive + lineage + gated admission (chosen)** - retains
   a ranked top-K per cell (K clamped to `[1, 64]`, default 1), persists
   identity/lineage/runner-ups in the existing `behavior_json`, and admits an
   entry only through `admit_judged`, which runs the fabrication detector.
4. **Gate that rejects silently** - hides the receipt and its flags; violates
   "no capability without an inspectable receipt".

## Decision

`DiscoveryArchive` keeps a bounded, ranked multi-elite set per descriptor cell
(`max_elites_` in `[kSingleElite, kEliteCeiling]`, default `kSingleElite`), with
stable ids and stored lineage, a revisit cursor over the alternatives, and a
backward-compatible persistence format. A direct `insert` is always
`unreviewed` and is never observable as admissible: only `admit_judged` (or
loading a persisted archive) marks an entry `reviewed`. `admit_judged` runs
`detect_fabrication` over the judged receipt, records the typed
`RED:possible-fabrication:<trigger>:<detail>` findings and any operator
override into the receipt, re-binds the receipt hash, and inserts the cell only
when the review is clean or explicitly overridden with a reason. The triggers
are `SeenOnly`, `PerfectMetrics`, `OracleReference` and `ProposerAttribution`.
An override is effective only when a reason is present; the findings are kept
even then, so an overridden entry stays inspectable.

## Consequences

- **Positive:** runner-up elites survive for revisit and mutation; lineage is
  durable across reloads; old single-elite ledgers load unchanged as
  single-entry cells; fabricated entries are blocked by default but never
  hidden.
- **Negative:** the archive and its JSON are larger; a caller must not mistake
  a retained runner-up (which returns `false`) for the cell's best evidence;
  the detector is heuristic and can only be as good as its triggers.
- **Backout:** a superseding ADR plus a migration that drops the runner-up
  fields from `behavior_json`; `K = 1` already reproduces the legacy behaviour,
  so the cut-wire is a configuration change, not a rewrite.

## Evidence

`include/cyber/discovery.hpp`; `src/cognitive/discovery.cpp`;
`tests/test_discovery.cpp`.
