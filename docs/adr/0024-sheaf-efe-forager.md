# ADR-0024: Sheaf-aware expected-free-energy context forager

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** cognitive plane owner, knowledge-graph owner, context owner
- **Confidence:** medium
- **Supersedes:** none

## Context

Plain EFE/coverage greedy context selection scores chunks by novelty and
information gain, so it cannot tell when two chunks covering the same variable
assert contradictory facts (for example, a stale doc vs current source).
However, running full exact sheaf cohomology on every candidate subset during
foraging would be prohibitively expensive.

## Options considered

1. **Plain coverage-greedy selection only** - fast, but blind to pairwise
   disagreement and inconsistent overlap cycles.
2. **Exact sheaf cohomology per greedy step** - exact `dim H^1`, but too costly
   inside interactive context packing.
3. **Standalone JS + cycle-obstruction penalty with zero-weight cut-wire (chosen)**
   - keeps selection cheap and deterministic, labels statistics honestly as
   proxies (not `dim H^1`), and falls back identically to plain EFE when
   `beta == gamma == 0`.

## Decision

`include/cyber/sheaf_efe_forager.hpp` defines `cyber::sheaf_efe::select_sheaf()`,
which subtracts non-negative clamped penalties `beta * JS_delta` (Bernoulli
Jensen-Shannon divergence in bits over shared variables) and
`gamma * obstruction_delta` (fundamental-cycle signed belief delta sum over the
overlap graph) from the plain EFE marginal gain. When `beta == 0 && gamma == 0`,
`select_sheaf()` delegates directly to `select_plain()` on the exact same code
path (cut-wire / negative control). Output reports explicitly document these
terms as engineering statistics rather than exact sheaf cohomology (`dim H^1`),
which remains the domain of `WorkspaceSheaf` (`include/cyber/cellular_sheaf.hpp`).

## Consequences

- **Positive:** context selection prefers mutually consistent chunks and
  rewards chunks that reconcile disagreeing cycles; receipts are deterministic
  and order-independent.
- **Negative:** proxy statistics cannot detect higher-order obstructions beyond
  simple overlap-graph fundamental cycles; chunks without beliefs trigger
  `NODATA:sheaf-no-beliefs` when penalties are requested.
- **Backout:** set `beta = 0.0` and `gamma = 0.0` to reproduce `select_plain()`
  byte-for-byte.

## Evidence

`include/cyber/sheaf_efe_forager.hpp`, `src/cognitive/sheaf_efe_forager.cpp`,
`tests/test_sheaf_efe_forager.cpp`.
