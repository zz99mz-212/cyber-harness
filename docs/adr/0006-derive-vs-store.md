# ADR-0006: Derive what can be rebuilt; store only the authority

- **Date:** 2026-12-20
- **Status:** Accepted
- **Confidence:** medium
- **Supersedes:** none

## Context

Duplicated state drifts: a cached index that disagrees with its authority is
worse than no index, because it looks authoritative. The code already prefers
deterministic derivation. The knowledge graph stores the authoritative
adjacency and rebuilds its CSR view on demand (`include/cyber/kg.hpp`
`rebuild_csr`), the storage layer exposes `rebuild_reverse()`
(`include/cyber/storage.hpp`), and the PCSR graph derives offsets, free lists
and the reverse index from the mmap layout rather than persisting copies
(`src/storage/pcsr_graph.cpp`). The multi-repository workspace index is
likewise a rebuildable external index over owned repositories
(`AGENTS.md` §4).

## Options considered

1. **Derive on demand, cache only when measured to pay** - one authority.
2. **Store every index eagerly** - faster reads, more divergence bugs.
3. **Never cache** - simple, but rebuild cost dominates hot paths.

## Decision

Store the **authority once**. Every derived structure (reverse edges, CSR,
free lists, search indexes, workspace indexes) must be deterministically
rebuildable from the authority and must say it is derived. A cache is
admitted only when its rebuild is deterministic and its staleness is
detectable. Quarantined material is never a source for a derived export.

## Consequences

- **Positive:** no divergence class of bug; a corrupted derived structure is
  repaired by rebuilding, not by hand.
- **Negative:** rebuild cost on cold start; callers must know a view is
  derived and may be stale.
- **Backout:** persisting a derived structure is allowed by a new ADR that
  names its invalidation rule.

## Evidence

`include/cyber/kg.hpp` (`rebuild_csr`); `include/cyber/storage.hpp`
(`rebuild_reverse`); `src/storage/pcsr_graph.cpp` (derived layout, free lists);
`AGENTS.md` §4 (workspace index).
