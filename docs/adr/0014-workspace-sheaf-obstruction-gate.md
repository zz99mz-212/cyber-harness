# ADR-0014: Workspace sheaf obstruction gate and semantic interface extraction

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** knowledge-graph owner, workspace owner, control plane owner
- **Confidence:** medium
- **Supersedes:** none

## Context

A multi-repository workspace can be textually consistent (every include
resolves) yet semantically contradictory: two files declare the same qualified
symbol with incompatible signatures, or a cycle of interface contracts has no
consistent global assignment. A textual include graph cannot see this, and a
plain cycle detector reports only that a cycle exists, not whether it is
obstructed. The existing sheaf over the Macro-Architecture Graph already
computes H^0 (consistent sections) and H^1 (irreducible obstructions) with
interned restriction maps and a spectral-gap honesty check.

`include/cyber/cellular_sheaf.hpp` now adds the workspace-facing layer:
`InterfaceSymbol`, `canonical_interface`, `parse_interface_symbols`,
`build_interface_sheaf`, `WorkspaceSheaf` (`gate`, `apply`, `revert`, `compute`,
`report`) plus `WorkspacePatchVerdict` and `WorkspaceSheafReport`.

## Options considered

1. **Textual include graph only** - cheap, but blind to signature contradictions.
2. **Cycle detection only** - finds a symptom, cannot say whether the cycle is
   consistent.
3. **Full cohomology with dense matrices per edge** - exact, but O(|E| d^2)
   memory is unusable at workspace scale.
4. **Interned sheaf with incremental cached components and a typed-NODATA gate
   (chosen)** - exact where it can solve, explicit where it cannot.

## Decision

Declarations are parsed into `InterfaceSymbol`s and canonicalized
(`canonical_interface`) so that `qname`, normalized parameter types, kind,
`is_const`, `is_noexcept` and an ABI fingerprint identify a symbol across files.
`build_interface_sheaf` turns shared symbols and include relations into a
`WorkspaceSheafPatch` (nodes = `FileInterfaceFacts`, links = `InterfaceLink`
with per-facet pairs). `WorkspaceSheaf::gate(patch, max_links)` returns a
`WorkspacePatchVerdict`: `accepted` only when the patch applies and the
recomputed complex has no broken cycle and no unresolved H^1 obstruction. A
solve that exceeds its budget or loses the spectral gap is a typed
`nodata_reason` (`NODATA:workspace-sheaf`, `NODATA:obstruction`,
`NODATA:workspace-interface`), never a fabricated zero rank. `apply` returns a
`WorkspaceSheafUndo`; `revert` restores exactly. `WorkspaceSheafReport` carries
`exact`, `h1_clamped`, dimensions and a `receipt_sha256`.

## Consequences

- **Positive:** a patch can be refused before it creates an incoherent
  workspace; the undo makes the gate transactional; the report is receipt-bound.
- **Negative:** H^1 needs an SVD, so large components are bounded and may report
  NODATA instead of a verdict; the interface parser is a lightweight scanner,
  not a compiler, so it may conservatively drop what it cannot parse.
- **Backout:** call `compute()` for a read-only report and skip `gate()`; the
  pre-existing sheaf over the MAG is unchanged.

## Evidence

`include/cyber/cellular_sheaf.hpp`, `src/kg/cellular_sheaf.cpp`,
`include/cyber/macro_graph.hpp`; `tests/test_cellular_sheaf.cpp`.
