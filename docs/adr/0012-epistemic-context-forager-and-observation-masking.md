# ADR-0012: Epistemic context forager and deterministic observation masking

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** context plane owner, conductor owner, measurement owner
- **Confidence:** medium
- **Supersedes:** none

## Context

Long tool observations degrade reasoning ("context rot"), but the obvious
remedy - head+tail truncation - silently deletes exactly the lines that matter:
a compiler diagnostic, a warning, a file path, a diff hunk or an exit code can
sit in the middle of a 50k-line log. Two additions to the context plane address
this:

- an information-gain forager that chooses a bounded working set under the
  model's usable token budget (`include/cyber/fog_context.hpp`, wired into
  prompt assembly as `ForagePlan` in `include/cyber/provider_transport.hpp`);
- a deterministic observation mask that preserves signal-bearing lines
  (`include/cyber/context_manager.hpp`).

Both must be non-regressing and receipted: a "smart" context step that changes
the prompt for the worse is worse than no step. The pre-existing evidence is
`tests/test_fog_context.cpp`, `tests/test_context_manager.cpp` and
`tests/test_provider_transport.cpp`.

## Options considered

1. **Fixed top-k by payload size** - cheap, but ignores relevance and starves
   small high-value sources.
2. **Head+tail truncation** - cheap, but drops mid-log diagnostics.
3. **Model-call summarization** - highest quality, but non-deterministic, slow,
   and cannot be a bounded leaf in a deterministic loop.
4. **Deterministic forager + signal-preserving mask (chosen)** - a pure
   projection with a receipt, a cut-wire and typed absence.

## Decision

`cyber::context::forage_context` selects sources under a hard budget using a
deterministic weighted score, and reports typed absence instead of an empty
success: `NODATA:forager-no-context-source`, `NODATA:zero-budget`,
`NODATA:no-positive-gain`, `NODATA:forager-fetch-failed`. Every selection is a
`ForageReceipt` with a SHA-256 and per-item cost/value. Prompt assembly carries
this as `ForagePlan`; `enabled=false` is the cut-wire that reproduces the
pre-forager prompt exactly, and with no candidates the prompt is byte-identical
because the forager records typed NODATA rather than inventing content.

`cyber::ctxm::mask_observation` is a deterministic projection: it prefixes
retained lines with their 1-based original number, keeps headers, errors,
warnings, paths, diff hunks, changed lines and exit codes, and elides ordinary
runs with an explicit counter. `observation_mask_preserves` is the
producer-independent verifier: `ObservationMaskReceipt::exact` is true only when
every protected input line survives byte-for-byte, and `missing` names any that
did not. It is not a tokenizer and not a model call.

## Consequences

- **Positive:** prompt bytes are unchanged when the forager is disabled or finds
  nothing; masking cannot silently drop a diagnostic because preservation is
  checked, not assumed; every decision is a receipt.
- **Negative:** the NODATA vocabulary grows (`forager-*`, `zero-budget`,
  `no-positive-gain`, `brainfog-assembly`, ...), which the fitness NODATA ratchet
  must review; the mask is heuristic, so `exact=false` is a real possible
  outcome that must be surfaced, not hidden.
- **Backout:** set `ForagePlan::enabled=false` and `AssembleOptions::mask_observations=false`;
  the old assembly path is the cut-wire. A future ADR can retire the forager.

## Evidence

`include/cyber/fog_context.hpp`, `include/cyber/context_manager.hpp`,
`include/cyber/provider_transport.hpp`, `src/control/fog_context.cpp`,
`src/control/context_manager.cpp`, `src/control/provider_transport.cpp`;
`tests/test_fog_context.cpp`, `tests/test_context_manager.cpp`,
`tests/test_provider_transport.cpp`.
