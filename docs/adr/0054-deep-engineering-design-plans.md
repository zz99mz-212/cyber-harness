# ADR-0054: Deep engineering design plans synthesized per goal and persisted with evidence

- **Date:** 2026-12-29
- **Status:** Accepted (synthesizer, CLI and Conductor wiring tested; live sealed-cycle receipts `TARGET`)
- **Deciders:** L2 control/planning plane, L5 verification plane
- **Confidence:** high
- **Supersedes:** none

## Context

The harness has route-level planning (`plan_router`), MAG architecture
proposals (`architecture_planner`), long-form prose plan auditing
(`plan_audit`) and a research phase that records proposed plan rows. It did
not have a production engineering-design step that turns each active goal or
module into a long-form systems/R&D plan comparable to the numbered plans in
the repository: grounded current-state evidence, interface and data
contracts, failure modes and cut-wires, matched-control experiment protocols
with kill lines, P0-P6 phases, verification gates and requirement
traceability. Without that step the Conductor expanded goals into child
work items with only short statements and acceptance lines, losing the deep
architecture and experimental discipline the operator plans encode.

## Options considered

1. **Prompt-only plans in the research phase** - the local model writes prose
   plans into the architecture ledger. Cheap, but non-deterministic, often
   ungrounded and not tied to observed files or the Conductor's goal ledger.
2. **Static prose plan templates checked into the tree** - deep and stable,
   but cannot adapt to every goal/module or reflect per-cycle evidence and
   typed absence.
3. **Evidence-bound deterministic design-plan synthesis wired into the
   Conductor** (chosen) - gather bounded observed facts from the target repo,
   synthesize a long-form `DRAFT:DESIGN-ONLY` document with requirements,
   cut-wires, kill gates, P0-P6 phases and traceability, persist it under
   `.cyber/design_plans/`, and carry its path and SHA-256 in the Conductor
   `plan_decision` ledger entry. Optional future LLM enrichment stays a
   bounded proposal, never a replacement for evidence or receipts.

## Decision

Every routed goal in `MetaOrchestrator::expand_goal_plans` synthesizes and
persists a deep engineering design plan through the API in
`include/cyber/engineering_design.hpp`:

- `gather_evidence()` reads bounded, sorted source/test/header/plan facts
  from the target repo (path, byte size, SHA-256), extracts source symbols,
  resolves `.git/HEAD` when available, and emits typed `NODATA:<reason>` for
  every missing input; it never mutates the repository.
- `synthesize_design_plan()` renders deterministic Markdown with 12 sections:
  thesis/measurable outcome, grounded evidence table + NODATA register,
  architecture boundaries/call path, interfaces/ABI/schema/receipt spine,
  mechanisms, falsifiable cut-wires, matched-control R&D protocol with kill
  gates, P0-P6 implementation phases, verification/oracle plan, requirement
  traceability, risks/decision log and a design-only self-audit. Equal goal
  and equal evidence produce byte-identical output and SHA-256.
- `write_design_plan()` writes atomically to
  `<repo>/.cyber/design_plans/<slug>-<idhash>.md` and skips identical
  rewrites.
- The Conductor records `design_plan{id,path,sha,sections,requirements,
  cutwires,kill_gates,lines}` inside the existing `plan_decision` ledger entry
  and exposes `cyber design plan [--goals <tsv>]` for operator/offline runs.

The artifact is a plan, never a receipt: status is `DRAFT:DESIGN-ONLY`, no
execution or GREEN claim is emitted, and all bar tiers stay `TARGET` until a
separate SHA-bound receipt exists.

## Consequences

- **Positive:** every goal/plane receives a deep, grounded design artifact
  before engineering; plans are reproducible, diffable and auditable; missing
  evidence is visible as typed NODATA; the campaign can use the plans as long
  horizon engineering context.
- **Negative:** the first meta cycle performs bounded file reads per goal and
  writes plan files; new `NODATA:<reason>` vocabulary grows the NODATA
  ratchet and requires the reviewed baseline refresh recorded with this ADR.
- **Backout:** remove the `cyber::design` call from
  `MetaOrchestrator::expand_goal_plans` and the `cyber design` CLI branch; the
  module is additive and no existing plan/receipt format is changed.

## Evidence

- `include/cyber/engineering_design.hpp`, `src/control/engineering_design.cpp`
- `tests/test_engineering_design.cpp`
- `src/control/meta_orchestrator.cpp` (`expand_goal_plans` design-plan wiring)
- `tests/test_meta_orchestrator.cpp` (per-goal design plan + ledger checks)
- `src/surfaces/cyber_cli.cpp` (`cyber design plan`)
