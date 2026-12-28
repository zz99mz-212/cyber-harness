# ADR-0034: 96-Task Multi-File Benchmark and 8-Chart Layered SVG + 2× Retina PNG Report Contract

## Status

- **Date:** 2026-12-22
- **Status:** Accepted
- **Deciders:** Architecture / Plans & Recon
- **Confidence:** medium
- **Supersedes:** none

## Context

Evaluating harness upgrades solely on synthetic single-file probes or easy in-sample patterns produces smokescreen pass rates that mask real multi-file localization, ordering, defeasibility, and distractor failures. Likewise, hand-edited markdown tables and ad-hoc plots drift silently from the underlying SHA-bound receipts and obscure failed controls or clamped assertions.

## Decision

Standardize Plan `40` empirical evaluation and visual reporting on two coupled, fail-closed contracts:

1. **96-Task 10-Family Multi-File Repository Benchmark (`EXP-33..39`):** Disjoint held-out task set covering cross-file call/signature refactor (`10`), defeasible policy override (`10`), causal root-cause `do_calculus` (`10`), counterfactual regression (`10`), abductive invariant localization (`10`), sheaf obstruction (`10`), ordering-sensitive dataflow/protocol (`10`), adversarial distractor/dead-code traps (`10`), exact numeric/modular checks (`8`), and multi-file test synthesis/mutation catch (`8`). Executed across the 6-stage ablation ladder (`L0..L5`) with matched controls (`C0..C3` + `depth=0`) and scored solely by an independent L5 compiler/test/mutant judge (`producer != judge`, `clamped: false`).
2. **8-Chart Layered SVG + 2× Retina PNG Report Contract:** Deterministic renderer consuming SHA-bound JSONL receipts to emit **8 layered semantic SVGs** (grid, CI band, control baseline, candidate series, receipt-SHA footer) plus **`2×` retina PNG** rasterizations and a hash-bound manifest linking every SVG/PNG back to its exact `source_jsonl_sha256[]`. Mutating 1 byte of source JSONL must fail the report verifier (`CW_40_17`).

## Consequences

- **Positive:** Eliminates drift between receipts and published charts, exposes regressions per family instead of pooling them away, and enforces strict tamper-evident visual reporting.
- **Negative:** Requires maintaining a deterministic SVG/PNG renderer and curating 96 strictly disjoint, hard non-causal multi-file benchmark tasks.
- **Backout:** Supersede this ADR to retire or version the chart layout while keeping the raw SHA-bound JSONL receipts as the authoritative evidence record.

## Evidence

- `plans/recon/R47-syntergic-reasoning-unification-vulkan-llama-and-multifile-benchmarks.md`
- `plans/plans/40-EMBEDDING-SPACE-REASONING-ENGINE-AND-MANAGED-INFERENCE.md` (`REQ-40-21..24`, `CW_40_16..18`, `KG-40-4`, §7–§9)
- `reports/receipts/eval_v2_kernels.jsonl` (prior `clamped: false` JSONL precedent, 44 lines)
- Benchmark suite & SVG/PNG renderer: `NODATA:unbuilt` (tracked under `KG-40-4`)
