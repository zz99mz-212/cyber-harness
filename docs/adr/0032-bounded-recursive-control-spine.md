# ADR-0032: Bounded Recursive Control Spine (`RecursionBudget` & `depth=0` Control)

## Status

- **Date:** 2026-12-22
- **Status:** Accepted (kernel + tests observed; live wiring/receipts pending)
- **Deciders:** Architecture / Plans & Recon
- **Confidence:** medium
- **Supersedes:** none

## Context

Fixed-depth Transformer passes cannot maintain unbounded iterative state reliably, and unconstrained agentic recursion risks runaway token spend, cyclic sub-goals, non-contracting oscillation, self-grading promotion, and illusory gains caused merely by extra compute. Literature surveys on latent reasoning (`arXiv:2507.06203`, `Coconut` `arXiv:2412.06769`, `NoisyCoconut` `arXiv:2605.08221`) emphasize that recursive/latent compute helps structured search while hurting exact arithmetic and often fails equal-compute baselines.

## Decision

All recursive behavior in Plan `40` lives strictly in deterministic C++23 control code governed by one mandatory **`RecursionBudget`** structure enforcing:

- `max_depth`, `max_nodes`, `max_tokens`, `max_wall_ms` hard ceilings;
- `cycle_hash_set` (SHA-256 visited goal/state set failing closed with `FAIL:recursion-cycle`);
- Banach contraction monitor (`ρ < 1`, failing closed on expansive iteration with `FAIL:non-contractive`);
- anytime-valid `Sequential-EDFL` early stopping;
- mandatory equal-budget **`depth=0`** non-recursive matched control (`KG-40-5`).

Five bounded recursive architectures are scoped under this spine: (1) recursive latent thought & multigrid FAS-AMR settling (exact arithmetic excluded per `COCONUT` guard), (2) recursive fractal sheaf multi-file repo decomposition with lazy `[MASKED_SUBTREE]` handles, (3) recursive causal abduction & discovery sub-goals, (4) recursive PDR/RTV tournament distillation, and (5) recursive SIGIL skill compilation & staged `PH0–PH6` self-evolution (never unsealed self-commit).

## Consequences

- **Positive:** Eliminates runaway recursion, cycle loops, and uncredited compute advantages; forces every recursive mechanism to earn its complexity over a flat `depth=0` baseline.
- **Negative:** Early contraction halts and `depth=0` parity runs double experimental evaluation cost during `PH4` (`EXP-37`).
- **Backout:** Set `max_depth = 0` globally to collapse cleanly to flat single-pass control without altering WAL or judge contracts.

## Evidence

- `plans/recon/R47-syntergic-reasoning-unification-vulkan-llama-and-multifile-benchmarks.md`
- `plans/plans/40-EMBEDDING-SPACE-REASONING-ENGINE-AND-MANAGED-INFERENCE.md` (`REQ-40-12..16`, `CW_40_09..12`, `CW_40_15`, `KG-40-5`, `EXP-37`)
- Implementation modules (observed on disk): `include/cyber/recursive_engine.hpp` with `src/control/recursive_engine.cpp`; tests `tests/test_recursive_engine.cpp` (local run observed: `154 checks, 0 failures`). Live product canaries and SHA-bound receipts remain `TARGET` / `NODATA:not-verified-in-this-recon` (tracked under `KG-40-1`, `KG-40-2`, `KG-40-5`).
