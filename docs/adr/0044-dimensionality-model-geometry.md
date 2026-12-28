# ADR-0044: Classical Dimensionality and Model-Geometry Estimators (Harness and Sibling `cyber-llama`)

- **Date:** 2026-12-22
- **Status:** Accepted (kernel + tests observed; CLI wiring test observed; live model receipts pending)
- **Deciders:** Architecture / Cognition / Inference
- **Confidence:** medium
- **Supersedes:** none (refines Plan 47 / `R58`; extends ADR-0013, ADR-0043)

## Context

Plan `47` (`47-DIMENSIONALITY-NATIVE-MODEL-GEOMETRY.md`) and `R58` need truthful measurements of the *real* degrees of freedom of concrete activations, layer subspaces, KV/attention matrices and readout maps. The operator-supplied `dimensionality.md` counts (`C(12,2)=66` etc.) are a combinatorial observation only: treating `k=12` as a physical dimension or model constant would violate `AGENTS.md` §7 and turn a forensic lens into a fabricated claim. Without a shared deterministic estimator, harness and sibling `cyber-llama` would report incompatible rank/dimension numbers and could not gate MPS/CKV/steering choices on measured spectral decay.

## Options considered

1. **Deterministic classical linear algebra with fail-closed typed `NODATA` (chosen).** One harness module and one sibling module implement the same definitions (spectral summary, intrinsic-dimension estimators, principal angles, bivector coupling, Procrustes holonomy, causal cone, active-vs-gauge DOF) and report explained energy/residual for every top-k reduction.
2. **Treat `k=12` as a model constant.** Rejected — no measurement; would make the 66-plane lens a physical claim rather than a labelled projection.
3. **Reuse an external stats library.** Rejected — violates the C++23-only control-plane stack and introduces non-hermetic risk.

## Decision

- Harness module `cyber::geometry` lives in `include/cyber/dimensionality_geometry.hpp` and `src/cognitive/dimensionality_geometry.cpp`. It provides deterministic spectral summaries (rank, stable rank, participation ratio, effective rank, top energy fractions, explained energy), TwoNN and Levina–Bickel kNN-MLE intrinsic-dimension estimators, principal angles/Grassmann distance, bivector coupling over `C(k,2)` planes, orthogonal-Procrustes layer transport/holonomy, causal-cone reachability, active-vs-gauge DOF budget and a configurable top-k forensic lens (`kForensicLensK == 12` is only a default lens, never a model constant). Empty, non-finite, degenerate or out-of-cap inputs return `valid == false` with a typed `NODATA:<reason>`.
- CLI plumbing lives in `include/cyber/frontier_surface_cmds.hpp` and `src/cli/frontier_surface_cmds.cpp` (`cyber geometry ...`), exercised by `tests/test_geometry_cli_wiring.cpp`.
- Sibling `cyber_llama::geometry` lives in `cyber-llama/include/cyber_llama/latent_geometry.hpp` and `cyber-llama/src/cyber/latent_geometry.cpp` (sibling checkout at `/home/mike/Documents/Github/cyber-llama`): bounded-memory streaming tracker with EMA second-moment sketch, spectral summaries, principal angles, bivector planes, Procrustes holonomy, active-vs-gauge DOF and rank recommendations with an explicit Frobenius error bound. It is additive and does not change ABI v7 symbol count (`INV-47-7`).
- No physical 12-D spacetime, quantum-speedup or hidden-dimension claim is permitted; every reduction reports explained energy and projection residual.

## Consequences

- **Positive:** Harness and sibling share deterministic, testable geometry definitions; rank/DOF claims can be checked against cut-wires (`CW_47_01..10`) and matched isotropic/shuffled/rotated controls; streaming telemetry is bounded-memory.
- **Negative:** Estimator cost is `O(n·d·min(n,d) + min(n,d)^3)` and capped; degenerate inputs return `NODATA`, not a number; model-level geometry receipts on the five local GGUFs are not yet sealed.
- **Backout:** Disable the `cyber geometry` surface and geometry telemetry env gate; keep the estimators as read-only diagnostics and make no rank/steering decision from them.

## Evidence

- `include/cyber/dimensionality_geometry.hpp`, `src/cognitive/dimensionality_geometry.cpp`, `include/cyber/frontier_surface_cmds.hpp`, `src/cli/frontier_surface_cmds.cpp`.
- Tests: `tests/test_dimensionality_geometry.cpp`, `tests/test_geometry_cli_wiring.cpp`. Local observed runs (not SHA-bound receipts): `./build/test_dimensionality_geometry` → `737 checks, 0 failures`, rc 0; `./build/test_geometry_cli_wiring` → `77 checks, 0 failures`, rc 0.
- Sibling module/tests: `cyber-llama/include/cyber_llama/latent_geometry.hpp`, `cyber-llama/src/cyber/latent_geometry.cpp`, `cyber-llama/tests/cyber/test_latent_geometry.cpp` (source inspected; no live receipt collected here).
- Plans/recon: `plans/plans/47-DIMENSIONALITY-NATIVE-MODEL-GEOMETRY.md` (`REQ-47-H1..H8`, `REQ-47-L1..L8`, `CW_47_01..10`, `KG-47-1..7`), `plans/recon/R58-dimensionality-real-degrees-of-freedom-research.md`.
- Production canaries, matched-control runs and SHA-bound receipts remain `TARGET` / `NODATA:not-verified-in-this-recon`.
