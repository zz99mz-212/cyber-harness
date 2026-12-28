# ADR-0041: Classical Amplitude-Interference and Mutual-Information Coupling Kernels

## Status

- **Date:** 2026-12-21 (MST)
- **Status:** Accepted (kernel + tests landed; production canaries/wiring in progress)
- **Deciders:** Cognition / Verification
- **Extends:** `ADR-0018`, `ADR-0029`, `ADR-0031`, Plan 44

## Context

Plan 44 calls for a classically honest way to combine multiple hypotheses/evidence branches that is not a plain weighted mixture, and a sparse correlation signal that can catch verifier blind spots. Physics-named mechanisms must remain classical CPU algorithms with matched controls and cut-wires.

## Options considered

1. **Complex amplitude-interference hypothesis kernel + classical MI coupling (chosen).** Maintain up to `K=16` hypotheses with amplitudes/phases; collapse weights `w_m = |Σ_j r_j e^{i(φ_j+θ_jm)}|²` with incoherent `r_m²` as the matched control; sparse pairwise MI/total-correlation across features with permutation/cut-wire controls. Deterministic, AVX2+scalar parity, finite guards.
2. **Plain softmax/mixture only.** Rejected as insufficient to test interference/phase effects and contradiction veto.
3. **Claim quantum/entanglement advantage.** Rejected — no such claim; `C ≥ 0` phases can only suppress, and MI is positive for separable variables.

## Decision

Add `frontier_superposition` and `frontier_mi_coupling`:
- `collapse_superposition` with runtime-dispatched AVX2+FMA core and scalar oracle; `use_interference=false`/`phase=0` matched controls; `-inf`/NaN fail-closed; selection provenance; classical execution class string.
- `mutual_information_discrete`/`_continuous`, `compute_mi_coupling`, `verifier_agreement_score`; base-2 bits; deterministic quantile binning; XOR/perfect/independent fixtures; label-shuffle/`MI=0` cut-wires.

## Consequences

- **Positive:** Adds a falsifiable contradiction-veto/phase mechanism and a sparse verifier-correlation signal; both are deterministic, small-footprint, and classical.
- **Negative:** Interference is not a general selector boost; MI high-dimensional estimates need permutation controls; both require wiring/canaries (handled in Wave 12).
- **Backout:** Disable via control flags (`use_interference=false`, MI zeroed) or remove from registry; no schema migration.

## Evidence

- `include/cyber/frontier_superposition.hpp`, `src/cognitive/frontier_superposition.cpp`, `tests/test_frontier_superposition.cpp` (ALL TESTS PASSED; AVX2/scalar parity `2.84e-14`).
- `include/cyber/frontier_mi_coupling.hpp`, `src/cognitive/frontier_mi_coupling.cpp`, `tests/test_frontier_mi_coupling.cpp` (ALL TESTS PASSED; XOR=1.0 bit, independent≈0).
- Research: `plans/recon/R53b-physics-math-classical-research.md` (N1, N4); Plan 44 `REQ-44-01`, `REQ-44-04`.
