# ADR-0031: Classical Syntergic, GHRR/FHRR, 4-Energy Settling, and Sparse Reservoir/RLS Kernels

## Status

- **Date:** 2026-12-22
- **Status:** Accepted (kernels + tests observed; live wiring/receipts pending)
- **Deciders:** Architecture / Plans & Recon
- **Confidence:** medium
- **Supersedes:** none

## Context

Flat commutative vector averages erase role-filler ordering (`bind(A, B) == bind(B, A)`) and lose structural coherence across multi-file dependency graphs. Plan `40` needs compact, CPU-native continuous geometry kernels that encode order-sensitive typed relations, settle candidate hypotheses against explicit energy terms, and calibrate readouts online without heap allocation or violating `AGENTS.md` §7 (classical algorithms only, zero quantum-speedup or physical-spacetime claims) or ADR-0004 (no global `-mavx2`).

## Decision

Adopt four classical, zero-alloc-hot-path C++23 mathematical kernels using strict ADR-0004 runtime CPUID dispatch (`__attribute__((noinline, target("avx2,fma")))` + scalar oracle):

1. **`syntergic_field`:** Classical discrete graph-Laplacian / screened-Poisson equilibrium field solver over the 129-relation typed graph, emitting residual convergence certificates.
2. **`ghrr_fhrr_binding`:** **`GHRR 4×4` non-commutative unitary binding** (order-sensitive composition with exact unitary inverse) paired with **`FHRR` complex-phase superposition** for bundling typed paths.
3. **`four_energy_settling`:** Joint classical descent minimizing **`[FEP, Hopfield, GHRR_Unbind, Wilson_Plaquette]`**, recording per-term trajectories and residual stopping certificates.
4. **`sparse_reservoir_rls`:** Fixed sparse recurrent projection + online Sherman–Morrison **Recursive Least Squares (RLS)** readout with forgetting factor, norm cap, and zero post-init heap allocation.

Every kernel is mandatory-ablated against `C1_SHUFFLED_OR_RANDOM` and `C3_TEXT_INVARIANT_CERT` matched controls (`EXP-34..36`); terms showing no statistically significant held-out lift must be retired. All naming refers strictly to classical linear algebra and optimization — zero physical-field or quantum-speedup claims.

## Consequences

- **Positive:** Preserves role-order asymmetry in fixed-width representations, keeps hot loops zero-alloc and portable across scalar/AVX2 hosts, and exposes falsifiable per-term energy diagnostics.
- **Negative:** Adds numerical conditioning constraints (singularity, unitary drift, RLS norm blow-up) that require cut-wires `CW_40_05..08`.
- **Backout:** Supersede this ADR and route directly from symbolic `C3_TEXT_INVARIANT_CERT` outputs without continuous settling if `EXP-34..36` fail to clear matched controls.

## Evidence

- `plans/recon/R47-syntergic-reasoning-unification-vulkan-llama-and-multifile-benchmarks.md`
- `plans/plans/40-EMBEDDING-SPACE-REASONING-ENGINE-AND-MANAGED-INFERENCE.md` (`REQ-40-07..11`, `CW_40_05..08`, `EXP-34..36`, `KG-40-2`)
- Implementation modules (observed on disk): `include/cyber/physics_latent/syntergic_field.hpp` with `src/physics_latent/syntergic_field.cpp`; tests `tests/test_syntergic_field.cpp` (local run observed passing; RLS MSE drop 99.98% in test output). Live product canaries and SHA-bound receipts remain `TARGET` / `NODATA:not-verified-in-this-recon` (tracked under `KG-40-2`).
