# ADR-0028: Knowledge Mobilization & `SYNAPSE` Bi-Temporal Memory

## Status

- **Status:** Accepted (2026-12-21)

## Context

Frozen LLMs routinely fail to deploy knowledge already in their weights or external memory due to knowledge overshadowing, parametric-contextual conflict, sycophancy, RLHF entropy collapse ("prompt-basin tunneling"), instruction-following myopia, reversal curse / Layer-Order Inversion, self-conditioning, and elicitation gaps.

## Decision

Add `knowledge_mobilizer.{hpp,cpp}` (`cyber::mobilize`) and upgrade `fog_context.{hpp,cpp}` to execute model-agnostic counter-mechanisms identically across local 4B–12B and cloud models:

- `SYNAPSE` spreading activation with winner-take-all lateral inhibition and bi-temporal validity (`t_valid_from`, `t_valid_to`, `t_ingested`) pre-foraging `G_sheaf` EFE (single-authority delegation to `cyber::sheaf_efe`).
- Wilsonian `RG` Kron-Schur spectral coarse-graining for pointer-preserving over-budget digests.
- `ByteRover` 5-tier cheapest-exact memory routing.
- Verbalized Sampling `k`-orthogonal hypotheses, condition-isolation / counterfactual / negation probes, `CoDa` local/cloud parity, 4-way triangulation (`Web`, `WorkspaceKG`, `BiTemporalEpisodic`, `Parametric`) with `FACTUAL|TEMPORAL|PERSPECTIVE` conflict classification.
- Typed `EvidencePacket` / 20-code red-defect `AnswerContract` closure and calibrated multi-signal abstention (`small_language` port).

## Consequences

Small local models and frontier cloud models mobilize full parametric + external memory without prompt-basin tunneling, stale fact leakage, or uncalibrated guessing.

## Evidence

- `include/cyber/knowledge_mobilizer.hpp`
- `include/cyber/workspace_index.hpp`
- `include/cyber/fog_context.hpp`
- `include/cyber/context_manager.hpp`
