# ADR-0030: Clean-Room Reasoning Engine Ingestion (129-Relation Ontology, Discovery Engines, Perspective Synthesis)

## Status

- **Date:** 2026-12-22
- **Status:** Accepted (kernels + tests observed; live wiring/receipts pending)
- **Deciders:** Architecture / Plans & Recon
- **Confidence:** medium
- **Supersedes:** none

## Context

The 2026-12-21 baseline receipts demonstrate strong harness lift on single-file/bounded tasks (`reports/receipts/lmstudio_ab_bench.jsonl`: `46/72` `63.9%` → `61/72` `84.7%`, `+20.8 pp`, `0` regressions across `18` model×family cells). Extending reliably to multi-file repository engineering requires typed cross-file causal/defeasible reasoning rather than ad-hoc prompt chaining. A sibling research repository contains useful conceptual designs (a 129-relation ontology, 5-mode reasoning engine, 26 discovery engines + 19 mode adapters, and multi-perspective synthesis), but directly copying sibling code would violate clean-room provenance rules (`R12`) and leak forbidden spinout tokens into `src/`, `include/`, and `config/`.

## Decision

Re-specify and implement the reasoning stack **clean-room in C++23** inside `cyber-harness` under Plan `40`:

1. **`relation_vocab`:** Closed, versioned **129-relation typed ontology** with domain, range, polarity, transitivity, and inverse metadata; unknown predicates fail closed (`FAIL:unknown-relation-predicate`).
2. **`reasoning_engine`:** Five explicit deterministic modes (`deductive`, `abductive`, `do_calculus`, `counterfactual`, `defeasible`) paired with a multi-file source parser building cross-file typed hyperedges.
3. **`discovery_engines`:** **26 discovery engines (`d0..d25`)** routed through **19 mode adapters (`e01..e19`)**, emitting traceable candidate hypotheses only (never self-approved facts).
4. **`perspective_synth`:** Multi-perspective epistemic synthesizer that retains explicit unresolved conflicts (`NODATA:conflict-unresolved`) instead of majority-vote flattening.
5. **Strict lexical/provenance boundary:** Zero forbidden spinout tokens may appear in `src/`, `include/`, or `config/` (enforced by cut-wire `CW_40_01`), and all outputs obey `producer != judge`.

## Consequences

- **Positive:** Eliminates untyped edge drift, enables deterministic multi-file causal/defeasible analysis, and preserves clean-room provenance and rights isolation.
- **Negative:** Requires writing and differentially testing clean-room C++23 implementations rather than vendoring sibling code.
- **Backout:** Supersede this ADR and disable the `reasoning_engine` / `discovery_engines` feature route while keeping the closed `relation_vocab` read-only.

## Evidence

- `plans/recon/R47-syntergic-reasoning-unification-vulkan-llama-and-multifile-benchmarks.md`
- `plans/plans/40-EMBEDDING-SPACE-REASONING-ENGINE-AND-MANAGED-INFERENCE.md` (`REQ-40-01..06`, `CW_40_01..04`, `KG-40-1`)
- `reports/receipts/lmstudio_ab_bench.jsonl` (144 rows baseline)
- Implementation modules (observed on disk): `include/cyber/reason/relation_vocab.hpp`, `include/cyber/reason/reasoning_engine.hpp`, `include/cyber/reason/discovery_engines.hpp`, `include/cyber/reason/perspective_synth.hpp` with `src/reason/relation_vocab.cpp`, `src/reason/reasoning_engine.cpp`, `src/reason/discovery_engines.cpp`, `src/reason/perspective_synth.cpp`; tests `tests/test_reasoning_engine.cpp`, `tests/test_discovery_engines.cpp`, `tests/test_reason_vocab_persp.cpp` (local runs observed passing: `162` checks, `26` engines/`19` adapters, `2191` checks respectively). Live product canaries and SHA-bound receipts remain `TARGET` / `NODATA:not-verified-in-this-recon` (tracked under `KG-40-1`).
