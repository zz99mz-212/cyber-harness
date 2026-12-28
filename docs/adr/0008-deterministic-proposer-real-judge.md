# ADR-0008: Offline deterministic proposer, real independent judge

- **Date:** 2026-12-20
- **Status:** Accepted
- **Confidence:** high
- **Supersedes:** none

## Context

A model asked to both invent and grade will grade its own invention generously.
The ideation path is already split: the proposer "only ever SUGGESTS ideas; it
never grades them" (`include/cyber/ideation_proposer.hpp`), while the
deterministic engine in `include/cyber/self_ideation.hpp` measures novelty,
feasibility and value and cross-critiques every acceptance test. The same rule
appears in `include/cyber/model_iso.hpp` (producer == judge is
`RED:PRODUCER_IS_JUDGE`) and in the benchmark inventor, where the candidate is
judged against a matched control on counterfactual copies with fixed seeds
(`src/control/benchmark_inventor.cpp`). A proposer that needs the network also
cannot be reproduced offline.

## Options considered

1. **Deterministic offline proposer + independent deterministic judge** - the
   model is a bounded leaf; the harness owns the loop.
2. **Model proposes and judges** - fast, but self-serving and unreproducible.
3. **Human judges every proposal** - correct but not scalable.
4. **Judge is another model with the same prompt** - correlated failure.

## Decision

The harness drives: deterministic C++ owns looping, branching, grading and
sealing. The proposer is a reproducible function of its inputs (same seeds,
same prompt, byte-identical output), and the judge is a separate mechanism that
sees the artifact and the pre-registered rule, never the proposer's identity as
authority. A proposal is evidence, not an adoption.

## Consequences

- **Positive:** every proposal is replayable offline; grading cannot be gamed
  by the proposer; failures are attributable to the rule, not to a mood.
- **Negative:** the deterministic engine must encode taste as explicit measures;
  the proposer is only as good as its seed corpus.
- **Backout:** none; this is the "harness drives the model" floor.

## Evidence

`include/cyber/ideation_proposer.hpp`; `include/cyber/self_ideation.hpp`;
`include/cyber/model_iso.hpp`; `src/control/benchmark_inventor.cpp`;
`AGENTS.md` §2.5.
