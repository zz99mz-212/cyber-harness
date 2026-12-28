# ADR-0043: Closed-Loop Adaptive Intelligence Tuner for Per-Model Runtime Knobs

## Status

- **Date:** 2026-12-21 (MST)
- **Status:** Accepted (kernel + tests landed; wiring Wave 12)
- **Deciders:** Control / Inference
- **Extends:** `ADR-0013`, `ADR-0023`, `ADR-0039`, Plan 44

## Context

Static per-model tune profiles exist (`model_tuning`), but the operator asked for a system that dynamically dials and tunes model configs (loop depth, contrast beta, context budget, parallel slots) from measured feedback, with safety envelopes and conservative fail-closed behavior.

## Options considered

1. **Deterministic EMA/deadband/rate-limit controller with hard envelope (chosen).** On unsafe observation (NaN, `!ok`, KL/norm/RSS violation) snap to minimum corner and increment violations without poisoning EMAs; raise depth/beta only when quality gain exceeds deadband and headroom exists; bounded steps; JSONL persistence; deterministic.
2. **Static profiles only.** Rejected — no online adaptation.
3. **Unbounded bandit/RL optimization.** Rejected — unsafe on shared hardware, non-deterministic, hard to audit.

## Decision

Add `include/cyber/adaptive_intelligence_tuner.hpp` + `src/control/adaptive_intelligence_tuner.cpp`:
- `TuneEnvelope`, `TuneObservation`, `TuneState`, `TuneDecision`, `tune_step`, `tune_state_to_jsonl`/`from_jsonl`, `adaptive_tuner_execution_class`.
- Envelope clamp on every step; unsafe -> `fail_closed=true`, minimum dials; deadband/rate limits; JSONL rejects malformed/unsafe states.

## Consequences

- **Positive:** Adaptive per-model tuning with auditable, deterministic safety guarantees; matched static-profile control available.
- **Negative:** Quality proxy must come from verifier/receipts (not yet wired end-to-end); controller cannot discover outside envelope; needs live per-model profiles.
- **Backout:** Use static `model_tuning` profiles; tuner can be disabled or envelope pinned to a single point.

## Evidence

- `include/cyber/adaptive_intelligence_tuner.hpp`, `src/control/adaptive_intelligence_tuner.cpp`, `tests/test_adaptive_intelligence_tuner.cpp` (1151 checks, 0 failures; ASan/UBSan clean).
- Plan 44 `REQ-44-10`; models are classical CPU control logic.
