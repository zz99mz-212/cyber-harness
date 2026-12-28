# ADR-0027: Dual-Mode Talker–Reasoner Kernel & Three-Zone Context Compiler

## Status

- **Status:** Accepted (2026-12-21)

## Context

Append-only ReAct transcripts suffer −35% multi-turn anchoring, KV-prefix invalidation (destroying 10× prompt-cache read discounts), `ChatInject` forged-delimiter privilege escalation, and friction leaks between fluid conversational chat and rigorous 7-phase autonomous R&D. Furthermore, `control.db` pins an exact 28-table legacy schema invariant (`tests/test_storage_adapter.cpp:115`).

## Decision

1. Unify Mode A (Fluid Conversational Chat) and Mode B (Phased R&D `PH0–PH6`) over a single companion single-writer SQLite WAL ledger (`frontier.db`, 25 canonical tables with SHA-256 chain integrity) preserving `control.db`'s 28 tables untouched.
2. Enforce a canonical 7-stage Turn State Machine (`S1_Classify..S7_Compact`) with fail-closed transition checks and `GitHarness`-style Turn/Hypothesis branching (`fork`/`rollback`/`commit`).
3. Compile every prompt via a strict **3-Zone Prompt Compiler** (`Zone A: immutable Pinned Prefix` with `prefix_sha256`, `Zone B: Epoch-Compacted Spine + ReCAP Plan Stack`, `Zone C: Dynamic U-Curve Epistemic Suffix`), resolving BoR tool shortlisting vs. KV-prefix stability via Zone-C / local logit-masking.
4. Wrap untrusted channels with session-nonce `SegmentChannel` escaping (`ChatInject` defense), add per-model `MaskingPolicy` + `masked_observation_ptrs`, and enforce `harness2` grader-verdict tripwires pre-assembly.
5. Dispatch canonical workflows `W-01..W-11` (including `W-11` `MinionS` cloud-plan -> parallel local filter -> cloud-aggregate with hard zero-private-egress guard) via `workflow_engine.{hpp,cpp}`.

## Consequences

Fluid streaming chat and receipted autonomous R&D share live `BeliefState` without bureaucratic leaks, KV caches stay warm across turns, and zero legacy WAL tests regress.

## Evidence

- `include/cyber/dual_supervisor.hpp`
- `include/cyber/frontier_wal.hpp`
- `include/cyber/model_tuning.hpp`
- `include/cyber/tournament.hpp`
- `include/cyber/workflow_engine.hpp`
