# ADR-0013: Homeostatic adaptive controller for the conductor's search knobs

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** control plane owner, conductor owner, measurement owner
- **Confidence:** medium
- **Supersedes:** none

## Context

The conductor's meta/pipeline cycle runs with four search knobs (bandit
exploration, working-set width, retrieval/plan depth, sampling temperature) that
were tuned statically. Static values are wrong under load: a cycle that is
failing needs more exploration and a wider working set, while a cycle that is
converging should not oscillate. A feedback loop is needed, but an unconstrained
controller can chase noise, oscillate, or silently violate an honesty floor.

`include/cyber/pareto_governor.hpp` now holds `HomeostasisController`,
`HomeostasisConfig`, `HomeostasisParams`, `HomeostasisSignals` and
`HomeostasisReceipt`; `include/cyber/meta_orchestrator.hpp` wires it into the
cycle (`HomeostasisKnobs`, `HomeostasisCycleRecord`) and mirrors `exploration`
into the bandit's UCB coefficient.

## Options considered

1. **Keep static knobs** - predictable, but never adapts; defeats the point.
2. **Unbounded PID on the raw signals** - adapts, but overshoots and can push a
   knob past a floor or ceiling.
3. **Bandit-only tuning** - explores arms, but cannot react to a short-term
   failure-rate spike within a cycle.
4. **Bounded homeostatic step with a Lyapunov non-increase guard (chosen)** -
   adapts one deadbanded step at a time and refuses a move that raises the
   potential.

## Decision

`HomeostasisController::step(HomeostasisSignals)` returns a
`HomeostasisReceipt` and may propose a bounded move of the four knobs. A move is
applied only inside `[floor, ceiling]`, clamped to `max_step`, skipped inside the
deadband, and damped after `max_oscillations`. The Lyapunov function
`homeostasis_lyapunov` is the guard: a step whose `lyapunov_v` exceeds
`lyapunov_prev + epsilon` is refused (`applied=false`) rather than accepted.
`homeostasis_frozen_from_env` is the operational cut-wire.

Signals are derived honestly, with typed absence rather than zeros that look
measured: `failure_rate`, `archive_occupancy`, `score_spread` and
`obstruction_energy`, each carrying a NODATA note when it cannot be computed
(`NODATA:head-sha` when the caller supplied no HEAD, `NODATA:obstruction` when
the sheaf cohomology does not solve, `NODATA:failure-rate`/`NODATA:score-spread`
when the cycle attempted nothing). The orchestrator writes every value actually
written into the JSONL cycle record.

## Consequences

- **Positive:** the conductor adapts within proven bounds; a bad move is
  refused by the Lyapunov guard, and every applied delta is receipted.
- **Negative:** one more feedback loop to reason about; the obstruction signal
  depends on the sheaf gate (ADR-0014), so it is typed NODATA when that solver
  bails; the NODATA vocabulary grows (`homeostasis-ledger-*`, `failure-rate`,
  `score-spread`).
- **Backout:** set the freeze environment variable, or `HomeostasisConfig::enabled=false`;
  the knobs revert to their static defaults.

## Evidence

`include/cyber/pareto_governor.hpp`, `include/cyber/meta_orchestrator.hpp`,
`src/control/pareto_governor.cpp`, `src/control/meta_orchestrator.cpp`;
`tests/test_pareto_governor.cpp`, `tests/test_meta_orchestrator.cpp`.
