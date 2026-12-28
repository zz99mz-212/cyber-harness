# ADR-0023: Three-timescale homeostatic governor with authority separation

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** control plane owner, conductor owner, metrology owner
- **Confidence:** medium
- **Supersedes:** none

## Context

`HomeostasisController` (`include/cyber/pareto_governor.hpp`) provides a 4-knob
proportional homeostat whose outputs were not consumed by `AutonomousPipeline`
in `cyberd`. Moreover, conflating fast actuation, preset selection, and offline
exploration into one loop lets unvalidated proposals or unmeasured gains touch
production knobs directly.

## Options considered

1. **Extend the proportional controller in place** - couples scalar PI dynamics,
   bandit arm selection, and offline QD search inside one API.
2. **Allow the offline archive to mutate gains directly** - faster adaptation,
   but violates safety gating and authority separation.
3. **Three-timescale separated governor + live knob wiring (chosen)** - L1 fast
   PI actuates inside a viability box and measurement gate, L2 bandit selects only
   pre-validated presets, L3 QD archive holds `Authority::None` proposals, and
   `cyberd` wires `orch.homeostasis_knobs()` through `search_tuning_from_knobs()`.

## Decision

`include/cyber/homeostatic_governor.hpp` defines `cyber::control::HomeostaticGovernor`
separating three authorities:
- **L1 (`FastPiController`)**: the sole actuating loop; PI + anti-windup +
  deadband + slew limit inside `ViabilityLimits`, gated by
  `evaluate_measurement_gate()` (missing `noise_floor`, `loop_delay`,
  `saturation_fraction`, or `baseline_trajectory` receipts hold output at
  `u_base`), with automatic oscillation trip and `homeostasis_frozen_from_env()`
  cut-wire.
- **L2 (`ConservativePresetBandit`)**: UCB over pre-validated `Preset` IDs only;
  unknown or unvalidated IDs are typed-refused.
- **L3 (`QualityDiversityArchive`)**: emits `QdProposal` with static
  `ProposalAuthority::None`; promotion requires explicit
  `preset_from_qd_proposal(proposal, independently_validated)`.

In `src/surfaces/cyberd.cpp`, `MetaOrchestrator::homeostasis_knobs()` is passed
through `cyber::pipeline::search_tuning_from_knobs()` into
`CycleRequest::search_tuning` so `width`, `depth`, and `temperature` reach
`AutonomousPipeline`.

## Consequences

- **Positive:** actuation stays bounded, rate-limited, and gated by real
  measurement receipts; offline search cannot self-promote; dead homeostatic
  knobs are now wired through the production daemon loop.
- **Negative:** tuning remains held at safe defaults until all four measurement
  receipts are supplied; `cyber governor status` reports the gate honestly.
- **Backout:** set `CYBER_HOMEOSTASIS_FROZEN=1` (env cut-wire) or
  `PiConfig::enabled = false`; default unset `SearchTuning` preserves legacy
  pipeline behaviour.

## Evidence

`include/cyber/homeostatic_governor.hpp`, `src/surfaces/cyberd.cpp`,
`src/surfaces/cyber_cli.cpp` (`cyber governor status`),
`src/surfaces/cyber_mcp.cpp` (`harness_governor_status`).
