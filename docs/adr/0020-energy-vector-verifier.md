# ADR-0020: Auditable energy-vector verifier loop

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** verification owner, control plane owner, metrology owner
- **Confidence:** medium
- **Supersedes:** none

## Context

Best-of-N selection using a single scalar score allows a high soft model score to
mask a hard failure (compile error, test failure, clause violation, or KG
contradiction). To uphold producer != judge and prevent Goodhart gaming of a
single blended metric, candidate acceptance must separate hard deterministic
constraints from soft search-order priors.

## Options considered

1. **Weighted scalar sum acceptance** - easy to sort, but lets soft scores
   override hard correctness failures.
2. **Pass/fail binary filter only** - enforces hard checks, but discards
   structured counterexamples needed for bounded repair.
3. **Typed energy vector with hard-zero acceptance (chosen)** - scalarizes only
   to order search and pick repair seeds; requires every deterministic hard term
   to equal zero for acceptance.

## Decision

`include/cyber/energy_verifier.hpp` defines `cyber::energy::run_energy_verifier()`
over typed `EnergyTerm` entries (`ClauseViolation`, `CompileError`,
`TestFailure`, `KgContradiction`, `NoData`, `BudgetOverrun`, `ModelScore`).
Acceptance requires `hard_zero == true` over all deterministic hard terms;
terms with `TermProvenance::Model` are automatically demoted from hard and
recorded (`demoted_from_hard`). Non-finite or negative checker values are
sanitized to a hard violation. Bounded repair rounds feed `failing_hard_terms()`
back to the proposer, emitting a deterministic SHA-256 `EnergyReceipt`.
Exhaustion returns `NODATA:verifier-exhausted`.

## Consequences

- **Positive:** a soft model score can never buy acceptance past a hard defect;
  every evaluated candidate, weight, seed, and demotion is auditable via receipt.
- **Negative:** deterministic checkers must run on every proposed candidate up
  to the configured call budget.
- **Backout:** set `EnergyVerifierConfig::verifier_enabled = false` (explicit
  cut-wire returning `ACCEPTED:no-verifier-cutwire`) or use
  `run_greedy_single_pass()` for baseline comparisons.

## Evidence

`include/cyber/energy_verifier.hpp`, `src/control/energy_verifier.cpp`,
`tests/test_energy_verifier.cpp`.
