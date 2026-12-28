# ADR-0025: Frontier non-backtracking tropical planner and SubQ fallback retirement

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** frontier owner, fleet owner, control plane owner
- **Confidence:** high
- **Supersedes:** none

## Context

Two issues existed across the frontier and fleet planes:
1. Search over sparse graphs wasted expansions on immediate reverse-edge
   backtracks and lacked exact shortest-path/negative-cycle heuristics.
2. `src/surfaces/cyberd.cpp` retained `subq_default_spec()`, silently dialing
   `https://api.subq.ai/v1` with `"subq-savant-1.4"` whenever no `ProviderPool`
   was bound, bypassing the declarative `ProviderRegistry` and violating
   fail-closed typed absence.

## Options considered

1. **Keep soft backtrack penalties and silent SubQ fallback** - hides missing
   provider configuration behind hard-coded cloud calls and permits reverse
   steps in graph walks.
2. **Retire SubQ client binary code immediately** - breaks legacy tests
   (`test_subq_client`) that verify the client library itself.
3. **Adopt structural non-backtracking + tropical planner, fail closed on null
   pool, mark SubQ retired in capability registry (chosen)** - eliminates
   backtracking by construction, guarantees no silent cloud dialing, and keeps
   explicit pool-injected testing intact.

## Decision

`include/cyber/frontier_planner.hpp` defines exact min-plus potentials
(`tropical_potentials()` via Dijkstra for non-negative weights or Bellman-Ford
with explicit negative-cycle certificates otherwise), sparse-regime
`bethe_hessian_order()` (dense graphs return `NODATA:dense-graph`), and
`nb_plan()` (A* over directed-edge states where reverse edges are excluded
structurally so emitted `backtracks == 0`). Its deterministic self-check runs
via `frontier_planner_canary()`, exposed alongside classical replica-exchange
tempering (`include/cyber/frontier_tempering.hpp`) in `cyber mathlab canary` and
MCP `harness_mathlab_canary`. No quantum speedup is claimed.

In `src/surfaces/cyberd.cpp`, `subq_default_spec()` is removed: when
`pool == nullptr`, `dispatch_model_call()` fails closed with
`NODATA:no-provider-configured` without contacting `api.subq.ai`. In
`src/core/capability.cpp`, `fleet.subq_provider` is marked `CapState::NoData`
with reason `NODATA:provider-retired:subq`.

## Consequences

- **Positive:** planned walks have structurally zero backtracks; negative cycles
  produce verifiable certificates; unconfigured daemons fail closed locally
  instead of silently dialing an external vendor endpoint.
- **Negative:** callers without a bound `ProviderPool` must inject a mock pool
  in tests or configure `config/providers.toml` in production; dense graphs
  receive typed `NODATA:dense-graph` from `bethe_hessian_order()`.
- **Backout:** configure an explicit provider row in `config/providers.toml`
  rather than reintroducing a hard-coded fallback; the planner is opt-in and
  does not alter existing MCTS paths.

## Evidence

`include/cyber/frontier_planner.hpp`, `include/cyber/frontier_tempering.hpp`,
`src/surfaces/cyberd.cpp`, `src/surfaces/cyber_cli.cpp` (`cyber mathlab canary`),
`src/surfaces/cyber_mcp.cpp` (`harness_mathlab_canary`),
`src/core/capability.cpp` (`fleet.subq_provider`),
`tests/test_frontier_planner.cpp`, `tests/test_frontier_tempering.cpp`.
