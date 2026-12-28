# ADR-0017: Bit-packed replica-exchange (tempering) sampler

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** frontier owner, substrate owner, measurement owner
- **Confidence:** medium
- **Supersedes:** none

## Context

The frontier arena needs a sampler that can cross energy barriers on
Ising/QUBO constraint landscapes without a single-temperature chain getting
stuck. The repository's discipline (AGENTS.md section 7) is that
"quantum-flavoured" mechanisms are classical CPU algorithms and must claim no
quantum speedup. The existing frontier code has no barrier-crossing sampler.

`include/cyber/frontier_tempering.hpp` (implemented in
`src/cognitive/frontier_tempering.cpp`) adds a bit-packed parallel-tempering
sampler: `TemperModel`, `TemperReplica`, `TemperParams`, `TemperChainResult`,
`TemperResult`, the model/energy/flip functions, `temper_anneal_run`,
`temper_metropolis_run`, `temper_replica_swap`, `temper_temperature_ladder` and a
SplitMix64 entropy source.

## Options Considered

1. **Single-temperature Metropolis** - simple, but cannot cross a barrier
   taller than its thermal energy.
2. **Simulated annealing only** - cools once; no exchange, so a cold replica
   cannot borrow a hot replica's exploration.
3. **Replica exchange (parallel tempering) on bit-packed spins (chosen)** -
   reversible joint target, exact stationary distribution per replica.

## Decision

Spins are packed 64 to a `uint64_t` word; a clause is a per-word mask plus a
target parity and a weight, so energy is XOR + POPCNT. A scalar oracle is the
reference and an AVX2 kernel is compiled only with `-mavx2`;
`temper_avx2_available()` reports availability honestly and
`temper_energy_avx2()` falls back to the scalar oracle otherwise. Two
Metropolis-Hastings moves are performed on the joint target: a single-spin flip
in replica `k` at `beta_k`, and a swap of neighbouring replicas accepted with
`min(1, exp((beta_k - beta_{k+1})(E_k - E_{k+1})))`. Both are reversible, so
each replica's marginal is exactly `Boltzmann(beta_k)`. The geometric ladder is
deterministic and SplitMix64 is the only entropy source; the seed is recorded
and folded into the result.

This is a classical importance-sampling algorithm. There is no quantum
hardware, no quantum state and **no quantum speedup** is claimed.

## Consequences

- **Positive:** barrier crossing improves with the ladder; the scalar oracle
  keeps the AVX2 path checkable; the sampler is deterministic given a seed.
- **Negative:** `K` replicas cost `K` times the energy evaluations; a bad ladder
  wastes swaps; the AVX2 path depends on build flags (reported, not assumed).
- **Backout:** set `K=1` (no swaps), which degenerates to a single Metropolis
  chain, or call the scalar energy function directly.

## Evidence

`include/cyber/frontier_tempering.hpp`, `src/cognitive/frontier_tempering.cpp`;
`tests/test_frontier_tempering.cpp`.
