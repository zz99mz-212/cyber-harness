# ADR-0002: Typed NODATA instead of zeros or guesses

- **Date:** 2026-12-20
- **Status:** Accepted
- **Confidence:** high
- **Supersedes:** none

## Context

Most bugs in measurement code are missing data wearing the costume of a real
value: a zero, an empty string, a default 1.0 e-value, a `false` that means
"not measured" rather than "measured false". The harness already encodes the
opposite discipline in many places: `cyber::stats` results carry `valid=false`
with a NaN interval (`include/cyber/statistics.hpp`), the benchmark inventor
uses `kNoBenchmarkMeasurement` (quiet NaN) for every unmeasured double and
`NODATA:<reason>` verdict strings (`include/cyber/benchmark_inventor.hpp`), and
the agent contract states "Missing data is `NODATA:<reason>`, never a zero, a
guess, or a pass" (`AGENTS.md` §2.3).

## Options considered

1. **Typed absence** - every unmeasured value is either a NaN plus an
   explicit validity flag or a `NODATA:<reason>` string.
2. **Sentinel numbers** - `-1`, `0` or `NaN` alone.
3. **Defaults** - assume a conservative value and continue.
4. **Exceptions** - abort on absence.

## Decision

Absence is a **type**, never a value. Doubles that were not measured are NaN;
aggregate results carry an explicit `valid` flag; verdicts and tool results
carry `NODATA:<reason>`. A consumer must branch on validity, not on a magic
number. Reason strings are stable tokens (dash-separated) so they can be
counted and trended.

## Consequences

- **Positive:** a missing measurement can never be silently averaged into a
  pass; reason strings are greppable and auditable.
- **Negative:** every call site must handle absence; the reason vocabulary
  grows and needs trending (see `scripts/verify/architecture_fitness.sh`).
- **Backout:** none wanted; reverting would weaken an honesty floor.

## Evidence

`AGENTS.md` §2.3; `include/cyber/statistics.hpp`;
`include/cyber/benchmark_inventor.hpp` (`kNoBenchmarkMeasurement`);
`src/control/benchmark_inventor.cpp` (every `NODATA:*` rejection).
