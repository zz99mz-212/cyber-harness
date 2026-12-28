# ADR-0007: Statistical gates are paired TOST/MDE/e-value, not point estimates

- **Date:** 2026-12-20
- **Status:** Accepted
- **Confidence:** high
- **Supersedes:** none

## Context

A single point estimate ("the effect was 0.7") cannot distinguish a real improvement
from noise, and a p-value alone cannot show that an effect is *practically*
negligible. The statistics surface provides paired TOST, paired MDE and an
e-value (`include/cyber/statistics.hpp`: `tost_paired`, `mde_paired`,
`e_value_mean`). The benchmark inventor consumes exactly these: it derives the
achieved MDE from the paired standard deviation (`mde_paired`), requires it to
not exceed the pre-registered MDE, and uses `e_value_mean` as evidence with
the Ville threshold `e >= 1/alpha` (`src/control/benchmark_inventor.cpp`).

## Options considered

1. **Interval + MDE + e-value, pre-registered** - decision-aware statistics.
2. **Point estimate + fixed threshold** - simple, ignores variance.
3. **p-value only** - significant-but-irrelevant wins slip through.
4. **Bayesian posterior only** - informative, but needs priors we cannot defend.

## Decision

No claim is adopted from a point estimate. A measured claim requires:
a paired interval (TOST for equivalence, or a paired MDE for sensitivity),
a pre-registered MDE and power, and an e-value for evidence. The e-value is
**evidence, never adoption**: the verdict is the pre-registered kill line plus
the MDE. An underpowered design is `NODATA:underpowered`, not a pass.

## Consequences

- **Positive:** effects must be both real and practically relevant; failed
  designs are typed rather than reported as null results.
- **Negative:** larger n and more computation; pre-registration must happen
  before the data is seen.
- **Backout:** none without weakening a floor.

## Evidence

`include/cyber/statistics.hpp`; `src/control/benchmark_inventor.cpp`
(`mde_paired`, `e_value_mean`, kill line, power check).
