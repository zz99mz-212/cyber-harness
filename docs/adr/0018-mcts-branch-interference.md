# ADR-0018: MCTS branch interference scoring

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** cognitive owner, search owner, judge owner
- **Confidence:** medium
- **Supersedes:** none

## Context

An MCTS search produces many branches whose verifier scores are individually
plausible but whose answers agree or contradict each other. Ranking by verifier
score alone ignores that structure: two mutually contradictory branches should
not both be promoted as if independent, and a branch supported by agreeing
neighbours is stronger than its own score suggests. The search also has to stay
honest - it may reorder candidates, never invent one - and it must be able to
fall back to plain PUCT when agreement evidence is missing.

`include/cyber/multihop_synthesis.hpp` adds `BranchCandidate`, `BranchTrace`,
`BranchInterferenceScore`, `AgreementSource`, `MctsInterferenceReceipt`,
`MctsInterferenceOutcome`, `branch_agreement_matrix`, `branch_agreement_measured`,
`branch_trace_agreement`, `rank_branches_by_interference`,
`apply_interference_to_mcts`, `apply_interference_to_mcts_auto`,
`select_root_with_interference`, `mcts_interference_enabled` and
`mcts_puct_only`.

## Options considered

1. **Verifier score only** - simple, but ignores agreement/contradiction.
2. **Majority vote over branches** - uses agreement, but discards scores and
   cannot represent a contradictory pair as cancellation.
3. **Complex-amplitude interference over classical numbers (chosen)** - keeps
   the score as amplitude and the signed agreement as phase, with a PUCT-only
   cut-wire.

## Decision

Each branch is `z_b = r_b exp(i theta_b)`, with `r_b` the clamped verifier score
and `theta_b` a deterministic phase derived from the pairwise agreement vector
relative to the highest-scoring (then id-smallest) reference branch. The
consensus field is `Z = sum_b z_b` and the ranking key is
`power_b = Re(z_b conj(Z)) = z_b . Z`: agreeing branches add constructively,
contradictory ones cancel, and a lone branch keeps `r^2`. Ranking is total and
deterministic (`power` desc, score desc, id asc).

Agreement is signed (`+1` same assertion, `-1` contradiction, `0` no evidence)
and its provenance is recorded in `AgreementSource`, with
`agreement_measured=false` when no usable evidence exists. This is a classical
interference heuristic over already-produced candidates; it is **not** a
quantum amplitude simulation and claims no quantum speedup.
`mcts_puct_only` is the cut-wire: when set, ranking is plain PUCT and the
receipt records `cut_wire_puct_only=true`.

## Consequences

- **Positive:** ranking uses more of the search's structure without discarding
  verifier scores; a contradictory pair is visibly penalized; the receipt makes
  the source of agreement auditable.
- **Negative:** the phase heuristic can over-penalize a correct minority branch;
  agreement is often unmeasured, in which case the receipt says so rather than
  pretending. The NODATA vocabulary grows (`no-shared-content`,
  `no-positive-gain`, `no-verdict`).
- **Backout:** set the PUCT-only cut-wire, which restores the pre-interference
  ranking exactly.

## Evidence

`include/cyber/multihop_synthesis.hpp`, `include/cyber/live_kg.hpp`,
`src/cognitive/multihop_synthesis.cpp`;
`tests/test_multihop.cpp` (the interference suite).
