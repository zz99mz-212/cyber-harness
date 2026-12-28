# ADR-0021: KG-verified bridge elicitation pre-step

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** knowledge-graph owner, control plane owner, inference owner
- **Confidence:** medium
- **Supersedes:** none

## Context

Models answering multi-hop architectural questions often collapse onto immediate
prompt basins and miss an intermediate bridge entity `X` in a 2-hop chain
`A -> X -> B`. Simply letting a model brainstorm a bridge entity freely risks
hallucinated entities being injected as false context into the final prompt.

## Options considered

1. **Direct single-call QA** - zero extra overhead, but drops latent multi-hop
   bridges.
2. **Unverified model self-hinting** - lets the model name `X` freely, but
   injects hallucinations when `X` does not exist in the graph.
3. **KG-bounded candidate elicitation and verification (chosen)** - enumerates
   bounded simple paths from the KG first, asks the model to select among
   candidates, and verifies membership before augmenting the prompt.

## Decision

`include/cyber/bridge_elicitation.hpp` defines `cyber::control::elicit_bridge()`
over a read-only `BridgeKg` view (adapted from `MacroArchGraph` via
`make_mag_bridge_kg()`). It extracts entity mentions deterministically, finds
bounded interior path nodes (`find_bridge_candidates()`), requests a single-line
bridge choice, and verifies the reply via `parse_bridge_answer()`. Only a
verified candidate is prepended with `[BRIDGE:v1]` provenance metadata; any
unverified, declined, empty, or missing-path outcome returns the original prompt
byte-for-byte with a typed `NODATA:<reason>` in `BridgeReceipt`.

## Consequences

- **Positive:** eliminates hallucinated bridge injection while surfacing genuine
  multi-hop KG connections with path and relation provenance.
- **Negative:** adds up to one extra bounded model call when enabled and when
  bridge candidates exist; bounded path enumeration may set `search_truncated`.
- **Backout:** leave `BridgeElicitationOptions::enabled = false` or set
  `cut_wire = true` to bypass elicitation with zero model calls.

## Evidence

`include/cyber/bridge_elicitation.hpp`, `src/control/bridge_elicitation.cpp`,
`tests/test_bridge_elicitation.cpp`.
