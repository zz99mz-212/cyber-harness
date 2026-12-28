# ADR-0016: Provider capability matrix and locality policy

- **Date:** 2026-12-21
- **Status:** Accepted
- **Deciders:** fleet owner, router owner, control plane owner
- **Confidence:** medium
- **Supersedes:** none

## Context

The router used to assume that a model supports tools, streaming, JSON mode or a
system prompt. That assumption is wrong for a mixed fleet: an unknown
capability was silently treated as present, so a request could be routed to a
model that cannot serve it. The fleet also mixes local and cloud models whose
cost, privacy and latency differ, but the router had no policy to break a
capability tie between them.

`include/cyber/provider_registry.hpp` now adds `ModelLocality`,
`ModelCapabilities`, `CapabilityDecl`, `CapabilityMatrix`, `CapabilityProbe`,
`CapabilityProbeOptions`, `ProbeRequest`, `ProbeTransport`,
`discover_capabilities`, `load_capability_matrix`, `persist_capability_matrix`
and `capability_matrix_path`. `include/cyber/model_router.hpp` adds
`RouteExclusion`, `required_capabilities` and `LocalityPolicy`/`LocalityPolicyMode`,
and extends `ModelRouter::rank` with an optional exclusion out-parameter.

## Options considered

1. **Assume every capability is present** - fast, but routes requests to models
   that cannot serve them.
2. **Hard-code a provider table** - accurate only until the fleet changes.
3. **Declared + explicitly probed matrix, unknown treated as typed NODATA, and
   an opt-in locality policy (chosen)** - honest by default and configurable.

## Decision

A capability is a three-state fact: present, known-absent, or unknown. Unknown
is never assumed present. `ModelCapabilities::satisfies` returns the typed
reason `NODATA:capability-unknown:<cap>` or `NODATA:capability-absent:<cap>`,
and `ModelRouter::rank` records every dropped model in `RouteExclusion` when the
caller passes the out-parameter. `LocalityPolicyMode::None` is the cut-wire:
ranking is byte-identical to the pre-policy router. `Cost`, `Privacy` and
`Latency` only reorder already-legal candidates; they never admit an incapable
model. Probing is explicit (`probe_capabilities_enabled`) and its evidence is
persisted through the JSON `CapabilityMatrix` (`kSchema`, `to_json`/`from_json`).

The `rank` signature change is deliberate: the new parameter is defaulted, so
existing source callers compile unchanged, but the declaration (and therefore
the ABI symbol) changes. It is recorded here rather than hidden.

## Consequences

- **Positive:** the router can no longer send a request to a model that is
  known not to support it; an unknown capability is visible in the receipt;
  locality trade-offs are explicit policy, not an accident of table order.
- **Negative:** the `rank` declaration is an ABI change (source-compatible via
  the default argument); the NODATA vocabulary grows (`capability-absent`,
  `capability-unknown`, `capability-matrix-*`, `probe-inconclusive`); a stale
  matrix degrades to unknown rather than guessing.
- **Backout:** leave `LocalityPolicyMode::None` and pass no exclusion vector;
  capability checks can be relaxed by declaring the capability explicitly.

## Evidence

`include/cyber/provider_registry.hpp`, `include/cyber/model_router.hpp`,
`src/fleet/provider_registry.cpp`, `src/control/model_router.cpp`,
`config/providers.toml`; `tests/test_provider_registry.cpp`,
`tests/test_model_router.cpp`.
