# ADR-0001: Modular monolith with eleven planes (L0-L10)

- **Date:** 2026-12-20
- **Status:** Accepted
- **Confidence:** high
- **Supersedes:** none

## Context

The harness ships as one microkernel library plus thin executables:
`libcyber_harness.so`, `cyberd`, `cyber`, `cyber-mcp` and the Avalonia
cockpit (`AGENTS.md` §1, `CMakeLists.txt`, `Makefile`). The master
architecture partitions every subsystem into exactly one of eleven planes,
L0-L10, with explicit cross-plane authority rules
(`plans/MASTER-ARCHITECTURE-AND-PRODUCTION-LOOP.md` §"Cross-plane rules").
Splitting this into network services would multiply the WAL writers and the
identity seams that the honesty laws depend on.

## Options considered

1. **Modular monolith** - one library, planes as in-process authority seams.
2. **Microservices per plane** - independent deploy, but many WAL writers and
   a network hop inside every judged operation.
3. **Plugin mesh** - maximal extensibility, but no single compiled authority
   for the cut-wire registry.
4. **Do nothing** - the plane partition stays documentation and the code
   drifts into an unowned pile.

## Decision

Keep one process boundary and one library. Planes are **authority seams, not
network services**: a subsystem belongs to exactly one plane, and a write
outside a plane's seam is a defect. The source tree mirrors the partition
(`src/core`, `src/control`, `src/storage`, `src/kg`, `src/uscwm`,
`src/fortress`, `src/metrology`, `src/hw`, `src/fleet`, `src/surfaces`, ...).
An orphan
subsystem is `CW_M_LAYER_ORPHAN`, a cut-wire failure, never a loose end.

## Consequences

- **Positive:** one ledger, one WAL writer, one provenance chain; the cockpit,
  MCP and chat are views, never competing authorities.
- **Negative:** a crash in one plane can take the process down; build times
  grow with the whole library.
- **Backout:** a plane could be split out later, but only with an ADR that
  names the new writer and the migration of the signed-command path.

## Evidence

`AGENTS.md` §1 and §5; `plans/MASTER-ARCHITECTURE-AND-PRODUCTION-LOOP.md`;
`include/cyber/contracts.hpp` (cut-wire registry); the `src/` layout.
