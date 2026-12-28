# ADR-0005: SQLite WAL with a single writer for the control ledger

- **Date:** 2026-12-20
- **Status:** Accepted
- **Confidence:** high
- **Supersedes:** none

## Context

The control plane needs a durable, inspectable ledger that many readers (the
CLI, MCP, cockpit, replay) can query while one authority appends. The storage
engine sets `PRAGMA journal_mode=WAL` (`src/storage/wal_engine.cpp`), and the
daemon is the single WAL writer (`AGENTS.md` §2.7: "All state changes go
through the signed `mission_clauses` / `control_commands` path and the single
WAL writer"). Multiple writers would let two processes fork the ledger.

## Options considered

1. **SQLite WAL, one writer, many readers** - mature, concurrent reads,
   durable, file-inspectable.
2. **Custom append-only log only** - fast, but every query becomes a scan and
   recovery is ours to get wrong.
3. **RocksDB / LMDB** - strong KV stores, but no SQL audit surface and a
   heavier dependency.
4. **Multi-writer SQLite** - invites `SQLITE_BUSY` and lost-update bugs.

## Decision

The ledger is SQLite in WAL mode. Exactly **one authority writes** (the daemon,
via the signed command path); every other component reads or proposes. A
write is a signed command applied by the single writer, never a direct table
mutation from a view. WAL checkpointing and the on-disk WAL cap are the
engine's responsibility (`src/storage/wal_engine.cpp`).

## Consequences

- **Positive:** concurrent reads, crash recovery, SQL auditability, one
  serialization point for state changes.
- **Negative:** the writer is a bottleneck and a single point of failure; the
  daemon must be restarted rather than bypassed when stuck.
- **Backout:** moving to another store would require migrating every signed
  command and every reader; a new ADR must name the migration.

## Evidence

`src/storage/wal_engine.cpp` (`journal_mode=WAL`, checkpoint and cap logic);
`AGENTS.md` §2.7 and §4 (control ledger `build/cyberd_control.db`).
