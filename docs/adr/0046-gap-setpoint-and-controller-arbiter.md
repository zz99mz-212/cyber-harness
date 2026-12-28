# ADR-0046: Total Gap/Assumption Ledgers, Typed Setpoint Registry, and Deterministic Controller Arbitration

- **Date:** 2026-12-22
- **Status:** Accepted (kernels + tests observed; actuator/live wiring and receipts pending)
- **Deciders:** Architecture / Control / Knowledge
- **Confidence:** medium
- **Supersedes:** none (Plan 12 CP2/CP7, Plan 25 assumption ledger, Plan 26 gap ledger)

## Context

Three Plan `12`/`25`/`26` gaps otherwise collapse into prose: (a) gaps and assumptions are discovered but never dispositioned in one durable ledger, so the self-hosting loop loses them; (b) controller setpoints have no single owner and no typed rejection for dual owners or missing persistence columns; (c) competing controller proposals (safety, freeze, veto, caps, setpoints) are resolved ad hoc instead of by one deterministic, receipted write path. The controller's Lyapunov witness also needs per-invariant `NODATA` for unsensored invariants rather than fabricated zeros.

## Options considered

1. **Typed append-only gap ledger + single-writer setpoint registry + total-order arbiter with receipts (chosen).** Persistence uses the existing `AsyncWalWriter` path; missing promoted columns are exposed as typed `NODATA`, never silently dropped.
2. **Keep gaps/assumptions in plan prose and setpoints in ad hoc config.** Rejected — no tamper-evident replay, no single owner, no fail-closed arbitration.
3. **Priority-only arbitration with silent tie-breaking.** Rejected — dual-authority conflicts must be refused by name, not resolved by input order.

## Decision

- **Gap ledger:** `include/cyber/gap_ledger.hpp` and `src/kg/gap_ledger.cpp` (`cyber::arch::GapLedger`) implement the total gap register (NODATA rows, unpromoted proposals, unsealed tasks, registry NOD entries, NODATA kill-gates, quarantine rows without reopen, plan REQ rows without receipt, dispatch failures, open `PROOF-OBL`s). Each line is canonical JSONL with `seq`, `prev_sha256`, `record_sha256` and fail-closed replay; a record is admitted only when it names a master plane `L0..L10` and owning plan, otherwise refused by name. Dispositions are `planned`, `quarantined` (dated reopen required) or `retired` (reason + graveyard receipt); reopening appends a superseding record. The Plan 25 assumption ledger remains in `include/cyber/discovery.hpp` / `src/cognitive/discovery.cpp`; distinct from existing `include/cyber/native_gaps.hpp`.
- **Setpoint registry:** `include/cyber/setpoint_registry.hpp` and `src/control/setpoint_registry.cpp` (`cyber::control::SetpointRegistry`) enforce one `(band, owner)` per `CvrId` (`SETPOINT_DUAL_OWNER`, `SETPOINT_BAND_CONFLICT`), clamp to typed bands, deadband + hysteresis, and persist `cvr_state` through `AsyncWalWriter::exec_sync()`; when promoted Plan 12 columns are absent the legacy row is still written with `NODATA:cvr-state-columns-missing:<list>`. Reversible up/down migration SQL is provided but not registered in the canonical migration list (owned elsewhere).
- **Controller arbitration:** `include/cyber/controller_arbiter.hpp` and `src/control/controller_arbiter.cpp` implement the total order `SAFETY > FREEZE > VETO > CAP(min) > SETPOINT` with permutation-invariant tie-breaking, `ARBITER_DUAL_AUTHORITY` rejection, canonical control-block receipts with `producer_plane != judge_plane`, and `ActuatorBus` as the only validated write path. The non-gameable limits are stated in the header: the judge is a deterministic re-derivation in the same binary, not a second implementation/process.
- **Lyapunov witness:** `include/cyber/control.hpp` adds per-invariant witness terms (`I1..I8`), ISS decrease check, fallback latch/release receipt, and `NODATA` (never zero) for unsensored invariants `I5..I8`; implementation lives in `src/control/governor.cpp` and related control TUs.

## Consequences

- **Positive:** Gaps/assumptions are durably dispositioned; setpoint dual ownership and missing WAL columns fail typed; arbitration is deterministic and receipt-bound; unsensored invariants are explicit `NODATA`.
- **Negative:** Same-binary judge is weaker than an independent process; `cvr_state` migration is not yet registered; actuator wiring and production canaries are incomplete, and live receipts are pending.
- **Backout:** Disable the arbiter/actuator bus and use read-only setpoint computation; keep gap ledger JSONL as an export view; set the controller witness to diagnostic-only mode.

## Evidence

- `include/cyber/gap_ledger.hpp`, `src/kg/gap_ledger.cpp`, `tests/test_gap_ledger.cpp`. Local observed run: `./build/test_gap_ledger` → `all 166 checks passed`, rc 0.
- `include/cyber/setpoint_registry.hpp`, `src/control/setpoint_registry.cpp`, `tests/test_setpoint_registry.cpp`. Local observed run: `./build/test_setpoint_registry` → `tests_passed=8 tests_failed=0`, rc 0.
- `include/cyber/controller_arbiter.hpp`, `src/control/controller_arbiter.cpp`, `tests/test_controller_arbiter.cpp`. Local observed run: `./build/test_controller_arbiter` → `tests_passed=8 tests_failed=0`, rc 0.
- `include/cyber/control.hpp`, `include/cyber/discovery.hpp`, `src/cognitive/discovery.cpp`, `src/control/governor.cpp`; Plans `12` (CP2/CP7), `25`, `26` §3.2.
- Live actuator integration and SHA-bound receipts remain `TARGET` / `NODATA:not-verified-in-this-recon`.
