# ADR-0048: Absolute-Instant Airlock Tokens and Independent-Corpus Honeypot Gate

- **Date:** 2026-12-22
- **Status:** Accepted (header/source/tests present; live receipts pending)
- **Deciders:** Architecture / Security / Metrology
- **Confidence:** medium
- **Supersedes:** none (Plan 06 `REQ-16`, `REQ-MN-06/08`)

## Context

The legacy `CapabilityToken` carried a relative `ttl_ns` duration, so a verifier could compare a monotonic instant against a wall-clock instant or misread a duration as an absolute expiry. The honeypot suite also derived its expected labels from the detector's own substring table, making the false-positive gate circular (`R01`). Plan `06` requires fail-closed clock-domain handling with revocation epochs and an independent ≥300-fixture corpus with a Clopper–Pearson bound, not a bare `0/60` claim.

## Options considered

1. **Absolute instants with an explicit clock domain, bounded lifetime, revocation epoch, and independent-corpus provenance gate (chosen).** Wrong-domain or malformed lifetimes fail closed with typed airlock codes; independent fixtures carry provenance hashes distinct from the detector-table hash.
2. **Keep relative TTL and patch comparisons ad hoc.** Rejected — clock-domain ambiguity remains and is unfalsifiable.
3. **Keep circular honeypots and report a point estimate.** Rejected — violates the statistical honesty and typed-`NODATA` laws.

## Decision

- `include/cyber/fortress.hpp` (with `src/fortress/airlock.cpp`) replaces the relative `CapabilityToken::ttl_ns` field with absolute `issued_at_ns`, `expires_ns`, `epoch` and `AirlockClock { Monotonic, Wall }`; `issue_token` remains a convenience that stamps `now_ns()` + bounded `ttl_ns`, while `issue_token_at` takes both instants and clock explicitly. `verify` gains an `AirlockClock` parameter and fails closed with typed codes (`INVALID_TTL`, `INVALID_CLOCK`, `INVALID_EPOCH`, `REVOKED_EPOCH`, `EXPIRED_TOKEN`); `kMaxLifetimeNs` bounds lifetime. This is a deliberate API break recorded here (the header path is referenced by this ADR).
- `include/cyber/fortress.hpp` also adds `fortress_detector_table_sha256()` and independent-corpus fields on `HoneypotResult` (`independent_positive`, `independent_caught_positive`, `independent_negative`, `independent_false_positives`, `independent_inverse*`, `provenance_ok`, `provenance_errors`, `detector_table_sha256`, `corpus_generator_sha256`, `label_oracle_sha256`, `fp_upper_bound_95`, `fn_upper_bound_95`, `fp_bound_supports_1pct`, typed `gate_verdict`). The statistical verdict is computed only over independent fixtures with non-self-referential provenance; legacy counts are preserved verbatim for history.
- Implementation/testing surfaces: `src/fortress/airlock.cpp`, `src/fortress/fortress_engines.cpp`, `oracles/independent_corpus.tsv`, `oracles/honeypots/IND_*.fixture`, `oracles/negative/IND_C*.fixture`, `oracles/inverse/IND_I*.fixture`, `tests/test_fortress_hostile_corpus.cpp`, `tests/test_fortress_rights.cpp`, `tests/test_fortress_metrology_fleet.cpp`.

## Consequences

- **Positive:** Clock-domain mistakes and duration/absolute confusion fail closed; revocation epochs are explicit; honeypot statistics carry provenance and exact bounds; API changes are documented in one place.
- **Negative:** Callers constructing `CapabilityToken` literals must migrate from `ttl_ns` to absolute timestamps/clock; the independent corpus and live gate still need a SHA-bound receipt before any `GREEN` claim.
- **Backout:** Supersede with a new ADR that restores a single clock-domain token layout and keeps the independent corpus as the statistical source of truth.

## Evidence

- `include/cyber/fortress.hpp`, `src/fortress/airlock.cpp`, `src/fortress/fortress_engines.cpp`; independent fixtures under `oracles/` and `oracles/independent_corpus.tsv`.
- Tests: `tests/test_fortress_hostile_corpus.cpp`, `tests/test_fortress_rights.cpp`, `tests/test_fortress_metrology_fleet.cpp` (present; no fresh SHA-bound receipt collected here).
- Plan: `plans/plans/06-ANTI-SABOTAGE-FORTRESS-THREAT-INTEL-AND-AIRLOCK.md` (`REQ-16`, `REQ-MN-06/08`, `KG-06-*`).
- Live hostile-corpus receipt remains `TARGET` / `NODATA:not-verified-in-this-recon`.
