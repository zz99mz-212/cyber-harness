# ADR-0049: Mission-Bootstrap/Profile Grants, Rights-Gated Search Ingest, and Hugepage Matched-Control Surface

- **Date:** 2026-12-22
- **Status:** Accepted (additive surfaces + tests present; live receipts pending)
- **Deciders:** Architecture / Adapter / Net-Search / Resources
- **Confidence:** medium
- **Supersedes:** none (Plans 01, 08, 22/`REQ-A22-19`)

## Context

Three additive surfaces landed in parallel and need one architectural record rather than ad hoc header growth: (a) Plan `01`/`19` onboarding needs an adapter-evidence matrix, a mission-SSOT bootstrap and typed profile grants with signed receipts; (b) Plan `08` search/foundry needs search provenance and a rights-ingest gate that quarantines unknown rights classes before indexing or sealing, plus a typed foundry seal receipt; (c) Plan `22` requires a matched-control transparent-hugepage experiment that reports `NODATA:thp-*` instead of inventing speedups. None of these may become a fake GREEN on the strength of a unit test.

## Options considered

1. **Add typed, additive surfaces with explicit `NODATA`/`RED` codes and matched controls (chosen).** Existing callers remain compatible; new fields/statuses are typed; rights and THP probes fail closed.
2. **Leave onboarding/rights/THP in prose and scripts.** Rejected — no single typed contract, no testable refusal codes.
3. **Assume THP/hardware benefits or unknown rights.** Rejected — violates typed absence and default-deny rights.

## Decision

- **Mission/profile surfaces:** `include/cyber/project_adapter.hpp` and `src/adapter/project_adapter.cpp` add `AdapterEvidenceRow`/adapter matrix detection, `MissionBootstrapResult`/`bootstrap_mission_ssot` (seeds mission clauses and records SHA-256 clause digests), and `LocalProfile`/`ProfileGrant` load/serialize/SHA-256 with fail-closed `NODATA:<reason>` refusals for malformed TOML, unknown learning classes, insecure permissions or invariant-violating grants (`profile_grant_allows`). Tests: `tests/test_project_adapter.cpp`, `tests/test_project_onboard.cpp`.
- **Rights-gated search/foundry:** `include/cyber/net_search.hpp` with `src/net_search/webl_avx2.cpp` and `src/net_search/foundry_satellite.cpp` add `SearchProvenance`, `check_search_provenance`, `RightsIngestGate`/`gate_rights_for_ingest` (unknown/quarantine classes become metadata-only or `RED:RIGHTS_UNKNOWN`), and `FoundrySealRequest`/`FoundrySealReceipt` (`RED:UNREGISTERED_TOOL`, `RED:CAPABILITY_AMPLIFY`) plus capability-instrument manifest hashing. Tests: `tests/test_net_upgrade_spinout.cpp`, `tests/test_foundry_*` where present.
- **Hugepage matched control:** `include/cyber/resources.hpp` and `src/core/resources.cpp` add `ThpMode`/`ThpProbe`/`probe_transparent_hugepage`, `HugepageAdvice`/`HugepageArm`/`HugepageExperimentConfig` (paired `MADV_HUGEPAGE` vs `MADV_NOHUGEPAGE`, equal size/repeats, `pairs ≥ 30`), `HugepageVerdict { NoData, Inconclusive, Observed }`, and `NODATA:thp-*` when THP state is unreadable. A speedup is claimed only with paired median CI excluding zero and pre-registered MDE. Tests: `tests/test_resources.cpp`, `tests/test_hugepage_experiment.cpp`.

## Consequences

- **Positive:** Onboarding/profile/rights/THP contracts are typed and testable; unknown rights and unreadable THP fail closed; foundry sealing receipts cannot claim unregistered/amplified tools; existing module signatures remain additive.
- **Negative:** These remain surfaces and kernel tests, not production capability claims; live receipts, actuator wiring and end-to-end onboarding runs remain pending; THP verdict can be `NODATA`/`Inconclusive`.
- **Backout:** Disable profile grant writes, gate search ingest to metadata-only for unknown rights, and keep the THP experiment read-only/diagnostic; no storage or ABI migration is required.

## Evidence

- `include/cyber/project_adapter.hpp`, `src/adapter/project_adapter.cpp`, `tests/test_project_adapter.cpp`, `tests/test_project_onboard.cpp`.
- `include/cyber/net_search.hpp`, `src/net_search/webl_avx2.cpp`, `src/net_search/foundry_satellite.cpp`, `tests/test_net_upgrade_spinout.cpp`.
- `include/cyber/resources.hpp`, `src/core/resources.cpp`, `tests/test_resources.cpp`, `tests/test_hugepage_experiment.cpp`.
- Plans: `01`, `08`, `19`, `22` (`REQ-A22-19`); `AGENTS.md` §2 (typed absence, rights default-deny, no receipt-less claim).
- Live SHA-bound receipts remain `TARGET` / `NODATA:not-verified-in-this-recon`.
